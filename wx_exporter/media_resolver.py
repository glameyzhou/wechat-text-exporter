"""微信图片（.dat V1/V2/XOR + WXGF）解密预览与语音（media_*.db / SILK -> WAV）转换模块。

设计原则：
1. 核心能力零强制第三方依赖：AES-128-ECB 优先使用 pycryptodome，其次 macOS 原生 CommonCrypto CCCrypt，再次 openssl CLI；
2. 语音 SILK v3 -> WAV 优先使用 pilk / pysilk，其次项目 bin/silk_decoder + 标准库 wave；
3. 自动缓存解密/转码产物到 decrypted_cache/.media_cache/，避免重复运算；
4. 若本地尚未解密 media_*.db 或遇到需要 V2 密钥的 .dat 图片，返回明确结构化状态供前端引导。
"""

from __future__ import annotations

import ctypes
import hashlib
import io
import json
import os
import platform
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import wave
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .data_paths import get_decrypted_cache_dir, get_key_store_path
from .key_store import load_all_saved_keys

_JPEG_HEAD = b"\xff\xd8\xff"
_PNG_HEAD = b"\x89PNG"
_GIF_HEAD = b"GIF8"
_WEBP_HEAD = b"RIFF"
_WXGF_HEAD = b"wxgf"

_V1_SIG = b"\x07\x08V1\x08\x07"
_V2_SIG = b"\x07\x08V2\x08\x07"
_V1_FIXED_AES_KEY = b"cfcd208495d565ef"
_DEFAULT_XOR_KEY = 0x88


class MediaError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def detect_image_mime(data: bytes) -> Optional[str]:
    if data[:3] == _JPEG_HEAD:
        return "image/jpeg"
    if data[:4] == _PNG_HEAD:
        return "image/png"
    if data[:4] == _GIF_HEAD:
        return "image/gif"
    if data[:4] == _WEBP_HEAD and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _derive_legacy_xor_key(head: bytes) -> Optional[int]:
    if len(head) < 4:
        return None
    k = head[0] ^ 0xFF
    if (head[1] ^ k) == 0xD8 and (head[2] ^ k) == 0xFF:
        return k
    k = head[0] ^ 0x89
    if (head[1] ^ k) == 0x50 and (head[2] ^ k) == 0x4E and (head[3] ^ k) == 0x47:
        return k
    k = head[0] ^ 0x47
    if (head[1] ^ k) == 0x49 and (head[2] ^ k) == 0x46 and (head[3] ^ k) == 0x38:
        return k
    return None


def _aes128_ecb_decrypt(ciphertext: bytes, key16: bytes) -> Optional[bytes]:
    """零强制依赖 AES-128-ECB 解密（无填充，调用方负责 PKCS7 unpad）。"""
    if len(key16) != 16 or not ciphertext or len(ciphertext) % 16 != 0:
        return None

    try:
        try:
            from Crypto.Cipher import AES  # type: ignore
        except ImportError:
            from Cryptodome.Cipher import AES  # type: ignore

        return AES.new(key16, AES.MODE_ECB).decrypt(ciphertext)
    except ImportError:
        pass

    if platform.system() == "Darwin":
        try:
            lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            cc_crypt = lib.CCCrypt
            cc_crypt.argtypes = [
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.c_void_p,
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_size_t),
            ]
            cc_crypt.restype = ctypes.c_int32
            out_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
            out_moved = ctypes.c_size_t(0)
            # kCCDecrypt=1, kCCAlgorithmAES=0, kCCOptionECBMode=2
            ret = cc_crypt(
                1,
                0,
                2,
                key16,
                16,
                None,
                ciphertext,
                len(ciphertext),
                out_buf,
                len(ciphertext) + 16,
                ctypes.byref(out_moved),
            )
            if ret == 0 and out_moved.value == len(ciphertext):
                return out_buf.raw[: len(ciphertext)]
        except Exception:
            pass

    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        proc = subprocess.run(
            [openssl_bin, "enc", "-aes-128-ecb", "-d", "-nopad", "-K", key16.hex()],
            input=ciphertext,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout

    return None


def _pkcs7_unpad(data: bytes, block_size: int = 16) -> Optional[bytes]:
    if not data or len(data) % block_size != 0:
        return None
    pad = data[-1]
    if pad < 1 or pad > block_size:
        return None
    if data[-pad:] != bytes([pad]) * pad:
        return None
    return data[:-pad]


def _decrypt_v1_or_v2_dat(data: bytes, aes_key: bytes, xor_key: int) -> Optional[bytes]:
    if len(data) < 15:
        return None
    aes_size, xor_size = struct.unpack_from("<LL", data, 6)
    aligned = aes_size + (16 - (aes_size % 16))
    offset = 15
    if offset + aligned + xor_size > len(data):
        return None

    dec_padded = _aes128_ecb_decrypt(data[offset : offset + aligned], aes_key[:16])
    if dec_padded is None:
        return None
    dec_aes = _pkcs7_unpad(dec_padded, 16)
    if dec_aes is None:
        return None

    offset += aligned
    raw_end = len(data) - xor_size
    raw_mid = data[offset:raw_end] if offset < raw_end else b""
    dec_xor = bytes(b ^ (xor_key & 0xFF) for b in data[raw_end:])
    return dec_aes + raw_mid + dec_xor


def _find_external_binary(name: str, project_root: Optional[Path] = None) -> Optional[Path]:
    """查找外部或随 PyInstaller 打包的可执行工具（兼容 Windows .exe 与 _MEIPASS）。"""
    exe_name = f"{name}.exe" if platform.system() == "Windows" else name
    candidates: List[Path] = []
    if project_root is not None:
        candidates.append(project_root / "bin" / exe_name)
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            candidates.append(Path(meipass) / "bin" / exe_name)
            candidates.append(Path(meipass) / exe_name)
        exe_dir = Path(sys.executable).resolve().parent
        candidates.append(exe_dir / "bin" / exe_name)
        candidates.append(exe_dir / exe_name)
    if name == "silk_decoder":
        candidates.append(Path.home() / "wx-macos-work" / "bin" / exe_name)
    for cand in candidates:
        if cand.is_file() and (platform.system() == "Windows" or os.access(cand, os.X_OK)):
            return cand
    found = shutil.which(name)
    return Path(found) if found else None


def wxgf_to_jpeg(wxgf_bytes: bytes) -> Optional[bytes]:
    """将微信 4.x 自定义 wxgf (HEVC 静图) 通过本机 ffmpeg 转为 JPEG。"""
    if wxgf_bytes[:4] != _WXGF_HEAD:
        return None
    ffmpeg_path = _find_external_binary("ffmpeg")
    if not ffmpeg_path:
        return None
    ffmpeg = str(ffmpeg_path)

    head_search = wxgf_bytes[:8192]
    nal_off = -1
    for i in range(4, len(head_search) - 4):
        if head_search[i : i + 4] == b"\x00\x00\x00\x01" or head_search[i : i + 3] == b"\x00\x00\x01":
            nal_off = i
            break

    candidates = []
    if nal_off >= 0:
        candidates.append(wxgf_bytes[nal_off:])
    candidates.append(wxgf_bytes[4:])
    for skip in (16, 32, 64, 128, 256):
        if skip < len(wxgf_bytes):
            candidates.append(wxgf_bytes[skip:])

    for stream in candidates:
        try:
            proc = subprocess.run(
                [
                    ffmpeg,
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "hevc",
                    "-i",
                    "pipe:0",
                    "-vframes",
                    "1",
                    "-q:v",
                    "2",
                    "-f",
                    "image2pipe",
                    "-vcodec",
                    "mjpeg",
                    "pipe:1",
                ],
                input=stream,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and len(proc.stdout) > 512 and proc.stdout[:3] == _JPEG_HEAD:
                return proc.stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None


def derive_v2_xor_from_thumbs(attach_root: Path) -> Optional[int]:
    """从 *_t.dat 缩略图末尾两字节（JPEG EOI FF D9）推导账号级 V2 XOR 字节。"""
    if not attach_root.is_dir():
        return None
    counts: Dict[int, int] = {}
    seen = 0
    for dat in attach_root.rglob("*_t.dat"):
        try:
            sz = dat.stat().st_size
            if sz < 20:
                continue
            with dat.open("rb") as fp:
                head = fp.read(6)
                fp.seek(sz - 2)
                tail = fp.read(2)
        except OSError:
            continue
        if head != _V2_SIG or len(tail) != 2:
            continue
        xa = tail[0] ^ 0xFF
        xb = tail[1] ^ 0xD9
        if xa == xb:
            counts[xa] = counts.get(xa, 0) + 1
            seen += 1
            if seen >= 40:
                break
    if not counts:
        return None
    best_k, best_cnt = max(counts.items(), key=lambda kv: kv[1])
    return best_k if best_cnt >= 2 else None


def decrypt_wechat_dat_bytes(
    data: bytes,
    v2_aes_key: Optional[bytes] = None,
    v2_xor_key: int = _DEFAULT_XOR_KEY,
) -> Tuple[bytes, str]:
    """
    解密微信图片 .dat 字节流为浏览器可直接展示的图片 `(bytes, mime_type)`。
    支持：明文图 / Legacy 单字节 XOR / V1 / V2 / WXGF 自动转 JPEG。
    """
    if len(data) < 4:
        raise MediaError("invalid_image", "图片数据过短或已损坏")

    plain_mime = detect_image_mime(data)
    if plain_mime:
        return data, plain_mime

    if data[:4] == _WXGF_HEAD:
        jpg = wxgf_to_jpeg(data)
        if jpg:
            return jpg, "image/jpeg"
        raise MediaError("wxgf_decode_failed", "该图片为微信 WXGF 格式，转码 JPEG 失败")

    head = data[:16]
    if head[:6] == _V1_SIG:
        raw = _decrypt_v1_or_v2_dat(data, _V1_FIXED_AES_KEY, _DEFAULT_XOR_KEY)
        if raw is None:
            raise MediaError("v1_decrypt_failed", "V1 加密图片解密失败")
        if raw[:4] == _WXGF_HEAD:
            jpg = wxgf_to_jpeg(raw)
            if jpg:
                return jpg, "image/jpeg"
        mime = detect_image_mime(raw)
        if mime:
            return raw, mime
        raise MediaError("v1_decrypt_failed", "V1 图片解密后格式无法识别")

    if head[:6] == _V2_SIG:
        if not v2_aes_key or len(v2_aes_key) != 16:
            raise MediaError(
                "needs_v2_key",
                "检测到微信 4.x V2 加密图片，需要提供 16 位图片密钥或数字 UIN 进行解密",
            )
        raw = _decrypt_v1_or_v2_dat(data, v2_aes_key, v2_xor_key)
        if raw is None:
            raise MediaError("needs_v2_key", "V2 图片密钥不匹配，请检查图片密钥或数字 UIN")
        if raw[:4] == _WXGF_HEAD:
            jpg = wxgf_to_jpeg(raw)
            if jpg:
                return jpg, "image/jpeg"
        mime = detect_image_mime(raw)
        if mime:
            return raw, mime
        raise MediaError("needs_v2_key", "V2 图片解密后格式不匹配，请核对图片密钥或数字 UIN")

    xor_k = _derive_legacy_xor_key(head)
    if xor_k is not None:
        raw = bytes(b ^ xor_k for b in data)
        mime = detect_image_mime(raw)
        if mime:
            return raw, mime

    raise MediaError("unknown_image_format", "暂不支持的图片加密格式")


def _parse_v2_key_text(text: str) -> Optional[bytes]:
    s = (text or "").strip().lstrip("\ufeff")
    if len(s) == 16 and s.isalnum():
        return s.encode("ascii")
    if len(s) == 32 and all(c in "0123456789abcdefABCDEF" for c in s):
        return bytes.fromhex(s)
    return None


def _pcm_to_wav_bytes(pcm_data: bytes, sample_rate: int = 24000) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm_data)
    return buf.getvalue()


def decode_silk_to_wav(silk_bytes: bytes, project_root: Path) -> bytes:
    """
    将微信 SILK v3 音频流转换为浏览器原生可播的 WAV 字节。
    优先尝试 pilk / pysilk，其次使用项目 bin/silk_decoder（或系统 silk_decoder）。
    """
    if not silk_bytes or len(silk_bytes) < 10:
        raise MediaError("invalid_voice", "语音数据为空或已损坏")

    # 若本身已是 WAV / MP3 / OGG，直接透传或交给浏览器
    if silk_bytes[:4] == b"RIFF" and silk_bytes[8:12] == b"WAVE":
        return silk_bytes

    payload = silk_bytes
    if payload[:1] == b"\x02" and b"#!SILK_V3" in payload[:16]:
        payload = payload[1:]

    # 1. pilk
    try:
        import pilk  # type: ignore

        with tempfile.TemporaryDirectory() as td:
            in_p = Path(td) / "in.silk"
            out_p = Path(td) / "out.pcm"
            in_p.write_bytes(payload)
            pilk.decode(str(in_p), str(out_p), 24000)
            return _pcm_to_wav_bytes(out_p.read_bytes(), 24000)
    except ImportError:
        pass
    except Exception:
        pass

    # 2. silk-python (pysilk)
    try:
        import pysilk  # type: ignore

        in_io = io.BytesIO(payload)
        out_io = io.BytesIO()
        pysilk.decode(in_io, out_io, sample_rate=24000)
        return _pcm_to_wav_bytes(out_io.getvalue(), 24000)
    except ImportError:
        pass
    except Exception:
        pass

    # 3. 本地编译或打包自带的 silk_decoder 二进制（bin/silk_decoder）
    dec_bin = _find_external_binary("silk_decoder", project_root=project_root)
    if dec_bin is not None:
        with tempfile.TemporaryDirectory() as td:
            in_p = Path(td) / "in.silk"
            out_p = Path(td) / "out.pcm"
            in_p.write_bytes(payload)
            proc = subprocess.run(
                [str(dec_bin), str(in_p), str(out_p), "-Fs_API", "24000", "-quiet"],
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0 and out_p.is_file() and out_p.stat().st_size > 0:
                return _pcm_to_wav_bytes(out_p.read_bytes(), 24000)

    # 4. AMR 兜底 via ffmpeg
    if silk_bytes[:5] == b"#!AMR":
        ffmpeg_path = _find_external_binary("ffmpeg", project_root=project_root)
        if ffmpeg_path:
            proc = subprocess.run(
                [str(ffmpeg_path), "-loglevel", "error", "-y", "-i", "pipe:0", "-f", "wav", "pipe:1"],
                input=silk_bytes,
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout[:4] == b"RIFF":
                return proc.stdout

    raise MediaError(
        "needs_silk_decoder",
        "未检测到 SILK 语音解码器（bin/silk_decoder 或 pilk），无法转换语音为 WAV",
    )


class MediaResolver:
    """统一解析当前连接数据源中的图片与语音媒体。"""

    def __init__(
        self,
        project_root: Path,
        decrypted_dir: Optional[Path] = None,
        account_root: Optional[Path] = None,
        ios_backup_dir: Optional[Path] = None,
    ) -> None:
        self.project_root = project_root
        self.decrypted_dir = decrypted_dir
        self.account_root = account_root
        self.ios_backup_dir = ios_backup_dir
        cache_base = decrypted_dir if decrypted_dir and decrypted_dir.is_dir() else get_decrypted_cache_dir(project_root)
        self.cache_dir = cache_base / ".media_cache"
        self._v2_xor_cache: Optional[int] = None

    def infer_account_root(self) -> Optional[Path]:
        if self.account_root and self.account_root.is_dir():
            return self.account_root
        all_keys = load_all_saved_keys(self.project_root)
        for dir_str in all_keys:
            if dir_str.startswith("__"):
                continue
            p = Path(dir_str)
            acc = p.parent if p.name == "db_storage" else p
            if (acc / "msg" / "attach").is_dir() or acc.is_dir():
                self.account_root = acc
                return acc
        return None

    def has_voice_databases(self) -> bool:
        if self.ios_backup_dir and (self.ios_backup_dir / "Manifest.db").is_file():
            return True
        if not self.decrypted_dir or not self.decrypted_dir.is_dir():
            return False
        for p in self.decrypted_dir.rglob("*.db"):
            name = p.name.lower()
            if name.startswith("media_") or name.startswith("mediamsg"):
                return True
        return False

    def _find_sample_v2_dat(self, attach_root: Optional[Path]) -> Optional[Path]:
        if not attach_root or not attach_root.is_dir():
            return None
        for p in attach_root.rglob("*.dat"):
            try:
                with p.open("rb") as fp:
                    if fp.read(6) == _V2_SIG:
                        return p
            except OSError:
                continue
        return None

    def _validate_v2_key_against_dat(self, sample_v2: Path, aes_key16: bytes) -> bool:
        try:
            with sample_v2.open("rb") as fp:
                head = fp.read(15 + 16)
        except OSError:
            return False
        if len(head) < 31 or head[:6] != _V2_SIG:
            return False
        dec = _aes128_ecb_decrypt(head[15:31], aes_key16)
        if not dec:
            return False
        return (
            dec[:3] == _JPEG_HEAD
            or dec[:4] == _PNG_HEAD
            or dec[:4] == _GIF_HEAD
            or dec[:4] == _WEBP_HEAD
            or dec[:4] == _WXGF_HEAD
        )

    def _collect_kvcomm_uins(self, acc: Optional[Path]) -> List[int]:
        roots: List[Path] = []
        if acc is not None:
            roots.extend([acc / "kvcomm", acc.parent / "app_data" / "net" / "kvcomm", acc.parent / "kvcomm"])
        roots.append(
            Path.home()
            / "Library"
            / "Containers"
            / "com.tencent.xinWeChat"
            / "Data"
            / "Documents"
            / "app_data"
            / "net"
            / "kvcomm"
        )
        uins: List[int] = []
        seen = set()
        for r in roots:
            try:
                if not r.is_dir():
                    continue
                for f in r.glob("key_*_*.statistic"):
                    m = re.match(r"^key_(\d+)_", f.name)
                    if m:
                        val = int(m.group(1))
                        if val not in seen:
                            seen.add(val)
                            uins.append(val)
            except OSError:
                continue
        return uins

    def _collect_wxid_candidates(self, acc: Optional[Path]) -> List[str]:
        cands: List[str] = []
        if acc is not None:
            name = acc.name
            if "_" in name:
                cands.append(name.rsplit("_", 1)[0])
            cands.append(name)
        return [c for c in dict.fromkeys(cands) if c]

    def _persist_v2_credentials(self, aes_key: bytes, xor_key: int) -> None:
        store_path = get_key_store_path(self.project_root)
        store_path.parent.mkdir(parents=True, exist_ok=True)
        data: Dict[str, object] = {}
        if store_path.is_file():
            try:
                loaded = json.loads(store_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                pass
        data["__media_v2__"] = {
            "aes_key": aes_key.decode("ascii") if all(32 <= b < 127 for b in aes_key) else aes_key.hex(),
            "xor_key": xor_key,
        }
        store_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def auto_discover_v2_credentials(self) -> Tuple[Optional[bytes], Optional[int]]:
        """
        自动从本机微信 kvcomm 统计缓存文件 (`key_<uin>_*.statistic`) 读取数字 UIN，
        结合账号 wxid 派生并验证 V2 图片 AES 密钥（无需手工填写）。
        """
        acc = self.infer_account_root()
        attach_root = (acc / "msg" / "attach") if acc else None
        sample_v2 = self._find_sample_v2_dat(attach_root)
        uins = self._collect_kvcomm_uins(acc)
        wxids = self._collect_wxid_candidates(acc)
        if not uins or not wxids:
            return None, None

        for uin in uins:
            xor_k = uin & 0xFF
            for wxid in wxids:
                cand_key = hashlib.md5(f"{uin}{wxid}".encode("utf-8")).hexdigest()[:16].encode("ascii")
                if sample_v2 is not None:
                    if self._validate_v2_key_against_dat(sample_v2, cand_key):
                        self._persist_v2_credentials(cand_key, xor_k)
                        return cand_key, xor_k
                elif len(uins) == 1 and len(wxids) >= 1:
                    self._persist_v2_credentials(cand_key, xor_k)
                    return cand_key, xor_k
        return None, None

    def _get_v2_credentials(self) -> Tuple[Optional[bytes], int]:
        # 1. 从外部密钥库读取 __media_v2__
        store_path = get_key_store_path(self.project_root)
        aes_key: Optional[bytes] = None
        xor_key: Optional[int] = None
        if store_path.is_file():
            try:
                data = json.loads(store_path.read_text(encoding="utf-8"))
                meta = data.get("__media_v2__")
                if isinstance(meta, dict):
                    aes_key = _parse_v2_key_text(str(meta.get("aes_key") or ""))
                    if isinstance(meta.get("xor_key"), int):
                        xor_key = int(meta["xor_key"])
            except (OSError, json.JSONDecodeError, ValueError):
                pass

        # 2. 尝试读取 chatlog-keeper 缓存
        ck_secrets = Path.home() / "Library" / "Application Support" / "chatlog-keeper" / "secrets"
        if aes_key is None and (ck_secrets / "wechat_v2_image_aes.key").is_file():
            try:
                aes_key = _parse_v2_key_text((ck_secrets / "wechat_v2_image_aes.key").read_text(encoding="utf-8"))
            except OSError:
                pass
        if xor_key is None and (ck_secrets / "wechat_v2_uin.txt").is_file():
            try:
                t = (ck_secrets / "wechat_v2_uin.txt").read_text(encoding="utf-8").strip()
                if t.isdigit():
                    xor_key = int(t) & 0xFF
            except OSError:
                pass

        # 3. 自动从 kvcomm/key_<uin>_*.statistic 探测并派生 V2 密钥
        if aes_key is None:
            auto_key, auto_xor = self.auto_discover_v2_credentials()
            if auto_key is not None:
                aes_key = auto_key
                if xor_key is None and auto_xor is not None:
                    xor_key = auto_xor

        if xor_key is None:
            if self._v2_xor_cache is None:
                acc = self.infer_account_root()
                if acc and (acc / "msg" / "attach").is_dir():
                    self._v2_xor_cache = derive_v2_xor_from_thumbs(acc / "msg" / "attach")
            xor_key = self._v2_xor_cache if self._v2_xor_cache is not None else _DEFAULT_XOR_KEY

        return aes_key, xor_key

    def save_v2_key_or_uin(self, key_or_uin: str) -> Dict[str, object]:
        raw = (key_or_uin or "").strip()
        if not raw:
            raise ValueError("请输入 16 位图片 AES 密钥或微信数字 UIN")

        acc = self.infer_account_root()
        attach_root = (acc / "msg" / "attach") if acc else None
        xor_key = derive_v2_xor_from_thumbs(attach_root) if attach_root else None

        aes_key: Optional[bytes] = None
        if raw.isdigit():
            uin = int(raw)
            xor_key = uin & 0xFF
            candidates = self._collect_wxid_candidates(acc)
            sample_v2 = self._find_sample_v2_dat(attach_root)
            for wxid_cand in candidates or [""]:
                digest = hashlib.md5(f"{uin}{wxid_cand}".encode("utf-8")).hexdigest()[:16].encode("ascii")
                if sample_v2 is not None:
                    if self._validate_v2_key_against_dat(sample_v2, digest):
                        aes_key = digest
                        break
                else:
                    aes_key = digest
                    break
            if aes_key is None:
                raise ValueError("根据该 UIN 未能匹配本机 V2 图片，请核对 UIN 或直接填写 16 位 AES 密钥")
        else:
            aes_key = _parse_v2_key_text(raw)
            if aes_key is None:
                raise ValueError("格式无效：请输入 16 位图片密钥、32 位十六进制密钥，或纯数字微信 UIN")

        final_xor = xor_key if xor_key is not None else _DEFAULT_XOR_KEY
        self._persist_v2_credentials(aes_key, final_xor)
        return {"ok": True, "xor_key": final_xor}

    def _find_image_file(
        self,
        chat_id: str,
        timestamp: int,
        file_md5: str = "",
        xml_md5: str = "",
        local_id: str = "",
    ) -> Optional[Path]:
        if self.ios_backup_dir and (self.ios_backup_dir / "Manifest.db").is_file():
            chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
            try:
                with sqlite3.connect(f"file:{self.ios_backup_dir / 'Manifest.db'}?mode=ro", uri=True) as conn:
                    for suffix in (f"{local_id}.pic", f"{local_id}.pic_hd", f"{local_id}.pic_thum"):
                        if not local_id:
                            break
                        row = conn.execute(
                            "SELECT fileID FROM Files WHERE domain LIKE '%tencent.xin%' AND relativePath LIKE ? LIMIT 1",
                            (f"%/Img/{chat_hash}/{suffix}",),
                        ).fetchone()
                        if row:
                            fid = str(row[0])
                            cand = self.ios_backup_dir / fid[:2] / fid
                            if cand.is_file():
                                return cand
            except sqlite3.Error:
                pass

        acc = self.infer_account_root()
        if not acc:
            return None

        chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        attach_chat_dir = acc / "msg" / "attach" / chat_hash

        # 优先根据消息时间戳构造精确月份目录
        search_dirs: List[Path] = []
        if timestamp > 0:
            ym = datetime.fromtimestamp(timestamp).strftime("%Y-%m")
            exact_img = attach_chat_dir / ym / "Img"
            if exact_img.is_dir():
                search_dirs.append(exact_img)
        if attach_chat_dir.is_dir():
            for child in sorted(attach_chat_dir.iterdir(), reverse=True):
                img_d = child / "Img"
                if img_d.is_dir() and img_d not in search_dirs:
                    search_dirs.append(img_d)

        md5_list = [m.lower() for m in (file_md5, xml_md5) if m]
        for img_dir in search_dirs:
            for stem in md5_list:
                for name in (f"{stem}.dat", f"{stem}_h.dat", f"{stem}.jpg", f"{stem}.png", f"{stem}_t.dat"):
                    cand = img_dir / name
                    if cand.is_file():
                        return cand

        # 兜底：若已解密 hardlink.db，尝试通过 md5 索引定位相对路径
        if self.decrypted_dir and md5_list:
            for hl_db in self.decrypted_dir.rglob("hardlink.db"):
                try:
                    with sqlite3.connect(f"file:{hl_db}?mode=ro", uri=True) as conn:
                        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if "image_hardlink_info_v4" in tables and "dir2id" in tables:
                            for stem in md5_list:
                                row = conn.execute(
                                    """
                                    SELECT d.username, i.file_name
                                    FROM image_hardlink_info_v4 i
                                    JOIN dir2id d ON i.dir1 = d.rowid
                                    WHERE i.md5 = ? LIMIT 1
                                    """,
                                    (stem,),
                                ).fetchone()
                                if row:
                                    rel = Path("msg") / "attach" / str(row[0]) / str(row[1])
                                    cand = acc / rel
                                    if cand.is_file():
                                        return cand
                except sqlite3.Error:
                    continue

        return None

    def resolve_image(
        self,
        chat_id: str,
        timestamp: int = 0,
        file_md5: str = "",
        xml_md5: str = "",
        local_id: str = "",
    ) -> Tuple[bytes, str]:
        cache_key = hashlib.sha1(f"{chat_id}:{file_md5}:{xml_md5}:{local_id}".encode()).hexdigest()
        for ext, mime in (("jpg", "image/jpeg"), ("png", "image/png"), ("gif", "image/gif"), ("webp", "image/webp")):
            cached = self.cache_dir / f"img_{cache_key}.{ext}"
            if cached.is_file():
                return cached.read_bytes(), mime

        src_file = self._find_image_file(chat_id, timestamp, file_md5=file_md5, xml_md5=xml_md5, local_id=local_id)
        if src_file is None:
            raise MediaError("image_not_found", "未在本机微信目录找到该图片缓存文件（可能尚未在电脑微信中查看/下载原图）")

        v2_key, v2_xor = self._get_v2_credentials()
        raw_bytes, mime = decrypt_wechat_dat_bytes(src_file.read_bytes(), v2_aes_key=v2_key, v2_xor_key=v2_xor)

        ext = {"image/jpeg": "jpg", "image/png": "png", "image/gif": "gif", "image/webp": "webp"}.get(mime, "jpg")
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            (self.cache_dir / f"img_{cache_key}.{ext}").write_bytes(raw_bytes)
        except OSError:
            pass
        return raw_bytes, mime

    def _find_voice_bytes(
        self,
        chat_id: str,
        timestamp: int = 0,
        svr_id: str = "",
        local_id: str = "",
    ) -> Optional[bytes]:
        if self.ios_backup_dir and (self.ios_backup_dir / "Manifest.db").is_file() and local_id:
            chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
            try:
                with sqlite3.connect(f"file:{self.ios_backup_dir / 'Manifest.db'}?mode=ro", uri=True) as conn:
                    row = conn.execute(
                        "SELECT fileID FROM Files WHERE domain LIKE '%tencent.xin%' AND relativePath LIKE ? LIMIT 1",
                        (f"%/Audio/{chat_hash}/{local_id}.aud",),
                    ).fetchone()
                    if row:
                        fid = str(row[0])
                        cand = self.ios_backup_dir / fid[:2] / fid
                        if cand.is_file():
                            return cand.read_bytes()
            except sqlite3.Error:
                pass

        if self.decrypted_dir and self.decrypted_dir.is_dir():
            dbs = sorted(self.decrypted_dir.rglob("*.db"))
            # 1. WeChat 4.x media_*.db (VoiceInfo)
            for db in dbs:
                if not db.name.lower().startswith("media_"):
                    continue
                try:
                    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if "VoiceInfo" not in tables:
                            continue
                        if svr_id and svr_id.isdigit() and int(svr_id) > 0:
                            row = conn.execute(
                                "SELECT voice_data FROM VoiceInfo WHERE svr_id = ? AND voice_data IS NOT NULL LIMIT 1",
                                (int(svr_id),),
                            ).fetchone()
                            if row and row[0]:
                                return bytes(row[0])
                        if timestamp > 0 and local_id and local_id.isdigit():
                            row = conn.execute(
                                "SELECT voice_data FROM VoiceInfo WHERE create_time = ? AND local_id = ? AND voice_data IS NOT NULL LIMIT 1",
                                (timestamp, int(local_id)),
                            ).fetchone()
                            if row and row[0]:
                                return bytes(row[0])
                        if timestamp > 0:
                            row = conn.execute(
                                "SELECT voice_data FROM VoiceInfo WHERE create_time = ? AND voice_data IS NOT NULL LIMIT 1",
                                (timestamp,),
                            ).fetchone()
                            if row and row[0]:
                                return bytes(row[0])
                except sqlite3.Error:
                    continue

            # 2. WeChat 3.x MediaMSG*.db (Media)
            for db in dbs:
                if "mediamsg" not in db.name.lower():
                    continue
                try:
                    with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if "Media" not in tables or not svr_id:
                            continue
                        row = conn.execute("SELECT Buf FROM Media WHERE Reserved0 = ? LIMIT 1", (svr_id,)).fetchone()
                        if row and row[0]:
                            return bytes(row[0])
                except sqlite3.Error:
                    continue

        return None

    def resolve_voice(
        self,
        chat_id: str,
        timestamp: int = 0,
        svr_id: str = "",
        local_id: str = "",
    ) -> Tuple[bytes, str]:
        cache_key = hashlib.sha1(f"{chat_id}:{timestamp}:{svr_id}:{local_id}".encode()).hexdigest()
        cached = self.cache_dir / f"voice_{cache_key}.wav"
        if cached.is_file():
            return cached.read_bytes(), "audio/wav"

        raw = self._find_voice_bytes(chat_id, timestamp=timestamp, svr_id=svr_id, local_id=local_id)
        if not raw:
            if not self.has_voice_databases() and self.infer_account_root() is not None:
                raise MediaError(
                    "needs_media_sync",
                    "当前缓存中尚未同步语音库（media_*.db），请点击上方「同步语音/媒体库」后再试",
                )
            raise MediaError("voice_not_found", "未找到该条语音的本地音频缓存（可能未在电脑微信点击收听过）")

        wav_bytes = decode_silk_to_wav(raw, self.project_root)
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            cached.write_bytes(wav_bytes)
        except OSError:
            pass
        return wav_bytes, "audio/wav"

    def _find_video_files(
        self,
        chat_id: str,
        timestamp: int = 0,
        file_md5: str = "",
        xml_md5: str = "",
        local_id: str = "",
    ) -> Tuple[Optional[Path], Optional[Path]]:
        """返回 `(video_mp4_path, thumb_path)`。"""
        chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        video_path: Optional[Path] = None
        thumb_path: Optional[Path] = None

        if self.ios_backup_dir and (self.ios_backup_dir / "Manifest.db").is_file() and local_id:
            try:
                with sqlite3.connect(f"file:{self.ios_backup_dir / 'Manifest.db'}?mode=ro", uri=True) as conn:
                    v_row = conn.execute(
                        "SELECT fileID FROM Files WHERE domain LIKE '%tencent.xin%' AND relativePath LIKE ? LIMIT 1",
                        (f"%/Video/{chat_hash}/{local_id}.mp4",),
                    ).fetchone()
                    if v_row:
                        cand = self.ios_backup_dir / str(v_row[0])[:2] / str(v_row[0])
                        if cand.is_file():
                            video_path = cand
                    t_row = conn.execute(
                        "SELECT fileID FROM Files WHERE domain LIKE '%tencent.xin%' AND relativePath LIKE ? LIMIT 1",
                        (f"%/Video/{chat_hash}/{local_id}.video_thum",),
                    ).fetchone()
                    if t_row:
                        tcand = self.ios_backup_dir / str(t_row[0])[:2] / str(t_row[0])
                        if tcand.is_file():
                            thumb_path = tcand
            except sqlite3.Error:
                pass
            if video_path or thumb_path:
                return video_path, thumb_path

        acc = self.infer_account_root()
        if not acc:
            return None, None

        md5_list = [m.lower() for m in (file_md5, xml_md5) if m]
        if not md5_list:
            return None, None

        search_dirs: List[Path] = []
        ym = datetime.fromtimestamp(timestamp).strftime("%Y-%m") if timestamp > 0 else ""

        # 1. WeChat 4.x: msg/video/<YYYY-MM>/<md5>.mp4
        msg_video = acc / "msg" / "video"
        if ym and (msg_video / ym).is_dir():
            search_dirs.append(msg_video / ym)
        if msg_video.is_dir():
            for child in sorted(msg_video.iterdir(), reverse=True):
                if child.is_dir() and child not in search_dirs:
                    search_dirs.append(child)

        # 2. WeChat 4.x/3.x attach/Video 目录
        for base_attach in (acc / "msg" / "attach" / chat_hash, acc / "FileStorage" / "Video"):
            if ym and (base_attach / ym / "Video").is_dir():
                search_dirs.append(base_attach / ym / "Video")
            if ym and (base_attach / ym).is_dir():
                search_dirs.append(base_attach / ym)
            if base_attach.is_dir():
                for child in sorted(base_attach.iterdir(), reverse=True):
                    for cand_d in (child / "Video", child):
                        if cand_d.is_dir() and cand_d not in search_dirs:
                            search_dirs.append(cand_d)

        for d in search_dirs:
            for stem in md5_list:
                if video_path is None:
                    for vname in (f"{stem}.mp4", f"{stem}_raw.mp4", f"{stem}.mov"):
                        vp = d / vname
                        if vp.is_file():
                            video_path = vp
                            break
                if thumb_path is None:
                    for tname in (f"{stem}_thumb.jpg", f"{stem}.jpg", f"{stem}_t.jpg", f"{stem}_t.dat"):
                        tp = d / tname
                        if tp.is_file():
                            thumb_path = tp
                            break
            if video_path and thumb_path:
                break

        # 3. 兜底：hardlink.db video_hardlink_info_v4
        if video_path is None and self.decrypted_dir:
            for hl_db in self.decrypted_dir.rglob("hardlink.db"):
                try:
                    with sqlite3.connect(f"file:{hl_db}?mode=ro", uri=True) as conn:
                        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if "video_hardlink_info_v4" in tables and "dir2id" in tables:
                            for stem in md5_list:
                                row = conn.execute(
                                    """
                                    SELECT d.username, v.file_name
                                    FROM video_hardlink_info_v4 v
                                    JOIN dir2id d ON v.dir1 = d.rowid
                                    WHERE v.md5 = ? LIMIT 1
                                    """,
                                    (stem,),
                                ).fetchone()
                                if row:
                                    for prefix in (acc / "msg" / "video", acc / "msg" / "attach"):
                                        cand = prefix / str(row[0]) / str(row[1])
                                        if cand.is_file():
                                            video_path = cand
                                            break
                except sqlite3.Error:
                    continue

        return video_path, thumb_path

    def resolve_video_path(
        self,
        chat_id: str,
        timestamp: int = 0,
        file_md5: str = "",
        xml_md5: str = "",
        local_id: str = "",
    ) -> Path:
        video_path, _ = self._find_video_files(
            chat_id, timestamp=timestamp, file_md5=file_md5, xml_md5=xml_md5, local_id=local_id
        )
        if video_path is None:
            raise MediaError(
                "video_not_found",
                "未在本机微信目录找到该视频文件（可能尚未在电脑微信中点击下载或播放）",
            )
        return video_path

    def resolve_video_thumb(
        self,
        chat_id: str,
        timestamp: int = 0,
        file_md5: str = "",
        xml_md5: str = "",
        local_id: str = "",
    ) -> Tuple[bytes, str]:
        _, thumb_path = self._find_video_files(
            chat_id, timestamp=timestamp, file_md5=file_md5, xml_md5=xml_md5, local_id=local_id
        )
        if thumb_path is None:
            raise MediaError("thumb_not_found", "未找到视频缩略图")
        raw = thumb_path.read_bytes()
        mime = detect_image_mime(raw)
        if mime:
            return raw, mime
        v2_key, v2_xor = self._get_v2_credentials()
        return decrypt_wechat_dat_bytes(raw, v2_aes_key=v2_key, v2_xor_key=v2_xor)

    def resolve_file(
        self,
        chat_id: str,
        timestamp: int = 0,
        file_name: str = "",
        file_ext: str = "",
        file_md5: str = "",
        file_size: int = 0,
        local_id: str = "",
    ) -> Tuple[Path, str]:
        """定位本机微信接收/发送的文件实体（Word/PDF/Excel/PPT/ZIP 等）。"""
        safe_name = Path(file_name).name if file_name else ""
        if safe_name and file_ext and not safe_name.lower().endswith(f".{file_ext.lower()}") and "." not in safe_name:
            safe_name = f"{safe_name}.{file_ext.lstrip('.')}"

        # 1. iPhone 本地未加密备份
        if self.ios_backup_dir and (self.ios_backup_dir / "Manifest.db").is_file() and safe_name:
            try:
                with sqlite3.connect(f"file:{self.ios_backup_dir / 'Manifest.db'}?mode=ro", uri=True) as conn:
                    rows = conn.execute(
                        "SELECT fileID FROM Files WHERE domain LIKE '%tencent.xin%' AND relativePath LIKE ? LIMIT 10",
                        (f"%/{safe_name}",),
                    ).fetchall()
                    for (fid_val,) in rows:
                        fid = str(fid_val)
                        cand = self.ios_backup_dir / fid[:2] / fid
                        if cand.is_file():
                            return cand, safe_name
            except sqlite3.Error:
                pass

        acc = self.infer_account_root()
        if acc is None:
            raise MediaError("file_not_found", "未找到微信本地账号数据目录，无法读取文件实体")

        # 2. 通过 hardlink.db (file_hardlink_info_v4) 精确查找
        if self.decrypted_dir:
            md5_low = (file_md5 or "").strip().lower()
            for hl_db in self.decrypted_dir.rglob("hardlink.db"):
                try:
                    with sqlite3.connect(f"file:{hl_db}?mode=ro", uri=True) as conn:
                        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                        if "file_hardlink_info_v4" not in tables or "dir2id" not in tables:
                            continue
                        rows = []
                        if md5_low:
                            rows = conn.execute(
                                """
                                SELECT d1.username, COALESCE(d2.username, ''), f.file_name
                                FROM file_hardlink_info_v4 f
                                LEFT JOIN dir2id d1 ON f.dir1 = d1.rowid
                                LEFT JOIN dir2id d2 ON f.dir2 = d2.rowid
                                WHERE f.md5 = ? LIMIT 5
                                """,
                                (md5_low,),
                            ).fetchall()
                        if not rows and safe_name:
                            rows = conn.execute(
                                """
                                SELECT d1.username, COALESCE(d2.username, ''), f.file_name
                                FROM file_hardlink_info_v4 f
                                LEFT JOIN dir2id d1 ON f.dir1 = d1.rowid
                                LEFT JOIN dir2id d2 ON f.dir2 = d2.rowid
                                WHERE f.file_name = ? LIMIT 5
                                """,
                                (safe_name,),
                            ).fetchall()
                        for u1, u2, fname in rows:
                            fname_str = str(fname or safe_name)
                            u1_str = str(u1 or "")
                            u2_str = str(u2 or "")
                            for base in (acc / "msg" / "file", acc / "msg" / "attach", acc / "FileStorage" / "File"):
                                for rel in (
                                    Path(u1_str) / fname_str if u1_str else Path(fname_str),
                                    Path(u1_str) / u2_str / fname_str if (u1_str and u2_str) else Path(fname_str),
                                ):
                                    cand = base / rel
                                    if cand.is_file():
                                        return cand, safe_name or cand.name
                except sqlite3.Error:
                    continue

        # 3. 扫描本机微信 4.x / 3.x 文件目录
        if safe_name:
            chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest() if chat_id else ""
            ym = datetime.fromtimestamp(timestamp).strftime("%Y-%m") if timestamp > 0 else ""
            search_dirs: List[Path] = []
            roots = [
                acc / "msg" / "file",
                acc / "FileStorage" / "File",
            ]
            if chat_hash:
                roots.append(acc / "msg" / "attach" / chat_hash)

            for root in roots:
                if not root.is_dir():
                    continue
                if ym:
                    for cand_d in (root / ym, root / ym / "File"):
                        if cand_d.is_dir() and cand_d not in search_dirs:
                            search_dirs.append(cand_d)
                for child in sorted(root.iterdir(), reverse=True):
                    if not child.is_dir():
                        continue
                    for cand_d in (child, child / "File"):
                        if cand_d.is_dir() and cand_d not in search_dirs:
                            search_dirs.append(cand_d)
                if root not in search_dirs:
                    search_dirs.append(root)

            stem = Path(safe_name).stem
            suffix = Path(safe_name).suffix
            name_candidates = [safe_name] + [f"{stem}({n}){suffix}" for n in range(1, 6)]
            for d in search_dirs:
                for nm in name_candidates:
                    cand = d / nm
                    if cand.is_file():
                        if file_size > 0 and cand.stat().st_size != file_size and nm != safe_name:
                            continue
                        return cand, safe_name

        raise MediaError(
            "file_not_found",
            "未在本机微信目录找到该文件实体（可能当年未在电脑微信中点击下载，或原文件已被清理）",
        )
