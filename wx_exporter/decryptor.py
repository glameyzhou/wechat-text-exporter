"""本机微信数据目录自动发现与 SQLCipher 离线解密模块（支持 3.x / 4.x）。"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

SQLITE_HEADER = b"SQLite format 3\x00"


def _sqlcipher_params(cipher_version: int) -> Tuple[int, str, int, int]:
    """返回 SQLCipher 参数：(kdf_iter, hash_name, reserve_bytes, hmac_len)。"""
    if cipher_version == 4:
        # SQLCipher 4: PBKDF2-HMAC-SHA512, 256000 iterations, HMAC-SHA512 (64B) + IV (16B) = 80B reserve
        return 256000, "sha512", 80, 64
    # SQLCipher 3: PBKDF2-HMAC-SHA1, 64000 iterations, HMAC-SHA1 (20B) + IV (16B) -> 48B aligned reserve
    return 64000, "sha1", 48, 20


def verify_page1_hmac(
    first_page: bytes,
    raw_key: bytes,
    cipher_version: int = 4,
) -> Optional[bytes]:
    """
    用数据库第 1 页的 salt + HMAC 校验 32 字节密钥是否正确。
    同时兼容「原始 32 字节主密钥（需 PBKDF2 派生）」与「已派生 enc_key」。
    校验通过返回可用于 AES-256-CBC 解密的 32 字节 enc_key；失败返回 None。
    """
    if len(first_page) < 4096 or first_page[:16] == SQLITE_HEADER or len(raw_key) != 32:
        return None

    page_size = 4096
    salt = first_page[:16]
    kdf_iter, hash_name, reserve, hmac_len = _sqlcipher_params(cipher_version)
    iv_offset = page_size - reserve
    mac_offset = iv_offset + 16
    stored_mac = first_page[mac_offset : mac_offset + hmac_len]
    mac_salt = bytes(b ^ 0x3A for b in salt)

    # 1) 优先按原始 passphrase 执行 PBKDF2 派生
    enc_key = hashlib.pbkdf2_hmac(hash_name, raw_key, salt, kdf_iter, dklen=32)
    mac_key = hashlib.pbkdf2_hmac(hash_name, enc_key, mac_salt, 2, dklen=32)
    calc = hmac.new(mac_key, first_page[16:mac_offset], hash_name)
    calc.update((1).to_bytes(4, "little"))
    if hmac.compare_digest(calc.digest(), stored_mac):
        return enc_key

    # 2) 兼容部分工具提取的是已经过 PBKDF2 派生的 enc_key
    mac_key2 = hashlib.pbkdf2_hmac(hash_name, raw_key, mac_salt, 2, dklen=32)
    calc2 = hmac.new(mac_key2, first_page[16:mac_offset], hash_name)
    calc2.update((1).to_bytes(4, "little"))
    if hmac.compare_digest(calc2.digest(), stored_mac):
        return raw_key

    return None


def verify_key_against_db(db_path: Path, raw_key: bytes, cipher_version: int = 4) -> bool:
    """用目标数据库第 1 页验证 32 字节候选密钥是否匹配。"""
    try:
        with db_path.open("rb") as fp:
            first_page = fp.read(4096)
    except OSError:
        return False
    return verify_page1_hmac(first_page, raw_key, cipher_version=cipher_version) is not None


def _build_aes_cbc_decryptor(enc_key: bytes) -> Optional[Callable[[bytes, bytes], Optional[bytes]]]:
    """
    构造零强制依赖的 AES-256-CBC（无填充）页解密函数，按速度优先选择后端：
    1. pycryptodome (若环境已安装)
    2. macOS 原生 CommonCrypto CCCrypt (ctypes 调用 libSystem.B.dylib，进程内零子进程)
    3. 系统 openssl CLI 兜底
    """
    try:
        try:
            from Crypto.Cipher import AES  # type: ignore
        except ImportError:
            from Cryptodome.Cipher import AES  # type: ignore

        def _dec_pycrypto(ciphertext: bytes, iv: bytes) -> Optional[bytes]:
            return AES.new(enc_key, AES.MODE_CBC, iv).decrypt(ciphertext)

        return _dec_pycrypto
    except ImportError:
        pass

    if platform.system() == "Darwin":
        try:
            libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            cc_crypt = libsystem.CCCrypt
            cc_crypt.argtypes = [
                ctypes.c_uint32,  # op: kCCDecrypt = 1
                ctypes.c_uint32,  # alg: kCCAlgorithmAES = 0
                ctypes.c_uint32,  # options: 0 (CBC, no padding)
                ctypes.c_void_p,  # key
                ctypes.c_size_t,  # keyLength
                ctypes.c_void_p,  # iv
                ctypes.c_void_p,  # dataIn
                ctypes.c_size_t,  # dataInLength
                ctypes.c_void_p,  # dataOut
                ctypes.c_size_t,  # dataOutAvailable
                ctypes.POINTER(ctypes.c_size_t),  # dataOutMoved
            ]
            cc_crypt.restype = ctypes.c_int32
            key_len = len(enc_key)

            def _dec_cccrypt(ciphertext: bytes, iv: bytes) -> Optional[bytes]:
                in_len = len(ciphertext)
                out_buf = ctypes.create_string_buffer(in_len + 16)
                out_moved = ctypes.c_size_t(0)
                ret = cc_crypt(
                    1,
                    0,
                    0,
                    enc_key,
                    key_len,
                    iv,
                    ciphertext,
                    in_len,
                    out_buf,
                    in_len + 16,
                    ctypes.byref(out_moved),
                )
                if ret != 0 or out_moved.value != in_len:
                    return None
                return out_buf.raw[:in_len]

            return _dec_cccrypt
        except Exception:
            pass

    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        key_hex = enc_key.hex()

        def _dec_openssl(ciphertext: bytes, iv: bytes) -> Optional[bytes]:
            proc = subprocess.run(
                [
                    openssl_bin,
                    "enc",
                    "-aes-256-cbc",
                    "-d",
                    "-nopad",
                    "-K",
                    key_hex,
                    "-iv",
                    iv.hex(),
                ],
                input=ciphertext,
                capture_output=True,
                check=False,
            )
            return proc.stdout if proc.returncode == 0 else None

        return _dec_openssl

    return None


def detect_local_wechat_dirs() -> List[Dict[str, object]]:
    """自动扫描当前电脑上可能存在的微信 4.x / 3.x 数据目录和 iPhone 本地备份目录。"""
    home = Path.home()
    system = platform.system()
    candidates: List[Dict[str, object]] = []

    if system == "Darwin":
        # macOS 微信 4.x
        base_4 = home.joinpath(
            "Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents", "xwechat_files"
        )
        if base_4.is_dir():
            for acc in sorted(base_4.iterdir()):
                db_dir = acc / "db_storage"
                if db_dir.is_dir():
                    db_cnt = len(list(db_dir.rglob("*.db")))
                    if db_cnt > 0:
                        candidates.append(
                            {
                                "kind": "wechat4_encrypted",
                                "label": f"macOS 微信 4.x 数据目录（{acc.name}，{db_cnt} 个库）",
                                "path": str(db_dir),
                                "version": "4",
                                "encrypted": True,
                            }
                        )

        # macOS 微信 3.x
        base_3 = home.joinpath(
            "Library",
            "Containers",
            "com.tencent.xinWeChat",
            "Data",
            "Library",
            "Application Support",
            "com.tencent.xinWeChat",
            "2.0b4.0.9",
        )
        if base_3.is_dir():
            for acc in sorted(base_3.iterdir()):
                if acc.is_dir() and len(acc.name) == 32:
                    msg_dir = acc / "Message"
                    if msg_dir.is_dir():
                        db_cnt = len(list(msg_dir.glob("*.db")))
                        candidates.append(
                            {
                                "kind": "wechat3_encrypted",
                                "label": f"macOS 微信 3.x 数据目录（{acc.name[:8]}...，{db_cnt} 个消息库）",
                                "path": str(acc),
                                "version": "3",
                                "encrypted": True,
                            }
                        )

        # macOS Finder iPhone 本地备份
        ios_base = home.joinpath("Library", "Application Support", "MobileSync", "Backup")
        if ios_base.is_dir():
            for dev in sorted(ios_base.iterdir()):
                if (dev / "Manifest.db").is_file():
                    candidates.append(
                        {
                            "kind": "ios_backup",
                            "label": f"iPhone 本地备份（{dev.name[:10]}...，无需解密密钥）",
                            "path": str(dev),
                            "version": "ios",
                            "encrypted": False,
                        }
                    )

    elif system == "Windows":
        docs = home / "Documents"
        # Windows 微信 4.x
        w4 = docs / "xwechat_files"
        if w4.is_dir():
            for acc in sorted(w4.iterdir()):
                db_dir = acc / "db_storage"
                if db_dir.is_dir():
                    db_cnt = len(list(db_dir.rglob("*.db")))
                    if db_cnt > 0:
                        candidates.append(
                            {
                                "kind": "wechat4_encrypted",
                                "label": f"Windows 微信 4.x 数据目录（{acc.name}，{db_cnt} 个库）",
                                "path": str(db_dir),
                                "version": "4",
                                "encrypted": True,
                            }
                        )
        # Windows 微信 3.x
        w3 = docs / "WeChat Files"
        if w3.is_dir():
            for acc in sorted(w3.iterdir()):
                msg_dir = acc / "Msg"
                if msg_dir.is_dir():
                    db_cnt = len(list(msg_dir.rglob("*.db")))
                    candidates.append(
                        {
                            "kind": "wechat3_encrypted",
                            "label": f"Windows 微信 3.x 数据目录（{acc.name}，{db_cnt} 个库）",
                            "path": str(msg_dir),
                            "version": "3",
                            "encrypted": True,
                        }
                    )

    return candidates


def parse_key_input(key_input: str) -> Tuple[Optional[str], Dict[str, str]]:
    """
    解析用户输入的密钥：
    - 支持单个 64 位十六进制密钥（如 `a1b2c3...` 或 `0xa1b2c3...`）
    - 支持 JSON 文本或指向 all_keys.json 的文件路径（映射 `文件名/相对路径 -> hex_key`）
    """
    raw = (key_input or "").strip()
    if not raw:
        raise ValueError("请提供 64 位十六进制密钥或 all_keys.json 路径。")

    # 若是密钥文件路径（all_keys.json / *.key / *.txt）
    p = Path(raw).expanduser()
    if p.is_file() and p.suffix.lower() in (".json", ".key", ".txt"):
        raw = p.read_text(encoding="utf-8").strip()

    # 尝试按 JSON 解析
    if raw.startswith("{"):
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError("密钥 JSON 必须是键值对对象。")
        key_map: Dict[str, str] = {}
        for k, v in obj.items():
            if isinstance(v, str):
                cleaned = _clean_hex_key(v)
                if cleaned:
                    key_map[str(k)] = cleaned
                    key_map[Path(str(k)).name] = cleaned
            elif isinstance(v, dict):
                cand = v.get("enc_key") or v.get("key") or v.get("raw_key") or ""
                cleaned = _clean_hex_key(str(cand))
                if cleaned:
                    key_map[str(k)] = cleaned
                    key_map[Path(str(k)).name] = cleaned
        if not key_map:
            raise ValueError("未在 JSON 中找到有效的 64 位十六进制密钥。")
        return None, key_map

    single = _clean_hex_key(raw)
    if not single:
        raise ValueError("密钥格式无效：应为 64 位十六进制字符串（32 字节）或 JSON 密钥表。")
    return single, {}


def _clean_hex_key(text: str) -> str:
    s = text.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    s = s.replace(" ", "").replace("-", "")
    if len(s) == 64:
        try:
            bytes.fromhex(s)
            return s
        except ValueError:
            return ""
    return ""


def _is_plain_sqlite(path: Path) -> bool:
    try:
        with path.open("rb") as fp:
            return fp.read(16) == SQLITE_HEADER
    except OSError:
        return False


def pick_sample_encrypted_db(source_dir: Path) -> Tuple[Optional[Path], int]:
    """从目标目录挑一个核心加密库用于密钥验证，返回 `(db_path, cipher_version)`。"""
    if source_dir.is_file():
        ver = 4 if "xwechat_files" in str(source_dir).lower() else 3
        return (None, ver) if _is_plain_sqlite(source_dir) else (source_dir, ver)

    preferred = ("contact.db", "MicroMsg.db", "message_0.db", "MSG0.db")
    all_dbs = sorted(source_dir.rglob("*.db"))
    for name in preferred:
        for p in all_dbs:
            if p.name.lower() == name.lower() and not _is_plain_sqlite(p):
                ver = 4 if name in ("contact.db", "message_0.db") else 3
                return p, ver
    for p in all_dbs:
        if not _is_plain_sqlite(p):
            ver = 4 if "xwechat_files" in str(p).lower() else 3
            return p, ver
    return None, 4


def _decrypt_with_openssl_aes_cbc(
    src_db: Path,
    dst_db: Path,
    hex_key: str,
    cipher_version: int = 4,
) -> bool:
    """
    逐页解密 SQLCipher 3 / 4 数据库（优先进程内 AES-256-CBC，兜底系统 openssl）。
    无需安装 pysqlcipher3 或 sqlcipher CLI。
    """
    data = src_db.read_bytes()
    if len(data) < 4096:
        return False
    if data[:16] == SQLITE_HEADER:
        dst_db.parent.mkdir(parents=True, exist_ok=True)
        dst_db.write_bytes(data)
        return True

    page_size = 4096
    raw_key = bytes.fromhex(hex_key)
    enc_key = verify_page1_hmac(data[:page_size], raw_key, cipher_version=cipher_version)
    if enc_key is None:
        return False

    decrypt_block = _build_aes_cbc_decryptor(enc_key)
    if decrypt_block is None:
        return False

    _, _, reserve, _ = _sqlcipher_params(cipher_version)
    iv_offset = page_size - reserve
    out_chunks = bytearray()
    total_pages = len(data) // page_size

    for page_no in range(total_pages):
        page = data[page_no * page_size : (page_no + 1) * page_size]
        iv = page[iv_offset : iv_offset + 16]
        ciphertext = page[16:iv_offset] if page_no == 0 else page[:iv_offset]

        plain = decrypt_block(ciphertext, iv)
        if plain is None:
            return False

        if page_no == 0:
            out_chunks.extend(SQLITE_HEADER)
        out_chunks.extend(plain)
        out_chunks.extend(b"\x00" * reserve)

    dst_db.parent.mkdir(parents=True, exist_ok=True)
    dst_db.write_bytes(bytes(out_chunks))
    return _is_plain_sqlite(dst_db)


def decrypt_wechat_directory(
    source_dir: str,
    output_dir: Path,
    key_input: str,
    cipher_version: str = "auto",
) -> Dict[str, object]:
    """
    批量解密指定目录中的微信数据库文件到 output_dir。
    仅解密与联系人/聊天记录相关的库（contact / message / MSG / MicroMsg / WCDB_Contact），加快速度。
    """
    src_root = Path(source_dir).expanduser().resolve()
    if not src_root.exists():
        raise FileNotFoundError(f"源目录不存在：{src_root}")

    single_key, key_map = parse_key_input(key_input)
    output_dir.mkdir(parents=True, exist_ok=True)

    if src_root.is_file():
        db_files = [src_root]
    else:
        db_files = sorted(
            set(list(src_root.rglob("*.db")) + list(src_root.rglob("*.sqlite")))
        )

    # 优先过滤聊天、联系人及媒体索引相关库（若用户选的是自定义小目录则全部处理）
    target_dbs = [
        f
        for f in db_files
        if any(
            kw in f.name.lower()
            for kw in ("contact", "message", "msg", "micromsg", "session", "chat", "media", "hardlink")
        )
    ] or db_files

    versions = [4, 3] if cipher_version == "auto" else [int(cipher_version)]
    decrypted: List[str] = []
    skipped_plain: List[str] = []
    failed: List[str] = []

    for db in target_dbs:
        rel = db.relative_to(src_root) if src_root.is_dir() else Path(db.name)
        dst = output_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)

        if _is_plain_sqlite(db):
            shutil.copy2(db, dst)
            skipped_plain.append(str(rel))
            continue

        key_for_db = single_key or key_map.get(str(rel)) or key_map.get(db.name)
        if not key_for_db:
            failed.append(f"{rel}（未在密钥表中匹配到对应密钥）")
            continue

        ok = False
        for ver in versions:
            if _decrypt_with_openssl_aes_cbc(db, dst, key_for_db, cipher_version=ver):
                ok = True
                break
        if ok:
            decrypted.append(str(rel))
        else:
            failed.append(f"{rel}（密钥或版本不匹配）")

    if not decrypted and not skipped_plain:
        raise ValueError(
            "没有成功解密任何数据库文件，请检查密钥是否正确（微信 4.x 与 3.x 的加密版本不同）。"
        )

    return {
        "output_dir": str(output_dir),
        "decrypted_count": len(decrypted),
        "plain_count": len(skipped_plain),
        "failed_count": len(failed),
        "decrypted": decrypted,
        "failed": failed[:10],
    }
