"""微信消息内容清洗、XML 解析与时间格式化工具。"""

from __future__ import annotations

import ctypes
import ctypes.util
import datetime as dt
import html
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_ZSTD_DECOMPRESSOR: Optional[Callable[[bytes], Optional[bytes]]] = None
_ZSTD_INIT_DONE = False


def _init_zstd_decompressor() -> Optional[Callable[[bytes], Optional[bytes]]]:
    global _ZSTD_DECOMPRESSOR, _ZSTD_INIT_DONE
    if _ZSTD_INIT_DONE:
        return _ZSTD_DECOMPRESSOR
    _ZSTD_INIT_DONE = True

    # 1. Python 3.14+ stdlib compression.zstd or third-party zstandard
    try:
        from compression import zstd as std_zstd  # type: ignore

        _ZSTD_DECOMPRESSOR = std_zstd.decompress
        return _ZSTD_DECOMPRESSOR
    except Exception:
        pass
    try:
        import zstandard  # type: ignore

        dctx = zstandard.ZstdDecompressor()
        _ZSTD_DECOMPRESSOR = dctx.decompress
        return _ZSTD_DECOMPRESSOR
    except Exception:
        pass

    # 2. 进程内 ctypes 调用系统 / Homebrew libzstd（零 Python 依赖）
    lib_candidates = [
        "/opt/homebrew/opt/zstd/lib/libzstd.dylib",
        "/usr/local/opt/zstd/lib/libzstd.dylib",
    ]
    found_lib = ctypes.util.find_library("zstd")
    if found_lib:
        lib_candidates.insert(0, found_lib)

    for lib_path in lib_candidates:
        try:
            lib = ctypes.CDLL(lib_path)
            get_size = lib.ZSTD_getFrameContentSize
            get_size.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            get_size.restype = ctypes.c_uint64
            decomp = lib.ZSTD_decompress
            decomp.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
            decomp.restype = ctypes.c_size_t
            is_err = lib.ZSTD_isError
            is_err.argtypes = [ctypes.c_size_t]
            is_err.restype = ctypes.c_uint

            def _dec_ctypes(data: bytes) -> Optional[bytes]:
                sz = get_size(data, len(data))
                buf_sz = sz if 0 < sz <= 16 * 1024 * 1024 else 512 * 1024
                out = ctypes.create_string_buffer(buf_sz)
                n = decomp(out, buf_sz, data, len(data))
                if is_err(n):
                    return None
                return out.raw[:n]

            _ZSTD_DECOMPRESSOR = _dec_ctypes
            return _ZSTD_DECOMPRESSOR
        except Exception:
            continue

    # 3. 兜底 zstd CLI
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        def _dec_cli(data: bytes) -> Optional[bytes]:
            proc = subprocess.run([zstd_bin, "-dc"], input=data, capture_output=True, check=False)
            return proc.stdout if proc.returncode == 0 else None

        _ZSTD_DECOMPRESSOR = _dec_cli
        return _ZSTD_DECOMPRESSOR

    return None


def decompress_wcdb_content(raw_content: object) -> str:
    """解压微信 4.x WCDB zstd 压缩字段并转为 UTF-8 文本。"""
    if raw_content is None:
        return ""
    if isinstance(raw_content, str):
        return raw_content
    if not isinstance(raw_content, (bytes, bytearray)):
        return str(raw_content)
    data = bytes(raw_content)
    if len(data) >= 4 and data[:4] == _ZSTD_MAGIC:
        fn = _init_zstd_decompressor()
        if fn is not None:
            try:
                out = fn(data)
                if out:
                    return out.decode("utf-8", errors="ignore")
            except Exception:
                pass
    return data.decode("utf-8", errors="ignore")


FILE_CATEGORY_EXTS: Dict[str, set] = {
    "word": {"doc", "docx", "wps", "rtf"},
    "pdf": {"pdf"},
    "excel": {"xls", "xlsx", "xlsm", "csv", "et"},
    "ppt": {"ppt", "pptx", "dps"},
    "archive": {"zip", "rar", "7z", "tar", "gz", "tgz"},
    "text": {"txt", "md", "json", "jsonl", "log"},
}


def classify_file_extension(ext: str = "", filename: str = "") -> Tuple[str, str]:
    """根据后缀或文件名返回 `(标准后缀, 文件分类)`，分类取值：word/pdf/excel/ppt/archive/other。"""
    clean_ext = (ext or "").strip().lstrip(".").lower()
    if not clean_ext and filename:
        clean_ext = Path(filename.strip()).suffix.lstrip(".").lower()
    for cat, exts in FILE_CATEGORY_EXTS.items():
        if clean_ext in exts:
            return clean_ext, ("other" if cat == "text" else cat)
    return clean_ext, "other"


def _parse_file_appmsg_meta(
    raw_text: str,
    packed_info_data: Optional[bytes] = None,
) -> Optional[Dict[str, object]]:
    """提取微信文件消息（type 49, appmsg/type=6）的名称、扩展名、大小与 MD5。"""
    text = (raw_text or "").strip()
    if not text:
        return None
    title = ""
    file_ext = ""
    file_size = 0
    file_md5 = ""

    if text.startswith("<"):
        try:
            root = ET.fromstring(text)
            appmsg = root.find("appmsg") if root.tag != "appmsg" else root
            if appmsg is not None and _safe_xml_text(appmsg, "type") == "6":
                title = _safe_xml_text(appmsg, "title")
                file_ext = _safe_xml_text(appmsg, "appattach/fileext")
                totallen = _safe_xml_text(appmsg, "appattach/totallen")
                if totallen.isdigit():
                    file_size = int(totallen)
                file_md5 = (_safe_xml_text(appmsg, "md5") or _safe_xml_text(appmsg, "appattach/md5")).lower()
        except ET.ParseError:
            pass

    if not title and "<type>6</type>" in text:
        m_title = re.search(r"<title>(.*?)</title>", text, flags=re.DOTALL)
        if m_title:
            title = html.unescape(m_title.group(1)).strip()
        m_ext = re.search(r"<fileext>(.*?)</fileext>", text, flags=re.DOTALL)
        if m_ext:
            file_ext = html.unescape(m_ext.group(1)).strip()
        m_len = re.search(r"<totallen>(\d+)</totallen>", text)
        if m_len:
            file_size = int(m_len.group(1))
        m_md5 = re.search(r"<md5>([0-9a-fA-F]{32})</md5>", text)
        if m_md5:
            file_md5 = m_md5.group(1).lower()

    if not title:
        return None

    if not file_md5 and packed_info_data:
        m = re.search(rb"([0-9a-f]{32})", packed_info_data)
        if m:
            file_md5 = m.group(1).decode("ascii")

    clean_ext, file_cat = classify_file_extension(file_ext, title)
    return {
        "kind": "file",
        "file_name": title,
        "file_ext": clean_ext,
        "file_cat": file_cat,
        "file_size": file_size,
        "file_md5": file_md5,
    }


def extract_media_metadata(
    raw_text: str,
    raw_type: int,
    packed_info_data: Optional[bytes] = None,
) -> Optional[Dict[str, object]]:
    """提取图片/语音/视频/文件的结构化媒体索引信息（供网页端按需加载预览、播放与下载）。"""
    base_type = raw_type & 0xFFFFFFFF
    if base_type == 3:
        file_md5 = ""
        if packed_info_data:
            m = re.search(rb"([0-9a-f]{32})", packed_info_data)
            if m:
                file_md5 = m.group(1).decode("ascii")
        xml_md5 = _extract_attr(raw_text, "md5").lower()
        return {
            "kind": "image",
            "file_md5": file_md5,
            "xml_md5": xml_md5,
        }
    if base_type == 34:
        len_ms = _extract_attr(raw_text, "voicelength")
        return {
            "kind": "voice",
            "duration_ms": int(len_ms) if len_ms.isdigit() else 0,
            "voiceformat": _extract_attr(raw_text, "voiceformat"),
        }
    if base_type == 43:
        file_md5 = ""
        if packed_info_data:
            m = re.search(rb"([0-9a-f]{32})", packed_info_data)
            if m:
                file_md5 = m.group(1).decode("ascii")
        xml_md5 = _extract_attr(raw_text, "md5").lower()
        play_len = _extract_attr(raw_text, "playlength")
        return {
            "kind": "video",
            "file_md5": file_md5,
            "xml_md5": xml_md5,
            "duration_sec": int(play_len) if play_len.isdigit() else 0,
        }
    if base_type == 49 or ("<appmsg" in (raw_text or "") and "<type>6</type>" in (raw_text or "")):
        return _parse_file_appmsg_meta(raw_text, packed_info_data)
    return None

# 微信常见消息类型码映射
WECHAT_MSG_TYPE_MAP = {
    1: "text",
    3: "image",
    34: "voice",
    42: "card",
    43: "video",
    47: "emoji",
    48: "location",
    49: "appmsg",  # 引用、链接、文件、小程序、合并转发等
    50: "voip",    # 语音/视频通话
    52: "voip",
    53: "voip",
    10000: "system",
    10002: "system",
}

_GROUP_PREFIX_RE = re.compile(r"^([a-zA-Z0-9_\-@]+):\n(.*)$", re.DOTALL)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_CDATA_RE = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.DOTALL)


def normalize_timestamp(value: object) -> int:
    """将秒级/毫秒级时间戳或 ISO 字符串统一转为秒级整型时间戳。"""
    if value is None or value == "":
        return 0
    if isinstance(value, (int, float)):
        ts = int(value)
        if ts > 10_000_000_000:  # 毫秒级
            ts //= 1000
        return max(ts, 0)
    text = str(value).strip()
    if text.isdigit():
        ts = int(text)
        if ts > 10_000_000_000:
            ts //= 1000
        return max(ts, 0)
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        return int(parsed.timestamp())
    except ValueError:
        return 0


def parse_date_boundary(date_str: str, is_end: bool = False) -> Optional[int]:
    """将 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS 解析为本地时区时间戳。"""
    text = (date_str or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            parsed = dt.datetime.strptime(text, fmt)
            if fmt == "%Y-%m-%d" and is_end:
                parsed = parsed.replace(hour=23, minute=59, second=59)
            return int(parsed.timestamp())
        except ValueError:
            continue
    return None


def format_timestamp(ts: int, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    if not ts:
        return ""
    return dt.datetime.fromtimestamp(ts).strftime(fmt)


def format_iso(ts: int) -> str:
    if not ts:
        return ""
    return dt.datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def split_group_sender_prefix(raw_content: str) -> Tuple[str, str]:
    """拆分微信群消息正文中自带的 `wxid_xxx:\n正文` 前缀。"""
    if not raw_content:
        return "", ""
    m = _GROUP_PREFIX_RE.match(raw_content)
    if m:
        candidate_id = m.group(1)
        # 避免把普通文本里的 "http:\n" 或中文冒号误判
        if not candidate_id.startswith("http") and len(candidate_id) <= 64:
            return candidate_id, m.group(2)
    return "", raw_content


def _safe_xml_text(root: ET.Element, path: str) -> str:
    node = root.find(path)
    if node is not None and node.text:
        return html.unescape(node.text).strip()
    return ""


def _strip_xml_preserving_cdata(xml_text: str) -> str:
    unwrapped = _CDATA_RE.sub(lambda m: m.group(1), xml_text)
    return html.unescape(_HTML_TAG_RE.sub("", unwrapped)).strip()


def _parse_voip_xml(xml_text: str) -> Tuple[str, str, str]:
    """解析微信 3.x/4.x 语音与视频通话（VoIP）XML 消息。"""
    room_type = ""
    status_text = ""
    duration_sec = 0

    sanitized = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text or "")
    # 兼容多个并列根节点（例如 <voipinvitemsg>...<voiplocalinfo>...）
    try:
        wrapped = sanitized if sanitized.startswith("<voipmsg") else f"<root>{sanitized}</root>"
        root = ET.fromstring(wrapped)
        room_type = (
            _safe_xml_text(root, ".//room_type")
            or _safe_xml_text(root, ".//invite_type")
            or _safe_xml_text(root, ".//invitetype")
        )
        status_text = (
            _safe_xml_text(root, ".//VoIPBubbleMsg/msg")
            or _safe_xml_text(root, ".//diaplay_content")
            or _safe_xml_text(root, ".//display_content")
            or _safe_xml_text(root, ".//msg")
        )
        dur_s = _safe_xml_text(root, ".//duration")
        if dur_s.isdigit():
            duration_sec = int(dur_s)
    except ET.ParseError:
        m_rt = re.search(r"<(?:room_type|invite_type|invitetype)>(\d+)</", sanitized)
        if m_rt:
            room_type = m_rt.group(1)
        m_msg = re.search(
            r"<(?:msg|diaplay_content|display_content)>(?:<!\[CDATA\[(.*?)\]\]>|([^<]*))</",
            sanitized,
            re.DOTALL,
        )
        if m_msg:
            status_text = html.unescape((m_msg.group(1) or m_msg.group(2) or "")).strip()

    if room_type == "1":
        call_kind = "语音通话"
    elif room_type == "0":
        call_kind = "视频通话"
    else:
        call_kind = "音视频通话"

    if duration_sec > 0 and "时长" not in status_text:
        mm, ss = divmod(duration_sec, 60)
        dur_str = f"通话时长 {mm:02d}:{ss:02d}"
        status_text = f"{status_text} {dur_str}".strip() if status_text else dur_str

    label = f"[{call_kind} · {status_text}]" if status_text else f"[{call_kind}]"
    return "voip", label, ""


def parse_wechat_content(raw_content: str, raw_type: int = 1) -> Tuple[str, str, str]:
    """
    将原始消息内容清洗为纯文本。

    Returns:
        (msg_type, clean_text, quote_text)
    """
    text = (raw_content or "").strip()
    base_type = raw_type & 0xFFFFFFFF
    mapped = WECHAT_MSG_TYPE_MAP.get(base_type, "other")

    if mapped == "text":
        return "text", html.unescape(text), ""

    if mapped == "image":
        return "image", "[图片]", ""
    if mapped == "voice":
        len_ms = _extract_attr(text, "voicelength")
        if len_ms.isdigit() and int(len_ms) > 0:
            sec = max(1, round(int(len_ms) / 1000))
            return "voice", f'[语音 {sec}"]', ""
        return "voice", "[语音]", ""
    if mapped == "video":
        len_sec = _extract_attr(text, "playlength")
        if len_sec.isdigit() and int(len_sec) > 0:
            return "video", f'[视频 {len_sec}"]', ""
        return "video", "[视频]", ""
    if mapped == "emoji":
        return "emoji", "[表情]", ""
    if mapped == "location":
        label = _extract_attr(text, "label") or _extract_attr(text, "poiname")
        return "other", f"[位置: {label}]" if label else "[位置]", ""
    if mapped == "card":
        nick = _extract_attr(text, "nickname")
        return "other", f"[名片: {nick}]" if nick else "[名片]", ""
    if mapped == "system":
        cleaned = _strip_xml_preserving_cdata(text)
        return "system", cleaned or "[系统消息]", ""

    if mapped == "voip" or "<VoIPBubbleMsg" in text or "<voipmsg" in text or "<voipinvitemsg" in text:
        return _parse_voip_xml(text)

    # 49 类型（appmsg）：引用回复、文章链接、文件、小程序、合并转发等
    if mapped == "appmsg" or (text.startswith("<") and "<appmsg" in text):
        return _parse_appmsg_xml(text)

    if text.startswith("<") and text.endswith(">"):
        cleaned = _strip_xml_preserving_cdata(text)
        return "other", cleaned or f"[{mapped}]", ""

    return mapped if mapped != "other" else "text", html.unescape(text), ""


def _extract_attr(xml_text: str, attr_name: str) -> str:
    m = re.search(rf'{attr_name}="([^"]+)"', xml_text)
    return html.unescape(m.group(1)).strip() if m else ""


def _parse_appmsg_xml(xml_text: str) -> Tuple[str, str, str]:
    try:
        # 微信部分 XML 含未转义控制字符，先清理
        sanitized = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text)
        root = ET.fromstring(sanitized)
    except ET.ParseError:
        title_match = re.search(r"<title>(.*?)</title>", xml_text, re.DOTALL)
        if title_match:
            return "link", f"[链接: {html.unescape(title_match.group(1)).strip()}]", ""
        return "other", "[富媒体消息]", ""

    appmsg = root.find("appmsg") if root.tag != "appmsg" else root
    if appmsg is None:
        return "other", "[富媒体消息]", ""

    app_type = _safe_xml_text(appmsg, "type")
    title = _safe_xml_text(appmsg, "title")
    des = _safe_xml_text(appmsg, "des")
    url = _safe_xml_text(appmsg, "url")

    # 57: 引用回复
    if app_type == "57":
        refer_name = _safe_xml_text(appmsg, "refermsg/displayname")
        refer_content = _safe_xml_text(appmsg, "refermsg/content")
        if refer_content.startswith("<"):
            _, refer_content, _ = parse_wechat_content(refer_content, 49)
        quote = f"{refer_name}: {refer_content}" if refer_name else refer_content
        return "quote", title or "[引用回复]", quote

    # 6: 文件
    if app_type == "6":
        return "file", f"[文件: {title}]" if title else "[文件]", ""

    # 19: 合并转发聊天记录
    if app_type == "19":
        return "link", f"[聊天记录: {title}]" if title else "[合并转发]", ""

    # 5 / 33 / 36: 链接、文章、小程序
    if title:
        parts = [f"[链接: {title}"]
        if des and des != title:
            parts.append(f" - {des[:60]}")
        if url:
            parts.append(f" ({url})")
        parts.append("]")
        return "link", "".join(parts), ""

    return "other", "[富媒体消息]", ""
