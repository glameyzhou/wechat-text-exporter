"""零依赖 Python 本地 Web 图形界面服务（基于标准库 http.server）。"""

from __future__ import annotations

import json
import mimetypes
import platform
import shutil
import socket
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .adapters import BaseAdapter, create_adapter, create_demo_database
from .analytics import analyze_messages, render_analysis_markdown
from .data_paths import (
    get_decrypted_cache_dir,
    get_exports_dir,
    migrate_legacy_project_data,
    resolve_runtime_dir,
)
from .decryptor import decrypt_wechat_directory, detect_local_wechat_dirs
from .discovery import discover_sources, is_system_or_official_account
from .key_store import get_saved_key, load_all_saved_keys, save_key_for_dir
from .mac_key_extractor import (
    check_macos_wechat_env,
    extract_macos_wechat_key,
    find_chatlog_keeper_keys,
    read_key_file_hex,
)
from .mac_provider import detect_third_party_providers, find_third_party_key_files
from .media_resolver import MediaError, MediaResolver
from .win_key_extractor import extract_windows_wechat_key
from .exporter import (
    compute_stats,
    filter_and_dedup_messages,
    render_export,
    safe_filename,
    save_export_file,
)
from .models import ExportFilter
from .parsers import classify_file_extension, format_iso, format_timestamp, parse_date_boundary

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    STATIC_DIR = Path(getattr(sys, "_MEIPASS")) / "wx_exporter" / "static"
else:
    STATIC_DIR = Path(__file__).resolve().parent / "static"


class AppState:
    """线程安全的服务运行态。"""

    def __init__(self, project_root: Path):
        self.project_root = project_root
        migrate_legacy_project_data(project_root)
        self.runtime_dir = resolve_runtime_dir(project_root)
        self.exports_dir = get_exports_dir(project_root)
        self.decrypted_dir = get_decrypted_cache_dir(project_root)
        self.demo_db_path = project_root / "demo_data" / "demo_wechat.db"
        self.adapter: Optional[BaseAdapter] = None
        self.media_resolver: Optional[MediaResolver] = None
        self.lock = threading.Lock()


def _attach_adapter(
    state: AppState,
    adapter: BaseAdapter,
    source_dir: str = "",
) -> None:
    """原子更新当前数据源适配器并绑定对应的本地媒体解析器。"""
    acc_root: Optional[Path] = None
    dec_dir: Optional[Path] = None
    ios_dir: Optional[Path] = None

    if source_dir:
        sp = Path(source_dir).expanduser().resolve()
        acc_root = sp.parent if sp.name == "db_storage" else sp

    if adapter.source_type == "ios_backup":
        ios_dir = getattr(adapter, "root", None)
    elif adapter.source_type == "sqlite":
        dec_dir = getattr(adapter, "root", None)

    resolver = MediaResolver(
        project_root=state.project_root,
        decrypted_dir=dec_dir,
        account_root=acc_root,
        ios_backup_dir=ios_dir,
    )
    with state.lock:
        state.adapter = adapter
        state.media_resolver = resolver


def _decrypt_save_and_connect(
    state: AppState,
    source_dir: str,
    key_input: str,
    cipher_version: str = "auto",
    remember_key: bool = True,
) -> Tuple[Dict[str, object], int]:
    """执行本地解密、按需保存密钥，并连接为当前数据源，返回 `(decrypt_result, chat_count)`。"""
    result = decrypt_wechat_directory(
        source_dir=source_dir,
        output_dir=state.decrypted_dir,
        key_input=key_input,
        cipher_version=cipher_version,
    )
    if remember_key:
        save_key_for_dir(state.project_root, source_dir, key_input, cipher_version)
    adapter = create_adapter("sqlite", str(state.decrypted_dir))
    chats = adapter.list_chats()
    _attach_adapter(state, adapter, source_dir=source_dir)
    return result, len(chats)


def make_handler(state: AppState):
    class RequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, payload: Dict[str, object], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(
            self,
            data: bytes,
            content_type: str,
            status: int = HTTPStatus.OK,
            filename: Optional[str] = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            if filename:
                encoded = urllib.parse.quote(filename)
                self.send_header(
                    "Content-Disposition",
                    f"attachment; filename=\"export\"; filename*=UTF-8''{encoded}",
                )
            self.end_headers()
            self.wfile.write(data)

        def _send_file_range(
            self,
            file_path: Path,
            content_type: str,
            filename: Optional[str] = None,
            inline: bool = False,
        ) -> None:
            total = file_path.stat().st_size
            range_hdr = (self.headers.get("Range") or "").strip()
            start, end = 0, total - 1
            status = HTTPStatus.OK

            if range_hdr.startswith("bytes=") and total > 0:
                spec = range_hdr[6:].split(",", 1)[0].strip()
                if "-" in spec:
                    s_part, e_part = spec.split("-", 1)
                    if s_part == "" and e_part.isdigit():
                        # bytes=-N (后缀范围)
                        suffix = int(e_part)
                        start = max(0, total - suffix)
                    elif s_part.isdigit():
                        start = int(s_part)
                        if e_part.isdigit():
                            end = min(int(e_part), total - 1)
                    if start >= total or start > end:
                        self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                        self.send_header("Content-Range", f"bytes */{total}")
                        self.end_headers()
                        return
                    status = HTTPStatus.PARTIAL_CONTENT

            length = max(0, end - start + 1)
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(length))
            if filename:
                encoded = urllib.parse.quote(filename)
                disp = "inline" if inline else "attachment"
                self.send_header(
                    "Content-Disposition",
                    f"{disp}; filename=\"file\"; filename*=UTF-8''{encoded}",
                )
            if status == HTTPStatus.PARTIAL_CONTENT:
                self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
            self.end_headers()

            with file_path.open("rb") as fp:
                fp.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = fp.read(min(65536, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)

        def _read_json_body(self) -> Dict[str, object]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            return json.loads(body) if body.strip() else {}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                html_path = STATIC_DIR / "index.html"
                self._send_bytes(
                    html_path.read_bytes(),
                    "text/html; charset=utf-8",
                )
                return

            if path == "/api/status":
                with state.lock:
                    connected = state.adapter is not None
                    info = {
                        "app": "wechat-text-exporter",
                        "connected": connected,
                        "source_type": state.adapter.source_type if state.adapter else "",
                        "source_label": state.adapter.source_label if state.adapter else "",
                        "exports_dir": str(state.exports_dir),
                        "runtime_dir": str(state.runtime_dir),
                    }
                self._send_json(info)
                return

            if path == "/api/discover":
                try:
                    self._send_json(discover_sources(state.project_root))
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/mac-env":
                try:
                    qs = urllib.parse.parse_qs(parsed.query)
                    source_dir = (qs.get("source_dir", [""])[0]).strip()
                    self._send_json(
                        check_macos_wechat_env(
                            project_root=state.project_root,
                            source_dir=source_dir,
                        )
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/find-key-files":
                try:
                    home = Path.home()
                    search_roots = [
                        state.project_root,
                        home / "Desktop",
                        home / "Downloads",
                        home / "Tools",
                        home / ".chatlog",
                    ]
                    found = []
                    seen = set()
                    for root in search_roots:
                        if not root.is_dir():
                            continue
                        for pattern in ("all_keys.json", "*wechat*key*.json", "keys.json", "*/all_keys.json"):
                            try:
                                for p in root.glob(pattern):
                                    rp = str(p.resolve())
                                    if p.is_file() and rp not in seen:
                                        seen.add(rp)
                                        found.append({"name": p.name, "path": rp})
                            except OSError:
                                continue
                    self._send_json({"items": found[:10], "total": len(found)})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/detect-local":
                try:
                    items = detect_local_wechat_dirs()
                    self._send_json({"items": items, "total": len(items)})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/chats":
                with state.lock:
                    adapter = state.adapter
                if adapter is None:
                    self._send_json({"error": "请先连接数据源"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    qs = urllib.parse.parse_qs(parsed.query)
                    kw = (qs.get("q", [""])[0]).strip().lower()
                    ctype = (qs.get("type", ["all"])[0]).strip().lower()
                    hide_system = (qs.get("hide_system", ["1"])[0]).strip() != "0"
                    chats = adapter.list_chats()
                    filtered = []
                    hidden_system_count = 0
                    for c in chats:
                        if hide_system and is_system_or_official_account(c.chat_id):
                            hidden_system_count += 1
                            continue
                        if ctype in ("group", "person") and c.chat_type != ctype:
                            continue
                        if kw:
                            hay = f"{c.display_name} {c.nickname} {c.remark} {c.chat_id}".lower()
                            if kw not in hay:
                                continue
                        item = c.to_dict()
                        item["last_time_str"] = (
                            format_timestamp(c.last_message_time, "%Y-%m-%d")
                            if c.last_message_time
                            else ""
                        )
                        filtered.append(item)
                    self._send_json(
                        {
                            "items": filtered,
                            "total": len(filtered),
                            "hidden_system_count": hidden_system_count,
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/media/image":
                with state.lock:
                    resolver = state.media_resolver
                if resolver is None:
                    self._send_json({"error": "请先连接数据源", "code": "not_connected"}, HTTPStatus.BAD_REQUEST)
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    data, mime = resolver.resolve_image(
                        chat_id=(qs.get("chat_id", [""])[0]).strip(),
                        timestamp=int((qs.get("ts", ["0"])[0]) or "0"),
                        file_md5=(qs.get("file_md5", [""])[0]).strip(),
                        xml_md5=(qs.get("xml_md5", [""])[0]).strip(),
                        local_id=(qs.get("local_id", [""])[0]).strip(),
                    )
                    self._send_bytes(data, mime)
                except MediaError as exc:
                    status = HTTPStatus.NOT_FOUND if exc.code == "image_not_found" else HTTPStatus.UNPROCESSABLE_ENTITY
                    self._send_json({"error": exc.message, "code": exc.code}, status)
                except Exception as exc:
                    self._send_json({"error": str(exc), "code": "media_error"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/media/voice":
                with state.lock:
                    resolver = state.media_resolver
                if resolver is None:
                    self._send_json({"error": "请先连接数据源", "code": "not_connected"}, HTTPStatus.BAD_REQUEST)
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    data, mime = resolver.resolve_voice(
                        chat_id=(qs.get("chat_id", [""])[0]).strip(),
                        timestamp=int((qs.get("ts", ["0"])[0]) or "0"),
                        svr_id=(qs.get("svr_id", [""])[0]).strip(),
                        local_id=(qs.get("local_id", [""])[0]).strip(),
                    )
                    self._send_bytes(data, mime)
                except MediaError as exc:
                    status = HTTPStatus.NOT_FOUND if exc.code == "voice_not_found" else HTTPStatus.UNPROCESSABLE_ENTITY
                    self._send_json({"error": exc.message, "code": exc.code}, status)
                except Exception as exc:
                    self._send_json({"error": str(exc), "code": "media_error"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/media/video":
                with state.lock:
                    resolver = state.media_resolver
                if resolver is None:
                    self._send_json({"error": "请先连接数据源", "code": "not_connected"}, HTTPStatus.BAD_REQUEST)
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    vpath = resolver.resolve_video_path(
                        chat_id=(qs.get("chat_id", [""])[0]).strip(),
                        timestamp=int((qs.get("ts", ["0"])[0]) or "0"),
                        file_md5=(qs.get("file_md5", [""])[0]).strip(),
                        xml_md5=(qs.get("xml_md5", [""])[0]).strip(),
                        local_id=(qs.get("local_id", [""])[0]).strip(),
                    )
                    mime = "video/quicktime" if vpath.suffix.lower() == ".mov" else "video/mp4"
                    self._send_file_range(vpath, mime)
                except MediaError as exc:
                    self._send_json({"error": exc.message, "code": exc.code}, HTTPStatus.NOT_FOUND)
                except Exception as exc:
                    self._send_json({"error": str(exc), "code": "media_error"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/media/video-thumb":
                with state.lock:
                    resolver = state.media_resolver
                if resolver is None:
                    self._send_json({"error": "请先连接数据源", "code": "not_connected"}, HTTPStatus.BAD_REQUEST)
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    data, mime = resolver.resolve_video_thumb(
                        chat_id=(qs.get("chat_id", [""])[0]).strip(),
                        timestamp=int((qs.get("ts", ["0"])[0]) or "0"),
                        file_md5=(qs.get("file_md5", [""])[0]).strip(),
                        xml_md5=(qs.get("xml_md5", [""])[0]).strip(),
                        local_id=(qs.get("local_id", [""])[0]).strip(),
                    )
                    self._send_bytes(data, mime)
                except MediaError as exc:
                    status = HTTPStatus.NOT_FOUND if exc.code == "thumb_not_found" else HTTPStatus.UNPROCESSABLE_ENTITY
                    self._send_json({"error": exc.message, "code": exc.code}, status)
                except Exception as exc:
                    self._send_json({"error": str(exc), "code": "media_error"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/media/file":
                with state.lock:
                    resolver = state.media_resolver
                if resolver is None:
                    self._send_json({"error": "请先连接数据源", "code": "not_connected"}, HTTPStatus.BAD_REQUEST)
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                try:
                    fpath, dl_name = resolver.resolve_file(
                        chat_id=(qs.get("chat_id", [""])[0]).strip(),
                        timestamp=int((qs.get("ts", ["0"])[0]) or "0"),
                        file_name=(qs.get("file_name", [""])[0]).strip(),
                        file_ext=(qs.get("file_ext", [""])[0]).strip(),
                        file_md5=(qs.get("file_md5", [""])[0]).strip(),
                        file_size=int((qs.get("file_size", ["0"])[0]) or "0"),
                        local_id=(qs.get("local_id", [""])[0]).strip(),
                    )
                    mime, _ = mimetypes.guess_type(dl_name)
                    if not mime:
                        mime = "application/octet-stream"
                    want_preview = (qs.get("preview", ["0"])[0]).strip() == "1"
                    inline = want_preview and mime == "application/pdf"
                    self._send_file_range(fpath, mime, filename=dl_name, inline=inline)
                except MediaError as exc:
                    self._send_json({"error": exc.message, "code": exc.code}, HTTPStatus.NOT_FOUND)
                except Exception as exc:
                    self._send_json({"error": str(exc), "code": "media_error"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json({"error": f"请求 JSON 格式错误：{exc}"}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/disconnect":
                with state.lock:
                    state.adapter = None
                    state.media_resolver = None
                self._send_json({"ok": True})
                return

            if path == "/api/connect-demo":
                try:
                    db_path = create_demo_database(state.demo_db_path)
                    adapter = create_adapter("demo", str(db_path))
                    _attach_adapter(state, adapter)
                    self._send_json(
                        {
                            "ok": True,
                            "source_type": "demo",
                            "source_label": f"内置示例数据（{db_path.name}）",
                            "chat_count": len(adapter.list_chats()),
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/connect":
                source_type = str(body.get("source_type") or "sqlite")
                target = str(body.get("target") or "").strip()
                if not target and source_type != "chatlog":
                    self._send_json({"error": "请填写目录路径或服务地址"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    adapter = create_adapter(source_type, target)
                    chats = adapter.list_chats()
                    _attach_adapter(state, adapter)
                    self._send_json(
                        {
                            "ok": True,
                            "source_type": adapter.source_type,
                            "source_label": adapter.source_label,
                            "chat_count": len(chats),
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/decrypt-and-connect":
                source_dir = str(body.get("source_dir") or "").strip()
                key_input = str(body.get("key_input") or "").strip()
                cipher_version = str(body.get("cipher_version") or "auto").strip()
                remember_key = bool(body.get("remember_key", True))
                if not source_dir or not key_input:
                    self._send_json({"error": "请填写电脑版微信目录和解密密钥"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    result, chat_count = _decrypt_save_and_connect(
                        state, source_dir, key_input, cipher_version, remember_key=remember_key
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "source_type": "sqlite",
                            "source_label": f"本机电脑微信（{result['decrypted_count']} 个库已同步）",
                            "chat_count": chat_count,
                            "decrypt_result": result,
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/sync-saved":
                source_dir = str(body.get("source_dir") or "").strip()
                saved = get_saved_key(state.project_root, source_dir) if source_dir else None
                if not saved:
                    self._send_json({"error": "该目录尚未保存密钥，请先完成首次解锁"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    result, chat_count = _decrypt_save_and_connect(
                        state,
                        source_dir,
                        saved["key_input"],
                        saved.get("cipher_version", "auto"),
                        remember_key=False,
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "source_type": "sqlite",
                            "source_label": "本机电脑微信（已同步最新记录）",
                            "chat_count": chat_count,
                            "decrypt_result": result,
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/auto-unlock":
                self._handle_auto_unlock(body)
                return

            if path == "/api/launch-mac-key-wizard":
                import platform
                import subprocess

                if platform.system() != "Darwin":
                    self._send_json({"error": "该向导仅适用于 macOS"}, HTTPStatus.BAD_REQUEST)
                    return
                source_dir = str(body.get("source_dir") or "").strip()
                cipher_version = str(body.get("cipher_version") or "auto").strip()
                script_path = state.project_root / "scripts" / "mac_get_key.sh"
                if not script_path.is_file():
                    self._send_json({"error": "未找到取密向导脚本"}, HTTPStatus.NOT_FOUND)
                    return
                try:
                    cmd_str = f'bash "{script_path}" "{source_dir}" "{cipher_version}"'
                    escaped = cmd_str.replace("\\", "\\\\").replace('"', '\\"')
                    apple_script = f'tell application "Terminal" to do script "{escaped}"\ntell application "Terminal" to activate'
                    subprocess.Popen(["osascript", "-e", apple_script])
                    self._send_json({"ok": True, "message": "已自动打开 macOS 终端取密向导，按提示完成 1 次授权后回到本页点「一键自动解锁并读取」即可！"})
                except Exception as exc:
                    self._send_json({"error": f"拉起向导失败：{exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)
                return

            if path == "/api/win-auto-connect":
                source_dir = str(body.get("source_dir") or "").strip()
                if not source_dir:
                    self._send_json({"error": "请先选择电脑版微信目录"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    key_info = extract_windows_wechat_key(source_dir)
                    hex_key = str(key_info["hex_key"])
                    cver = str(key_info["cipher_version"])
                    result, chat_count = _decrypt_save_and_connect(
                        state, source_dir, hex_key, cver, remember_key=True
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "source_type": "sqlite",
                            "source_label": f"Windows 电脑微信（自动解锁 {result['decrypted_count']} 个库）",
                            "chat_count": chat_count,
                            "decrypt_result": result,
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/mac-extract-key":
                source_dir = str(body.get("source_dir") or "").strip()
                quit_wechat = bool(body.get("quit_wechat", True))
                if not source_dir:
                    self._send_json({"error": "请先选择电脑版微信目录"}, HTTPStatus.BAD_REQUEST)
                    return
                try:
                    key_info = extract_macos_wechat_key(
                        source_dir=source_dir,
                        project_root=state.project_root,
                        quit_wechat=quit_wechat,
                    )
                    hex_key = str(key_info["hex_key"])
                    cver = str(key_info["cipher_version"])
                    result, chat_count = _decrypt_save_and_connect(
                        state, source_dir, hex_key, cver, remember_key=True
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "method": key_info.get("method", "chatlog_keeper_active"),
                            "source_type": "sqlite",
                            "source_label": f"macOS 电脑微信（安全解锁 {result['decrypted_count']} 个库）",
                            "chat_count": chat_count,
                            "decrypt_result": result,
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/preview":
                self._handle_preview(body)
                return

            if path == "/api/export":
                self._handle_export(body)
                return

            if path == "/api/analyze":
                self._handle_analyze(body, as_report=False)
                return

            if path == "/api/export-report":
                self._handle_analyze(body, as_report=True)
                return

            if path == "/api/media/set-v2-key":
                with state.lock:
                    resolver = state.media_resolver or MediaResolver(state.project_root, state.decrypted_dir)
                key_or_uin = str(body.get("key_or_uin") or "").strip()
                try:
                    res = resolver.save_v2_key_or_uin(key_or_uin)
                    self._send_json(res)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/media/auto-detect-v2-key":
                with state.lock:
                    resolver = state.media_resolver or MediaResolver(state.project_root, state.decrypted_dir)
                aes_k, xor_k = resolver.auto_discover_v2_credentials()
                if aes_k is None:
                    self._send_json(
                        {
                            "ok": False,
                            "error": "未自动匹配到 V2 图片密钥。可在终端查看 ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/app_data/net/kvcomm/ 下 key_<数字UIN>_*.statistic 文件名中的数字 UIN 填入。",
                        },
                        HTTPStatus.BAD_REQUEST,
                    )
                    return
                self._send_json({"ok": True, "xor_key": xor_k})
                return

            if path == "/api/media/sync-media":
                saved_keys = load_all_saved_keys(state.project_root)
                synced = 0
                last_err = ""
                for dir_str, info in saved_keys.items():
                    if dir_str.startswith("__") or not isinstance(info, dict):
                        continue
                    key_inp = str(info.get("key_input") or "")
                    if not key_inp or not Path(dir_str).exists():
                        continue
                    try:
                        res = decrypt_wechat_directory(
                            source_dir=dir_str,
                            output_dir=state.decrypted_dir,
                            key_input=key_inp,
                            cipher_version=str(info.get("cipher_version") or "auto"),
                        )
                        synced += int(res.get("decrypted_count") or 0)
                        adapter = create_adapter("sqlite", str(state.decrypted_dir))
                        _attach_adapter(state, adapter, source_dir=dir_str)
                    except Exception as exc:
                        last_err = str(exc)
                if synced == 0 and last_err:
                    self._send_json({"error": last_err}, HTTPStatus.BAD_REQUEST)
                    return
                if synced == 0 and not any(not k.startswith("__") for k in saved_keys):
                    self._send_json({"error": "尚未保存本机微信解密密钥，请先在首页完成一次「一键安全取密」"}, HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": True, "synced_count": synced})
                return

            self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)

        def _build_filter(self, body: Dict[str, object]) -> ExportFilter:
            chat_id = str(body.get("chat_id") or "").strip()
            if not chat_id:
                raise ValueError("请先在左侧选择一个群聊或联系人")
            start_ts = parse_date_boundary(str(body.get("start_date") or ""), is_end=False)
            end_ts = parse_date_boundary(str(body.get("end_date") or ""), is_end=True)
            return ExportFilter(
                chat_id=chat_id,
                sender_query=str(body.get("sender") or ""),
                start_ts=start_ts,
                end_ts=end_ts,
                keyword=str(body.get("keyword") or ""),
                exclude_system=bool(body.get("exclude_system", True)),
                text_only=bool(body.get("text_only", False)),
                file_only=bool(body.get("file_only", False)),
                file_category=str(body.get("file_category") or "").strip().lower(),
            )

        def _file_media_payload(self, m) -> Optional[Dict[str, object]]:
            if m.media:
                return m.media
            if m.msg_type != "file":
                return None
            fname = (m.content or "").strip()
            if fname.startswith("[文件:") and fname.endswith("]"):
                fname = fname[4:-1].strip()
            if not fname or fname == "[文件]":
                return None
            ext, cat = classify_file_extension("", fname)
            return {
                "kind": "file",
                "chat_id": m.chat_id,
                "timestamp": m.timestamp,
                "local_id": m.msg_id,
                "file_name": fname,
                "file_ext": ext,
                "file_cat": cat,
                "file_size": 0,
                "file_md5": "",
            }

        def _handle_preview(self, body: Dict[str, object]) -> None:
            with state.lock:
                adapter = state.adapter
            if adapter is None:
                self._send_json({"error": "请先连接数据源"}, HTTPStatus.BAD_REQUEST)
                return
            try:
                flt = self._build_filter(body)
                raw_msgs = adapter.load_messages(flt.chat_id, flt.start_ts, flt.end_ts)
                msgs = filter_and_dedup_messages(raw_msgs, flt)
                stats = compute_stats(msgs)
                limit = int(body.get("limit") or 100)
                preview_slice = msgs[-limit:] if len(msgs) > limit else msgs
                preview_items = [
                    {
                        "msg_id": m.msg_id,
                        "time": format_timestamp(m.timestamp, "%Y-%m-%d %H:%M:%S"),
                        "iso": format_iso(m.timestamp),
                        "sender": m.sender_name or m.sender_id,
                        "is_self": m.is_self,
                        "msg_type": m.msg_type,
                        "content": m.content,
                        "quote": m.quote,
                        "media": self._file_media_payload(m),
                    }
                    for m in preview_slice
                ]
                with state.lock:
                    resolver = state.media_resolver
                media_status = {
                    "has_voice_db": resolver.has_voice_databases() if resolver else False,
                    "has_account_root": bool(resolver and resolver.infer_account_root()),
                }
                # 收集所有出现过的发言人，供下拉快速选择
                all_speakers = sorted({m.sender_name for m in raw_msgs if m.sender_name})
                stats_dict = stats.to_dict()
                stats_dict["first_time_str"] = (
                    format_timestamp(stats.first_ts, "%Y-%m-%d") if stats.first_ts else "-"
                )
                stats_dict["last_time_str"] = (
                    format_timestamp(stats.last_ts, "%Y-%m-%d") if stats.last_ts else "-"
                )
                self._send_json(
                    {
                        "chat_name": adapter.get_chat_name(flt.chat_id),
                        "stats": stats_dict,
                        "speakers": all_speakers,
                        "messages": preview_items,
                        "truncated": len(msgs) > limit,
                        "media_status": media_status,
                    }
                )
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

        def _collect_bundled_files(
            self,
            resolver: Optional[MediaResolver],
            msgs,
        ) -> Tuple[List[Tuple[Path, str]], List[str]]:
            found: List[Tuple[Path, str]] = []
            missing: List[str] = []
            used_names: Dict[str, int] = {}
            for m in msgs:
                if m.msg_type != "file":
                    continue
                meta = self._file_media_payload(m) or {}
                fname = str(meta.get("file_name") or "").strip()
                if not fname:
                    continue
                if resolver is None:
                    missing.append(fname)
                    continue
                try:
                    src_path, dl_name = resolver.resolve_file(
                        chat_id=str(meta.get("chat_id") or m.chat_id),
                        timestamp=int(meta.get("timestamp") or m.timestamp or 0),
                        file_name=fname,
                        file_ext=str(meta.get("file_ext") or ""),
                        file_md5=str(meta.get("file_md5") or ""),
                        file_size=int(meta.get("file_size") or 0),
                        local_id=str(meta.get("local_id") or m.msg_id),
                    )
                    safe_base = Path(dl_name).name or "attachment"
                    cnt = used_names.get(safe_base, 0) + 1
                    used_names[safe_base] = cnt
                    arcname = safe_base if cnt == 1 else f"{Path(safe_base).stem}_{cnt}{Path(safe_base).suffix}"
                    found.append((src_path, arcname))
                except MediaError:
                    missing.append(fname)
            return found, missing

        def _build_bundle_manifest(self, found: List[Tuple[Path, str]], missing: List[str]) -> str:
            lines = [
                f"已打包本机文件数量：{len(found)} 个",
                f"未找到本地实体数量：{len(missing)} 个",
                "",
            ]
            if found:
                lines.append("【已打包文件（位于 files/ 目录）】")
                lines.extend(f"- files/{arc}" for _, arc in found)
                lines.append("")
            if missing:
                lines.append("【未找到本地实体的文件（通常因当年未在电脑版微信点击下载接收）】")
                lines.extend(f"- {nm}" for nm in missing)
            return "\n".join(lines) + "\n"

        def _handle_export(self, body: Dict[str, object]) -> None:
            with state.lock:
                adapter = state.adapter
                resolver = state.media_resolver
            if adapter is None:
                self._send_json({"error": "请先连接数据源"}, HTTPStatus.BAD_REQUEST)
                return
            try:
                flt = self._build_filter(body)
                fmt = str(body.get("format") or "txt")
                mode = str(body.get("mode") or "download")  # "download" | "save"
                include_files = bool(body.get("include_files", False))
                raw_msgs = adapter.load_messages(flt.chat_id, flt.start_ts, flt.end_ts)
                msgs = filter_and_dedup_messages(raw_msgs, flt)
                chat_name = adapter.get_chat_name(flt.chat_id)
                content, ext, mime = render_export(msgs, chat_name, fmt, flt)

                parts = [safe_filename(chat_name)]
                if flt.sender_query:
                    parts.append(safe_filename(flt.sender_query))
                if flt.start_ts:
                    parts.append(format_timestamp(flt.start_ts, "%Y%m%d"))
                if flt.end_ts:
                    parts.append(format_timestamp(flt.end_ts, "%Y%m%d"))
                base_name = "_".join(parts)

                if include_files:
                    found_files, missing_files = self._collect_bundled_files(resolver, msgs)
                    manifest_txt = self._build_bundle_manifest(found_files, missing_files)
                    if mode == "save":
                        out_dir_str = str(body.get("output_dir") or "").strip()
                        out_dir = Path(out_dir_str).expanduser() if out_dir_str else state.exports_dir
                        bundle_dir = out_dir / f"{base_name}_含附件"
                        bundle_dir.mkdir(parents=True, exist_ok=True)
                        (bundle_dir / f"{base_name}.{ext}").write_text(content, encoding="utf-8")
                        (bundle_dir / "README_附件清单.txt").write_text(manifest_txt, encoding="utf-8")
                        if found_files:
                            files_sub = bundle_dir / "files"
                            files_sub.mkdir(parents=True, exist_ok=True)
                            for src_path, arcname in found_files:
                                shutil.copy2(src_path, files_sub / arcname)
                        self._send_json(
                            {
                                "ok": True,
                                "saved_path": str(bundle_dir),
                                "count": len(msgs),
                                "bundled_files": len(found_files),
                                "missing_files": len(missing_files),
                            }
                        )
                        return

                    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tf:
                        tmp_zip = Path(tf.name)
                    try:
                        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                            zf.writestr(f"{base_name}.{ext}", content.encode("utf-8"))
                            zf.writestr("README_附件清单.txt", manifest_txt.encode("utf-8"))
                            for src_path, arcname in found_files:
                                zf.write(src_path, arcname=f"files/{arcname}")
                        zip_bytes = tmp_zip.read_bytes()
                    finally:
                        tmp_zip.unlink(missing_ok=True)
                    self._send_bytes(
                        zip_bytes,
                        "application/zip",
                        HTTPStatus.OK,
                        filename=f"{base_name}_含附件.zip",
                    )
                    return

                if mode == "save":
                    out_dir_str = str(body.get("output_dir") or "").strip()
                    out_dir = Path(out_dir_str).expanduser() if out_dir_str else state.exports_dir
                    saved_path = save_export_file(out_dir, chat_name, content, ext, flt)
                    self._send_json(
                        {
                            "ok": True,
                            "saved_path": str(saved_path),
                            "count": len(msgs),
                        }
                    )
                    return

                filename = f"{base_name}.{ext}"
                self._send_bytes(content.encode("utf-8"), mime, HTTPStatus.OK, filename=filename)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

        def _handle_analyze(self, body: Dict[str, object], as_report: bool = False) -> None:
            with state.lock:
                adapter = state.adapter
            if adapter is None:
                self._send_json({"error": "请先连接数据源"}, HTTPStatus.BAD_REQUEST)
                return
            try:
                flt = self._build_filter(body)
                raw_msgs = adapter.load_messages(flt.chat_id, flt.start_ts, flt.end_ts)
                msgs = filter_and_dedup_messages(raw_msgs, flt)
                chat_name = adapter.get_chat_name(flt.chat_id)
                analysis = analyze_messages(msgs, chat_name)
                if as_report:
                    md = render_analysis_markdown(analysis)
                    fname = f"{safe_filename(chat_name)}_分析报告.md"
                    self._send_bytes(
                        md.encode("utf-8"),
                        "text/markdown; charset=utf-8",
                        HTTPStatus.OK,
                        filename=fname,
                    )
                    return
                self._send_json(analysis)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

        def _handle_auto_unlock(self, body: Dict[str, object]) -> None:
            """
            面向小白的跨平台「一键自动解锁」流水线（全程页面内完成，无需手动开终端）：
            1. 优先复用本地已记住的密钥重新同步；
            2. Windows 平台自动只读扫描运行中的微信内存取密并解密；
            3. 检测本机是否已有运行中的 chatlog 服务（端口 5030），有则直接连通；
            4. macOS 优先扫描 chatlog-keeper 已提取密钥与 third_party/ 插件槽位产出；
            5. 检测本机常见目录是否已有 all_keys.json，有则自动解密；
            6. 检测本机或项目 bin/ 目录是否安装了 chatlog，有则直接调用取密；
            7. 若以上均未命中，返回友好的结构化引导状态（不报生硬技术错）。
            """
            import platform
            import re
            import shutil
            import subprocess

            source_dir = str(body.get("source_dir") or "").strip()
            cipher_version = str(body.get("cipher_version") or "auto").strip()
            auto_extract = bool(body.get("auto_extract", True))
            steps_log = []

            def _try_unlock_with_key(key_input: str, method: str, label: str, cver: str = cipher_version, remember: bool = True) -> bool:
                try:
                    res, chat_count = _decrypt_save_and_connect(
                        state, source_dir, key_input, cver, remember_key=remember
                    )
                    self._send_json(
                        {
                            "ok": True,
                            "method": method,
                            "source_label": label.format(count=res["decrypted_count"]),
                            "chat_count": chat_count,
                        }
                    )
                    return True
                except Exception:
                    return False

            # 步骤 1：检查是否已有记住的密钥
            if source_dir:
                saved = get_saved_key(state.project_root, source_dir)
                if saved and _try_unlock_with_key(
                    saved["key_input"],
                    "saved_key",
                    "本机电脑微信（已自动同步 {count} 个库）",
                    cver=saved.get("cipher_version", cipher_version),
                    remember=False,
                ):
                    return
                if saved:
                    steps_log.append("已保存的密钥未能匹配当前目录")

            # 步骤 2：Windows 一键自动内存取密
            if platform.system() == "Windows" and source_dir:
                try:
                    key_info = extract_windows_wechat_key(source_dir)
                    if _try_unlock_with_key(
                        str(key_info["hex_key"]),
                        "windows_auto",
                        "Windows 电脑微信（自动解锁 {count} 个库）",
                        cver=str(key_info["cipher_version"]),
                    ):
                        return
                except Exception as exc:
                    steps_log.append(f"Windows 自动取密未命中：{exc}")

            # 步骤 3：检测本机是否已有运行中的 chatlog 本地服务
            try:
                adapter = create_adapter("chatlog", "127.0.0.1:5030")
                chats = adapter.list_chats()
                with state.lock:
                    state.adapter = adapter
                self._send_json(
                    {
                        "ok": True,
                        "method": "chatlog_running",
                        "source_label": "本机电脑微信（已自动连接 chatlog 服务）",
                        "chat_count": len(chats),
                    }
                )
                return
            except Exception:
                steps_log.append("未检测到运行中的 chatlog 服务")

            # 步骤 3.5：macOS 检查 chatlog-keeper 缓存密钥与 third_party/ 插件产出
            if platform.system() == "Darwin":
                if source_dir:
                    for ck_key in find_chatlog_keeper_keys(source_dir):
                        hex_key = read_key_file_hex(ck_key)
                        if hex_key and _try_unlock_with_key(
                            hex_key,
                            "chatlog_keeper_cache",
                            "本机电脑微信（已复用 chatlog-keeper 缓存密钥并解锁 {count} 个库）",
                            cver="4",
                        ):
                            return

                for prov in detect_third_party_providers(state.project_root):
                    dec_dir = str(prov.get("decrypted_dir") or "")
                    if dec_dir:
                        try:
                            adapter = create_adapter("sqlite", dec_dir)
                            chats = adapter.list_chats()
                            _attach_adapter(state, adapter)
                            self._send_json(
                                {
                                    "ok": True,
                                    "method": f"third_party_{prov['id']}",
                                    "source_label": f"本机电脑微信（通过 third_party/{prov['label']} 读取）",
                                    "chat_count": len(chats),
                                }
                            )
                            return
                        except Exception:
                            pass
                if source_dir:
                    for kf in find_third_party_key_files(state.project_root):
                        if _try_unlock_with_key(
                            str(kf),
                            "third_party_key_file",
                            f"本机电脑微信（已自动识别 third_party/{kf.name} 并解锁）",
                        ):
                            return

            # 步骤 4：自动扫描本机常见目录里的 all_keys.json 并尝试直接解密
            if source_dir:
                home = Path.home()
                for root in (
                    state.project_root,
                    home / "Desktop",
                    home / "Downloads",
                    home / "Tools",
                    home / ".chatlog",
                ):
                    if not root.is_dir():
                        continue
                    for pat in ("all_keys.json", "*wechat*key*.json", "keys.json", "*/all_keys.json"):
                        try:
                            for kf in root.glob(pat):
                                if kf.is_file() and _try_unlock_with_key(
                                    str(kf),
                                    "local_key_file",
                                    f"本机电脑微信（已自动识别 {kf.name} 并解锁）",
                                ):
                                    return
                        except OSError:
                            continue

            # 步骤 5：若本机或项目 bin/ 已安装 chatlog 可执行文件，直接调用取密
            chatlog_bin = shutil.which("chatlog") or (
                str(state.project_root / "bin" / "chatlog")
                if (state.project_root / "bin" / "chatlog").is_file()
                else None
            )
            if chatlog_bin and source_dir:
                try:
                    proc = subprocess.run(
                        [chatlog_bin, "key"],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    m = re.search(
                        r"\b([0-9a-fA-F]{64})\b",
                        (proc.stdout or "") + "\n" + (proc.stderr or ""),
                    )
                    if m and _try_unlock_with_key(
                        m.group(1).lower(),
                        "chatlog_cli",
                        "本机电脑微信（自动提取密钥并解锁 {count} 个库）",
                    ):
                        return
                except Exception:
                    steps_log.append("调用本机 chatlog 未获取到密钥")

            # 步骤 6：若启用主动取密且当前为 macOS，自动执行私有调试副本安全取密
            if auto_extract and platform.system() == "Darwin" and source_dir:
                try:
                    key_info = extract_macos_wechat_key(
                        source_dir=source_dir,
                        project_root=state.project_root,
                        quit_wechat=True,
                    )
                    if _try_unlock_with_key(
                        str(key_info["hex_key"]),
                        str(key_info.get("method") or "chatlog_keeper_active"),
                        "macOS 电脑微信（安全取密并解锁 {count} 个库）",
                        cver=str(key_info.get("cipher_version") or "4"),
                    ):
                        return
                except Exception as exc:
                    steps_log.append(f"macOS 安全取密未完成：{exc}")

            # 未能全自动完成：返回面向小白的清晰说明与免密备选入口
            disc = discover_sources(state.project_root)
            backups = disc.get("backup_sources", [])
            mac_env = (
                check_macos_wechat_env(project_root=state.project_root, source_dir=source_dir)
                if platform.system() == "Darwin"
                else None
            )
            last_mac_err = steps_log[-1] if (platform.system() == "Darwin" and steps_log and "macOS 安全取密" in steps_log[-1]) else ""
            self._send_json(
                {
                    "ok": False,
                    "needs_mac_helper": platform.system() == "Darwin",
                    "mac_env": mac_env,
                    "has_backup_fallback": len(backups) > 0,
                    "backup_fallback": backups[0] if backups else None,
                    "message": (
                        last_mac_err
                        or (
                            "本机尚未提取并保存微信解密密钥。macOS 支持通过「私有调试副本（wechat-chatlog-decrypt-export / chatlog-keeper）」安全取密，不修改官方微信、无需关闭 SIP。"
                            if platform.system() == "Darwin"
                            else "未能自动读取运行中的微信密钥，请确认电脑版微信已完全登录并打开过任意聊天窗口后重试。"
                        )
                    ),
                    "steps_checked": steps_log,
                },
                HTTPStatus.OK,
            )

    return RequestHandler


class _ExclusiveHTTPServer(ThreadingHTTPServer):
    """在 Windows 下禁用端口复用欺骗，避免双进程同端口隐性冲突。"""

    allow_reuse_address = platform.system() != "Windows"

    def server_bind(self) -> None:
        if platform.system() == "Windows" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()


def _browse_host(host: str) -> str:
    return "127.0.0.1" if host in ("0.0.0.0", "::", "") else host


def _probe_existing_instance(host: str, port: int, timeout: float = 0.6) -> bool:
    """探测指定端口是否已运行着本工具实例，避免双击多次重复启动服务。"""
    url = f"http://{_browse_host(host)}:{port}/api/status"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return isinstance(data, dict) and (
                data.get("app") == "wechat-text-exporter"
                or ("connected" in data and "exports_dir" in data)
            )
    except Exception:
        return False


def create_server_with_fallback(
    state: AppState,
    host: str = "127.0.0.1",
    preferred_port: int = 8765,
    max_attempts: int = 20,
    check_existing: bool = True,
) -> Tuple[Optional[ThreadingHTTPServer], int, bool]:
    """绑定本地 Web 服务端口；若已被占用则优先复用已有本工具实例，否则递增端口并兜底系统分配。

    Returns:
        (server_or_none, actual_port, reused_existing)
    """
    handler_cls = make_handler(state)
    if preferred_port <= 0:
        srv = _ExclusiveHTTPServer((host, 0), handler_cls)
        return srv, int(srv.server_address[1]), False

    for offset in range(max_attempts + 1):
        candidate = preferred_port + offset
        if candidate > 65535:
            break
        try:
            srv = _ExclusiveHTTPServer((host, candidate), handler_cls)
            return srv, int(srv.server_address[1]), False
        except OSError:
            if check_existing and _probe_existing_instance(host, candidate):
                return None, candidate, True
            continue

    srv = _ExclusiveHTTPServer((host, 0), handler_cls)
    return srv, int(srv.server_address[1]), False


def run_server(
    project_root: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
) -> None:
    state = AppState(project_root)
    server, actual_port, reused_existing = create_server_with_fallback(
        state=state,
        host=host,
        preferred_port=port,
    )
    url = f"http://{_browse_host(host)}:{actual_port}"

    if reused_existing or server is None:
        print(f"检测到微信聊天记录导出工具已在运行：{url}")
        print("已为你打开现有窗口，当前重复进程将自动退出。")
        if open_browser:
            webbrowser.open(url)
        return

    if port > 0 and actual_port != port:
        print(f"提示：默认端口 {port} 已被占用，已自动切换至空闲端口 {actual_port}。")
    print(f"微信聊天记录导出工具已启动：{url}")
    print("使用期间请保持本窗口开启；按 Ctrl+C 或直接关闭本窗口可随时停止服务。")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")
    finally:
        server.server_close()
