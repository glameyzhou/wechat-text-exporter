"""以「电脑版微信 + 手机迁移」为主路径的智能数据源探测与状态机。"""

from __future__ import annotations

import datetime as dt
import platform
import sqlite3
from pathlib import Path
from typing import Dict, List, Tuple

from .data_paths import get_decrypted_cache_dir
from .key_store import load_all_saved_keys
from .mac_key_extractor import check_macos_wechat_env, is_mac_auto_extract_supported
from .mac_provider import detect_third_party_providers, is_mac_provider_needed
from .win_key_extractor import is_windows_auto_extract_supported

SQLITE_HEADER = b"SQLite format 3\x00"

SYSTEM_ACCOUNT_IDS = {
    "weixin",
    "fmessage",
    "medianote",
    "floatbottle",
    "qmessage",
    "qqmail",
    "newsapp",
    "mphelper",
    "tmessage",
    "weibo",
    "qqsync",
    "feedsapp",
    "masssendapp",
    "brandsessionholder",
    "brandservicesessionholder",
    "notifymessage",
    "opencustomerservicemsg",
    "conversationboxservice",
    "message_fold",
}


def is_system_or_official_account(chat_id: str) -> bool:
    """判断是否为公众号、服务号或微信内置系统号。"""
    cid = (chat_id or "").strip().lower()
    if not cid:
        return True
    if cid in SYSTEM_ACCOUNT_IDS:
        return True
    if cid.startswith("gh_") or cid.startswith("fake_") or cid.startswith("chatroom_"):
        return True
    return False


def _is_plain_sqlite(path: Path) -> bool:
    try:
        with path.open("rb") as fp:
            return fp.read(16) == SQLITE_HEADER
    except OSError:
        return False


def _fmt_mtime(path: Path) -> str:
    try:
        ts = path.stat().st_mtime
        return dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except OSError:
        return ""


def _inspect_ios_backup(backup_dir: Path) -> Tuple[str, int, float]:
    manifest = backup_dir / "Manifest.db"
    if not manifest.is_file():
        return "no_wechat", 0, 0.0
    if not _is_plain_sqlite(manifest):
        return "encrypted_backup", 0, 0.0
    try:
        with sqlite3.connect(f"file:{manifest}?mode=ro", uri=True) as conn:
            rows = conn.execute(
                """
                SELECT fileID FROM Files
                WHERE domain LIKE '%tencent.xin%'
                  AND (relativePath LIKE '%/DB/MM.sqlite'
                       OR relativePath LIKE '%/DB/WCDB_Contact.sqlite'
                       OR relativePath LIKE '%/DB/message_%.sqlite')
                """
            ).fetchall()
    except sqlite3.Error:
        return "encrypted_backup", 0, 0.0

    if not rows:
        return "no_wechat", 0, 0.0

    valid_cnt = 0
    total_bytes = 0
    for (fid,) in rows:
        fstr = str(fid)
        cand = backup_dir / fstr[:2] / fstr
        if cand.is_file() and _is_plain_sqlite(cand):
            valid_cnt += 1
            try:
                total_bytes += cand.stat().st_size
            except OSError:
                pass
    if valid_cnt == 0:
        return "encrypted_backup", 0, 0.0
    return "ready", valid_cnt, round(total_bytes / (1024 * 1024), 1)


def discover_sources(project_root: Path) -> Dict[str, object]:
    """
    以「电脑版微信 + 手机迁移到电脑」为主路径扫描本机数据源：
    - desktop_sources: 本机电脑版微信（4.x 优先，自动标记是否已记住密钥或支持 Windows 一键取密）
    - ready_caches: 上次已解密的本地缓存（可直接秒开）
    - backup_sources: iPhone 整机备份（收纳至备选区，避免误导普通人做整机备份）
    - needs_disk_permission: macOS 缺少完全磁盘访问权限提示
    """
    home = Path.home()
    system = platform.system()
    can_win_auto = is_windows_auto_extract_supported()
    can_mac_auto = is_mac_auto_extract_supported()
    saved_keys = load_all_saved_keys(project_root)

    desktop_sources: List[Dict[str, object]] = []
    ready_caches: List[Dict[str, object]] = []
    backup_sources: List[Dict[str, object]] = []
    needs_disk_permission = False

    # 1. 上次已解密缓存（可直接秒开）
    cached_dir = get_decrypted_cache_dir(project_root)
    if cached_dir.is_dir():
        plain_dbs = [
            p
            for p in list(cached_dir.rglob("*.db")) + list(cached_dir.rglob("*.sqlite"))
            if _is_plain_sqlite(p)
        ]
        if plain_dbs:
            ready_caches.append(
                {
                    "source_type": "sqlite",
                    "path": str(cached_dir),
                    "title": "上次同步好的电脑微信记录",
                    "subtitle": f"共 {len(plain_dbs)} 个数据文件 · 同步于 {_fmt_mtime(cached_dir)}",
                    "badge": "秒开",
                }
            )

    def _add_desktop(version: str, account: str, db_dir: Path, db_cnt: int, is_primary: bool = True) -> None:
        norm = str(db_dir.resolve())
        saved = saved_keys.get(norm)
        desktop_sources.append(
            {
                "kind": f"wechat{version}_encrypted",
                "version": version,
                "account": account,
                "path": norm,
                "db_count": db_cnt,
                "is_primary": is_primary,
                "has_saved_key": saved is not None,
                "saved_at": saved.get("updated_at", "") if saved else "",
                "can_auto_extract": can_win_auto or can_mac_auto,
                "title": f"电脑版微信 {version}.x（账号：{account}）",
                "subtitle": f"发现 {db_cnt} 个本地数据文件"
                + (f" · 已记住密钥（{saved.get('updated_at', '')}）" if saved else ""),
            }
        )

    # 2. 扫描本机电脑版微信（主路径：4.x 排在最前，自动过滤 0 库空目录）
    if system == "Darwin":
        base_4 = home.joinpath(
            "Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents", "xwechat_files"
        )
        try:
            if base_4.is_dir():
                for acc in sorted(base_4.iterdir()):
                    db_dir = acc / "db_storage"
                    if db_dir.is_dir():
                        db_cnt = len(list(db_dir.rglob("*.db")))
                        if db_cnt > 0:
                            _add_desktop("4", acc.name, db_dir, db_cnt, is_primary=True)
        except PermissionError:
            needs_disk_permission = True
        except OSError:
            pass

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
        try:
            if base_3.is_dir():
                for acc in sorted(base_3.iterdir()):
                    msg_dir = acc / "Message"
                    if acc.is_dir() and len(acc.name) == 32 and msg_dir.is_dir():
                        db_cnt = len(list(msg_dir.glob("*.db")))
                        if db_cnt > 0:
                            _add_desktop("3", f"{acc.name[:8]}...", acc, db_cnt, is_primary=False)
        except PermissionError:
            needs_disk_permission = True
        except OSError:
            pass

    elif system == "Windows":
        docs = home / "Documents"
        w4 = docs / "xwechat_files"
        if w4.is_dir():
            for acc in sorted(w4.iterdir()):
                db_dir = acc / "db_storage"
                if db_dir.is_dir():
                    db_cnt = len(list(db_dir.rglob("*.db")))
                    if db_cnt > 0:
                        _add_desktop("4", acc.name, db_dir, db_cnt, is_primary=True)
        w3 = docs / "WeChat Files"
        if w3.is_dir():
            for acc in sorted(w3.iterdir()):
                msg_dir = acc / "Msg"
                if msg_dir.is_dir():
                    db_cnt = len(list(msg_dir.rglob("*.db")))
                    if db_cnt > 0:
                        _add_desktop("3", acc.name, msg_dir, db_cnt, is_primary=True)

    # 3. 备选：iPhone 本地备份（仅收纳在备选区，不作为主推）
    ios_roots: List[Path] = []
    if system == "Darwin":
        ios_roots.append(home.joinpath("Library", "Application Support", "MobileSync", "Backup"))
    elif system == "Windows":
        ios_roots.append(home.joinpath("AppData", "Roaming", "Apple Computer", "MobileSync", "Backup"))
        ios_roots.append(home.joinpath("Apple", "MobileSync", "Backup"))

    for ios_base in ios_roots:
        try:
            if not ios_base.is_dir():
                continue
            entries = sorted(ios_base.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
        except PermissionError:
            needs_disk_permission = True
            continue
        except OSError:
            continue

        for dev in entries:
            if not dev.is_dir():
                continue
            status, _db_cnt, size_mb = _inspect_ios_backup(dev)
            if status == "ready":
                backup_time = _fmt_mtime(dev / "Manifest.db") or _fmt_mtime(dev)
                backup_sources.append(
                    {
                        "source_type": "ios_backup",
                        "path": str(dev),
                        "title": f"已有 iPhone 整机备份（{backup_time}）",
                        "subtitle": f"微信记录约 {size_mb} MB · 免密钥直读",
                    }
                )

    any_needs_mac_provider = any(
        is_mac_provider_needed(bool(d.get("has_saved_key"))) for d in desktop_sources
    )
    mac_providers = detect_third_party_providers(project_root) if any_needs_mac_provider else []
    mac_env = (
        check_macos_wechat_env(project_root=project_root)
        if is_mac_auto_extract_supported() and any_needs_mac_provider
        else None
    )

    return {
        "platform": system,
        "can_win_auto": can_win_auto,
        "can_mac_auto": is_mac_auto_extract_supported(),
        "mac_env": mac_env,
        "desktop_sources": desktop_sources,
        "ready_caches": ready_caches,
        "backup_sources": backup_sources,
        "mac_providers": mac_providers,
        "needs_disk_permission": needs_disk_permission,
        # 兼容旧键名
        "ready_sources": ready_caches + backup_sources,
        "advanced_sources": desktop_sources,
    }
