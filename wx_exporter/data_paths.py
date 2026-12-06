"""运行时敏感数据目录解析：将解密缓存、密钥库与本地导出存放在项目仓库之外。"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Optional

PACKAGE_PROJECT_ROOT = Path(__file__).resolve().parent.parent
APP_DIR_NAME = "WeChatTextExporter"
KEY_STORE_FILENAME = ".wx_exporter_keys.json"


def default_user_data_dir() -> Path:
    """返回当前操作系统标准的用户应用数据目录。"""
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / APP_DIR_NAME
        return Path.home() / "AppData" / "Roaming" / APP_DIR_NAME
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data).expanduser() / APP_DIR_NAME
    return Path.home() / ".local" / "share" / APP_DIR_NAME


def resolve_runtime_dir(project_root: Optional[Path] = None) -> Path:
    """解析运行时数据目录。

    优先级：
    1. 环境变量 WX_EXPORTER_DATA_DIR
    2. 显式传入的独立测试/临时目录（不等于包所在工程目录 PACKAGE_PROJECT_ROOT）
    3. 系统用户应用数据目录（与源码工程彻底隔离）
    """
    env_dir = os.environ.get("WX_EXPORTER_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    if project_root is not None:
        resolved = Path(project_root).expanduser().resolve()
        if resolved != PACKAGE_PROJECT_ROOT:
            return resolved
    return default_user_data_dir()


def get_decrypted_cache_dir(project_root: Optional[Path] = None) -> Path:
    return resolve_runtime_dir(project_root) / "decrypted_cache"


def get_exports_dir(project_root: Optional[Path] = None) -> Path:
    return resolve_runtime_dir(project_root) / "exports"


def get_key_store_path(project_root: Optional[Path] = None) -> Path:
    return resolve_runtime_dir(project_root) / KEY_STORE_FILENAME


def _merge_tree(src: Path, dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    for item in src.iterdir():
        target = dst / item.name
        if item.is_dir():
            if not target.exists():
                shutil.move(str(item), str(target))
            else:
                _merge_tree(item, target)
        else:
            if not target.exists():
                shutil.move(str(item), str(target))
    try:
        if not any(src.iterdir()):
            src.rmdir()
    except OSError:
        pass


def migrate_legacy_project_data(project_root: Optional[Path] = None) -> bool:
    """若工程目录下仍遗留旧的 decrypted_cache / .wx_exporter_keys.json / exports，自动迁移到外部数据目录。"""
    legacy_root = Path(project_root).expanduser().resolve() if project_root is not None else PACKAGE_PROJECT_ROOT
    target_root = resolve_runtime_dir(legacy_root)
    if target_root == legacy_root:
        return False

    moved = False
    target_root.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target_root, 0o700)
    except OSError:
        pass

    legacy_keys = legacy_root / KEY_STORE_FILENAME
    target_keys = target_root / KEY_STORE_FILENAME
    if legacy_keys.is_file():
        if not target_keys.exists():
            shutil.move(str(legacy_keys), str(target_keys))
            moved = True
        try:
            os.chmod(target_keys, 0o600)
        except OSError:
            pass

    for dirname in ("decrypted_cache", "exports"):
        legacy_dir = legacy_root / dirname
        target_dir = target_root / dirname
        if legacy_dir.is_dir():
            if not target_dir.exists():
                shutil.move(str(legacy_dir), str(target_dir))
                moved = True
            else:
                _merge_tree(legacy_dir, target_dir)
                moved = True

    return moved
