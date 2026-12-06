"""本地密钥安全缓存：首次解密成功后记住密钥，后续手机迁移新记录可一键重新同步。"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Dict, Optional

from .data_paths import KEY_STORE_FILENAME, get_key_store_path


def _store_path(project_root: Path) -> Path:
    return get_key_store_path(project_root)


def _normalize_dir(source_dir: str) -> str:
    return str(Path(source_dir).expanduser().resolve())


def load_all_saved_keys(project_root: Path) -> Dict[str, Dict[str, str]]:
    path = _store_path(project_root)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def get_saved_key(project_root: Path, source_dir: str) -> Optional[Dict[str, str]]:
    all_keys = load_all_saved_keys(project_root)
    return all_keys.get(_normalize_dir(source_dir))


def save_key_for_dir(
    project_root: Path,
    source_dir: str,
    key_input: str,
    cipher_version: str = "auto",
) -> None:
    all_keys = load_all_saved_keys(project_root)
    norm_dir = _normalize_dir(source_dir)
    all_keys[norm_dir] = {
        "key_input": key_input.strip(),
        "cipher_version": cipher_version or "auto",
        "updated_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    path = _store_path(project_root)
    path.write_text(json.dumps(all_keys, ensure_ascii=False, indent=2), encoding="utf-8")
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def delete_saved_key(project_root: Path, source_dir: str) -> None:
    all_keys = load_all_saved_keys(project_root)
    norm_dir = _normalize_dir(source_dir)
    if norm_dir in all_keys:
        del all_keys[norm_dir]
        _store_path(project_root).write_text(
            json.dumps(all_keys, ensure_ascii=False, indent=2), encoding="utf-8"
        )
