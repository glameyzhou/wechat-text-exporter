"""适配器统一导出入口与工厂方法。"""

from __future__ import annotations

from .demo_data import create_demo_database  # noqa: F401
from .http_adapter import BaseAdapter, ChatlogHTTPAdapter
from .sqlite_adapter import DecryptedSQLiteAdapter, IOSBackupAdapter


def create_adapter(source_type: str, target: str) -> BaseAdapter:
    """根据数据源类型创建对应适配器。"""
    st = (source_type or "").strip().lower()
    if st == "chatlog":
        return ChatlogHTTPAdapter(target)
    if st == "ios_backup":
        return IOSBackupAdapter(target)
    if st in ("sqlite", "demo"):
        return DecryptedSQLiteAdapter(target)
    raise ValueError(f"不支持的数据源类型：{source_type}")
