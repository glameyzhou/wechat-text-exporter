"""已解密 SQLite（3.x/4.x/标准库）与 iPhone 未加密备份适配器。"""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .contact_resolver import load_all_contacts_from_dbs, mine_names_from_raw_messages
from .http_adapter import BaseAdapter
from .models import ChatMessage, ChatTarget
from .parsers import (
    decompress_wcdb_content,
    extract_media_metadata,
    normalize_timestamp,
    parse_wechat_content,
    split_group_sender_prefix,
)


class DecryptedSQLiteAdapter(BaseAdapter):
    """
    读取已解密的微信 SQLite 数据库目录或单个演示数据库文件。
    支持：标准示例库、微信 4.x（contact.db + message_*.db）、微信 3.x（MSG*.db / Chat_*）。
    """

    source_type = "sqlite"

    def __init__(self, path_str: str):
        self.root = Path(path_str).expanduser().resolve()
        if not self.root.exists():
            raise FileNotFoundError(f"路径不存在：{self.root}")
        self.source_label = f"本地 SQLite ({self.root.name})"
        self.db_files = self._discover_db_files()
        if not self.db_files:
            raise ValueError(f"在 {self.root} 中未找到可读的 .db / .sqlite 数据库文件。")
        self.mode = self._detect_schema_mode()
        self._contact_map: Dict[str, ChatTarget] = {}
        self._load_contacts()

    def _discover_db_files(self) -> List[Path]:
        if self.root.is_file():
            return [self.root] if self._is_valid_sqlite(self.root) else []
        files: List[Path] = []
        for ext in ("*.db", "*.sqlite", "*.sqlite3"):
            files.extend(self.root.rglob(ext))
        return [f for f in sorted(set(files)) if self._is_valid_sqlite(f)]

    @staticmethod
    def _is_valid_sqlite(path: Path) -> bool:
        try:
            with path.open("rb") as fp:
                return fp.read(16) == b"SQLite format 3\x00"
        except OSError:
            return False

    @staticmethod
    def _table_names(conn: sqlite3.Connection) -> List[str]:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        return [r[0] for r in rows]

    def _detect_schema_mode(self) -> str:
        for db in self.db_files:
            try:
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    tables = set(self._table_names(conn))
                    if {"contacts", "messages"}.issubset(tables):
                        return "standard"
                    if "Name2Id" in tables and any(t.startswith("Msg_") for t in tables):
                        return "wechat4"
                    if "MSG" in tables:
                        return "wechat3_win"
                    if any(t.startswith("Chat_") for t in tables):
                        return "wechat3_mac"
            except sqlite3.Error:
                continue
        raise ValueError(
            "找到了 SQLite 文件，但未识别到微信聊天表结构（可能数据库尚未解密，或目录选择有误）。"
        )

    def _load_contacts(self) -> None:
        self._contact_map, self._md5_to_cid, self._has_contact_db = load_all_contacts_from_dbs(
            self.db_files
        )
        if self.mode == "standard":
            self._count_standard_messages()
        elif self.mode == "wechat4":
            self._count_wechat4_messages()
        elif self.mode == "wechat3_win":
            self._count_wechat3_win_messages()
        elif self.mode == "wechat3_mac":
            self._count_wechat3_mac_messages()

    def _count_standard_messages(self) -> None:
        for db in self.db_files:
            with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                if "messages" not in self._table_names(conn):
                    continue
                for cid, cnt, last_ts in conn.execute(
                    "SELECT chat_id, COUNT(*), MAX(timestamp) FROM messages GROUP BY chat_id"
                ):
                    scid = str(cid)
                    if scid not in self._contact_map:
                        self._contact_map[scid] = ChatTarget(
                            chat_id=scid, name=scid, chat_type="group" if "@chatroom" in scid else "person"
                        )
                    self._contact_map[scid].message_count += int(cnt or 0)
                    self._contact_map[scid].last_message_time = max(
                        self._contact_map[scid].last_message_time, normalize_timestamp(last_ts)
                    )

    def _count_wechat4_messages(self) -> None:
        for db in self.db_files:
            try:
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    tables = set(self._table_names(conn))
                    if "Name2Id" not in tables:
                        continue
                    for (uname,) in conn.execute("SELECT user_name FROM Name2Id"):
                        cid = str(uname or "").strip()
                        tname = f"Msg_{hashlib.md5(cid.encode('utf-8')).hexdigest()}"
                        if not cid or tname not in tables:
                            continue
                        row = conn.execute(f'SELECT COUNT(*), MAX(create_time) FROM "{tname}"').fetchone()
                        if cid not in self._contact_map:
                            self._contact_map[cid] = ChatTarget(
                                chat_id=cid,
                                name=cid,
                                chat_type="group" if "@chatroom" in cid else "person",
                            )
                        self._contact_map[cid].message_count += int(row[0] or 0)
                        self._contact_map[cid].last_message_time = max(
                            self._contact_map[cid].last_message_time, normalize_timestamp(row[1] or 0)
                        )
                        if "@chatroom" in cid and self._contact_map[cid].display_name == cid:
                            cols = {r[1].lower(): r[1] for r in conn.execute(f'PRAGMA table_info("{tname}")').fetchall()}
                            c_col = cols.get("message_content") or cols.get("content")
                            if c_col:
                                sys_rows = conn.execute(
                                    f'SELECT "{c_col}" FROM "{tname}" WHERE "{c_col}" LIKE "%修改群名为%" LIMIT 5'
                                ).fetchall()
                                mine_names_from_raw_messages(
                                    cid,
                                    (r[0].decode("utf-8", errors="ignore") if isinstance(r[0], bytes) else str(r[0] or "") for r in sys_rows),
                                    self._contact_map,
                                )
            except sqlite3.Error:
                continue

    def _count_wechat3_win_messages(self) -> None:
        for db in self.db_files:
            try:
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    if "MSG" not in self._table_names(conn):
                        continue
                    for talker, cnt, last_ts in conn.execute(
                        "SELECT StrTalker, COUNT(*), MAX(CreateTime) FROM MSG GROUP BY StrTalker"
                    ):
                        cid = str(talker or "").strip()
                        if not cid:
                            continue
                        if cid not in self._contact_map:
                            self._contact_map[cid] = ChatTarget(
                                chat_id=cid, name=cid, chat_type="group" if "@chatroom" in cid else "person"
                            )
                        self._contact_map[cid].message_count += int(cnt or 0)
                        self._contact_map[cid].last_message_time = max(
                            self._contact_map[cid].last_message_time, normalize_timestamp(last_ts or 0)
                        )
            except sqlite3.Error:
                continue

    def _count_wechat3_mac_messages(self) -> None:
        for db in self.db_files:
            try:
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    for tname in self._table_names(conn):
                        if not tname.startswith("Chat_"):
                            continue
                        cid = self._md5_to_cid.get(tname[5:], tname)
                        cols = {r[1].lower(): r[1] for r in conn.execute(f'PRAGMA table_info("{tname}")').fetchall()}
                        ts_col = cols.get("msgcreatetime") or cols.get("createtime")
                        if not ts_col:
                            continue
                        row = conn.execute(f'SELECT COUNT(*), MAX("{ts_col}") FROM "{tname}"').fetchone()
                        if cid not in self._contact_map:
                            self._contact_map[cid] = ChatTarget(
                                chat_id=cid, name=cid, chat_type="group" if "@chatroom" in cid else "person"
                            )
                        self._contact_map[cid].message_count += int(row[0] or 0)
                        self._contact_map[cid].last_message_time = max(
                            self._contact_map[cid].last_message_time, normalize_timestamp(row[1] or 0)
                        )
                        if "@chatroom" in cid and self._contact_map[cid].display_name == cid:
                            c_col = cols.get("msgcontent") or cols.get("message")
                            if c_col:
                                sys_rows = conn.execute(
                                    f'SELECT "{c_col}" FROM "{tname}" WHERE "{c_col}" LIKE "%修改群名为%" LIMIT 5'
                                ).fetchall()
                                mine_names_from_raw_messages(
                                    cid, (str(r[0] or "") for r in sys_rows), self._contact_map
                                )
            except sqlite3.Error:
                continue

    def _resolve_name(self, wxid: str) -> str:
        return self._contact_map[wxid].display_name if wxid in self._contact_map else wxid

    def list_chats(self) -> List[ChatTarget]:
        items = [c for c in self._contact_map.values() if c.message_count > 0] or list(self._contact_map.values())
        return sorted(items, key=lambda x: (-x.last_message_time, -x.message_count, x.display_name))

    def load_messages(
        self, chat_id: str, start_ts: Optional[int] = None, end_ts: Optional[int] = None
    ) -> List[ChatMessage]:
        if self.mode == "standard":
            return self._load_standard_messages(chat_id, start_ts, end_ts)
        if self.mode == "wechat4":
            return self._load_wechat4_messages(chat_id, start_ts, end_ts)
        if self.mode == "wechat3_win":
            return self._load_wechat3_win_messages(chat_id, start_ts, end_ts)
        return self._load_wechat3_mac_messages(chat_id, start_ts, end_ts)

    def _load_standard_messages(self, chat_id: str, start_ts: Optional[int], end_ts: Optional[int]) -> List[ChatMessage]:
        chat_name = self._resolve_name(chat_id)
        chat_type = "group" if "@chatroom" in chat_id else "person"
        messages: List[ChatMessage] = []
        for db in self.db_files:
            with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                if "messages" not in self._table_names(conn):
                    continue
                sql = "SELECT msg_id, timestamp, sender_id, sender_name, is_self, raw_type, content FROM messages WHERE chat_id = ?"
                params: List[object] = [chat_id]
                if start_ts is not None:
                    sql += " AND timestamp >= ?"
                    params.append(start_ts)
                if end_ts is not None:
                    sql += " AND timestamp <= ?"
                    params.append(end_ts)
                for mid, ts, sid, sname, is_self, rtype, content in conn.execute(sql + " ORDER BY timestamp ASC", params):
                    raw_type = int(rtype or 1)
                    msg_type, clean_text, quote_text = parse_wechat_content(str(content or ""), raw_type)
                    messages.append(
                        ChatMessage(
                            msg_id=str(mid),
                            timestamp=normalize_timestamp(ts),
                            chat_id=chat_id,
                            chat_name=chat_name,
                            chat_type=chat_type,
                            sender_id=str(sid or ""),
                            sender_name=str(sname or ("我" if is_self else self._resolve_name(str(sid or "")))),
                            is_self=bool(is_self),
                            msg_type=msg_type,
                            content=clean_text,
                            quote=quote_text,
                            raw_type=raw_type,
                        )
                    )
        return messages

    def _load_wechat4_messages(self, chat_id: str, start_ts: Optional[int], end_ts: Optional[int]) -> List[ChatMessage]:
        chat_name = self._resolve_name(chat_id)
        chat_type = "group" if "@chatroom" in chat_id else "person"
        tname = f"Msg_{hashlib.md5(chat_id.encode('utf-8')).hexdigest()}"
        messages: List[ChatMessage] = []
        for db in self.db_files:
            try:
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    tables = set(self._table_names(conn))
                    if tname not in tables:
                        continue
                    id2name = (
                        {int(r): str(u) for r, u in conn.execute("SELECT rowid, user_name FROM Name2Id")}
                        if "Name2Id" in tables else {}
                    )
                    cols = {r[1].lower(): r[1] for r in conn.execute(f'PRAGMA table_info("{tname}")').fetchall()}
                    id_col = cols.get("server_id") or cols.get("local_id") or "rowid"
                    local_id_col = cols.get("local_id") or "rowid"
                    ts_col = cols.get("create_time") or "create_time"
                    type_col = cols.get("local_type") or cols.get("type") or "1"
                    content_col = cols.get("message_content") or cols.get("content") or "''"
                    sender_col = cols.get("real_sender_id") or "0"
                    packed_col = cols.get("packed_info_data") or "NULL"
                    sql = (
                        f'SELECT {id_col}, {local_id_col}, {ts_col}, {type_col}, {content_col}, {sender_col}, {packed_col} '
                        f'FROM "{tname}" WHERE 1=1'
                    )
                    params: List[object] = []
                    if start_ts is not None:
                        sql += f" AND {ts_col} >= ?"
                        params.append(start_ts)
                    if end_ts is not None:
                        sql += f" AND {ts_col} <= ?"
                        params.append(end_ts)
                    for mid, lid, ts, rtype, raw_content, r_sender, packed_info in conn.execute(sql, params):
                        raw_text = decompress_wcdb_content(raw_content)
                        raw_type = int(rtype or 1) & 0xFFFFFFFF
                        sender_id = id2name.get(int(r_sender or 0), "")
                        if chat_type == "group":
                            prefix_id, body = split_group_sender_prefix(raw_text)
                            if prefix_id:
                                sender_id, raw_text = prefix_id, body
                        is_self = chat_type == "person" and (not sender_id or sender_id != chat_id)
                        msg_type, clean_text, quote_text = parse_wechat_content(raw_text, raw_type)
                        ts_sec = normalize_timestamp(ts)
                        packed_bytes = bytes(packed_info) if isinstance(packed_info, (bytes, bytearray)) else None
                        media = extract_media_metadata(raw_text, raw_type, packed_bytes)
                        if media is not None:
                            media["chat_id"] = chat_id
                            media["timestamp"] = ts_sec
                            media["svr_id"] = str(mid)
                            media["local_id"] = str(lid)
                        messages.append(
                            ChatMessage(
                                msg_id=str(mid),
                                timestamp=ts_sec,
                                chat_id=chat_id,
                                chat_name=chat_name,
                                chat_type=chat_type,
                                sender_id=sender_id or chat_id,
                                sender_name="我" if is_self else self._resolve_name(sender_id or chat_id),
                                is_self=is_self,
                                msg_type=msg_type,
                                content=clean_text,
                                quote=quote_text,
                                raw_type=raw_type,
                                media=media,
                            )
                        )
            except sqlite3.Error:
                continue
        return messages

    def _load_wechat3_win_messages(self, chat_id: str, start_ts: Optional[int], end_ts: Optional[int]) -> List[ChatMessage]:
        chat_name = self._resolve_name(chat_id)
        chat_type = "group" if "@chatroom" in chat_id else "person"
        messages: List[ChatMessage] = []
        for db in self.db_files:
            try:
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    if "MSG" not in self._table_names(conn):
                        continue
                    sql = "SELECT MsgSvrID, CreateTime, Type, IsSender, StrContent FROM MSG WHERE StrTalker = ?"
                    params: List[object] = [chat_id]
                    if start_ts is not None:
                        sql += " AND CreateTime >= ?"
                        params.append(start_ts)
                    if end_ts is not None:
                        sql += " AND CreateTime <= ?"
                        params.append(end_ts)
                    for mid, ts, rtype, is_sender, raw_content in conn.execute(sql, params):
                        raw_text, is_self = str(raw_content or ""), bool(is_sender)
                        sender_id = "self" if is_self else chat_id
                        if chat_type == "group" and not is_self:
                            prefix_id, body = split_group_sender_prefix(raw_text)
                            if prefix_id:
                                sender_id, raw_text = prefix_id, body
                        raw_type = int(rtype or 1)
                        msg_type, clean_text, quote_text = parse_wechat_content(raw_text, raw_type)
                        ts_sec = normalize_timestamp(ts)
                        media = extract_media_metadata(raw_text, raw_type)
                        if media is not None:
                            media["chat_id"] = chat_id
                            media["timestamp"] = ts_sec
                            media["svr_id"] = str(mid)
                            media["local_id"] = str(mid)
                        messages.append(
                            ChatMessage(
                                msg_id=str(mid),
                                timestamp=ts_sec,
                                chat_id=chat_id,
                                chat_name=chat_name,
                                chat_type=chat_type,
                                sender_id=sender_id,
                                sender_name="我" if is_self else self._resolve_name(sender_id),
                                is_self=is_self,
                                msg_type=msg_type,
                                content=clean_text,
                                quote=quote_text,
                                raw_type=raw_type,
                                media=media,
                            )
                        )
            except sqlite3.Error:
                continue
        return messages

    def _load_wechat3_mac_messages(self, chat_id: str, start_ts: Optional[int], end_ts: Optional[int]) -> List[ChatMessage]:
        chat_name = self._resolve_name(chat_id)
        chat_type = "group" if "@chatroom" in chat_id else "person"
        tname = chat_id if chat_id.startswith("Chat_") else f"Chat_{hashlib.md5(chat_id.encode('utf-8')).hexdigest()}"
        messages: List[ChatMessage] = []
        for db in self.db_files:
            try:
                with sqlite3.connect(f"file:{db}?mode=ro", uri=True) as conn:
                    if tname not in self._table_names(conn):
                        continue
                    cols = {r[1].lower(): r[1] for r in conn.execute(f'PRAGMA table_info("{tname}")').fetchall()}
                    ts_col = cols.get("msgcreatetime") or cols.get("createtime")
                    if not ts_col:
                        continue
                    id_col = cols.get("messvrid") or cols.get("meslocalid")
                    type_col = cols.get("messagetype") or cols.get("type")
                    content_col = cols.get("msgcontent") or cols.get("message")
                    des_col = cols.get("mesdes") or cols.get("des") or cols.get("issender")
                    sel_id = f'"{id_col}"' if id_col else "rowid"
                    sel_type = f'"{type_col}"' if type_col else "1"
                    sel_content = f'"{content_col}"' if content_col else "''"
                    sel_des = f'"{des_col}"' if des_col else "1"
                    is_sender_style = (des_col or "").lower() == "issender"
                    sql = f'SELECT {sel_id}, "{ts_col}", {sel_type}, {sel_content}, {sel_des} FROM "{tname}" WHERE 1=1'
                    params: List[object] = []
                    if start_ts is not None:
                        sql += f' AND "{ts_col}" >= ?'
                        params.append(start_ts)
                    if end_ts is not None:
                        sql += f' AND "{ts_col}" <= ?'
                        params.append(end_ts)
                    for mid, ts, rtype, raw_content, mes_des in conn.execute(sql, params):
                        raw_text = str(raw_content or "")
                        is_self = (str(mes_des) == "1") if is_sender_style else (str(mes_des) == "0")
                        sender_id = "self" if is_self else chat_id
                        if chat_type == "group" and not is_self:
                            prefix_id, body = split_group_sender_prefix(raw_text)
                            if prefix_id:
                                sender_id, raw_text = prefix_id, body
                        raw_type = int(rtype or 1)
                        msg_type, clean_text, quote_text = parse_wechat_content(raw_text, raw_type)
                        ts_sec = normalize_timestamp(ts)
                        media = extract_media_metadata(raw_text, raw_type)
                        if media is not None:
                            media["chat_id"] = chat_id
                            media["timestamp"] = ts_sec
                            media["svr_id"] = str(mid)
                            media["local_id"] = str(mid)
                        messages.append(
                            ChatMessage(
                                msg_id=str(mid),
                                timestamp=ts_sec,
                                chat_id=chat_id,
                                chat_name=chat_name,
                                chat_type=chat_type,
                                sender_id=sender_id,
                                sender_name="我" if is_self else self._resolve_name(sender_id),
                                is_self=is_self,
                                msg_type=msg_type,
                                content=clean_text,
                                quote=quote_text,
                                raw_type=raw_type,
                                media=media,
                            )
                        )
            except sqlite3.Error:
                continue
        return messages


class IOSBackupAdapter(DecryptedSQLiteAdapter):
    """解析未加密的 iPhone 本地备份目录，通过 Manifest.db 定位微信数据库。"""

    source_type = "ios_backup"

    def __init__(self, backup_dir: str):
        self.root = Path(backup_dir).expanduser().resolve()
        manifest = self.root / "Manifest.db"
        if not manifest.exists():
            raise FileNotFoundError(f"未在 {self.root} 中找到 Manifest.db，请确认是未加密的 iPhone 备份目录。")
        self.source_label = f"iPhone 备份 ({self.root.name})"
        self.db_files = self._locate_wechat_dbs(manifest)
        if not self.db_files:
            raise ValueError("在 iPhone 备份中未找到未加密的微信数据库（请确认备份时未勾选加密）。")
        self.mode = "wechat3_mac"
        self._contact_map = {}
        self._load_contacts()

    def _locate_wechat_dbs(self, manifest: Path) -> List[Path]:
        found: List[Path] = []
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
        for (file_id,) in rows:
            fid = str(file_id)
            candidate = self.root / fid[:2] / fid
            if candidate.exists() and self._is_valid_sqlite(candidate):
                found.append(candidate)
        return found
