"""基础适配器抽象与 chatlog 本地 HTTP 服务适配器。"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from typing import Dict, List, Optional

from .models import ChatMessage, ChatTarget
from .parsers import format_timestamp, normalize_timestamp, parse_wechat_content

DEFAULT_CHATLOG_HOST = "127.0.0.1"
DEFAULT_CHATLOG_PORT = 5030


def _normalize_base_url(address: str) -> str:
    raw = (address or "").strip()
    if not raw:
        return f"http://{DEFAULT_CHATLOG_HOST}:{DEFAULT_CHATLOG_PORT}"
    if "://" not in raw:
        return f"http://{raw}"
    return raw.rstrip("/")


class BaseAdapter(ABC):
    """数据源适配器基类。"""

    source_type: str = "base"
    source_label: str = ""

    @abstractmethod
    def list_chats(self) -> List[ChatTarget]:
        """返回所有群聊和联系人会话列表。"""

    @abstractmethod
    def load_messages(
        self,
        chat_id: str,
        start_ts: Optional[int] = None,
        end_ts: Optional[int] = None,
    ) -> List[ChatMessage]:
        """读取指定会话的标准化消息列表。"""

    def get_chat_name(self, chat_id: str) -> str:
        for item in self.list_chats():
            if item.chat_id == chat_id:
                return item.display_name
        return chat_id


class ChatlogHTTPAdapter(BaseAdapter):
    """对接开源 chatlog 工具的本地 HTTP API（默认本机 5030 端口）。"""

    source_type = "chatlog"

    def __init__(self, address: str = "", timeout: int = 15):
        self.base_url = _normalize_base_url(address)
        self.source_label = f"chatlog 服务 ({self.base_url})"
        self.timeout = timeout
        self._chats_cache: Optional[List[ChatTarget]] = None
        self._contact_names: Dict[str, str] = {}
        self._verify_connection()

    def _get_json(self, path: str, params: Optional[Dict[str, str]] = None) -> object:
        url = f"{self.base_url}{path}"
        if params:
            query = urllib.parse.urlencode({k: v for k, v in params.items() if v})
            if query:
                url = f"{url}?{query}"
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)

    def _verify_connection(self) -> None:
        try:
            self._get_json("/api/v1/session", {"format": "json"})
        except Exception as exc:
            raise ConnectionError(
                f"无法连接到 chatlog 服务（{self.base_url}）。请确认已运行 `chatlog server`。错误：{exc}"
            ) from exc

    def list_chats(self) -> List[ChatTarget]:
        if self._chats_cache is not None:
            return self._chats_cache

        targets: Dict[str, ChatTarget] = {}
        for endpoint, ctype in (
            ("/api/v1/chatroom", "group"),
            ("/api/v1/contact", "person"),
            ("/api/v1/session", "auto"),
        ):
            try:
                data = self._get_json(endpoint, {"format": "json"})
            except Exception:
                continue
            items = data.get("items", data) if isinstance(data, dict) else data
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                cid = str(
                    item.get("userName")
                    or item.get("username")
                    or item.get("name")
                    or item.get("id")
                    or ""
                ).strip()
                if not cid:
                    continue
                remark = str(item.get("remark") or "").strip()
                nick = str(item.get("nickName") or item.get("nickname") or "").strip()
                display = remark or nick or str(item.get("name") or cid).strip()
                inferred_type = (
                    "group" if "@chatroom" in cid else ("person" if ctype == "auto" else ctype)
                )
                self._contact_names[cid] = display
                last_ts = normalize_timestamp(item.get("nTime") or item.get("time") or 0)
                if cid not in targets:
                    targets[cid] = ChatTarget(
                        chat_id=cid,
                        name=display,
                        chat_type=inferred_type,
                        remark=remark,
                        nickname=nick,
                        last_message_time=last_ts,
                    )
                elif last_ts > targets[cid].last_message_time:
                    targets[cid].last_message_time = last_ts

        self._chats_cache = sorted(
            targets.values(),
            key=lambda x: (-x.last_message_time, x.display_name),
        )
        return self._chats_cache

    def load_messages(
        self,
        chat_id: str,
        start_ts: Optional[int] = None,
        end_ts: Optional[int] = None,
    ) -> List[ChatMessage]:
        chat_name = self.get_chat_name(chat_id)
        chat_type = "group" if "@chatroom" in chat_id else "person"

        time_param = ""
        if start_ts and end_ts:
            time_param = f"{format_timestamp(start_ts, '%Y-%m-%d')}~{format_timestamp(end_ts, '%Y-%m-%d')}"
        elif start_ts:
            time_param = f"{format_timestamp(start_ts, '%Y-%m-%d')}~2099-12-31"
        elif end_ts:
            time_param = f"2010-01-01~{format_timestamp(end_ts, '%Y-%m-%d')}"

        params = {"talker": chat_id, "format": "json", "limit": "100000"}
        if time_param:
            params["time"] = time_param

        data = self._get_json("/api/v1/chatlog", params)
        rows = data.get("items", data) if isinstance(data, dict) else data
        if not isinstance(rows, list):
            return []

        messages: List[ChatMessage] = []
        for idx, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            ts = normalize_timestamp(row.get("time") or row.get("createTime") or 0)
            raw_type = int(row.get("type") or 1)
            raw_content = str(row.get("content") or "")
            is_self = bool(row.get("isSelf") or row.get("isSender"))
            sender_id = str(row.get("sender") or ("self" if is_self else chat_id))
            sender_name = str(
                row.get("senderName")
                or ("我" if is_self else self._contact_names.get(sender_id, sender_id))
            )
            msg_type, clean_text, quote_text = parse_wechat_content(raw_content, raw_type)
            messages.append(
                ChatMessage(
                    msg_id=str(row.get("seq") or row.get("id") or f"cl_{ts}_{idx}"),
                    timestamp=ts,
                    chat_id=chat_id,
                    chat_name=chat_name,
                    chat_type=chat_type,
                    sender_id=sender_id,
                    sender_name=sender_name,
                    is_self=is_self,
                    msg_type=msg_type,
                    content=clean_text,
                    quote=quote_text,
                    raw_type=raw_type,
                )
            )
        return messages
