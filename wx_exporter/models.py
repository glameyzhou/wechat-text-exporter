"""核心数据模型定义。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class ChatTarget:
    """聊天对象（群聊或私聊联系人）。"""

    chat_id: str
    name: str
    chat_type: str  # "group" | "person"
    remark: str = ""
    nickname: str = ""
    message_count: int = 0
    last_message_time: int = 0  # Unix timestamp (seconds)

    @property
    def display_name(self) -> str:
        return self.remark or self.name or self.nickname or self.chat_id

    def to_dict(self) -> Dict[str, object]:
        return {
            "chat_id": self.chat_id,
            "name": self.display_name,
            "chat_type": self.chat_type,
            "remark": self.remark,
            "nickname": self.nickname,
            "message_count": self.message_count,
            "last_message_time": self.last_message_time,
        }


@dataclass
class ChatMessage:
    """标准化后的单条聊天消息。"""

    msg_id: str
    timestamp: int  # Unix timestamp (seconds)
    chat_id: str
    chat_name: str
    chat_type: str  # "group" | "person"
    sender_id: str
    sender_name: str
    is_self: bool
    msg_type: str  # "text" | "quote" | "image" | "voice" | "video" | "link" | "file" | "emoji" | "system" | "other"
    content: str
    quote: str = ""
    raw_type: int = 1
    media: Optional[Dict[str, object]] = None

    def to_dict(self, iso_time: str = "") -> Dict[str, object]:
        data: Dict[str, object] = {
            "msg_id": self.msg_id,
            "ts": iso_time or str(self.timestamp),
            "timestamp": self.timestamp,
            "chat_id": self.chat_id,
            "chat_name": self.chat_name,
            "chat_type": self.chat_type,
            "sender_id": self.sender_id,
            "sender_name": self.sender_name,
            "is_self": self.is_self,
            "msg_type": self.msg_type,
            "content": self.content,
        }
        if self.quote:
            data["quote"] = self.quote
        return data


@dataclass
class ExportFilter:
    """导出与预览筛选条件。"""

    chat_id: str
    sender_query: str = ""  # 在群聊中按发言人筛选（支持模糊匹配名称或ID）
    start_ts: Optional[int] = None  # 含
    end_ts: Optional[int] = None  # 含
    keyword: str = ""
    exclude_system: bool = True
    text_only: bool = False  # 仅保留纯文字和引用回复，剔除 [图片]/[语音] 等占位
    file_only: bool = False  # 仅保留文件消息
    file_category: str = ""  # 文件分类："" | word | pdf | excel | ppt | archive | other


@dataclass
class ExportStats:
    """导出记录的快速统计摘要（便于预览与后续分析参考）。"""

    total_messages: int = 0
    first_ts: Optional[int] = None
    last_ts: Optional[int] = None
    active_days: int = 0
    top_speakers: List[Dict[str, object]] = field(default_factory=list)
    type_counts: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {
            "total_messages": self.total_messages,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "active_days": self.active_days,
            "top_speakers": self.top_speakers,
            "type_counts": self.type_counts,
        }
