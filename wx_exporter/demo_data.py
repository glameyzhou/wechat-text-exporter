"""演示数据库生成器：零配置体验按人、群、时间筛选与导出。"""

from __future__ import annotations

import datetime as dt
import sqlite3
from pathlib import Path


def create_demo_database(target_path: Path) -> Path:
    """生成一个演示 SQLite 数据库，包含群聊、私聊、引用回复与链接消息。"""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if target_path.exists():
        target_path.unlink()

    with sqlite3.connect(target_path) as conn:
        conn.executescript(
            """
            CREATE TABLE contacts (
                chat_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                chat_type TEXT NOT NULL,
                remark TEXT DEFAULT '',
                nickname TEXT DEFAULT ''
            );
            CREATE TABLE messages (
                msg_id TEXT PRIMARY KEY,
                chat_id TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                sender_id TEXT NOT NULL,
                sender_name TEXT NOT NULL,
                is_self INTEGER NOT NULL DEFAULT 0,
                raw_type INTEGER NOT NULL DEFAULT 1,
                content TEXT NOT NULL
            );
            CREATE INDEX idx_msg_chat_ts ON messages(chat_id, timestamp);
            """
        )

        contacts = [
            ("10001@chatroom", "项目研发讨论群", "group", "项目研发讨论群", "项目研发讨论群"),
            ("10002@chatroom", "运营复盘群", "group", "运营复盘群", "运营复盘群"),
            ("10003@chatroom", "周末活动群", "group", "周末活动群", "周末活动群"),
            ("contact_01", "成员A", "person", "成员A", "成员A"),
            ("contact_02", "成员B", "person", "成员B", "成员B"),
        ]
        conn.executemany(
            "INSERT INTO contacts(chat_id, name, chat_type, remark, nickname) VALUES (?, ?, ?, ?, ?)",
            contacts,
        )

        base_dt = dt.datetime.now().replace(hour=9, minute=30, second=0, microsecond=0) - dt.timedelta(days=25)
        demo_rows = [
            ("10001@chatroom", 0, 0, "contact_01", "成员A", 0, 1, "大家早上好，这周我们把聊天记录导出工具的 V1 需求定一下。"),
            ("10001@chatroom", 0, 4, "self", "我", 1, 1, "收到，核心目标就是按人、按群、按时间导出纯文本，方便后面直接跑数据分析。"),
            ("10001@chatroom", 0, 9, "contact_02", "成员B", 0, 1, "建议同时支持 JSONL 和 TXT 两种格式，JSONL 给脚本和 pandas，TXT 方便直接阅读。"),
            ("10001@chatroom", 0, 15, "contact_01", "成员A", 0, 49,
             "<msg><appmsg><type>57</type><title>赞成，有图形界面的话大家点几下就能导出。</title>"
             "<refermsg><displayname>成员B</displayname><content>建议同时支持 JSONL 和 TXT 两种格式</content></refermsg></appmsg></msg>"),
            ("10001@chatroom", 2, 120, "contact_02", "成员B", 0, 1, "已验证通过，SQLite 只读模式读取大批量记录很快。"),
            ("10001@chatroom", 2, 125, "self", "我", 1, 1, "顺便把群内按发言人筛选加上，方便只导出某一个人的发言。"),
            ("10001@chatroom", 5, 300, "contact_01", "成员A", 0, 3, "[图片]"),
            ("10001@chatroom", 5, 305, "contact_01", "成员A", 0, 49,
             "<msg><appmsg><type>5</type><title>文本数据分析实践指南</title>"
             "<des>如何从群聊记录中提炼高频主题</des></appmsg></msg>"),
            ("10001@chatroom", 10, 60, "contact_02", "成员B", 0, 10000, "成员B 撤回了一条消息"),
            ("10001@chatroom", 10, 62, "contact_02", "成员B", 0, 1, "CSV 导出记得加 UTF-8 BOM，避免 Excel 打开中文乱码。"),
            ("10001@chatroom", 18, 200, "self", "我", 1, 1, "已加上 BOM，并且支持预览消息和发言人统计。"),
            ("10001@chatroom", 24, 40, "contact_01", "成员A", 0, 1, "内测反馈很好，界面很清爽，几秒就能上手。"),
            ("10002@chatroom", 3, 10, "contact_03", "成员C", 0, 1, "这周群里讨论最多的话题是效率工具和自动化流程。"),
            ("10002@chatroom", 3, 18, "self", "我", 1, 1, "我把最近 30 天的群聊导出成 JSONL，跑一遍词频统计看看。"),
            ("10002@chatroom", 8, 90, "contact_03", "成员C", 0, 1, "统计出来的高频问题很准确，已经整理进下周计划了。"),
            ("10002@chatroom", 22, 50, "self", "我", 1, 1, "每周五定期导出一次本周群聊文本做复盘。"),
            ("10003@chatroom", 6, 600, "contact_04", "成员D", 0, 1, "周六下午 3 点体育馆 4 号场地，报名接龙！"),
            ("10003@chatroom", 6, 605, "self", "我", 1, 1, "1. 我 +1"),
            ("contact_01", 1, 45, "contact_01", "成员A", 0, 1, "能不能加一个快捷时间按钮，比如近 7 天、近 30 天？"),
            ("contact_01", 1, 48, "self", "我", 1, 1, "没问题，日期框旁边直接放快捷按钮。"),
            ("contact_02", 4, 210, "contact_02", "成员B", 0, 1, "后续做数据分析建议保留 msg_id 和 timestamp，方便增量去重。"),
            ("contact_02", 4, 216, "self", "我", 1, 1, "同意，JSONL 每行都会带标准 ISO 时间和 msg_id。"),
        ]

        for idx, (cid, day_offset, min_offset, sid, sname, is_self, rtype, content) in enumerate(demo_rows, start=1):
            ts = int((base_dt + dt.timedelta(days=day_offset, minutes=min_offset)).timestamp())
            conn.execute(
                """
                INSERT INTO messages(msg_id, chat_id, timestamp, sender_id, sender_name, is_self, raw_type, content)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (f"demo_{idx:04d}", cid, ts, sid, sname, is_self, rtype, content),
            )
        conn.commit()
    return target_path
