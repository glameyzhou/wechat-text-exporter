"""筛选、统计与多格式纯文本导出引擎。"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

from .models import ChatMessage, ExportFilter, ExportStats
from .parsers import classify_file_extension, format_iso, format_timestamp


def _message_file_category(msg: ChatMessage) -> str:
    if msg.media and msg.media.get("file_cat"):
        return str(msg.media["file_cat"])
    name = msg.content.strip()
    if name.startswith("[文件:") and name.endswith("]"):
        name = name[4:-1].strip()
    _, cat = classify_file_extension("", name)
    return cat


def filter_and_dedup_messages(
    messages: Iterable[ChatMessage],
    flt: ExportFilter,
) -> List[ChatMessage]:
    """按时间、发言人、关键词、消息类型与文件类别过滤并去重，按时间升序排列。"""
    sender_kw = flt.sender_query.strip().lower()
    text_kw = flt.keyword.strip().lower()
    file_cat_req = (flt.file_category or "").strip().lower()
    want_file_only = bool(flt.file_only or file_cat_req)

    seen_keys = set()
    result: List[ChatMessage] = []

    for msg in messages:
        if flt.start_ts is not None and msg.timestamp < flt.start_ts:
            continue
        if flt.end_ts is not None and msg.timestamp > flt.end_ts:
            continue
        if flt.exclude_system and msg.msg_type == "system":
            continue
        if flt.text_only and msg.msg_type not in ("text", "quote"):
            continue
        if want_file_only:
            if msg.msg_type != "file":
                continue
            if file_cat_req and _message_file_category(msg) != file_cat_req:
                continue
        if sender_kw:
            haystack = f"{msg.sender_name} {msg.sender_id}".lower()
            if sender_kw not in haystack:
                continue
        if text_kw:
            haystack = f"{msg.content} {msg.quote}".lower()
            if text_kw not in haystack:
                continue

        valid_id = msg.msg_id and msg.msg_id not in ("0", "None")
        dedup_key = (
            f"id:{msg.msg_id}"
            if valid_id
            else f"fp:{msg.timestamp}|{msg.sender_id}|{msg.msg_type}|{msg.content[:80]}"
        )
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        result.append(msg)

    result.sort(key=lambda m: (m.timestamp, m.msg_id))
    return result


def compute_stats(messages: List[ChatMessage]) -> ExportStats:
    """计算导出数据的快速概览统计。"""
    if not messages:
        return ExportStats()

    speaker_counter: Counter[str] = Counter()
    type_counter: Counter[str] = Counter()
    days = set()

    for m in messages:
        speaker_counter[m.sender_name or m.sender_id or "未知"] += 1
        type_counter[m.msg_type] += 1
        if m.timestamp:
            days.add(format_timestamp(m.timestamp, "%Y-%m-%d"))

    total = len(messages)
    top_speakers = [
        {
            "name": name,
            "count": count,
            "ratio": round(count * 100.0 / total, 1),
        }
        for name, count in speaker_counter.most_common(10)
    ]

    return ExportStats(
        total_messages=total,
        first_ts=messages[0].timestamp,
        last_ts=messages[-1].timestamp,
        active_days=len(days),
        top_speakers=top_speakers,
        type_counts=dict(type_counter),
    )


def render_export(
    messages: List[ChatMessage],
    chat_name: str,
    fmt: str,
    flt: ExportFilter,
) -> Tuple[str, str, str]:
    """
    将消息列表渲染为指定纯文本格式。

    Returns:
        (content_str, file_ext, mime_type)
    """
    fmt_lower = fmt.lower().strip()
    if fmt_lower == "jsonl":
        return _render_jsonl(messages), "jsonl", "application/x-ndjson; charset=utf-8"
    if fmt_lower in ("md", "markdown"):
        return _render_markdown(messages, chat_name, flt), "md", "text/markdown; charset=utf-8"
    if fmt_lower == "csv":
        return _render_csv(messages), "csv", "text/csv; charset=utf-8"
    return _render_txt(messages, chat_name, flt), "txt", "text/plain; charset=utf-8"


def _render_txt(messages: List[ChatMessage], chat_name: str, flt: ExportFilter) -> str:
    lines: List[str] = [
        f"微信聊天记录导出：{chat_name}",
        f"消息总数：{len(messages)}",
    ]
    if flt.start_ts or flt.end_ts:
        start_s = format_timestamp(flt.start_ts, "%Y-%m-%d") if flt.start_ts else "不限"
        end_s = format_timestamp(flt.end_ts, "%Y-%m-%d") if flt.end_ts else "不限"
        lines.append(f"时间范围：{start_s} ~ {end_s}")
    if flt.sender_query:
        lines.append(f"筛选发言人：{flt.sender_query}")
    lines.append("")

    current_day = ""
    for m in messages:
        day = format_timestamp(m.timestamp, "%Y-%m-%d")
        time_str = format_timestamp(m.timestamp, "%H:%M:%S")
        if day != current_day:
            if current_day:
                lines.append("")
            lines.append(f"=== {day} ===")
            current_day = day

        sender = m.sender_name or m.sender_id or "未知"
        body = m.content.replace("\r\n", "\n")
        if m.quote:
            lines.append(f"[{time_str}] {sender}: {body}")
            lines.append(f"    ↳ 引用: {m.quote}")
        else:
            lines.append(f"[{time_str}] {sender}: {body}")

    return "\n".join(lines) + "\n"


def _render_markdown(messages: List[ChatMessage], chat_name: str, flt: ExportFilter) -> str:
    lines: List[str] = [
        f"# {chat_name} — 微信聊天记录",
        "",
        f"- **消息总数**：{len(messages)}",
    ]
    if flt.start_ts or flt.end_ts:
        start_s = format_timestamp(flt.start_ts, "%Y-%m-%d") if flt.start_ts else "不限"
        end_s = format_timestamp(flt.end_ts, "%Y-%m-%d") if flt.end_ts else "不限"
        lines.append(f"- **时间范围**：{start_s} ~ {end_s}")
    if flt.sender_query:
        lines.append(f"- **筛选发言人**：{flt.sender_query}")
    lines.append("")

    current_day = ""
    for m in messages:
        day = format_timestamp(m.timestamp, "%Y-%m-%d")
        time_str = format_timestamp(m.timestamp, "%H:%M:%S")
        if day != current_day:
            lines.append(f"## {day}")
            lines.append("")
            current_day = day

        sender = m.sender_name or m.sender_id or "未知"
        body = m.content.replace("\r\n", "\n")
        lines.append(f"- **{sender}** `{time_str}`：{body}")
        if m.quote:
            lines.append(f"  > 引用：{m.quote}")

    return "\n".join(lines) + "\n"


def _render_jsonl(messages: List[ChatMessage]) -> str:
    lines = [
        json.dumps(m.to_dict(iso_time=format_iso(m.timestamp)), ensure_ascii=False)
        for m in messages
    ]
    return "\n".join(lines) + ("\n" if lines else "")


def _render_csv(messages: List[ChatMessage]) -> str:
    buf = io.StringIO()
    # 写入 UTF-8 BOM，确保 Excel 直接双击打开中文不乱码
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow(
        [
            "msg_id",
            "time",
            "timestamp",
            "chat_type",
            "chat_name",
            "sender_id",
            "sender_name",
            "is_self",
            "msg_type",
            "content",
            "quote",
        ]
    )
    for m in messages:
        writer.writerow(
            [
                m.msg_id,
                format_timestamp(m.timestamp),
                m.timestamp,
                m.chat_type,
                m.chat_name,
                m.sender_id,
                m.sender_name,
                "1" if m.is_self else "0",
                m.msg_type,
                m.content,
                m.quote,
            ]
        )
    return buf.getvalue()


def safe_filename(name: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t]+', "_", (name or "wechat_export").strip())
    return cleaned[:60] or "wechat_export"


def save_export_file(
    output_dir: Path,
    chat_name: str,
    content: str,
    ext: str,
    flt: ExportFilter,
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    parts = [safe_filename(chat_name)]
    if flt.sender_query:
        parts.append(safe_filename(flt.sender_query))
    if flt.start_ts:
        parts.append(format_timestamp(flt.start_ts, "%Y%m%d"))
    if flt.end_ts:
        parts.append(format_timestamp(flt.end_ts, "%Y%m%d"))
    filename = "_".join(parts) + f".{ext}"
    target = output_dir / filename
    target.write_text(content, encoding="utf-8")
    return target
