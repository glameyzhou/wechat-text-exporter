"""零依赖纯 Python 聊天记录数据分析引擎（活跃时段、趋势、发言排行、高频词与报告导出）。"""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from typing import Dict, List

from .models import ChatMessage
from .parsers import format_timestamp

# 常见中文口语与虚词停用表，提升高频关键词可读性
STOPWORDS = {
    "的", "了", "是", "在", "我", "你", "他", "她", "它", "们", "这", "那", "就", "都", "也",
    "还", "有", "没", "没有", "不", "不是", "很", "好", "好的", "可以", "一下", "一个", "这个",
    "那个", "什么", "怎么", "为什么", "因为", "所以", "但是", "然后", "就是", "还是", "或者",
    "如果", "虽然", "已经", "现在", "今天", "明天", "昨天", "时候", "地方", "感觉", "觉得",
    "知道", "应该", "可能", "需要", "大家", "自己", "我们", "你们", "他们", "哈哈", "哈哈哈",
    "哈哈哈哈", "嗯嗯", "嗯", "哦", "哦哦", "好的呢", "收到", "谢谢", "感谢", "请问", "麻烦",
    "确实", "其实", "一般", "主要", "比较", "非常", "有点", "一些", "这么", "那么", "这里",
    "那里", "出来", "起来", "进去", "过去", "过来", "看看", "聊聊", "说说", "图片", "语音",
    "视频", "表情", "链接", "文件", "引用", "回复", "撤回", "消息",
}

_CN_CHUNK_RE = re.compile(r"[\u4e00-\u9fff]{2,8}")
_EN_WORD_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_\-]{2,20}")
_PLACEHOLDER_RE = re.compile(r"\[[^\]]{1,60}\]")


def _extract_keywords(messages: List[ChatMessage], top_n: int = 25) -> List[Dict[str, object]]:
    """从纯文字消息中提取高频中文词组与英文术语（零第三方分词依赖）。"""
    counter: Counter[str] = Counter()

    for m in messages:
        if m.msg_type not in ("text", "quote"):
            continue
        text = _PLACEHOLDER_RE.sub(" ", m.content or "")
        if not text.strip():
            continue

        # 英文 / 技术术语
        for w in _EN_WORD_RE.findall(text):
            wl = w.lower()
            if wl not in ("http", "https", "www", "com", "html", "null", "true", "false"):
                counter[w if w.isupper() else wl] += 1

        # 中文连续片段：对较短词直接计数，较长句抽取 2~3 字高频词组
        for chunk in _CN_CHUNK_RE.findall(text):
            if len(chunk) <= 4:
                if chunk not in STOPWORDS:
                    counter[chunk] += 1
            else:
                # 滑动窗口抽取 2 字和 3 字候选词
                for size in (2, 3):
                    for i in range(0, len(chunk) - size + 1):
                        gram = chunk[i : i + size]
                        if gram not in STOPWORDS and gram[0] not in STOPWORDS and gram[-1] not in STOPWORDS:
                            counter[gram] += 1

    # 过滤仅出现 1 次的噪音词（样本很小时保留）
    min_freq = 2 if len(messages) >= 15 else 1
    items = [(word, cnt) for word, cnt in counter.most_common(top_n * 3) if cnt >= min_freq]

    # 简单去重：若短词完全被更高频/相近频次的长词包含则跳过
    selected: List[Dict[str, object]] = []
    for word, cnt in items:
        if len(selected) >= top_n:
            break
        if any(word != s["word"] and word in str(s["word"]) and cnt <= int(s["count"]) * 1.2 for s in selected):
            continue
        selected.append({"word": word, "count": cnt})
    return selected


def analyze_messages(messages: List[ChatMessage], chat_name: str) -> Dict[str, object]:
    """生成完整的数据分析结果，供前端图表渲染与报告导出。"""
    total = len(messages)
    if total == 0:
        return {
            "chat_name": chat_name,
            "summary": {
                "total_messages": 0,
                "text_messages": 0,
                "total_chars": 0,
                "avg_chars": 0,
                "active_days": 0,
                "avg_per_day": 0,
                "first_date": "-",
                "last_date": "-",
            },
            "speakers": [],
            "hourly": [{"hour": f"{h:02d}", "count": 0} for h in range(24)],
            "timeline": [],
            "timeline_granularity": "day",
            "top_days": [],
            "keywords": [],
            "type_distribution": [],
        }

    text_msgs = 0
    total_chars = 0
    speaker_msg_cnt: Counter[str] = Counter()
    speaker_char_cnt: Counter[str] = Counter()
    hourly_cnt: Counter[int] = Counter()
    day_cnt: Counter[str] = Counter()
    month_cnt: Counter[str] = Counter()
    type_cnt: Counter[str] = Counter()

    for m in messages:
        speaker = m.sender_name or m.sender_id or "未知"
        speaker_msg_cnt[speaker] += 1
        type_cnt[m.msg_type] += 1

        if m.msg_type in ("text", "quote"):
            text_msgs += 1
            c_len = len((m.content or "").strip())
            total_chars += c_len
            speaker_char_cnt[speaker] += c_len

        if m.timestamp:
            d_obj = dt.datetime.fromtimestamp(m.timestamp)
            hourly_cnt[d_obj.hour] += 1
            day_cnt[d_obj.strftime("%Y-%m-%d")] += 1
            month_cnt[d_obj.strftime("%Y-%m")] += 1

    active_days = len(day_cnt)
    first_date = format_timestamp(messages[0].timestamp, "%Y-%m-%d")
    last_date = format_timestamp(messages[-1].timestamp, "%Y-%m-%d")

    speakers = []
    for name, cnt in speaker_msg_cnt.most_common(15):
        chars = speaker_char_cnt.get(name, 0)
        speakers.append(
            {
                "name": name,
                "count": cnt,
                "ratio": round(cnt * 100.0 / total, 1),
                "chars": chars,
                "avg_chars": round(chars / cnt, 1) if cnt else 0,
            }
        )

    hourly = [{"hour": f"{h:02d}", "count": hourly_cnt.get(h, 0)} for h in range(24)]

    # 跨度超过 60 个活跃日时按月聚合趋势，否则按日
    if active_days > 60:
        granularity = "month"
        timeline = [{"label": k, "count": month_cnt[k]} for k in sorted(month_cnt.keys())]
    else:
        granularity = "day"
        timeline = [{"label": k, "count": day_cnt[k]} for k in sorted(day_cnt.keys())]

    top_days = [{"date": d, "count": c} for d, c in day_cnt.most_common(5)]

    type_labels = {
        "text": "纯文字",
        "quote": "引用回复",
        "image": "图片",
        "voice": "语音",
        "video": "视频",
        "link": "链接/文章",
        "file": "文件",
        "voip": "音视频通话",
        "emoji": "表情",
        "system": "系统提示",
        "other": "其他",
    }
    type_dist = [
        {"type": k, "label": type_labels.get(k, k), "count": c, "ratio": round(c * 100.0 / total, 1)}
        for k, c in type_cnt.most_common()
    ]

    return {
        "chat_name": chat_name,
        "summary": {
            "total_messages": total,
            "text_messages": text_msgs,
            "total_chars": total_chars,
            "avg_chars": round(total_chars / text_msgs, 1) if text_msgs else 0,
            "active_days": active_days,
            "avg_per_day": round(total / active_days, 1) if active_days else 0,
            "first_date": first_date,
            "last_date": last_date,
        },
        "speakers": speakers,
        "hourly": hourly,
        "timeline": timeline,
        "timeline_granularity": granularity,
        "top_days": top_days,
        "keywords": _extract_keywords(messages, top_n=25),
        "type_distribution": type_dist,
    }


def render_analysis_markdown(analysis: Dict[str, object]) -> str:
    """将分析结果导出为结构化 Markdown 报告。"""
    s = analysis["summary"]
    lines = [
        f"# {analysis['chat_name']} — 聊天记录数据分析报告",
        "",
        "## 一、核心概览",
        "",
        f"- **统计时间范围**：{s['first_date']} ~ {s['last_date']}",
        f"- **消息总数**：{s['total_messages']} 条（其中文字/引用消息 {s['text_messages']} 条）",
        f"- **累计文字量**：{s['total_chars']} 字（平均每条 {s['avg_chars']} 字）",
        f"- **活跃天数**：{s['active_days']} 天（日均 {s['avg_per_day']} 条）",
        "",
        "## 二、发言人排行榜（Top 15）",
        "",
        "| 排名 | 发言人 | 消息数 | 占比 | 累计字数 | 平均字数 |",
        "| :--- | :--- | ---: | ---: | ---: | ---: |",
    ]
    for idx, sp in enumerate(analysis["speakers"], start=1):
        lines.append(
            f"| {idx} | {sp['name']} | {sp['count']} | {sp['ratio']}% | {sp['chars']} | {sp['avg_chars']} |"
        )

    lines.extend(["", "## 三、最活跃日期（Top 5）", ""])
    for d in analysis["top_days"]:
        lines.append(f"- **{d['date']}**：{d['count']} 条")

    lines.extend(["", "## 四、高频关键词（Top 25）", ""])
    kw_str = "、".join(f"{k['word']}（{k['count']}）" for k in analysis["keywords"])
    lines.append(kw_str or "暂无明显高频词")
    lines.append("")
    return "\n".join(lines)
