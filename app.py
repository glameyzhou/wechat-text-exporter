#!/usr/bin/env python3
"""
微信聊天记录纯文本导出工具（图形界面 + 命令行双模式）。

用法：
  1) 启动图形界面（默认，自动打开浏览器）：
     python3 app.py

  2) 生成示例数据库：
     python3 app.py demo

  3) 命令行查看群聊 / 联系人列表：
     python3 app.py list --source sqlite --target ./demo_data/demo_wechat.db --type group

  4) 命令行按群、人、时间导出纯文本：
     python3 app.py export --source sqlite --target ./demo_data/demo_wechat.db \
       --chat "产品研发核心群" --sender "晓雨" --from 2026-01-01 --format txt,jsonl
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
import platform

from wx_exporter.adapters import create_adapter, create_demo_database
from wx_exporter.data_paths import (
    get_decrypted_cache_dir,
    get_exports_dir,
    migrate_legacy_project_data,
)
from wx_exporter.decryptor import decrypt_wechat_directory
from wx_exporter.exporter import (
    compute_stats,
    filter_and_dedup_messages,
    render_export,
    save_export_file,
)
from wx_exporter.key_store import get_saved_key, save_key_for_dir
from wx_exporter.mac_key_extractor import extract_macos_wechat_key
from wx_exporter.models import ExportFilter
from wx_exporter.parsers import parse_date_boundary
from wx_exporter.web_ui import run_server
from wx_exporter.win_key_extractor import extract_windows_wechat_key

PROJECT_ROOT = Path(__file__).resolve().parent


def cmd_ui(args: argparse.Namespace) -> int:
    run_server(
        project_root=PROJECT_ROOT,
        host=args.host,
        port=args.port,
        open_browser=not args.no_browser,
    )
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    out = Path(args.output).expanduser() if args.output else PROJECT_ROOT / "demo_data" / "demo_wechat.db"
    created = create_demo_database(out)
    print(f"示例数据库已生成：{created}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    adapter = create_adapter(args.source, args.target)
    chats = adapter.list_chats()
    kw = (args.search or "").strip().lower()
    ctype = (args.type or "all").strip().lower()

    matched = []
    for c in chats:
        if ctype in ("group", "person") and c.chat_type != ctype:
            continue
        if kw and kw not in f"{c.display_name} {c.nickname} {c.remark} {c.chat_id}".lower():
            continue
        matched.append(c)

    if not matched:
        print("未找到匹配的群聊或联系人。")
        return 0

    print(f"共找到 {len(matched)} 个会话：\n")
    for c in matched:
        label = "群聊" if c.chat_type == "group" else "联系人"
        print(f"[{label}] {c.display_name}  (ID: {c.chat_id} | 消息数: {c.message_count})")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    adapter = create_adapter(args.source, args.target)
    chats = adapter.list_chats()
    query = args.chat.strip()
    query_lower = query.lower()

    # 优先精确匹配 chat_id 或名称，其次模糊匹配
    target_chat = None
    for c in chats:
        if c.chat_id == query or c.display_name == query:
            target_chat = c
            break
    if target_chat is None:
        candidates = [
            c
            for c in chats
            if query_lower in f"{c.display_name} {c.nickname} {c.remark} {c.chat_id}".lower()
        ]
        if not candidates:
            print(f"未找到匹配的群聊或联系人：{query}", file=sys.stderr)
            return 1
        if len(candidates) > 1:
            print(f"匹配到多个会话，请用更精确的名称或 chat_id：", file=sys.stderr)
            for c in candidates[:10]:
                print(f"  - {c.display_name} ({c.chat_id})", file=sys.stderr)
            return 1
        target_chat = candidates[0]

    start_ts = parse_date_boundary(args.date_from or "", is_end=False)
    end_ts = parse_date_boundary(args.date_to or "", is_end=True)
    flt = ExportFilter(
        chat_id=target_chat.chat_id,
        sender_query=args.sender or "",
        start_ts=start_ts,
        end_ts=end_ts,
        keyword=args.keyword or "",
        exclude_system=not args.include_system,
        text_only=args.text_only,
    )

    raw_msgs = adapter.load_messages(flt.chat_id, flt.start_ts, flt.end_ts)
    msgs = filter_and_dedup_messages(raw_msgs, flt)
    stats = compute_stats(msgs)

    out_dir = Path(args.out).expanduser() if args.out else get_exports_dir(PROJECT_ROOT)
    formats = [f.strip() for f in args.format.split(",") if f.strip()]

    print(f"会话：{target_chat.display_name}（{target_chat.chat_id}）")
    print(f"筛选后消息数：{stats.total_messages} 条，活跃天数：{stats.active_days} 天")

    for fmt in formats:
        content, ext, _mime = render_export(msgs, target_chat.display_name, fmt, flt)
        saved = save_export_file(out_dir, target_chat.display_name, content, ext, flt)
        print(f"已导出 [{ext.upper()}]：{saved}")
    return 0


def cmd_decrypt(args: argparse.Namespace) -> int:
    migrate_legacy_project_data(PROJECT_ROOT)
    source_dir = str(Path(args.source_dir).expanduser().resolve())
    out_dir = Path(args.out).expanduser().resolve() if args.out else get_decrypted_cache_dir(PROJECT_ROOT)
    key_input = (args.key or "").strip()
    cipher_version = args.cipher_version

    if not key_input:
        saved = get_saved_key(PROJECT_ROOT, source_dir)
        if saved:
            key_input = saved["key_input"]
            cipher_version = saved.get("cipher_version", cipher_version)
            print("已命中本地缓存密钥。")
        elif args.auto:
            if platform.system() == "Windows":
                info = extract_windows_wechat_key(source_dir)
                key_input = str(info["hex_key"])
                cipher_version = str(info["cipher_version"])
            elif platform.system() == "Darwin":
                info = extract_macos_wechat_key(
                    source_dir=source_dir,
                    project_root=PROJECT_ROOT,
                    quit_wechat=not args.no_quit_wechat,
                    progress_cb=lambda msg: print(f"==> {msg}"),
                )
                key_input = str(info["hex_key"])
                cipher_version = str(info["cipher_version"])
            else:
                print("当前系统暂不支持 --auto 自动取密，请通过 --key 传入密钥。", file=sys.stderr)
                return 1
        else:
            print("未提供 --key 且未启用 --auto（也未命中本地缓存密钥）。", file=sys.stderr)
            return 1

    res = decrypt_wechat_directory(
        source_dir=source_dir,
        output_dir=out_dir,
        key_input=key_input,
        cipher_version=cipher_version,
    )
    save_key_for_dir(PROJECT_ROOT, source_dir, key_input, cipher_version)
    print(f"解密完成：成功 {res['decrypted_count']} 个库，明文直拷 {res['plain_count']} 个，失败 {res['failed_count']} 个")
    print(f"输出目录：{res['output_dir']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="微信聊天记录纯文本导出工具（图形界面 + 命令行）"
    )
    sub = parser.add_subparsers(dest="command")

    p_ui = sub.add_parser("ui", help="启动本地 Web 图形界面（默认）")
    p_ui.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    p_ui.add_argument("--port", type=int, default=8765, help="监听端口（默认 8765）")
    p_ui.add_argument("--no-browser", action="store_true", help="启动时不自动打开浏览器")
    p_ui.set_defaults(func=cmd_ui)

    p_demo = sub.add_parser("demo", help="生成演示 SQLite 数据库")
    p_demo.add_argument("--output", default="", help="输出路径")
    p_demo.set_defaults(func=cmd_demo)

    p_list = sub.add_parser("list", help="列出群聊和联系人")
    p_list.add_argument("--source", default="sqlite", choices=["sqlite", "chatlog", "ios_backup", "demo"])
    p_list.add_argument("--target", required=True, help="数据库目录、iPhone 备份目录或 chatlog 服务地址")
    p_list.add_argument("--type", default="all", choices=["all", "group", "person"])
    p_list.add_argument("--search", default="", help="按名称关键词筛选")
    p_list.set_defaults(func=cmd_list)

    p_exp = sub.add_parser("export", help="按指定群/人/时间导出聊天记录为纯文本")
    p_exp.add_argument("--source", default="sqlite", choices=["sqlite", "chatlog", "ios_backup", "demo"])
    p_exp.add_argument("--target", required=True, help="数据库目录、iPhone 备份目录或 chatlog 服务地址")
    p_exp.add_argument("--chat", required=True, help="群名、联系人备注/昵称或 chat_id")
    p_exp.add_argument("--sender", default="", help="可选：在群聊中进一步按发言人筛选")
    p_exp.add_argument("--from", dest="date_from", default="", help="开始日期，如 2026-01-01")
    p_exp.add_argument("--to", dest="date_to", default="", help="结束日期，如 2026-12-05")
    p_exp.add_argument("--keyword", default="", help="可选：按消息关键词过滤")
    p_exp.add_argument("--format", default="txt,jsonl", help="导出格式，逗号分隔：txt,jsonl,md,csv")
    p_exp.add_argument("--out", default="", help="输出目录（默认用户应用数据目录下 exports/）")
    p_exp.add_argument("--include-system", action="store_true", help="保留系统提示消息")
    p_exp.add_argument("--text-only", action="store_true", help="仅保留纯文字和引用回复")
    p_exp.set_defaults(func=cmd_export)

    p_dec = sub.add_parser("decrypt", help="解密本机微信加密数据库目录（支持自动取密）")
    p_dec.add_argument("--source-dir", required=True, help="微信 db_storage 目录路径")
    p_dec.add_argument("--key", default="", help="可选：64 位十六进制密钥或 all_keys.json / .key 文件路径")
    p_dec.add_argument("--auto", action="store_true", help="未提供 --key 时自动提取本机微信密钥（macOS 使用私有调试副本）")
    p_dec.add_argument("--cipher-version", default="auto", choices=["auto", "4", "3"], help="SQLCipher 版本（默认 auto）")
    p_dec.add_argument("--out", default="", help="输出明文 SQLite 目录（默认用户应用数据目录下 decrypted_cache/）")
    p_dec.add_argument("--no-quit-wechat", action="store_true", help="macOS 自动取密时不自动退出微信")
    p_dec.set_defaults(func=cmd_decrypt)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        args = parser.parse_args(["ui"])
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
