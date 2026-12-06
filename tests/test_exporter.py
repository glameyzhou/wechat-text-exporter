"""核心导出引擎、适配器、CLI 与本地 Web API 自动化测试。"""

from __future__ import annotations

import io
import json
import socket
import tempfile
import threading
import unittest
from email.message import Message
from pathlib import Path

import build_app
from app import main as cli_main
from wx_exporter.adapters import create_adapter, create_demo_database
from wx_exporter.exporter import (
    compute_stats,
    filter_and_dedup_messages,
    render_export,
)
from wx_exporter.models import ExportFilter
from wx_exporter.parsers import parse_wechat_content, split_group_sender_prefix
from wx_exporter.web_ui import AppState, create_server_with_fallback, make_handler


class WeChatExporterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.demo_db = create_demo_database(self.root / "demo_wechat.db")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_xml_and_group_prefix_parsing(self) -> None:
        sid, body = split_group_sender_prefix("wxid_123:\n你好世界")
        self.assertEqual(sid, "wxid_123")
        self.assertEqual(body, "你好世界")

        quote_xml = (
            "<msg><appmsg><type>57</type><title>赞成</title>"
            "<refermsg><displayname>成员B</displayname><content>原消息</content></refermsg>"
            "</appmsg></msg>"
        )
        mtype, text, quote = parse_wechat_content(quote_xml, 49)
        self.assertEqual(mtype, "quote")
        self.assertEqual(text, "赞成")
        self.assertEqual(quote, "成员B: 原消息")

        vmtype, vtext, _ = parse_wechat_content('<msg><voicemsg voicelength="6400" /></msg>', 34)
        self.assertEqual(vmtype, "voice")
        self.assertEqual(vtext, '[语音 6"]')

        voip_4x_voice = (
            '<voipmsg type="VoIPBubbleMsg"><VoIPBubbleMsg>'
            "<msg><![CDATA[通话时长 01:23]]></msg>"
            "<room_type>1</room_type><red_dot>true</red_dot><duration>0</duration>"
            "</VoIPBubbleMsg></voipmsg>"
        )
        mtype_v, text_v, _ = parse_wechat_content(voip_4x_voice, 50)
        self.assertEqual(mtype_v, "voip")
        self.assertEqual(text_v, "[语音通话 · 通话时长 01:23]")

        voip_4x_video = (
            '<voipmsg type="VoIPBubbleMsg"><VoIPBubbleMsg>'
            "<msg><![CDATA[未应答]]></msg>"
            "<room_type>0</room_type>"
            "</VoIPBubbleMsg></voipmsg>"
        )
        mtype_vid, text_vid, _ = parse_wechat_content(voip_4x_video, 50)
        self.assertEqual(mtype_vid, "voip")
        self.assertEqual(text_vid, "[视频通话 · 未应答]")

        voip_3x = (
            "<voipinvitemsg><roomid>0</roomid><invite_type>1</invite_type></voipinvitemsg>"
            "<voiplocalinfo><duration>0</duration><diaplay_content>对方已取消</diaplay_content></voiplocalinfo>"
        )
        mtype_3x, text_3x, _ = parse_wechat_content(voip_3x, 50)
        self.assertEqual(mtype_3x, "voip")
        self.assertEqual(text_3x, "[语音通话 · 对方已取消]")

    def test_filter_and_all_export_formats(self) -> None:
        adapter = create_adapter("sqlite", str(self.demo_db))
        chats = adapter.list_chats()
        self.assertEqual(len(chats), 5)

        raw = adapter.load_messages("10001@chatroom")
        flt_all = ExportFilter(chat_id="10001@chatroom", exclude_system=True)
        msgs = filter_and_dedup_messages(raw, flt_all)
        self.assertEqual(len(msgs), 11)

        flt_sender = ExportFilter(chat_id="10001@chatroom", sender_query="成员A", text_only=True)
        msgs_a = filter_and_dedup_messages(raw, flt_sender)
        self.assertTrue(len(msgs_a) >= 3)
        self.assertTrue(all(m.sender_name == "成员A" for m in msgs_a))
        self.assertTrue(all(m.msg_type in ("text", "quote") for m in msgs_a))

        stats = compute_stats(msgs)
        self.assertEqual(stats.total_messages, 11)
        self.assertGreater(stats.active_days, 1)

        for fmt, expected_ext in (("txt", "txt"), ("md", "md"), ("jsonl", "jsonl"), ("csv", "csv")):
            content, ext, _mime = render_export(msgs, "项目研发讨论群", fmt, flt_all)
            self.assertEqual(ext, expected_ext)
            self.assertGreater(len(content), 50)
            if fmt == "jsonl":
                lines = [json.loads(line) for line in content.strip().splitlines()]
                self.assertEqual(len(lines), len(msgs))
                self.assertIn("msg_id", lines[0])
            if fmt == "csv":
                self.assertTrue(content.startswith("\ufeff"))

    def test_cli_export(self) -> None:
        out_dir = self.root / "cli_out"
        code = cli_main(
            [
                "export",
                "--source",
                "sqlite",
                "--target",
                str(self.demo_db),
                "--chat",
                "项目研发讨论群",
                "--sender",
                "成员B",
                "--format",
                "txt,jsonl",
                "--out",
                str(out_dir),
            ]
        )
        self.assertEqual(code, 0)
        exported = sorted(p.name for p in out_dir.iterdir())
        self.assertEqual(len(exported), 2)
        self.assertTrue(any(name.endswith(".txt") for name in exported))
        self.assertTrue(any(name.endswith(".jsonl") for name in exported))

    def test_web_ui_api_end_to_end(self) -> None:
        state = AppState(self.root)
        handler_cls = make_handler(state)

        def call_handler(method: str, path: str, body_obj=None):
            raw_body = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
            headers = Message()
            headers["Content-Length"] = str(len(raw_body))
            headers["Content-Type"] = "application/json"

            h = handler_cls.__new__(handler_cls)
            h.path = path
            h.headers = headers
            h.rfile = io.BytesIO(raw_body)
            h.wfile = io.BytesIO()
            h.status_code = 0
            h.resp_headers = {}

            def _send_response(code, _msg=None):
                h.status_code = int(code)

            def _send_header(k, v):
                h.resp_headers[k] = v

            h.send_response = _send_response
            h.send_header = _send_header
            h.end_headers = lambda: None

            if method == "GET":
                h.do_GET()
            else:
                h.do_POST()
            return h.status_code, h.wfile.getvalue()

        # 1. 首页可访问
        status, raw = call_handler("GET", "/")
        self.assertEqual(status, 200)
        html_text = raw.decode("utf-8")
        self.assertIn("微信聊天记录导出助手", html_text)
        self.assertIn("绝不联网泄露", html_text)
        self.assertIn("macOS 首次取密提醒", html_text)

        # 1.5 智能探测接口可用
        status, raw = call_handler("GET", "/api/discover")
        disc = json.loads(raw.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertIn("ready_sources", disc)

        # 2. 一键连接示例数据
        status, raw = call_handler("POST", "/api/connect-demo", {})
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["chat_count"], 5)

        # 3. 获取群聊列表
        status, raw = call_handler("GET", "/api/chats?type=group")
        chats_data = json.loads(raw.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertEqual(chats_data["total"], 3)

        # 4. 预览接口
        status, raw = call_handler("POST", "/api/preview", {"chat_id": "10001@chatroom", "limit": 50})
        preview_data = json.loads(raw.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertEqual(preview_data["stats"]["total_messages"], 11)

        # 5. 导出并保存到本地
        status, raw = call_handler(
            "POST", "/api/export", {"chat_id": "10001@chatroom", "format": "jsonl", "mode": "save"}
        )
        exp_data = json.loads(raw.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertTrue(exp_data["ok"])
        self.assertTrue(Path(exp_data["saved_path"]).exists())

        # 6. 数据分析与报告导出接口
        status, raw = call_handler("POST", "/api/analyze", {"chat_id": "10001@chatroom"})
        ana = json.loads(raw.decode("utf-8"))
        self.assertEqual(status, 200)
        self.assertEqual(ana["summary"]["total_messages"], 11)
        self.assertEqual(len(ana["hourly"]), 24)

        status, raw = call_handler("POST", "/api/export-report", {"chat_id": "10001@chatroom"})
        self.assertEqual(status, 200)
        self.assertIn("聊天记录数据分析报告", raw.decode("utf-8"))

        # 7. 断开切换数据源
        status, raw = call_handler("POST", "/api/disconnect", {})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw.decode("utf-8"))["ok"])

    def test_port_fallback_and_existing_instance_reuse(self) -> None:
        state = AppState(self.root)

        # 1. 被无关程序占用的端口，自动顺延到可用端口
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        blocked_port = blocker.getsockname()[1]
        try:
            srv, actual_port, reused = create_server_with_fallback(
                state=state,
                host="127.0.0.1",
                preferred_port=blocked_port,
                max_attempts=10,
            )
            self.assertFalse(reused)
            self.assertIsNotNone(srv)
            self.assertNotEqual(actual_port, blocked_port)
            self.assertGreater(actual_port, blocked_port)
            srv.server_close()

            # 2. 当所有递增值都被跳过(max_attempts=0)时，兜底交由系统分配空闲端口
            srv_os, os_port, reused_os = create_server_with_fallback(
                state=state,
                host="127.0.0.1",
                preferred_port=blocked_port,
                max_attempts=0,
            )
            self.assertFalse(reused_os)
            self.assertIsNotNone(srv_os)
            self.assertNotEqual(os_port, blocked_port)
            srv_os.server_close()
        finally:
            blocker.close()

        # 3. 若端口上已运行着本工具自身实例，直接复用而不双开
        srv1, p1, reused1 = create_server_with_fallback(
            state=state,
            host="127.0.0.1",
            preferred_port=0,
        )
        self.assertFalse(reused1)
        self.assertIsNotNone(srv1)
        t = threading.Thread(target=srv1.serve_forever, daemon=True)
        t.start()
        try:
            srv2, p2, reused2 = create_server_with_fallback(
                state=state,
                host="127.0.0.1",
                preferred_port=p1,
                max_attempts=5,
            )
            self.assertTrue(reused2)
            self.assertIsNone(srv2)
            self.assertEqual(p2, p1)
        finally:
            srv1.shutdown()
            srv1.server_close()
            t.join(timeout=2.0)

        # 4. 打包环境检查可正常返回（不报错）
        hidden, warnings = build_app._inspect_bundle_env("Windows")
        self.assertIsInstance(hidden, list)
        self.assertIsInstance(warnings, list)


if __name__ == "__main__":
    unittest.main()
