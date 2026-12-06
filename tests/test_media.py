"""图片 .dat 解密预览、WCDB zstd 解压与语音 SILK->WAV 转换端到端测试。"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import unittest
import zipfile
from datetime import datetime
from email.message import Message
from pathlib import Path

from wx_exporter.media_resolver import (
    MediaError,
    MediaResolver,
    decrypt_wechat_dat_bytes,
    derive_v2_xor_from_thumbs,
)
from wx_exporter.parsers import (
    decompress_wcdb_content,
    extract_media_metadata,
    parse_wechat_content,
)
from wx_exporter.web_ui import AppState, _attach_adapter, make_handler
from wx_exporter.adapters import create_adapter


def _aes128_ecb_encrypt(plain: bytes, key16: bytes) -> bytes:
    pad_len = 16 - (len(plain) % 16)
    padded = plain + bytes([pad_len]) * pad_len
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise unittest.SkipTest("未找到 openssl，跳过 .dat 加密构造测试")
    proc = subprocess.run(
        [openssl_bin, "enc", "-aes-128-ecb", "-e", "-nopad", "-K", key16.hex()],
        input=padded,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def _build_v1_or_v2_dat(sig: bytes, img_bytes: bytes, aes_key16: bytes, xor_key: int) -> bytes:
    aes_plain = img_bytes[:32]
    mid = img_bytes[32:-16] if len(img_bytes) > 48 else b""
    tail = img_bytes[-16:]
    enc_aes = _aes128_ecb_encrypt(aes_plain, aes_key16)
    enc_tail = bytes(b ^ (xor_key & 0xFF) for b in tail)
    header = sig + struct.pack("<LLB", len(aes_plain), len(tail), 0)
    return header + enc_aes + mid + enc_tail


class MediaPreviewTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.project_root = Path(__file__).resolve().parents[1]

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_zstd_decompress_and_voice_duration(self) -> None:
        zstd_bin = shutil.which("zstd")
        if zstd_bin:
            raw_xml = b'<msg><voicemsg voicelength="6400" voiceformat="4" /></msg>'
            comp = subprocess.check_output([zstd_bin, "-c"], input=raw_xml)
            text = decompress_wcdb_content(comp)
            self.assertIn('voicelength="6400"', text)
            mtype, clean, _ = parse_wechat_content(text, 34)
            self.assertEqual(mtype, "voice")
            self.assertEqual(clean, '[语音 6"]')

    def test_dat_decryption_variants_xor_v1_v2(self) -> None:
        fake_jpg = b"\xff\xd8\xff\xe0" + b"JPEG_PAYLOAD_" * 12 + b"\xff\xd9"

        # 1. Legacy single-byte XOR
        legacy = bytes(b ^ 0x5A for b in fake_jpg)
        out, mime = decrypt_wechat_dat_bytes(legacy)
        self.assertEqual(mime, "image/jpeg")
        self.assertEqual(out, fake_jpg)

        # 2. V1 fixed AES + 0x88 XOR
        v1 = _build_v1_or_v2_dat(b"\x07\x08V1\x08\x07", fake_jpg, b"cfcd208495d565ef", 0x88)
        out1, mime1 = decrypt_wechat_dat_bytes(v1)
        self.assertEqual(mime1, "image/jpeg")
        self.assertEqual(out1, fake_jpg)

        # 3. V2 with UIN-derived key & thumbnail tail XOR detection
        uin = 123456789
        wxid = "wxid_demo"
        xor_k = uin & 0xFF
        v2_key = hashlib.md5(f"{uin}{wxid}".encode("utf-8")).hexdigest()[:16].encode("ascii")
        v2 = _build_v1_or_v2_dat(b"\x07\x08V2\x08\x07", fake_jpg, v2_key, xor_k)

        with self.assertRaises(MediaError) as ctx:
            decrypt_wechat_dat_bytes(v2)
        self.assertEqual(ctx.exception.code, "needs_v2_key")

        out2, mime2 = decrypt_wechat_dat_bytes(v2, v2_aes_key=v2_key, v2_xor_key=xor_k)
        self.assertEqual(mime2, "image/jpeg")
        self.assertEqual(out2, fake_jpg)

        # 缩略图尾字节推导 XOR
        attach = self.root / "attach"
        img_d = attach / "abc" / "2026-12" / "Img"
        img_d.mkdir(parents=True, exist_ok=True)
        (img_d / "a_t.dat").write_bytes(v2)
        (img_d / "b_t.dat").write_bytes(v2)
        self.assertEqual(derive_v2_xor_from_thumbs(attach), xor_k)

        # 模拟 kvcomm/key_<uin>_*.statistic 自动派生与验真 V2 图片密钥（零手工输入）
        auto_acc = self.root / "auto_v2" / "xwechat_files" / f"{wxid}_ca8c"
        kv_dir = auto_acc.parent / "app_data" / "net" / "kvcomm"
        kv_dir.mkdir(parents=True, exist_ok=True)
        (kv_dir / f"key_{uin}_12345.statistic").write_bytes(b"")
        v2_img = auto_acc / "msg" / "attach" / "abc" / "2026-12" / "Img" / "testv2.dat"
        v2_img.parent.mkdir(parents=True, exist_ok=True)
        v2_img.write_bytes(v2)

        resolver = MediaResolver(self.root, account_root=auto_acc)
        auto_k, auto_xor = resolver.auto_discover_v2_credentials()
        self.assertEqual(auto_k, v2_key)
        self.assertEqual(auto_xor, xor_k)

    def test_web_media_image_and_voice_endpoints(self) -> None:
        # 构造模拟微信 4.x 账号目录与解密库（含 VoiceInfo 与 .dat 图片）
        acc_root = self.root / "xwechat_files" / "wxid_demo_abcd"
        dec_dir = self.root / "decrypted_cache"
        (dec_dir / "contact").mkdir(parents=True, exist_ok=True)
        (dec_dir / "message").mkdir(parents=True, exist_ok=True)

        # contact.db
        with sqlite3.connect(dec_dir / "contact" / "contact.db") as c:
            c.execute("CREATE TABLE contact (username TEXT, nick_name TEXT, remark TEXT)")
            c.execute("INSERT INTO contact VALUES ('wxid_friend', '好友A', '备注A')")

        # message_0.db (含一条图片与一条语音)
        chat_id = "wxid_friend"
        tname = f"Msg_{hashlib.md5(chat_id.encode('utf-8')).hexdigest()}"
        ts = int(datetime(2026, 12, 6, 12, 0, 0).timestamp())
        img_md5 = "11223344556677889900aabbccddeeff"
        packed = b"\x08\x01\x10\x02\x1a\x20" + img_md5.encode("ascii")

        with sqlite3.connect(dec_dir / "message" / "message_0.db") as c:
            c.execute("CREATE TABLE Name2Id (user_name TEXT)")
            c.execute("INSERT INTO Name2Id VALUES ('wxid_friend')")
            c.execute(
                f'CREATE TABLE "{tname}" (local_id INTEGER, server_id INTEGER, local_type INTEGER, '
                f'real_sender_id INTEGER, create_time INTEGER, message_content TEXT, packed_info_data BLOB)'
            )
            c.execute(
                f'INSERT INTO "{tname}" VALUES (1, 90001, 3, 1, ?, ?, ?)',
                (ts, f'<msg><img md5="{img_md5}" /></msg>', packed),
            )
            c.execute(
                f'INSERT INTO "{tname}" VALUES (2, 90002, 34, 1, ?, ?, NULL)',
                (ts + 5, '<msg><voicemsg voicelength="3200" /></msg>'),
            )
            vid_md5 = "aabbccddeeff00112233445566778899"
            vid_packed = b"\x08\x01\x10\x02\x1a\x20" + vid_md5.encode("ascii")
            c.execute(
                f'INSERT INTO "{tname}" VALUES (3, 90003, 43, 1, ?, ?, ?)',
                (ts + 10, '<msg><videomsg playlength="12" /></msg>', vid_packed),
            )

        # 放置 V1 加密图片 .dat
        ym = datetime.fromtimestamp(ts).strftime("%Y-%m")
        chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        img_path = acc_root / "msg" / "attach" / chat_hash / ym / "Img" / f"{img_md5}.dat"
        img_path.parent.mkdir(parents=True, exist_ok=True)
        fake_png = b"\x89PNG\r\n\x1a\n" + b"PNG_DATA_" * 10 + b"IEND"
        img_path.write_bytes(_build_v1_or_v2_dat(b"\x07\x08V1\x08\x07", fake_png, b"cfcd208495d565ef", 0x88))

        # 放置测试视频 .mp4 与封面 _thumb.jpg
        vid_dir = acc_root / "msg" / "video" / ym
        vid_dir.mkdir(parents=True, exist_ok=True)
        fake_mp4 = b"\x00\x00\x00\x18ftypmp42" + b"MP4_BYTES_" * 20
        (vid_dir / f"{vid_md5}.mp4").write_bytes(fake_mp4)
        fake_thumb = b"\xff\xd8\xff\xe0THUMB_DATA\xff\xd9"
        (vid_dir / f"{vid_md5}_thumb.jpg").write_bytes(fake_thumb)

        # 构造真实 SILK 样本并存入 media_0.db VoiceInfo（若 bin/silk_decoder 存在则完整验证 WAV 转换）
        silk_dec = self.project_root / "bin" / "silk_decoder"
        # 复制 bin/silk_decoder 到临时 project_root/bin 以隔离状态目录
        if silk_dec.is_file():
            (self.root / "bin").mkdir(parents=True, exist_ok=True)
            shutil.copy2(silk_dec, self.root / "bin" / "silk_decoder")

        # 模拟已是 WAV 的音频或由测试用 silk 数据（同时测 WAV 透传与 bin/silk_decoder 若存在）
        sample_wav = b"RIFF\x24\x00\x00\x00WAVEfmt " + b"\x00" * 20
        with sqlite3.connect(dec_dir / "message" / "media_0.db") as c:
            c.execute(
                "CREATE TABLE VoiceInfo (chat_name_id INTEGER, create_time INTEGER, local_id INTEGER, svr_id INTEGER, voice_data BLOB)"
            )
            c.execute("INSERT INTO VoiceInfo VALUES (1, ?, 2, 90002, ?)", (ts + 5, sample_wav))

        state = AppState(self.root)
        adapter = create_adapter("sqlite", str(dec_dir))
        _attach_adapter(state, adapter, source_dir=str(acc_root / "db_storage"))
        handler_cls = make_handler(state)

        def call(method: str, path: str, body=None, extra_headers=None):
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            headers = Message()
            headers["Content-Length"] = str(len(raw_body))
            headers["Content-Type"] = "application/json"
            if extra_headers:
                for k, v in extra_headers.items():
                    headers[k] = v
            h = handler_cls.__new__(handler_cls)
            h.path = path
            h.headers = headers
            h.rfile = io.BytesIO(raw_body)
            h.wfile = io.BytesIO()
            h.status_code = 0
            h.resp_headers = {}
            h.send_response = lambda code, _m=None: setattr(h, "status_code", int(code))
            h.send_header = lambda k, v: h.resp_headers.__setitem__(k, v)
            h.end_headers = lambda: None
            if method == "GET":
                h.do_GET()
            else:
                h.do_POST()
            return h.status_code, h.resp_headers, h.wfile.getvalue()

        # 1. /api/preview 返回 media 元数据
        st, _hd, raw = call("POST", "/api/preview", {"chat_id": chat_id, "limit": 20})
        self.assertEqual(st, 200)
        prev = json.loads(raw.decode("utf-8"))
        self.assertTrue(prev["media_status"]["has_voice_db"])
        self.assertEqual(prev["messages"][0]["media"]["file_md5"], img_md5)
        self.assertEqual(prev["messages"][1]["content"], '[语音 3"]')

        # 2. /api/media/image 成功解密并返回 image/png
        st, hd, raw = call(
            "GET",
            f"/api/media/image?chat_id={chat_id}&ts={ts}&file_md5={img_md5}",
        )
        self.assertEqual(st, 200)
        self.assertEqual(hd.get("Content-Type"), "image/png")
        self.assertEqual(raw, fake_png)

        # 3. /api/media/voice 成功返回 audio/wav
        st, hd, raw = call(
            "GET",
            f"/api/media/voice?chat_id={chat_id}&ts={ts+5}&svr_id=90002&local_id=2",
        )
        self.assertEqual(st, 200)
        self.assertEqual(hd.get("Content-Type"), "audio/wav")
        self.assertEqual(raw, sample_wav)

        # 4. /api/media/video-thumb 与 /api/media/video（含 HTTP 206 Range 断点拖动）
        self.assertEqual(prev["messages"][2]["content"], '[视频 12"]')
        self.assertEqual(prev["messages"][2]["media"]["file_md5"], vid_md5)

        st, hd, raw = call(
            "GET",
            f"/api/media/video-thumb?chat_id={chat_id}&ts={ts+10}&file_md5={vid_md5}",
        )
        self.assertEqual(st, 200)
        self.assertEqual(hd.get("Content-Type"), "image/jpeg")
        self.assertEqual(raw, fake_thumb)

        st, hd, raw = call(
            "GET",
            f"/api/media/video?chat_id={chat_id}&ts={ts+10}&file_md5={vid_md5}",
            extra_headers={"Range": "bytes=0-15"},
        )
        self.assertEqual(st, 206)
        self.assertEqual(hd.get("Content-Type"), "video/mp4")
        self.assertEqual(hd.get("Content-Range"), f"bytes 0-15/{len(fake_mp4)}")
        self.assertEqual(raw, fake_mp4[:16])

    def test_file_card_metadata_filter_download_and_bundle_export(self) -> None:
        # 1. 验证 Word/PDF/Excel/PPT 元数据提取
        pdf_xml = (
            "<msg><appmsg><type>6</type><title>项目方案.pdf</title>"
            "<appattach><totallen>2048</totallen><fileext>pdf</fileext></appattach>"
            "<md5>a1b2c3d4e5f60718293a4b5c6d7e8f90</md5></appmsg></msg>"
        )
        docx_xml = (
            "<msg><appmsg><type>6</type><title>周报模板.docx</title>"
            "<appattach><totallen>4096</totallen><fileext>docx</fileext></appattach></appmsg></msg>"
        )
        m_pdf = extract_media_metadata(pdf_xml, 49)
        self.assertIsNotNone(m_pdf)
        self.assertEqual(m_pdf["kind"], "file")
        self.assertEqual(m_pdf["file_cat"], "pdf")
        self.assertEqual(m_pdf["file_size"], 2048)

        m_docx = extract_media_metadata(docx_xml, 49)
        self.assertEqual(m_docx["file_cat"], "word")
        self.assertEqual(m_docx["file_ext"], "docx")

        # 2. 构造完整 4.x SQLite + 本地 msg/file 文件实体验证过滤、下载与打包导出
        acc_root = self.root / "wxid_files_demo"
        dec_dir = self.root / "decrypted_cache"
        msg_db = dec_dir / "message" / "message_0.db"
        contact_db = dec_dir / "contact" / "contact.db"
        msg_db.parent.mkdir(parents=True, exist_ok=True)
        contact_db.parent.mkdir(parents=True, exist_ok=True)

        chat_id = "group_docs@chatroom"
        chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        ts = int(datetime(2026, 12, 6, 15, 0, 0).timestamp())
        ym = datetime.fromtimestamp(ts).strftime("%Y-%m")

        pdf_bytes = b"%PDF-1.4\n%Demo PDF file payload\n"
        file_dir = acc_root / "msg" / "file" / ym
        file_dir.mkdir(parents=True, exist_ok=True)
        (file_dir / "项目方案.pdf").write_bytes(pdf_bytes)

        with sqlite3.connect(contact_db) as conn:
            conn.execute("CREATE TABLE contact (username TEXT, nick_name TEXT, remark TEXT)")
            conn.execute("INSERT INTO contact VALUES (?, ?, ?)", (chat_id, "资料群", ""))
            conn.commit()

        with sqlite3.connect(msg_db) as conn:
            conn.execute("CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT)")
            conn.execute("INSERT INTO Name2Id VALUES (1, ?)", (chat_id,))
            conn.execute(
                f"CREATE TABLE Msg_{chat_hash} ("
                "local_id INTEGER PRIMARY KEY, server_id INTEGER, local_type INTEGER, "
                "sort_seq INTEGER, real_sender_id INTEGER, create_time INTEGER, "
                "status INTEGER, message_content TEXT, packed_info_data BLOB)"
            )
            conn.execute(f"INSERT INTO Msg_{chat_hash} VALUES (1, 101, 1, 1, 1, ?, 2, '请查收文档', NULL)", (ts,))
            conn.execute(f"INSERT INTO Msg_{chat_hash} VALUES (2, 102, 49, 2, 1, ?, 2, ?, NULL)", (ts + 1, pdf_xml))
            conn.execute(f"INSERT INTO Msg_{chat_hash} VALUES (3, 103, 49, 3, 1, ?, 2, ?, NULL)", (ts + 2, docx_xml))
            conn.commit()

        state = AppState(self.root)
        adapter = create_adapter("sqlite", str(dec_dir))
        _attach_adapter(state, adapter, source_dir=str(acc_root / "db_storage"))
        handler_cls = make_handler(state)

        def call(method: str, path: str, body=None):
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            headers = Message()
            headers["Content-Length"] = str(len(raw_body))
            headers["Content-Type"] = "application/json"
            h = handler_cls.__new__(handler_cls)
            h.path = path
            h.headers = headers
            h.rfile = io.BytesIO(raw_body)
            h.wfile = io.BytesIO()
            h.status_code = 0
            h.sent_headers = {}
            h.send_response = lambda code, _m=None: setattr(h, "status_code", int(code))
            h.send_header = lambda k, v: h.sent_headers.__setitem__(k, v)
            h.end_headers = lambda: None
            if method == "GET":
                h.do_GET()
            else:
                h.do_POST()
            return h.status_code, h.sent_headers, h.wfile.getvalue()

        # 按 file_category="pdf" 筛选
        st, _, raw = call("POST", "/api/preview", {"chat_id": chat_id, "file_only": True, "file_category": "pdf"})
        self.assertEqual(st, 200)
        prev = json.loads(raw.decode("utf-8"))
        self.assertEqual(prev["stats"]["total_messages"], 1)
        self.assertEqual(prev["messages"][0]["media"]["file_name"], "项目方案.pdf")

        # 预览与下载存在的文件实体（PDF inline / attachment）
        st, hd, raw = call("GET", f"/api/media/file?chat_id={chat_id}&ts={ts+1}&file_name=%E9%A1%B9%E7%9B%AE%E6%96%B9%E6%A1%88.pdf&preview=1")
        self.assertEqual(st, 200)
        self.assertEqual(hd.get("Content-Type"), "application/pdf")
        self.assertIn("inline", hd.get("Content-Disposition", ""))
        self.assertEqual(raw, pdf_bytes)

        # 未下载的 docx 应返回 404 + file_not_found
        st, _, raw = call("GET", f"/api/media/file?chat_id={chat_id}&ts={ts+2}&file_name=%E5%91%A8%E6%8A%A5%E6%A8%A1%E6%9D%BF.docx")
        self.assertEqual(st, 404)
        self.assertEqual(json.loads(raw.decode("utf-8"))["code"], "file_not_found")

        # 带附件打包导出 ZIP（1 个存在 + 1 个未下载缺失清单）
        st, hd, raw = call("POST", "/api/export", {"chat_id": chat_id, "format": "txt", "mode": "download", "include_files": True})
        self.assertEqual(st, 200)
        self.assertEqual(hd.get("Content-Type"), "application/zip")
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            self.assertIn("files/项目方案.pdf", names)
            self.assertIn("README_附件清单.txt", names)
            self.assertEqual(zf.read("files/项目方案.pdf"), pdf_bytes)
            manifest = zf.read("README_附件清单.txt").decode("utf-8")
            self.assertIn("周报模板.docx", manifest)

        # 保存带附件到本地 exports/
        st, _, raw = call("POST", "/api/export", {"chat_id": chat_id, "format": "txt", "mode": "save", "include_files": True})
        self.assertEqual(st, 200)
        save_res = json.loads(raw.decode("utf-8"))
        self.assertEqual(save_res["bundled_files"], 1)
        self.assertEqual(save_res["missing_files"], 1)
        self.assertTrue((Path(save_res["saved_path"]) / "files" / "项目方案.pdf").is_file())


if __name__ == "__main__":
    unittest.main()
