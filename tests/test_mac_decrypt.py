"""密文解密、macOS 取密集成（wechat-chatlog-decrypt-export / chatlog-keeper）与 CLI 测试。"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from email.message import Message
from pathlib import Path

from app import main as cli_main
from wx_exporter.adapters import create_adapter, create_demo_database
from wx_exporter.data_paths import (
    PACKAGE_PROJECT_ROOT,
    get_decrypted_cache_dir,
    get_exports_dir,
    get_key_store_path,
    migrate_legacy_project_data,
    resolve_runtime_dir,
)
from wx_exporter.decryptor import (
    _sqlcipher_params,
    decrypt_wechat_directory,
    verify_key_against_db,
)
from wx_exporter.mac_key_extractor import (
    find_chatlog_keeper_keys,
    infer_account_and_data_root,
    inspect_wechat_entitlements,
    patch_chatlog_keeper_whitelist,
)
from wx_exporter.mac_provider import detect_third_party_providers
from wx_exporter.web_ui import AppState, make_handler


def _create_reserved_demo_db(dst_db: Path, cipher_version: int = 4) -> Path:
    """构造预留 SQLCipher reserve 空间（80B/48B）的标准 SQLite 演示库。"""
    _, _, reserve, _ = _sqlcipher_params(cipher_version)
    src_db = create_demo_database(dst_db.parent / f"_{dst_db.stem}_src.db")
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    if dst_db.exists():
        dst_db.unlink()

    conn = sqlite3.connect(dst_db)
    conn.execute("PRAGMA page_size = 4096;")
    conn.execute("CREATE TABLE _init(a INT);")
    conn.execute("DROP TABLE _init;")
    conn.commit()
    conn.close()

    raw = bytearray(dst_db.read_bytes())
    raw[20] = reserve
    struct.pack_into(">H", raw, 105, 4096 - reserve)
    dst_db.write_bytes(bytes(raw))

    with sqlite3.connect(src_db) as sconn, sqlite3.connect(dst_db) as dconn:
        sql_script = "\n".join(sconn.iterdump())
        dconn.executescript(sql_script)
    return dst_db


def _encrypt_sqlite_to_sqlcipher(plain_db: Path, dst_db: Path, raw_key: bytes, cipher_version: int = 4) -> None:
    """使用系统 openssl 构造标准 SQLCipher 3 / 4 测试密文库（用于端到端解密验证）。"""
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise unittest.SkipTest("未找到 openssl，跳过真实密文加解密测试")

    raw = plain_db.read_bytes()
    page_size = 4096
    pad = (-len(raw)) % page_size
    if pad:
        raw += b"\x00" * pad

    salt = os.urandom(16)
    kdf_iter, hash_name, reserve, _hmac_len = _sqlcipher_params(cipher_version)
    enc_key = hashlib.pbkdf2_hmac(hash_name, raw_key, salt, kdf_iter, dklen=32)
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac(hash_name, enc_key, mac_salt, 2, dklen=32)

    out = bytearray()
    total_pages = len(raw) // page_size
    iv_offset = page_size - reserve

    for idx in range(total_pages):
        pg = raw[idx * page_size : (idx + 1) * page_size]
        iv = os.urandom(16)
        plaintext = pg[16:iv_offset] if idx == 0 else pg[:iv_offset]
        proc = subprocess.run(
            [
                openssl_bin,
                "enc",
                "-aes-256-cbc",
                "-e",
                "-nopad",
                "-K",
                enc_key.hex(),
                "-iv",
                iv.hex(),
            ],
            input=plaintext,
            capture_output=True,
            check=True,
        )
        ct = proc.stdout
        mac_input = ct + iv
        hm = hmac.new(mac_key, mac_input, hash_name)
        hm.update((idx + 1).to_bytes(4, "little"))
        digest = hm.digest()
        reserve_pad = b"\x00" * (reserve - 16 - len(digest))

        if idx == 0:
            out.extend(salt)
        out.extend(ct)
        out.extend(iv)
        out.extend(digest)
        out.extend(reserve_pad)

    dst_db.parent.mkdir(parents=True, exist_ok=True)
    dst_db.write_bytes(bytes(out))


class MacDecryptIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.plain_db_v4 = _create_reserved_demo_db(self.root / "plain_demo_v4.db", cipher_version=4)
        self.plain_db_v3 = _create_reserved_demo_db(self.root / "plain_demo_v3.db", cipher_version=3)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_sqlcipher4_and_3_roundtrip_and_cli_decrypt(self) -> None:
        raw_key = os.urandom(32)
        hex_key = raw_key.hex()
        wrong_key = os.urandom(32)

        acc_dir = self.root / "xwechat_files" / "wxid_test_1234" / "db_storage"
        enc_db4 = acc_dir / "message" / "message_0.db"
        _encrypt_sqlite_to_sqlcipher(self.plain_db_v4, enc_db4, raw_key, cipher_version=4)

        self.assertTrue(verify_key_against_db(enc_db4, raw_key, cipher_version=4))
        self.assertFalse(verify_key_against_db(enc_db4, wrong_key, cipher_version=4))
        self.assertFalse(verify_key_against_db(enc_db4, raw_key, cipher_version=3))

        # 写入 .key 文件格式，验证 CLI decrypt 与可读性（隔离 PROJECT_ROOT 防止污染项目根目录配置）
        key_file = self.root / "account.key"
        key_file.write_text(hex_key + "\n", encoding="utf-8")
        out_dir = self.root / "decrypted_out"

        with patch("app.PROJECT_ROOT", self.root):
            rc = cli_main(
                [
                    "decrypt",
                    "--source-dir",
                    str(acc_dir),
                    "--key",
                    str(key_file),
                    "--out",
                    str(out_dir),
                ]
            )
        self.assertEqual(rc, 0)

        adapter = create_adapter("sqlite", str(out_dir))
        self.assertEqual(len(adapter.list_chats()), 5)

        # 同时验证 SQLCipher 3 解密
        v3_dir = self.root / "v3_msg"
        enc_db3 = v3_dir / "MSG0.db"
        _encrypt_sqlite_to_sqlcipher(self.plain_db_v3, enc_db3, raw_key, cipher_version=3)
        self.assertTrue(verify_key_against_db(enc_db3, raw_key, cipher_version=3))
        res3 = decrypt_wechat_directory(str(v3_dir), self.root / "v3_out", hex_key, cipher_version="3")
        self.assertEqual(res3["decrypted_count"], 1)
        self.assertEqual(len(create_adapter("sqlite", str(self.root / "v3_out")).list_chats()), 5)

    def test_entitlement_validation_and_whitelist_patching(self) -> None:
        valid_ents = {
            "com.apple.application-identifier": "5A4RE8SF68.com.tencent.xinWeChat",
            "com.apple.developer.team-identifier": "5A4RE8SF68",
            "com.apple.security.app-sandbox": True,
            "com.apple.security.application-groups": ["5A4RE8SF68.com.tencent.xinWeChat"],
        }
        self.assertEqual(inspect_wechat_entitlements(valid_ents), [])

        bad_ents = dict(valid_ents)
        bad_ents["com.apple.private.tcc.allow"] = ["kTCCServiceScreenCapture"]
        problems = inspect_wechat_entitlements(bad_ents)
        self.assertTrue(any("受限声明" in p for p in problems))

        mock_py = self.root / "macos_debug_app.py"
        mock_py.write_text(
            "_WECHAT_AD_HOC_POLICIES = {\n"
            '    ("4.1.15", "270102"): _WeChatAdHocPolicy(True, True),\n'
            "}\n",
            encoding="utf-8",
        )
        self.assertEqual(patch_chatlog_keeper_whitelist(mock_py, "4.2.0", "270416"), "patched")
        self.assertIn('("4.2.0", "270416"): _WeChatAdHocPolicy(True, True),', mock_py.read_text(encoding="utf-8"))
        self.assertEqual(patch_chatlog_keeper_whitelist(mock_py, "4.2.0", "270416"), "already_ok")

    def test_chatlog_keeper_key_discovery_and_provider_detection(self) -> None:
        raw_key = os.urandom(32)
        db_dir = self.root / "xwechat_files" / "wxid_alice_999" / "db_storage"
        enc_db = db_dir / "contact" / "contact.db"
        _encrypt_sqlite_to_sqlcipher(self.plain_db_v4, enc_db, raw_key, cipher_version=4)

        account, data_root = infer_account_and_data_root(str(db_dir))
        self.assertEqual(account, "wxid_alice_999")
        self.assertEqual(data_root, (self.root / "xwechat_files").resolve())

        secrets_dir = self.root / "ck_secrets"
        acc_dir = secrets_dir / "wechat_accounts"
        acc_dir.mkdir(parents=True, exist_ok=True)

        # 放一个错误密钥 + 一个正确账号哈希密钥，应只返回验真通过的密钥
        (acc_dir / "wrong.key").write_text(os.urandom(32).hex(), encoding="utf-8")
        digest = hashlib.sha256(account.encode("utf-8")).hexdigest()
        good_key_path = acc_dir / f"{digest}.key"
        good_key_path.write_text(raw_key.hex(), encoding="utf-8")

        found = find_chatlog_keeper_keys(str(db_dir), secrets_dir=secrets_dir)
        self.assertEqual(found, [good_key_path.resolve()])

        # 验证 third_party/wechat-chatlog-decrypt-export 插件槽位检测
        proj = self.root / "proj"
        script = proj / "third_party" / "wechat-chatlog-decrypt-export" / "scripts" / "macos_extract_key.sh"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text("#!/bin/bash\n", encoding="utf-8")
        providers = detect_third_party_providers(proj)
        self.assertEqual(len(providers), 1)
        self.assertEqual(providers[0]["id"], "wechat-chatlog-decrypt-export")
        self.assertTrue(providers[0]["recommended"])
        self.assertEqual(Path(str(providers[0]["script_path"])), script.resolve())

    def test_web_ui_mac_env_and_auto_unlock_with_key_file(self) -> None:
        raw_key = os.urandom(32)
        db_dir = self.root / "xwechat_files" / "wxid_bob_001" / "db_storage"
        enc_db = db_dir / "message" / "message_0.db"
        _encrypt_sqlite_to_sqlcipher(self.plain_db_v4, enc_db, raw_key, cipher_version=4)

        # 模拟用户通过第三方工具产出了 all_keys.json 放在项目根目录下
        keys_json = self.root / "all_keys.json"
        keys_json.write_text(
            json.dumps({"message/message_0.db": {"enc_key": raw_key.hex()}}),
            encoding="utf-8",
        )

        state = AppState(self.root)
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
            h.send_response = lambda code, _m=None: setattr(h, "status_code", int(code))
            h.send_header = lambda _k, _v: None
            h.end_headers = lambda: None
            if method == "GET":
                h.do_GET()
            else:
                h.do_POST()
            return h.status_code, json.loads(h.wfile.getvalue().decode("utf-8"))

        status, env_payload = call("GET", "/api/mac-env")
        self.assertEqual(status, 200)
        self.assertIn("supported", env_payload)
        self.assertIn("summary", env_payload)

        status, unlock_payload = call(
            "POST",
            "/api/auto-unlock",
            {"source_dir": str(db_dir), "cipher_version": "4"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(unlock_payload["ok"])
        self.assertEqual(unlock_payload["chat_count"], 5)
        self.assertIsNotNone(state.adapter)

    def test_auto_unlock_dispatches_by_platform(self) -> None:
        raw_key = os.urandom(32)
        db_dir = self.root / "xwechat_files" / "wxid_os_001" / "db_storage"
        enc_db = db_dir / "message" / "message_0.db"
        _encrypt_sqlite_to_sqlcipher(self.plain_db_v4, enc_db, raw_key, cipher_version=4)

        def invoke_auto_unlock(os_name: str):
            proj = self.root / f"proj_{os_name}"
            proj.mkdir(parents=True, exist_ok=True)
            state = AppState(proj)
            handler_cls = make_handler(state)
            raw_body = json.dumps(
                {"source_dir": str(db_dir), "cipher_version": "4", "auto_extract": True}
            ).encode("utf-8")
            headers = Message()
            headers["Content-Length"] = str(len(raw_body))
            headers["Content-Type"] = "application/json"
            h = handler_cls.__new__(handler_cls)
            h.path = "/api/auto-unlock"
            h.headers = headers
            h.rfile = io.BytesIO(raw_body)
            h.wfile = io.BytesIO()
            h.status_code = 0
            h.send_response = lambda code, _m=None: setattr(h, "status_code", int(code))
            h.send_header = lambda _k, _v: None
            h.end_headers = lambda: None
            with patch("platform.system", return_value=os_name):
                h.do_POST()
            return h.status_code, json.loads(h.wfile.getvalue().decode("utf-8"))

        fake_ret = {"ok": True, "hex_key": raw_key.hex(), "cipher_version": "4", "method": "mock"}
        with patch("wx_exporter.web_ui.extract_macos_wechat_key", return_value=fake_ret) as m_mac, \
             patch("wx_exporter.web_ui.extract_windows_wechat_key") as m_win:
            st, res = invoke_auto_unlock("Darwin")
            self.assertEqual(st, 200)
            self.assertTrue(res["ok"])
            m_mac.assert_called_once()
            m_win.assert_not_called()

        with patch("wx_exporter.web_ui.extract_windows_wechat_key", return_value=fake_ret) as m_win2, \
             patch("wx_exporter.web_ui.extract_macos_wechat_key") as m_mac2:
            st, res = invoke_auto_unlock("Windows")
            self.assertEqual(st, 200)
            self.assertTrue(res["ok"])
            self.assertEqual(res["method"], "windows_auto")
            m_win2.assert_called_once()
            m_mac2.assert_not_called()

    def test_external_runtime_dir_and_migration(self) -> None:
        # 1. 默认包工程目录映射到工程之外的用户应用数据目录
        resolved_pkg = resolve_runtime_dir(PACKAGE_PROJECT_ROOT)
        self.assertNotEqual(resolved_pkg, PACKAGE_PROJECT_ROOT)
        self.assertFalse(str(resolved_pkg).startswith(str(PACKAGE_PROJECT_ROOT)))

        # 2. 显式传入独立测试根目录时保持隔离
        isolated = self.root / "isolated_test_root"
        isolated.mkdir(parents=True, exist_ok=True)
        self.assertEqual(resolve_runtime_dir(isolated), isolated.resolve())
        self.assertEqual(get_exports_dir(isolated), isolated.resolve() / "exports")

        # 3. 通过 WX_EXPORTER_DATA_DIR 指定外部目录并验证迁移逻辑
        fake_proj = self.root / "fake_proj"
        ext_data = self.root / "ext_data"
        (fake_proj / "decrypted_cache").mkdir(parents=True, exist_ok=True)
        (fake_proj / "decrypted_cache" / "sample.db").write_bytes(b"ok")
        (fake_proj / "exports").mkdir(parents=True, exist_ok=True)
        (fake_proj / "exports" / "chat.txt").write_text("hi", encoding="utf-8")
        legacy_key = fake_proj / ".wx_exporter_keys.json"
        legacy_key.write_text('{"acc": {"hex_key": "00"}}', encoding="utf-8")

        with patch.dict(os.environ, {"WX_EXPORTER_DATA_DIR": str(ext_data)}):
            self.assertEqual(resolve_runtime_dir(PACKAGE_PROJECT_ROOT), ext_data.resolve())
            self.assertEqual(get_decrypted_cache_dir(PACKAGE_PROJECT_ROOT), ext_data.resolve() / "decrypted_cache")
            self.assertEqual(get_key_store_path(PACKAGE_PROJECT_ROOT), ext_data.resolve() / ".wx_exporter_keys.json")
            moved = migrate_legacy_project_data(fake_proj)
            self.assertTrue(moved)

        self.assertFalse(legacy_key.exists())
        self.assertFalse((fake_proj / "decrypted_cache").exists())
        self.assertFalse((fake_proj / "exports").exists())
        migrated_key = ext_data / ".wx_exporter_keys.json"
        self.assertTrue(migrated_key.is_file())
        self.assertEqual((migrated_key.stat().st_mode & 0o777), 0o600)
        self.assertEqual((ext_data / "decrypted_cache" / "sample.db").read_bytes(), b"ok")
        self.assertEqual((ext_data / "exports" / "chat.txt").read_text(encoding="utf-8"), "hi")


if __name__ == "__main__":
    unittest.main()
