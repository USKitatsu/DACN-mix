#!/usr/bin/env python3
"""
tests/test_telegram_bot.py - Kiểm thử 100% offline Telegram Bot Cảnh báo & Duyệt Phản ứng HITL.
Sử dụng token giả ngắn "12345:MOCK_TEST_TOKEN" (không khớp regex secret thật) và mock httpx client.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.policy_engine import load_active_blocks, save_active_block
from integrations import telegram_bot as tg


class _FakeResp:
    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self._data = data if data is not None else {"ok": True, "result": {"message_id": 42}}

    def json(self):
        return self._data


class _FakeHttpClient:
    def __init__(self, get_data=None):
        self.posts = []
        self.gets = []
        self._get_data = get_data or {"ok": True, "result": []}

    def post(self, url, json=None, timeout=10.0):
        self.posts.append({"url": url, "json": json or {}})
        return _FakeResp(200, {"ok": True, "result": {"message_id": 101}})

    def get(self, url, params=None, timeout=30.0):
        self.gets.append({"url": url, "params": params or {}})
        return _FakeResp(200, self._get_data)


class TestTelegramHITLBot(unittest.TestCase):
    MOCK_ENV = {
        "TELEGRAM_ALERT_ENABLED": "true",
        "TELEGRAM_BOT_TOKEN": "12345:MOCK_TEST_TOKEN",
        "TELEGRAM_CHAT_ID": "999001",
        "TELEGRAM_ALLOWED_CHAT_IDS": "999001,999002",
    }

    def test_01_build_message_tier1_blocked_and_xss_escape(self):
        alert = {
            "rule": "NIDS:DOS_SYN_Hping",
            "src_ip": "198.51.100.77",
            "user": "<script>alert(1)</script>",
            "nids": {
                "predicted_label": "DOS_SYN_Hping",
                "confidence": 0.994,
                "mitre_id": ["T1498"],
                "shap_explanation": {
                    "top_contributions": [
                        {"feature": "fwd_pkts_payload.min", "raw_value": 120, "shap_value": 0.712},
                    ]
                },
            },
        }
        resp_info = {"action": "block_ip", "status": "blocked", "target_ip": "198.51.100.77", "ttl_minutes": 15}
        text, markup = tg.build_telegram_alert_message(alert, response_info=resp_info, stage="tier1")
        self.assertIn("TẦNG 0/1", text)
        self.assertIn("TTL 15 phút", text)
        self.assertIn("raw margin", text)
        self.assertIn("NIST-PB-04", text)
        self.assertNotIn("<script>alert(1)</script>", text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertIsNotNone(markup)
        cbs = [btn["callback_data"] for btn in markup["inline_keyboard"][0]]
        self.assertEqual(cbs, ["unblock:198.51.100.77", "keep:198.51.100.77"])

    def test_02_build_message_protected_ip_has_no_block_button(self):
        alert = {"rule": "wazuh_rule_5402", "src_ip": "192.168.56.1", "user": "soc_admin"}
        resp_info = {"action": "none", "status": "none", "target_ip": "192.168.56.1"}
        text, markup = tg.build_telegram_alert_message(alert, response_info=resp_info, stage="tier2")
        self.assertIn("TẦNG 2", text)
        self.assertIn("PROTECTED_IPS", text)
        self.assertIsNone(markup)

    def test_03_send_alert_disabled_and_enabled_mock(self):
        with patch.dict(os.environ, {"TELEGRAM_ALERT_ENABLED": "false"}, clear=False):
            res_skip = tg.send_telegram_alert({"rule": "x", "src_ip": "198.51.100.1"})
            self.assertEqual(res_skip["status"], "skipped")

        fake = _FakeHttpClient()
        with patch.dict(os.environ, self.MOCK_ENV, clear=False):
            res_ok = tg.send_telegram_alert(
                {"rule": "wazuh_rule_5763", "src_ip": "198.51.100.50", "user": "ubuntu"},
                response_info={"action": "none", "status": "pending_approval", "target_ip": "198.51.100.50"},
                http_client=fake,
            )
        self.assertEqual(res_ok["status"], "sent")
        self.assertEqual(res_ok["message_id"], 101)
        self.assertEqual(len(fake.posts), 1)
        payload = fake.posts[0]["json"]
        self.assertEqual(payload["chat_id"], "999001")
        self.assertIn("reply_markup", payload)
        self.assertEqual(payload["reply_markup"]["inline_keyboard"][0][0]["callback_data"], "block:198.51.100.50")

    def test_04_detect_telegram_chat_id(self):
        fake = _FakeHttpClient(get_data={
            "ok": True,
            "result": [
                {"update_id": 1, "message": {"chat": {"id": 888777, "username": "thang_soc", "first_name": "Thang"}, "text": "/start"}},
                {"update_id": 2, "message": {"chat": {"id": 888777, "username": "thang_soc", "first_name": "Thang"}, "text": "hi"}},
            ],
        })
        res = tg.detect_telegram_chat_id(bot_token="12345:MOCK_TEST_TOKEN", http_client=fake)
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["chats"]), 1)
        self.assertEqual(res["chats"][0]["chat_id"], "888777")

    def test_05_callback_authorization_and_policy_guardrails(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {**self.MOCK_ENV, "SOC_RUNS_DIR": tmpdir}, clear=False):
                fake = _FakeHttpClient()
                save_active_block("198.51.100.77", ttl_minutes=15, reason="test", log_dir=tmpdir)

                # Unauthorized chat_id -> rejected fail-closed, block remains intact!
                unauth_cb = {
                    "id": "cb-1",
                    "data": "unblock:198.51.100.77",
                    "message": {"chat": {"id": 666666}, "message_id": 10, "text": "alert"},
                }
                res_unauth = tg.handle_telegram_callback(unauth_cb, test_mode=True, http_client=fake)
                self.assertFalse(res_unauth["ok"])
                self.assertEqual(res_unauth["status"], "unauthorized")
                self.assertIn("198.51.100.77", load_active_blocks(tmpdir))

                # Authorized unblock -> removes active block & edits message clearing keyboard
                ok_unblock_cb = {
                    "id": "cb-2",
                    "data": "unblock:198.51.100.77",
                    "message": {"chat": {"id": 999001}, "message_id": 10, "text": "alert"},
                }
                with patch("integrations.telegram_bot.record_audit_log") as mock_audit:
                    res_unb = tg.handle_telegram_callback(ok_unblock_cb, test_mode=True, http_client=fake)
                self.assertTrue(res_unb["ok"])
                self.assertEqual(res_unb["status"], "unblocked")
                self.assertNotIn("198.51.100.77", load_active_blocks(tmpdir))
                mock_audit.assert_called_once()
                edit_calls = [p for p in fake.posts if p["url"].endswith("/editMessageText")]
                self.assertEqual(len(edit_calls), 1)
                self.assertEqual(edit_calls[0]["json"]["reply_markup"], {"inline_keyboard": []})

                # Authorized attempt to block PROTECTED_IP 192.168.56.1 -> DENIED by PolicyEngine!
                prot_cb = {
                    "id": "cb-3",
                    "data": "block:192.168.56.1",
                    "message": {"chat": {"id": 999001}, "message_id": 11, "text": "alert"},
                }
                with patch("integrations.telegram_bot.record_audit_log"):
                    res_prot = tg.handle_telegram_callback(prot_cb, test_mode=True, http_client=fake)
                self.assertFalse(res_prot["ok"])
                self.assertEqual(res_prot["status"], "rejected")
                self.assertNotIn("192.168.56.1", load_active_blocks(tmpdir))

                # Authorized block on attacker IP -> succeeds in test_mode and saves TTL 15m
                blk_cb = {
                    "id": "cb-4",
                    "data": "block:198.51.100.88",
                    "message": {"chat": {"id": 999002}, "message_id": 12, "text": "alert"},
                }
                with patch("integrations.telegram_bot.record_audit_log"):
                    res_blk = tg.handle_telegram_callback(blk_cb, test_mode=True, http_client=fake)
                self.assertTrue(res_blk["ok"])
                self.assertEqual(res_blk["status"], "blocked")
                self.assertIn("198.51.100.88", load_active_blocks(tmpdir))

                # Keep confirmation
                keep_cb = {
                    "id": "cb-5",
                    "data": "keep:198.51.100.88",
                    "message": {"chat": {"id": 999001}, "message_id": 13, "text": "alert"},
                }
                with patch("integrations.telegram_bot.record_audit_log"):
                    res_keep = tg.handle_telegram_callback(keep_cb, test_mode=True, http_client=fake)
                self.assertTrue(res_keep["ok"])
                self.assertEqual(res_keep["status"], "kept")

    def test_06_commands_status_and_blocks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rdir = Path(tmpdir)
            (rdir / "run_20270101_040000.json").write_text(json.dumps({"conclusion": {}}), encoding="utf-8")
            save_active_block("198.51.100.99", ttl_minutes=15, reason="demo", log_dir=tmpdir)
            fake = _FakeHttpClient()

            with patch.dict(os.environ, {**self.MOCK_ENV, "SOC_RUNS_DIR": tmpdir}, clear=False):
                # Unauthorized rejected
                r_unauth = tg.handle_telegram_command(
                    {"chat": {"id": 123}, "text": "/status"}, http_client=fake
                )
                self.assertEqual(r_unauth["status"], "unauthorized")

                # /status
                r_stat = tg.handle_telegram_command(
                    {"chat": {"id": 999001}, "text": "/status"}, http_client=fake
                )
                self.assertTrue(r_stat["ok"])
                self.assertIn("IP đang chặn UFW: <b>1</b>", r_stat["text"])

                # /blocks returns inline unblock button
                r_blk = tg.handle_telegram_command(
                    {"chat": {"id": 999001}, "text": "/blocks"}, http_client=fake
                )
                self.assertTrue(r_blk["ok"])
                self.assertIn("198.51.100.99", r_blk["text"])
                self.assertEqual(
                    r_blk["reply_markup"]["inline_keyboard"][0][0]["callback_data"],
                    "unblock:198.51.100.99",
                )


if __name__ == "__main__":
    unittest.main()
