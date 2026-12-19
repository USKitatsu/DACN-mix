# ==============================================================================
# tests/test_wazuh_integration.py - Integration Test cho Wazuh Webhook Server
# Kiểm tra: Xác thực Token, Validate Schema, Phản hồi tức thời HTTP 200 và FIFO Queue
# ==============================================================================

import os
import ssl
import sys
import json
import tempfile
import time
import unittest
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from integrations.wazuh_listener import WazuhWebhookServer, WAZUH_ALERTS_FILE
from scripts.generate_webhook_tls import generate_self_signed_cert

TEST_AUTH_TOKEN = "test-webhook-token-for-unit-suite-only"


def send_test_alert(alert_type="bruteforce", src_ip="192.168.56.102", target_user="root", host="127.0.0.1", port=5000, auth_token=None):
    payload = {
        "timestamp": datetime.now().isoformat(),
        "rule": {
            "level": 10,
            "description": "sshd: brute force trying to get access to the system.",
            "id": "5712",
            "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
            "groups": ["syslog", "sshd", "authentication_failures"]
        },
        "agent": {"id": "001", "name": "ubuntu-lab", "ip": "192.168.56.101"},
        "manager": {"name": "wazuh-manager"},
        "data": {"srcip": src_ip, "dstuser": target_user},
        "full_log": f"Oct 24 16:00:00 ubuntu-lab sshd[28491]: Failed password for {target_user} from {src_ip} port 54321 ssh2"
    }
    url = f"http://{host}:{port}/api/v1/wazuh-alert"
    headers = {"Content-Type": "application/json"}
    if auth_token:
        headers["X-SOC-Token"] = auth_token

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers
    )
    with urllib.request.urlopen(req, timeout=3) as resp:
        return {
            "status": "ok",
            "code": resp.getcode(),
            "response": json.loads(resp.read().decode("utf-8"))
        }


class TestWazuhIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls._orig_runs_dir = os.environ.get("SOC_RUNS_DIR")
        os.environ["SOC_RUNS_DIR"] = cls._tmpdir.name
        cls.port = 5056
        cls.server = WazuhWebhookServer(
            host="127.0.0.1",
            port=cls.port,
            auto_block=True,
            test_mode=True,
            auth_token=TEST_AUTH_TOKEN,
        )
        cls.server.start(blocking=False)
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        if cls._orig_runs_dir is None:
            os.environ.pop("SOC_RUNS_DIR", None)
        else:
            os.environ["SOC_RUNS_DIR"] = cls._orig_runs_dir
        cls._tmpdir.cleanup()

    def test_health_endpoint(self):
        url = f"http://127.0.0.1:{self.port}/api/v1/health"
        with urllib.request.urlopen(url, timeout=3) as resp:
            self.assertEqual(resp.getcode(), 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data.get("status"), "healthy")
            self.assertIn("mode", data)
            self.assertIn("queue_size", data)

    def test_unauthorized_request_rejected(self):
        """Request không mang Header X-SOC-Token phải bị từ chối 401."""
        url = f"http://127.0.0.1:{self.port}/api/v1/wazuh-alert"
        payload = {"rule": {"id": "5712", "level": 10}}
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}  # Không có token
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=3)
        self.assertEqual(ctx.exception.code, 401)

    def test_invalid_schema_rejected(self):
        """Payload sai cấu trúc (level = 99) phải bị trả về HTTP 422."""
        url = f"http://127.0.0.1:{self.port}/api/v1/wazuh-alert"
        payload = {"rule": {"id": "5712", "level": 99}}
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-SOC-Token": TEST_AUTH_TOKEN
            }
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=3)
        self.assertEqual(ctx.exception.code, 422)

    @patch("integrations.wazuh_listener.investigate")
    @patch("integrations.wazuh_listener.send_alert_email")
    def test_authorized_and_queued_alert(self, mock_email, mock_investigate):
        """Request hợp lệ có Token phải trả về 200 tức thời và được đưa vào hàng đợi."""
        mock_investigate.return_value = {
            "model": "qwen3:4b",
            "conclusion": {
                "verdict": "malicious_activity_likely",
                "severity": "high",
                "confidence": "high",
                "summary": "Phát hiện dò mật khẩu SSH từ 192.168.56.102",
                "evidence": ["Wazuh rule 5712"],
                "recommended_actions": ["Chặn IP 192.168.56.102"]
            }
        }
        mock_email.return_value = {"status": "skipped", "preview_path": "runs/alerts/test.html"}

        t0 = time.time()
        res = send_test_alert(
            alert_type="bruteforce",
            src_ip="192.168.56.102",
            target_user="root",
            host="127.0.0.1",
            port=self.port,
            auth_token=TEST_AUTH_TOKEN
        )
        elapsed_http = time.time() - t0

        # Phản hồi HTTP 200 cực nhanh (<0.1s) do xử lý qua hàng đợi
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["code"], 200)
        self.assertLess(elapsed_http, 0.2)
        self.assertEqual(res["response"]["status"], "accepted")
        self.assertIn("queue_position", res["response"])

        # Đợi worker thread hoàn tất
        time.sleep(0.5)
        self.assertTrue((Path(self._tmpdir.name) / "wazuh_alerts.jsonl").exists())

    def test_alerts_endpoint_requires_auth(self):
        """GET /api/v1/alerts bắt buộc phải xác thực Token (401 nếu thiếu, 200 nếu hợp lệ)."""
        url = f"http://127.0.0.1:{self.port}/api/v1/alerts"
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(url, timeout=3)
        self.assertEqual(ctx.exception.code, 401)

        req = urllib.request.Request(url, headers={"X-SOC-Token": TEST_AUTH_TOKEN})
        with urllib.request.urlopen(req, timeout=3) as resp:
            self.assertEqual(resp.getcode(), 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("alerts", data)

    def test_fail_closed_when_token_empty(self):
        """Khi server không được cấu hình auth token (rỗng), phải từ chối 401 Fail-Closed."""
        srv = WazuhWebhookServer(host="127.0.0.1", port=5057, auto_block=True, test_mode=True, auth_token="")
        srv.start(blocking=False)
        time.sleep(0.3)
        try:
            req = urllib.request.Request(
                "http://127.0.0.1:5057/api/v1/wazuh-alert",
                data=json.dumps({"rule": {"id": "5712", "level": 10}}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=3)
            self.assertEqual(ctx.exception.code, 401)
        finally:
            srv.stop()

    def test_https_tls_webhook_end_to_end(self):
        """Kiểm chứng kênh Webhook HTTPS TLSv1.2+ với chứng chỉ SAN tự ký và xác thực SSL context."""
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path = os.path.join(tmpdir, "cert.pem")
            key_path = os.path.join(tmpdir, "key.pem")
            generate_self_signed_cert(cert_path=cert_path, key_path=key_path, hosts=["127.0.0.1", "localhost"], force=True)

            tls_srv = WazuhWebhookServer(
                host="127.0.0.1",
                port=5058,
                auto_block=True,
                test_mode=True,
                auth_token=TEST_AUTH_TOKEN,
                tls_cert=cert_path,
                tls_key=key_path,
            )
            tls_srv.start(blocking=False)
            time.sleep(0.3)
            try:
                ssl_ctx = ssl.create_default_context(cafile=cert_path)
                req = urllib.request.Request(
                    "https://127.0.0.1:5058/api/v1/wazuh-alert",
                    data=json.dumps({"rule": {"id": "5760", "level": 5}, "data": {"srcip": "198.51.100.70", "dstuser": "ubuntu"}, "full_log": "Failed password for ubuntu from 198.51.100.70"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-SOC-Token": TEST_AUTH_TOKEN},
                )
                with urllib.request.urlopen(req, timeout=3, context=ssl_ctx) as resp:
                    self.assertEqual(resp.getcode(), 200)
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body.get("status"), "accepted")
            finally:
                tls_srv.stop()


if __name__ == "__main__":
    unittest.main()
