#!/usr/bin/env python3
"""
tests/test_correlator_and_hybrid.py - Kiểm thử chuyên sâu:
1. Tương quan tấn công nhiều bước (Dò mật khẩu -> Đăng nhập thành công -> Leo quyền Sudo / FIM).
2. Phát hiện tấn công chậm (Low-and-Slow < 8 lần) vượt mặt ngưỡng Wazuh mặc định.
3. Chống chặn nhầm (Anti-Lockout): Admin gõ sai mật khẩu SSH 8 lần (Rule 5763) hoặc Sudo 3 lần (Rule 5404).
4. Kiến trúc Hybrid Non-Real-Time LLM: Chặn IP <0.1s trong khi LLM chạy bất đồng bộ ở hậu cảnh.
"""

import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core.correlator import KillChainCorrelator
from core.policy_engine import evaluate_action
from integrations.wazuh_listener import WazuhWebhookManager, normalize_wazuh_alert


def _make_wazuh_payload(rule_id: str, level: int, desc: str, src_ip: str, user: str, full_log: str, ts_dt: datetime, srcuser: str = None) -> dict:
    data = {}
    if src_ip:
        data["srcip"] = src_ip
    if user:
        data["dstuser"] = user
    if srcuser:
        data["srcuser"] = srcuser
    return {
        "timestamp": ts_dt.isoformat(),
        "rule": {"id": rule_id, "level": level, "description": desc},
        "agent": {"id": "001", "name": "ubuntu-lab", "ip": "192.168.56.101"},
        "data": data,
        "full_log": full_log,
    }


class TestMultiStepAndAntiLockout(unittest.TestCase):

    def setUp(self):
        self.correlator = KillChainCorrelator(window_sec=300.0)
        self.base_ts = datetime(2026, 11, 12, 10, 0, 0, tzinfo=timezone.utc)

    def test_multistep_low_and_slow_bruteforce_login_sudo_privesc(self):
        """
        Kịch bản: Kẻ tấn công dò mật khẩu CHẬM 4 lần (<8 lần ngưỡng Wazuh) -> Đăng nhập thành công 'ubuntu'
        -> Leo quyền `sudo /bin/su - root` (log sudo KHÔNG mang srcip).
        Hệ thống phải nối chuỗi thành công và truy ngược đúng IP tấn công!
        """
        ip = "198.51.100.40"
        user = "ubuntu"

        # Bước 1: 4 lần sai mật khẩu (Rule 5760, Level 5 -> dưới ngưỡng Wazuh 5763)
        for i in range(4):
            p = _make_wazuh_payload(
                "5760", 5, "sshd: Authentication failed.", ip, user,
                f"Failed password for {user} from {ip} port 500{i} ssh2",
                self.base_ts + timedelta(seconds=i * 3),
            )
            dec = self.correlator.evaluate_event(normalize_wazuh_alert(p), p)
            self.assertEqual(dec.route, "TELEMETRY_ONLY")

        # Bước 2: Đăng nhập thành công trên lần thứ 5 (Rule 5715)
        p_ok = _make_wazuh_payload(
            "5715", 3, "sshd: authentication success.", ip, user,
            f"Accepted password for {user} from {ip} port 5004 ssh2",
            self.base_ts + timedelta(seconds=15),
        )
        dec_ok = self.correlator.evaluate_event(normalize_wazuh_alert(p_ok), p_ok)
        self.assertEqual(dec_ok.route, "MULTISTEP_CONTAINMENT")
        self.assertEqual(dec_ok.kill_chain_stage, 2)
        self.assertEqual(dec_ok.severity, "critical")
        self.assertTrue(dec_ok.should_block_ip)
        self.assertEqual(dec_ok.correlated_ip, ip)
        self.assertEqual(dec_ok.compromised_user, user)

        # Bước 3: Chạy sudo su - (Log sudo KHÔNG chứa srcip!)
        p_sudo = _make_wazuh_payload(
            "5402", 3, "sudo: successful sudo to ROOT.", None, "root",
            f"sudo[9001]: {user} : TTY=pts/1 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/su - root",
            self.base_ts + timedelta(seconds=22),
            srcuser=user,
        )
        dec_sudo = self.correlator.evaluate_event(normalize_wazuh_alert(p_sudo), p_sudo)
        self.assertEqual(dec_sudo.route, "MULTISTEP_CONTAINMENT")
        self.assertEqual(dec_sudo.kill_chain_stage, 3)
        self.assertEqual(dec_sudo.severity, "critical")
        self.assertEqual(dec_sudo.correlated_ip, ip)  # Truy ngược chính xác IP nguồn từ Stage 1/2!
        self.assertIn("T1548.003", dec_sudo.mitre_techniques)

    def test_multistep_compromise_to_fim_backdoor_without_ip(self):
        """
        Kịch bản: Dò pass -> Login 'deploy' -> Sửa /etc/cron.d/backdoor (FIM Rule 550 không có IP/user).
        Correlator phải quy kết về IP tấn công gần nhất vừa compromise.
        """
        ip = "203.0.113.77"
        user = "deploy"
        for i in range(3):
            p = _make_wazuh_payload(
                "5760", 5, "sshd: Authentication failed.", ip, user,
                f"Failed password for {user} from {ip} port 440{i} ssh2",
                self.base_ts + timedelta(seconds=i * 2),
            )
            self.correlator.evaluate_event(normalize_wazuh_alert(p), p)

        p_login = _make_wazuh_payload(
            "5715", 3, "sshd: authentication success.", ip, user,
            f"Accepted password for {user} from {ip} port 4405 ssh2",
            self.base_ts + timedelta(seconds=10),
        )
        dec_login = self.correlator.evaluate_event(normalize_wazuh_alert(p_login), p_login)
        self.assertEqual(dec_login.kill_chain_stage, 2)

        p_fim = _make_wazuh_payload(
            "550", 7, "Integrity checksum changed for /etc/cron.d/backdoor", None, "unknown",
            "ossec: File '/etc/cron.d/backdoor' added with '* * * * * root /bin/nc -e /bin/bash'",
            self.base_ts + timedelta(seconds=18),
        )
        dec_fim = self.correlator.evaluate_event(normalize_wazuh_alert(p_fim), p_fim)
        self.assertEqual(dec_fim.route, "MULTISTEP_CONTAINMENT")
        self.assertEqual(dec_fim.kill_chain_stage, 3)
        self.assertEqual(dec_fim.correlated_ip, ip)

    def test_admin_ssh_password_mistype_no_false_block(self):
        """
        Kịch bản lành dễ nhầm 1: Admin 'admin_duytien' (nằm trong baseline.json) gõ nhầm mật khẩu
        8 lần liên tiếp với nhịp độ con người (3s/lần) từ IP VPN động (kích hoạt Wazuh Rule 5763 Level 10).
        Wazuh mặc định sẽ khóa IP này ngay lập tức; SOC Agent PHẢI bảo vệ không chặn nhầm!
        """
        vpn_ip = "203.0.113.50"
        admin = "admin_duytien"

        for i in range(7):
            p = _make_wazuh_payload(
                "5760", 5, "sshd: Authentication failed.", vpn_ip, admin,
                f"Failed password for {admin} from {vpn_ip} port 510{i} ssh2",
                self.base_ts + timedelta(seconds=i * 3),
            )
            dec = self.correlator.evaluate_event(normalize_wazuh_alert(p), p)
            self.assertFalse(dec.should_block_ip)

        # Lần thứ 8: Wazuh nổ Rule 5763 Level 10!
        p8 = _make_wazuh_payload(
            "5763", 10, "sshd: brute force trying to get access to the system.", vpn_ip, admin,
            f"Failed password for {admin} from {vpn_ip} port 5107 ssh2",
            self.base_ts + timedelta(seconds=21),
        )
        norm8 = normalize_wazuh_alert(p8)
        dec8 = self.correlator.evaluate_event(norm8, p8)
        self.assertEqual(dec8.route, "DEFER_TO_LLM")
        self.assertFalse(dec8.should_block_ip)
        self.assertTrue(dec8.is_false_positive_protected)

        # Policy Engine cũng phải khóa chốt bảo vệ không cho chặn nếu có yêu cầu
        pol = evaluate_action(
            "block_ip", vpn_ip,
            {"alert": norm8, "is_false_positive_protected": dec8.is_false_positive_protected, "correlation_route": dec8.route}
        )
        self.assertFalse(pol.allowed)

        # Sau đó Admin nhớ ra mật khẩu và đăng nhập thành công (5715) -> Khôi phục an toàn
        p9 = _make_wazuh_payload(
            "5715", 3, "sshd: authentication success.", vpn_ip, admin,
            f"Accepted password for {admin} from {vpn_ip} port 5108 ssh2",
            self.base_ts + timedelta(seconds=25),
        )
        dec9 = self.correlator.evaluate_event(normalize_wazuh_alert(p9), p9)
        self.assertFalse(dec9.should_block_ip)
        self.assertTrue(dec9.is_false_positive_protected)

    def test_admin_sudo_typo_after_ssh_key_login_no_false_block(self):
        """
        Kịch bản lành dễ nhầm 2: Admin 'admin_duytien' đã đăng nhập hợp lệ qua SSH PublicKey (Rule 5715),
        sau đó gõ nhầm mật khẩu sudo 3 lần (Wazuh Rule 5404 Level 10).
        SOC Agent KHÔNG được khóa nhầm IP của Admin.
        """
        admin_ip = "198.51.100.200"
        admin = "admin_duytien"

        p_key = _make_wazuh_payload(
            "5715", 3, "sshd: Accepted publickey.", admin_ip, admin,
            f"Accepted publickey for {admin} from {admin_ip} port 44110 ssh2: ED25519",
            self.base_ts,
        )
        dec_key = self.correlator.evaluate_event(normalize_wazuh_alert(p_key), p_key)
        self.assertEqual(dec_key.route, "FAST_BENIGN")

        p_sudo_fail = _make_wazuh_payload(
            "5404", 10, "sudo: Three failed attempts to run sudo.", None, "root",
            f"sudo[112]: {admin} : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/{admin} ; USER=root ; COMMAND=/usr/bin/apt update",
            self.base_ts + timedelta(seconds=10),
            srcuser=admin,
        )
        dec_sudo = self.correlator.evaluate_event(normalize_wazuh_alert(p_sudo_fail), p_sudo_fail)
        self.assertEqual(dec_sudo.route, "DEFER_TO_LLM")
        self.assertFalse(dec_sudo.should_block_ip)
        self.assertTrue(dec_sudo.is_false_positive_protected)

    def test_hydra_fast_attack_against_admin_username_still_blocked(self):
        """
        Chứng minh cơ chế Anti-Lockout KHÔNG bị lợi dụng: Nếu Hydra tấn công tốc độ cao (0.2s/lần)
        hoặc kèm invalid-user probe vào chính tên user 'admin_duytien' -> Vẫn bị CHẶN TỨC THÌ!
        """
        evil_ip = "198.51.100.91"
        admin = "admin_duytien"
        for i in range(7):
            p = _make_wazuh_payload(
                "5760", 5, "sshd: Authentication failed.", evil_ip, admin,
                f"Failed password for {admin} from {evil_ip} port 520{i} ssh2",
                self.base_ts + timedelta(milliseconds=i * 200),
            )
            self.correlator.evaluate_event(normalize_wazuh_alert(p), p)

        p8 = _make_wazuh_payload(
            "5763", 10, "sshd: brute force.", evil_ip, admin,
            f"Failed password for {admin} from {evil_ip} port 5207 ssh2",
            self.base_ts + timedelta(milliseconds=1400),
        )
        dec8 = self.correlator.evaluate_event(normalize_wazuh_alert(p8), p8)
        self.assertEqual(dec8.route, "FAST_BLOCK")
        self.assertTrue(dec8.should_block_ip)

    def test_non_realtime_llm_does_not_delay_containment(self):
        """
        Kiểm chứng kiến trúc Đặt LLM ở bước không cần thời gian thực:
        Giả lập Local LLM chậm 0.8 giây, nhưng Tầng 1 phải chặn IP xong trong <0.2 giây!
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_env = os.environ.get("SOC_RUNS_DIR")
            os.environ["SOC_RUNS_DIR"] = tmpdir
            try:
                mgr = WazuhWebhookManager(auto_block=True, test_mode=True, async_ai=True)
                mgr.running = True
                mgr.start_worker()

                llm_called = []

                def slow_llm(*args, **kwargs):
                    time.sleep(0.7)
                    llm_called.append(True)
                    return {
                        "model": "qwen3:4b",
                        "conclusion": {
                            "verdict": "malicious_activity_likely",
                            "severity": "high",
                            "confidence": "high",
                            "summary": "Deep AI report finished offline",
                            "evidence": ["Rule 5712"],
                            "recommended_actions": ["Chặn IP"]
                        }
                    }

                p_bf = _make_wazuh_payload(
                    "5712", 10, "sshd: brute force attack.", "198.51.100.123", "root",
                    "Failed password for root from 198.51.100.123 port 44123 ssh2 (18 consecutive failures)",
                    self.base_ts,
                )

                with patch("integrations.wazuh_listener.investigate", side_effect=slow_llm), \
                     patch("integrations.wazuh_listener.send_alert_email", return_value={"status": "skipped", "preview_path": "x.html"}):
                    t0 = time.perf_counter()
                    res = mgr.process_wazuh_alert(p_bf)
                    fast_elapsed = time.perf_counter() - t0

                    # Tầng 1 đã chặn xong ngay lập tức dù LLM mất 0.7s chạy nền!
                    self.assertLess(fast_elapsed, 0.25)
                    self.assertEqual(res["response"]["action"], "block_ip")
                    self.assertEqual(res["response"]["status"], "blocked")
                    self.assertEqual(len(llm_called), 0)  # LLM vẫn đang chạy nền, chưa xong!

                    # Chờ AI background hoàn tất
                    time.sleep(0.9)
                    self.assertEqual(len(llm_called), 1)
                mgr.running = False
            finally:
                if orig_env is None:
                    os.environ.pop("SOC_RUNS_DIR", None)
                else:
                    os.environ["SOC_RUNS_DIR"] = orig_env

    def test_trusted_admin_ssh_key_from_protected_ip_sudo_su_not_blocked_or_kicked(self):
        """
        Admin thật đăng nhập bằng SSH Key từ IP quản trị được bảo vệ (192.168.56.1)
        và mở root shell (sudo su -) -> Chỉ giám sát (DEFER_TO_LLM), KHÔNG chặn IP và KHÔNG ngắt phiên.
        """
        admin_ip = "192.168.56.1"
        admin = "admin_duytien"

        p_key = _make_wazuh_payload(
            "5715", 3, "sshd: Accepted publickey.", admin_ip, admin,
            f"Accepted publickey for {admin} from {admin_ip} port 55100 ssh2: ED25519",
            self.base_ts,
        )
        dec_key = self.correlator.evaluate_event(normalize_wazuh_alert(p_key), p_key)
        self.assertEqual(dec_key.route, "FAST_BENIGN")

        p_su = _make_wazuh_payload(
            "5402", 3, "sudo: successful sudo to ROOT.", None, "root",
            f"sudo[9101]: {admin} : TTY=pts/0 ; PWD=/home/{admin} ; USER=root ; COMMAND=/usr/bin/su -",
            self.base_ts + timedelta(seconds=8),
            srcuser=admin,
        )
        dec_su = self.correlator.evaluate_event(normalize_wazuh_alert(p_su), p_su)
        self.assertEqual(dec_su.route, "DEFER_TO_LLM")
        self.assertFalse(dec_su.should_block_ip)
        self.assertIsNone(dec_su.compromised_user)
        self.assertTrue(dec_su.is_false_positive_protected)

    def test_attacker_kali_low_and_slow_password_admin_sudo_su_still_blocked(self):
        """
        Kẻ tấn công từ Kali (192.168.56.10) dò chậm mật khẩu 4 lần -> login password vào admin_duytien
        -> chạy `sudo su -` -> Phải kích hoạt MULTISTEP_CONTAINMENT Stage 3, chặn IP và gắn compromised_user.
        """
        kali_ip = "192.168.56.10"
        admin = "admin_duytien"

        for i in range(4):
            p = _make_wazuh_payload(
                "5760", 5, "sshd: Authentication failed.", kali_ip, admin,
                f"Failed password for {admin} from {kali_ip} port 560{i} ssh2",
                self.base_ts + timedelta(seconds=i * 4),
            )
            dec = self.correlator.evaluate_event(normalize_wazuh_alert(p), p)
            self.assertEqual(dec.route, "TELEMETRY_ONLY")

        p_ok = _make_wazuh_payload(
            "5715", 3, "sshd: authentication success.", kali_ip, admin,
            f"Accepted password for {admin} from {kali_ip} port 5604 ssh2",
            self.base_ts + timedelta(seconds=20),
        )
        dec_ok = self.correlator.evaluate_event(normalize_wazuh_alert(p_ok), p_ok)
        self.assertFalse(dec_ok.should_block_ip)

        p_su = _make_wazuh_payload(
            "5402", 3, "sudo: successful sudo to ROOT.", None, "root",
            f"sudo[9202]: {admin} : TTY=pts/1 ; PWD=/home/{admin} ; USER=root ; COMMAND=/usr/bin/su -",
            self.base_ts + timedelta(seconds=28),
            srcuser=admin,
        )
        dec_sudo = self.correlator.evaluate_event(normalize_wazuh_alert(p_su), p_su)
        self.assertEqual(dec_sudo.route, "MULTISTEP_CONTAINMENT")
        self.assertEqual(dec_sudo.kill_chain_stage, 3)
        self.assertTrue(dec_sudo.should_block_ip)
        self.assertEqual(dec_sudo.correlated_ip, kali_ip)
        self.assertEqual(dec_sudo.compromised_user, admin)

    def test_policy_engine_denies_terminate_session_for_protected_ip(self):
        """
        Policy Engine không được phép tự động ngắt phiên quản trị gắn với IP được bảo vệ (192.168.56.1),
        nhưng vẫn cho phép ngắt phiên gắn với IP tấn công (192.168.56.10) ở Kill-Chain Stage >= 2.
        """
        dec_prot = evaluate_action(
            "terminate_session",
            "admin_duytien",
            context={"kill_chain_stage": 3, "src_ip": "192.168.56.1"},
        )
        self.assertFalse(dec_prot.allowed)

        dec_attacker = evaluate_action(
            "terminate_session",
            "admin_duytien",
            context={"kill_chain_stage": 3, "src_ip": "192.168.56.10"},
        )
        self.assertTrue(dec_attacker.allowed)

    def test_correlator_sqlite_persistence_survives_restart(self):
        """Trạng thái Kill-Chain lưu trên SQLite vẫn truy ngược được IP sau khi khởi tạo lại Correlator."""
        kali_ip = "192.168.56.10"
        admin = "admin_duytien"
        now_dt = datetime.now(timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "correlator_state.db")
            c1 = KillChainCorrelator(window_sec=300.0, state_db=db_path)
            for i in range(4):
                p = _make_wazuh_payload(
                    "5760", 5, "sshd: Authentication failed.", kali_ip, admin,
                    f"Failed password for {admin} from {kali_ip} port 570{i} ssh2",
                    now_dt - timedelta(seconds=30 - i * 3),
                )
                c1.evaluate_event(normalize_wazuh_alert(p), p)
            p_ok = _make_wazuh_payload(
                "5715", 3, "sshd: authentication success.", kali_ip, admin,
                f"Accepted password for {admin} from {kali_ip} port 5704 ssh2",
                now_dt - timedelta(seconds=10),
            )
            c1.evaluate_event(normalize_wazuh_alert(p_ok), p_ok)

            # Khởi tạo instance mới mô phỏng restart process
            c2 = KillChainCorrelator(window_sec=300.0, state_db=db_path)
            p_su = _make_wazuh_payload(
                "5402", 3, "sudo: successful sudo to ROOT.", None, "root",
                f"sudo[9303]: {admin} : TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/su -",
                now_dt,
                srcuser=admin,
            )
            dec = c2.evaluate_event(normalize_wazuh_alert(p_su), p_su)
            self.assertEqual(dec.route, "MULTISTEP_CONTAINMENT")
            self.assertEqual(dec.correlated_ip, kali_ip)

            c2.reset()
            c3 = KillChainCorrelator(window_sec=300.0, state_db=db_path)
            self.assertEqual(len(c3._ip_states), 0)

    def test_inspect_user_changes_uses_wazuh_store_not_auth_log(self):
        """inspect_user_changes KHÔNG gọi SSH đọc /var/log/auth.log mà lấy biến động user từ kho Wazuh SIEM."""
        from telemetry import tools as tools_mod

        called_cmds = []

        def fake_run(cmd):
            called_cmds.append(cmd)
            if "getent passwd" in cmd:
                return ("admin_duytien:x:1000:1000::/home/admin_duytien:/bin/bash\n", "")
            if "getent group sudo" in cmd:
                return ("sudo:x:27:admin_duytien\n", "")
            return ("", "")

        with tempfile.TemporaryDirectory() as tmpdir:
            orig_env = os.environ.get("SOC_RUNS_DIR")
            os.environ["SOC_RUNS_DIR"] = tmpdir
            try:
                alerts_path = os.path.join(tmpdir, "wazuh_alerts.jsonl")
                with open(alerts_path, "w", encoding="utf-8") as f:
                    f.write(json.dumps({
                        "received_at": "2026-12-04T17:00:00",
                        "alert": {"wazuh": {"rule_id": "5902"}},
                        "raw_wazuh": {"id": "evt-5902-1", "rule": {"id": "5902"}, "full_log": "useradd[999]: new user: name=backdoor, UID=1005"},
                    }) + "\n")
                with patch.object(tools_mod, "run_fixed_command", side_effect=fake_run):
                    res = tools_mod.inspect_user_changes()
                self.assertEqual(res["status"], "ok")
                self.assertFalse(any("/var/log/auth.log" in c for c in called_cmds))
                self.assertEqual(len(res["data"]["recent_account_change_log_lines"]), 1)
                self.assertIn("useradd", res["data"]["recent_account_change_log_lines"][0])
            finally:
                if orig_env is None:
                    os.environ.pop("SOC_RUNS_DIR", None)
                else:
                    os.environ["SOC_RUNS_DIR"] = orig_env

    def test_check_ssh_config_handles_match_in_dropin_file(self):
        """Match block trong sshd_config.d/*.conf không làm bỏ sót cấu hình ở /etc/ssh/sshd_config phía sau."""
        from telemetry import tools as tools_mod

        fake_head = (
            "==> /etc/ssh/sshd_config.d/10-match.conf <==\n"
            "Match User backup\n"
            "PasswordAuthentication no\n"
            "==> /etc/ssh/sshd_config <==\n"
            "PasswordAuthentication yes\n"
            "PermitRootLogin no\n"
        )
        with patch.object(tools_mod, "run_fixed_command", return_value=(fake_head, "")):
            res = tools_mod.check_ssh_config()
        self.assertEqual(res["status"], "ok")
        settings = res["data"]["settings"]
        self.assertEqual(settings["passwordauthentication"]["value"], "yes")
        self.assertEqual(settings["permitrootlogin"]["value"], "no")

    def test_terminate_user_sessions_passes_attacker_ip_to_wrapper(self):
        """terminate_user_sessions phải truyền đúng attacker_ip vào wrapper soc-kill-session <user> <ip>."""
        from telemetry import tools as tools_mod

        captured = []

        def fake_run(cmd):
            captured.append(cmd)
            return ("SUCCESS: Terminated 1 targeted session handle(s)", "")

        with patch.object(tools_mod, "run_fixed_command", side_effect=fake_run):
            res = tools_mod.terminate_user_sessions("admin_duytien", src_ip="192.168.56.10")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(captured[0], "sudo -n /usr/local/sbin/soc-kill-session admin_duytien 192.168.56.10")
        self.assertEqual(res["data"]["target_ip"], "192.168.56.10")


if __name__ == "__main__":
    unittest.main()
