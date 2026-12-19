# tests/test_ui_app.py - Kiểm thử toàn diện các hàm bổ trợ UI & Cyber Terminal của app.py
import html
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app import (
    get_severity_badge,
    get_verdict_badge,
    extract_ip_from_text,
    format_cyber_terminal_html,
    get_status_badge,
    get_log_level_badge,
    map_to_severity_level,
    parse_log_entry,
    build_incident_from_alert,
    count_real_wazuh_alerts,
    count_real_react_runs,
    load_real_wazuh_alerts,
    load_real_react_runs,
    build_real_cockpit_payload,
)


class TestAppUI(unittest.TestCase):
    def test_severity_badges(self):
        critical_badge = get_severity_badge("critical")
        self.assertIn("CRITICAL", critical_badge)
        self.assertIn("rgba(239, 68, 68", critical_badge)

        high_badge = get_severity_badge("high")
        self.assertIn("HIGH", high_badge)

        low_badge = get_severity_badge("low")
        self.assertIn("LOW", low_badge)

        info_badge = get_severity_badge("unknown")
        self.assertIn("INFO", info_badge)

    def test_verdict_badges(self):
        v_mal = get_verdict_badge("malicious_activity_likely")
        self.assertIn("NGUY HIỂM", v_mal)

        v_susp = get_verdict_badge("suspicious_needs_more_data")
        self.assertIn("KHẢ NGHI", v_susp)

        v_ben = get_verdict_badge("benign_likely")
        self.assertIn("BÌNH THƯỜNG", v_ben)

        v_other = get_verdict_badge("insufficient_data")
        self.assertIn("CHƯA ĐỦ DỮ LIỆU", v_other)

    def test_extract_ip_from_text(self):
        self.assertEqual(extract_ip_from_text("Tấn công từ 192.168.56.102 qua port 22"), "192.168.56.102")
        self.assertIsNone(extract_ip_from_text("Không có IP ở đây"))
        self.assertIsNone(extract_ip_from_text(""))

    def test_format_cyber_terminal_empty(self):
        res = format_cyber_terminal_html("")
        self.assertIn("Chưa có dữ liệu nhật ký", res)

    def test_format_cyber_terminal_reversal_newest_on_top(self):
        """
        Kiểm tra R2: Dòng log mới nhất (cuối cùng của file log)
        phải được đảo ngược để xuất hiện ở DÒNG ĐẦU TIÊN (LATEST) của Terminal.
        """
        sample_logs = (
            "2026-10-23T10:00:00 srv sshd[100]: First event\n"
            "2026-10-23T10:01:00 srv sshd[101]: Middle event\n"
            "2026-10-23T10:02:00 srv sshd[102]: Latest newest event\n"
        )
        html_out = format_cyber_terminal_html(sample_logs, max_lines=10)

        # Kiểm tra thứ tự xuất hiện trong HTML: "Latest newest event" phải xuất hiện trước "First event"
        pos_latest = html_out.find("Latest newest event")
        pos_first = html_out.find("First event")

        self.assertNotEqual(pos_latest, -1)
        self.assertNotEqual(pos_first, -1)
        self.assertLess(pos_latest, pos_first, "Dòng mới nhất phải xuất hiện trước (trên cùng)")

        # Kiểm tra dòng đầu tiên (001) có nhãn LATEST và viền phát sáng
        self.assertIn("LATEST", html_out)
        self.assertIn("001", html_out)
        self.assertIn("border-left: 3px solid #38bdf8", html_out)

    def test_format_cyber_terminal_xss_protection(self):
        """Kiểm tra XSS guardrails: các thẻ HTML độc hại trong log phải được escape an toàn."""
        malicious_log = '2026-10-23T10:00:00 srv sshd[100]: Failed password for <script>alert("XSS")</script> from 192.168.56.102'
        html_out = format_cyber_terminal_html(malicious_log)

        self.assertNotIn('<script>', html_out)
        self.assertIn('&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;', html_out)

    def test_format_cyber_terminal_search_filter(self):
        sample_logs = (
            "2026-10-23T10:00:00 srv sshd[100]: Failed password for root from 192.168.56.102\n"
            "2026-10-23T10:01:00 srv sshd[101]: Accepted publickey for agent_soc from 192.168.56.1\n"
        )
        # Lọc root
        res_filter = format_cyber_terminal_html(sample_logs, query="root")
        self.assertIn("root", res_filter)
        self.assertIn("<mark", res_filter)
        self.assertNotIn("agent_soc", res_filter)

        # Lọc không khớp
        res_nomatch = format_cyber_terminal_html(sample_logs, query="nonexistent_user")
        self.assertIn("Không tìm thấy dòng log nào", res_nomatch)

    def test_format_cyber_terminal_syntax_highlights(self):
        sample = (
            "2026-10-23T10:00:00 srv sshd[1234]: Failed password from 192.168.56.102\n"
            "2026-10-23T10:01:00 srv sshd[1235]: Accepted publickey for user\n"
        )
        html_out = format_cyber_terminal_html(sample)
        # IP Electric blue highlight
        self.assertIn('color: #38bdf8;', html_out)
        # Failed Crimson highlight
        self.assertIn('color: #f87171;', html_out)
        # Accepted Emerald highlight
        self.assertIn('color: #34d399;', html_out)
        # Daemon Violet highlight
        self.assertIn('color: #c084fc;', html_out)

    def test_r1_css_rules_and_heights_in_app(self):
        """Kiểm tra R1: Các quy tắc CSS định tuyến 100vh và scoped selector trong app.py."""
        app_path = os.path.join(ROOT_DIR, "app.py")
        with open(app_path, "r", encoding="utf-8") as f:
            content = f.read()

        # Kiểm tra 100vh lock
        self.assertIn("max-height: 100vh !important;", content)
        self.assertIn("overflow: hidden !important;", content)

        # Kiểm tra scoped selector cho columns hỗ trợ stColumn & column
        self.assertIn('[data-testid*="olumn"]', content)
        self.assertIn('div[data-baseweb="tab-panel"]', content)
        self.assertIn('max-height: calc(100vh - 170px) !important;', content)

        # Kiểm tra kích thước khối Cyber Terminal (~460px tổng thể, 400px inner)
        self.assertIn('height: 400px; max-height: 400px;', content)

    def test_simulated_lines_deduplication(self):
        """Kiểm tra logic deduplicate sim_lines khi bảo tồn nhật ký tấn công giả lập."""
        raw_logs = (
            "2026-10-23 srv sshd: normal line 1\n"
            "2026-10-23 srv sshd: Failed password from 192.168.56.102\n"
            "2026-10-23 srv sshd: Failed password from 192.168.56.102\n"
        )
        sim_lines = list(dict.fromkeys(l for l in raw_logs.splitlines() if "192.168.56.102" in l))
        self.assertEqual(len(sim_lines), 1, "Các dòng log trùng lặp phải được loại bỏ an toàn")

    def test_format_cyber_terminal_zero_or_negative_max_lines(self):
        """Kiểm tra trường hợp biên max_lines <= 0 không bị lỗi slice [-0:] trả về full log."""
        sample = "Line 1\nLine 2\nLine 3\n"
        out_zero = format_cyber_terminal_html(sample, max_lines=0)
        self.assertEqual(out_zero, "", "max_lines=0 phải trả về chuỗi rỗng")
        out_neg = format_cyber_terminal_html(sample, max_lines=-5)
        self.assertEqual(out_neg, "", "max_lines < 0 phải trả về chuỗi rỗng")

    def test_new_ui_severity_levels(self):
        """Kiểm tra SeverityLevel = 'CAO' | 'TRUNG_BINH' | 'THAP'."""
        self.assertEqual(map_to_severity_level("CAO"), "CAO")
        self.assertEqual(map_to_severity_level("TRUNG_BINH"), "TRUNG_BINH")
        self.assertEqual(map_to_severity_level("THAP"), "THAP")
        self.assertEqual(map_to_severity_level("critical"), "CAO")
        self.assertEqual(map_to_severity_level("high"), "CAO")
        self.assertEqual(map_to_severity_level("medium"), "TRUNG_BINH")
        self.assertEqual(map_to_severity_level("low"), "THAP")

        b_cao = get_severity_badge("CAO")
        self.assertIn("CAO", b_cao)
        self.assertIn("animate-pulse-subtle", b_cao)

        b_tb = get_severity_badge("TRUNG_BINH")
        self.assertIn("TRUNG BÌNH", b_tb)

        b_thap = get_severity_badge("THAP")
        self.assertIn("THẤP", b_thap)

    def test_new_ui_status_badges(self):
        """Kiểm tra Incident status badges: 'OPEN' | 'APPROVED' | 'REVIEWED' | 'RESOLVED'."""
        b_open = get_status_badge("OPEN")
        self.assertIn("OPEN", b_open)
        self.assertIn("animate-pulse-subtle", b_open)

        b_appr = get_status_badge("APPROVED")
        self.assertIn("APPROVED", b_appr)

        b_rev = get_status_badge("REVIEWED")
        self.assertIn("REVIEWED", b_rev)

        b_res = get_status_badge("RESOLVED")
        self.assertIn("RESOLVED", b_res)

    def test_new_ui_log_entry_parsing(self):
        """Kiểm tra parser LogEntry: id, timestamp, level, agent, message, highlightIp."""
        line = "2026-10-24T16:00:00 ubuntu sshd[28491]: Failed password for root from 192.168.56.102 port 54321 ssh2"
        entry = parse_log_entry(line, idx=1)

        self.assertEqual(entry["id"], "log-0001")
        self.assertIn("16:00:00", entry["timestamp"])
        self.assertEqual(entry["level"], "CRIT")
        self.assertIn("sshd", entry["agent"])
        self.assertEqual(entry["highlightIp"], "192.168.56.102")

        line_info = "2026-10-24T16:05:00 ubuntu sshd[28492]: Accepted publickey for agent_soc from 192.168.56.1 port 54322 ssh2"
        entry_info = parse_log_entry(line_info, idx=2)
        self.assertEqual(entry_info["level"], "INFO")
        self.assertEqual(entry_info["highlightIp"], "192.168.56.1")

    def test_new_ui_incident_schema_conformance(self):
        """Kiểm tra đối tượng Incident tuân thủ đầy đủ schema interface mới."""
        mock_alert = {
            "id": "5712",
            "rule": "wazuh_rule_5712",
            "severity_hint": "high",
            "summary": "sshd: brute force trying to get access to the system.",
            "first_seen": "2026-10-24 16:15:16",
            "src_ip": "192.168.56.102",
            "user": "root",
            "wazuh": {
                "rule_id": "5712",
                "level": 10,
                "description": "sshd: brute force trying to get access to the system.",
                "mitre_id": ["T1110.001"],
                "mitre_tactic": ["Credential Access"],
                "agent_name": "ubuntu-lab",
                "agent_id": "001",
                "full_log": "Oct 24 16:15:16 ubuntu-lab sshd[28491]: Failed password for root from 192.168.56.102"
            }
        }
        inc = build_incident_from_alert(mock_alert, idx=1)

        # Kiểm tra đầy đủ các thuộc tính theo interface Incident
        self.assertTrue(inc["id"].startswith("INC-"))
        self.assertEqual(inc["severity"], "CAO")
        self.assertEqual(inc["host"], "ubuntu-lab")
        self.assertEqual(inc["agentId"], "001")
        self.assertEqual(inc["sourceIp"], "192.168.56.102")
        self.assertEqual(inc["targetUser"], "root")
        self.assertEqual(inc["ruleId"], "5712")
        self.assertEqual(inc["alertRef"], "WAZUH-ALT-5712")
        self.assertEqual(inc["mitreId"], "T1110.001")
        self.assertEqual(inc["mitreTactic"], "Credential Access")
        self.assertTrue(len(inc["aiSummary"]) > 0)
        self.assertTrue(len(inc["timeline"]) >= 2)
        self.assertIn("192.168.56.102", inc["rawSyslog"])

        # Kiểm tra ProposedAction
        prop = inc["proposedAction"]
        self.assertIn("badge", prop)
        self.assertIn("description", prop)
        self.assertTrue(len(prop["checks"]) >= 3)
        self.assertEqual(prop["primaryBtnText"], "⚡ Chặn UFW Ngay")
        self.assertEqual(prop["secondaryBtnText"], "🔄 Gỡ Chặn / Bỏ Qua")

    def test_css_pulse_subtle_rule_in_app(self):
        """Kiểm tra app.py chứa quy tắc animate-pulse-subtle và pulse-subtle."""
        app_path = os.path.join(ROOT_DIR, "app.py")
        with open(app_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn(".animate-pulse-subtle", content)
        self.assertIn("@keyframes pulse-subtle", content)

    def test_real_kpi_counts_are_uncapped_and_live_invalidate(self):
        """Kiểm tra wazuh_alerts_count và react_runs_count đếm tổng thật và tự cập nhật khi thêm bản ghi."""
        with tempfile.TemporaryDirectory() as tmpdir:
            rdir = Path(tmpdir)
            alerts_file = rdir / "wazuh_alerts.jsonl"

            lines = []
            for i in range(95):
                lines.append(json.dumps({
                    "received_at": "2026-12-16T16:30:00",
                    "raw_wazuh": {"id": f"wid-{i}", "rule": {"id": "5760", "level": 5}, "data": {"srcip": "192.168.56.10", "dstuser": "root"}},
                    "alert": {"user": "root", "src_ip": "192.168.56.10", "summary": f"alert {i}"},
                }))
            for i in range(10):
                lines.append(json.dumps({
                    "received_at": "2026-12-16T16:30:01",
                    "raw_wazuh": {"id": f"wid-{i}", "rule": {"id": "5760", "level": 5}},
                    "alert": {"user": "root", "src_ip": "192.168.56.10", "summary": f"dup {i}"},
                }))
            for i in range(5):
                lines.append(json.dumps({
                    "received_at": "2026-12-16T16:30:02",
                    "raw_wazuh": {"id": f"wid-agent-{i}", "rule": {"id": "5715", "level": 3}, "data": {"dstuser": "agent_soc"}},
                    "alert": {"user": "agent_soc", "src_ip": "192.168.56.1", "summary": "agent_soc login"},
                }))
            lines.append("{invalid json line")
            alerts_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            self.assertEqual(count_real_wazuh_alerts(rdir), 95)
            self.assertEqual(len(load_real_wazuh_alerts(rdir, max_items=80)), 80)

            with open(alerts_file, "a", encoding="utf-8") as f:
                f.write(json.dumps({
                    "received_at": "2026-12-16T16:30:03",
                    "raw_wazuh": {"id": "wid-95", "rule": {"id": "5763", "level": 10}},
                    "alert": {"user": "root", "src_ip": "192.168.56.10", "summary": "new alert"},
                }) + "\n")
            self.assertEqual(count_real_wazuh_alerts(rdir), 96)

            incomplete_p = rdir / "run_incomplete.json"
            incomplete_p.write_text(json.dumps({"started": "2026-12-16T16:00:99"}), encoding="utf-8")
            os.utime(incomplete_p, (1_700_000_000, 1_700_000_000))
            for i in range(25):
                (rdir / f"run_20261216_1600{i:02d}.json").write_text(json.dumps({
                    "started": "2026-12-16T16:00:00",
                    "elapsed_sec": 12.0,
                    "tool_calls": 2,
                    "tools_used": ["query_wazuh_history", "check_ssh_config"],
                    "steps": [],
                    "alert": {"rule": "wazuh_rule_5763", "src_ip": "192.168.56.10", "user": "root"},
                    "conclusion": {"verdict": "malicious_activity_likely", "severity": "high", "confidence": "high", "summary": f"Run {i}"},
                }), encoding="utf-8")

            self.assertEqual(count_real_react_runs(rdir), 25)
            self.assertEqual(len(load_real_react_runs(rdir, max_runs=20)), 20)

            (rdir / "run_20261216_160025.json").write_text(json.dumps({
                "started": "2026-12-16T16:00:25",
                "elapsed_sec": 10.0,
                "tool_calls": 2,
                "tools_used": ["query_wazuh_history", "check_ssh_config"],
                "steps": [],
                "alert": {"rule": "wazuh_rule_5763", "src_ip": "192.168.56.10", "user": "root"},
                "conclusion": {"verdict": "malicious_activity_likely", "severity": "high", "confidence": "high", "summary": "Run 25"},
            }), encoding="utf-8")
            self.assertEqual(count_real_react_runs(rdir), 26)

            with patch.dict(os.environ, {"SOC_RUNS_DIR": tmpdir}):
                with patch("app.check_webhook_port", return_value=True), patch("app.check_ollama_status", return_value=(True, "qwen3:4b")):
                    payload = build_real_cockpit_payload()
            self.assertEqual(payload["stats"]["wazuh_alerts_count"], 96)
            self.assertEqual(payload["stats"]["react_runs_count"], 26)
            self.assertLessEqual(len(payload["incidents"]), 30)

    def test_cockpit_payload_skips_rejected_duplicate_tool_count(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rdir = Path(tmpdir)
            run_data = {
                "started": "2026-12-16T17:59:40",
                "elapsed_sec": 74.9,
                "model": "qwen3:4b",
                "tool_calls": 2,
                "tools_used": ["query_wazuh_history", "check_ssh_config"],
                "steps": [
                    {"step": 1, "tool": "query_wazuh_history", "args": {"src_ip": "192.168.56.10"}, "thought": "B1", "result": {"status": "ok"}},
                    {"step": 2, "tool": "check_ssh_config", "args": {}, "thought": "B2", "result": {"status": "ok"}},
                    {"step": None, "tool": "check_ssh_config", "args": {}, "thought": "B2", "result": {"status": "error", "error": "call rejected: this exact call was already made"}},
                ],
                "alert": {"rule": "wazuh_rule_5763", "src_ip": "192.168.56.10", "user": "root"},
                "conclusion": {"verdict": "malicious_activity_likely", "severity": "high", "confidence": "high", "summary": "Test"},
            }
            (rdir / "run_20261216_175940.json").write_text(json.dumps(run_data), encoding="utf-8")
            with patch.dict(os.environ, {"SOC_RUNS_DIR": tmpdir}):
                with patch("app.check_webhook_port", return_value=True), patch("app.check_ollama_status", return_value=(True, "qwen3:4b")):
                    payload = build_real_cockpit_payload()
            self.assertEqual(len(payload["incidents"]), 1)
            inc = payload["incidents"][0]
            self.assertEqual(inc["toolCalls"], 2)
            self.assertEqual(inc["aiModelBadge"], "qwen3:4b • 2 tools")
            self.assertIn("2 tool calls", inc["meta"])
            self.assertEqual(len([t for t in inc["timeline"] if t["isTool"]]), 2)
            self.assertEqual(inc["ipLabel"], "IP nguồn thật")
            self.assertEqual(inc["proposalBadge"], "Sẵn sàng chặn UFW")


if __name__ == "__main__":
    unittest.main()
