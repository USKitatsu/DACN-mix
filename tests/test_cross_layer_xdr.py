#!/usr/bin/env python3
"""
tests/test_cross_layer_xdr.py - Kiểm thử tích hợp xuyên tầng SentinelXDR:
1. RTInferenceEngine (XGBoost E2) + exact TreeSHAP additivity error < 1e-3 trên mẫu thật.
2. NidsSocBridge sinh payload hợp lệ, ánh xạ MITRE ATT&CK và debounce theo cửa sổ thời gian.
3. Webhook /api/v1/nids-alert: Fail-Closed 401 (thiếu token), 422 (sai schema), 200 (hợp lệ).
4. Cross-Layer Kill-Chain: Nmap -> SSH chậm vào soc_admin hủy miễn trừ Anti-Lockout.
5. DOS_SYN_Hping: chặn IP tấn công, nhưng PolicyEngine TỪ CHỐI chặn Protected IP (192.168.56.1).
6. E1 Distributed Botnet Password Spraying: 3 IP x 2 lỗi -> FAST_BLOCK (T1110.003).
7. Tool #7 query_nids_shap_flows (Zero-Trust) + tích hợp prompt agent.py + Cockpit app.py.
"""

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core import agent
from core.correlator import KillChainCorrelator
from integrations.wazuh_listener import (
    WazuhWebhookManager,
    WazuhWebhookServer,
    normalize_nids_alert,
    normalize_wazuh_alert,
    validate_nids_payload_schema,
)
from nids.engine import RTInferenceEngine
from nids.soc_bridge import DEFAULT_SAMPLE_CSV, NidsSocBridge
from telemetry.tools import TOOLS, query_nids_shap_flows
import app as cockpit_app


def _wazuh_payload(rule_id: str, level: int, desc: str, src_ip: str, user: str, log: str, ts_dt: datetime, srcuser=None) -> dict:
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
        "full_log": log,
    }


class TestCrossLayerSentinelXDR(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.engine = RTInferenceEngine()
        cls.sample_df = pd.read_csv(DEFAULT_SAMPLE_CSV)
        cls.base_ts = datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)

    def _pick_attack_payload(self, label: str, src_ip: str = "198.51.100.70", burst: int = 1) -> dict:
        bridge = NidsSocBridge(engine=self.engine, debounce_sec=0.0)
        sub = self.sample_df[self.sample_df["Research_label"] == label]
        self.assertGreater(len(sub), 0, f"Thiếu nhãn '{label}' trong CSV mẫu")
        for _, row in sub.iterrows():
            p = bridge.analyze_flow(
                row.to_dict(),
                meta={"src_ip": src_ip, "dst_ip": "192.168.56.101", "proto": str(row.get("proto", "tcp"))},
                force_emit=True,
                timestamp_iso=self.base_ts.isoformat(),
            )
            if p and p["predicted_label"] == label:
                p["burst_flow_count"] = burst
                return p
        self.fail(f"Mô hình E2 không dự đoán ra nhãn '{label}' trên mẫu thử")

    def test_01_rt_engine_and_exact_treeshap_additivity(self):
        row = self.sample_df[self.sample_df["Research_label"] == "DOS_SYN_Hping"].iloc[0].to_dict()
        pred = self.engine.predict_one(row)
        self.assertTrue(pred["is_attack"])
        self.assertEqual(pred["predicted_label"], "DOS_SYN_Hping")
        shap_res = self.engine.explain_encoded(pred["encoded_row"], pred["raw_row"], target_class_idx=pred["predicted_idx"], top_k=8)
        self.assertLess(shap_res["additivity_error"], 1e-3)
        self.assertEqual(len(shap_res["top_contributions"]), 8)
        self.assertIn("raw margin", shap_res["note"])

    def test_02_soc_bridge_mitre_mapping_and_debounce(self):
        bridge = NidsSocBridge(engine=self.engine, debounce_sec=10.0)
        row = self.sample_df[self.sample_df["Research_label"] == "NMAP_XMAS_TREE_SCAN"].iloc[0].to_dict()
        meta = {"src_ip": "198.51.100.71", "dst_ip": "192.168.56.101", "proto": "tcp"}

        p1 = bridge.analyze_flow(row, meta=meta, now_ts=100.0)
        self.assertIsNotNone(p1)
        self.assertEqual(p1["category"], "recon")
        self.assertIn("T1595.002", p1["mitre_id"])
        valid, msg = validate_nids_payload_schema(p1)
        self.assertTrue(valid, msg)

        # Trong cửa sổ debounce -> bị gom, chưa phát trùng
        p2 = bridge.analyze_flow(row, meta=meta, now_ts=102.0)
        self.assertIsNone(p2)

        # Sau cửa sổ debounce -> phát lại kèm burst_flow_count = 2
        p3 = bridge.analyze_flow(row, meta=meta, now_ts=111.0)
        self.assertIsNotNone(p3)
        self.assertEqual(p3["burst_flow_count"], 2)

    def test_03_webhook_nids_endpoint_auth_and_schema(self):
        valid_payload = self._pick_attack_payload("NMAP_XMAS_TREE_SCAN", src_ip="198.51.100.72")
        test_tok = "unit-test-nids-auth-value"
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir = os.environ.get("SOC_RUNS_DIR")
            os.environ["SOC_RUNS_DIR"] = tmpdir
            srv = WazuhWebhookServer(
                host="127.0.0.1",
                port=0,
                auto_block=False,
                test_mode=True,
                auth_token=test_tok,
                use_tls=False,
            )
            try:
                with patch("integrations.wazuh_listener.investigate", return_value={"model": "mock", "tool_calls": 0, "tools_used": [], "conclusion": {"verdict": "suspicious_needs_more_data", "severity": "medium", "confidence": "medium", "summary": "ok"}}), \
                     patch("integrations.wazuh_listener.send_alert_email", return_value={"status": "skipped", "preview_path": "x"}):
                    srv.start(blocking=False)
                    port = srv.httpd.server_address[1]
                    url = f"http://127.0.0.1:{port}/api/v1/nids-alert"

                    # 1. Thiếu token -> 401 Fail-Closed
                    r_401 = httpx.post(url, json=valid_payload, timeout=5.0)
                    self.assertEqual(r_401.status_code, 401)

                    # 2. Sai schema -> 422
                    r_422 = httpx.post(url, json={"src_ip": "not-an-ip"}, headers={"X-SOC-Token": test_tok}, timeout=5.0)
                    self.assertEqual(r_422.status_code, 422)

                    # 3. Hợp lệ -> 200
                    r_200 = httpx.post(url, json=valid_payload, headers={"X-SOC-Token": test_tok}, timeout=5.0)
                    self.assertEqual(r_200.status_code, 200)
                    srv.manager.alert_queue.join()
                    self.assertEqual(srv.manager.total_nids_alerts_received, 1)
                    self.assertTrue((Path(tmpdir) / "nids_alerts.jsonl").exists())
            finally:
                srv.stop()
                if orig_dir is None:
                    os.environ.pop("SOC_RUNS_DIR", None)
                else:
                    os.environ["SOC_RUNS_DIR"] = orig_dir

    def test_04_nmap_cancels_anti_lockout_typo_protection(self):
        correlator = KillChainCorrelator(window_sec=300.0)
        attacker_ip = "198.51.100.73"

        p_nmap = self._pick_attack_payload("NMAP_XMAS_TREE_SCAN", src_ip=attacker_ip, burst=1)
        dec_nmap = correlator.evaluate_event(normalize_nids_alert(p_nmap), p_nmap)
        self.assertEqual(dec_nmap.route, "TELEMETRY_ONLY")
        self.assertIn("T1595.002", dec_nmap.mitre_techniques)

        # Sau khi đã quét Nmap, dù chỉ dò chậm 3 lần vào 'soc_admin' cũng phải bị chặn!
        dec_last = None
        for i in range(3):
            pw = _wazuh_payload(
                "5760", 5, "sshd: Authentication failed.", attacker_ip, "soc_admin",
                f"Failed password for soc_admin from {attacker_ip} port 5200{i} ssh2",
                self.base_ts + timedelta(seconds=5 + i * 3),
            )
            dec_last = correlator.evaluate_event(normalize_wazuh_alert(pw), pw)
        self.assertEqual(dec_last.route, "MULTISTEP_CONTAINMENT")
        self.assertTrue(dec_last.should_block_ip)
        self.assertIn("T1595.002", dec_last.mitre_techniques)
        self.assertIn("T1110", dec_last.mitre_techniques)

    def test_05_dos_blocks_attacker_but_refuses_protected_ip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir = os.environ.get("SOC_RUNS_DIR")
            os.environ["SOC_RUNS_DIR"] = tmpdir
            try:
                mgr = WazuhWebhookManager(auto_block=True, test_mode=True, async_ai=False)
                with patch("integrations.wazuh_listener.investigate", return_value={"model": "mock", "tool_calls": 0, "tools_used": [], "conclusion": {"verdict": "malicious_activity_likely", "severity": "high", "confidence": "high", "summary": "ok"}}), \
                     patch("integrations.wazuh_listener.send_alert_email", return_value={"status": "skipped", "preview_path": "x"}):
                    p_evil = self._pick_attack_payload("DOS_SYN_Hping", src_ip="198.51.100.74", burst=5)
                    res_evil = mgr.process_nids_alert(p_evil)
                    self.assertEqual(res_evil["response"]["action"], "block_ip")
                    self.assertEqual(res_evil["response"]["status"], "blocked")

                    p_prot = self._pick_attack_payload("DOS_SYN_Hping", src_ip="192.168.56.1", burst=5)
                    res_prot = mgr.process_nids_alert(p_prot)
                    self.assertEqual(res_prot["response"]["status"], "rejected")
            finally:
                if orig_dir is None:
                    os.environ.pop("SOC_RUNS_DIR", None)
                else:
                    os.environ["SOC_RUNS_DIR"] = orig_dir

    def test_06_distributed_botnet_password_spraying_e1_detected(self):
        correlator = KillChainCorrelator(window_sec=300.0)
        decisions = []
        for idx, bot_ip in enumerate(("198.51.100.81", "198.51.100.82", "198.51.100.83")):
            for j in range(2):
                pw = _wazuh_payload(
                    "5760", 5, "sshd: Authentication failed.", bot_ip, "ubuntu",
                    f"Failed password for ubuntu from {bot_ip} port 610{idx}{j} ssh2",
                    self.base_ts + timedelta(seconds=idx * 10 + j * 3),
                )
                decisions.append(correlator.evaluate_event(normalize_wazuh_alert(pw), pw))
        last = decisions[-1]
        self.assertEqual(last.route, "FAST_BLOCK")
        self.assertTrue(last.should_block_ip)
        self.assertIn("T1110.003", last.mitre_techniques)

    def test_07_tool_query_nids_shap_and_agent_prompt(self):
        self.assertIn("query_nids_shap_flows", TOOLS)
        self.assertIn("query_nids_shap_flows", agent.ALLOWED_ARGS)
        self.assertIn("query_nids_shap_flows", agent.SYSTEM_PROMPT)

        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir = os.environ.get("SOC_RUNS_DIR")
            os.environ["SOC_RUNS_DIR"] = tmpdir
            try:
                mgr = WazuhWebhookManager(auto_block=True, test_mode=True, async_ai=False)
                p = self._pick_attack_payload("DOS_SYN_Hping", src_ip="198.51.100.77", burst=3)
                with patch("integrations.wazuh_listener.investigate", return_value={"model": "mock", "tool_calls": 0, "tools_used": [], "conclusion": {"verdict": "malicious_activity_likely", "severity": "high", "confidence": "high", "summary": "ok"}}), \
                     patch("integrations.wazuh_listener.send_alert_email", return_value={"status": "skipped", "preview_path": "x"}):
                    mgr.process_nids_alert(p)

                res = query_nids_shap_flows(src_ip="198.51.100.77", limit=10)
                self.assertEqual(res["status"], "ok")
                self.assertEqual(res["data"]["total_matched_flows"], 1)
                self.assertIn("TreeSHAP", res["data"]["note"])

                bad = query_nids_shap_flows(src_ip="invalid-ip")
                self.assertEqual(bad["status"], "error")

                prompt = agent.build_user_prompt(normalize_nids_alert(p), [], must_conclude=False)
                self.assertIn("NIDS & TREESHAP CONTEXT", prompt)
                self.assertIn("query_nids_shap_flows", prompt)

                payload_ui = cockpit_app.build_real_cockpit_payload()
                self.assertEqual(payload_ui["stats"]["nids_alerts_count"], 1)
                nids_incs = [i for i in payload_ui["incidents"] if i.get("sourceTag") == "NIDS • XGBOOST+SHAP"]
                self.assertGreaterEqual(len(nids_incs), 1)
                self.assertIsNotNone(nids_incs[0]["nidsShap"])
            finally:
                if orig_dir is None:
                    os.environ.pop("SOC_RUNS_DIR", None)
                else:
                    os.environ["SOC_RUNS_DIR"] = orig_dir

    def test_08_domain_shift_guard_http_curl_arp_poisoning(self):
        """ARP_poisioning đơn lẻ trên HTTP/ICMP do lệch miền RT-IoT2022 -> DEFER_TO_LLM và giữ Anti-Lockout."""
        correlator = KillChainCorrelator(window_sec=300.0)
        client_ip = "198.51.100.90"

        # 1. Luồng HTTP curl cổng 80 bị gắn nhầm ARP_poisioning (conf=0.871, burst=1) -> KHÔNG chặn, KHÔNG hủy Anti-Lockout
        p_curl = self._pick_attack_payload("ARP_poisioning", src_ip=client_ip, burst=1)
        p_curl["dst_port"] = 80
        p_curl["proto"] = "tcp"
        p_curl["service"] = "http"
        p_curl["confidence"] = 0.871
        dec_curl = correlator.evaluate_event(normalize_nids_alert(p_curl), p_curl)
        self.assertEqual(dec_curl.route, "DEFER_TO_LLM")
        self.assertFalse(dec_curl.should_block_ip)
        self.assertIn("DOMAIN-SHIFT GUARD", dec_curl.reason)

        # Quản trị viên gõ nhầm mật khẩu (2 lần Rule 5760 + lần 3 Rule 5763 level 10) vẫn được Anti-Lockout bảo vệ
        for i in range(2):
            pw = _wazuh_payload(
                "5760", 5, "sshd: Authentication failed.", client_ip, "soc_admin",
                f"Failed password for soc_admin from {client_ip} port 5300{i} ssh2",
                self.base_ts + timedelta(seconds=10 + i * 5),
            )
            correlator.evaluate_event(normalize_wazuh_alert(pw), pw)
        pw_5763 = _wazuh_payload(
            "5763", 10, "sshd: brute force trying to get access to the system.", client_ip, "soc_admin",
            f"Failed password for soc_admin from {client_ip} port 53009 ssh2",
            self.base_ts + timedelta(seconds=22),
        )
        dec_typo = correlator.evaluate_event(normalize_wazuh_alert(pw_5763), pw_5763)
        self.assertEqual(dec_typo.route, "DEFER_TO_LLM")
        self.assertFalse(dec_typo.should_block_ip)
        self.assertTrue(dec_typo.is_false_positive_protected)

        # 2. ARP_poisioning thật (UDP/5353, dns, burst=3) vẫn phải FAST_BLOCK
        p_real = self._pick_attack_payload("ARP_poisioning", src_ip="198.51.100.91", burst=3)
        dec_real = correlator.evaluate_event(normalize_nids_alert(p_real), p_real)
        self.assertEqual(dec_real.route, "FAST_BLOCK")
        self.assertTrue(dec_real.should_block_ip)

    def test_09_protected_ips_cover_both_lab_ips_and_dynamic_ssh_host(self):
        """PolicyEngine phải từ chối chặn cả .20, .101, .1 và IP động từ SSH_HOST."""
        from core.policy_engine import evaluate_action

        for ip in ("192.168.56.1", "192.168.56.20", "192.168.56.101"):
            dec = evaluate_action("block_ip", ip, {"verdict": "malicious_activity_likely"})
            self.assertFalse(dec.allowed, f"PolicyEngine phải bảo vệ {ip}")

        with patch.dict(os.environ, {"SSH_HOST": "192.168.56.222"}):
            dec_dyn = evaluate_action("block_ip", "192.168.56.222", {"verdict": "malicious_activity_likely"})
            self.assertFalse(dec_dyn.allowed, "PolicyEngine phải bảo vệ IP động SSH_HOST")

    def test_10_flow_table_ingest_flush_order_matches_soc_bridge(self):
        """Kiểm chứng FlowTable.ingest_packet / flush_expired(now_ts) khớp đúng tuple (meta, features) với soc_bridge."""
        from nids.flow_extractor import FlowTable, PacketInfo

        table = FlowTable(idle_timeout=1.5, ignore_ports={5000, 8000, 8501})
        pkt = PacketInfo(
            ts=100.0,
            src_ip="192.168.56.10",
            dst_ip="192.168.56.20",
            src_port=54321,
            dst_port=21,
            proto="tcp",
            header_len=20,
            payload_len=120,
            syn_flag=1,
            fin_flag=0,
            rst_flag=0,
            window=65535,
        )
        self.assertEqual(table.ingest_packet(pkt), [])
        expired = table.flush_expired(103.0)
        self.assertEqual(len(expired), 1)
        meta, row_dict = expired[0]
        self.assertEqual(meta["src_ip"], "192.168.56.10")
        self.assertEqual(meta["dst_port"], 21)
        self.assertIn("fwd_pkts_payload.min", row_dict)

        bridge = NidsSocBridge(engine=self.engine, min_confidence=0.0, debounce_sec=0.0)
        payload = bridge.analyze_flow(row_dict, meta=meta, force_emit=True, now_ts=103.0)
        if payload is not None:
            valid, msg = validate_nids_payload_schema(payload)
            self.assertTrue(valid, msg)

    def test_11_agent_conclusion_normalizes_qwen3_verdict_variants(self):
        """Kiểm chứng bộ chuẩn hóa kết luận nhận đúng các biến thể verdict/severity/confidence tiếng Anh & Việt của qwen3:4b."""
        cases = [
            ("likely_benign", "thấp", "cao", "benign_likely", "low", "high"),
            ("an toàn", "info", "trung bình", "benign_likely", "info", "medium"),
            ("tấn công mạng", "cao", "high", "malicious_activity_likely", "high", "high"),
            ("cần xác minh thêm", "trung bình", "thấp", "suspicious_needs_more_data", "medium", "low"),
        ]
        for raw_v, raw_s, raw_c, exp_v, exp_s, exp_c in cases:
            norm = agent._normalize_conclusion({
                "action": "conclude",
                "verdict": raw_v,
                "severity": raw_s,
                "confidence": raw_c,
                "summary": "ok",
                "evidence": [],
                "missing_data": [],
                "recommended_actions": [],
            })
            self.assertIsNone(agent.validate_conclusion(norm))
            self.assertEqual(norm["verdict"], exp_v)
            self.assertEqual(norm["severity"], exp_s)
            self.assertEqual(norm["confidence"], exp_c)

        bad_err = agent.validate_conclusion({"verdict": "weird_label", "severity": "low", "confidence": "low", "summary": "x", "evidence": [], "missing_data": [], "recommended_actions": []})
        self.assertIn("allowed:", bad_err)

    def test_12_agent_normalizes_tool_name_as_action_and_extra_args(self):
        """Kiểm chứng qwen3:4b đặt tên tool làm action và truyền khóa thừa vẫn gọi đúng schema chỉ đọc."""
        from unittest.mock import patch

        class _SeqClient:
            def __init__(self, responses):
                self._responses = list(responses)
                self.model = "mock-qwen3"

            def generate(self, system_prompt, user_prompt):
                return self._responses.pop(0)

        captured_nids = {}

        def _fake_nids(**kwargs):
            captured_nids.update(kwargs)
            return {"tool": "query_nids_shap_flows", "status": "ok", "data": {"total_matched_flows": 1}}

        def _fake_net(**kwargs):
            return {"tool": "inspect_network_connections", "status": "ok", "data": {"connections": []}}

        client = _SeqClient([
            {
                "action": "query_nids_shap_flows",
                "args": {"ip": "192.168.56.10", "flow_type": "DOS_SYN_Hping", "confidence_threshold": 0.99},
                "thought": "Kiểm tra luồng NIDS từ 192.168.56.10.",
            },
            {
                "action": "inspect_network_connections",
                "args": {"ip": "192.168.56.10"},
                "thought": "Kiểm tra kết nối mạng đang mở.",
            },
            {
                "action": "conclude",
                "verdict": "malicious_activity_likely",
                "severity": "high",
                "confidence": "high",
                "summary": "Phát hiện tấn công DOS_SYN_Hping từ 192.168.56.10.",
                "evidence": ["NIDS bắt được DOS_SYN_Hping"],
                "missing_data": [],
                "recommended_actions": ["Chặn IP 192.168.56.10"],
            },
        ])

        with tempfile.TemporaryDirectory() as tmpdir, patch.dict(os.environ, {"SOC_RUNS_DIR": tmpdir}):
            with patch.dict(agent.TOOLS, {"query_nids_shap_flows": _fake_nids, "inspect_network_connections": _fake_net}):
                run = agent.investigate({"rule": "NIDS:DOS_SYN_Hping", "src_ip": "192.168.56.10"}, client=client, verbose=False, max_steps=3, min_steps=2)

        self.assertEqual(run["tool_calls"], 2)
        self.assertEqual(captured_nids, {"src_ip": "192.168.56.10"})
        self.assertEqual(run["conclusion"]["verdict"], "malicious_activity_likely")

    def test_13_agent_normalizes_synthesis_action_and_percent_confidence(self):
        """Kiểm chứng action='synthesis', args lồng {'args': {}}, và confidence dạng phần trăm '94.92%'."""
        from unittest.mock import patch

        class _SeqClient:
            def __init__(self, responses):
                self._responses = list(responses)
                self.model = "mock-qwen3"

            def generate(self, system_prompt, user_prompt):
                return self._responses.pop(0)

        client = _SeqClient([
            {"action": "call_tool", "tool": "check_ssh_config", "args": {"args": {}}, "thought": "Kiểm tra cấu hình SSH."},
            {"action": "call_tool", "tool": "query_wazuh_history", "args": {"src_ip": "192.168.56.10"}, "thought": "Tra lịch sử Wazuh."},
            {
                "action": "synthesis",
                "verdict": "malicious_activity_likely",
                "severity": "high",
                "confidence": "94.92%",
                "summary": "Tấn công SSH brute-force.",
                "evidence": ["3 lần sai"],
                "missing_data": [],
                "recommended_actions": ["Chặn IP"],
            },
        ])

        with tempfile.TemporaryDirectory() as tmpdir, patch.dict(os.environ, {"SOC_RUNS_DIR": tmpdir}):
            with patch.dict(
                agent.TOOLS,
                {
                    "check_ssh_config": lambda **kw: {"tool": "check_ssh_config", "status": "ok", "data": {}},
                    "query_wazuh_history": lambda **kw: {"tool": "query_wazuh_history", "status": "ok", "data": {}},
                },
            ):
                run = agent.investigate({"rule": "wazuh_rule_5760", "src_ip": "192.168.56.10"}, client=client, verbose=False, max_steps=3, min_steps=2)

        self.assertEqual(run["tool_calls"], 2)
        self.assertEqual(run["conclusion"]["verdict"], "malicious_activity_likely")
        self.assertEqual(run["conclusion"]["confidence"], "high")

    def test_14_validate_call_remains_strict_with_allowed_hint(self):
        """Kiểm chứng validate_call vẫn từ chối khóa ngoài schema và liệt kê rõ danh sách allowed."""
        err = agent.validate_call("query_nids_shap_flows", {"flow_type": "x"})
        self.assertIsNotNone(err)
        self.assertIn("allowed:", err)

    def test_15_build_user_prompt_compact_for_nids_alert(self):
        """Prompt sinh từ alert NIDS phải gọn (< 2800 ký tự), giữ đủ ngữ cảnh NIDS/TreeSHAP và mẫu Form 2 khi must_conclude."""
        p = self._pick_attack_payload("DOS_SYN_Hping", src_ip="192.168.56.10", burst=1)
        alert = normalize_nids_alert(p)
        prompt_open = agent.build_user_prompt(alert, [], must_conclude=False)
        self.assertLess(len(prompt_open), 2800)
        self.assertIn("NIDS & TREESHAP CONTEXT", prompt_open)
        self.assertIn("query_nids_shap_flows", prompt_open)

        prompt_must = agent.build_user_prompt(alert, [], must_conclude=True)
        self.assertLess(len(prompt_must), 2800)
        self.assertIn("malicious_activity_likely|suspicious_needs_more_data", prompt_must)

    def test_16_agent_unwraps_nested_conclusion_and_aliases(self):
        """Bộ chuẩn hóa phải bóc tách được khóa lồng conclusion và alias classification/risk_level/explanation."""
        norm = agent._normalize_conclusion({
            "action": "conclude",
            "conclusion": {
                "classification": "malicious_activity_likely",
                "risk_level": "high",
                "confidence": "high",
                "explanation": "Phát hiện brute-force SSH kèm quét NIDS.",
            },
        })
        self.assertIsNone(agent.validate_conclusion(norm))
        self.assertEqual(norm["verdict"], "malicious_activity_likely")
        self.assertEqual(norm["severity"], "high")
        self.assertEqual(norm["confidence"], "high")
        self.assertEqual(norm["summary"], "Phát hiện brute-force SSH kèm quét NIDS.")

    def test_17_agent_forces_conclude_after_duplicate_call_when_min_steps_met(self):
        """Sau khi đủ min_steps tool độc lập, 1 lượt gọi lặp bị từ chối phải ép kết luận ở lượt kế tiếp."""
        import tempfile
        from unittest.mock import patch

        seen_prompts = []

        class _DupClient:
            def __init__(self):
                self.model = "mock-qwen3"
                self.calls = 0

            def generate(self, system_prompt, user_prompt):
                self.calls += 1
                seen_prompts.append(user_prompt)
                if self.calls == 1:
                    return {"action": "call_tool", "tool": "query_wazuh_history", "args": {"src_ip": "192.168.56.10"}, "thought": "Tra Wazuh."}
                if self.calls == 2:
                    return {"action": "call_tool", "tool": "check_ssh_config", "args": {}, "thought": "Kiểm tra SSH."}
                if self.calls == 3:
                    return {"action": "call_tool", "tool": "query_wazuh_history", "args": {"src_ip": "192.168.56.10"}, "thought": "Lặp lại."}
                return {
                    "action": "conclude",
                    "verdict": "malicious_activity_likely",
                    "severity": "high",
                    "confidence": "high",
                    "summary": "Chuỗi NIDS và SSH brute-force xác nhận.",
                    "evidence": ["3 lần sai SSH", "DOS_SYN_Hping"],
                    "missing_data": [],
                    "recommended_actions": ["Giữ chặn UFW"],
                }

        client = _DupClient()
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir = os.environ.get("SOC_RUNS_DIR")
            os.environ["SOC_RUNS_DIR"] = tmpdir
            try:
                with patch.dict(
                    agent.TOOLS,
                    {
                        "query_wazuh_history": lambda **kw: {"tool": "query_wazuh_history", "status": "ok", "data": {"total_matched_events": 3}},
                        "check_ssh_config": lambda **kw: {"tool": "check_ssh_config", "status": "ok", "data": {"settings": {}}},
                    },
                ):
                    run = agent.investigate({"rule": "wazuh_rule_5760", "src_ip": "192.168.56.10"}, client=client, verbose=False, max_steps=3, min_steps=2)
            finally:
                if orig_dir is None:
                    os.environ.pop("SOC_RUNS_DIR", None)
                else:
                    os.environ["SOC_RUNS_DIR"] = orig_dir

        self.assertEqual(client.calls, 4)
        self.assertIn("step limit", seen_prompts[3])
        self.assertIn("malicious_activity_likely|suspicious_needs_more_data", seen_prompts[3])
        self.assertEqual(run["conclusion"]["verdict"], "malicious_activity_likely")
        self.assertFalse(run["conclusion"].get("fallback", False))


if __name__ == "__main__":
    unittest.main()
