#!/usr/bin/env python3
"""
nids/soc_bridge.py - Cầu nối cảm biến mạng NIDS (RT-IoT2022 XGBoost E2 + Exact TreeSHAP)
tới SentinelXDR Webhook (/api/v1/nids-alert).

Hỗ trợ 3 chế độ thu thập:
  - live: Bắt gói trực tiếp trên card mạng qua Scapy FlowTable.
  - pcap: Trích xuất luồng từ tệp .pcap (dự phòng trình diễn không cần VM).
  - csv : Phát lại các dòng đặc trưng RT-IoT2022 từ tệp .csv (mặc định rt_test_sample_100.csv).
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

import httpx
import pandas as pd

try:
    from nids.engine import RTInferenceEngine
    from nids.flow_extractor import FlowTable, _ensure_scapy_layers, extract_flows_from_pcap, parse_scapy_packet
except ImportError:
    ROOT_DIR = Path(__file__).resolve().parent.parent
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    from nids.engine import RTInferenceEngine
    from nids.flow_extractor import FlowTable, _ensure_scapy_layers, extract_flows_from_pcap, parse_scapy_packet

DEFAULT_SAMPLE_CSV = Path(__file__).resolve().parent / "sample_data" / "rt_test_sample_100.csv"

ATTACK_MITRE_MAP: Dict[str, Dict[str, Any]] = {
    "NMAP_TCP_scan": {
        "category": "recon",
        "mitre_id": ["T1595.002"],
        "mitre_tactic": ["Reconnaissance"],
        "severity_hint": "medium",
    },
    "NMAP_UDP_SCAN": {
        "category": "recon",
        "mitre_id": ["T1595.002"],
        "mitre_tactic": ["Reconnaissance"],
        "severity_hint": "medium",
    },
    "NMAP_FIN_SCAN": {
        "category": "recon",
        "mitre_id": ["T1595.002"],
        "mitre_tactic": ["Reconnaissance"],
        "severity_hint": "medium",
    },
    "NMAP_XMAS_TREE_SCAN": {
        "category": "recon",
        "mitre_id": ["T1595.002"],
        "mitre_tactic": ["Reconnaissance"],
        "severity_hint": "medium",
    },
    "NMAP_OS_DETECTION": {
        "category": "recon",
        "mitre_id": ["T1595.002"],
        "mitre_tactic": ["Reconnaissance"],
        "severity_hint": "medium",
    },
    "DOS_SYN_Hping": {
        "category": "dos",
        "mitre_id": ["T1498"],
        "mitre_tactic": ["Impact"],
        "severity_hint": "high",
    },
    "DDOS_Slowloris": {
        "category": "dos",
        "mitre_id": ["T1498"],
        "mitre_tactic": ["Impact"],
        "severity_hint": "high",
    },
    "ARP_poisioning": {
        "category": "mitm",
        "mitre_id": ["T1557.002"],
        "mitre_tactic": ["Credential Access", "Collection"],
        "severity_hint": "high",
    },
    "Metasploit_Brute_Force_SSH": {
        "category": "bruteforce",
        "mitre_id": ["T1110"],
        "mitre_tactic": ["Credential Access"],
        "severity_hint": "high",
    },
}


def get_attack_metadata(label: str) -> Dict[str, Any]:
    return ATTACK_MITRE_MAP.get(
        label,
        {
            "category": "unknown",
            "mitre_id": ["T1046"],
            "mitre_tactic": ["Discovery"],
            "severity_hint": "medium",
        },
    )


class NidsSocBridge:
    """Chạy suy luận XGBoost E2 + exact TreeSHAP và debounce alert trước khi đẩy sang SOC Webhook."""

    def __init__(
        self,
        engine: Optional[RTInferenceEngine] = None,
        min_confidence: float = 0.70,
        debounce_sec: float = 5.0,
        top_k_shap: int = 8,
    ) -> None:
        self.engine = engine if engine is not None else RTInferenceEngine()
        self.min_confidence = float(min_confidence)
        self.debounce_sec = float(debounce_sec)
        self.top_k_shap = int(top_k_shap)
        self._debounce_state: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def reset_debounce(self) -> None:
        self._debounce_state.clear()

    def _register_and_check_debounce(self, src_ip: str, label: str, now_ts: float, force_emit: bool) -> Tuple[bool, int]:
        key = (src_ip, label)
        st = self._debounce_state.get(key)
        if st is None:
            self._debounce_state[key] = {"last_emit": now_ts, "count": 0}
            return True, 1

        elapsed = now_ts - float(st["last_emit"])
        st["count"] = int(st["count"]) + 1
        if force_emit or elapsed >= self.debounce_sec:
            burst = int(st["count"])
            st["last_emit"] = now_ts
            st["count"] = 0
            return True, burst
        return False, int(st["count"])

    def analyze_flow(
        self,
        raw_row: Dict[str, Any],
        meta: Optional[Dict[str, Any]] = None,
        force_emit: bool = False,
        timestamp_iso: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """Phân tích một luồng mạng. Trả về payload NIDS+TreeSHAP nếu là tấn công đủ ngưỡng."""
        meta = meta or {}
        pred = self.engine.predict_one(raw_row)
        if not pred["is_attack"] or float(pred["confidence"]) < self.min_confidence:
            return None

        src_ip = str(meta.get("src_ip") or "192.168.56.10").strip()
        dst_ip = str(meta.get("dst_ip") or "192.168.56.101").strip()
        src_port = int(meta.get("src_port", raw_row.get("id.orig_p", 0) or 0))
        dst_port = int(meta.get("dst_port", raw_row.get("id.resp_p", 0) or 0))
        proto = str(meta.get("proto", raw_row.get("proto", "tcp")) or "tcp")
        service = str(raw_row.get("service", "-") or "-")

        eff_ts = time.time() if now_ts is None else float(now_ts)
        should_emit, burst_count = self._register_and_check_debounce(
            src_ip=src_ip,
            label=pred["predicted_label"],
            now_ts=eff_ts,
            force_emit=force_emit,
        )
        if not should_emit:
            return None

        shap_res = self.engine.explain_encoded(
            pred["encoded_row"],
            pred["raw_row"],
            target_class_idx=pred["predicted_idx"],
            top_k=self.top_k_shap,
        )
        attack_meta = get_attack_metadata(pred["predicted_label"])

        return {
            "id": f"nids-{uuid.uuid4().hex[:12]}",
            "timestamp": timestamp_iso or datetime.now(timezone.utc).isoformat(),
            "sensor": "SentinelXDR-NIDS-RT-IoT2022-E2",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "proto": proto,
            "service": service,
            "predicted_label": pred["predicted_label"],
            "category": attack_meta["category"],
            "confidence": round(float(pred["confidence"]), 6),
            "burst_flow_count": int(burst_count),
            "mitre_id": list(attack_meta["mitre_id"]),
            "mitre_tactic": list(attack_meta["mitre_tactic"]),
            "severity_hint": attack_meta["severity_hint"],
            "timings_ms": {
                "preprocess_ms": round(float(pred["preprocess_ms"]), 4),
                "predict_ms": round(float(pred["predict_ms"]), 4),
                "shap_ms": round(float(shap_res["shap_ms"]), 4),
            },
            "shap_explanation": {
                "target_class": shap_res["target_class"],
                "base_value": round(float(shap_res["base_value"]), 6),
                "raw_margin": round(float(shap_res["raw_margin"]), 6),
                "additivity_error": float(shap_res["additivity_error"]),
                "summary_vi": shap_res["summary_vi"],
                "note": shap_res["note"],
                "top_contributions": shap_res["top_contributions"],
            },
        }

    def send_to_webhook(
        self,
        payload: Dict[str, Any],
        webhook_url: str = "http://127.0.0.1:5000/api/v1/nids-alert",
        auth_token: Optional[str] = None,
        verify_tls: bool = False,
        timeout: float = 5.0,
    ) -> httpx.Response:
        token = (auth_token if auth_token is not None else os.getenv("WEBHOOK_AUTH_TOKEN", "")).strip()
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-SOC-Token"] = token
        return httpx.post(webhook_url, json=payload, headers=headers, verify=verify_tls, timeout=timeout)

    def replay_csv(
        self,
        csv_path: Path | str = DEFAULT_SAMPLE_CSV,
        default_src_ip: str = "192.168.56.10",
        default_dst_ip: str = "192.168.56.101",
        max_rows: int = 50,
        force_emit: bool = False,
        callback: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> list[Dict[str, Any]]:
        df = pd.read_csv(csv_path)
        emitted: list[Dict[str, Any]] = []
        for idx, row in df.head(max_rows).iterrows():
            row_dict = row.to_dict()
            meta = {
                "src_ip": str(row_dict.get("src_ip") or default_src_ip),
                "dst_ip": str(row_dict.get("dst_ip") or default_dst_ip),
                "src_port": int(row_dict.get("id.orig_p", 0) or 0),
                "dst_port": int(row_dict.get("id.resp_p", 0) or 0),
                "proto": str(row_dict.get("proto", "tcp") or "tcp"),
            }
            payload = self.analyze_flow(row_dict, meta=meta, force_emit=force_emit)
            if payload is not None:
                emitted.append(payload)
                if callback is not None:
                    callback(payload)
        return emitted

    def replay_pcap(
        self,
        pcap_path: Path | str,
        force_emit: bool = False,
        callback: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> list[Dict[str, Any]]:
        flows = extract_flows_from_pcap(str(pcap_path))
        emitted: list[Dict[str, Any]] = []
        for meta, row_dict in flows:
            payload = self.analyze_flow(row_dict, meta=meta, force_emit=force_emit)
            if payload is not None:
                emitted.append(payload)
                if callback is not None:
                    callback(payload)
        return emitted

    def capture_live(
        self,
        iface: str,
        bpf_filter: str = "ip",
        ignore_ports: tuple[int, ...] = (5000, 8000, 8501),
        ignore_ips: Optional[set[str]] = None,
        callback: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> None:
        from scapy.all import AsyncSniffer

        _ensure_scapy_layers()
        ignored = set(ignore_ports)
        table = FlowTable(ignore_ports=ignored)
        table_lock = threading.Lock()
        if ignore_ips is None:
            coord_ip = os.getenv("WEBHOOK_HOST", "192.168.56.1").strip()
            ignored_ips = {ip for ip in ("127.0.0.1", coord_ip) if ip and ip != "0.0.0.0"}
        else:
            ignored_ips = {ip.strip() for ip in ignore_ips if ip and ip.strip()}

        def _handle_flow(row_dict: Dict[str, Any], meta: Dict[str, Any]) -> None:
            payload = self.analyze_flow(row_dict, meta=meta)
            if payload is not None and callback is not None:
                callback(payload)

        def _on_pkt(pkt: Any) -> None:
            pinfo = parse_scapy_packet(pkt)
            if pinfo is None:
                return
            if pinfo.src_port in ignored or pinfo.dst_port in ignored:
                return
            if ignored_ips and (pinfo.src_ip in ignored_ips or pinfo.dst_ip in ignored_ips):
                return
            with table_lock:
                completed = table.ingest_packet(pinfo)
            for meta, row_dict in completed:
                _handle_flow(row_dict, meta)

        sniffer = AsyncSniffer(iface=iface, filter=bpf_filter, prn=_on_pkt, store=False)
        sniffer.start()
        try:
            while True:
                time.sleep(1.0)
                with table_lock:
                    expired = table.flush_expired(time.time())
                for meta, row_dict in expired:
                    _handle_flow(row_dict, meta)
        except KeyboardInterrupt:
            sniffer.stop()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="SentinelXDR NIDS Bridge (XGBoost E2 + Exact TreeSHAP -> Webhook)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--csv", type=str, help="Phát lại tệp CSV đặc trưng RT-IoT2022")
    mode.add_argument("--pcap", type=str, help="Phân tích tệp PCAP thật")
    mode.add_argument("--live", type=str, metavar="IFACE", help="Bắt gói trực tiếp trên card mạng (VD: enp0s8)")
    parser.add_argument("--src-ip", type=str, default="192.168.56.10", help="IP nguồn mặc định khi CSV thiếu cột src_ip")
    parser.add_argument("--dst-ip", type=str, default="192.168.56.101", help="IP đích mặc định khi CSV thiếu cột dst_ip")
    parser.add_argument("--max-rows", type=int, default=30, help="Số dòng tối đa khi phát lại CSV")
    parser.add_argument("--webhook", type=str, default="http://127.0.0.1:5000/api/v1/nids-alert", help="URL Webhook đích")
    parser.add_argument("--token", type=str, default=None, help="Token X-SOC-Token (mặc định đọc WEBHOOK_AUTH_TOKEN)")
    parser.add_argument("--dry-run", action="store_true", help="Chỉ phân tích và in kết quả, không gửi HTTP")
    parser.add_argument("--insecure", action="store_true", help="Bỏ kiểm tra chứng chỉ TLS tự ký khi test Lab")
    parser.add_argument("--include-coordinator-ip", action="store_true", help="Không bỏ qua lưu lượng từ/đến WEBHOOK_HOST khi bắt gói trực tiếp")
    args = parser.parse_args()

    bridge = NidsSocBridge()

    def _emit(payload: Dict[str, Any]) -> None:
        print(
            f"[NIDS] {payload['predicted_label']} (conf={payload['confidence']:.2%}, burst={payload['burst_flow_count']}) "
            f"| {payload['src_ip']} -> {payload['dst_ip']}:{payload['dst_port']} | {payload['shap_explanation']['summary_vi']}"
        )
        if not args.dry_run:
            try:
                resp = bridge.send_to_webhook(payload, webhook_url=args.webhook, auth_token=args.token, verify_tls=not args.insecure)
                print(f"       -> Webhook HTTP {resp.status_code}")
            except Exception as exc:
                print(f"       -> [CẢNH BÁO] Gửi Webhook thất bại (sniffer vẫn tiếp tục): {exc}")

    if args.csv:
        emitted = bridge.replay_csv(args.csv, default_src_ip=args.src_ip, default_dst_ip=args.dst_ip, max_rows=args.max_rows, callback=_emit)
        print(f"Tổng cảnh báo NIDS+TreeSHAP phát đi: {len(emitted)}")
    elif args.pcap:
        emitted = bridge.replay_pcap(args.pcap, callback=_emit)
        print(f"Tổng cảnh báo NIDS+TreeSHAP phát đi: {len(emitted)}")
    else:
        print(f"[*] Bắt gói trực tiếp trên '{args.live}' -> {args.webhook} (Ctrl+C để dừng)")
        live_ignore_ips = set() if args.include_coordinator_ip else None
        bridge.capture_live(args.live, ignore_ips=live_ignore_ips, callback=_emit)


if __name__ == "__main__":
    main()
