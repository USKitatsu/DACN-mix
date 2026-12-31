#!/usr/bin/env python3

"""

cli.py - Giao diện dòng lệnh hợp nhất (Unified CLI) cho AI SOC Investigation & Defense Agent.

Hỗ trợ quét cảnh báo, kích hoạt điều tra tự động, thực thi phản ứng có kiểm soát (Policy Engine & UFW),

chạy kiểm thử và khởi chạy Web Dashboard.

"""

import argparse

import json

import os

import re

import subprocess

import sys

# Đảm bảo in UTF-8 không lỗi font tiếng Việt trên PowerShell Windows

if hasattr(sys.stdout, "reconfigure"):

    sys.stdout.reconfigure(encoding="utf-8")

from telemetry.read_logs import run_fixed_command, HOST, USER

from telemetry.log_parser import parse_log

from telemetry.detection import detect_all, alert_to_dict

from core.agent import investigate

from telemetry.tools import (

    TOOLS,

    RESPONSE_TOOLS,

    block_ip,

    unblock_ip,

    verify_response,

    get_firewall_status,

)

from core.policy_engine import (

    evaluate_action,

    record_audit_log,

    is_protected_ip,

    validate_ip,

    save_active_block,

    remove_active_block,

    load_active_blocks,

    DEFAULT_BLOCK_TTL_MINUTES,

)

from integrations.notifier import send_test_email, get_email_config

from integrations.monitor_daemon import SOCMonitorDaemon

from integrations.wazuh_listener import start_wazuh_listener

def extract_ip(text):

    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text or "")

    return m.group(0) if m else None

def fetch_alerts(lines=1000):
    """
    Truy xuất các cảnh báo an ninh từ Kho dữ liệu tập trung của Wazuh SIEM (runs/wazuh_alerts.jsonl).
    Tuân thủ nguyên tắc Zero-Trust: Agent nhận và xử lý cảnh báo từ SIEM, không SSH vào endpoint đọc raw log.
    """
    w_file = os.path.join("runs", "wazuh_alerts.jsonl")
    if not os.path.exists(w_file):
        return []
    alerts = []
    try:
        with open(w_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    alt = item.get("alert")
                    if alt:
                        alerts.append(alt)
        return alerts[-lines:]
    except Exception as ex:
        print(f"[-] Lỗi đọc kho cảnh báo Wazuh: {ex}")
        return []

def cmd_scan(args):
    """Lệnh quét và liệt kê toàn bộ các cảnh báo an ninh từ Wazuh SIEM."""
    print(f"[*] Đang truy vấn kho cảnh báo tập trung Wazuh SIEM (quét tối đa {args.lines} sự kiện)...")
    alerts = fetch_alerts(lines=args.lines)
    if alerts is None:
        sys.exit(1)
    print(f"\n[+] Kết quả: Tìm thấy tổng cộng {len(alerts)} cảnh báo an ninh từ Wazuh SIEM:\n")

    if not alerts:

        print("    ✅ Hệ thống an toàn! Không có cảnh báo bất thường.")

        return

    for i, a in enumerate(alerts):

        rule = a.get("rule", "Unknown")

        sev = a.get("severity_hint", "N/A").upper()

        summary = a.get("summary", "")

        print(f"  [{i}] ({rule} | Mức độ: {sev})")

        print(f"      Tóm tắt: {summary}")

        if args.verbose:

            print(f"      Chi tiết: {json.dumps(a, ensure_ascii=False, indent=8)}")

        print()

    print(f"💡 Gợi ý: Gõ 'python cli.py investigate <số_thứ_tự>' để Agent tự động điều tra.")

def cmd_investigate(args):

    """Lệnh kích hoạt Agent điều tra tự động một cảnh báo cụ thể."""

    print(f"[*] Đang thu thập cảnh báo từ máy chủ {HOST}...")

    alerts = fetch_alerts(lines=args.lines)

    if alerts is None:

        sys.exit(1)

    if not alerts:

        print("[-] Không có cảnh báo nào để điều tra.")

        return

    # Xác định chỉ số cảnh báo cần điều tra

    idx = args.index

    if idx is None:

        idx = len(alerts) - 1  # Mặc định lấy cảnh báo mới nhất

    elif idx < 0 or idx >= len(alerts):

        print(f"[-] Chỉ số cảnh báo #{idx} không hợp lệ! Danh sách hiện có từ 0 đến {len(alerts) - 1}.")

        sys.exit(1)

    alert = alerts[idx]

    rule = alert.get("rule", "Unknown")

    sev = alert.get("severity_hint", "N/A")

    print(f"\n" + "=" * 65)

    print(f"🚀 KÍCH HOẠT SOC AGENT ĐIỀU TRA CẢNH BÁO #{idx} [{rule}]")

    print(f"   Mức độ: {sev.upper()} | Tóm tắt: {alert.get('summary')}")

    print("=" * 65 + "\n")

    run = investigate(alert, verbose=not args.quiet)

    c = run.get("conclusion", {})

    print(f"\n" + "=" * 65)

    print(f"📋 BÁO CÁO KẾT LUẬN ĐIỀU TRA ({run.get('model')}, {run.get('elapsed_sec')}s, {run.get('tool_calls')} bước)")

    print("=" * 65)

    print(f"Verdict:     {c.get('verdict')} | Severity: {c.get('severity')} | Confidence: {c.get('confidence')}")

    print(f"\nTóm tắt vụ việc:\n{c.get('summary')}\n")

    print("Bằng chứng đã xác thực:")

    for ev in c.get("evidence", []):

        print(f"  - ✅ {ev}")

    if c.get("missing_data"):

        print("\nDữ liệu còn thiếu:")

        for md in c.get("missing_data", []):

            print(f"  - ❓ {md}")

    print("\nĐề xuất xử lý (Remediation Actions):")

    recs = c.get("recommended_actions", [])

    for act in recs:

        print(f"  - 👉 {act}")

    print(f"\n[+] Toàn bộ nhật ký phiên điều tra đã lưu tại: {run.get('saved_to')}")

    # ==========================================================

    # LỚP PHẢN ỨNG CÓ KIỂM SOÁT (POLICY ENGINE & HITL PROMPT)

    # ==========================================================

    for act in recs:

        target_ip = extract_ip(act) or alert.get("src_ip")

        if any(k in act.lower() for k in ["chặn", "block", "ufw", "cấm"]) and target_ip:

            print("\n" + "-" * 65)

            print(f"🛡️  THẨM ĐỊNH AN TOÀN TỪ POLICY ENGINE CHO HÀNH ĐỘNG CHẶN IP '{target_ip}':")

            decision = evaluate_action(

                action="block_ip",

                target=target_ip,

                context={

                    "alert": alert,

                    "evidence": c.get("evidence", []),

                    "verdict": c.get("verdict"),

                    "confidence": c.get("confidence"),

                    "severity": c.get("severity"),

                }

            )

            if not decision.allowed:

                print(f"🛑 [BỊ TỪ CHỐI BẢO MẬT] {decision.reason}")

                print(f"   Mức độ rủi ro: {decision.risk_level} -> Hủy bỏ hành động chặn.")

            else:

                print(f"✅ [CHẤP THUẬN AN TOÀN] {decision.reason}")

                print(f"⚠️  Hành động có mức rủi ro {decision.risk_level}. Yêu cầu xác nhận con người (HITL).")

                try:

                    confirm = input(f"👉 Bạn có đồng ý thực thi chặn IP '{target_ip}' ({DEFAULT_BLOCK_TTL_MINUTES} phút) trên UFW không? [y/N]: ").strip().lower()

                except EOFError:

                    confirm = "n"

                if confirm == "y":

                    print(f"[*] Đang thực thi Wrapper Script chặn UFW và xác minh trên {HOST}...")

                    exec_res = block_ip(target_ip)

                    verify_res = verify_response(target_ip, expected_state="blocked")

                    record_audit_log(

                        action="block_ip",

                        target=target_ip,

                        operator="SOC Analyst (CLI HITL)",

                        policy_decision=decision,

                        execution_result=exec_res,

                        verification_result=verify_res

                    )

                    if exec_res.get("status") == "ok":

                        save_active_block(target_ip, ttl_minutes=DEFAULT_BLOCK_TTL_MINUTES, reason=decision.reason)

                        print(f"[+] {verify_res.get('data', {}).get('message', 'Thành công!')}")

                        if verify_res.get("data", {}).get("ufw_warning"):

                            print(f"[-] {verify_res['data']['ufw_warning']}")

                    else:

                        print(f"[-] Thất bại: {exec_res.get('error')}")

                else:

                    print("[*] Đã bỏ qua hành động phản ứng.")

def cmd_firewall(args):

    """Kiểm tra danh sách quy tắc UFW và danh sách IP đang cách ly trên lab server."""

    print(f"[*] Đang truy vấn trạng thái tường lửa UFW từ {HOST}...")

    res = get_firewall_status()

    if res.get("status") != "ok":

        print(f"[-] Lỗi truy vấn: {res.get('error')}")

        return

    data = res.get("data", {})

    print(f"\n[+] Trạng thái dịch vụ UFW: {'ACTIVE (Đang bật)' if data.get('active') else 'INACTIVE (Chưa bật)'}")

    print(f"[+] Tổng số quy tắc: {data.get('total_rules', 0)}\n")

    rules = data.get("rules", [])

    if not rules:

        print("    (Không có quy tắc tùy chỉnh nào trong bảng UFW)")

        if data.get("raw_output"):

            print(f"    Raw output: {data.get('raw_output')}")

    else:

        for r in rules:

            print(f"  [{r.get('rule_num')}] {r.get('action'):<10} from {r.get('from'):<20} to {r.get('to')}")

    # Hiển thị các IP đang cách ly có thời hạn (TTL)

    active_blocks = load_active_blocks()

    if active_blocks:

        print(f"\n[+] Danh sách IP đang cách ly có thời hạn (Active Blocks & TTL):")

        for b_ip, b_info in active_blocks.items():

            print(f"  - 🔒 {b_ip} (Hết hạn lúc: {b_info.get('expires_at')}, TTL: {b_info.get('ttl_minutes')}p)")

def cmd_block(args):

    """Thực thi chặn IP thủ công qua Policy Engine."""

    target_ip = args.ip

    print(f"[*] Đang thẩm định hành động chặn IP '{target_ip}' qua Policy Engine...")

    decision = evaluate_action("block_ip", target_ip)

    if not decision.allowed:

        print(f"\n🛑 [TỪ CHỐI BẢO MẬT] {decision.reason}")

        sys.exit(1)

    print(f"\n✅ [HỢP LỆ] {decision.reason}")

    if not args.yes:

        confirm = input(f"👉 Bạn có chắc chắn muốn áp dụng luật chặn IP '{target_ip}' ({DEFAULT_BLOCK_TTL_MINUTES} phút) không? [y/N]: ").strip().lower()

        if confirm != "y":

            print("[*] Đã hủy thao tác.")

            return

    print(f"[*] Đang gửi lệnh cấu hình UFW tới {HOST} qua Wrapper Script...")

    exec_res = block_ip(target_ip)

    verify_res = verify_response(target_ip, expected_state="blocked")

    record_audit_log(

        action="block_ip",

        target=target_ip,

        operator="SOC Analyst (Manual CLI)",

        policy_decision=decision,

        execution_result=exec_res,

        verification_result=verify_res

    )

    if exec_res.get("status") == "ok":

        save_active_block(target_ip, ttl_minutes=DEFAULT_BLOCK_TTL_MINUTES, reason=decision.reason)

        print(f"[+] {verify_res.get('data', {}).get('message')}")

        if verify_res.get("data", {}).get("ufw_warning"):

            print(f"[-] {verify_res['data']['ufw_warning']}")

    else:

        print(f"[-] Lỗi: {exec_res.get('error')}")

def cmd_unblock(args):

    """Gỡ bỏ quy tắc chặn IP trên UFW."""

    target_ip = args.ip

    print(f"[*] Đang kiểm tra IP '{target_ip}'...")

    decision = evaluate_action("unblock_ip", target_ip)

    if not decision.allowed:

        print(f"[-] Cú pháp IP không hợp lệ: {decision.reason}")

        return

    print(f"[*] Đang gỡ bỏ quy tắc chặn IP '{target_ip}' trên {HOST}...")

    exec_res = unblock_ip(target_ip)

    verify_res = verify_response(target_ip, expected_state="unblocked")

    remove_active_block(target_ip)

    record_audit_log(

        action="unblock_ip",

        target=target_ip,

        operator="SOC Analyst (Manual Unblock)",

        policy_decision=decision,

        execution_result=exec_res,

        verification_result=verify_res

    )

    if exec_res.get("status") == "ok":

        print(f"[+] {verify_res.get('data', {}).get('message')}")

    else:

        print(f"[-] Lỗi: {exec_res.get('error')}")

def cmd_monitor(args):

    """Khởi chạy tiến trình Giám sát An ninh Tự hành (Autonomous SOAR Daemon)."""

    mode = getattr(args, "mode", "event-driven")

    daemon = SOCMonitorDaemon(

        poll_interval=args.interval,

        auto_block=False if args.no_auto_block else None,

        lines_to_check=args.lines,

        cooldown_minutes=args.cooldown

    )

    daemon.start(mode=mode)

def cmd_listen(args):

    """Khởi chạy Wazuh Webhook Server đón nhận Alert từ SIEM."""

    start_wazuh_listener(

        host=args.host,

        port=args.port,

        auto_block=not args.no_auto_block,

        test_mode=args.test_mode,

        blocking=True,

        use_tls=getattr(args, "use_tls", None),

        reset_state=getattr(args, "reset_state", False),

    )

def cmd_benchmark(args):

    """Chạy đánh giá định lượng hệ thống (Accuracy, FPR, Latency)."""

    from scripts.benchmark_wazuh import run_benchmark

    use_mock = not getattr(args, "live", False) or getattr(args, "mock", False)

    run_benchmark(verbose=True, mock_mode=use_mock, limit=getattr(args, "limit", None))


def cmd_benchmark_compare(args):

    """Chạy so sánh định lượng: Playbook cố định vs AI SOC Agent / SentinelXDR Cross-Layer."""

    from scripts.compare_wazuh_vs_agent import run_comparison

    run_comparison(
        live_llm=getattr(args, "live_llm", False),
        live_sample=getattr(args, "live_sample", False),
        cross_layer=getattr(args, "cross_layer", False),
        verbose=getattr(args, "verbose", False),
    )


def cmd_replay_xdr(args):
    """Phát lại trọn chuỗi trình diễn SentinelXDR 1-click trên 1 máy (dữ liệu XGBoost+TreeSHAP thật)."""
    import json
    from datetime import datetime, timedelta, timezone
    from pathlib import Path
    from unittest.mock import patch
    import pandas as pd
    from nids.soc_bridge import NidsSocBridge, DEFAULT_SAMPLE_CSV
    from integrations.wazuh_listener import WazuhWebhookManager

    runs_dir = Path(os.getenv("SOC_RUNS_DIR", "runs"))
    runs_dir.mkdir(parents=True, exist_ok=True)
    if args.reset:
        for fn in ("nids_alerts.jsonl", "wazuh_alerts.jsonl", "audit_trail.jsonl", "active_blocks.json", "monitor_state.json"):
            p = runs_dir / fn
            if p.exists():
                p.unlink()
        for p in runs_dir.glob("run_*.json"):
            p.unlink()

    bridge = NidsSocBridge(debounce_sec=0.0)
    df = pd.read_csv(DEFAULT_SAMPLE_CSV)

    def _pick_row(label: str) -> dict:
        sub = df[df["Research_label"] == label]
        if len(sub) == 0:
            raise ValueError(f"Không tìm thấy mẫu '{label}' trong {DEFAULT_SAMPLE_CSV}")
        return sub.iloc[0].to_dict()

    def _wazuh_evt(rule_id: str, level: int, desc: str, src_ip, user: str, log: str, offset_sec: float, srcuser=None) -> dict:
        data = {}
        if src_ip:
            data["srcip"] = src_ip
        if user:
            data["dstuser"] = user
        if srcuser:
            data["srcuser"] = srcuser
        return {
            "id": f"xdr-demo-{rule_id}-{int(offset_sec * 10)}-{user}",
            "timestamp": (datetime.now(timezone.utc) + timedelta(seconds=offset_sec)).isoformat(),
            "rule": {"id": rule_id, "level": level, "description": desc},
            "agent": {"id": "001", "name": "ubuntu-lab", "ip": "192.168.56.101"},
            "data": data,
            "full_log": log,
        }

    mgr = WazuhWebhookManager(auto_block=True, test_mode=True, async_ai=False, reset_state=args.reset)
    print("\n" + "=" * 78)
    print("🚀 SENTINELXDR 1-CLICK REPLAY SHOWCASE (XGBoost E2 + Exact TreeSHAP THẬT)")
    print("=" * 78)

    def _fake_investigate(alert_arg, verbose=False):
        nids_ctx = alert_arg.get("nids") or {}
        corr = alert_arg.get("correlation") or {}
        sh = (nids_ctx.get("shap_explanation") or {}).get("summary_vi") or ""
        src_ip = alert_arg.get("src_ip") or corr.get("correlated_ip") or "N/A"
        is_prot = bool(corr.get("is_false_positive_protected"))
        steps = [
            {
                "thought": f"Tra cứu lịch sử Wazuh cho IP {src_ip} để xác minh chuỗi sự kiện.",
                "tool": "query_wazuh_history",
                "args": {"src_ip": src_ip, "lines": 200},
                "result": {"status": "ok", "data": {"source": "replay"}},
            }
        ]
        if nids_ctx or "T1595" in str(corr.get("mitre_techniques") or []):
            steps.append({
                "thought": "Đối chiếu bằng chứng luồng mạng NIDS và đóng góp TreeSHAP (raw margin).",
                "tool": "query_nids_shap_flows",
                "args": {"src_ip": src_ip, "limit": 10},
                "result": {"status": "ok", "data": {"summary": sh}},
            })
        steps.append({
            "thought": "Kiểm tra cấu hình SSH và tài khoản ngoài baseline.",
            "tool": "inspect_user_changes",
            "args": {},
            "result": {"status": "ok", "data": {"unexpected_users": []}},
        })
        run_obj = {
            "started": datetime.now().isoformat(),
            "model": "Replay Showcase (TreeSHAP thật + kịch bản ReAct mẫu)",
            "elapsed_sec": 0.04,
            "tool_calls": len(steps),
            "tools_used": [s["tool"] for s in steps],
            "alert": alert_arg,
            "steps": steps,
            "conclusion": {
                "verdict": "benign_likely" if is_prot else corr.get("verdict_hint", "malicious_activity_likely"),
                "severity": "low" if is_prot else corr.get("severity", "high"),
                "confidence": corr.get("confidence", "high"),
                "summary": corr.get("reason") or alert_arg.get("summary", ""),
                "evidence": list(corr.get("timeline_summary") or [])[:4],
                "missing_data": [],
                "recommended_actions": list(corr.get("recommended_actions") or []),
            },
        }
        run_file = runs_dir / f"run_xdr_{datetime.now().strftime('%H%M%S_%f')}.json"
        run_file.write_text(json.dumps(run_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        return run_obj

    with patch("integrations.wazuh_listener.investigate", side_effect=_fake_investigate), \
         patch("integrations.wazuh_listener.send_alert_email", return_value={"status": "skipped", "reason": "replay-xdr offline mode", "preview_path": "runs/alerts/replay.html"}):
        # 1. Cross-Layer Kill Chain: Real NMAP_XMAS_TREE_SCAN -> Low-and-Slow SSH -> Sudo root
        p_nmap = bridge.analyze_flow(_pick_row("NMAP_XMAS_TREE_SCAN"), meta={"src_ip": "192.168.56.10", "dst_ip": "192.168.56.101", "proto": "tcp"}, force_emit=True)
        if p_nmap:
            mgr.process_nids_alert(p_nmap)
        for i in range(3):
            mgr.process_wazuh_alert(_wazuh_evt("5760", 5, "sshd: Authentication failed.", "192.168.56.10", "ubuntu", f"Failed password for ubuntu from 192.168.56.10 port 5100{i} ssh2", 5 + i * 3))
        mgr.process_wazuh_alert(_wazuh_evt("5715", 3, "sshd: authentication success.", "192.168.56.10", "ubuntu", "Accepted password for ubuntu from 192.168.56.10 port 51009 ssh2", 18))
        mgr.process_wazuh_alert(_wazuh_evt("5402", 3, "sudo: successful sudo to ROOT.", None, "root", "sudo[901]: ubuntu : TTY=pts/1 ; USER=root ; COMMAND=/bin/su - root", 22, srcuser="ubuntu"))

        # 2. Real DOS_SYN_Hping flow
        p_dos = bridge.analyze_flow(_pick_row("DOS_SYN_Hping"), meta={"src_ip": "198.51.100.55", "dst_ip": "192.168.56.101", "proto": "tcp"}, force_emit=True)
        if p_dos:
            mgr.process_nids_alert(p_dos)

        # 3. Distributed Botnet Password Spraying (3 distinct IPs -> ubuntu)
        for idx_b, bot_ip in enumerate(("198.51.100.81", "198.51.100.82", "198.51.100.83")):
            for j in range(2):
                mgr.process_wazuh_alert(_wazuh_evt("5760", 5, "sshd: Authentication failed.", bot_ip, "ubuntu", f"Failed password for ubuntu from {bot_ip} port 600{idx_b}{j} ssh2", 30 + idx_b * 5 + j))

        # 4. Trusted Admin SSH Key Guard (0% self-lockout)
        mgr.process_wazuh_alert(_wazuh_evt("5715", 3, "sshd: Accepted publickey.", "192.168.56.1", "soc_admin", "Accepted publickey for soc_admin from 192.168.56.1 port 55100 ssh2: ED25519", 60))
        mgr.process_wazuh_alert(_wazuh_evt("5402", 3, "sudo: successful sudo to ROOT.", None, "root", "sudo[999]: soc_admin : TTY=pts/0 ; USER=root ; COMMAND=/bin/su -", 65, srcuser="soc_admin"))

    print("\n" + "=" * 78)
    print(f"✅ Hoàn tất replay-xdr vào '{runs_dir}/' (NIDS alerts: {mgr.total_nids_alerts_received} | Blocks: {mgr.total_blocks_executed} | Multi-step: {mgr.total_multistep_detected} | FP prevented: {mgr.total_false_positives_prevented})")
    print("👉 Mở giao diện trực quan ngay bằng: .\\.venv\\Scripts\\python.exe cli.py ui")
    print("=" * 78 + "\n")

def cmd_test_email(args):

    """Kiểm tra kết nối và gửi thử nghiệm Email cảnh báo qua Gmail SMTP."""

    cfg = get_email_config()

    target = args.to or cfg.get("recipient_email") or cfg.get("sender_email")

    print(f"[*] Đang chuẩn bị gửi email thử nghiệm...")

    print(f"    SMTP Server: {cfg.get('smtp_server')}:{cfg.get('smtp_port')}")

    print(f"    Người gửi:   {cfg.get('sender_email') or '(Chưa cấu hình trong .env)'}")

    print(f"    Người nhận:  {target or '(Chưa cấu hình)'}")

    print(f"    Trạng thái:  {'BẬT (Live SMTP)' if cfg.get('enabled') else 'TẮT (Chỉ lưu file preview HTML)'}\n")

    res = send_test_email(recipient=target)

    if res["status"] == "sent":

        print(f"✅ Gửi email thử nghiệm thành công tới: {res.get('recipient')}!")

        print(f"   Bản tin lưu trữ: {res.get('preview_path')}")

    elif res["status"] == "skipped":

        print(f"ℹ️ Chưa gửi email thật qua SMTP: {res.get('reason')}")

        print(f"   Đã lưu bản tin mẫu giao diện HTML tại: {res.get('preview_path')}")

        print("   👉 Bạn có thể mở file HTML trên bằng trình duyệt để xem trước giao diện báo cáo.")

    else:

        print(f"🛑 Gặp lỗi khi gửi email qua SMTP: {res.get('error')}")

        print(f"   Bản tin dự phòng được lưu tại: {res.get('preview_path')}")

def cmd_test_telegram(args):
    """Dò TELEGRAM_CHAT_ID hoặc gửi thử nghiệm cảnh báo HITL qua Telegram Bot."""
    from integrations.telegram_bot import get_telegram_config, detect_telegram_chat_id, send_test_telegram

    cfg = get_telegram_config()
    if getattr(args, "detect_chat_id", False) or (cfg.get("bot_token") and not (args.chat_id or cfg.get("chat_id"))):
        print("[*] Đang kiểm tra tin nhắn /start gần đây gửi tới Telegram Bot...")
        res = detect_telegram_chat_id()
        if not res.get("ok"):
            print(f"🛑 Lỗi dò TELEGRAM_CHAT_ID: {res.get('error')}")
            return
        chats = res.get("chats") or []
        if not chats:
            print("ℹ️ Chưa thấy tin nhắn nào gửi tới Bot.")
            print("   👉 Hãy mở Bot trên Telegram, bấm Start (hoặc gửi /start), rồi chạy lại lệnh này!")
            return
        print("✅ Đã tìm thấy Chat ID sau (hãy dán vào TELEGRAM_CHAT_ID trong file .env):")
        for c in chats:
            print(f"   • TELEGRAM_CHAT_ID={c['chat_id']}  (Tên: {c['first_name']} | @{c['username'] or 'N/A'} | Tin cuối: {c['text']!r})")
        return

    target = args.chat_id or cfg.get("chat_id")
    print("[*] Đang gửi cảnh báo thử nghiệm XDR kèm nút duyệt HITL qua Telegram...")
    print(f"    Chat ID đích: {target or '(Chưa cấu hình trong .env)'}")
    print(f"    Trạng thái:   {'BẬT (Live Telegram API)' if cfg.get('enabled') else 'TẮT (TELEGRAM_ALERT_ENABLED=false)'}\n")
    res = send_test_telegram(chat_id=target)
    if res.get("status") == "sent":
        print(f"✅ Gửi cảnh báo Telegram thành công! (chat_id={res.get('chat_id')}, message_id={res.get('message_id')})")
    elif res.get("status") == "skipped":
        print(f"ℹ️ Đã bỏ qua gửi Telegram: {res.get('reason')}")
    else:
        print(f"🛑 Lỗi gửi Telegram: {res.get('error')}")


def cmd_telegram_listen(args):
    """Chạy độc lập luồng lắng nghe nút bấm HITL & lệnh /status, /blocks từ Telegram."""
    import time
    from integrations.telegram_bot import get_telegram_config, TelegramHITLPoller

    cfg = get_telegram_config()
    if not cfg.get("enabled"):
        print("ℹ️ TELEGRAM_ALERT_ENABLED=false trong .env — hãy đặt thành true trước khi chạy.")
        return
    if not cfg.get("bot_token") or not cfg.get("allowed_chat_ids"):
        print("🛑 Thiếu TELEGRAM_BOT_TOKEN hoặc TELEGRAM_CHAT_ID trong .env.")
        return
    poller = TelegramHITLPoller(test_mode=getattr(args, "test_mode", False))
    if not poller.start():
        print("🛑 Không khởi động được TelegramHITLPoller.")
        return
    print("=" * 68)
    print("📲 SENTINELXDR TELEGRAM HITL LISTENER ĐANG CHẠY")
    print(f"   Chat ID được phép: {', '.join(sorted(cfg['allowed_chat_ids']))}")
    print(f"   Chế độ thực thi:   {'TEST MODE (không gọi UFW thật)' if args.test_mode else 'LIVE UFW (qua PolicyEngine)'}")
    print("   Lệnh trên Bot:     /status | /blocks | bấm nút [Gỡ chặn] / [Giữ chặn]")
    print("   Nhấn Ctrl+C để dừng.")
    print("=" * 68)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        poller.stop()
        print("\n✅ Đã dừng Telegram HITL Listener.")


def cmd_ui(args):

    """Khởi chạy Giao diện Web Dashboard (Streamlit)."""

    print("[*] Đang khởi chạy Giao diện Web Dashboard trên Streamlit...")

    subprocess.run([sys.executable, "-m", "streamlit", "run", "app.py"])

def cmd_test(args):

    """Chạy toàn bộ các bộ kiểm thử tự động trong tests/ và kiểm toán bảo mật."""

    print("[*] Đang thực thi toàn bộ bài kiểm thử tự động (Unit & Integration Tests)...\n")

    env = os.environ.copy()

    env["PYTHONPATH"] = os.path.abspath(os.path.dirname(__file__))

    subprocess.run([sys.executable, "-m", "unittest", "discover", "tests"], env=env)

    print("\n" + "=" * 65)

    print("[*] Đang thực thi kiểm toán an toàn mã nguồn (security_audit.py)...")

    print("=" * 65)

    audit_path = "scripts/security_audit.py" if os.path.exists("scripts/security_audit.py") else "security_audit.py"
    subprocess.run([sys.executable, audit_path], env=env)

def main():

    parser = argparse.ArgumentParser(

        description="🛡️ AI SOC Investigation & Defense Agent - Công cụ dòng lệnh hợp nhất (Unified CLI)",

        formatter_class=argparse.RawDescriptionHelpFormatter,

    )

    subparsers = parser.add_subparsers(dest="command", help="Lệnh chức năng")

    # Lệnh: monitor (Autonomous SOAR Daemon)

    p_mon = subparsers.add_parser("monitor", help="Khởi động tiến trình Giám sát Tự hành liên tục (SOAR Daemon)")

    p_mon.add_argument("-m", "--mode", choices=["event-driven", "poll"], default="event-driven", help="Chế độ giám sát: event-driven (Wazuh Webhook) hoặc poll (SSH polling)")

    p_mon.add_argument("-i", "--interval", type=int, default=None, help="Chu kỳ thăm dò tính theo giây (khi ở chế độ poll)")

    p_mon.add_argument("-l", "--lines", type=int, default=300, help="Số dòng log auth.log kiểm tra mỗi chu kỳ (chế độ poll)")

    p_mon.add_argument("-c", "--cooldown", type=int, default=15, help="Thời gian làm nguội chống bão log tính theo phút (mặc định: 15)")

    p_mon.add_argument("--no-auto-block", action="store_true", help="Tắt tự động chặn IP (chuyển sang chế độ Semi-Autonomous chờ duyệt)")

    p_mon.set_defaults(func=cmd_monitor)

    # Lệnh: listen (Wazuh Webhook Server)

    p_listen = subparsers.add_parser("listen", help="Khởi chạy Webhook Receiver lắng nghe Alert từ Wazuh SIEM")

    p_listen.add_argument("--host", default=os.getenv("WEBHOOK_HOST", "192.168.56.1"), help="Địa chỉ host lắng nghe (mặc định: 192.168.56.1)")

    p_listen.add_argument("-p", "--port", type=int, default=int(os.getenv("WEBHOOK_PORT", "5000")), help="Cổng lắng nghe Webhook (mặc định: 5000)")

    p_listen.add_argument("--no-auto-block", action="store_true", help="Tắt tự động chặn IP")

    p_listen.add_argument("--test-mode", action="store_true", help="Chế độ kiểm thử (không gọi UFW thật)")

    p_listen.add_argument("--reset-state", action="store_true", help="Xóa trạng thái tương quan Kill-Chain cũ trước khi chạy")

    listen_tls = p_listen.add_mutually_exclusive_group()

    listen_tls.add_argument("--tls", dest="use_tls", action="store_true", default=None, help="Bật HTTPS TLS cho Webhook Server")

    listen_tls.add_argument("--no-tls", dest="use_tls", action="store_false", help="Tắt HTTPS TLS (dùng HTTP)")

    p_listen.set_defaults(func=cmd_listen)

    # Lệnh: test-email (Kiểm tra kết nối SMTP Gmail)

    p_email = subparsers.add_parser("test-email", help="Gửi email thử nghiệm kiểm tra kết nối Gmail SMTP")

    p_email.add_argument("--to", type=str, default=None, help="Địa chỉ email nhận thử nghiệm (mặc định: đọc từ .env)")

    p_email.set_defaults(func=cmd_test_email)

    # Lệnh: test-telegram (Dò Chat ID & gửi thử nghiệm Telegram HITL)

    p_tg = subparsers.add_parser("test-telegram", help="Dò TELEGRAM_CHAT_ID hoặc gửi cảnh báo thử nghiệm Telegram HITL")

    p_tg.add_argument("--chat-id", type=str, default=None, help="Chat ID đích thử nghiệm (mặc định: đọc từ .env)")

    p_tg.add_argument("--detect-chat-id", action="store_true", help="Tự động dò TELEGRAM_CHAT_ID từ tin nhắn /start gửi tới Bot")

    p_tg.set_defaults(func=cmd_test_telegram)

    # Lệnh: telegram-listen (Chạy độc lập luồng nhận nút bấm HITL)

    p_tgl = subparsers.add_parser("telegram-listen", help="Chạy độc lập bộ lắng nghe nút bấm HITL & lệnh /status, /blocks từ Telegram")

    p_tgl.add_argument("--test-mode", action="store_true", help="Chế độ kiểm thử (không gọi UFW thật)")

    p_tgl.set_defaults(func=cmd_telegram_listen)

    # Lệnh: scan

    p_scan = subparsers.add_parser("scan", help="Quét và hiển thị toàn bộ cảnh báo an ninh từ Wazuh SIEM")

    p_scan.add_argument("-l", "--lines", type=int, default=1000, help="Số lượng cảnh báo Wazuh SIEM tối đa cần quét (mặc định: 1000)")

    p_scan.add_argument("-v", "--verbose", action="store_true", help="Hiển thị chi tiết JSON từng cảnh báo")

    p_scan.set_defaults(func=cmd_scan)

    # Lệnh: investigate

    p_inv = subparsers.add_parser("investigate", help="Kích hoạt Agent điều tra tự động một cảnh báo")

    p_inv.add_argument("index", type=int, nargs="?", default=None, help="Số thứ tự cảnh báo (mặc định: cảnh báo mới nhất)")

    p_inv.add_argument("-l", "--lines", type=int, default=1000, help="Số dòng log auth.log quét (mặc định: 1000)")

    p_inv.add_argument("-q", "--quiet", action="store_true", help="Ẩn các bước chạy chi tiết của tool")

    p_inv.set_defaults(func=cmd_investigate)

    # Lệnh: firewall

    p_fw = subparsers.add_parser("firewall", help="Xem trạng thái và các quy tắc tường lửa UFW")

    p_fw.set_defaults(func=cmd_firewall)

    # Lệnh: block

    p_block = subparsers.add_parser("block", help="Chặn một IP có thẩm định an toàn qua Policy Engine")

    p_block.add_argument("ip", type=str, help="Địa chỉ IP cần chặn")

    p_block.add_argument("-y", "--yes", action="store_true", help="Tự động đồng ý không hỏi lại")

    p_block.set_defaults(func=cmd_block)

    # Lệnh: unblock

    p_unblock = subparsers.add_parser("unblock", help="Gỡ chặn một IP trên UFW")

    p_unblock.add_argument("ip", type=str, help="Địa chỉ IP cần gỡ chặn")

    p_unblock.set_defaults(func=cmd_unblock)

    # Lệnh: ui

    p_ui = subparsers.add_parser("ui", help="Mở giao diện Web Dashboard (Streamlit UI)")

    p_ui.set_defaults(func=cmd_ui)

    # Lệnh: test

    p_test = subparsers.add_parser("test", help="Chạy toàn bộ bộ kiểm thử trong tests/")

    p_test.set_defaults(func=cmd_test)

    # Lệnh: benchmark (Đánh giá định lượng có nhãn)

    p_bench = subparsers.add_parser("benchmark", help="Chạy đánh giá định lượng hệ thống trên tập kịch bản gán nhãn")

    p_bench.add_argument("--mock", action="store_true", help="Chạy chế độ đánh giá mock siêu tốc không phụ thuộc Ollama")

    p_bench.add_argument("--live", action="store_true", help="Chạy chế độ suy luận thực tế với mô hình Ollama qwen3:4b")

    p_bench.add_argument("--limit", type=int, default=None, help="Giới hạn số kịch bản đánh giá (ví dụ: --limit 5)")

    p_bench.set_defaults(func=cmd_benchmark)

    # Lệnh: benchmark-compare (So sánh trực tiếp với Wazuh Active Response mặc định)

    p_cmp = subparsers.add_parser("benchmark-compare", help="So sánh định lượng với Wazuh Active Response mặc định (Thời gian chặn, Tỷ lệ chặn nhầm, Đa bước)")

    p_cmp.add_argument("--live-llm", action="store_true", help="Đo thời gian thực tế với Local Ollama qwen3:4b cho toàn bộ 20 kịch bản")
    p_cmp.add_argument("--live-sample", action="store_true", help="Chạy Tầng 1 đủ 20 kịch bản + Tầng 2 Ollama qwen3:4b thật trên 6 kịch bản đại diện")
    p_cmp.add_argument("--cross-layer", action="store_true", help="Mở rộng đánh giá 26 kịch bản (gồm 6 kịch bản liên tầng NIDS XGBoost+TreeSHAP + HIDS)")

    p_cmp.add_argument("--llm-sec", type=float, default=15.2, help="Độ trễ LLM tham chiếu của phần cứng (giây)")

    p_cmp.add_argument("-v", "--verbose", action="store_true", help="Hiển thị log xử lý chi tiết")

    p_cmp.set_defaults(func=cmd_benchmark_compare)

    # Lệnh: replay-xdr (Trình diễn SentinelXDR 1-click trên 1 máy laptop)

    p_rx = subparsers.add_parser("replay-xdr", help="Phát lại kịch bản trình diễn liên tầng SentinelXDR 1-click (dữ liệu XGBoost+TreeSHAP thật)")
    p_rx.add_argument("--reset", action="store_true", help="Xóa dữ liệu runs/ cũ trước khi phát lại")
    p_rx.set_defaults(func=cmd_replay_xdr)

    args = parser.parse_args()

    if not args.command:

        parser.print_help()

        sys.exit(0)

    args.func(args)

if __name__ == "__main__":

    main()

