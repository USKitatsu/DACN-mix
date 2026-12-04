#!/usr/bin/env python3
"""
scripts/demo_attack_investigation.py - Kịch Bản Demo Toàn Trình:
  Chạy một cuộc tấn công nhiều bước (Low-and-Slow SSH -> Login -> Leo quyền Sudo)
  -> AI SOC Agent tự động tương quan và chặn ở Tầng 1 (không chờ LLM)
  -> Tự chạy vòng lặp ReAct đa bước (gọi 2-3 công cụ bổ trợ kèm suy luận tiếng Việt) trên Ollama qwen3:4b
  -> Xuất báo cáo HTML cảnh báo chuẩn SOC (và gửi Email nếu bật SMTP).

Cách chạy:
  1. Demo độc lập chạy Ollama thật (không cần bật máy ảo):
     python scripts/demo_attack_investigation.py --mode replay
     (LLM chạy thật; dữ liệu máy chủ của công cụ là MÔ PHỎNG; UFW ở test_mode — phải ghi rõ nếu dùng để quay video)
  2. Demo trực tiếp trên Lab 3 máy ảo thật (Kali -> Ubuntu/Wazuh -> Windows Agent):
     python scripts/demo_attack_investigation.py --mode live-vm
"""

import argparse
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from integrations.wazuh_listener import WazuhWebhookManager, start_wazuh_listener
from core.agent import MAX_STEPS, MIN_STEPS


def _make_demo_events():
    base = datetime.now(timezone.utc)
    ip = "192.168.56.10"
    user = "admin_duytien"

    def evt(rule_id, level, desc, src_ip, dstuser, log, offset_s, srcuser=None):
        data = {}
        if src_ip:
            data["srcip"] = src_ip
        if dstuser:
            data["dstuser"] = dstuser
        if srcuser:
            data["srcuser"] = srcuser
        return {
            "timestamp": (base + timedelta(seconds=offset_s)).isoformat(),
            "rule": {"id": rule_id, "level": level, "description": desc},
            "agent": {"id": "001", "name": "dacnsoc-ubuntu", "ip": "192.168.56.101"},
            "data": data,
            "full_log": log,
        }

    return [
        (
            "GIAI ĐOẠN 1/3 — Kẻ tấn công dò mật khẩu chậm 4 lần (né ngưỡng 8 lần của Wazuh mặc định)",
            [
                evt("5760", 5, "sshd: Authentication failed.", ip, user,
                    f"sshd[810{i}]: Failed password for {user} from {ip} port 5100{i} ssh2", i * 3.0)
                for i in range(4)
            ],
        ),
        (
            "GIAI ĐOẠN 2/3 — Kẻ tấn công đoán đúng mật khẩu và đăng nhập SSH thành công (Rule 5715)",
            [
                evt("5715", 3, "sshd: authentication success.", ip, user,
                    f"sshd[8104]: Accepted password for {user} from {ip} port 51004 ssh2", 15.0)
            ],
        ),
        (
            "GIAI ĐOẠN 3/3 — Kẻ tấn công leo quyền root bằng 'sudo /bin/su - root' (Rule 5402 — log sudo KHÔNG chứa IP)",
            [
                evt("5402", 3, "sudo: successful sudo to ROOT.", None, "root",
                    f"sudo[8105]: {user} : TTY=pts/1 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/su - root",
                    22.0, srcuser=user)
            ],
        ),
    ]


def _demo_host_tools():
    """
    Dữ liệu máy chủ MÔ PHỎNG cho chế độ replay (không có máy ảo).
    Chỉ phản ánh đúng các sự kiện của chuỗi demo, KHÔNG cài thêm bằng chứng (không có backdoor/reverse shell giả).
    """
    from scripts.compare_wazuh_vs_agent import _scenario_host_fixtures
    events = [e for _, evts in _make_demo_events() for e in evts]
    return _scenario_host_fixtures({"events": events, "attacker_ip": "192.168.56.10"})


def run_replay_demo(send_real_email: bool = False):
    print("=" * 86)
    print("🎬 DEMO TOÀN TRÌNH: TẤN CÔNG NHIỀU BƯỚC -> AI SOC AGENT TỰ ĐIỀU TRA REACT & XỬ LÝ")
    print("=" * 86)
    print(f"[*] Chế độ: REPLAY — LLM qwen3:4b chạy thật | ReAct steps: {MIN_STEPS}-{MAX_STEPS} bước")
    print("[!] Lưu ý: dữ liệu máy chủ trả về từ công cụ là MÔ PHỎNG theo chuỗi sự kiện; UFW/ngắt phiên ở test_mode (không thực thi).")
    print("[*] Tầng 1: Tương quan Kill-Chain + Policy Engine + quyết định chặn & ngắt phiên (không chờ LLM)")
    print("[*] Tầng 2: Vòng lặp ReAct đa bước (gọi nhiều tool bổ trợ kèm suy luận tiếng Việt)\n")

    with tempfile.TemporaryDirectory() as tmpdir:
        orig_dir = os.environ.get("SOC_RUNS_DIR")
        os.environ["SOC_RUNS_DIR"] = tmpdir
        try:
            mgr = WazuhWebhookManager(auto_block=True, test_mode=True, async_ai=True)
            mgr.running = True

            for stage_title, evts in _make_demo_events():
                print(f"\n>>> {stage_title}")
                for raw in evts:
                    mgr.process_wazuh_alert(raw)
                    time.sleep(0.25)

            print("\n" + "=" * 86)
            print("🧠 CHUYỂN SANG TẦNG 2: VÒNG LẶP ĐIỀU TRA REACT ĐA BƯỚC (LOCAL OLLAMA qwen3:4b)")
            print("=" * 86)
            print("(Lưu ý: Trong thực tế Tầng 1 đã chặn IP & ngắt phiên xong từ trước; Tầng 2 chạy nền điều tra sâu)\n")

            # Chỉ chạy Tầng 2 cho sự kiện Stage 3 tổng hợp mới nhất để demo gọn và rõ nét
            last_job = None
            while not mgr.ai_queue.empty():
                last_job = mgr.ai_queue.get_nowait()

            if last_job:
                ctx_tools = patch.dict("core.agent.TOOLS", _demo_host_tools(), clear=False)
                with ctx_tools:
                    if send_real_email:
                        mgr._execute_ai_job(last_job)
                    else:
                        from integrations.notifier import send_alert_email as real_send

                        def _save_preview_only(subject, html_content, plain_text="", recipient=None, save_preview=True):
                            old_env = os.environ.get("ALERT_EMAIL_ENABLED")
                            os.environ["ALERT_EMAIL_ENABLED"] = "false"
                            try:
                                return real_send(subject, html_content, plain_text, recipient, save_preview=True)
                            finally:
                                if old_env is not None:
                                    os.environ["ALERT_EMAIL_ENABLED"] = old_env
                                else:
                                    os.environ.pop("ALERT_EMAIL_ENABLED", None)

                        with patch("integrations.wazuh_listener.send_alert_email", side_effect=_save_preview_only):
                            mgr._execute_ai_job(last_job)
        finally:
            if orig_dir is None:
                os.environ.pop("SOC_RUNS_DIR", None)
            else:
                os.environ["SOC_RUNS_DIR"] = orig_dir

    print("\n" + "=" * 86)
    print("🎉 HOÀN TẤT DEMO TOÀN TRÌNH! Mở bản tin HTML mới nhất trong thư mục runs/alerts/ để xem báo cáo.")
    print("=" * 86)


def run_live_vm_demo(use_tls=None):
    print("=" * 86)
    print("🎬 DEMO TRỰC TIẾP TRÊN LAB 3 MÁY ẢO (KALI -> UBUNTU/WAZUH -> WINDOWS SOC AGENT)")
    print("=" * 86)
    print("Gợi ý đối chứng 1-1 trên Lab sau khi Server sẵn sàng:")
    print("  [A] Admin thật (Windows 192.168.56.1 - SSH Key):")
    print("      ssh admin_duytien@192.168.56.101  ->  sudo su -  (giữ nguyên phiên, KHÔNG chặn)")
    print("  [B] Kẻ tấn công (Kali 192.168.56.10 - Dò mật khẩu):")
    print("      1. Gõ sai mật khẩu SSH 4 lần:  ssh admin_duytien@192.168.56.101")
    print("      2. Lần thứ 5 đăng nhập ĐÚNG mật khẩu để vào Ubuntu")
    print("      3. Chạy lệnh leo quyền:        sudo su -")
    print("Quan sát: Riêng phiên của Kali bị ngắt & chặn UFW sau vài giây (phiên Windows giữ nguyên),")
    print(f"sau đó Tầng 2 chạy ReAct đa bước ({MIN_STEPS}-{MAX_STEPS} tool calls + suy luận) bằng Local Ollama & gửi Email HTML!")
    print("=" * 86 + "\n")
    start_wazuh_listener(auto_block=True, test_mode=False, blocking=True, use_tls=use_tls, reset_state=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Chạy kịch bản Demo toàn trình cho AI SOC Agent.")
    parser.add_argument(
        "--mode",
        choices=["replay", "live-vm"],
        default="replay",
        help="replay: chạy kịch bản mẫu với Ollama thật (không cần bật VM); live-vm: lắng nghe trực tiếp từ Lab 3 VM",
    )
    parser.add_argument("--send-email", action="store_true", help="Gửi Gmail thật trong chế độ replay")
    tls_group = parser.add_mutually_exclusive_group()
    tls_group.add_argument("--tls", dest="use_tls", action="store_true", default=None, help="Bật HTTPS TLS")
    tls_group.add_argument("--no-tls", dest="use_tls", action="store_false", help="Tắt HTTPS TLS")
    args = parser.parse_args()

    if args.mode == "live-vm":
        run_live_vm_demo(use_tls=args.use_tls)
    else:
        run_replay_demo(send_real_email=args.send_email)
