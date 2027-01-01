import ipaddress
import re
import json
import os
from collections import Counter

try:
    from telemetry.read_logs import run_fixed_command
    from telemetry.log_parser import parse_log
except ImportError:
    from read_logs import run_fixed_command
    from log_parser import parse_log

USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
IGNORED_USERS = {"agent_soc"}


def _ok(tool, data):
    return {"tool": tool, "status": "ok", "data": data}


def _err(tool, msg):
    return {"tool": tool, "status": "error", "error": str(msg)[:200]}


def _event_to_dict(e):
    return {
        "time": e.ts.isoformat(),
        "type": e.event_type,
        "user": e.user,
        "src_ip": e.src_ip,
        "count": e.count,
        "detail": e.detail,
    }


# ---------- Tool 1: Truy vấn lịch sử sự kiện an ninh từ Wazuh SIEM (Alerts & Archives) ----------
def search_auth_logs(src_ip=None, user=None, lines=500):
    """
    Truy vấn lịch sử sự kiện xác thực và an ninh từ Kho lưu trữ tập trung của Wazuh SIEM (Alerts & Archives).
    Tuân thủ nghiêm ngặt nguyên tắc Zero-Trust:
      - Agent KHÔNG SSH vào endpoint và KHÔNG đọc trực tiếp /var/log/auth.log.
      - Toàn bộ dữ liệu lịch sử được truy xuất từ dữ liệu tập trung do Wazuh thu thập và lưu trữ.
    """
    tool = "search_auth_logs"
    try:
        if src_ip is not None:
            ipaddress.ip_address(src_ip)           # lỗi nếu không phải IP hợp lệ
        if user is not None and not USER_RE.match(user):
            return _err(tool, "tên user không hợp lệ")
        lines = max(10, min(int(lines), 2000))

        w_file = os.path.join(os.getenv("SOC_RUNS_DIR", "runs"), "wazuh_alerts.jsonl")
        events = []
        seen_ids = set()
        if os.path.exists(w_file):
            with open(w_file, "r", encoding="utf-8") as f:
                for line in f:
                    line_s = line.strip()
                    if not line_s:
                        continue
                    try:
                        item = json.loads(line_s)
                        alt = item.get("alert", {})
                        raw = item.get("raw_wazuh", {})
                        # Bỏ bản ghi trùng (cùng Wazuh alert id) để không thổi phồng số lượng sự kiện
                        raw_id = raw.get("id")
                        if raw_id:
                            if raw_id in seen_ids:
                                continue
                            seen_ids.add(raw_id)
                        fl = raw.get("full_log", "") or alt.get("summary", "")

                        evt_ip = alt.get("src_ip") or raw.get("data", {}).get("srcip")
                        evt_user = alt.get("user") or raw.get("data", {}).get("dstuser")

                        # Bỏ qua user nội bộ SOAR để tránh nhiễu
                        if evt_user in IGNORED_USERS or "agent_soc" in fl:
                            continue

                        # Lọc theo src_ip hoặc user nếu có yêu cầu
                        if src_ip and evt_ip != src_ip and src_ip not in fl:
                            continue
                        if user and evt_user != user and user not in fl:
                            continue

                        rule_info = alt.get("wazuh", {}) or raw.get("rule", {})
                        rule_id = str(rule_info.get("rule_id") or raw.get("rule", {}).get("id", "unknown"))
                        rule_desc = rule_info.get("description") or raw.get("rule", {}).get("description", "")
                        sev = alt.get("severity_hint") or "medium"

                        events.append({
                            "time": item.get("received_at", ""),
                            "rule_id": rule_id,
                            "rule_desc": rule_desc,
                            "severity": sev,
                            "src_ip": evt_ip,
                            "user": evt_user,
                            "full_log": fl[:300],
                        })
                    except Exception:
                        continue

        # Thống kê tổng quan số lần xuất hiện theo Rule
        summary = Counter()
        for e in events:
            summary[f"rule_{e['rule_id']}"] += 1

        recent = events[-lines:] if lines > 0 else []

        return _ok(tool, {
            "source": "Wazuh SIEM Centralized Store (Alerts & Archives)",
            "endpoint_queried": "None (No direct SSH to endpoint - Zero-Trust Architecture)",
            "filter": {"src_ip": src_ip, "user": user, "limit": lines},
            "total_matched_events": len(events),
            "summary": dict(summary),
            "recent_events": recent[-5:],
        })
    except Exception as ex:
        return _err(tool, ex)


# Định nghĩa alias đúng chuẩn kiến trúc học thuật
query_wazuh_history = search_auth_logs


# ---------- Tool 2: kiểm tra tài khoản và quyền ----------
def inspect_user_changes():
    tool = "inspect_user_changes"
    try:
        passwd, err = run_fixed_command("getent passwd")
        if not passwd.strip():
            return _err(tool, err or "không đọc được danh sách tài khoản")

        users = []
        for line in passwd.splitlines():
            p = line.split(":")
            if len(p) >= 7 and p[2].isdigit() and 1000 <= int(p[2]) < 65534:
                users.append({"name": p[0], "uid": int(p[2]), "shell": p[6]})

        sudo_line, _ = run_fixed_command("getent group sudo")
        parts = sudo_line.strip().split(":")
        sudo_members = [m for m in parts[3].split(",") if m] if len(parts) >= 4 else []

        # Tuân thủ Zero-Trust: lịch sử thay đổi user lấy từ kho Wazuh SIEM tập trung (Rule 5902 / Account events),
        # KHÔNG SSH đọc trực tiếp /var/log/auth.log trên endpoint.
        changes = []
        w_file = os.path.join(os.getenv("SOC_RUNS_DIR", "runs"), "wazuh_alerts.jsonl")
        seen_ids = set()
        account_keywords = ("useradd", "usermod", "groupadd", "gpasswd", "userdel")
        if os.path.exists(w_file):
            with open(w_file, "r", encoding="utf-8") as f:
                for line in f:
                    line_s = line.strip()
                    if not line_s:
                        continue
                    try:
                        item = json.loads(line_s)
                        alt = item.get("alert", {})
                        raw = item.get("raw_wazuh", {})
                        raw_id = raw.get("id")
                        if raw_id:
                            if raw_id in seen_ids:
                                continue
                            seen_ids.add(raw_id)
                        fl = raw.get("full_log", "") or alt.get("summary", "")
                        if "agent_soc" in fl:
                            continue
                        rule_info = alt.get("wazuh", {}) or raw.get("rule", {})
                        r_id = str(rule_info.get("rule_id") or raw.get("rule", {}).get("id", ""))
                        fl_low = fl.lower()
                        if r_id == "5902" or any(kw in fl_low for kw in account_keywords):
                            changes.append(fl[:300])
                    except Exception:
                        continue
        changes = changes[-20:]

        baseline_check = {"status": "no_baseline_file"}
        b_path = "config/baseline.json" if os.path.exists("config/baseline.json") else "baseline.json"
        if os.path.exists(b_path):
            with open(b_path, encoding="utf-8") as f:
                b = json.load(f)
            names = {u["name"] for u in users}
            baseline_check = {
                "status": "compared",
                "unexpected_users": sorted(names - set(b.get("allowed_users", []))),
                "unexpected_sudo_members": sorted(set(sudo_members) - set(b.get("allowed_sudo_members", []))),
            }

        return _ok(tool, {
            "regular_users": users,
            "sudo_group_members": sudo_members,
            "baseline_check": baseline_check,
            "account_change_source": "Wazuh SIEM Centralized Store (Rule 5902 / Account Events)",
            "recent_account_change_log_lines": changes,
        })
    except Exception as ex:
        return _err(tool, ex)


# ---------- Tool 3: kiểm tra cấu hình SSH ----------
SSH_KEYS = ["permitrootlogin", "passwordauthentication", "pubkeyauthentication",
            "permitemptypasswords", "maxauthtries", "port"]

SSH_DEFAULTS = {
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "pubkeyauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6",
    "port": "22",
}

def check_ssh_config():
    tool = "check_ssh_config"
    try:
        out, err = run_fixed_command(
            "head -n 1000 /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null"
        )
        if not out.strip():
            return _err(tool, err or "không đọc được cấu hình SSH")

        found = {}
        in_match_block = False
        for raw in out.splitlines():
            line = raw.strip()
            if line.startswith("==>") and line.endswith("<=="):
                in_match_block = False
                continue
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            key = parts[0].lower()
            if key == "match":
                in_match_block = True
                continue
            if in_match_block:
                continue
            if key in SSH_KEYS and key not in found and len(parts) == 2:
                found[key] = parts[1].strip()

        values = {
            k: {"value": found[k], "source": "config"} if k in found
            else {"value": SSH_DEFAULTS[k], "source": "default"}
            for k in SSH_KEYS
        }
        return _ok(tool, {
            "settings": values,
            "note": "Đọc từ file cấu hình; giá trị hiệu lực thực tế có thể khác (sshd -T cần quyền root).",
        })
    except Exception as ex:
        return _err(tool, ex)


# ---------- Tool 4: kiểm tra tiến trình đang chạy ----------
SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"(?:/dev/tcp/|/dev/udp/)"), "reverse_shell_dev_tcp"),
    (re.compile(r"(?:bash|sh|zsh)\s+-i"), "interactive_reverse_shell"),
    (re.compile(r"(?:nc|netcat|ncat|socat)\s+.*-e"), "netcat_reverse_shell"),
    (re.compile(r"(?:curl|wget)\s+.*\|\s*(?:sh|bash)"), "pipe_download_execute"),
    (re.compile(r"(?:xmrig|minerd|cpuminer)"), "cryptocurrency_miner"),
    (re.compile(r"python(?:\d+)?\s+-c\s+.*socket"), "python_socket_payload"),
]


def inspect_active_processes(limit=25):
    tool = "inspect_active_processes"
    try:
        limit = max(5, min(int(limit), 100))
        out, err = run_fixed_command(
            "ps -eo user,pid,ppid,%cpu,%mem,stat,command --sort=-%cpu"
        )
        if not out.strip():
            return _err(tool, err or "không đọc được danh sách tiến trình")

        proc_lines = out.strip().splitlines()[1:]
        processes = []
        suspicious = []

        for line in proc_lines:
            parts = line.split(None, 6)
            if len(parts) < 7:
                continue
            u, pid, ppid, cpu, mem, stat, cmd = parts
            if u == "agent_soc" and "ps -eo" in cmd:
                continue

            item = {
                "user": u,
                "pid": int(pid) if pid.isdigit() else pid,
                "ppid": int(ppid) if ppid.isdigit() else ppid,
                "cpu": float(cpu) if cpu.replace(".", "", 1).isdigit() else 0.0,
                "mem": float(mem) if mem.replace(".", "", 1).isdigit() else 0.0,
                "stat": stat,
                "command": cmd[:250],
            }

            for pattern, reason in SUSPICIOUS_CMD_PATTERNS:
                if pattern.search(cmd):
                    suspicious.append({**item, "flag": reason})
                    break

            processes.append(item)

        return _ok(tool, {
            "total_running": len(processes),
            "suspicious_processes": suspicious,
            "top_processes_by_cpu": processes[:limit],
        })
    except Exception as ex:
        return _err(tool, ex)


# ---------- Tool 5: kiểm tra cổng mở và kết nối mạng ----------
def inspect_network_connections():
    tool = "inspect_network_connections"
    try:
        listen_out, _ = run_fixed_command("ss -tuln")
        listening = []
        for line in listen_out.strip().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 5:
                proto, state, _, _, local = parts[:5]
                listening.append({"proto": proto, "state": state, "local_address": local})

        conn_out, _ = run_fixed_command("ss -tun state established")
        established = []
        for line in conn_out.strip().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 5:
                proto, _, _, local, peer = parts[:5]
                established.append({"proto": proto, "local": local, "peer": peer})

        return _ok(tool, {
            "listening_services": listening,
            "established_connections": established,
            "total_established": len(established),
        })
    except Exception as ex:
        return _err(tool, ex)


# ---------- Tool 6: kiểm tra persistence qua cron ----------
def inspect_cron_persistence():
    tool = "inspect_cron_persistence"
    try:
        crontab_out, _ = run_fixed_command("cat /etc/crontab 2>/dev/null")
        crontab_entries = []
        for raw in crontab_out.splitlines():
            line = raw.strip()
            if line and not line.startswith("#"):
                crontab_entries.append(line[:250])

        cron_d_out, _ = run_fixed_command("head -n 20 /etc/cron.d/* 2>/dev/null")
        cron_d_entries = []
        current_file = None
        for raw in cron_d_out.splitlines():
            line = raw.strip()
            if line.startswith("==>") and line.endswith("<=="):
                current_file = line.replace("==>", "").replace("<==", "").strip()
                continue
            if line and not line.startswith("#") and current_file:
                cron_d_entries.append({"file": current_file, "entry": line[:250]})

        scripts_out, _ = run_fixed_command("ls -1 /etc/cron.daily /etc/cron.hourly /etc/cron.weekly 2>/dev/null")
        scripts = [s.strip() for s in scripts_out.splitlines() if s.strip()]

        suspicious = []
        for entry in crontab_entries:
            if any(p in entry for p in ["/tmp", "/dev/shm", "curl", "wget", "nc ", "bash -i"]):
                suspicious.append({"source": "/etc/crontab", "entry": entry})
        for cde in cron_d_entries:
            if any(p in cde["entry"] for p in ["/tmp", "/dev/shm", "curl", "wget", "nc ", "bash -i"]):
                suspicious.append({"source": cde["file"], "entry": cde["entry"]})

        return _ok(tool, {
            "suspicious_cron_jobs": suspicious,
            "cron_d_entries": cron_d_entries,
            "crontab_entries": crontab_entries,
            "periodic_scripts": scripts[:30],
        })
    except Exception as ex:
        return _err(tool, ex)


# ==============================================================
# 🛡️ LỚP PHẢN ỨNG CÓ KIỂM SOÁT (CONTROLLED RESPONSE TOOLS)
# ==============================================================

def get_firewall_status():
    """Lấy danh sách các luật và trạng thái của tường lửa UFW từ máy chủ lab."""
    tool = "get_firewall_status"
    try:
        out, err = run_fixed_command("sudo -n /usr/sbin/ufw status numbered")
        if "a password is required" in err or "password is required" in out:
            return _err(tool, "Yêu cầu mật khẩu sudo. Cần cấu hình NOPASSWD trong /etc/sudoers.d/soc_agent_ufw")
        
        is_active = "Status: active" in out
        rules = []
        for line in out.splitlines():
            line_str = line.strip()
            m = re.match(r"^\[\s*(\d+)\]\s+(.*?)\s+(ALLOW IN|DENY IN|ALLOW|DENY)\s+(.*)$", line_str)
            if m:
                rules.append({
                    "rule_num": int(m.group(1)),
                    "to": m.group(2).strip(),
                    "action": m.group(3).strip(),
                    "from": m.group(4).strip(),
                    "raw": line_str
                })
        return _ok(tool, {
            "active": is_active,
            "raw_output": out.strip(),
            "rules": rules,
            "total_rules": len(rules)
        })
    except Exception as ex:
        return _err(tool, ex)


def block_ip(ip: str):
    """
    Thực thi chặn IP trên tường lửa UFW thông qua Wrapper Script an toàn /usr/local/sbin/soc-block-ip.
    Áp dụng nguyên tắc Defense-in-Depth và Least Privilege.
    """
    tool = "block_ip"
    try:
        ipaddress.ip_address(ip.strip())
        clean_ip = ip.strip()

        # 1. Ưu tiên gọi Wrapper Script an toàn (chỉ root sở hữu, tự kiểm tra IP & cổng SSH)
        cmd_wrapper = f"sudo -n /usr/local/sbin/soc-block-ip {clean_ip}"
        out, err = run_fixed_command(cmd_wrapper)

        if "command not found" in err or "No such file" in err or "not found" in out:
            # Fallback nếu lab chưa chạy setup_lab_guardrails.sh
            cmd_fallback = f"sudo -n /usr/sbin/ufw insert 1 deny from {clean_ip} to any"
            out, err = run_fixed_command(cmd_fallback)

        if "a password is required" in err or "password is required" in out:
            return _err(tool, "Lỗi phân quyền sudo: agent_soc cần được cấp quyền NOPASSWD trong /etc/sudoers.d/soc_agent_ufw")

        if "SECURITY ERROR" in out or "SECURITY ERROR" in err:
            return _err(tool, f"Bị chặn bởi ranh giới an toàn của máy chủ: {out.strip() or err.strip()}")

        if "SUCCESS" in out or "Rule inserted" in out or "Rule updated" in out or "Rule added" in out:
            return _ok(tool, {
                "blocked_ip": clean_ip,
                "command": cmd_wrapper,
                "ufw_message": out.strip()
            })
        else:
            return _err(tool, f"Không thể áp dụng luật chặn: {out.strip() or err.strip()}")
    except ValueError:
        return _err(tool, f"Địa chỉ IP '{ip}' không hợp lệ")
    except Exception as ex:
        return _err(tool, ex)


def unblock_ip(ip: str):
    """Gỡ bỏ quy tắc chặn IP trên tường lửa UFW qua Wrapper Script an toàn /usr/local/sbin/soc-unblock-ip."""
    tool = "unblock_ip"
    try:
        ipaddress.ip_address(ip.strip())
        clean_ip = ip.strip()

        cmd_wrapper = f"sudo -n /usr/local/sbin/soc-unblock-ip {clean_ip}"
        out, err = run_fixed_command(cmd_wrapper)

        if "command not found" in err or "No such file" in err or "not found" in out:
            cmd_fallback = f"sudo -n /usr/sbin/ufw delete deny from {clean_ip}"
            out, err = run_fixed_command(cmd_fallback)

        if "a password is required" in err or "password is required" in out:
            return _err(tool, "Lỗi phân quyền sudo: agent_soc cần được cấp quyền NOPASSWD trong /etc/sudoers.d/soc_agent_ufw")

        return _ok(tool, {
            "unblocked_ip": clean_ip,
            "command": cmd_wrapper,
            "ufw_message": out.strip()
        })
    except ValueError:
        return _err(tool, f"Địa chỉ IP '{ip}' không hợp lệ")
    except Exception as ex:
        return _err(tool, ex)


def verify_response(ip: str, expected_state="blocked"):
    """
    Xác minh xem hành động phản ứng trên tường lửa UFW đã thực sự có hiệu lực hay chưa.
    expected_state: 'blocked' (phải tồn tại rule DENY) hoặc 'unblocked' (không còn rule DENY).
    Kiểm tra cả trạng thái active của dịch vụ tường lửa.
    """
    tool = "verify_response"
    try:
        clean_ip = ip.strip()
        fw_status = get_firewall_status()
        if fw_status.get("status") != "ok":
            return _err(tool, f"Không đọc được trạng thái UFW: {fw_status.get('error')}")

        data = fw_status.get("data", {})
        rules = data.get("rules", [])
        is_active = data.get("active", False)

        matching_deny_rules = [
            r for r in rules
            if clean_ip in r.get("from", "") and "DENY" in r.get("action", "")
        ]

        is_present = len(matching_deny_rules) > 0

        if expected_state == "blocked":
            verified = is_present
            message = (
                f"Xác minh THÀNH CÔNG: IP {clean_ip} đã bị chặn bởi {len(matching_deny_rules)} luật trong UFW."
                if verified else
                f"Xác minh THẤT BẠI: Không tìm thấy luật DENY cho IP {clean_ip} trong UFW."
            )
        else: # unblocked
            verified = not is_present
            message = (
                f"Xác minh THÀNH CÔNG: IP {clean_ip} đã được gỡ bỏ hoàn toàn khỏi bảng chặn của UFW."
                if verified else
                f"Xác minh THẤT BẠI: Vẫn còn luật DENY đối với IP {clean_ip} trong UFW."
            )

        ufw_warning = None
        if not is_active:
            ufw_warning = (
                "⚠️ CẢNH BÁO AN TOÀN: Dịch vụ UFW đang ở trạng thái TẮT (Inactive). "
                "Quy tắc đã có trong bảng nhưng CHƯA CÓ HIỆU LỰC CHẶN THỰC TẾ trên cổng mạng. "
                "Cần kích hoạt tường lửa (lưu ý đảm bảo đã allow 22/tcp)."
            )

        return _ok(tool, {
            "ip": clean_ip,
            "expected_state": expected_state,
            "verified": verified,
            "rules_found": matching_deny_rules,
            "message": message,
            "ufw_active": is_active,
            "ufw_warning": ufw_warning,
        })
    except Exception as ex:
        return _err(tool, ex)


def terminate_user_sessions(username: str, src_ip: str = None):
    """
    Chấm dứt phiên SSH đang hoạt động của tài khoản bị xâm nhập (Multi-Step Kill-Chain Containment).
    Khi có `src_ip`, chỉ ngắt đúng phiên SSH đến từ IP tấn công (tránh đá nhầm phiên Admin thật).
    Sử dụng wrapper script an toàn /usr/local/sbin/soc-kill-session (không chạm vào root/agent_soc).
    """
    tool = "terminate_user_sessions"
    try:
        clean_user = (username or "").strip()
        if not USER_RE.match(clean_user) or clean_user in {"root", "agent_soc", "wazuh", "sshd"}:
            return _err(tool, f"Từ chối ngắt phiên tài khoản được bảo vệ hoặc không hợp lệ: '{username}'")

        clean_ip = None
        if src_ip:
            clean_ip = str(ipaddress.ip_address(str(src_ip).strip()))
            cmd_wrapper = f"sudo -n /usr/local/sbin/soc-kill-session {clean_user} {clean_ip}"
        else:
            cmd_wrapper = f"sudo -n /usr/local/sbin/soc-kill-session {clean_user}"

        out, err = run_fixed_command(cmd_wrapper)

        if "command not found" in err or "No such file" in err or "not found" in out:
            if clean_ip:
                return _err(tool, "Thiếu wrapper /usr/local/sbin/soc-kill-session (không chạy pkill diện rộng khi cần cách ly theo IP)")
            cmd_fallback = f"sudo -n /usr/bin/pkill -KILL -u {clean_user} sshd"
            out, err = run_fixed_command(cmd_fallback)

        if "a password is required" in err or "password is required" in out:
            return _err(tool, "Chưa cấp quyền NOPASSWD sudo cho /usr/local/sbin/soc-kill-session")

        if "SECURITY ERROR" in out or "SECURITY ERROR" in err or "ERROR:" in err:
            return _err(tool, (out or err).strip())

        return _ok(tool, {
            "terminated_user": clean_user,
            "target_ip": clean_ip,
            "command": cmd_wrapper,
            "output": (out or err).strip() or "Session termination dispatched",
        })
    except ValueError:
        return _err(tool, f"Địa chỉ IP '{src_ip}' không hợp lệ")
    except Exception as ex:
        return _err(tool, ex)


# ---------- Tool 7: Truy vấn luồng tấn công mạng NIDS & TreeSHAP (Zero-Trust) ----------
def query_nids_shap_flows(src_ip=None, limit=20):
    """
    Truy vấn các cảnh báo luồng mạng từ cảm biến NIDS RT-IoT2022 E2 (XGBoost + Exact TreeSHAP)
    lưu tập trung tại runs/nids_alerts.jsonl (Zero-Trust, không SSH vào thiết bị).
    """
    tool = "query_nids_shap_flows"
    try:
        if src_ip is not None:
            ipaddress.ip_address(str(src_ip).strip())
        limit = max(1, min(int(limit), 100))

        nids_file = os.path.join(os.getenv("SOC_RUNS_DIR", "runs"), "nids_alerts.jsonl")
        matched = []
        dist = Counter()
        if os.path.exists(nids_file):
            with open(nids_file, "r", encoding="utf-8") as f:
                for line in f:
                    line_s = line.strip()
                    if not line_s:
                        continue
                    try:
                        item = json.loads(line_s)
                        raw = item.get("raw_nids") or item
                        alt = item.get("alert") or {}
                        nids_ctx = alt.get("nids") or raw
                        evt_ip = alt.get("src_ip") or raw.get("src_ip")
                        if src_ip and evt_ip != str(src_ip).strip():
                            continue
                        label = str(nids_ctx.get("predicted_label") or raw.get("predicted_label") or "unknown")
                        dist[label] += 1
                        shap_obj = nids_ctx.get("shap_explanation") or raw.get("shap_explanation") or {}
                        top_contribs = (shap_obj.get("top_contributions") or [])[:5]
                        matched.append({
                            "time": item.get("received_at") or raw.get("timestamp", ""),
                            "src_ip": evt_ip,
                            "dst_ip": raw.get("dst_ip") or nids_ctx.get("dst_ip"),
                            "dst_port": nids_ctx.get("dst_port"),
                            "proto": nids_ctx.get("proto"),
                            "predicted_label": label,
                            "confidence": nids_ctx.get("confidence"),
                            "burst_flow_count": nids_ctx.get("burst_flow_count", 1),
                            "shap_summary_vi": shap_obj.get("summary_vi", ""),
                            "top_shap_features": top_contribs,
                        })
                    except Exception:
                        continue

        return _ok(tool, {
            "source": "SentinelXDR NIDS Store (RT-IoT2022 E2 XGBoost + Exact TreeSHAP)",
            "endpoint_queried": "None (Zero-Trust Centralized NIDS Store)",
            "filter": {"src_ip": src_ip, "limit": limit},
            "total_matched_flows": len(matched),
            "attack_distribution": dict(dist),
            "recent_flows": matched[-limit:],
            "note": "TreeSHAP tính trên raw margin (không phải % xác suất hay quan hệ nhân quả).",
        })
    except Exception as ex:
        return _err(tool, ex)


# ---------- Tool 8: Tra cứu Sổ tay NIST SP 800-61 cục bộ (Local BM25 RAG) ----------
def lookup_nist_playbook(query="", mitre_id=None, top_k=2):
    """
    Tra cứu hướng dẫn ứng phó chuẩn NIST SP 800-61 từ kho sổ tay cục bộ bằng Okapi BM25
    (100% On-Premises, Zero-Trust chỉ đọc, không gọi API đám mây).
    """
    tool = "lookup_nist_playbook"
    try:
        q = str(query or "").strip()
        m_id = str(mitre_id or "").strip()
        if not q and not m_id:
            return _err(tool, "Cần truyền query hoặc mitre_id để tra cứu sổ tay NIST SP 800-61")

        eff_k = max(1, min(int(top_k or 2), 2))
        try:
            from core.nist_rag import search_nist_playbook
        except ImportError:
            from nist_rag import search_nist_playbook
        res = search_nist_playbook(
            query=q,
            mitre_ids=[m_id] if m_id else None,
            top_k=eff_k,
        )
        compact_matches = []
        for pb in res.get("matches") or []:
            compact_matches.append({
                "id": pb.get("id"),
                "title": pb.get("title"),
                "nist_reference": pb.get("nist_reference"),
                "mitre_ids": pb.get("mitre_ids") or [],
                "containment_steps": (pb.get("containment_steps") or [])[:2],
                "eradication_recovery_steps": (pb.get("eradication_recovery_steps") or [])[:2],
                "score": pb.get("score"),
            })
        return _ok(tool, {
            "source": res.get("source"),
            "endpoint_queried": "None (Zero-Trust Local BM25 RAG - NIST SP 800-61)",
            "latency_ms": res.get("latency_ms"),
            "matches": compact_matches,
        })
    except Exception as ex:
        return _err(tool, ex)


# Danh mục các công cụ điều tra của Agent (Read-Only)
INVESTIGATION_TOOLS = {
    "search_auth_logs": search_auth_logs,
    "query_wazuh_history": search_auth_logs,
    "query_nids_shap_flows": query_nids_shap_flows,
    "inspect_user_changes": inspect_user_changes,
    "check_ssh_config": check_ssh_config,
    "inspect_active_processes": inspect_active_processes,
    "inspect_network_connections": inspect_network_connections,
    "inspect_cron_persistence": inspect_cron_persistence,
    "lookup_nist_playbook": lookup_nist_playbook,
}

# Danh mục các công cụ phản ứng (Active Response - Cần thẩm định Policy & HITL)
RESPONSE_TOOLS = {
    "get_firewall_status": get_firewall_status,
    "block_ip": block_ip,
    "unblock_ip": unblock_ip,
    "verify_response": verify_response,
    "terminate_user_sessions": terminate_user_sessions,
}

# Tương thích ngược
TOOLS = dict(INVESTIGATION_TOOLS)
