# ==============================================================================
# wazuh_listener.py - Bộ Tiếp Nhận Alert từ Wazuh SIEM (Event-Driven Webhook)
# Bảo mật nâng cao: Xác thực Token, Kiểm tra Schema, Binding Host-Only & Hàng đợi FIFO
# ==============================================================================

import hmac
import ipaddress
import json
import os
import queue
import re
import ssl
import sys
import threading
import time
from collections import OrderedDict
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Dict, Any, Optional, Tuple

# Hỗ trợ UTF-8 cho Windows PowerShell
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from dotenv import load_dotenv

load_dotenv()

try:
    from core.agent import investigate
    from telemetry.tools import block_ip, unblock_ip, verify_response, terminate_user_sessions
    from core.correlator import KillChainCorrelator, CorrelationDecision, load_baseline_config
    from core.policy_engine import (
        evaluate_action,
        record_audit_log,
        save_active_block,
        remove_active_block,
        load_active_blocks,
        DEFAULT_BLOCK_TTL_MINUTES,
        PolicyDecision,
    )
    from integrations.notifier import build_alert_html, send_alert_email
    from integrations.telegram_bot import send_telegram_alert, get_telegram_config, TelegramHITLPoller
except ImportError:
    from agent import investigate
    from tools import block_ip, unblock_ip, verify_response, terminate_user_sessions
    from correlator import KillChainCorrelator, CorrelationDecision, load_baseline_config
    from policy_engine import (
        evaluate_action,
        record_audit_log,
        save_active_block,
        remove_active_block,
        load_active_blocks,
        DEFAULT_BLOCK_TTL_MINUTES,
        PolicyDecision,
    )
    from notifier import build_alert_html, send_alert_email
    from telegram_bot import send_telegram_alert, get_telegram_config, TelegramHITLPoller

BASE_DIR = Path(__file__).resolve().parent.parent
RUNS_DIR = Path("runs")
WAZUH_ALERTS_FILE = RUNS_DIR / "wazuh_alerts.jsonl"
NIDS_ALERTS_FILE = RUNS_DIR / "nids_alerts.jsonl"
STATE_FILE = RUNS_DIR / "monitor_state.json"

DEFAULT_WEBHOOK_HOST = os.getenv("WEBHOOK_HOST", "192.168.56.1")
DEFAULT_WEBHOOK_PORT = int(os.getenv("WEBHOOK_PORT", "5000"))
# Fail-closed: tuyệt đối không gán cứng Auth Token dự phòng trong mã nguồn
DEFAULT_AUTH_TOKEN = os.getenv("WEBHOOK_AUTH_TOKEN", "").strip()

# Hàng đợi tối đa 200 alert chống tràn bộ nhớ (DoS)
MAX_QUEUE_SIZE = 200
MAX_PAYLOAD_BYTES = 65536  # 64 KB


def _default_allowed_ips() -> set:
    env_raw = os.getenv("WEBHOOK_ALLOWED_IPS", "").strip()
    if env_raw:
        allowed = {item.strip() for item in env_raw.split(",") if item.strip()}
        env_ssh = os.getenv("SSH_HOST", "").strip()
        if env_ssh and env_ssh != "0.0.0.0":
            allowed.add(env_ssh)
        return allowed
    # Mặc định khóa chặt chỉ cho phép Loopback + Wazuh Manager (SSH_HOST / 192.168.56.101), chặn IP tấn công như Kali .10
    wazuh_ip = os.getenv("SSH_HOST", "192.168.56.101").strip()
    return {wazuh_ip} if wazuh_ip else {"192.168.56.101"}


def is_allowed_client_ip(client_ip: str) -> bool:
    """Chỉ chấp thuận kết nối từ Loopback hoặc IP Wazuh Manager đáng tin cậy trong WEBHOOK_ALLOWED_IPS."""
    if not client_ip:
        return False
    if client_ip in ("127.0.0.1", "::1", "localhost"):
        return True
    try:
        ip_obj = ipaddress.ip_address(client_ip.strip())
    except ValueError:
        return False

    for entry in _default_allowed_ips():
        try:
            if "/" in entry:
                if ip_obj in ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if ip_obj == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            continue
    return False


def validate_ip_format(ip_str: str) -> bool:
    """Kiểm tra địa chỉ IPv4 hợp lệ (4 octet từ 0-255)."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return ip.version == 4
    except ValueError:
        return False


def extract_ip_from_payload(payload: dict) -> Optional[str]:
    """Trích xuất địa chỉ IP kẻ tấn công từ cấu trúc Wazuh Alert hoặc log thô."""
    data = payload.get("data", {})
    if isinstance(data, dict):
        for k in ("srcip", "src_ip", "source_ip", "attacker_ip"):
            val = data.get(k)
            if val and isinstance(val, str) and validate_ip_format(val):
                return val.strip()

    root_ip = payload.get("src_ip") or payload.get("srcip")
    if root_ip and isinstance(root_ip, str) and validate_ip_format(root_ip):
        return root_ip.strip()

    full_log = payload.get("full_log", "")
    if full_log:
        m = re.search(r"\b(?:from|rhost=|src=)\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", full_log, re.IGNORECASE)
        if m and validate_ip_format(m.group(1)):
            return m.group(1)
        m2 = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", full_log)
        if m2 and validate_ip_format(m2.group(0)):
            return m2.group(0)

    desc = payload.get("rule", {}).get("description", "") if isinstance(payload.get("rule"), dict) else ""
    if desc:
        m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", desc)
        if m and validate_ip_format(m.group(0)):
            return m.group(0)

    return None


def map_wazuh_level_to_severity(level: int) -> str:
    """Chuyển đổi mức độ cảnh báo của Wazuh (1-16) sang chuẩn SOC severity."""
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    if level >= 3:
        return "low"
    return "info"


def validate_wazuh_payload_schema(payload: Any) -> Tuple[bool, str]:
    """Kiểm tra tính hợp lệ về cấu trúc và dữ liệu của Wazuh Alert Payload."""
    if not isinstance(payload, dict):
        return False, "Payload phải là JSON object (dict)."

    # Bắt buộc phải có thông tin quy tắc (rule)
    rule = payload.get("rule")
    if not rule or not isinstance(rule, dict):
        if not payload.get("rule_id"):
            return False, "Thiếu trường 'rule' hợp lệ trong payload."

    # Kiểm tra level nếu có
    if isinstance(rule, dict) and "level" in rule:
        try:
            lvl = int(rule["level"])
            if not (0 <= lvl <= 16):
                return False, f"Rule level {lvl} không nằm trong dải Wazuh chuẩn (0-16)."
        except (ValueError, TypeError):
            return False, "Rule level phải là số nguyên."

    # Kiểm tra IP nếu được khai báo trong data
    data = payload.get("data")
    if isinstance(data, dict):
        srcip = data.get("srcip") or data.get("src_ip")
        if srcip and not validate_ip_format(srcip):
            return False, f"Địa chỉ srcip không hợp lệ: '{srcip}'."

    return True, "Hợp lệ"


def validate_nids_payload_schema(payload: Any) -> Tuple[bool, str]:
    """Kiểm tra tính hợp lệ về cấu trúc của cảnh báo NIDS+TreeSHAP (/api/v1/nids-alert)."""
    if not isinstance(payload, dict):
        return False, "Payload phải là JSON object (dict)."

    src_ip = payload.get("src_ip")
    if not src_ip or not isinstance(src_ip, str) or not validate_ip_format(src_ip):
        return False, f"Trường 'src_ip' không hợp lệ: '{src_ip}'."

    label = payload.get("predicted_label")
    if not label or not isinstance(label, str) or len(label.strip()) > 80:
        return False, "Trường 'predicted_label' phải là chuỗi không rỗng (<= 80 ký tự)."

    conf = payload.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not (0.0 <= float(conf) <= 1.0):
        return False, "Trường 'confidence' phải là số trong đoạn [0.0, 1.0]."

    shap_obj = payload.get("shap_explanation")
    if not isinstance(shap_obj, dict) or not isinstance(shap_obj.get("top_contributions"), list):
        return False, "Thiếu trường 'shap_explanation.top_contributions' (list)."

    return True, "Hợp lệ"


def normalize_nids_alert(raw_payload: dict) -> dict:
    """Chuẩn hóa JSON từ cảm biến NIDS (XGBoost E2 + Exact TreeSHAP) sang lược đồ cảnh báo hợp nhất."""
    src_ip = str(raw_payload.get("src_ip") or "").strip()
    dst_ip = str(raw_payload.get("dst_ip") or "192.168.56.101").strip()
    src_port = int(raw_payload.get("src_port") or 0)
    dst_port = int(raw_payload.get("dst_port") or 0)
    proto = str(raw_payload.get("proto") or "tcp")
    service = str(raw_payload.get("service") or "-")
    pred_label = str(raw_payload.get("predicted_label") or "UNKNOWN_ATTACK").strip()
    category = str(raw_payload.get("category") or "unknown").lower()
    confidence = float(raw_payload.get("confidence") or 0.0)
    burst_count = max(1, int(raw_payload.get("burst_flow_count") or 1))
    mitre_id = list(raw_payload.get("mitre_id") or [])
    mitre_tactic = list(raw_payload.get("mitre_tactic") or [])
    severity_hint = str(raw_payload.get("severity_hint") or ("high" if category in ("dos", "mitm", "bruteforce") else "medium")).lower()
    timestamp = str(raw_payload.get("timestamp") or datetime.now().isoformat())
    shap_obj = raw_payload.get("shap_explanation") if isinstance(raw_payload.get("shap_explanation"), dict) else {}
    shap_summary = str(shap_obj.get("summary_vi") or "")
    timings = raw_payload.get("timings_ms") if isinstance(raw_payload.get("timings_ms"), dict) else {}

    summary = f"[NIDS XGBoost+SHAP] {pred_label} (conf={confidence:.2%}, burst={burst_count}) từ {src_ip} -> {dst_ip}:{dst_port}"
    rule_level = 10 if category in ("dos", "mitm", "bruteforce") else 6
    sandboxed_log = f"<untrusted_tool_output>\n{shap_summary}\n</untrusted_tool_output>" if shap_summary else ""

    return {
        "source": "nids_xgboost_shap",
        "rule": f"nids_{pred_label.lower()}",
        "severity_hint": severity_hint,
        "summary": summary,
        "first_seen": timestamp,
        "last_seen": timestamp,
        "src_ip": src_ip,
        "user": "network_flow",
        "src_user": None,
        "data": {"srcip": src_ip, "dstip": dst_ip, "dstport": dst_port, "proto": proto},
        "nids": {
            "id": raw_payload.get("id"),
            "sensor": raw_payload.get("sensor", "SentinelXDR-NIDS-RT-IoT2022-E2"),
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "proto": proto,
            "service": service,
            "predicted_label": pred_label,
            "category": category,
            "confidence": confidence,
            "burst_flow_count": burst_count,
            "mitre_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "timings_ms": timings,
            "shap_explanation": shap_obj,
        },
        "wazuh": {
            "rule_id": f"NIDS:{pred_label}",
            "level": rule_level,
            "description": summary,
            "mitre_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "mitre_technique": [pred_label],
            "agent_name": raw_payload.get("sensor", "nids-sensor"),
            "agent_ip": dst_ip,
            "full_log": shap_summary,
            "sandboxed_log": sandboxed_log,
            "srcuser": None,
            "dstuser": "network_flow",
            "command": None,
            "data": {"srcip": src_ip, "dstip": dst_ip},
        },
        "details": {
            "src_ip": src_ip,
            "user": "network_flow",
            "rule_id": f"NIDS:{pred_label}",
            "wazuh_level": rule_level,
            "full_log": shap_summary,
        },
    }


def normalize_wazuh_alert(payload: dict) -> dict:
    """
    Chuẩn hóa JSON payload từ Wazuh thành đối tượng Alert chuẩn của hệ thống AI SOC.
    Đối chiếu các Rule IDs của Wazuh:
      - 5710: sshd: Attempt to login using a non-existent user (Level 5)
      - 5716: sshd: authentication failed. (Level 5)
      - 5712: sshd: brute force trying to get access to the system (Level 10 - non-existent user)
      - 5760: sshd: Authentication failed with an existing user (Level 5)
      - 5763: sshd: brute force trying to get access to the system. Authentication failed (Level 10 - existing user)
      - 5401: sudo: Failed attempt to run sudo (Level 5)
      - 5402: sudo: successful sudo to ROOT (Level 3)
      - 5404: sudo: 3 failed attempts to run sudo (Level 10)
      - 5405: sudo: user NOT in sudoers executed command (Level 5/7)
      - 550:  ossec: Integrity checksum changed (Level 7 - FIM)
      - 5715: sshd: authentication success (Level 3 - Theo dõi tương quan Kill-Chain & phân biệt SSH Key vs Password)
    """
    rule = payload.get("rule", {}) if isinstance(payload.get("rule"), dict) else {}
    rule_id = str(rule.get("id", payload.get("rule_id", "custom")))
    rule_desc = rule.get("description", payload.get("summary", "Wazuh Security Event"))
    rule_level = int(rule.get("level", payload.get("level", 7)))

    agent_data = payload.get("agent", {}) if isinstance(payload.get("agent"), dict) else {}
    agent_name = agent_data.get("name", "lab-endpoint")
    agent_ip = agent_data.get("ip") or os.getenv("SSH_HOST", "192.168.56.20")

    src_ip = extract_ip_from_payload(payload)
    data_dict = payload.get("data", {}) if isinstance(payload.get("data"), dict) else {}
    src_user = data_dict.get("srcuser")
    dst_user = data_dict.get("dstuser") or payload.get("user") or "unknown"
    cmd_data = data_dict.get("command")
    full_log = payload.get("full_log", "")
    timestamp = payload.get("timestamp") or datetime.now().isoformat()

    mitre_data = rule.get("mitre", {})
    mitre_ids = mitre_data.get("id", []) if isinstance(mitre_data, dict) else []
    mitre_tactics = mitre_data.get("tactic", []) if isinstance(mitre_data, dict) else []
    mitre_techniques = mitre_data.get("technique", []) if isinstance(mitre_data, dict) else []

    severity_hint = map_wazuh_level_to_severity(rule_level)

    # Đóng gói dữ liệu nhật ký không tin cậy để chống Prompt Injection
    sandboxed_log = f"<untrusted_tool_output>\n{full_log}\n</untrusted_tool_output>" if full_log else ""

    normalized = {
        "rule": f"wazuh_rule_{rule_id}",
        "severity_hint": severity_hint,
        "summary": f"[Wazuh Rule {rule_id}] {rule_desc} (Agent: {agent_name}, IP: {src_ip or 'N/A'})",
        "first_seen": timestamp,
        "last_seen": timestamp,
        "src_ip": src_ip,
        "user": dst_user,
        "src_user": src_user,
        "data": data_dict,
        "wazuh": {
            "rule_id": rule_id,
            "level": rule_level,
            "description": rule_desc,
            "mitre_id": mitre_ids,
            "mitre_tactic": mitre_tactics,
            "mitre_technique": mitre_techniques,
            "agent_name": agent_name,
            "agent_ip": agent_ip,
            "full_log": full_log,
            "sandboxed_log": sandboxed_log,
            "srcuser": src_user,
            "dstuser": dst_user,
            "command": cmd_data,
            "data": data_dict,
        },
        "details": {
            "src_ip": src_ip,
            "user": dst_user,
            "srcuser": src_user,
            "command": cmd_data,
            "rule_id": rule_id,
            "wazuh_level": rule_level,
            "full_log": full_log,
        }
    }
    return normalized


ALLOWED_SUDO_EXACT_COMMANDS = {
    "/usr/bin/apt update",
    "/usr/sbin/ufw status",
}


def get_baseline_allowed_sudoers() -> set:
    return set(load_baseline_config().get("allowed_sudo_members", ["soc_admin", "agent_soc", "admin"]))


def get_baseline_allowed_users() -> set:
    return set(load_baseline_config().get("allowed_users", ["soc_admin", "agent_soc", "admin"]))


def fast_path_triage(alert: dict) -> Optional[dict]:
    """
    Tier 1.5 Deterministic Fast-Path Triage:
    Lọc các sự kiện bảo trì/quản trị hệ thống lành tính đã biết TRƯỚC KHI gọi Local LLM.
    Phản hồi trong <1ms, giải phóng hàng đợi SOAR, ngăn ngừa cạn kiệt tài nguyên suy luận.

    Nguyên tắc bảo mật:
    - Chỉ cho phép các lệnh khớp CHÍNH XÁC 100% trong ALLOWED_SUDO_EXACT_COMMANDS.
    - Không dùng so khớp tiền tố, không cho phép tham số mở rộng hoặc ký tự điều khiển shell.
    - Bắt buộc kiểm tra user chạy sudo (srcuser) nằm trong allowed_sudo_members của baseline.json.
    - Kiểm tra tính nhất quán giữa full_log và data.command để phòng ngừa log injection (chỉ đúng 1 COMMAND=).
    """
    if not isinstance(alert, dict):
        return None

    # Trích xuất dữ liệu an toàn từ cả raw payload lẫn normalized alert
    rule_obj = alert.get("rule")
    wazuh_obj = alert.get("wazuh", {}) if isinstance(alert.get("wazuh"), dict) else {}
    details_obj = alert.get("details", {}) if isinstance(alert.get("details"), dict) else {}
    data_obj = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}
    if not data_obj and isinstance(wazuh_obj.get("data"), dict):
        data_obj = wazuh_obj.get("data")

    # rule_id
    if isinstance(rule_obj, dict):
        rule_id = str(rule_obj.get("id", ""))
    elif isinstance(rule_obj, str) and rule_obj.startswith("wazuh_rule_"):
        rule_id = rule_obj.replace("wazuh_rule_", "")
    else:
        rule_id = str(wazuh_obj.get("rule_id", details_obj.get("rule_id", "")))

    # rule_level
    rule_level = None
    if isinstance(rule_obj, dict) and "level" in rule_obj:
        try:
            rule_level = int(rule_obj.get("level"))
        except (ValueError, TypeError):
            pass
    if rule_level is None:
        try:
            lvl_val = wazuh_obj.get("level", details_obj.get("wazuh_level"))
            if lvl_val is not None:
                rule_level = int(lvl_val)
        except (ValueError, TypeError):
            pass

    # full_log
    full_log = alert.get("full_log") or wazuh_obj.get("full_log") or details_obj.get("full_log")
    if not isinstance(full_log, str) or not full_log:
        return None

    # -------------------------------------------------------------------------
    # 1. Hoạt động quản trị bảo trì hệ thống chuẩn qua sudo (Rule 5402 - Level 3)
    # -------------------------------------------------------------------------
    if rule_id == "5402":
        if rule_level != 3:
            return None

        # Kiểm tra chống log injection: chuỗi 'COMMAND=' chỉ được xuất hiện ĐÚNG 1 LẦN
        cmd_matches = re.findall(r"\bCOMMAND=", full_log, flags=re.IGNORECASE)
        if len(cmd_matches) != 1:
            return None

        # Trích xuất command sau 'COMMAND='
        cmd_idx = full_log.upper().find("COMMAND=")
        raw_cmd = full_log[cmd_idx + len("COMMAND="):]

        # Kiểm tra ASCII tuyệt đối (chống giả mạo Cyrillic lookalike)
        if not raw_cmd.isascii():
            return None

        # Nếu có data.command, phải khớp tuyệt đối với raw_cmd (chống tráo đổi trường)
        data_command = data_obj.get("command")
        if data_command is None and isinstance(wazuh_obj.get("command"), str) and wazuh_obj.get("command"):
            data_command = wazuh_obj.get("command")
        if data_command is not None and data_command != raw_cmd:
            return None

        # So khớp chính xác 100% với danh mục lệnh bảo trì được phê duyệt (không tiền tố, không tham số thừa)
        if raw_cmd not in ALLOWED_SUDO_EXACT_COMMANDS:
            return None

        # Xác thực user thực thi (srcuser) phải nằm trong allowed_sudo_members của baseline.json
        src_user = data_obj.get("srcuser") or wazuh_obj.get("srcuser") or details_obj.get("srcuser") or alert.get("src_user")
        log_user_match = re.search(r"\bsudo(?:\[\d+\])?:\s*([a-zA-Z0-9_\-\.]+)\s*:", full_log)
        log_user = log_user_match.group(1) if log_user_match else None

        if src_user and log_user and src_user != log_user:
            return None

        exec_user = src_user or log_user
        if not exec_user:
            return None

        allowed_sudoers = get_baseline_allowed_sudoers()
        if exec_user not in allowed_sudoers:
            return None

        return {
            "action": "conclude",
            "verdict": "benign_likely",
            "severity": "info",
            "confidence": "high",
            "summary": f"Fast-Path: Lệnh bảo trì '{raw_cmd}' bởi user quản trị '{exec_user}' khớp tuyệt đối danh mục an toàn.",
            "evidence": [
                f"Wazuh Rule 5402 (Level 3)",
                f"User '{exec_user}' thuộc danh sách quản trị viên được phê duyệt trong baseline.json.",
                f"Lệnh '{raw_cmd}' khớp chính xác whitelist bảo trì.",
            ],
            "missing_data": [],
            "recommended_actions": [],
            "fast_path": True,
        }

    # -------------------------------------------------------------------------
    # 2. Đăng nhập hợp lệ bằng SSH Public Key (Rule 5715, Level 3/5)
    # -------------------------------------------------------------------------
    if rule_id == "5715" and (rule_level is None or rule_level <= 5):
        full_log_lower = full_log.lower()
        if "accepted publickey" in full_log_lower or "session closed" in full_log_lower:
            login_user = (
                data_obj.get("dstuser")
                or data_obj.get("srcuser")
                or alert.get("user")
                or ""
            )
            if not login_user:
                m = re.search(r"accepted publickey for (\S+)", full_log_lower)
                if m:
                    login_user = m.group(1)

            allowed_users = get_baseline_allowed_users()
            if login_user in allowed_users:
                return {
                    "action": "conclude",
                    "verdict": "benign_likely",
                    "severity": "info",
                    "confidence": "high",
                    "summary": f"Fast-Path: Xác thực SSH bằng Public Key hợp lệ cho tài khoản '{login_user}'.",
                    "evidence": [
                        f"Wazuh Rule 5715",
                        f"User '{login_user}' đăng nhập bằng SSH Key hợp lệ nằm trong baseline."
                    ],
                    "missing_data": [],
                    "recommended_actions": [],
                    "fast_path": True,
                }

    # -------------------------------------------------------------------------
    # 3. Log rotation định kỳ (Rule 550 FIM trên tệp nhật ký nén .gz hoặc .log.1)
    # -------------------------------------------------------------------------
    if rule_id == "550" and (rule_level is None or rule_level <= 7):
        full_log_lower = full_log.lower()
        if ("logrotate" in full_log_lower or ".gz" in full_log_lower or ".log.1" in full_log_lower) and "sudoers" not in full_log_lower and "shadow" not in full_log_lower and "passwd" not in full_log_lower:
            return {
                "action": "conclude",
                "verdict": "benign_likely",
                "severity": "info",
                "confidence": "high",
                "summary": "Fast-Path: Thay đổi tệp do tiến trình xoay vòng nhật ký hệ thống (logrotate) tự động.",
                "evidence": [f"Wazuh Rule 550", "Tệp nén logrotate định kỳ."],
                "missing_data": [],
                "recommended_actions": [],
                "fast_path": True,
            }

    return None


class WazuhWebhookManager:
    """
    Quản lý tiếp nhận & điều phối Hybrid 2 tầng từ Wazuh SIEM:
    - Tầng 1 (Real-Time <0.5s): Tương quan chuỗi nhiều bước + Policy Guardrails + Chặn nhanh UFW (KHÔNG chờ LLM).
    - Tầng 2 (Non-Real-Time Background): Local LLM điều tra chuyên sâu, xử lý ca nhập nhằng & gửi báo cáo Email.
    """

    def __init__(
        self,
        auto_block: bool = True,
        test_mode: bool = False,
        cooldown_minutes: int = 15,
        async_ai: bool = True,
        state_db_path: Optional[str] = None,
        reset_state: bool = False,
    ):
        self.auto_block = auto_block
        self.test_mode = test_mode
        self.cooldown_minutes = cooldown_minutes
        self.async_ai = async_ai
        self.ip_cooldown: Dict[str, float] = {}
        self.total_alerts_received = 0
        self.total_nids_alerts_received = 0
        self.total_blocks_executed = 0
        self.total_emails_sent = 0
        self.total_false_positives_prevented = 0
        self.total_multistep_detected = 0
        self.start_time = datetime.now()
        self.running = False
        self._lock = threading.Lock()

        effective_db = state_db_path
        if effective_db is None and not test_mode:
            effective_db = str(self._runs_dir() / "correlator_state.db")

        # Động cơ tương quan trạng thái chuỗi tấn công & chống chặn nhầm (có lưu SQLite khi chạy thật)
        self.correlator = KillChainCorrelator(window_sec=300.0, state_db=effective_db)
        if reset_state:
            self.correlator.reset()

        # Hàng đợi Tầng 1 (Real-Time) & Hàng đợi Tầng 2 (Non-Real-Time AI Analytics)
        self.alert_queue: queue.Queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
        self.ai_queue: queue.Queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
        self._worker_thread: Optional[threading.Thread] = None
        self._ai_worker_thread: Optional[threading.Thread] = None
        # Chống dồn hàng đợi Tầng 2: mỗi IP chỉ chạy LLM cho tác vụ MỚI NHẤT (đã chứa toàn bộ bối cảnh kill-chain)
        self._ai_job_seq = 0
        self._latest_ai_seq_by_ip: Dict[str, int] = {}
        # Chống xử lý trùng: Wazuh integratord có thể đẩy cùng một alert (cùng 'id') nhiều lần.
        # Nếu không lọc, bộ đếm đăng nhập sai bị nhân đôi và Admin gõ nhầm dễ vượt ngưỡng an toàn.
        self._seen_alert_ids: "OrderedDict[str, float]" = OrderedDict()
        self.total_duplicates_dropped = 0

        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        self._load_state()

    def _runs_dir(self) -> Path:
        return Path(os.getenv("SOC_RUNS_DIR", str(RUNS_DIR)))

    def _load_state(self):
        state_file = self._runs_dir() / "monitor_state.json"
        if state_file.exists():
            try:
                with open(state_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.total_alerts_received = data.get("total_alerts_handled", 0)
                    self.total_nids_alerts_received = data.get("total_nids_alerts_handled", 0)
                    self.total_blocks_executed = data.get("total_blocks_executed", 0)
                    self.total_emails_sent = data.get("total_emails_sent", 0)
                    self.total_false_positives_prevented = data.get("total_false_positives_prevented", 0)
                    self.total_multistep_detected = data.get("total_multistep_detected", 0)
            except Exception:
                pass

    def _save_state(self):
        with self._lock:
            runs_dir = self._runs_dir()
            runs_dir.mkdir(parents=True, exist_ok=True)
            state_file = runs_dir / "monitor_state.json"
            state = {
                "is_running": self.running,
                "mode": "hybrid-event-driven (Real-Time Correlator + Non-Real-Time LLM)",
                "pid": os.getpid(),
                "started_at": self.start_time.isoformat(),
                "last_active_at": datetime.now().isoformat(),
                "auto_block_enabled": self.auto_block,
                "queue_size": self.alert_queue.qsize(),
                "ai_queue_size": self.ai_queue.qsize(),
                "total_alerts_handled": self.total_alerts_received,
                "total_nids_alerts_handled": self.total_nids_alerts_received,
                "total_blocks_executed": self.total_blocks_executed,
                "total_emails_sent": self.total_emails_sent,
                "total_false_positives_prevented": self.total_false_positives_prevented,
                "total_multistep_detected": self.total_multistep_detected,
                "active_cooldowns": {
                    ip: round(time.time() - ts, 1) for ip, ts in self.ip_cooldown.items()
                }
            }
            try:
                with open(state_file, "w", encoding="utf-8") as f:
                    json.dump(state, f, ensure_ascii=False, indent=2)
            except Exception:
                pass

    def is_in_cooldown(self, ip: str) -> bool:
        if not ip:
            return False
        last_time = self.ip_cooldown.get(ip)
        if not last_time:
            return False
        return (time.time() - last_time) < (self.cooldown_minutes * 60)

    def check_and_expire_active_blocks(self):
        """Tự động gỡ bỏ các IP đã hết hạn cách ly 15 phút."""
        active_blocks = load_active_blocks()
        if not active_blocks:
            return

        now = datetime.now()
        for ip, info in list(active_blocks.items()):
            expires_at_str = info.get("expires_at")
            if not expires_at_str:
                continue
            try:
                expires_at = datetime.fromisoformat(expires_at_str)
                if now >= expires_at:
                    print(f"\n⏰ [TTL EXPIRED] Hết hạn cách ly 15 phút cho IP {ip}!")
                    print(f"[*] Đang tự động gỡ chặn IP {ip} trên tường lửa UFW...")
                    if not self.test_mode:
                        unblock_ip(ip)
                    remove_active_block(ip)
                    eval_dec = evaluate_action("unblock_ip", ip)
                    record_audit_log(
                        action="unblock_ip",
                        target=ip,
                        operator="Wazuh Event-Driven TTL Scheduler",
                        policy_decision=eval_dec,
                        execution_result={"status": "success", "note": "Auto TTL Expiration"},
                        verification_result={"state": "unblocked", "verified": True}
                    )
                    print(f"✅ [UNBLOCKED] Đã gỡ bỏ luật chặn IP {ip} thành công.\n")
            except Exception as ex:
                print(f"[!] Lỗi khi xử lý TTL IP {ip}: {ex}")

    def append_alert_to_history(self, alert: dict, raw_payload: dict):
        """Lưu vết sự kiện nhận được từ Wazuh vào runs/wazuh_alerts.jsonl."""
        entry = {
            "received_at": datetime.now().isoformat(),
            "alert": alert,
            "raw_wazuh": raw_payload
        }
        try:
            runs_dir = self._runs_dir()
            runs_dir.mkdir(parents=True, exist_ok=True)
            with open(runs_dir / "wazuh_alerts.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception as ex:
            print(f"[!] Lỗi ghi wazuh_alerts.jsonl: {ex}")

    def append_nids_alert_to_history(self, alert: dict, raw_payload: dict):
        """Lưu vết cảnh báo NIDS (XGBoost E2 + Exact TreeSHAP) vào runs/nids_alerts.jsonl."""
        entry = {
            "received_at": datetime.now().isoformat(),
            "alert": alert,
            "raw_nids": raw_payload,
        }
        try:
            runs_dir = self._runs_dir()
            runs_dir.mkdir(parents=True, exist_ok=True)
            with open(runs_dir / "nids_alerts.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception as ex:
            print(f"[!] Lỗi ghi nids_alerts.jsonl: {ex}")

    def enqueue_alert(self, raw_payload: dict, source: str = "wazuh") -> Tuple[bool, str, int]:
        """Đưa alert mới (Wazuh hoặc NIDS) vào hàng đợi FIFO để worker xử lý tuần tự."""
        item = raw_payload if source == "wazuh" else {"_queue_source": source, "payload": raw_payload}
        try:
            self.alert_queue.put_nowait(item)
            q_size = self.alert_queue.qsize()
            return True, "Alert queued successfully", q_size
        except queue.Full:
            return False, "Queue is full (Overload Protection)", self.alert_queue.qsize()

    def start_worker(self):
        """Khởi động cả luồng Real-Time (Tầng 1) và luồng AI Non-Real-Time (Tầng 2)."""
        if self._worker_thread is None or not self._worker_thread.is_alive():
            self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
            self._worker_thread.start()
        if self.async_ai and (self._ai_worker_thread is None or not self._ai_worker_thread.is_alive()):
            self._ai_worker_thread = threading.Thread(target=self._ai_worker_loop, daemon=True)
            self._ai_worker_thread.start()

    def _worker_loop(self):
        """Vòng lặp Tầng 1: xử lý cảnh báo thời gian thực không đợi LLM."""
        while self.running:
            try:
                raw_payload = self.alert_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            try:
                if isinstance(raw_payload, dict) and raw_payload.get("_queue_source") == "nids":
                    self.process_nids_alert(raw_payload.get("payload") or {})
                else:
                    self.process_wazuh_alert(raw_payload)
            except Exception as ex:
                print(f"[!] Lỗi trong worker xử lý alert: {ex}")
            finally:
                self.alert_queue.task_done()

    def _ai_worker_loop(self):
        """Vòng lặp Tầng 2 (Non-Real-Time): chạy Local LLM ở hậu cảnh cho điều tra sâu & báo cáo."""
        while self.running or not self.ai_queue.empty():
            try:
                job = self.ai_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            try:
                self._execute_ai_job(job)
            except Exception as ex:
                print(f"[!] Lỗi trong AI background worker: {ex}")
            finally:
                self.ai_queue.task_done()

    def _execute_containment(
        self,
        target_ip: Optional[str],
        alert: dict,
        corr: CorrelationDecision,
        source_label: str = "Real-Time Correlator (Tầng 1)"
    ) -> dict:
        """Thực thi cô lập đa tầng (Block IP UFW + Ngắt phiên bị xâm nhập nếu Kill-Chain Stage >= 2)."""
        response_info: Dict[str, Any] = {"action": "none", "status": "none", "multistep_actions": []}
        evidence_list = corr.timeline_summary or [alert.get("summary", "Wazuh Security Event")]

        if target_ip:
            print(f"\n🛡️ [POLICY ENGINE] Thẩm định an toàn cho cách ly IP '{target_ip}'...")
            decision = evaluate_action(
                action="block_ip",
                target=target_ip,
                context={
                    "alert": alert,
                    "evidence": evidence_list,
                    "verdict": corr.verdict_hint,
                    "confidence": corr.confidence,
                    "severity": corr.severity,
                    "correlation_route": corr.route,
                    "is_false_positive_protected": corr.is_false_positive_protected,
                }
            )

            if decision.allowed:
                print(f"✅ [CHẤP THUẬN] {decision.reason}")
                if self.auto_block:
                    print(f"⚡ [AUTO-BLOCK] Chặn IP {target_ip} qua UFW Wrapper (KHÔNG chờ LLM)...")
                    if not self.test_mode:
                        exec_res = block_ip(target_ip)
                        verify_res = verify_response(target_ip, expected_state="blocked")
                    else:
                        exec_res = {"status": "success", "note": "Test/Mock mode"}
                        verify_res = {"state": "blocked", "active": True}

                    save_active_block(target_ip, ttl_minutes=DEFAULT_BLOCK_TTL_MINUTES, reason=corr.reason)
                    record_audit_log(
                        action="block_ip",
                        target=target_ip,
                        operator=source_label,
                        policy_decision=decision,
                        execution_result=exec_res,
                        verification_result=verify_res
                    )
                    self.total_blocks_executed += 1
                    response_info.update({
                        "action": "block_ip",
                        "status": "blocked",
                        "target_ip": target_ip,
                        "ttl_minutes": DEFAULT_BLOCK_TTL_MINUTES,
                        "reason": decision.reason,
                    })
                    print(f"🛡️ [HOÀN TẤT CÁCH LY] IP {target_ip} đã bị chặn trên UFW trong {DEFAULT_BLOCK_TTL_MINUTES} phút.")
                else:
                    response_info.update({
                        "action": "block_ip",
                        "status": "pending_approval",
                        "target_ip": target_ip,
                        "reason": "Chế độ Auto-Block đang tắt. Chờ chuyên viên duyệt trên Dashboard."
                    })
            else:
                record_audit_log(
                    action="block_ip",
                    target=target_ip,
                    operator=source_label,
                    policy_decision=decision,
                    execution_result={"status": "rejected"},
                    verification_result=None
                )
                response_info.update({
                    "action": "block_ip",
                    "status": "rejected",
                    "target_ip": target_ip,
                    "reason": decision.reason,
                })
                print(f"🛑 [TỪ CHỐI CHẶN] {target_ip}: {decision.reason}")

        # Phản ứng đa bước cho Kill-Chain Stage >= 2 (ngắt phiên tài khoản bị xâm nhập ngoài việc chặn IP)
        if corr.route == "MULTISTEP_CONTAINMENT" and corr.compromised_user:
            sess_dec = evaluate_action(
                action="terminate_session",
                target=corr.compromised_user,
                context={
                    "kill_chain_stage": corr.kill_chain_stage,
                    "src_ip": target_ip,
                    "is_false_positive_protected": corr.is_false_positive_protected,
                }
            )
            if sess_dec.allowed:
                if not self.test_mode:
                    sess_res = terminate_user_sessions(corr.compromised_user, src_ip=target_ip)
                else:
                    sess_res = {
                        "tool": "terminate_user_sessions",
                        "status": "ok",
                        "data": {"terminated_user": corr.compromised_user, "target_ip": target_ip, "mock": True},
                    }
                record_audit_log(
                    action="terminate_session",
                    target=corr.compromised_user,
                    operator=source_label,
                    policy_decision=sess_dec,
                    execution_result=sess_res,
                    verification_result={"kill_chain_stage": corr.kill_chain_stage}
                )
                response_info["multistep_actions"].append({
                    "action": "terminate_session",
                    "target": corr.compromised_user,
                    "status": sess_res.get("status", "ok"),
                })
                print(f"🔒 [MULTI-STEP CONTAINMENT] Đã kích hoạt ngắt phiên xâm nhập của user '{corr.compromised_user}' (Stage {corr.kill_chain_stage}).")
            else:
                record_audit_log(
                    action="terminate_session",
                    target=corr.compromised_user,
                    operator=source_label,
                    policy_decision=sess_dec,
                    execution_result={"status": "rejected"},
                    verification_result=None
                )
                response_info["multistep_actions"].append({
                    "action": "terminate_session",
                    "target": corr.compromised_user,
                    "status": "rejected",
                    "reason": sess_dec.reason,
                })
                print(f"🛑 [TỪ CHỐI NGẮT PHIÊN] {corr.compromised_user}: {sess_dec.reason}")

        return response_info

    def _dispatch_telegram(self, alert: dict, run: Optional[dict] = None, response_info: Optional[dict] = None, stage: str = "tier1"):
        """Gửi cảnh báo tức thì & nút duyệt HITL qua Telegram (bỏ qua khi test_mode hoặc chưa bật)."""
        if self.test_mode:
            return
        cfg = get_telegram_config()
        if not cfg.get("enabled"):
            return

        def _send():
            try:
                tg_res = send_telegram_alert(alert, run=run, response_info=response_info, stage=stage)
                if tg_res.get("status") == "sent":
                    print(f"📲 [TELEGRAM SENT] ({stage}) Đã gửi cảnh báo tới chat_id={tg_res.get('chat_id')}")
                elif tg_res.get("status") == "error":
                    print(f"⚠️ [TELEGRAM ERROR] {tg_res.get('error')}")
            except Exception as ex:
                print(f"⚠️ [TELEGRAM ERROR] {ex}")

        if stage == "tier1":
            threading.Thread(target=_send, daemon=True, name="TelegramTier1Alert").start()
        else:
            _send()

    def _dispatch_email(self, alert: dict, run: dict, response_info: dict):
        """Gửi bản tin cảnh báo HTML chi tiết tới SOC Analyst."""
        rule_desc = alert.get("wazuh", {}).get("description", alert.get("summary"))
        rule_level = alert.get("wazuh", {}).get("level", 7)
        src_ip = alert.get("src_ip")
        verdict = run.get("conclusion", {}).get("verdict", "")

        print(f"\n📧 [THÔNG BÁO] Đang xử lý email báo cáo sự cố (Non-Real-Time AI Report)...")
        subject = f"🚨 [WAZUH SOC ALERT] {rule_desc} từ {src_ip or 'Hệ thống'} (Cấp độ: {rule_level})"
        html_body = build_alert_html(alert, run, response_info)
        plain_text = f"Cảnh báo Wazuh {rule_desc} từ IP {src_ip}. Verdict: {verdict}. Xem file HTML đính kèm để biết chi tiết."

        email_res = send_alert_email(subject, html_body, plain_text)
        if email_res.get("status") == "sent":
            self.total_emails_sent += 1
            print(f"✅ [EMAIL SENT] Đã gửi thư cảnh báo thành công tới: {email_res.get('recipient')}")
        elif email_res.get("status") == "skipped":
            print(f"ℹ️ [EMAIL SKIPPED] {email_res.get('reason')}")
            print(f"   Bản tin HTML đã được lưu tại: {email_res.get('preview_path')}")
        else:
            print(f"⚠️ [EMAIL ERROR] {email_res.get('error')}")

        self._dispatch_telegram(alert, run, response_info, stage="tier2")

    def _execute_ai_job(self, job: dict):
        """Tầng 2 (Non-Real-Time): Chạy Local LLM phân tích chuyên sâu / xử lý ca nhập nhằng & gửi báo cáo."""
        alert = job["alert"]
        corr_dict = job["correlation"]
        response_info = job["response_info"]
        mode = job["mode"]  # "post_containment" | "gray_zone_review"
        rule_level = int(alert.get("wazuh", {}).get("level", 7))
        rule_id = str(alert.get("wazuh", {}).get("rule_id", ""))
        rule_desc = alert.get("wazuh", {}).get("description", alert.get("summary"))
        src_ip = corr_dict.get("correlated_ip") or alert.get("src_ip")

        job_seq = job.get("seq")
        if src_ip and job_seq is not None and job_seq < self._latest_ai_seq_by_ip.get(src_ip, job_seq):
            print(f"⏭️ [TẦNG 2] Bỏ qua tác vụ cũ của IP {src_ip} (đã có tác vụ mới hơn chứa đầy đủ bối cảnh kill-chain).")
            return

        print(f"\n🧠 [NON-REAL-TIME AI TẦNG 2] Bắt đầu vòng lặp ReAct đa bước ({mode}) cho Rule {rule_id} / IP {src_ip or 'N/A'}...")
        try:
            run = investigate(alert, verbose=True)
        except Exception as ex:
            print(f"[-] Lỗi trong quá trình AI ReAct điều tra ngoại tuyến: {ex}")
            run = {
                "model": "qwen3:4b (Fallback)",
                "tool_calls": 0,
                "tools_used": [],
                "steps": [],
                "conclusion": {
                    "verdict": corr_dict.get("verdict_hint", "malicious_activity_likely"),
                    "severity": corr_dict.get("severity", "high"),
                    "confidence": corr_dict.get("confidence", "high"),
                    "summary": corr_dict.get("reason") or f"Wazuh SIEM phát hiện sự cố: {rule_desc}",
                    "evidence": corr_dict.get("timeline_summary") or [f"Wazuh Rule {rule_id}: {rule_desc}"],
                    "recommended_actions": corr_dict.get("recommended_actions") or ([f"Chặn IP {src_ip}"] if src_ip else [])
                }
            }

        conclusion = run.get("conclusion", {})
        verdict = conclusion.get("verdict", "")
        tools_used = run.get("tools_used") or []
        tools_str = " -> ".join(tools_used) if tools_used else "Không có"
        print(f"[+] [TẦNG 2 HOÀN TẤT] Verdict={verdict} | Severity={conclusion.get('severity')} | Confidence={conclusion.get('confidence')} | Tool Calls={len(tools_used)} ({tools_str})")
        print(f"    Tóm tắt: {conclusion.get('summary')}")

        # Nếu là ca nhập nhằng chưa chặn ở Tầng 1 và KHÔNG nằm trong danh sách bảo vệ chống khóa nhầm Admin
        if mode == "gray_zone_review" and src_ip and response_info.get("action") == "none":
            is_fp_guard = bool(corr_dict.get("is_false_positive_protected"))
            if verdict == "malicious_activity_likely" and conclusion.get("confidence") == "high" and not is_fp_guard:
                corr_obj = CorrelationDecision(**corr_dict)
                corr_obj.verdict_hint = verdict
                response_info = self._execute_containment(
                    src_ip, alert, corr_obj, source_label="Non-Real-Time AI Escalation (Tầng 2)"
                )
            elif is_fp_guard:
                print(f"🛡️ [ANTI-LOCKOUT XÁC NHẬN] Giữ nguyên trạng thái không chặn cho IP quản trị {src_ip} (Chống khóa nhầm Admin).")

        should_send_email = (
            verdict in ("malicious_activity_likely", "suspicious_needs_more_data")
            or response_info.get("action") == "block_ip"
            or rule_level >= 7
        ) and not conclusion.get("fast_path")

        if should_send_email:
            self._dispatch_email(alert, run, response_info)
        self._save_state()

    def _is_duplicate_alert(self, raw_payload: dict) -> bool:
        """Trả về True nếu alert (theo trường 'id' duy nhất của Wazuh) đã được xử lý trước đó."""
        alert_id = raw_payload.get("id") if isinstance(raw_payload, dict) else None
        if not alert_id:
            return False
        alert_id = str(alert_id)
        with self._lock:
            if alert_id in self._seen_alert_ids:
                self.total_duplicates_dropped += 1
                return True
            self._seen_alert_ids[alert_id] = time.time()
            while len(self._seen_alert_ids) > 5000:
                self._seen_alert_ids.popitem(last=False)
        return False

    def process_wazuh_alert(self, raw_payload: dict) -> dict:
        """Xử lý Tầng 1 thời gian thực và đẩy phân tích LLM về Tầng 2 bất đồng bộ."""
        if self._is_duplicate_alert(raw_payload):
            print(f"♻️ [DUPLICATE] Bỏ qua alert Wazuh trùng lặp (id={raw_payload.get('id')}).")
            return {"status": "skipped", "reason": "duplicate wazuh alert id"}

        alert = normalize_wazuh_alert(raw_payload)
        self.append_alert_to_history(alert, raw_payload)

        src_ip = alert.get("src_ip")
        rule_desc = alert.get("wazuh", {}).get("description", alert.get("summary"))
        rule_id = str(alert.get("wazuh", {}).get("rule_id", "N/A"))
        rule_level = int(alert.get("wazuh", {}).get("level", 7))
        sev = alert.get("severity_hint", "medium").upper()

        print("\n" + "=" * 75)
        print(f"📥 [WAZUH ALERT TẦNG 1] Rule: {rule_id} | Cấp độ: {rule_level} ({sev})")
        print(f"   Mô tả: {rule_desc}")
        print(f"   IP Nguồn: {src_ip or 'N/A'} | Target User: {alert.get('user')}")
        print(f"   Thời gian: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 75)

        # 0. Chống vòng lặp nội bộ của chính agent_soc khi chạy wrapper kiểm tra sudo/UFW
        acting_user = (
            alert.get("src_user")
            or alert.get("user")
            or alert.get("wazuh", {}).get("srcuser")
            or alert.get("details", {}).get("srcuser")
            or ""
        )
        full_log_text = alert.get("wazuh", {}).get("full_log", "")
        if acting_user == "agent_soc" and (rule_id in ("5401", "5402", "5404", "5405", "550") or "soc-block-ip" in full_log_text or "/usr/sbin/ufw" in full_log_text):
            print(f"🔄 [SOAR INTERNAL TELEMETRY] Bỏ qua sự kiện nội bộ từ 'agent_soc' (Rule {rule_id}) để chống vòng lặp.")
            return {"status": "skipped", "reason": "agent_soc internal telemetry loop prevention"}

        # 1. Thử Fast-Path Triage xác định (<1ms) cho lệnh bảo trì / publickey chuẩn
        fast_conclusion = fast_path_triage(alert)
        if fast_conclusion and rule_id != "5715":
            print(f"⚡ [FAST-PATH TRIAGE] Nhận diện hành vi bảo trì hợp lệ trong <1ms (Bỏ qua LLM):")
            print(f"   Verdict: {fast_conclusion['verdict']} | Tóm tắt: {fast_conclusion['summary']}")
            self.total_alerts_received += 1
            run = {
                "model": "Fast-Path Deterministic Filter (Tier 1.5)",
                "elapsed_sec": 0.001,
                "tool_calls": 0,
                "conclusion": fast_conclusion
            }
            record_audit_log(
                action="fast_path_triage",
                target=src_ip or alert.get("user") or "system",
                operator="Fast-Path Deterministic Filter (Tier 1.5)",
                policy_decision=PolicyDecision(True, "fast_path", src_ip or "system", "Fast-path: Hành vi bảo trì/quản trị hợp lệ khớp chữ ký an toàn"),
                execution_result={"status": "bypassed_llm", "verdict": fast_conclusion["verdict"], "rule_id": rule_id},
                verification_result={"fast_path": True}
            )
            self._save_state()
            return {"status": "success", "alert": alert, "investigation": run, "response": {"action": "none", "status": "fast_path_benign"}}

        # 2. Đưa qua Bộ Tương Quan Chuỗi Tấn Công & Bảo Vệ Chống Chặn Nhầm (<1ms)
        corr = self.correlator.evaluate_event(alert, raw_payload)
        corr_ip = corr.correlated_ip or src_ip
        if corr_ip and not alert.get("src_ip"):
            alert["src_ip"] = corr_ip

        # Đính kèm bằng chứng tương quan để Tầng 2 (LLM) nắm toàn bộ kill-chain
        alert["correlation"] = corr.to_dict()

        # Kiểm tra đã bị chặn trước đó: chỉ bỏ qua Brute Force đơn thuần lặp lại, KHÔNG bỏ qua leo thang đa bước!
        active_blocks = load_active_blocks()
        is_already_blocked = bool(corr_ip and corr_ip in active_blocks)
        if is_already_blocked and corr.route != "MULTISTEP_CONTAINMENT":
            print(f"  [ALREADY BLOCKED] IP {corr_ip} hiện đang bị cách ly trên UFW. Bỏ qua điều tra lặp lại.")
            return {"status": "skipped", "reason": f"IP {corr_ip} already blocked"}

        is_escalation = corr.route in ("FAST_BLOCK", "MULTISTEP_CONTAINMENT") or rule_level >= 10
        if corr_ip and self.is_in_cooldown(corr_ip) and not is_escalation:
            if corr.route in ("TELEMETRY_ONLY", "FAST_BENIGN"):
                pass
            else:
                print(f"  [COOLDOWN] Bỏ qua điều tra IP {corr_ip} (đang trong thời gian làm nguội).")
                return {"status": "skipped", "reason": f"IP {corr_ip} in cooldown"}

        self.total_alerts_received += 1

        # 3. Xử lý các nhánh định tuyến của Tầng 1
        if corr.route in ("TELEMETRY_ONLY", "FAST_BENIGN"):
            if corr.is_false_positive_protected:
                self.total_false_positives_prevented += 1
            print(f"📊 [{corr.route}] {corr.reason}")
            self._save_state()
            return {
                "status": "telemetry_logged" if corr.route == "TELEMETRY_ONLY" else "benign_fast",
                "reason": corr.reason,
                "correlation": corr.to_dict(),
                "response": {"action": "none", "status": "none"},
            }

        if corr_ip and corr.route == "DEFER_TO_LLM":
            self.ip_cooldown[corr_ip] = time.time()

        response_info = {"action": "none", "status": "none"}
        if corr.route in ("FAST_BLOCK", "MULTISTEP_CONTAINMENT"):
            if corr.route == "MULTISTEP_CONTAINMENT":
                self.total_multistep_detected += 1
                print(f"🚨 [KILL-CHAIN STAGE {corr.kill_chain_stage}] {corr.reason}")
            if not is_already_blocked or corr.route == "MULTISTEP_CONTAINMENT":
                response_info = self._execute_containment(corr_ip, alert, corr)
                if response_info.get("status") in ("blocked", "pending_approval", "rejected"):
                    self._dispatch_telegram(alert, None, response_info, stage="tier1")
        elif corr.route == "DEFER_TO_LLM":
            if corr.is_false_positive_protected:
                self.total_false_positives_prevented += 1
            print(f"🛡️ [{corr.route}] {corr.reason}")

        # 4. Đẩy việc suy luận Local LLM chậm (15-20s) sang Tầng 2 Bất Đồng Bộ (Non-Real-Time)!
        ai_mode = "post_containment" if corr.route in ("FAST_BLOCK", "MULTISTEP_CONTAINMENT") else "gray_zone_review"
        fast_summary_run = {
            "model": "Deterministic Correlator Tầng 1 (LLM đang phân tích nền Tầng 2)",
            "elapsed_sec": 0.005,
            "conclusion": {
                "verdict": corr.verdict_hint,
                "severity": corr.severity,
                "confidence": corr.confidence,
                "summary": corr.reason,
                "evidence": corr.timeline_summary,
                "recommended_actions": corr.recommended_actions,
            }
        }

        ai_job = {
            "mode": ai_mode,
            "alert": alert,
            "correlation": corr.to_dict(),
            "response_info": response_info,
        }
        with self._lock:
            self._ai_job_seq += 1
            ai_job["seq"] = self._ai_job_seq
            if corr_ip:
                self._latest_ai_seq_by_ip[corr_ip] = self._ai_job_seq

        if self.async_ai and self.running:
            try:
                self.ai_queue.put_nowait(ai_job)
                print(f"📤 [ĐẨY SANG TẦNG 2 (NON-REAL-TIME)] Tác vụ LLM ({ai_mode}) đã xếp hàng nền — Tầng 1 hoàn tất tức thì!")
            except queue.Full:
                print("⚠️ [AI QUEUE FULL] Hàng đợi AI Tầng 2 đầy, bỏ qua báo cáo LLM cho sự kiện này.")
        else:
            # Chế độ đồng bộ khi chạy script test đơn lẻ không khởi động background thread
            self._execute_ai_job(ai_job)

        print("-" * 75 + "\n")
        self._save_state()

        return {
            "status": "success",
            "alert": alert,
            "correlation": corr.to_dict(),
            "investigation": fast_summary_run,
            "response": response_info,
        }

    def process_nids_alert(self, raw_payload: dict) -> dict:
        """Xử lý cảnh báo tầng mạng NIDS (XGBoost E2 + Exact TreeSHAP) qua bộ tương quan xuyên tầng."""
        if self._is_duplicate_alert(raw_payload):
            return {"status": "skipped", "reason": "duplicate nids alert id"}

        alert = normalize_nids_alert(raw_payload)
        self.append_nids_alert_to_history(alert, raw_payload)
        self.total_nids_alerts_received += 1

        src_ip = alert.get("src_ip")
        nids_ctx = alert.get("nids", {})
        print("\n" + "=" * 75)
        print(f"🌐 [NIDS XGBoost+SHAP TẦNG 0] {nids_ctx.get('predicted_label')} | Conf: {float(nids_ctx.get('confidence', 0)):.2%} | Burst: {nids_ctx.get('burst_flow_count', 1)}")
        print(f"   IP Nguồn: {src_ip} -> {nids_ctx.get('dst_ip')}:{nids_ctx.get('dst_port')} ({nids_ctx.get('proto')})")
        print(f"   SHAP: {nids_ctx.get('shap_explanation', {}).get('summary_vi', '')}")
        print("=" * 75)

        corr = self.correlator.evaluate_event(alert, raw_payload)
        corr_ip = corr.correlated_ip or src_ip
        alert["correlation"] = corr.to_dict()

        active_blocks = load_active_blocks()
        is_already_blocked = bool(corr_ip and corr_ip in active_blocks)
        if is_already_blocked and corr.route != "MULTISTEP_CONTAINMENT":
            print(f"  [ALREADY BLOCKED] IP {corr_ip} hiện đang bị cách ly trên UFW. Ghi nhận NIDS nhưng không chặn lặp.")
            self._save_state()
            return {"status": "skipped", "reason": f"IP {corr_ip} already blocked", "alert": alert, "correlation": corr.to_dict(), "response": {"action": "none", "status": "already_blocked"}}

        self.total_alerts_received += 1

        if corr.route in ("TELEMETRY_ONLY", "FAST_BENIGN"):
            print(f"📊 [{corr.route}] {corr.reason}")
            self._save_state()
            return {
                "status": "telemetry_logged" if corr.route == "TELEMETRY_ONLY" else "benign_fast",
                "reason": corr.reason,
                "alert": alert,
                "correlation": corr.to_dict(),
                "response": {"action": "none", "status": "none"},
            }

        response_info = {"action": "none", "status": "none"}
        if corr.route in ("FAST_BLOCK", "MULTISTEP_CONTAINMENT"):
            if corr.route == "MULTISTEP_CONTAINMENT":
                self.total_multistep_detected += 1
            response_info = self._execute_containment(
                corr_ip, alert, corr, source_label="Cross-Layer NIDS+SIEM Correlator (Tầng 0/1)"
            )
            if response_info.get("status") in ("blocked", "pending_approval", "rejected"):
                self._dispatch_telegram(alert, None, response_info, stage="tier1")

        ai_mode = "post_containment" if corr.route in ("FAST_BLOCK", "MULTISTEP_CONTAINMENT") else "gray_zone_review"
        ai_job = {
            "mode": ai_mode,
            "alert": alert,
            "correlation": corr.to_dict(),
            "response_info": response_info,
        }
        with self._lock:
            self._ai_job_seq += 1
            ai_job["seq"] = self._ai_job_seq
            if corr_ip:
                self._latest_ai_seq_by_ip[corr_ip] = self._ai_job_seq

        if self.async_ai and self.running:
            try:
                self.ai_queue.put_nowait(ai_job)
            except queue.Full:
                print("⚠️ [AI QUEUE FULL] Hàng đợi AI Tầng 2 đầy, bỏ qua báo cáo LLM cho sự kiện NIDS này.")
        else:
            self._execute_ai_job(ai_job)

        self._save_state()
        return {
            "status": "success",
            "alert": alert,
            "correlation": corr.to_dict(),
            "response": response_info,
        }


# Global Manager Instance
_manager_instance: Optional[WazuhWebhookManager] = None


def get_wazuh_manager(auto_block: bool = True, test_mode: bool = False) -> WazuhWebhookManager:
    global _manager_instance
    if _manager_instance is None:
        _manager_instance = WazuhWebhookManager(auto_block=auto_block, test_mode=test_mode)
    return _manager_instance


class WazuhWebhookHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler tiếp nhận và thẩm định các request từ Wazuh Integration."""

    timeout = 10

    def log_message(self, format, *args):
        # Ẩn bớt log mặc định để console gọn gàng
        pass

    def _get_manager(self) -> WazuhWebhookManager:
        mgr = getattr(self.server, "manager", None)
        return mgr if mgr is not None else get_wazuh_manager()

    def _send_json_response(self, code: int, data: dict):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        """Xác thực Token bắt buộc (Fail-Closed + constant-time compare_digest)."""
        server_token = getattr(self.server, "auth_token", None)
        if server_token is not None:
            expected_token = str(server_token).strip()
        else:
            expected_token = os.getenv("WEBHOOK_AUTH_TOKEN", DEFAULT_AUTH_TOKEN).strip()
        if not expected_token:
            return False

        # 1. Kiểm tra header X-SOC-Token
        token = self.headers.get("X-SOC-Token")
        if token and hmac.compare_digest(token.strip().encode("utf-8"), expected_token.encode("utf-8")):
            return True

        # 2. Kiểm tra header Authorization: Bearer <token>
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            bearer_token = auth_header[7:].strip()
            if hmac.compare_digest(bearer_token.encode("utf-8"), expected_token.encode("utf-8")):
                return True

        return False

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.end_headers()

    def do_GET(self):
        # 1. Kiểm tra dải IP nguồn của client
        client_ip = self.client_address[0]
        if not is_allowed_client_ip(client_ip):
            self._send_json_response(403, {"error": "Forbidden: Untrusted network origin", "client_ip": client_ip})
            return

        parsed_path = self.path.split("?")[0]
        if parsed_path in ("/api/v1/health", "/health", "/"):
            manager = self._get_manager()
            self._send_json_response(200, {
                "status": "healthy",
                "mode": "hybrid-event-driven (Real-Time Correlator + Non-Real-Time LLM)",
                "uptime_sec": round((datetime.now() - manager.start_time).total_seconds(), 1),
                "queue_size": manager.alert_queue.qsize(),
                "ai_queue_size": manager.ai_queue.qsize(),
                "total_alerts_handled": manager.total_alerts_received,
                "total_nids_alerts_handled": manager.total_nids_alerts_received,
                "total_blocks_executed": manager.total_blocks_executed,
                "total_false_positives_prevented": manager.total_false_positives_prevented,
                "total_multistep_detected": manager.total_multistep_detected,
                "auto_block_enabled": manager.auto_block
            })
        elif parsed_path == "/api/v1/alerts":
            if not self._check_auth():
                self._send_json_response(401, {"error": "Unauthorized: Invalid or missing X-SOC-Token / Bearer token"})
                return
            alerts = []
            alerts_file = self._get_manager()._runs_dir() / "wazuh_alerts.jsonl"
            if alerts_file.exists():
                try:
                    with open(alerts_file, "r", encoding="utf-8") as f:
                        lines = f.readlines()
                        for line in lines[-20:]:
                            if line.strip():
                                alerts.append(json.loads(line))
                except Exception:
                    pass
            self._send_json_response(200, {"count": len(alerts), "alerts": list(reversed(alerts))})
        else:
            self._send_json_response(404, {"error": "Not Found", "endpoint": self.path})

    def do_POST(self):
        # 1. Kiểm tra dải IP nguồn của client
        client_ip = self.client_address[0]
        if not is_allowed_client_ip(client_ip):
            self._send_json_response(403, {"error": "Forbidden: Client IP not in allowed host-only subnet", "client_ip": client_ip})
            return

        parsed_path = self.path.split("?")[0]
        if parsed_path not in ("/api/v1/wazuh-alert", "/api/v1/nids-alert", "/api/v1/simulate", "/webhook"):
            self._send_json_response(404, {"error": "Unknown endpoint", "path": self.path})
            return

        # 2. Xác thực Token
        if not self._check_auth():
            self._send_json_response(401, {"error": "Unauthorized: Invalid or missing X-SOC-Token / Bearer token"})
            return

        # 3. Kiểm tra kích thước payload (chống DoS / tràn bộ nhớ)
        try:
            content_len = int(self.headers.get("Content-Length", 0))
        except (ValueError, TypeError):
            self._send_json_response(400, {"error": "Bad Request: Invalid Content-Length"})
            return
        if content_len <= 0:
            self._send_json_response(400, {"error": "Bad Request: Empty body"})
            return
        if content_len > MAX_PAYLOAD_BYTES:
            self._send_json_response(413, {"error": f"Payload Too Large: Exceeds {MAX_PAYLOAD_BYTES} bytes"})
            return

        raw_body = self.rfile.read(content_len).decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw_body)
        except Exception as ex:
            self._send_json_response(400, {"error": f"Invalid JSON payload: {ex}"})
            return

        # 4. Kiểm định Schema theo nguồn cảnh báo (Wazuh SIEM hoặc NIDS+TreeSHAP)
        is_nids_route = parsed_path == "/api/v1/nids-alert"
        if is_nids_route:
            valid, schema_msg = validate_nids_payload_schema(payload)
        else:
            valid, schema_msg = validate_wazuh_payload_schema(payload)
        if not valid:
            self._send_json_response(422, {"error": f"Unprocessable Entity (Schema Validation Failed): {schema_msg}"})
            return

        # 5. Đưa vào Hàng đợi FIFO và phản hồi HTTP 200 NGAY LẬP TỨC (<5ms)
        manager = self._get_manager()
        ok, msg, qsize = manager.enqueue_alert(payload, source="nids" if is_nids_route else "wazuh")

        if ok:
            self._send_json_response(200, {
                "status": "accepted",
                "message": msg,
                "queue_position": qsize,
                "timestamp": datetime.now().isoformat()
            })
        else:
            self._send_json_response(503, {
                "status": "rejected",
                "error": msg,
                "queue_size": qsize
            })


class WazuhWebhookServer:
    """Server đóng gói ThreadingHTTPServer (hỗ trợ HTTPS TLS), Worker Thread hàng đợi và TTL Scheduler."""

    def __init__(
        self,
        host: str = DEFAULT_WEBHOOK_HOST,
        port: int = DEFAULT_WEBHOOK_PORT,
        auto_block: bool = True,
        test_mode: bool = False,
        auth_token: Optional[str] = None,
        tls_cert: Optional[str] = None,
        tls_key: Optional[str] = None,
        use_tls: Optional[bool] = None,
        reset_state: bool = False,
    ):
        global _manager_instance
        self.host = host
        self.port = port
        self.auth_token = auth_token
        self.manager = WazuhWebhookManager(auto_block=auto_block, test_mode=test_mode, reset_state=reset_state)
        _manager_instance = self.manager
        self.httpd: Optional[ThreadingHTTPServer] = None
        self._stop_event = threading.Event()
        self._ttl_thread: Optional[threading.Thread] = None
        self._server_thread: Optional[threading.Thread] = None
        self._telegram_poller: Optional[TelegramHITLPoller] = None

        if tls_cert and tls_key:
            self.tls_enabled = True
            self.tls_cert = tls_cert
            self.tls_key = tls_key
        else:
            if use_tls is None:
                self.tls_enabled = (not test_mode) and (os.getenv("WEBHOOK_TLS_ENABLED", "").lower() in ("true", "1", "yes"))
            else:
                self.tls_enabled = bool(use_tls)
            self.tls_cert = tls_cert or os.getenv("WEBHOOK_TLS_CERT", "certs/webhook_cert.pem")
            self.tls_key = tls_key or os.getenv("WEBHOOK_TLS_KEY", "certs/webhook_key.pem")

    def _ttl_loop(self):
        """Vòng lặp ngầm kiểm tra và giải phóng IP hết hạn TTL 15 phút."""
        while not self._stop_event.is_set():
            try:
                self.manager.check_and_expire_active_blocks()
            except Exception as ex:
                print(f"[!] Lỗi trong TTL loop: {ex}")
            self._stop_event.wait(30)

    def start(self, blocking: bool = True):
        self.manager.running = True
        self.manager._save_state()

        # Khởi động Worker xử lý hàng đợi
        self.manager.start_worker()

        self.httpd = ThreadingHTTPServer((self.host, self.port), WazuhWebhookHandler)
        self.httpd.daemon_threads = True
        self.httpd.manager = self.manager
        self.httpd.auth_token = self.auth_token

        if self.tls_enabled:
            cert_path = Path(self.tls_cert)
            key_path = Path(self.tls_key)
            if not cert_path.exists() or not key_path.exists():
                raise FileNotFoundError(
                    f"WEBHOOK_TLS_ENABLED bật nhưng không tìm thấy cert/key: '{cert_path}', '{key_path}'. "
                    "Hãy chạy 'python scripts/generate_webhook_tls.py' trước."
                )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)

        self._stop_event.clear()

        # Khởi chạy thread kiểm tra TTL
        self._ttl_thread = threading.Thread(target=self._ttl_loop, daemon=True)
        self._ttl_thread.start()

        # Khởi chạy luồng Telegram HITL Long-Polling duy nhất (tránh HTTP 409 conflict)
        tg_status = "TẮT"
        if not self.manager.test_mode:
            tg_cfg = get_telegram_config()
            if tg_cfg.get("enabled") and tg_cfg.get("bot_token") and tg_cfg.get("allowed_chat_ids"):
                self._telegram_poller = TelegramHITLPoller(test_mode=False)
                if self._telegram_poller.start():
                    tg_status = "BẬT (Cảnh báo tức thì + Duyệt gỡ/chặn qua Inline Buttons)"
            elif tg_cfg.get("enabled"):
                tg_status = "THIẾU TOKEN / CHAT_ID trong .env"

        scheme = "https" if self.tls_enabled else "http"
        effective_tok = (self.auth_token if self.auth_token is not None else os.getenv("WEBHOOK_AUTH_TOKEN", "")).strip()
        print(f"\n{'='*75}")
        print(f"🛡️  AI SOC WAZUH WEBHOOK RECEIVER ĐANG HOẠT ĐỘNG (EVENT-DRIVEN)")
        print(f"   Địa chỉ lắng nghe: {scheme}://{self.host}:{self.port}")
        print(f"   Endpoint tiếp nhận: POST {scheme}://{self.host}:{self.port}/api/v1/wazuh-alert")
        print(f"   Endpoint NIDS+SHAP: POST {scheme}://{self.host}:{self.port}/api/v1/nids-alert")
        print(f"   Kiểm tra sức khỏe:   GET  {scheme}://{self.host}:{self.port}/api/v1/health")
        print(f"   Kênh truyền tải:     {'HTTPS TLSv1.2+ (Cert Verified)' if self.tls_enabled else 'HTTP (Khuyến nghị bật --tls / WEBHOOK_TLS_ENABLED=true)'}")
        print(f"   Bảo mật Webhook:     {'Token Fail-Closed (X-SOC-Token / Bearer)' if effective_tok else '⚠️ CHƯA CÓ TOKEN — mọi POST/alerts đều bị 401!'}")
        print(f"   Hàng đợi xử lý:      ThreadingHTTPServer + FIFO Queue (<5ms HTTP ack)")
        print(f"   Chế độ Auto-Block:   {'BẬT (Tự động cách ly qua UFW)' if self.manager.auto_block else 'TẮT (Chờ duyệt thủ công)'}")
        print(f"   Telegram HITL Bot:   {tg_status}")
        print(f"{'='*75}\n")

        if blocking:
            try:
                self.httpd.serve_forever()
            except KeyboardInterrupt:
                self.stop()
        else:
            self._server_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
            self._server_thread.start()

    def stop(self):
        print("\n[*] Đang dừng Wazuh Webhook Server...")
        self._stop_event.set()
        if self._telegram_poller is not None:
            self._telegram_poller.stop()
        self.manager.running = False
        if self.manager._worker_thread and self.manager._worker_thread.is_alive():
            self.manager._worker_thread.join(timeout=2.0)
        if self.manager._ai_worker_thread and self.manager._ai_worker_thread.is_alive():
            self.manager._ai_worker_thread.join(timeout=2.0)
        self.manager._save_state()
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
        print("✅ Wazuh Webhook Server đã dừng an toàn.")


def start_wazuh_listener(
    host: str = DEFAULT_WEBHOOK_HOST,
    port: int = DEFAULT_WEBHOOK_PORT,
    auto_block: bool = True,
    test_mode: bool = False,
    blocking: bool = True,
    use_tls: Optional[bool] = None,
    reset_state: bool = False,
) -> WazuhWebhookServer:
    server = WazuhWebhookServer(
        host=host,
        port=port,
        auto_block=auto_block,
        test_mode=test_mode,
        use_tls=use_tls,
        reset_state=reset_state,
    )
    server.start(blocking=blocking)
    return server


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Khởi chạy Wazuh Webhook Receiver bảo mật cho AI SOC Agent.")
    parser.add_argument("--host", default=DEFAULT_WEBHOOK_HOST, help=f"Địa chỉ host lắng nghe (mặc định {DEFAULT_WEBHOOK_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_WEBHOOK_PORT, help="Cổng lắng nghe (mặc định 5000)")
    parser.add_argument("--no-block", action="store_true", help="Tắt tự động block IP")
    parser.add_argument("--test-mode", action="store_true", help="Chế độ kiểm thử (không gọi UFW thật)")
    parser.add_argument("--reset-state", action="store_true", help="Xóa trạng thái tương quan Kill-Chain cũ trước khi chạy")
    tls_group = parser.add_mutually_exclusive_group()
    tls_group.add_argument("--tls", dest="use_tls", action="store_true", default=None, help="Bật HTTPS TLS cho Webhook Server")
    tls_group.add_argument("--no-tls", dest="use_tls", action="store_false", help="Tắt HTTPS TLS (dùng HTTP)")
    args = parser.parse_args()

    start_wazuh_listener(
        host=args.host,
        port=args.port,
        auto_block=not args.no_block,
        test_mode=args.test_mode,
        blocking=True,
        use_tls=args.use_tls,
        reset_state=args.reset_state,
    )
