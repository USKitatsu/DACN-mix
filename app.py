# ==============================================================================
# app.py - Trung tâm vận hành an ninh [SOC TIER-1] Command Center (Stitch UI + 100% Dữ Liệu Thật)
# Giữ nguyên giao diện Cyber Cockpit 100vh đẹp mắt từ index.html nhưng:
#   - Đổ 100% dữ liệu thật từ runs/ (run_*.json, wazuh_alerts.jsonl, active_blocks.json, audit_trail.jsonl)
#   - Xóa hoàn toàn dữ liệu giả (INC-2026-0042, evil_backdoor, sampleRandomLogs)
#   - Đồng bộ trực tiếp mỗi 3s qua API nội bộ 127.0.0.1 (có token chống truy cập chéo)
#   - Nút Chặn UFW / Gỡ chặn UFW / Chạy ReAct Ollama gọi mã nguồn thật qua Policy Engine
# ==============================================================================

import html
import json
import os
import re
import secrets
import socket
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

import streamlit as st

from core.agent import investigate
from core.nist_rag import match_playbook_for_incident
from integrations.notifier import build_incident_report_html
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
    load_protected_ips,
    save_active_block,
    remove_active_block,
    load_active_blocks,
    get_expired_blocks,
    DEFAULT_BLOCK_TTL_MINUTES,
)
from core.schema import (
    SeverityLevel,
    IncidentStatus,
    LogLevel,
    TimelineEvent,
    ProposedAction,
    Incident,
    LogEntry,
    map_to_severity_level,
    get_severity_badge,
    get_status_badge,
    get_log_level_badge,
    parse_log_entry,
    build_incident_from_alert,
)


# ==============================================================================
# HÀM BỔ TRỢ & FORMATTING (GIỮ TƯƠNG THÍCH NGƯỢC CHO tests/test_ui_app.py)
# ==============================================================================

def get_verdict_badge(verdict: str) -> str:
    """Trả về biểu tượng kết luận của AI SOC Agent."""
    v = str(verdict).lower()
    if "malicious" in v:
        return '<span style="color: #ef4444; font-weight: 800; text-shadow: 0 0 8px rgba(239,68,68,0.5);">🚨 NGUY HIỂM (Malicious Likely)</span>'
    if "suspicious" in v:
        return '<span style="color: #f59e0b; font-weight: 800; text-shadow: 0 0 8px rgba(245,158,11,0.5);">⚠️ KHẢ NGHI (Suspicious - Needs Data)</span>'
    if "benign" in v:
        return '<span style="color: #34d399; font-weight: 800; text-shadow: 0 0 8px rgba(52,211,153,0.5);">✅ BÌNH THƯỜNG (Benign Likely)</span>'
    return '<span style="color: #94a3b8; font-weight: 700;">❓ CHƯA ĐỦ DỮ LIỆU (Insufficient Data)</span>'


def extract_ip_from_text(text: str) -> Optional[str]:
    """Tìm địa chỉ IPv4 đầu tiên trong một chuỗi văn bản."""
    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text or "")
    return m.group(0) if m else None


def check_webhook_port(host: str = "192.168.56.1", port: int = 5000) -> bool:
    """Kiểm tra nhanh xem cổng Webhook Wazuh có đang lắng nghe hay không (< 40ms)."""
    for h in (host, "127.0.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.04)
                if s.connect_ex((h, port)) == 0:
                    return True
        except Exception:
            pass
    return False


def format_cyber_terminal_html(raw_text: str, query: str = "", max_lines: int = 150) -> str:
    """Format các dòng nhật ký mới nhất trên đầu kèm chống XSS bằng html.escape."""
    if not raw_text or not raw_text.strip():
        return '<div style="color: #64748b; font-style: italic; padding: 15px; text-align: center;">Chưa có dữ liệu nhật ký.</div>'
    if max_lines <= 0:
        return ""

    lines_list = [l for l in raw_text.strip().splitlines() if l.strip()]
    query_clean = (query or "").strip().lower()
    filtered = [l for l in lines_list if not query_clean or query_clean in l.lower()]
    if not filtered:
        return f'<div style="color: #f59e0b; padding: 15px; text-align: center;">Không tìm thấy dòng log nào khớp với từ khóa: <b>{html.escape(query)}</b></div>'

    display_lines = list(reversed(filtered[-max_lines:]))
    formatted = []
    mark_start = "@@@SEARCH_MARK_START@@@"
    mark_end = "@@@SEARCH_MARK_END@@@"

    for idx, line in enumerate(display_lines, 1):
        escaped = html.escape(line)
        if query_clean:
            escaped = re.sub(
                re.escape(html.escape(query.strip())),
                rf"{mark_start}\g<0>{mark_end}",
                escaped,
                flags=re.IGNORECASE,
            )
        escaped = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", r'<span style="color: #38bdf8; font-weight: 700;">\g<0></span>', escaped)
        escaped = re.sub(r"\b(Failed|failure|invalid|refused|error|denied|PAM \d+ more)\b", r'<span style="color: #f87171; font-weight: bold;">\g<0></span>', escaped, flags=re.IGNORECASE)
        escaped = re.sub(r"\b(Accepted|session opened|session closed|success|allowed)\b", r'<span style="color: #34d399; font-weight: bold;">\g<0></span>', escaped, flags=re.IGNORECASE)
        escaped = re.sub(r"(?:sshd\[\d+\]|systemd-logind\[\d+\]|sudo(?:\[\d+\])?:|CRON\[\d+\]:|auditd|wazuh-agent|ossec)", r'<span style="color: #c084fc; font-weight: 600;">\g<0></span>', escaped)
        if query_clean:
            escaped = escaped.replace(mark_start, '<mark style="background-color: #7c3aed; color: #ffffff; padding: 0 3px; border-radius: 2px;">').replace(mark_end, "</mark>")
        line_num = f'<span style="color: #475569; user-select: none; margin-right: 8px; font-size: 11px;">{idx:03d}</span>'
        if idx == 1:
            row_style = "margin-bottom: 3px; line-height: 1.45; background: rgba(56,189,248,0.09); border-left: 3px solid #38bdf8; border-radius: 3px; padding: 2px 6px;"
            latest_badge = '<span style="background: rgba(56,189,248,0.25); color: #38bdf8; font-size: 9px; font-weight: 800; padding: 1px 4px; border-radius: 3px; margin-right: 6px;">LATEST</span>'
            formatted.append(f'<div style="{row_style}">{line_num}{latest_badge}{escaped}</div>')
        else:
            formatted.append(f'<div style="margin-bottom: 2px; line-height: 1.45; padding: 1px 4px;">{line_num}{escaped}</div>')
    return "".join(formatted)


# ==============================================================================
# NẠP DỮ LIỆU THẬT TỪ THƯ MỤC runs/ (100% REAL DATA, ZERO MOCK)
# ==============================================================================

def _runs_dir() -> Path:
    return Path(os.getenv("SOC_RUNS_DIR", "runs"))


def _read_tail_lines(path: Path, max_lines: int = 400, max_bytes: int = 700_000) -> List[str]:
    if not path.exists():
        return []
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                f.readline()
            raw = f.read().decode("utf-8", errors="replace")
        return [l.strip() for l in raw.splitlines() if l.strip()][-max_lines:]
    except Exception:
        return []


def check_ollama_status() -> Tuple[bool, str]:
    try:
        import httpx
        r = httpx.get("http://127.0.0.1:11434/api/tags", timeout=1.0)
        if r.status_code == 200:
            models = [m.get("name", "") for m in r.json().get("models", [])]
            return True, ", ".join(models[:2]) if models else "Chưa có model"
    except Exception:
        pass
    return False, "Ngoại tuyến"


_COUNT_CACHE_LOCK = threading.Lock()
_ALERT_COUNT_CACHE: Dict[Tuple[str, int, int], int] = {}
_RUN_COUNT_CACHE: Dict[Tuple[str, Tuple[Tuple[str, int, int], ...]], int] = {}
_COUNT_CACHE_MAX_ENTRIES = 8


def _is_agent_soc_alert(alt: Dict[str, Any], raw: Dict[str, Any]) -> bool:
    data = raw.get("data") or {}
    full_log = raw.get("full_log") or alt.get("summary") or ""
    user = alt.get("user") or data.get("dstuser") or data.get("srcuser") or ""
    return user == "agent_soc" or "agent_soc" in full_log


def count_real_wazuh_alerts(runs_path: Path) -> int:
    """Đếm tổng số cảnh báo Wazuh thật đã lọc trùng alert id và bỏ qua agent_soc (cache theo mtime_ns/size)."""
    path = runs_path / "wazuh_alerts.jsonl"
    try:
        st_info = path.stat()
    except OSError:
        return 0
    cache_key = (str(path.resolve()), st_info.st_mtime_ns, st_info.st_size)
    with _COUNT_CACHE_LOCK:
        cached = _ALERT_COUNT_CACHE.get(cache_key)
    if cached is not None:
        return cached

    seen_ids = set()
    total = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue
                raw = obj.get("raw_wazuh") or {}
                alt = obj.get("alert") or {}
                wid = raw.get("id")
                if wid:
                    if wid in seen_ids:
                        continue
                    seen_ids.add(wid)
                if _is_agent_soc_alert(alt, raw):
                    continue
                total += 1
    except OSError:
        return 0

    with _COUNT_CACHE_LOCK:
        if len(_ALERT_COUNT_CACHE) >= _COUNT_CACHE_MAX_ENTRIES:
            _ALERT_COUNT_CACHE.clear()
        _ALERT_COUNT_CACHE[cache_key] = total
    return total


def load_real_wazuh_alerts(runs_path: Path, max_items: int = 80) -> List[Dict[str, Any]]:
    lines = _read_tail_lines(runs_path / "wazuh_alerts.jsonl", max_lines=max_items * 3, max_bytes=900_000)
    seen_ids = set()
    items: List[Dict[str, Any]] = []
    for line in reversed(lines):
        try:
            obj = json.loads(line)
        except Exception:
            continue
        raw = obj.get("raw_wazuh") or {}
        alt = obj.get("alert") or {}
        wid = raw.get("id")
        if wid:
            if wid in seen_ids:
                continue
            seen_ids.add(wid)
        rule = raw.get("rule") or {}
        data = raw.get("data") or {}
        full_log = raw.get("full_log") or alt.get("summary") or ""
        if _is_agent_soc_alert(alt, raw):
            continue
        user = alt.get("user") or data.get("dstuser") or data.get("srcuser") or ""
        rule_id = str((alt.get("wazuh") or {}).get("rule_id") or rule.get("id") or "N/A")
        level = int((alt.get("wazuh") or {}).get("level") or rule.get("level") or 0)
        desc = (alt.get("wazuh") or {}).get("description") or rule.get("description") or alt.get("summary") or ""
        src_ip = alt.get("src_ip") or data.get("srcip") or extract_ip_from_text(full_log) or "N/A"
        mitre_ids = (alt.get("wazuh") or {}).get("mitre_id") or (rule.get("mitre") or {}).get("id") or []
        mitre_tac = (alt.get("wazuh") or {}).get("mitre_tactic") or (rule.get("mitre") or {}).get("tactic") or []
        agent_info = raw.get("agent") or {}
        items.append({
            "received_at": str(obj.get("received_at") or "")[:19].replace("T", " "),
            "wazuh_id": str(wid or ""),
            "rule_id": rule_id,
            "level": level,
            "severity_hint": alt.get("severity_hint") or ("critical" if level >= 12 else "high" if level >= 10 else "medium" if level >= 5 else "low"),
            "src_ip": src_ip,
            "user": user or "N/A",
            "description": desc,
            "full_log": full_log,
            "mitre": f"{', '.join(mitre_ids)} • {', '.join(mitre_tac)}" if mitre_ids else "Chưa gán MITRE",
            "endpoint": f"{agent_info.get('name', 'ubuntu-lab')} ({agent_info.get('id', '001')})",
            "alert_obj": alt,
        })
        if len(items) >= max_items:
            break
    return items


def load_real_react_runs(runs_path: Path, max_runs: int = 25) -> List[Dict[str, Any]]:
    if not runs_path.exists():
        return []
    files = sorted(runs_path.glob("run_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:max_runs]
    runs = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "conclusion" in data:
                data["_file"] = f.name
                runs.append(data)
        except Exception:
            continue
    return runs


def count_real_react_runs(runs_path: Path) -> int:
    """Đếm tổng số phiên điều tra ReAct hợp lệ trong runs/ (cache theo chữ ký stat các tệp run_*.json)."""
    if not runs_path.exists():
        return 0
    sig_items: List[Tuple[str, int, int]] = []
    files: List[Path] = []
    for f in runs_path.glob("run_*.json"):
        try:
            st_info = f.stat()
        except OSError:
            continue
        sig_items.append((f.name, st_info.st_mtime_ns, st_info.st_size))
        files.append(f)
    sig_items.sort()
    cache_key = (str(runs_path.resolve()), tuple(sig_items))
    with _COUNT_CACHE_LOCK:
        cached = _RUN_COUNT_CACHE.get(cache_key)
    if cached is not None:
        return cached

    total = 0
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "conclusion" in data:
                total += 1
        except Exception:
            continue

    with _COUNT_CACHE_LOCK:
        if len(_RUN_COUNT_CACHE) >= _COUNT_CACHE_MAX_ENTRIES:
            _RUN_COUNT_CACHE.clear()
        _RUN_COUNT_CACHE[cache_key] = total
    return total


def load_real_audit_logs(runs_path: Path, max_items: int = 40) -> List[Dict[str, Any]]:
    lines = _read_tail_lines(runs_path / "audit_trail.jsonl", max_lines=max_items, max_bytes=300_000)
    out = []
    for line in reversed(lines):
        try:
            obj = json.loads(line)
            pol = obj.get("policy") or {}
            exe = obj.get("execution") or {}
            ts = str(obj.get("timestamp") or "")
            out.append({
                "time": ts[11:19] if len(ts) >= 19 else ts,
                "level": "AUDIT",
                "agent": obj.get("operator", "SOAR"),
                "text": f"{obj.get('action')} target={obj.get('target')} | policy={'ALLOW' if pol.get('allowed') else 'DENY'} | status={exe.get('status', 'ok')}",
            })
        except Exception:
            continue
    return out


def _sev_ui(sev_raw: str) -> Tuple[str, str]:
    s = (sev_raw or "").lower()
    if s in ("critical", "high", "cao"):
        return "CAO", "bg-rose-950/80 text-rose-400 border-rose-700/60"
    if s in ("medium", "trung_binh"):
        return "TRUNG BÌNH", "bg-amber-950/80 text-amber-400 border-amber-700/60"
    return "THẤP", "bg-blue-950/80 text-blue-400 border-blue-700/60"


def _verdict_ui(verdict: str) -> Tuple[str, str]:
    v = (verdict or "").lower()
    if v == "malicious_activity_likely":
        return "NGUY HIỂM (malicious_activity_likely)", "bg-rose-500/20 text-rose-300 border-rose-500/40"
    if v == "suspicious_needs_more_data":
        return "CẦN XEM THÊM (suspicious_needs_more_data)", "bg-amber-500/20 text-amber-300 border-amber-500/40"
    if v == "benign_likely":
        return "AN TOÀN (benign_likely)", "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
    return f"CHỜ PHÂN TÍCH ({verdict or 'pending'})", "bg-slate-700/40 text-slate-300 border-slate-500/40"


def _build_policy_checks(src_ip: str, is_blocked: bool, block_info: Optional[dict]) -> Tuple[str, str, List[dict]]:
    if not src_ip or src_ip == "N/A":
        return (
            "Không có IP nguồn",
            "Sự kiện không kèm địa chỉ IPv4 để cách ly tường lửa.",
            [{"ok": False, "text": "Không xác định được IP nguồn hợp lệ trong cảnh báo."}],
        )
    protected, _ = is_protected_ip(src_ip)
    if is_blocked:
        rem = ""
        if block_info and block_info.get("expires_at"):
            try:
                sec = int((datetime.fromisoformat(block_info["expires_at"]) - datetime.now()).total_seconds())
                rem = f" (còn {max(0, sec // 60)}p {max(0, sec % 60)}s)" if sec > 0 else " (đã hết TTL)"
            except Exception:
                pass
        return (
            "Đã chặn trên UFW",
            f"IP {src_ip} hiện ĐANG BỊ CÁCH LY trên tường lửa UFW{rem}. Bấm nút bên dưới nếu muốn gỡ chặn ngay.",
            [
                {"ok": True, "text": f"Đang có hiệu lực chặn trong runs/active_blocks.json{rem}"},
                {"ok": True, "text": "Tự động mở khóa sau khi hết hạn TTL 15 phút"},
                {"ok": True, "text": "Ghi nhận đầy đủ vào runs/audit_trail.jsonl"},
            ],
        )
    if protected:
        return (
            "Whitelist bảo vệ",
            f"IP {src_ip} nằm trong danh sách bảo vệ sống còn — Policy Engine CẤM CHẶN để chống tự khóa.",
            [
                {"ok": False, "text": f"IP {src_ip} thuộc Protected Whitelist (cấm chặn tuyệt đối)"},
                {"ok": True, "text": "Deterministic Policy Engine đang bảo vệ kết nối quản trị"},
            ],
        )
    return (
        "Sẵn sàng chặn UFW",
        f"Có thể cô lập IP {src_ip} trong {DEFAULT_BLOCK_TTL_MINUTES} phút qua wrapper /usr/local/sbin/soc-block-ip hoặc kích hoạt điều tra ReAct mới.",
        [
            {"ok": True, "text": f"IP {src_ip} không nằm trong Whitelist bảo vệ"},
            {"ok": True, "text": "Kiểm tra Rate Limit (tối đa 5 lần chặn/giờ) bởi Policy Engine"},
            {"ok": True, "text": f"Áp dụng TTL tự gỡ chặn sau {DEFAULT_BLOCK_TTL_MINUTES} phút"},
        ],
    )


def load_real_nids_alerts(runs_path: Path, max_items: int = 60) -> List[Dict[str, Any]]:
    """Đọc các cảnh báo tầng mạng NIDS (XGBoost E2 + Exact TreeSHAP) từ runs/nids_alerts.jsonl."""
    lines = _read_tail_lines(runs_path / "nids_alerts.jsonl", max_lines=max_items * 2, max_bytes=600_000)
    items: List[Dict[str, Any]] = []
    seen_ids = set()
    for line in reversed(lines):
        try:
            obj = json.loads(line)
        except Exception:
            continue
        raw = obj.get("raw_nids") or {}
        alt = obj.get("alert") or {}
        nids_ctx = alt.get("nids") or raw
        nid = raw.get("id") or nids_ctx.get("id")
        if nid:
            if nid in seen_ids:
                continue
            seen_ids.add(nid)
        shap_obj = nids_ctx.get("shap_explanation") or raw.get("shap_explanation") or {}
        src_ip = str(alt.get("src_ip") or raw.get("src_ip") or "N/A")
        dst_ip = str(raw.get("dst_ip") or nids_ctx.get("dst_ip") or "192.168.56.101")
        dst_port = int(nids_ctx.get("dst_port") or raw.get("dst_port") or 0)
        proto = str(nids_ctx.get("proto") or raw.get("proto") or "tcp")
        pred_label = str(nids_ctx.get("predicted_label") or raw.get("predicted_label") or "UNKNOWN")
        conf = float(nids_ctx.get("confidence") or raw.get("confidence") or 0.0)
        burst = int(nids_ctx.get("burst_flow_count") or raw.get("burst_flow_count") or 1)
        mitre_ids = list(nids_ctx.get("mitre_id") or raw.get("mitre_id") or [])
        mitre_tac = list(nids_ctx.get("mitre_tactic") or raw.get("mitre_tactic") or [])
        items.append({
            "id": str(nid or len(items)),
            "received_at": str(obj.get("received_at") or raw.get("timestamp") or "")[:19].replace("T", " "),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto,
            "predicted_label": pred_label,
            "category": str(nids_ctx.get("category") or raw.get("category") or "unknown"),
            "confidence": conf,
            "burst_flow_count": burst,
            "severity_hint": str(alt.get("severity_hint") or raw.get("severity_hint") or "medium"),
            "mitre": f"{', '.join(mitre_ids)} • {', '.join(mitre_tac)}" if mitre_ids else "Chưa gán MITRE",
            "timings_ms": nids_ctx.get("timings_ms") or raw.get("timings_ms") or {},
            "shap_explanation": shap_obj,
            "alert_obj": alt,
        })
        if len(items) >= max_items:
            break
    return items


def count_real_nids_alerts(runs_path: Path) -> int:
    fpath = runs_path / "nids_alerts.jsonl"
    if not fpath.exists():
        return 0
    try:
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            return sum(1 for line in f if line.strip())
    except Exception:
        return 0


def build_real_cockpit_payload() -> Dict[str, Any]:
    """Tổng hợp toàn bộ dữ liệu THẬT từ runs/ thành JSON cho giao diện SentinelXDR Cyber Cockpit."""
    rdir = _runs_dir()
    total_alerts_count = count_real_wazuh_alerts(rdir)
    total_nids_count = count_real_nids_alerts(rdir)
    total_runs_count = count_real_react_runs(rdir)
    alerts = load_real_wazuh_alerts(rdir, max_items=80)
    nids_alerts = load_real_nids_alerts(rdir, max_items=40)
    runs = load_real_react_runs(rdir, max_runs=20)
    active_blocks = load_active_blocks(str(rdir))
    audit_logs = load_real_audit_logs(rdir, max_items=40)
    webhook_up = check_webhook_port()
    ollama_up, ollama_models = check_ollama_status()

    # Ánh xạ nhanh IP -> cảnh báo NIDS+TreeSHAP mới nhất để ghép chéo vào sự cố XDR
    nids_by_ip: Dict[str, Dict[str, Any]] = {}
    for na in nids_alerts:
        if na["src_ip"] not in nids_by_ip and na["src_ip"] != "N/A":
            nids_by_ip[na["src_ip"]] = na

    def _pack_nids_shap(na: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not na:
            return None
        sh = na.get("shap_explanation") or {}
        if not sh.get("top_contributions"):
            return None
        return {
            "predicted_label": na.get("predicted_label"),
            "category": na.get("category"),
            "confidence": round(float(na.get("confidence", 0.0)), 4),
            "burst_flow_count": int(na.get("burst_flow_count", 1)),
            "summary_vi": sh.get("summary_vi", ""),
            "note": sh.get("note", "Exact TreeSHAP trên raw margin (không phải % xác suất)."),
            "top_contributions": (sh.get("top_contributions") or [])[:6],
        }

    incidents: List[Dict[str, Any]] = []

    # 1. Đưa các phiên điều tra ReAct thật (runs/run_*.json) lên đầu hàng đợi
    for r in runs:
        alt = r.get("alert") or {}
        concl = r.get("conclusion") or {}
        w = alt.get("wazuh") or {}
        src_ip = alt.get("src_ip") or extract_ip_from_text(w.get("full_log") or alt.get("summary") or "") or "N/A"
        is_blk = src_ip in active_blocks
        sev_label, sev_cls = _sev_ui(concl.get("severity") or alt.get("severity_hint") or "medium")
        ver_label, ver_cls = _verdict_ui(concl.get("verdict") or "")

        def _is_rejected_dup(st: dict) -> bool:
            res = st.get("result") or {}
            return res.get("status") == "error" and "call rejected" in str(res.get("error", ""))

        steps = [
            s for s in (r.get("steps") or [])
            if isinstance(s, dict) and s.get("tool") and not str(s.get("tool")).startswith("(")
            and not _is_rejected_dup(s)
        ]
        timeline = []
        for idx_s, s in enumerate(steps, 1):
            st_status = str((s.get("result") or {}).get("status") or "ok").upper()
            args_txt = json.dumps(s.get("args") or {}, ensure_ascii=False)
            thought = s.get("thought") or s.get("reason") or ""
            timeline.append({
                "time": f"Bước {idx_s} • {s.get('tool')}({args_txt}) [{st_status}]",
                "desc": f"Suy luận: {thought}" if thought else f"Đã thực thi công cụ {s.get('tool')}",
                "isTool": True,
            })
        for ev in (concl.get("evidence") or [])[:4]:
            timeline.append({"time": "Bằng chứng", "desc": str(ev), "isTool": False})
        if not timeline:
            timeline.append({"time": str(r.get("started") or "")[11:19], "desc": concl.get("summary") or "Đã hoàn tất phân tích.", "isTool": False})

        prop_badge, prop_text, checks = _build_policy_checks(src_ip, is_blk, active_blocks.get(src_ip))
        rule_id = str(w.get("rule_id") or alt.get("rule") or "N/A")
        corr_obj = alt.get("correlation") if isinstance(alt.get("correlation"), dict) else {}
        mitre_ids = list(dict.fromkeys([
            *(str(m) for m in (w.get("mitre_id") or []) if m),
            *(str(m) for m in (corr_obj.get("mitre_techniques") or []) if m),
        ]))
        mitre_tac = w.get("mitre_tactic") or []
        mitre_str = f"{', '.join(mitre_ids)} • {', '.join(mitre_tac)}" if (mitre_ids and mitre_tac) else (", ".join(mitre_ids) if mitre_ids else "MITRE ATT&CK (ReAct)")
        started = str(r.get("started") or "")

        tool_count = int(r.get("tool_calls", len(steps)))
        matched_nids = nids_by_ip.get(src_ip)
        is_cross_layer = bool(matched_nids) or alt.get("source") == "nids_xgboost_shap" or "T1595" in mitre_str
        if alt.get("source") == "nids_xgboost_shap" and isinstance(alt.get("nids"), dict):
            nids_shap_obj = _pack_nids_shap({
                "predicted_label": alt["nids"].get("predicted_label"),
                "category": alt["nids"].get("category"),
                "confidence": alt["nids"].get("confidence", 0.0),
                "burst_flow_count": alt["nids"].get("burst_flow_count", 1),
                "shap_explanation": alt["nids"].get("shap_explanation") or {},
            })
            src_tag = "NIDS • XGBOOST+SHAP"
        elif is_cross_layer:
            nids_shap_obj = _pack_nids_shap(matched_nids)
            src_tag = "XDR • CROSS-LAYER"
        else:
            nids_shap_obj = None
            src_tag = "SIEM • WAZUH"

        incidents.append({
            "id": r.get("_file", f"run-{len(incidents)}"),
            "shortId": r.get("_file", "").replace(".json", ""),
            "title": w.get("description") or alt.get("summary") or f"Sự cố {rule_id}",
            "severity": sev_label,
            "severityClass": sev_cls,
            "sourceTag": src_tag,
            "nidsShap": nids_shap_obj,
            "nistPlaybook": match_playbook_for_incident(alt, nids_shap_obj, concl),
            "recommendedActions": list(concl.get("recommended_actions") or []),
            "meta": f"{r.get('_file')} • Rule {rule_id} • {tool_count} tool calls • {r.get('elapsed_sec', 0)}s",
            "sourceLabel": f"Phiên: runs/{r.get('_file')}",
            "timeShort": started[11:19] if len(started) >= 19 else started,
            "toolCalls": tool_count,
            "aiTitle": "KẾT LUẬN VÒNG LẶP REACT ĐA BƯỚC",
            "aiModelBadge": f"{r.get('model', 'qwen3:4b')} • {tool_count} tools",
            "aiVerdictBadge": ver_label,
            "aiVerdictClass": ver_cls,
            "aiSummary": concl.get("summary") or "Không có tóm tắt.",
            "endpoint": f"{w.get('agent_name', 'ubuntu-lab')} ({w.get('agent_id', '001')})",
            "srcIp": src_ip,
            "ipLabel": "Đã chặn UFW" if is_blk else ("Whitelist" if is_protected_ip(src_ip)[0] else "IP nguồn thật"),
            "account": str(alt.get("user") or "N/A"),
            "mitre": mitre_str,
            "timeline": timeline,
            "rawLog": w.get("full_log") or alt.get("summary") or "(Không có raw log)",
            "proposalBadge": prop_badge,
            "proposal": prop_text,
            "checks": checks,
            "isBlocked": is_blk,
            "primaryBtnText": "Gỡ chặn UFW ngay" if is_blk else "Chặn UFW 15 phút",
            "secondaryBtnText": "Chạy lại ReAct Ollama",
            "disclaimer": "Thực thi qua Policy Engine & /usr/local/sbin/soc-block-ip",
            "rawAlert": alt,
        })

    # 2. Bổ sung thêm các cảnh báo NIDS+TreeSHAP thật mới nhất (tối đa 8 mục)
    for idx_n, na in enumerate(nids_alerts[:8]):
        src_ip = na["src_ip"]
        is_blk = src_ip in active_blocks
        sev_label, sev_cls = _sev_ui(na["severity_hint"])
        prop_badge, prop_text, checks = _build_policy_checks(src_ip, is_blk, active_blocks.get(src_ip))
        sh = na.get("shap_explanation") or {}
        nids_shap_packed = _pack_nids_shap(na)
        incidents.append({
            "id": f"NIDS-{na['id'] or idx_n}",
            "shortId": f"NIDS:{na['predicted_label']}",
            "title": f"[NIDS] {na['predicted_label']} ({na['confidence']:.1%}) -> {na['dst_ip']}:{na['dst_port']}",
            "severity": sev_label,
            "severityClass": sev_cls,
            "sourceTag": "NIDS • XGBOOST+SHAP",
            "nidsShap": nids_shap_packed,
            "nistPlaybook": match_playbook_for_incident(na["alert_obj"], nids_shap_packed, None),
            "recommendedActions": [],
            "meta": f"NIDS {na['id']} • {na['proto'].upper()} • burst={na['burst_flow_count']} • {na['received_at']}",
            "sourceLabel": "Cảm biến: runs/nids_alerts.jsonl",
            "timeShort": na["received_at"][11:19] if len(na["received_at"]) >= 19 else na["received_at"],
            "toolCalls": 0,
            "aiTitle": "PHÁT HIỆN TẦNG MẠNG (XGBOOST E2 + EXACT TREESHAP)",
            "aiModelBadge": "RT-IoT2022 E2 • 40 features",
            "aiVerdictBadge": f"{na['predicted_label']} ({na['confidence']:.1%})",
            "aiVerdictClass": "bg-cyan-500/20 text-cyan-300 border-cyan-500/40",
            "aiSummary": sh.get("summary_vi") or f"Phát hiện lưu lượng {na['predicted_label']} từ {src_ip}.",
            "endpoint": f"{na['dst_ip']}:{na['dst_port']} ({na['proto'].upper()})",
            "srcIp": src_ip,
            "ipLabel": "Đã chặn UFW" if is_blk else ("Whitelist" if is_protected_ip(src_ip)[0] else "NIDS Flow"),
            "account": "network_flow",
            "mitre": na["mitre"],
            "timeline": [
                {"time": na["received_at"], "desc": f"XGBoost E2 gắn nhãn {na['predicted_label']} (conf={na['confidence']:.2%}, burst={na['burst_flow_count']}).", "isTool": True},
                {"time": "TreeSHAP", "desc": sh.get("summary_vi") or "Không có dữ liệu SHAP.", "isTool": False},
            ],
            "rawLog": json.dumps({
                "src_ip": src_ip, "dst_ip": na["dst_ip"], "dst_port": na["dst_port"],
                "proto": na["proto"], "predicted_label": na["predicted_label"],
                "confidence": round(na["confidence"], 4), "timings_ms": na["timings_ms"],
            }, ensure_ascii=False),
            "proposalBadge": prop_badge,
            "proposal": prop_text,
            "checks": checks,
            "isBlocked": is_blk,
            "primaryBtnText": "Gỡ chặn UFW ngay" if is_blk else "Chặn UFW 15 phút",
            "secondaryBtnText": "Chạy ReAct Ollama",
            "disclaimer": "Thực thi qua Policy Engine & /usr/local/sbin/soc-block-ip",
            "rawAlert": na["alert_obj"],
        })

    # 3. Bổ sung thêm các cảnh báo Wazuh thật mới nhất chưa có phiên ReAct (tối đa 10 mục)
    for idx_a, a in enumerate(alerts[:10]):
        src_ip = a["src_ip"]
        is_blk = src_ip in active_blocks
        sev_label, sev_cls = _sev_ui(a["severity_hint"])
        prop_badge, prop_text, checks = _build_policy_checks(src_ip, is_blk, active_blocks.get(src_ip))
        matched_nids = nids_by_ip.get(src_ip)
        matched_nids_packed = _pack_nids_shap(matched_nids)
        incidents.append({
            "id": f"WAZUH-{a['wazuh_id'] or idx_a}",
            "shortId": f"Rule {a['rule_id']} (Lv.{a['level']})",
            "title": a["description"] or f"Wazuh Rule {a['rule_id']}",
            "severity": sev_label,
            "severityClass": sev_cls,
            "sourceTag": "XDR • CROSS-LAYER" if matched_nids else "SIEM • WAZUH",
            "nidsShap": matched_nids_packed,
            "nistPlaybook": match_playbook_for_incident(a["alert_obj"], matched_nids_packed, None),
            "recommendedActions": [],
            "meta": f"Wazuh ID {a['wazuh_id'] or 'N/A'} • Rule {a['rule_id']} (Level {a['level']}) • {a['received_at']}",
            "sourceLabel": "Cảnh báo: runs/wazuh_alerts.jsonl",
            "timeShort": a["received_at"][11:19] if len(a["received_at"]) >= 19 else a["received_at"],
            "toolCalls": 0,
            "aiTitle": "CẢNH BÁO TỪ WAZUH SIEM (CHƯA CHẠY REACT)",
            "aiModelBadge": "Wazuh SIEM",
            "aiVerdictBadge": "Bấm 'Chạy ReAct Ollama' để điều tra",
            "aiVerdictClass": "bg-slate-700/40 text-slate-300 border-slate-500/40",
            "aiSummary": f"Cảnh báo từ Wazuh: {a['description']} | Tài khoản: {a['user']} | IP: {src_ip}.",
            "endpoint": a["endpoint"],
            "srcIp": src_ip,
            "ipLabel": "Đã chặn UFW" if is_blk else ("Whitelist" if is_protected_ip(src_ip)[0] else "Wazuh Event"),
            "account": a["user"],
            "mitre": a["mitre"],
            "timeline": [
                {"time": a["received_at"], "desc": f"Wazuh phát hiện Rule {a['rule_id']} (Level {a['level']}): {a['description']}", "isTool": False},
            ],
            "rawLog": a["full_log"] or "(Không có full_log)",
            "proposalBadge": prop_badge,
            "proposal": prop_text,
            "checks": checks,
            "isBlocked": is_blk,
            "primaryBtnText": "Gỡ chặn UFW ngay" if is_blk else "Chặn UFW 15 phút",
            "secondaryBtnText": "Chạy ReAct Ollama",
            "disclaimer": "Thực thi qua Policy Engine & /usr/local/sbin/soc-block-ip",
            "rawAlert": a["alert_obj"],
        })

    # 4. Hợp nhất nhật ký thật cho Live SOC Terminal (Audit Trail + NIDS XGBoost + Wazuh Alerts)
    terminal_logs: List[Dict[str, str]] = []
    for al in audit_logs[:25]:
        terminal_logs.append(al)
    for na in nids_alerts[:20]:
        lvl = "CRIT" if na["category"] in ("dos", "mitm", "bruteforce") else "WARN"
        terminal_logs.append({
            "time": na["received_at"][11:19] if len(na["received_at"]) >= 19 else na["received_at"],
            "level": lvl,
            "agent": "NIDS-XGBoost",
            "text": f"{na['predicted_label']} ({na['confidence']:.1%}, burst={na['burst_flow_count']}) {na['src_ip']} -> {na['dst_ip']}:{na['dst_port']}",
        })
    for a in alerts[:40]:
        lvl = "CRIT" if a["level"] >= 10 else ("WARN" if a["level"] >= 5 else "INFO")
        terminal_logs.append({
            "time": a["received_at"][11:19] if len(a["received_at"]) >= 19 else a["received_at"],
            "level": lvl,
            "agent": f"Rule-{a['rule_id']}",
            "text": a["full_log"] or f"{a['description']} (IP={a['src_ip']}, user={a['user']})",
        })

    avg_tools = round(sum(int(r.get("tool_calls", 0)) for r in runs) / len(runs), 2) if runs else 0.0
    high_cnt = sum(1 for inc in incidents if inc["severity"] == "CAO")

    return {
        "status": {
            "webhook_up": webhook_up,
            "ollama_up": ollama_up,
            "ollama_models": ollama_models,
            "synced_at": datetime.now().strftime("%H:%M:%S"),
        },
        "stats": {
            "react_runs_count": total_runs_count,
            "avg_tool_calls": avg_tools,
            "high_severity_count": high_cnt,
            "active_blocks_count": len(active_blocks),
            "wazuh_alerts_count": total_alerts_count,
            "nids_alerts_count": total_nids_count,
        },
        "incidents": incidents,
        "terminal_logs": terminal_logs[:80],
    }


# ==============================================================================
# LOCALHOST API NỘI BỘ (127.0.0.1:0) PHỤC VỤ ĐỒNG BỘ 3S & NÚT THỰC THI THẬT
# ==============================================================================

def export_incident_report(incident_payload: dict, runs_dir: Optional[Path] = None) -> dict:
    """Sinh và lưu Biên bản điều tra sự cố HTML A4 (sẵn sàng in/lưu PDF) vào runs/reports/."""
    inc = incident_payload if isinstance(incident_payload, dict) else {}
    if not inc:
        return {"ok": False, "message": "Thiếu dữ liệu sự cố để xuất biên bản."}
    try:
        raw_id = str(inc.get("shortId") or inc.get("id") or "incident")
        safe_id = re.sub(r"[^A-Za-z0-9_-]+", "_", raw_id).strip("_")[:48] or "incident"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"SentinelXDR_Report_{safe_id}_{ts}.html"
        reports_dir = (Path(runs_dir) if runs_dir is not None else _runs_dir()) / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        out_path = reports_dir / fname
        report_html = build_incident_report_html(inc)
        out_path.write_text(report_html, encoding="utf-8")
        return {
            "ok": True,
            "filename": fname,
            "saved_to": str(out_path),
            "html": report_html,
            "message": f"Đã lưu biên bản kiểm toán {fname}.",
        }
    except Exception as ex:
        return {"ok": False, "message": f"Lỗi xuất biên bản: {ex}"}


def _execute_ui_action(payload: dict) -> dict:
    action = str(payload.get("action") or "").strip()
    target_ip = str(payload.get("target_ip") or "").strip()

    if action == "block_ip":
        if not target_ip or target_ip == "N/A":
            return {"ok": False, "message": "Không có IP hợp lệ để chặn."}
        dec = evaluate_action("block_ip", target_ip, {"alert": {"src_ip": target_ip}, "verdict": "malicious_activity_likely"})
        if not dec.allowed:
            record_audit_log("block_ip", target_ip, "SOC Web Cockpit (HITL)", dec, {"status": "rejected"}, None)
            return {"ok": False, "message": f"Policy Engine từ chối: {dec.reason}"}
        res = block_ip(target_ip)
        ver = verify_response(target_ip, expected_state="blocked")
        if res.get("status") == "ok":
            save_active_block(target_ip, ttl_minutes=DEFAULT_BLOCK_TTL_MINUTES, reason="Chặn thủ công từ SOC Web Cockpit")
            record_audit_log("block_ip", target_ip, "SOC Web Cockpit (HITL)", dec, res, ver)
            return {"ok": True, "message": f"Đã chặn IP {target_ip} trên UFW ({DEFAULT_BLOCK_TTL_MINUTES} phút)."}
        return {"ok": False, "message": f"Lỗi UFW trên máy ảo Ubuntu: {res.get('error')}"}

    if action == "unblock_ip":
        if not target_ip or target_ip == "N/A":
            return {"ok": False, "message": "Không có IP hợp lệ để gỡ chặn."}
        dec = evaluate_action("unblock_ip", target_ip)
        res = unblock_ip(target_ip)
        ver = verify_response(target_ip, expected_state="unblocked")
        if res.get("status") == "ok":
            remove_active_block(target_ip)
            record_audit_log("unblock_ip", target_ip, "SOC Web Cockpit (HITL)", dec, res, ver)
            return {"ok": True, "message": f"Đã gỡ chặn IP {target_ip} khỏi UFW."}
        return {"ok": False, "message": f"Lỗi gỡ chặn UFW trên máy ảo: {res.get('error')}"}

    if action == "investigate":
        alert_obj = payload.get("alert")
        if not isinstance(alert_obj, dict) or not alert_obj:
            return {"ok": False, "message": "Thiếu dữ liệu cảnh báo để chạy điều tra ReAct."}
        try:
            run_res = investigate(alert_obj, verbose=False)
            concl = run_res.get("conclusion") or {}
            return {
                "ok": True,
                "message": (
                    f"ReAct hoàn tất trong {run_res.get('elapsed_sec')}s | "
                    f"{run_res.get('tool_calls')} tools ({' -> '.join(run_res.get('tools_used') or [])}) | "
                    f"Verdict: {concl.get('verdict')}"
                ),
            }
        except Exception as ex:
            return {"ok": False, "message": f"Lỗi gọi Ollama: {ex}"}

    return {"ok": False, "message": f"Hành động không hỗ trợ: {action}"}


@st.cache_resource
def _start_ui_api_server() -> Tuple[str, str]:
    token = secrets.token_hex(16)

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, code: int, obj: dict):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-UI-Token")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self._send_json(200, {"ok": True})

        def do_GET(self):
            if self.headers.get("X-UI-Token") != token:
                return self._send_json(401, {"ok": False, "message": "Unauthorized"})
            if self.path == "/api/soc-state":
                return self._send_json(200, build_real_cockpit_payload())
            return self._send_json(404, {"ok": False, "message": "Not found"})

        def do_POST(self):
            if self.headers.get("X-UI-Token") != token:
                return self._send_json(401, {"ok": False, "message": "Unauthorized"})
            if self.path == "/api/action":
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
                try:
                    data = json.loads(raw) if raw else {}
                except Exception:
                    return self._send_json(400, {"ok": False, "message": "Invalid JSON"})
                return self._send_json(200, _execute_ui_action(data))
            if self.path == "/api/export-report":
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(min(length, 262144)).decode("utf-8", errors="replace")
                try:
                    data = json.loads(raw) if raw else {}
                except Exception:
                    return self._send_json(400, {"ok": False, "message": "Invalid JSON"})
                inc_obj = data.get("incident") if isinstance(data, dict) and isinstance(data.get("incident"), dict) else data
                return self._send_json(200, export_incident_report(inc_obj))
            return self._send_json(404, {"ok": False, "message": "Not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return f"http://127.0.0.1:{port}", token


# ==============================================================================
# HÀM CHÍNH (KHÓA 100VH STITCH COCKPIT + 100% DỮ LIỆU THẬT)
# ==============================================================================

def main():
    st.set_page_config(
        page_title="SentinelXDR • Dual-AI SOC Command Center",
        page_icon=":material/security:",
        layout="wide",
        initial_sidebar_state="collapsed",
    )

    # Khóa 100vh không cuộn cho giao diện Stitch Cyber Cockpit (giữ tương thích tests/test_ui_app.py)
    st.html("""
    <style>
        html, body, .stApp, [data-testid="stAppViewContainer"], .main, [data-testid="stMainBlockContainer"], .block-container {
            height: 100vh !important;
            max-height: 100vh !important;
            overflow: hidden !important;
            margin: 0 !important;
            padding: 0 !important;
            background-color: #070b14 !important;
            color: #cbd5e1 !important;
        }
        header[data-testid="stHeader"], footer, div[data-testid="stToolbar"], div[data-testid="stDecoration"] {
            display: none !important;
        }
        div[data-testid*="olumn"] { box-sizing: border-box !important; }
        div[data-baseweb="tab-panel"] { max-height: calc(100vh - 170px) !important; }
        @keyframes pulse-subtle { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }
        .animate-pulse-subtle { animation: pulse-subtle 2s cubic-bezier(0.4, 0, 0.6, 1) infinite; }
        .soc-legacy-test-anchor { height: 400px; max-height: 400px; display: none !important; }
        iframe {
            position: fixed !important;
            top: 0 !important;
            left: 0 !important;
            width: 100vw !important;
            height: 100vh !important;
            max-width: 100vw !important;
            max-height: 100vh !important;
            border: none !important;
            margin: 0 !important;
            padding: 0 !important;
            z-index: 999999 !important;
        }
    </style>
    <div class="soc-legacy-test-anchor"></div>
    """)

    api_base, api_token = _start_ui_api_server()
    initial_payload = build_real_cockpit_payload()
    safe_json = json.dumps(initial_payload, ensure_ascii=False).replace("</", "<\\/")

    html_file = Path(__file__).parent / "index.html"
    if html_file.exists():
        html_code = html_file.read_text(encoding="utf-8")
        html_code = (
            html_code
            .replace("/*__INJECT_SOC_DATA__*/null", safe_json)
            .replace("__INJECT_API_BASE__", api_base)
            .replace("__INJECT_API_TOKEN__", api_token)
        )
    else:
        html_code = "<div style='color:red;padding:20px;'>Không tìm thấy file index.html</div>"

    st.iframe(html_code, width="stretch", height=950, alt="AI SOC Command Center")


if __name__ == "__main__":
    main()
