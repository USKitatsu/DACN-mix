# ==============================================================================
# notifier.py - Hệ thống Thông báo Email Cảnh báo Tự động (SOC Email Notifier)
# Hỗ trợ gửi Email định dạng HTML chuyên nghiệp qua Gmail SMTP (TLS 587)
# Chế độ Kép: Gửi live thật hoặc lưu bản tin HTML (Preview) nếu chưa cấu hình.
# ==============================================================================

import email.utils
import html as html_lib
import json
import os
import smtplib
import time
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

load_dotenv()

ALERTS_DIR = Path("runs/alerts")


def get_email_config():
    """Đọc cấu hình email từ biến môi trường."""
    load_dotenv()
    enabled_str = os.getenv("ALERT_EMAIL_ENABLED", "false").lower()
    return {
        "enabled": enabled_str in ("true", "1", "yes"),
        "smtp_server": os.getenv("SMTP_SERVER", "smtp.gmail.com"),
        "smtp_port": int(os.getenv("SMTP_PORT", "587")),
        "sender_email": os.getenv("SENDER_EMAIL", "").strip(),
        "sender_password": os.getenv("SENDER_APP_PASSWORD", "").strip(),
        "recipient_email": os.getenv("RECIPIENT_EMAIL", "").strip() or os.getenv("SENDER_EMAIL", "").strip(),
    }


def build_alert_html(alert: dict, run: dict = None, response_info: dict = None) -> str:
    """
    Sinh mã HTML email cảnh báo an ninh chuẩn SOC với giao diện hiện đại.
    """
    alert = alert or {}
    run = run or {}
    conclusion = run.get("conclusion", {})
    response_info = response_info or {}

    rule = alert.get("rule", "Unknown")
    sev = (conclusion.get("severity") or alert.get("severity_hint") or "medium").upper()
    summary = conclusion.get("summary") or alert.get("summary") or "Không có tóm tắt"
    verdict = conclusion.get("verdict", "chưa có kết luận")
    confidence = conclusion.get("confidence", "medium").upper()
    src_ip = alert.get("src_ip") or alert.get("details", {}).get("src_ip", "N/A")
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Bảng màu theo mức độ nghiêm trọng
    sev_colors = {
        "CRITICAL": {"bg": "#7f1d1d", "border": "#dc2626", "badge": "#ef4444"},
        "HIGH": {"bg": "#7c2d12", "border": "#ea580c", "badge": "#f97316"},
        "MEDIUM": {"bg": "#78350f", "border": "#d97706", "badge": "#f59e0b"},
        "LOW": {"bg": "#1e3a8a", "border": "#2563eb", "badge": "#3b82f6"},
    }
    color = sev_colors.get(sev, sev_colors["MEDIUM"])

    # Phân loại trạng thái phản ứng
    action_type = response_info.get("action", "none")
    action_status = response_info.get("status", "none")
    action_reason = response_info.get("reason", "")
    target_ip = response_info.get("target_ip", src_ip)
    ttl_minutes = response_info.get("ttl_minutes", 15)

    if action_status == "blocked":
        action_html = f"""
        <div style="background-color: #064e3b; border-left: 4px solid #10b981; padding: 12px 16px; border-radius: 4px; margin-top: 15px;">
            <strong style="color: #6ee7b7; font-size: 14px;">🛡️ HÀNH ĐỘNG PHẢN ỨNG TỰ ĐỘNG: ĐÃ CÁCH LY IP THÀNH CÔNG</strong>
            <p style="margin: 6px 0 0 0; color: #e2e8f0; font-size: 13px;">
                Địa chỉ IP <code>{target_ip}</code> đã được tự động thêm vào tường lửa UFW với quy tắc chặn (Rule Deny #1).<br>
                Thời hạn cách ly tạm thời: <strong>{ttl_minutes} phút</strong> (Hệ thống sẽ tự động mở khóa sau khi hết thời hạn TTL).
            </p>
        </div>
        """
    elif action_status == "rejected":
        action_html = f"""
        <div style="background-color: #451a03; border-left: 4px solid #f59e0b; padding: 12px 16px; border-radius: 4px; margin-top: 15px;">
            <strong style="color: #fde68a; font-size: 14px;">⚠️ HÀNH ĐỘNG BỊ TỪ CHỐI BỞI POLICY ENGINE</strong>
            <p style="margin: 6px 0 0 0; color: #e2e8f0; font-size: 13px;">
                Đề xuất chặn IP <code>{target_ip}</code> đã bị từ chối bởi cơ chế an toàn Guardrails.<br>
                <strong>Lý do:</strong> {action_reason}
            </p>
        </div>
        """
    elif action_status == "pending_approval":
        action_html = f"""
        <div style="background-color: #1e293b; border-left: 4px solid #38bdf8; padding: 12px 16px; border-radius: 4px; margin-top: 15px;">
            <strong style="color: #7dd3fc; font-size: 14px;">⏳ CHỜ CHUYÊN VIÊN PHÊ DUYỆT (SEMI-AUTONOMOUS)</strong>
            <p style="margin: 6px 0 0 0; color: #e2e8f0; font-size: 13px;">
                Agent đề xuất chặn IP <code>{target_ip}</code>. Chế độ Auto-Block hiện đang tắt, vui lòng truy cập Web Dashboard để bấm duyệt thực thi.
            </p>
        </div>
        """
    else:
        action_html = f"""
        <div style="background-color: #1e293b; border-left: 4px solid #64748b; padding: 12px 16px; border-radius: 4px; margin-top: 15px;">
            <strong style="color: #cbd5e1; font-size: 14px;">ℹ️ TRẠNG THÁI PHẢN ỨNG: CHỈ GHI NHẬN & GIÁM SÁT</strong>
            <p style="margin: 6px 0 0 0; color: #94a3b8; font-size: 13px;">Không phát sinh yêu cầu cô lập tường lửa từ kết luận điều tra này.</p>
        </div>
        """

    # Danh sách bằng chứng
    evidence_items = conclusion.get("evidence", [])
    if evidence_items:
        evidence_html = "".join([f"<li style='margin-bottom: 4px;'>{ev}</li>" for ev in evidence_items])
    else:
        evidence_html = "<li>Được phát hiện trực tiếp từ luồng sự kiện phân tích log hệ thống.</li>"

    # Chuỗi điều tra ReAct đa bước (Tool Calls & Suy luận)
    def _is_rejected_duplicate(st: dict) -> bool:
        res = st.get("result") or {}
        return res.get("status") == "error" and "call rejected" in str(res.get("error", ""))

    # Bỏ các lệnh gọi bị chặn do trùng lặp (không thực thi công cụ) để khớp với run["tool_calls"]
    react_steps = [
        s for s in (run.get("steps") or [])
        if isinstance(s, dict) and s.get("tool") and not str(s.get("tool")).startswith("(")
        and not _is_rejected_duplicate(s)
    ]
    if react_steps:
        step_rows = []
        for idx_s, st in enumerate(react_steps, 1):
            st_tool = st.get("tool", "")
            st_status = (st.get("result") or {}).get("status", "ok")
            st_thought = st.get("thought") or st.get("reason") or ""
            badge_col = "#10b981" if st_status == "ok" else "#f59e0b"
            step_rows.append(
                f"<li style='margin-bottom: 6px;'>"
                f"<strong style='color:#38bdf8;'>Bước {idx_s} — <code>{st_tool}</code></strong> "
                f"<span style='color:{badge_col}; font-size:11px;'>[{st_status.upper()}]</span><br>"
                f"<span style='color:#cbd5e1; font-size:12px;'>💭 {st_thought}</span>"
                f"</li>"
            )
        react_trace_html = (
            "<div style='background-color: #172033; border: 1px solid #1e293b; border-radius: 6px; padding: 14px 16px; margin-bottom: 20px;'>"
            f"<h3 style='margin: 0 0 10px 0; font-size: 13px; text-transform: uppercase; letter-spacing: 1px; color: #94a3b8;'>🔁 Chuỗi Điều Tra ReAct Đa Bước ({len(react_steps)} lần gọi Tool):</h3>"
            f"<ul style='margin: 0; padding-left: 18px; font-size: 13px; line-height: 1.5;'>{''.join(step_rows)}</ul>"
            "</div>"
        )
    else:
        react_trace_html = ""

    # Chi tiết alert
    details = alert.get("details", {})
    details_str = json.dumps(details, ensure_ascii=False, indent=2) if details else "{}"

    html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SOC Security Alert</title>
</head>
<body style="margin: 0; padding: 20px; background-color: #0b0f19; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #e2e8f0;">
    <div style="max-width: 680px; margin: 0 auto; background-color: #111827; border: 1px solid #1f2937; border-radius: 8px; overflow: hidden; box-shadow: 0 10px 25px rgba(0,0,0,0.5);">
        
        <!-- Header Banner -->
        <div style="background: linear-gradient(90deg, {color['bg']}, #111827); border-bottom: 2px solid {color['border']}; padding: 20px 24px;">
            <table style="width: 100%; border-collapse: collapse;">
                <tr>
                    <td style="font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 1.5px; color: #94a3b8; vertical-align: middle;">🛡️ AI SOC DEFENSE PLATFORM</td>
                    <td style="text-align: right; vertical-align: middle;"><span style="background-color: {color['badge']}; color: #ffffff; padding: 3px 10px; border-radius: 12px; font-size: 11px; font-weight: 800; letter-spacing: 1px;">{sev} SEVERITY</span></td>
                </tr>
            </table>
            <h1 style="margin: 10px 0 0 0; font-size: 20px; font-weight: 700; color: #ffffff; line-height: 1.3;">
                🚨 Cảnh Báo An Ninh: {rule.upper()}
            </h1>
            <p style="margin: 6px 0 0 0; font-size: 12px; color: #cbd5e1;">Thời gian phát hiện: {timestamp} (Local Time)</p>
        </div>

        <div style="padding: 24px;">
            
            <!-- Summary Box -->
            <div style="background-color: #1e293b; border-radius: 6px; padding: 16px; margin-bottom: 20px;">
                <h3 style="margin: 0 0 8px 0; font-size: 13px; text-transform: uppercase; letter-spacing: 1px; color: #94a3b8;">Tóm Tắt Sự Cố</h3>
                <p style="margin: 0; font-size: 14px; line-height: 1.5; color: #f8fafc;">{summary}</p>
            </div>

            <!-- Key Metrics Grid -->
            <table style="width: 100%; border-collapse: collapse; margin-bottom: 20px;">
                <tr>
                    <td style="padding: 10px 12px; background-color: #172033; border: 1px solid #1e293b; width: 50%;">
                        <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Địa Chỉ IP Tấn Công</div>
                        <div style="font-size: 16px; font-weight: 700; color: #f43f5e; font-family: monospace; margin-top: 4px;">{src_ip}</div>
                    </td>
                    <td style="padding: 10px 12px; background-color: #172033; border: 1px solid #1e293b; width: 50%;">
                        <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Kết Luận AI (Verdict)</div>
                        <div style="font-size: 14px; font-weight: 700; color: #38bdf8; margin-top: 4px;">{verdict}</div>
                    </td>
                </tr>
                <tr>
                    <td style="padding: 10px 12px; background-color: #172033; border: 1px solid #1e293b;">
                        <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Độ Tin Cậy (Confidence)</div>
                        <div style="font-size: 14px; font-weight: 600; color: #e2e8f0; margin-top: 4px;">{confidence}</div>
                    </td>
                    <td style="padding: 10px 12px; background-color: #172033; border: 1px solid #1e293b;">
                        <div style="font-size: 11px; color: #94a3b8; text-transform: uppercase;">Mô Hình Điều Tra</div>
                        <div style="font-size: 14px; font-weight: 600; color: #a78bfa; margin-top: 4px;">{run.get('model', 'qwen3:4b (Local Ollama)')}</div>
                    </td>
                </tr>
            </table>

            <!-- ReAct Multi-Step Investigation Trace -->
            {react_trace_html}

            <!-- Verified Evidence -->
            <div style="margin-bottom: 20px;">
                <h3 style="margin: 0 0 10px 0; font-size: 13px; text-transform: uppercase; letter-spacing: 1px; color: #94a3b8;">
                    🔍 Bằng Chứng Đã Xác Thực Qua AI ReAct:
                </h3>
                <ul style="margin: 0; padding-left: 20px; font-size: 13px; color: #cbd5e1; line-height: 1.6;">
                    {evidence_html}
                </ul>
            </div>

            <!-- Action Status Box -->
            {action_html}

            <!-- Technical Raw Details -->
            <div style="margin-top: 24px; border-top: 1px solid #1e293b; padding-top: 16px;">
                <details>
                    <summary style="font-size: 12px; color: #64748b; cursor: pointer; user-select: none;">
                        Xem thông tin kỹ thuật thô (Raw Alert Metadata)
                    </summary>
                    <pre style="background-color: #0b0f19; border: 1px solid #1e293b; border-radius: 4px; padding: 10px; font-size: 11px; color: #94a3b8; overflow-x: auto; margin-top: 8px;">{details_str}</pre>
                </details>
            </div>

        </div>

        <!-- Footer -->
        <div style="background-color: #0d131f; border-top: 1px solid #1e293b; padding: 14px 24px; font-size: 11px; color: #64748b; text-align: center;">
            Suy luận AI chạy cục bộ qua Ollama (Local LLM), không gọi API mô hình đám mây.<br>
            Bản tin tóm tắt sự cố này được gửi tự động qua SMTP/STARTTLS theo cấu hình quản trị viên.
        </div>

    </div>
</body>
</html>
    """
    return html.strip()


def build_incident_report_html(incident: dict, generated_at: Optional[str] = None) -> str:
    """
    Sinh Biên bản điều tra & phản ứng sự cố định dạng HTML A4 nền Sáng (sẵn sàng In / Lưu PDF)
    dành cho lưu trữ kiểm toán doanh nghiệp (Enterprise SOC Compliance Report).
    Mọi chuỗi động đều được escape bằng html.escape để ngăn XSS.
    """
    inc = incident if isinstance(incident, dict) else {}
    esc = lambda v: html_lib.escape(str(v if v is not None else ""))

    report_id = esc(inc.get("shortId") or inc.get("id") or "INCIDENT")
    title = esc(inc.get("title") or "Báo cáo sự cố an ninh mạng")
    source_tag = esc(inc.get("sourceTag") or "SENTINELXDR")
    sev = esc(inc.get("severity") or "TRUNG BÌNH")
    verdict = esc(inc.get("aiVerdictBadge") or "Chưa có kết luận")
    ai_model = esc(inc.get("aiModelBadge") or "qwen3:4b (Local Ollama)")
    ai_summary = esc(inc.get("aiSummary") or "Không có tóm tắt điều tra.")
    endpoint = esc(inc.get("endpoint") or "ubuntu-lab")
    src_ip = esc(inc.get("srcIp") or "N/A")
    ip_label = esc(inc.get("ipLabel") or "")
    account = esc(inc.get("account") or "N/A")
    mitre = esc(inc.get("mitre") or "Chưa gán MITRE")
    raw_log = esc(inc.get("rawLog") or "(Không có dữ liệu syslog thô)")
    prop_badge = esc(inc.get("proposalBadge") or "Giám sát")
    prop_text = esc(inc.get("proposal") or "")
    ts_str = esc(generated_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    meta_line = esc(inc.get("meta") or "")
    is_blocked = bool(inc.get("isBlocked"))

    sev_up = str(inc.get("severity") or "").upper()
    if sev_up in ("CAO", "HIGH", "CRITICAL"):
        sev_bg, sev_fg, sev_bd = "#fee2e2", "#b91c1c", "#fca5a5"
    elif sev_up in ("TRUNG BÌNH", "MEDIUM"):
        sev_bg, sev_fg, sev_bd = "#fef3c7", "#b45309", "#fcd34d"
    else:
        sev_bg, sev_fg, sev_bd = "#dbeafe", "#1d4ed8", "#93c5fd"

    ver_low = str(inc.get("aiVerdictBadge") or "").lower()
    if "nguy hiểm" in ver_low or "malicious" in ver_low:
        ver_bg, ver_fg, ver_bd = "#ffe4e6", "#be123c", "#fda4af"
    elif "an toàn" in ver_low or "benign" in ver_low:
        ver_bg, ver_fg, ver_bd = "#d1fae5", "#047857", "#6ee7b7"
    else:
        ver_bg, ver_fg, ver_bd = "#f1f5f9", "#334155", "#cbd5e1"

    # Exact TreeSHAP panel (raw margin)
    shap_section = ""
    nids_shap = inc.get("nidsShap") if isinstance(inc.get("nidsShap"), dict) else None
    contribs = (nids_shap or {}).get("top_contributions") or []
    if nids_shap and contribs:
        max_abs = max([abs(float(c.get("shap_value", 0.0))) for c in contribs] + [0.001])
        rows_html = []
        for c in contribs[:6]:
            val = float(c.get("shap_value", 0.0))
            pct = max(4, min(100, int(round((abs(val) / max_abs) * 100))))
            bar_col = "#e11d48" if val >= 0 else "#0284c7"
            val_col = "#be123c" if val >= 0 else "#0369a1"
            feat_label = esc(f"{c.get('feature')}={c.get('raw_value', 'N/A')}")
            hint = esc(c.get("hint_vi") or "")
            rows_html.append(
                f"<tr>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-family:Consolas,monospace;font-size:12px;color:#0f172a;'>{feat_label}<br><span style='font-family:Segoe UI,Arial,sans-serif;font-size:11px;color:#64748b;'>{hint}</span></td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;width:42%;'><div style='background:#e2e8f0;height:10px;border-radius:4px;overflow:hidden;'><div style='width:{pct}%;height:100%;background:{bar_col};'></div></div></td>"
                f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;text-align:right;font-family:Consolas,monospace;font-size:12px;font-weight:700;color:{val_col};white-space:nowrap;'>{val:+.3f}</td>"
                f"</tr>"
            )
        conf_pct = f"{float(nids_shap.get('confidence') or 0.0) * 100:.1f}%"
        pred_lbl = esc(nids_shap.get("predicted_label") or "N/A")
        shap_sum = esc(nids_shap.get("summary_vi") or "")
        shap_section = f"""
        <section class="card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:8px;flex-wrap:wrap;">
                <h2 style="margin:0;">3. Giải thích đặc trưng NIDS • Exact TreeSHAP</h2>
                <span class="pill" style="background:#ecfeff;color:#0e7490;border:1px solid #67e8f9;">{pred_lbl} • {conf_pct}</span>
            </div>
            <p style="margin:0 0 8px 0;font-size:12.5px;color:#334155;">{shap_sum}</p>
            <table style="width:100%;border-collapse:collapse;">
                <thead>
                    <tr style="background:#f8fafc;">
                        <th style="text-align:left;padding:6px 8px;font-size:11px;color:#475569;border-bottom:1px solid #cbd5e1;">Đặc trưng &amp; Giá trị</th>
                        <th style="text-align:left;padding:6px 8px;font-size:11px;color:#475569;border-bottom:1px solid #cbd5e1;">Mức độ đóng góp</th>
                        <th style="text-align:right;padding:6px 8px;font-size:11px;color:#475569;border-bottom:1px solid #cbd5e1;">Raw margin</th>
                    </tr>
                </thead>
                <tbody>{"".join(rows_html)}</tbody>
            </table>
            <p style="margin:8px 0 0 0;font-size:11px;color:#64748b;font-style:italic;">
                Lưu ý khoa học: Giá trị Exact TreeSHAP được tính trên thang raw margin (log-odds) với sai số cộng tính &lt; 1e-4, KHÔNG phải % xác suất chắc chắn hay bằng chứng quan hệ nhân quả.
            </p>
        </section>
        """

    # ReAct timeline
    timeline_items = inc.get("timeline") or []
    tl_html_parts = []
    for idx_t, item in enumerate(timeline_items, 1):
        t_lbl = esc(item.get("time") or f"Bước {idx_t}")
        t_desc = esc(item.get("desc") or "")
        is_tool = bool(item.get("isTool"))
        dot_col = "#059669" if is_tool else "#2563eb"
        tl_html_parts.append(
            f"<li style='margin-bottom:8px;padding-left:8px;'>"
            f"<div style='font-family:Consolas,monospace;font-size:11.5px;font-weight:700;color:{dot_col};'>{t_lbl}</div>"
            f"<div style='font-size:12.5px;color:#1e293b;margin-top:2px;'>{t_desc}</div>"
            f"</li>"
        )
    timeline_html = "".join(tl_html_parts) or "<li>Không có chi tiết dòng thời gian.</li>"

    # NIST SP 800-61 Playbook (Local BM25 RAG)
    pb = inc.get("nistPlaybook") if isinstance(inc.get("nistPlaybook"), dict) else None
    if pb is None:
        try:
            from core.nist_rag import match_playbook_for_incident
            pb = match_playbook_for_incident(inc.get("rawAlert") or {"rule": inc.get("title"), "summary": inc.get("aiSummary")}, nids_shap, {"verdict": "benign_likely" if "an toàn" in ver_low else ""})
        except Exception:
            pb = None

    if pb:
        pb_id = esc(pb.get("id") or "NIST-PB")
        pb_title = esc(pb.get("title") or "")
        pb_ref = esc(pb.get("nist_reference") or "NIST SP 800-61")
        pb_lat = pb.get("latency_ms")
        pb_lat_txt = f" • {pb_lat} ms" if pb_lat is not None else ""
        c_steps = "".join(f"<li style='margin-bottom:4px;'>{esc(s)}</li>" for s in (pb.get("containment_steps") or []))
        e_steps = "".join(f"<li style='margin-bottom:4px;'>{esc(s)}</li>" for s in (pb.get("eradication_recovery_steps") or []))
        p_steps = "".join(f"<li style='margin-bottom:4px;'>{esc(s)}</li>" for s in (pb.get("post_incident_steps") or []))
        nist_section = f"""
        <section class="card" style="border-left:4px solid #1d4ed8;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:8px;flex-wrap:wrap;">
                <h2 style="margin:0;">5. Quy trình ứng phó chuẩn NIST SP 800-61 (Local BM25 RAG)</h2>
                <span class="pill" style="background:#eff6ff;color:#1d4ed8;border:1px solid #93c5fd;">{pb_id}{pb_lat_txt}</span>
            </div>
            <p style="margin:0 0 6px 0;font-size:13px;font-weight:700;color:#0f172a;">{pb_title}</p>
            <p style="margin:0 0 10px 0;font-size:11.5px;color:#475569;">Tham chiếu: {pb_ref} • Nguồn: {esc(pb.get("source") or "Local BM25 RAG (100% On-Premises)")}</p>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px;">
                <div>
                    <div style="font-size:11.5px;font-weight:700;color:#1d4ed8;text-transform:uppercase;margin-bottom:4px;">Cô lập (Containment)</div>
                    <ul style="margin:0;padding-left:18px;font-size:12.5px;color:#1e293b;">{c_steps}</ul>
                </div>
                <div>
                    <div style="font-size:11.5px;font-weight:700;color:#047857;text-transform:uppercase;margin-bottom:4px;">Khử trùng &amp; Phục hồi (Eradication / Recovery)</div>
                    <ul style="margin:0;padding-left:18px;font-size:12.5px;color:#1e293b;">{e_steps}</ul>
                </div>
            </div>
            <div style="margin-top:10px;padding-top:8px;border-top:1px dashed #cbd5e1;">
                <div style="font-size:11.5px;font-weight:700;color:#475569;text-transform:uppercase;margin-bottom:4px;">Hậu sự cố &amp; Phòng ngừa tái diễn</div>
                <ul style="margin:0;padding-left:18px;font-size:12.5px;color:#334155;">{p_steps}</ul>
            </div>
        </section>
        """
    else:
        nist_section = ""

    # PolicyEngine checks
    checks = inc.get("checks") or []
    checks_html = "".join(
        f"<li style='margin-bottom:4px;color:{'#b45309' if chk.get('ok') is False else '#047857'};'>"
        f"{'⚠' if chk.get('ok') is False else '✓'} {esc(chk.get('text') or '')}</li>"
        for chk in checks
    ) or "<li>Không có kiểm tra chính sách bổ sung.</li>"

    rec_actions = inc.get("recommendedActions") or []
    rec_html = ""
    if rec_actions:
        rec_items = "".join(f"<li style='margin-bottom:3px;'>{esc(a)}</li>" for a in rec_actions)
        rec_html = f"""
        <div style="margin-top:10px;padding-top:8px;border-top:1px dashed #cbd5e1;">
            <div style="font-size:11.5px;font-weight:700;color:#0f172a;text-transform:uppercase;margin-bottom:4px;">Đề xuất từ AI Agent (Human / PolicyEngine duyệt)</div>
            <ul style="margin:0;padding-left:18px;font-size:12.5px;color:#1e293b;">{rec_items}</ul>
        </div>
        """

    status_bg = "#d1fae5" if is_blocked else "#fef3c7"
    status_fg = "#047857" if is_blocked else "#b45309"
    status_bd = "#6ee7b7" if is_blocked else "#fcd34d"

    report = f"""<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Biên bản sự cố SentinelXDR — {report_id}</title>
    <style>
        * {{ box-sizing: border-box; }}
        body {{
            margin: 0; padding: 24px; background: #f1f5f9; color: #0f172a;
            font-family: 'Segoe UI', system-ui, -apple-system, Roboto, Arial, sans-serif;
            line-height: 1.5;
        }}
        .sheet {{
            max-width: 900px; margin: 0 auto; background: #ffffff;
            border: 1px solid #cbd5e1; border-radius: 10px; overflow: hidden;
            box-shadow: 0 8px 24px rgba(15, 23, 42, 0.08);
        }}
        .header {{
            background: #f8fafc; border-bottom: 3px solid #1d4ed8; padding: 22px 28px;
        }}
        .body {{ padding: 22px 28px; }}
        .card {{
            border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px 16px;
            margin-bottom: 14px; background: #ffffff; page-break-inside: avoid;
        }}
        h2 {{
            font-size: 13.5px; font-weight: 700; text-transform: uppercase;
            letter-spacing: 0.4px; color: #0f172a; margin: 0 0 8px 0;
        }}
        .pill {{
            display: inline-block; padding: 3px 10px; border-radius: 999px;
            font-size: 11px; font-weight: 700; font-family: Consolas, monospace;
        }}
        .grid4 {{
            display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px;
        }}
        .kv {{
            background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px;
        }}
        .kv-label {{ font-size: 10.5px; text-transform: uppercase; color: #64748b; font-weight: 700; }}
        .kv-val {{ font-size: 12.5px; font-weight: 700; color: #0f172a; font-family: Consolas, monospace; margin-top: 3px; word-break: break-word; }}
        .print-btn {{
            background: #1d4ed8; color: #ffffff; border: none; border-radius: 6px;
            padding: 8px 14px; font-size: 12.5px; font-weight: 700; cursor: pointer;
        }}
        .print-btn:hover {{ background: #1e40af; }}
        @media print {{
            body {{ background: #ffffff; padding: 0; }}
            .sheet {{ border: none; box-shadow: none; max-width: 100%; border-radius: 0; }}
            .no-print {{ display: none !important; }}
        }}
    </style>
</head>
<body>
    <div class="sheet">
        <div class="header">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;">
                <div>
                    <div style="font-size:11px;font-weight:700;letter-spacing:1.2px;color:#1d4ed8;text-transform:uppercase;">
                        SentinelXDR • Biên bản điều tra &amp; phản ứng sự cố an ninh mạng
                    </div>
                    <h1 style="margin:6px 0 4px 0;font-size:21px;color:#0f172a;line-height:1.3;">{title}</h1>
                    <div style="font-size:12px;color:#475569;font-family:Consolas,monospace;">
                        Mã hồ sơ: <strong>{report_id}</strong> • Phân loại: <strong>{source_tag}</strong> • Xuất lúc: {ts_str}
                    </div>
                </div>
                <div class="no-print" style="display:flex;gap:8px;align-items:center;">
                    <button class="print-btn" onclick="window.print()">In / Lưu PDF (A4)</button>
                </div>
            </div>
            <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                <span class="pill" style="background:{sev_bg};color:{sev_fg};border:1px solid {sev_bd};">MỨC ĐỘ: {sev}</span>
                <span class="pill" style="background:{ver_bg};color:{ver_fg};border:1px solid {ver_bd};">{verdict}</span>
                <span class="pill" style="background:{status_bg};color:{status_fg};border:1px solid {status_bd};">UFW: {prop_badge}</span>
                <span class="pill" style="background:#f1f5f9;color:#334155;border:1px solid #cbd5e1;">Mô hình: {ai_model}</span>
            </div>
        </div>

        <div class="body">
            <section class="card" style="background:#f8fafc;">
                <h2>1. Tóm tắt điều hành (Executive Summary)</h2>
                <p style="margin:0;font-size:13.5px;color:#0f172a;">{ai_summary}</p>
                {f"<p style='margin:6px 0 0 0;font-size:11.5px;color:#64748b;font-family:Consolas,monospace;'>{meta_line}</p>" if meta_line else ""}
            </section>

            <section class="card">
                <h2>2. Chỉ dấu kỹ thuật &amp; Phạm vi ảnh hưởng (IOC &amp; Context)</h2>
                <div class="grid4">
                    <div class="kv">
                        <div class="kv-label">Endpoint</div>
                        <div class="kv-val">{endpoint}</div>
                    </div>
                    <div class="kv">
                        <div class="kv-label">IP nguồn ({ip_label})</div>
                        <div class="kv-val" style="color:#be123c;">{src_ip}</div>
                    </div>
                    <div class="kv">
                        <div class="kv-label">Tài khoản đích</div>
                        <div class="kv-val" style="color:#b45309;">{account}</div>
                    </div>
                    <div class="kv">
                        <div class="kv-label">MITRE ATT&amp;CK</div>
                        <div class="kv-val" style="color:#1d4ed8;">{mitre}</div>
                    </div>
                </div>
            </section>

            {shap_section}

            <section class="card">
                <h2>4. Dòng thời gian điều tra ReAct &amp; Bằng chứng xác thực</h2>
                <ol style="margin:0;padding-left:20px;">{timeline_html}</ol>
            </section>

            {nist_section}

            <section class="card">
                <h2>6. Thẩm định PolicyEngine &amp; Trạng thái cô lập tường lửa</h2>
                <p style="margin:0 0 8px 0;font-size:12.5px;color:#1e293b;"><strong>Trạng thái ({prop_badge}):</strong> {prop_text}</p>
                <ul style="margin:0;padding-left:18px;list-style:none;font-size:12.5px;font-family:Consolas,monospace;">{checks_html}</ul>
                <p style="margin:8px 0 0 0;font-size:11.5px;color:#475569;">
                    Nguyên tắc an toàn: Mọi biện pháp chặn IP trên UFW đều mang tính <strong>tạm thời (TTL 15 phút)</strong>, kiểm soát qua danh sách <code>PROTECTED_IPS</code> và có thể gỡ chặn tức thì theo cơ chế Human-in-the-Loop.
                </p>
                {rec_html}
            </section>

            <section class="card">
                <h2>7. Trích xuất nhật ký gốc (Raw Telemetry)</h2>
                <pre style="margin:0;padding:12px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:6px;font-family:Consolas,monospace;font-size:11.5px;color:#0f172a;white-space:pre-wrap;word-break:break-word;">{raw_log}</pre>
            </section>
        </div>

        <div style="background:#f8fafc;border-top:1px solid #cbd5e1;padding:14px 28px;font-size:11px;color:#475569;text-align:center;">
            Báo cáo được tạo tự động bởi <strong>SentinelXDR (Đội A41 — HUTECH IT Got Talent 2026)</strong> • Vận hành 100% On-Premises (XGBoost E2 + Exact TreeSHAP + Local Ollama + Local NIST SP 800-61 BM25 RAG), không gọi API mô hình đám mây.
        </div>
    </div>
</body>
</html>"""
    return report.strip()


def send_alert_email(
    subject: str,
    html_content: str,
    plain_text: str = "",
    recipient: str = None,
    save_preview: bool = True
) -> dict:
    """
    Gửi email cảnh báo qua giao thức SMTP Gmail.
    Nếu cấu hình chưa đầy đủ hoặc gửi lỗi, tự động lưu file HTML vào runs/alerts/
    mà không làm gián đoạn chương trình.
    """
    config = get_email_config()
    target_recipient = recipient or config["recipient_email"]
    timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    ALERTS_DIR.mkdir(parents=True, exist_ok=True)
    preview_path = ALERTS_DIR / f"alert_{timestamp_str}.html"

    # Luôn lưu file preview HTML vào thư mục runs/alerts/ để tra cứu offline
    if save_preview:
        try:
            with open(preview_path, "w", encoding="utf-8") as f:
                f.write(html_content)
        except Exception as ex:
            print(f"[!] Không thể lưu file preview HTML: {ex}")

    # Kiểm tra xem tính năng gửi email có được bật hay không
    if not config["enabled"]:
        return {
            "status": "skipped",
            "reason": "ALERT_EMAIL_ENABLED=false trong cấu hình .env",
            "preview_path": str(preview_path),
        }

    # Kiểm tra tài khoản và mật khẩu ứng dụng
    if not config["sender_email"] or not config["sender_password"] or not target_recipient:
        return {
            "status": "skipped",
            "reason": "Thiếu SENDER_EMAIL, SENDER_APP_PASSWORD hoặc RECIPIENT_EMAIL trong .env",
            "preview_path": str(preview_path),
        }

    # Khởi tạo gói tin Email MIME Multipart
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = email.utils.formataddr(("AI SOC Agent Alert", config["sender_email"]))
    msg["To"] = target_recipient
    msg["Date"] = email.utils.formatdate(localtime=True)

    text_part = MIMEText(plain_text or "Cảnh báo an ninh từ AI SOC Agent. Vui lòng mở bằng ứng dụng hỗ trợ HTML.", "plain", "utf-8")
    html_part = MIMEText(html_content, "html", "utf-8")
    msg.attach(text_part)
    msg.attach(html_part)

    last_error = None
    for attempt in range(3):
        try:
            # Kết nối tới SMTP Server (smtp.gmail.com:587) với cơ chế retry phòng ngừa lag DNS/mạng
            server = smtplib.SMTP(config["smtp_server"], config["smtp_port"], timeout=15)
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(config["sender_email"], config["sender_password"])
            server.sendmail(config["sender_email"], [target_recipient], msg.as_string())
            server.quit()

            return {
                "status": "sent",
                "recipient": target_recipient,
                "subject": subject,
                "preview_path": str(preview_path),
            }
        except smtplib.SMTPAuthenticationError as auth_err:
            err_msg = (
                f"Lỗi xác thực Gmail SMTP: {auth_err}. "
                "Lưu ý: Bạn phải tạo 'Mật khẩu ứng dụng' (App Password 16 ký tự) trong Google Account "
                "(Security -> 2-Step Verification -> App passwords), không dùng mật khẩu tài khoản thường."
            )
            return {
                "status": "error",
                "error": err_msg,
                "preview_path": str(preview_path),
            }
        except Exception as ex:
            last_error = ex
            time.sleep(1.0)

    return {
        "status": "error",
        "error": f"Lỗi gửi email: {last_error}",
        "preview_path": str(preview_path),
    }


def send_test_email(recipient: str = None) -> dict:
    """Gửi một email thử nghiệm (Test Email) để kiểm tra kết nối SMTP Gmail."""
    sample_alert = {
        "rule": "ssh_bruteforce",
        "severity_hint": "critical",
        "summary": "Thử nghiệm kết nối hệ thống cảnh báo email tự động từ AI SOC Agent.",
        "src_ip": "192.168.56.102",
        "details": {
            "src_ip": "192.168.56.102",
            "total_failures": 25,
            "users_tried": ["root", "admin", "ubuntu", "test"],
            "success_after_failures": ["ubuntu"],
        }
    }
    sample_run = {
        "model": "qwen3:4b (Ollama Local)",
        "conclusion": {
            "verdict": "malicious_activity_likely",
            "severity": "critical",
            "confidence": "high",
            "summary": "Đây là email kiểm tra kết nối SMTP tự động. Hệ thống AI SOC Agent hoạt động ổn định và sẵn sàng ứng phó sự cố.",
            "evidence": [
                "Đã kiểm tra cấu hình SMTP Server smtp.gmail.com:587 trơn tru",
                "Phát hiện mẫu thử nghiệm tấn công SSH Bruteforce từ máy trạm Kali",
                "Xác nhận cơ chế Policy Engine và cách ly UFW đã kích hoạt"
            ]
        }
    }
    sample_response = {
        "action": "block_ip",
        "status": "blocked",
        "target_ip": "192.168.56.102",
        "ttl_minutes": 15,
        "reason": "Tự động cách ly IP nguồn tấn công theo chính sách an toàn"
    }

    subject = "🧪 [SOC TEST] Kiểm tra kết nối hệ thống cảnh báo Email tự động"
    html_body = build_alert_html(sample_alert, sample_run, sample_response)
    plain_text = "Đây là email kiểm tra kết nối từ AI SOC Defense Agent."

    return send_alert_email(subject, html_body, plain_text, recipient=recipient)

