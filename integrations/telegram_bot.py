"""
integrations/telegram_bot.py - Hệ thống Cảnh báo & Duyệt Phản ứng HITL qua Telegram Bot (SentinelXDR).

Thiết kế an toàn (Zero-Trust & Fail-Closed):
  - Dùng trực tiếp `httpx` (không thêm thư viện ngoài), 100% không gọi nếu tắt hoặc `test_mode=True`.
  - Chặn mọi callback / slash command từ `chat_id` không nằm trong `TELEGRAM_ALLOWED_CHAT_IDS`.
  - Mọi nút bấm `[Chặn UFW 15 phút]` / `[Gỡ chặn UFW ngay]` bắt buộc đi qua `core.policy_engine.evaluate_action`,
    `PROTECTED_IPS`, `telemetry.tools.block_ip / unblock_ip / verify_response`, `active_blocks.json` và `audit_trail.jsonl`.
  - Giải thích Exact TreeSHAP luôn ghi rõ trên thang `raw margin` (không phải % xác suất hay quan hệ nhân quả).
"""

import html as html_lib
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx
from dotenv import load_dotenv

try:
    from core.nist_rag import match_playbook_for_incident
    from core.policy_engine import (
        DEFAULT_BLOCK_TTL_MINUTES,
        evaluate_action,
        is_protected_ip,
        load_active_blocks,
        record_audit_log,
        remove_active_block,
        save_active_block,
        validate_ip,
    )
    from telemetry.tools import block_ip, unblock_ip, verify_response
except ImportError:
    from nist_rag import match_playbook_for_incident
    from policy_engine import (
        DEFAULT_BLOCK_TTL_MINUTES,
        evaluate_action,
        is_protected_ip,
        load_active_blocks,
        record_audit_log,
        remove_active_block,
        save_active_block,
        validate_ip,
    )
    from tools import block_ip, unblock_ip, verify_response

load_dotenv()

TELEGRAM_MAX_LEN = 4000
VALID_CALLBACK_ACTIONS = {"unblock", "block", "keep", "ignore"}


def get_telegram_config() -> dict:
    """Đọc cấu hình Telegram Bot từ biến môi trường / .env."""
    load_dotenv()
    enabled_str = os.getenv("TELEGRAM_ALERT_ENABLED", "false").strip().lower()
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    raw_allowed = os.getenv("TELEGRAM_ALLOWED_CHAT_IDS", "").strip()

    allowed: Set[str] = set()
    for part in raw_allowed.split(","):
        cid = part.strip()
        if cid:
            allowed.add(cid)
    if chat_id:
        allowed.add(chat_id)

    try:
        poll_timeout = max(5, min(int(os.getenv("TELEGRAM_POLL_TIMEOUT", "20")), 50))
    except ValueError:
        poll_timeout = 20

    return {
        "enabled": enabled_str in ("true", "1", "yes"),
        "bot_token": bot_token,
        "chat_id": chat_id,
        "allowed_chat_ids": allowed,
        "api_base": f"https://api.telegram.org/bot{bot_token}" if bot_token else "",
        "poll_timeout": poll_timeout,
    }


def _api_post(api_base: str, method: str, payload: dict, http_client: Any = None, timeout: float = 10.0) -> dict:
    url = f"{api_base}/{method}"
    poster = http_client.post if http_client is not None else httpx.post
    resp = poster(url, json=payload, timeout=timeout)
    data = resp.json() if hasattr(resp, "json") else {}
    return {"status_code": getattr(resp, "status_code", 200), "data": data}


def _api_get(api_base: str, method: str, params: dict, http_client: Any = None, timeout: float = 30.0) -> dict:
    url = f"{api_base}/{method}"
    getter = http_client.get if http_client is not None else httpx.get
    resp = getter(url, params=params, timeout=timeout)
    data = resp.json() if hasattr(resp, "json") else {}
    return {"status_code": getattr(resp, "status_code", 200), "data": data}


def _is_valid_target_ip(ip_str: Optional[str]) -> bool:
    if not ip_str or str(ip_str).strip().upper() in ("N/A", "NONE", ""):
        return False
    res = validate_ip(str(ip_str).strip())
    if isinstance(res, tuple):
        return bool(res[0])
    return bool(res)


def _format_remaining_ttl(expires_at: Optional[str]) -> str:
    if not expires_at:
        return ""
    try:
        sec = int((datetime.fromisoformat(expires_at) - datetime.now()).total_seconds())
        if sec <= 0:
            return "đã hết TTL"
        return f"còn {sec // 60}p {sec % 60}s"
    except Exception:
        return ""


def _build_inline_keyboard(src_ip: str, is_blocked: bool, is_protected: bool) -> Optional[dict]:
    if not _is_valid_target_ip(src_ip) or is_protected:
        return None
    clean_ip = str(src_ip).strip()
    if is_blocked:
        return {
            "inline_keyboard": [
                [
                    {"text": "🔓 Gỡ chặn UFW ngay", "callback_data": f"unblock:{clean_ip}"},
                    {"text": "✅ Giữ chặn 15 phút", "callback_data": f"keep:{clean_ip}"},
                ]
            ]
        }
    return {
        "inline_keyboard": [
            [
                {"text": "🚫 Chặn UFW 15 phút", "callback_data": f"block:{clean_ip}"},
                {"text": "👁️ Chỉ giám sát", "callback_data": f"ignore:{clean_ip}"},
            ]
        ]
    }


def build_telegram_alert_message(
    alert: dict,
    run: Optional[dict] = None,
    response_info: Optional[dict] = None,
    stage: str = "tier1",
) -> Tuple[str, Optional[dict]]:
    """
    Sinh nội dung HTML gọn đẹp cho Telegram + bàn phím inline duyệt HITL.
    Mọi dữ liệu động đều được escape bằng html.escape chống HTML/XSS injection.
    """
    esc = lambda v: html_lib.escape(str(v if v is not None else ""))
    alt = alert if isinstance(alert, dict) else {}
    resp = response_info if isinstance(response_info, dict) else {}
    run_obj = run if isinstance(run, dict) else {}
    concl = run_obj.get("conclusion") if isinstance(run_obj.get("conclusion"), dict) else {}
    wazuh = alt.get("wazuh") if isinstance(alt.get("wazuh"), dict) else {}
    nids = alt.get("nids") if isinstance(alt.get("nids"), dict) else {}
    corr = alt.get("correlation") if isinstance(alt.get("correlation"), dict) else {}

    src_ip = str(
        resp.get("target_ip")
        or alt.get("src_ip")
        or corr.get("correlated_ip")
        or "N/A"
    ).strip()
    user = str(alt.get("user") or corr.get("compromised_user") or "N/A")
    rule_title = str(
        wazuh.get("description")
        or nids.get("predicted_label")
        or alt.get("rule")
        or alt.get("summary")
        or "Cảnh báo an ninh"
    )

    mitre_list = list(dict.fromkeys([
        *(str(m) for m in (wazuh.get("mitre_id") or []) if m),
        *(str(m) for m in (corr.get("mitre_techniques") or []) if m),
        *(str(m) for m in (nids.get("mitre_id") or []) if m),
    ]))
    mitre_str = ", ".join(mitre_list) if mitre_list else "Chưa gán"

    valid_ip = _is_valid_target_ip(src_ip)
    protected = bool(valid_ip and is_protected_ip(src_ip)[0])
    active_blocks = load_active_blocks(os.getenv("SOC_RUNS_DIR", "runs")) if valid_ip else {}
    action_status = str(resp.get("status") or "").lower()
    is_blocked = action_status == "blocked" or (valid_ip and src_ip in active_blocks)
    ttl_minutes = int(resp.get("ttl_minutes") or DEFAULT_BLOCK_TTL_MINUTES)

    if stage == "tier2":
        header = "🧠 <b>SENTINELXDR • BÁO CÁO ĐIỀU TRA AI (TẦNG 2)</b>"
    else:
        header = "🚨 <b>SENTINELXDR • CẢNH BÁO TỨC THÌ (TẦNG 0/1)</b>"

    if is_blocked:
        status_line = f"🛡️ <b>Trạng thái UFW:</b> ĐÃ CHẶN UFW (TTL {ttl_minutes} phút)"
    elif action_status == "rejected" or protected:
        reason = resp.get("reason") or "IP thuộc danh sách PROTECTED_IPS — cấm chặn tuyệt đối."
        status_line = f"⚠️ <b>Trạng thái UFW:</b> BỊ TỪ CHỐI ({esc(reason[:140])})"
    elif action_status == "pending_approval":
        status_line = "⏳ <b>Trạng thái UFW:</b> CHỜ DUYỆT HITL"
    else:
        status_line = "ℹ️ <b>Trạng thái UFW:</b> GIÁM SÁT"

    lines: List[str] = [
        header,
        f"🕒 <i>{esc(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}</i>",
        "",
        f"• <b>Sự cố:</b> {esc(rule_title[:220])}",
        f"• <b>IP nguồn:</b> <code>{esc(src_ip)}</code>" + (" <i>(PROTECTED_IPS)</i>" if protected else ""),
        f"• <b>Tài khoản đích:</b> <code>{esc(user)}</code>",
        f"• <b>MITRE ATT&amp;CK:</b> <code>{esc(mitre_str)}</code>",
        status_line,
    ]

    # Exact TreeSHAP (raw margin, KHÔNG phải % xác suất)
    shap_obj = nids.get("shap_explanation") if isinstance(nids.get("shap_explanation"), dict) else {}
    top_feats = (shap_obj.get("top_contributions") or [])[:3]
    if nids.get("predicted_label"):
        conf_pct = float(nids.get("confidence") or 0.0) * 100.0
        lines.append("")
        lines.append(
            f"🌐 <b>NIDS XGBoost E2:</b> <code>{esc(nids.get('predicted_label'))}</code> ({conf_pct:.1f}%)"
        )
        if top_feats:
            feat_items = [
                f"  - <code>{esc(f.get('feature'))}={esc(f.get('raw_value', 'N/A'))}</code> ({float(f.get('shap_value', 0.0)):+.3f})"
                for f in top_feats
            ]
            lines.append("<b>Top Exact TreeSHAP (raw margin):</b>")
            lines.extend(feat_items)
            lines.append("<i>Lưu ý: raw margin không phải % xác suất hay quan hệ nhân quả.</i>")

    # Tóm tắt điều tra ReAct Tầng 2
    if concl:
        verdict = concl.get("verdict") or "insufficient_data"
        sev = str(concl.get("severity") or "medium").upper()
        conf = str(concl.get("confidence") or "medium").upper()
        tools_used = ", ".join(run_obj.get("tools_used") or []) or "không có"
        summary = str(concl.get("summary") or "")[:450]
        lines.append("")
        lines.append(f"<b>Kết luận AI:</b> <code>{esc(verdict)}</code> | Mức độ: <b>{esc(sev)}</b> | Tin cậy: <b>{esc(conf)}</b>")
        lines.append(f"<b>Công cụ ReAct:</b> <code>{esc(tools_used)}</code>")
        if summary:
            lines.append(f"<b>Tóm tắt:</b> {esc(summary)}")

    # Sổ tay chuẩn NIST SP 800-61 (Local BM25 RAG)
    try:
        pb = match_playbook_for_incident(alt, nids or None, concl or None)
    except Exception:
        pb = None
    if pb:
        first_step = (pb.get("containment_steps") or [""])[0]
        lines.append("")
        lines.append(f"📘 <b>Sổ tay NIST:</b> <code>{esc(pb.get('id'))}</code> — {esc(pb.get('title'))}")
        if first_step:
            lines.append(f"  ↳ {esc(first_step[:220])}")

    text = "\n".join(lines)
    if len(text) > TELEGRAM_MAX_LEN:
        text = text[: TELEGRAM_MAX_LEN - 30] + "\n<i>...(đã rút gọn)</i>"

    reply_markup = _build_inline_keyboard(src_ip, is_blocked=is_blocked, is_protected=protected)
    return text, reply_markup


def send_telegram_alert(
    alert: dict,
    run: Optional[dict] = None,
    response_info: Optional[dict] = None,
    stage: str = "tier1",
    chat_id: Optional[str] = None,
    http_client: Any = None,
) -> dict:
    """Gửi cảnh báo HTML kèm nút duyệt HITL qua Telegram Bot API (POST /sendMessage)."""
    cfg = get_telegram_config()
    if not cfg["enabled"] and http_client is None:
        return {"status": "skipped", "reason": "TELEGRAM_ALERT_ENABLED=false trong .env"}

    target_chat = str(chat_id or cfg["chat_id"] or "").strip()
    if not cfg["bot_token"] or not target_chat:
        return {"status": "skipped", "reason": "Thiếu TELEGRAM_BOT_TOKEN hoặc TELEGRAM_CHAT_ID trong .env"}

    text, reply_markup = build_telegram_alert_message(alert, run=run, response_info=response_info, stage=stage)
    payload: Dict[str, Any] = {
        "chat_id": target_chat,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup

    try:
        res = _api_post(cfg["api_base"], "sendMessage", payload, http_client=http_client, timeout=10.0)
        body = res.get("data") or {}
        if res.get("status_code") == 200 and body.get("ok"):
            msg_id = (body.get("result") or {}).get("message_id")
            return {"status": "sent", "chat_id": target_chat, "message_id": msg_id}
        return {"status": "error", "error": str(body.get("description") or f"HTTP {res.get('status_code')}")}
    except Exception as ex:
        return {"status": "error", "error": str(ex)}


def detect_telegram_chat_id(bot_token: Optional[str] = None, http_client: Any = None) -> dict:
    """Tự động phát hiện TELEGRAM_CHAT_ID từ các tin nhắn /start gần đây gửi tới Bot."""
    cfg = get_telegram_config()
    token = str(bot_token or cfg["bot_token"] or "").strip()
    if not token:
        return {"ok": False, "error": "Chưa có TELEGRAM_BOT_TOKEN trong .env", "chats": []}
    api_base = f"https://api.telegram.org/bot{token}"
    try:
        res = _api_get(api_base, "getUpdates", {"limit": 20}, http_client=http_client, timeout=10.0)
        body = res.get("data") or {}
        if res.get("status_code") != 200 or not body.get("ok"):
            return {"ok": False, "error": str(body.get("description") or f"HTTP {res.get('status_code')}"), "chats": []}

        seen: Set[str] = set()
        chats: List[Dict[str, Any]] = []
        for upd in body.get("result") or []:
            msg = upd.get("message") or (upd.get("callback_query") or {}).get("message") or {}
            chat = msg.get("chat") or {}
            cid = chat.get("id")
            if cid is None:
                continue
            cid_str = str(cid)
            if cid_str in seen:
                continue
            seen.add(cid_str)
            chats.append({
                "chat_id": cid_str,
                "username": chat.get("username") or "",
                "first_name": chat.get("first_name") or chat.get("title") or "",
                "text": str(msg.get("text") or "")[:80],
            })
        return {"ok": True, "chats": chats}
    except Exception as ex:
        return {"ok": False, "error": str(ex), "chats": []}


def _answer_callback(api_base: str, callback_id: str, text: str, show_alert: bool = False, http_client: Any = None):
    if not api_base or not callback_id:
        return
    try:
        _api_post(
            api_base,
            "answerCallbackQuery",
            {"callback_query_id": callback_id, "text": text[:190], "show_alert": show_alert},
            http_client=http_client,
            timeout=10.0,
        )
    except Exception:
        pass


def _edit_message_append(
    api_base: str,
    chat_id: str,
    message_id: Any,
    original_text: str,
    note_line: str,
    http_client: Any = None,
):
    if not api_base or not chat_id or message_id is None:
        return
    base_txt = html_lib.escape(str(original_text or "")[:3400])
    updated = f"{base_txt}\n\n{note_line}"
    try:
        _api_post(
            api_base,
            "editMessageText",
            {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": updated,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
                "reply_markup": {"inline_keyboard": []},
            },
            http_client=http_client,
            timeout=10.0,
        )
    except Exception:
        pass


def handle_telegram_callback(
    callback_query: dict,
    test_mode: bool = False,
    allowed_chat_ids: Optional[Set[str]] = None,
    http_client: Any = None,
) -> dict:
    """
    Xử lý nút bấm Inline HITL trên Telegram theo nguyên tắc Fail-Closed & PolicyEngine xác định.
    """
    cfg = get_telegram_config()
    api_base = cfg["api_base"]
    allowset = set(allowed_chat_ids) if allowed_chat_ids is not None else set(cfg["allowed_chat_ids"])

    cb = callback_query if isinstance(callback_query, dict) else {}
    cb_id = str(cb.get("id") or "")
    msg = cb.get("message") if isinstance(cb.get("message"), dict) else {}
    chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
    chat_id = str(chat.get("id") if chat.get("id") is not None else "")
    message_id = msg.get("message_id")
    original_text = str(msg.get("text") or "")
    data = str(cb.get("data") or "").strip()

    # 1. Fail-Closed Authorization
    if not chat_id or chat_id not in allowset:
        _answer_callback(
            api_base,
            cb_id,
            "⛔ Từ chối: Chat ID không nằm trong danh sách quản trị SOC.",
            show_alert=True,
            http_client=http_client,
        )
        return {"ok": False, "status": "unauthorized", "chat_id": chat_id}

    # 2. Validate callback format action:ip
    if ":" not in data:
        _answer_callback(api_base, cb_id, "Dữ liệu nút bấm không hợp lệ.", show_alert=True, http_client=http_client)
        return {"ok": False, "status": "invalid_data", "data": data}

    action, target_ip = data.split(":", 1)
    action = action.strip().lower()
    target_ip = target_ip.strip()
    if action not in VALID_CALLBACK_ACTIONS or not _is_valid_target_ip(target_ip):
        _answer_callback(api_base, cb_id, "Hành động hoặc IP mục tiêu không hợp lệ.", show_alert=True, http_client=http_client)
        return {"ok": False, "status": "invalid_action", "action": action, "target_ip": target_ip}

    operator = f"Telegram HITL ({chat_id})"
    runs_dir = os.getenv("SOC_RUNS_DIR", "runs")
    now_str = datetime.now().strftime("%H:%M:%S %d/%m")

    if action == "unblock":
        dec = evaluate_action("unblock_ip", target_ip)
        if test_mode:
            res = {"status": "ok", "test_mode": True, "unblocked_ip": target_ip}
            ver = {"status": "ok", "verified": True, "test_mode": True}
        else:
            res = unblock_ip(target_ip)
            ver = verify_response(target_ip, expected_state="unblocked")
        if res.get("status") == "ok":
            remove_active_block(target_ip, log_dir=runs_dir)
            record_audit_log("unblock_ip", target_ip, operator, dec, res, ver)
            note = f"✅ <b>ĐÃ GỠ CHẶN UFW</b> <code>{html_lib.escape(target_ip)}</code> lúc {now_str} bởi {html_lib.escape(operator)}."
            _answer_callback(api_base, cb_id, f"Đã gỡ chặn IP {target_ip} khỏi UFW.", http_client=http_client)
            _edit_message_append(api_base, chat_id, message_id, original_text, note, http_client=http_client)
            return {"ok": True, "status": "unblocked", "target_ip": target_ip}
        err = str(res.get("error") or "Lỗi gỡ chặn UFW")
        _answer_callback(api_base, cb_id, f"Lỗi: {err[:120]}", show_alert=True, http_client=http_client)
        return {"ok": False, "status": "error", "error": err, "target_ip": target_ip}

    if action == "block":
        dec = evaluate_action(
            "block_ip",
            target_ip,
            {"alert": {"src_ip": target_ip}, "verdict": "malicious_activity_likely"},
        )
        if not dec.allowed:
            record_audit_log("block_ip", target_ip, operator, dec, {"status": "rejected"}, None)
            note = f"⛔ <b>BỊ TỪ CHỐI BỞI POLICY ENGINE:</b> {html_lib.escape(dec.reason)}"
            _answer_callback(api_base, cb_id, f"Từ chối: {dec.reason[:120]}", show_alert=True, http_client=http_client)
            _edit_message_append(api_base, chat_id, message_id, original_text, note, http_client=http_client)
            return {"ok": False, "status": "rejected", "reason": dec.reason, "target_ip": target_ip}

        if test_mode:
            res = {"status": "ok", "test_mode": True, "blocked_ip": target_ip}
            ver = {"status": "ok", "verified": True, "test_mode": True}
        else:
            res = block_ip(target_ip)
            ver = verify_response(target_ip, expected_state="blocked")
        if res.get("status") == "ok":
            save_active_block(
                target_ip,
                ttl_minutes=DEFAULT_BLOCK_TTL_MINUTES,
                reason=f"Chặn HITL qua Telegram ({chat_id})",
                operator=operator,
                log_dir=runs_dir,
            )
            record_audit_log("block_ip", target_ip, operator, dec, res, ver)
            note = (
                f"🛡️ <b>ĐÃ CHẶN UFW (TTL {DEFAULT_BLOCK_TTL_MINUTES} phút)</b> "
                f"<code>{html_lib.escape(target_ip)}</code> lúc {now_str} bởi {html_lib.escape(operator)}."
            )
            _answer_callback(api_base, cb_id, f"Đã chặn {target_ip} (TTL {DEFAULT_BLOCK_TTL_MINUTES}p).", http_client=http_client)
            _edit_message_append(api_base, chat_id, message_id, original_text, note, http_client=http_client)
            return {"ok": True, "status": "blocked", "target_ip": target_ip}
        err = str(res.get("error") or "Lỗi chặn UFW")
        _answer_callback(api_base, cb_id, f"Lỗi: {err[:120]}", show_alert=True, http_client=http_client)
        return {"ok": False, "status": "error", "error": err, "target_ip": target_ip}

    if action == "keep":
        dec = evaluate_action("unblock_ip", target_ip)
        record_audit_log("confirm_block", target_ip, operator, dec, {"status": "confirmed_keep_block"}, None)
        note = f"✅ <b>ĐÃ XÁC NHẬN GIỮ CHẶN TTL {DEFAULT_BLOCK_TTL_MINUTES} phút</b> cho <code>{html_lib.escape(target_ip)}</code> lúc {now_str}."
        _answer_callback(api_base, cb_id, f"Giữ chặn IP {target_ip} đến hết TTL.", http_client=http_client)
        _edit_message_append(api_base, chat_id, message_id, original_text, note, http_client=http_client)
        return {"ok": True, "status": "kept", "target_ip": target_ip}

    # action == "ignore"
    dec = evaluate_action("unblock_ip", target_ip)
    record_audit_log("acknowledge_monitor", target_ip, operator, dec, {"status": "acknowledged"}, None)
    note = f"👁️ <b>ĐÃ CHUYỂN CHỈ GIÁM SÁT</b> cho <code>{html_lib.escape(target_ip)}</code> lúc {now_str}."
    _answer_callback(api_base, cb_id, f"Đã ghi nhận chỉ giám sát {target_ip}.", http_client=http_client)
    _edit_message_append(api_base, chat_id, message_id, original_text, note, http_client=http_client)
    return {"ok": True, "status": "ignored", "target_ip": target_ip}


def handle_telegram_command(
    message: dict,
    allowed_chat_ids: Optional[Set[str]] = None,
    http_client: Any = None,
) -> dict:
    """Xử lý slash commands (/start, /help, /status, /blocks) cho quản trị viên SOC được phép."""
    cfg = get_telegram_config()
    api_base = cfg["api_base"]
    allowset = set(allowed_chat_ids) if allowed_chat_ids is not None else set(cfg["allowed_chat_ids"])

    msg = message if isinstance(message, dict) else {}
    chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
    chat_id = str(chat.get("id") if chat.get("id") is not None else "")
    text = str(msg.get("text") or "").strip()
    cmd = text.split()[0].split("@")[0].lower() if text.startswith("/") else ""

    if not chat_id or chat_id not in allowset:
        return {"ok": False, "status": "unauthorized", "chat_id": chat_id}

    runs_dir = Path(os.getenv("SOC_RUNS_DIR", "runs"))
    reply_markup: Optional[dict] = None

    if cmd in ("/start", "/help"):
        reply = (
            "🛡️ <b>SentinelXDR HITL Bot sẵn sàng!</b>\n"
            f"• Chat ID của bạn: <code>{html_lib.escape(chat_id)}</code>\n\n"
            "<b>Lệnh hỗ trợ:</b>\n"
            "• /status — Xem thống kê cảnh báo &amp; IP đang chặn\n"
            "• /blocks — Danh sách IP đang cách ly UFW kèm nút Gỡ chặn ngay"
        )
    elif cmd == "/status":
        active_blocks = load_active_blocks(str(runs_dir))
        n_runs = len(list(runs_dir.glob("run_*.json"))) if runs_dir.exists() else 0
        w_file = runs_dir / "wazuh_alerts.jsonl"
        n_file = runs_dir / "nids_alerts.jsonl"
        n_wazuh = sum(1 for l in w_file.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()) if w_file.exists() else 0
        n_nids = sum(1 for l in n_file.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()) if n_file.exists() else 0
        reply = (
            "📊 <b>TRẠNG THÁI SENTINELXDR</b>\n"
            f"• Phiên điều tra ReAct: <b>{n_runs}</b>\n"
            f"• Cảnh báo Wazuh SIEM: <b>{n_wazuh}</b>\n"
            f"• Cảnh báo NIDS TreeSHAP: <b>{n_nids}</b>\n"
            f"• IP đang chặn UFW: <b>{len(active_blocks)}</b>"
        )
    elif cmd == "/blocks":
        active_blocks = load_active_blocks(str(runs_dir))
        if not active_blocks:
            reply = "✅ Hiện không có địa chỉ IP nào đang bị chặn trên UFW."
        else:
            rows = []
            buttons = []
            for ip, info in list(active_blocks.items())[:10]:
                rem = _format_remaining_ttl((info or {}).get("expires_at"))
                rem_txt = f" ({rem})" if rem else ""
                rows.append(f"• <code>{html_lib.escape(ip)}</code>{html_lib.escape(rem_txt)}")
                buttons.append([{"text": f"🔓 Gỡ chặn {ip}", "callback_data": f"unblock:{ip}"}])
            reply = "🔒 <b>DANH SÁCH IP ĐANG CHẶN UFW (TTL 15 phút):</b>\n" + "\n".join(rows)
            reply_markup = {"inline_keyboard": buttons}
    else:
        return {"ok": False, "status": "ignored_command", "command": cmd}

    payload: Dict[str, Any] = {
        "chat_id": chat_id,
        "text": reply,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup

    try:
        if api_base:
            _api_post(api_base, "sendMessage", payload, http_client=http_client, timeout=10.0)
        return {"ok": True, "status": "replied", "command": cmd, "text": reply, "reply_markup": reply_markup}
    except Exception as ex:
        return {"ok": False, "status": "error", "error": str(ex)}


class TelegramHITLPoller:
    """Luồng nền Long-Polling duy nhất nhận sự kiện nút bấm HITL & lệnh /status, /blocks từ Telegram."""

    def __init__(self, test_mode: bool = False):
        self.test_mode = test_mode
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._offset = 0

    def start(self):
        cfg = get_telegram_config()
        if not cfg["enabled"] or not cfg["bot_token"] or not cfg["allowed_chat_ids"]:
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="TelegramHITLPoller")
        self._thread.start()
        return True

    def stop(self):
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _loop(self):
        while not self._stop_event.is_set():
            cfg = get_telegram_config()
            if not cfg["enabled"] or not cfg["bot_token"]:
                self._stop_event.wait(5.0)
                continue
            try:
                params = {
                    "offset": self._offset,
                    "timeout": cfg["poll_timeout"],
                    "allowed_updates": '["message","callback_query"]',
                }
                res = _api_get(
                    cfg["api_base"],
                    "getUpdates",
                    params,
                    timeout=cfg["poll_timeout"] + 10.0,
                )
                body = res.get("data") or {}
                if res.get("status_code") != 200 or not body.get("ok"):
                    self._stop_event.wait(5.0)
                    continue
                for upd in body.get("result") or []:
                    upd_id = upd.get("update_id")
                    if isinstance(upd_id, int):
                        self._offset = max(self._offset, upd_id + 1)
                    if "callback_query" in upd:
                        cb_res = handle_telegram_callback(upd["callback_query"], test_mode=self.test_mode)
                        print(f"📲 [TELEGRAM HITL] callback -> {cb_res.get('status')} ({cb_res.get('target_ip', cb_res.get('chat_id', ''))})")
                    elif "message" in upd and str((upd["message"] or {}).get("text") or "").startswith("/"):
                        handle_telegram_command(upd["message"])
            except Exception as ex:
                if not self._stop_event.is_set():
                    print(f"[!] TelegramHITLPoller cảnh báo mạng: {ex}")
                    self._stop_event.wait(5.0)


def send_test_telegram(chat_id: Optional[str] = None) -> dict:
    """Gửi một cảnh báo thử nghiệm XDR kèm nút bấm HITL để kiểm tra kết nối Telegram Bot."""
    sample_alert = {
        "rule": "NIDS:DOS_SYN_Hping",
        "severity_hint": "high",
        "src_ip": "198.51.100.77",
        "user": "network_flow",
        "summary": "Thử nghiệm cảnh báo tức thì & duyệt phản ứng HITL từ SentinelXDR.",
        "nids": {
            "predicted_label": "DOS_SYN_Hping",
            "category": "dos",
            "confidence": 0.994,
            "mitre_id": ["T1498"],
            "shap_explanation": {
                "summary_vi": "Thử nghiệm Exact TreeSHAP (raw margin).",
                "top_contributions": [
                    {"feature": "fwd_pkts_payload.min", "raw_value": 120, "shap_value": 0.712},
                    {"feature": "id.resp_p", "raw_value": 21, "shap_value": 0.285},
                    {"feature": "flow_duration", "raw_value": 0.001, "shap_value": -0.194},
                ],
            },
        },
    }
    sample_resp = {
        "action": "block_ip",
        "status": "blocked",
        "target_ip": "198.51.100.77",
        "ttl_minutes": DEFAULT_BLOCK_TTL_MINUTES,
    }
    return send_telegram_alert(sample_alert, response_info=sample_resp, stage="tier1", chat_id=chat_id)
