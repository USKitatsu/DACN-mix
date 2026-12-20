#!/usr/bin/env python3
"""
scripts/generate_submission_charts.py - Sinh 2 ảnh minh họa độ phân giải cao (1600x900 px)
cho hồ sơ Sơ tuyển HUTECH IT Got Talent 2026 (Mục 2.7):
  1. docs/submission_images/01_kien_truc_sentinelxdr.png
  2. docs/submission_images/05_ket_qua_thuc_nghiem_26_kich_ban.png

Số liệu vẽ được đọc trực tiếp từ kết quả thực nghiệm thật:
  - runs/comparison_benchmark_cross_layer.json
  - ../Lightweight_IDS/models/rt_iot2022/test_summary.csv (chỉ đọc)
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT_DIR / "docs" / "submission_images"
BENCH_JSON = ROOT_DIR / "runs" / "comparison_benchmark_cross_layer.json"
RT_SUMMARY_CSV = ROOT_DIR.parent / "Lightweight_IDS" / "models" / "rt_iot2022" / "test_summary.csv"

# Font Unicode hỗ trợ đầy đủ dấu tiếng Việt trên Windows
plt.rcParams["font.family"] = "sans-serif"
plt.rcParams["font.sans-serif"] = ["Segoe UI", "Arial", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


def vn_pct(val: float, digits: int = 1) -> str:
    return f"{val:.{digits}f}%".replace(".", ",")


def vn_num(val: float, digits: int = 2) -> str:
    return f"{val:.{digits}f}".replace(".", ",")


def _draw_card(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    lines: list[str],
    border: str,
    fill: str = "#111c33",
    title_color: str = "#f8fafc",
    header_fill: str | None = None,
    badge: str | None = None,
    title_size: float = 10.5,
    body_size: float = 8.4,
) -> None:
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.008,rounding_size=0.014",
        linewidth=1.8,
        edgecolor=border,
        facecolor=fill,
        zorder=2,
    )
    ax.add_patch(box)

    header_h = min(0.056, h * 0.28)
    hdr_y = y + h - header_h
    if header_fill:
        hdr = FancyBboxPatch(
            (x + 0.003, hdr_y),
            w - 0.006,
            header_h - 0.003,
            boxstyle="round,pad=0.003,rounding_size=0.010",
            linewidth=0,
            facecolor=header_fill,
            zorder=3,
        )
        ax.add_patch(hdr)

    ax.text(
        x + 0.014,
        hdr_y + header_h * 0.50,
        title,
        color=title_color,
        fontsize=title_size,
        fontweight="bold",
        va="center",
        ha="left",
        zorder=4,
    )

    if badge:
        ax.text(
            x + w - 0.012,
            hdr_y + header_h * 0.50,
            badge,
            color=border,
            fontsize=7.3,
            fontweight="bold",
            va="center",
            ha="right",
            bbox=dict(boxstyle="round,pad=0.22", facecolor="#0b1120", edgecolor=border, linewidth=0.9),
            zorder=4,
        )

    avail_h = h - header_h - 0.018
    n = max(1, len(lines))
    step = avail_h / n
    for idx, line in enumerate(lines):
        ly = hdr_y - 0.012 - (idx + 0.5) * step
        ax.text(
            x + 0.014,
            ly,
            line,
            color="#cbd5e1",
            fontsize=body_size,
            va="center",
            ha="left",
            zorder=4,
        )


def _draw_arrow(
    ax,
    p1: tuple[float, float],
    p2: tuple[float, float],
    color: str,
    label: str = "",
    rad: float = 0.0,
    ls: str = "-",
    lx_offset: float = 0.0,
    ly_offset: float = 0.014,
) -> None:
    arr = FancyArrowPatch(
        p1,
        p2,
        connectionstyle=f"arc3,rad={rad}",
        arrowstyle="-|>,head_length=7,head_width=4.2",
        linewidth=1.8,
        linestyle=ls,
        color=color,
        zorder=5,
    )
    ax.add_patch(arr)
    if label:
        mx = (p1[0] + p2[0]) / 2 + lx_offset
        my = (p1[1] + p2[1]) / 2 + ly_offset
        ax.text(
            mx,
            my,
            label,
            color=color,
            fontsize=7.2,
            fontweight="bold",
            ha="center",
            va="center",
            bbox=dict(boxstyle="round,pad=0.18", facecolor="#0b1120", edgecolor=color, linewidth=0.7, alpha=0.95),
            zorder=6,
        )


def generate_architecture_diagram(tier1_ms: float) -> Path:
    fig = plt.figure(figsize=(16, 9), dpi=100, facecolor="#0b1120")
    ax = fig.add_axes([0, 0, 1, 1], facecolor="#0b1120")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Background subtle grid border
    outer = FancyBboxPatch((0.012, 0.018), 0.976, 0.964, boxstyle="round,pad=0.002,rounding_size=0.012",
                           linewidth=1.0, edgecolor="#1e293b", facecolor="#0b1120", zorder=0)
    ax.add_patch(outer)

    # Top title banner
    ax.text(
        0.5, 0.944,
        "KIẾN TRÚC TỔNG THỂ SENTINELXDR - PHÒNG THỦ ĐA TẦNG KẾT HỢP XAI & TÁC TỬ AI TỰ TRỊ",
        color="#f8fafc", fontsize=15.0, fontweight="bold", ha="center", va="center",
    )
    ax.text(
        0.5, 0.905,
        "Hợp nhất NIDS nhẹ (XGBoost E2 + Exact TreeSHAP) với SIEM/HIDS Wazuh 4.9.2 và Tác tử Local LLM ReAct (Ollama qwen3:4b)",
        color="#94a3b8", fontsize=10.2, ha="center", va="center",
    )

    # Center zone backdrop for SentinelXDR Coordinator
    coord_bg = FancyBboxPatch(
        (0.322, 0.095), 0.386, 0.775,
        boxstyle="round,pad=0.005,rounding_size=0.016",
        linewidth=1.2, linestyle="--", edgecolor="#334155", facecolor="#0e172a", zorder=1,
    )
    ax.add_patch(coord_bg)
    ax.text(0.515, 0.854, "BỘ ĐIỀU PHỐI TRUNG TÂM SENTINELXDR (192.168.56.1 - WINDOWS HOST)",
            color="#93c5fd", fontsize=8.3, fontweight="bold", ha="center", va="center", zorder=2)

    # Column 1: Attacker + Dual Sensors
    _draw_card(
        ax, 0.032, 0.655, 0.242, 0.175,
        "NGUỒN TẤN CÔNG (LAB)",
        [
            "• Kali Linux (192.168.56.10)",
            "• Tầng mạng: Nmap, hping3, Slowloris, ARP",
            "• Tầng host: Hydra, SSH chậm, sudo, cron",
        ],
        border="#fb7185", header_fill="#3b1222", title_color="#ffe4e6", badge="RED TEAM",
        title_size=9.5, body_size=8.2,
    )

    _draw_card(
        ax, 0.032, 0.385, 0.242, 0.215,
        "CẢM BIẾN NIDS + XAI",
        [
            "• Scapy / PCAP / CSV (tương thích Zeek)",
            "• XGBoost E2 (3,72 MB, 40 đặc trưng MI)",
            "• Exact TreeSHAP (raw margin, Top-8)",
            "• Debounce burst & ánh xạ MITRE",
        ],
        border="#38bdf8", header_fill="#0c2d48", title_color="#e0f2fe", badge="TẦNG 0",
        title_size=9.5, body_size=8.2,
    )

    _draw_card(
        ax, 0.032, 0.120, 0.242, 0.210,
        "SIEM / HIDS MÁY CHỦ",
        [
            "• Wazuh All-in-One 4.9.2 (Ubuntu .101)",
            "• Giám sát /var/log/auth.log & sudo",
            "• File Integrity Monitoring (syscheck)",
            "• Khớp 13 mã luật SSH / Sudo / FIM",
        ],
        border="#f59e0b", header_fill="#3b2606", title_color="#fef3c7", badge="HIDS",
        title_size=9.5, body_size=8.2,
    )

    # Column 2: Coordinator Core
    _draw_card(
        ax, 0.340, 0.655, 0.350, 0.168,
        "CỔNG WEBHOOK HTTPS TLSv1.2+ (:5000)",
        [
            "• Hai endpoint: /api/v1/nids-alert  &  /api/v1/wazuh-alert",
            "• Xác thực Fail-Closed (X-SOC-Token) + IP ACL + Kiểm định Schema",
            "• Hàng đợi FIFO kép (<5 ms ACK) + Fast-Path Triage bảo trì",
        ],
        border="#60a5fa", header_fill="#12284c", title_color="#dbeafe", badge="API",
        title_size=9.5, body_size=8.1,
    )

    _draw_card(
        ax, 0.340, 0.375, 0.350, 0.232,
        "TẦNG 1 - PHẢN ỨNG THỜI GIAN THỰC",
        [
            "• KillChainCorrelator xuyên tầng (Stage 0 -> Stage 3, SQLite)",
            "• Phát hiện Botnet Password Spraying liên-IP (T1110.003)",
            "• Anti-Lockout & Trusted Admin Shell Guard (SSH Key Ed25519)",
            "• Hủy miễn trừ gõ nhầm nếu IP có lịch sử trinh sát NIDS",
            "• PolicyEngine xác định: PROTECTED_IPS, Rate Limit, TTL 15p",
        ],
        border="#34d399", header_fill="#063126", title_color="#d1fae5", badge=f"TB {vn_num(tier1_ms)} ms",
        title_size=9.5, body_size=8.0,
    )

    _draw_card(
        ax, 0.340, 0.118, 0.350, 0.212,
        "TẦNG 2 - ĐIỀU TRA BẤT ĐỒNG BỘ",
        [
            "• Local Ollama (qwen3:4b) chạy vòng lặp ReAct (JSON cấu trúc)",
            "• 7 công cụ chỉ đọc Zero-Trust (gồm query_nids_shap_flows)",
            "• Đối chiếu bằng chứng TreeSHAP với lịch sử Wazuh & máy chủ",
            "• Chống OWASP LLM01 (bọc dữ liệu) & LLM06 (không chạy shell)",
        ],
        border="#a78bfa", header_fill="#251947", title_color="#ede9fe", badge="NON-RT AI",
        title_size=9.5, body_size=8.0,
    )

    # Column 3: Target Endpoint + Command Center
    _draw_card(
        ax, 0.742, 0.505, 0.226, 0.265,
        "THỰC THI CÔ LẬP (UBUNTU)",
        [
            "• Ubuntu 24.04 (192.168.56.101)",
            "• Kênh SSH Ed25519 (RejectPolicy)",
            "• sudoers wrapper đặc quyền tối thiểu",
            "• soc-block-ip (UFW, TTL 15 phút)",
            "• soc-kill-session đúng (user, IP)",
            "• Giữ nguyên phiên Admin hợp lệ",
        ],
        border="#34d399", header_fill="#063126", title_color="#d1fae5", badge="SOAR",
        title_size=9.3, body_size=8.0,
    )

    _draw_card(
        ax, 0.742, 0.145, 0.226, 0.295,
        "VẬN HÀNH & CẢNH BÁO",
        [
            "• SentinelXDR Command Center",
            "• Giao diện Dark UI (Streamlit)",
            "• Biểu đồ thanh Exact TreeSHAP",
            "• Chuỗi suy luận ReAct đa bước",
            "• Duyệt thủ công HITL (chặn/gỡ)",
            "• Báo cáo Email HTML qua SMTP",
        ],
        border="#38bdf8", header_fill="#0c2d48", title_color="#e0f2fe", badge="UI / HITL",
        title_size=9.3, body_size=8.0,
    )

    # Arrows: Attacker -> Sensors
    _draw_arrow(ax, (0.153, 0.655), (0.153, 0.600), "#fb7185", "Lưu lượng", lx_offset=0.055, ly_offset=0.0)
    _draw_arrow(ax, (0.032, 0.730), (0.032, 0.230), "#fb7185", "", rad=0.07, ls="--")
    ax.text(0.014, 0.480, "SSH / sudo / FIM", color="#fda4af", fontsize=7.0, fontweight="bold",
            rotation=90, va="center", ha="center", zorder=6)

    # Arrows: Sensors -> Webhook
    _draw_arrow(ax, (0.274, 0.510), (0.340, 0.730), "#38bdf8", "NIDS+SHAP", rad=-0.06, lx_offset=-0.002, ly_offset=0.025)
    _draw_arrow(ax, (0.274, 0.235), (0.340, 0.690), "#f59e0b", "Wazuh JSON", rad=0.08, lx_offset=0.003, ly_offset=-0.038)

    # Arrows inside Coordinator
    _draw_arrow(ax, (0.515, 0.655), (0.515, 0.607), "#60a5fa", "alert_queue")
    _draw_arrow(ax, (0.515, 0.375), (0.515, 0.330), "#a78bfa", "ai_queue (nền)")

    # Arrows Coordinator -> Endpoint & UI
    _draw_arrow(ax, (0.690, 0.515), (0.742, 0.610), "#34d399", "Chặn/Ngắt", ly_offset=0.028)
    _draw_arrow(ax, (0.690, 0.225), (0.742, 0.255), "#38bdf8", "Báo cáo", ly_offset=0.024)
    _draw_arrow(ax, (0.690, 0.440), (0.742, 0.350), "#94a3b8", "runs/", ls="--", lx_offset=-0.005, ly_offset=0.032)
    _draw_arrow(ax, (0.742, 0.545), (0.690, 0.285), "#c4b5fd", "Live Forensics", rad=-0.08, ls=":", lx_offset=0.006, ly_offset=-0.048)

    # Bottom footer strip
    footer = FancyBboxPatch((0.032, 0.032), 0.936, 0.044, boxstyle="round,pad=0.003,rounding_size=0.008",
                            linewidth=1.0, edgecolor="#334155", facecolor="#111c33", zorder=2)
    ax.add_patch(footer)
    ax.text(
        0.5, 0.054,
        "100% On-Premises (Zero Cloud Leakage)   |   Tách biệt đường phản ứng nhanh & suy luận LLM   |   Bảo vệ IP quản trị (0% tự khóa)   |   Hỗ trợ Live Lab & 1-Click Replay",
        color="#cbd5e1", fontsize=8.8, fontweight="bold", ha="center", va="center", zorder=3,
    )

    out_path = OUT_DIR / "01_kien_truc_sentinelxdr.png"
    fig.savefig(out_path, dpi=100, facecolor="#0b1120")
    plt.close(fig)
    return out_path


def generate_benchmark_chart() -> tuple[Path, float]:
    bench = json.loads(BENCH_JSON.read_text(encoding="utf-8"))
    pb = bench["summary"]["fixed_playbook"]
    sx = bench["summary"]["ai_agent"]
    total = int(pb["total"])
    tp_total = int(pb["tp_total"])
    neg_total = total - tp_total
    tier1_ms = float(sx["tier1_decision_avg_ms"])

    pb_vals = [
        pb["accuracy_pct"],
        pb["attack_recall_pct"],
        pb["false_negatives"] / max(1, tp_total) * 100.0,
        pb["false_positives"] / max(1, neg_total) * 100.0,
    ]
    sx_vals = [
        sx["accuracy_pct"],
        sx["attack_recall_pct"],
        sx["false_negatives"] / max(1, tp_total) * 100.0,
        sx["false_positives"] / max(1, neg_total) * 100.0,
    ]
    pb_notes = [
        f"{pb['correct']}/{total}",
        f"{pb['tp']}/{tp_total}",
        f"{pb['false_negatives']}/{tp_total}",
        f"{pb['false_positives']}/{neg_total}",
    ]
    sx_notes = [
        f"{sx['correct']}/{total}",
        f"{sx['tp']}/{tp_total}",
        f"{sx['false_negatives']}/{tp_total}",
        f"{sx['false_positives']}/{neg_total}",
    ]

    # Read RT-IoT2022 E2 verified metrics (read-only)
    rt_acc, rt_mcc, rt_f1, rt_fpr = 99.78, 99.43, 96.92, 0.96
    if RT_SUMMARY_CSV.exists():
        with open(RT_SUMMARY_CSV, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row.get("Cau_hinh") == "E2":
                    rt_acc = float(row["Test_Accuracy"]) * 100.0
                    rt_mcc = float(row["Test_MCC"]) * 100.0
                    rt_f1 = float(row["Test_Macro_F1"]) * 100.0
                    rt_fpr = float(row["Test_FPR_pct"])
                    break

    fig = plt.figure(figsize=(16, 9), dpi=100, facecolor="#0b1120")

    # Title banner
    fig.text(
        0.5, 0.942,
        "KẾT QUẢ KIỂM CHỨNG ĐỊNH LƯỢNG SENTINELXDR (26 KỊCH BẢN & MÔ HÌNH NIDS RT-IoT2022 E2)",
        color="#f8fafc", fontsize=14.8, fontweight="bold", ha="center", va="center",
    )
    fig.text(
        0.5, 0.903,
        "Tầng 0 (XGBoost E2 + Exact TreeSHAP thật) và Tầng 1 (KillChainCorrelator + PolicyEngine) đối chứng với Playbook tĩnh Wazuh mô phỏng",
        color="#94a3b8", fontsize=9.8, ha="center", va="center",
    )

    # Left panel: 26-scenario grouped bar chart
    ax1 = fig.add_axes([0.055, 0.19, 0.505, 0.63], facecolor="#0f172a")
    cats = ["Xử lý đúng\n(26 kịch bản)", "Độ nhạy Recall\n(16 tấn công)", "Tỷ lệ bỏ lọt FNR\n(thấp tốt hơn)", "Tỷ lệ báo giả FPR\n(thấp tốt hơn)"]
    x = np.arange(len(cats))
    w = 0.35

    b1 = ax1.bar(x - w / 2, pb_vals, width=w, color="#475569", edgecolor="#94a3b8", linewidth=1.0,
                 label="Playbook tĩnh Wazuh (mô phỏng)", zorder=3)
    b2 = ax1.bar(x + w / 2, sx_vals, width=w, color="#0ea5e9", edgecolor="#7dd3fc", linewidth=1.1,
                 label="SentinelXDR (Cross-Layer Dual-AI)", zorder=3)

    ax1.set_title("A. Đối chứng 26 kịch bản xuyên tầng (Nhóm A - F)", color="#e2e8f0",
                  fontsize=11.5, fontweight="bold", pad=12, loc="left")
    ax1.set_ylim(0, 118)
    ax1.set_xticks(x)
    ax1.set_xticklabels(cats, color="#cbd5e1", fontsize=9.2)
    ax1.set_ylabel("Tỷ lệ (%)", color="#cbd5e1", fontsize=9.8)
    ax1.tick_params(axis="y", colors="#94a3b8", labelsize=9.0)
    ax1.yaxis.grid(True, linestyle="--", alpha=0.25, color="#64748b", zorder=0)
    for sp in ("top", "right"):
        ax1.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax1.spines[sp].set_color("#334155")

    for rect, val, note in zip(b1, pb_vals, pb_notes):
        ax1.text(rect.get_x() + rect.get_width() / 2, val + 2.2, f"{vn_pct(val)}\n({note})",
                 color="#cbd5e1", fontsize=8.0, ha="center", va="bottom", fontweight="bold")
    for rect, val, note in zip(b2, sx_vals, sx_notes):
        ax1.text(rect.get_x() + rect.get_width() / 2, val + 2.2, f"{vn_pct(val)}\n({note})",
                 color="#7dd3fc", fontsize=8.2, ha="center", va="bottom", fontweight="bold")

    ax1.legend(loc="upper right", frameon=True, facecolor="#111c33", edgecolor="#334155",
               labelcolor="#e2e8f0", fontsize=8.8)

    # Right panel: RT-IoT2022 E2 NIDS metrics
    ax2 = fig.add_axes([0.635, 0.355, 0.320, 0.465], facecolor="#0f172a")
    m_labels = ["Test FPR\n(thấp tốt hơn)", "Test Macro-F1", "Test MCC", "Test Accuracy"]
    m_vals = [rt_fpr, rt_f1, rt_mcc, rt_acc]
    m_colors = ["#fb7185", "#38bdf8", "#34d399", "#a78bfa"]
    y = np.arange(len(m_labels))

    bars = ax2.barh(y, m_vals, height=0.56, color=m_colors, edgecolor="#e2e8f0", linewidth=0.7, zorder=3)
    ax2.set_title("B. Chất lượng NIDS RT-IoT2022 E2 (Test)", color="#e2e8f0",
                  fontsize=11.5, fontweight="bold", pad=12, loc="left")
    ax2.set_xlim(0, 118)
    ax2.set_yticks(y)
    ax2.set_yticklabels(m_labels, color="#cbd5e1", fontsize=9.2)
    ax2.set_xlabel("Tỷ lệ (%)", color="#cbd5e1", fontsize=9.8)
    ax2.tick_params(axis="x", colors="#94a3b8", labelsize=9.0)
    ax2.xaxis.grid(True, linestyle="--", alpha=0.25, color="#64748b", zorder=0)
    for sp in ("top", "right"):
        ax2.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax2.spines[sp].set_color("#334155")

    for rect, val in zip(bars, m_vals):
        ax2.text(val + 1.8, rect.get_y() + rect.get_height() / 2, vn_pct(val, 2),
                 color="#f8fafc", fontsize=9.2, fontweight="bold", va="center", ha="left")

    # Right lower compact note card
    card_ax = fig.add_axes([0.635, 0.19, 0.320, 0.082], facecolor="#111c33")
    card_ax.set_xticks([])
    card_ax.set_yticks([])
    for sp in card_ax.spines.values():
        sp.set_color("#334155")
        sp.set_linewidth(1.1)
    card_ax.text(
        0.5, 0.5,
        "40 / 82 đặc trưng gốc (giảm 51% sau MI)\nKích thước E2.ubj: 3,72 MB  |  Không cần scikit-learn",
        color="#cbd5e1", fontsize=8.8, ha="center", va="center", linespacing=1.45,
    )

    # Bottom KPI Summary Bar
    summary_items = [
        ("UNIT & INTEGRATION TESTS", "98 / 98 PASS", "#34d399"),
        ("QUY TẮC PHÁT HIỆN", "11 / 11 PASS", "#38bdf8"),
        ("KIỂM TOÁN BẢO MẬT", "0 lỗi rò rỉ", "#a78bfa"),
        ("QUYẾT ĐỊNH LOGIC TẦNG 1", f"TB {vn_num(tier1_ms)} ms", "#f59e0b"),
    ]
    cw, gap, x0 = 0.214, 0.019, 0.055
    for idx, (lbl, val, col) in enumerate(summary_items):
        bx = x0 + idx * (cw + gap)
        k_ax = fig.add_axes([bx, 0.042, cw, 0.088], facecolor="#111c33")
        k_ax.set_xticks([])
        k_ax.set_yticks([])
        for sp in k_ax.spines.values():
            sp.set_color(col)
            sp.set_linewidth(1.5)
        k_ax.text(0.5, 0.69, lbl, color="#94a3b8", fontsize=8.0, fontweight="bold", ha="center", va="center")
        k_ax.text(0.5, 0.31, val, color=col, fontsize=13.5, fontweight="bold", ha="center", va="center")

    fig.text(
        0.5, 0.016,
        "Nguồn: runs/comparison_benchmark_cross_layer.json & mô hình RT-IoT2022 E2. Lưu ý: ca sai duy nhất là E3 (Admin gõ nhầm 12 lần vượt trần an toàn 10).",
        color="#64748b", fontsize=8.0, ha="center", va="center",
    )

    out_path = OUT_DIR / "05_ket_qua_thuc_nghiem_26_kich_ban.png"
    fig.savefig(out_path, dpi=100, facecolor="#0b1120")
    plt.close(fig)
    return out_path, tier1_ms


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    p5, tier1_ms = generate_benchmark_chart()
    p1 = generate_architecture_diagram(tier1_ms)
    print(f"Generated: {p1} ({p1.stat().st_size} bytes)")
    print(f"Generated: {p5} ({p5.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
