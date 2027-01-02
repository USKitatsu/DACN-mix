#!/usr/bin/env bash
# ==============================================================================
# scripts/setup_final_demo_lab.sh
# Dung nhanh moi truong Demo Chung ket (Stage 0 -> 3) tren Ubuntu-SentinelXDR:
#   1. Tai khoan demo 'deploy' (KHONG nam trong baseline.json) + sudo cat /etc/sudoers
#   2. Cong Web SME noi bo http://192.168.56.20:8080 (systemd, User=nobody, /health)
#   3. Mo cong 8080/tcp tren UFW va don rule chan cu cua Kali (192.168.56.10)
#
# Su dung (chay tu setup_final_demo_lab.ps1 hoac root):
#   sudo bash setup_final_demo_lab.sh [DEPLOY_PASSWORD]
#   sudo bash setup_final_demo_lab.sh --cleanup
# ==============================================================================

set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[-] Vui long chay bang quyen root (sudo bash $0 ...)."
    exit 1
fi

PORTAL_DIR="/opt/sentinelxdr/demo_portal"
SERVICE_FILE="/etc/systemd/system/sentinelxdr-sme-portal.service"
SUDOERS_FILE="/etc/sudoers.d/deploy_demo_lab"

if [ "${1:-}" = "--cleanup" ]; then
    echo "[*] Dang don dep moi truong Demo Chung ket..."
    systemctl disable --now sentinelxdr-sme-portal.service >/dev/null 2>&1 || true
    rm -f "$SERVICE_FILE" "$SUDOERS_FILE"
    rm -rf "$PORTAL_DIR"
    systemctl daemon-reload
    echo "[+] Da go bo Web SME :8080 va sudoers demo cua 'deploy'."
    exit 0
fi

DEPLOY_PASS="${1:-Deploy@2026}"
ATTACKER_IP="${2:-192.168.56.10}"

echo "=============================================================================="
echo "  SENTINELXDR - DUNG NHANH LAB CHUNG KET (WEB SME :8080 + USER DEPLOY)"
echo "=============================================================================="

# 1. Tao tai khoan 'deploy' (khong dua vao config/baseline.json)
echo "[*] 1/5. Thiet lap tai khoan dich demo 'deploy'..."
if ! id "deploy" >/dev/null 2>&1; then
    useradd -m -s /bin/bash deploy
    echo "[+] Da tao tai khoan 'deploy'."
else
    echo "[=] Tai khoan 'deploy' da ton tai."
fi
printf 'deploy:%s\n' "$DEPLOY_PASS" | chpasswd

# 2. Cap quyen sudo toi thieu dung kich ban Stage 3 (khong lo /etc/shadow len video)
echo "[*] 2/5. Cap sudoers demo cho 'deploy' (/usr/bin/cat /etc/sudoers)..."
cat << 'EOF' > "$SUDOERS_FILE"
# Phuc vu kich ban demo Stage 3 SentinelXDR (doc tep nhay cam -> Wazuh Rule 5402)
deploy ALL=(ALL) NOPASSWD: /usr/bin/cat /etc/sudoers
EOF
chmod 0440 "$SUDOERS_FILE"
chown root:root "$SUDOERS_FILE"
visudo -cf "$SUDOERS_FILE" >/dev/null

# 3. Tao Web SME noi bo Light Mode (stdlib Python, bind 0.0.0.0:8080)
echo "[*] 3/5. Tao cong Web SME NovaTech (:8080) tai ${PORTAL_DIR}..."
mkdir -p "$PORTAL_DIR"

cat << 'EOF' > "${PORTAL_DIR}/index.html"
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NovaTech SME — Cổng Dịch vụ Nội bộ (ERP &amp; Kho vận)</title>
  <style>
    :root {
      color-scheme: light;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
      background: #f8fafc;
      color: #0f172a;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      background: #ffffff;
      border-bottom: 1px solid #cbd5e1;
      padding: 16px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .logo {
      width: 40px;
      height: 40px;
      border-radius: 10px;
      background: linear-gradient(135deg, #0284c7, #1d4ed8);
      color: #fff;
      font-weight: 800;
      font-size: 18px;
      display: grid;
      place-items: center;
    }
    .brand h1 { font-size: 18px; font-weight: 800; color: #0f172a; }
    .brand p { font-size: 12.5px; color: #475569; margin-top: 2px; }
    .status-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: #ecfdf5;
      color: #047857;
      border: 1.5px solid #059669;
      padding: 8px 16px;
      border-radius: 999px;
      font-weight: 800;
      font-size: 13.5px;
      white-space: nowrap;
    }
    .status-pill.down {
      background: #fef2f2;
      color: #b91c1c;
      border-color: #dc2626;
    }
    .dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: #10b981;
      animation: pulse 1.6s infinite;
    }
    .status-pill.down .dot { background: #dc2626; animation: none; }
    @keyframes pulse {
      0%, 100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.55); }
      50% { box-shadow: 0 0 0 6px rgba(16, 185, 129, 0); }
    }
    main {
      max-width: 1040px;
      width: 100%;
      margin: 28px auto;
      padding: 0 24px;
      display: grid;
      gap: 20px;
    }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 16px;
    }
    .card {
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 12px;
      padding: 18px 20px;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }
    .kpi-label {
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: #475569;
      margin-bottom: 8px;
    }
    .kpi-value {
      font-size: 24px;
      font-weight: 800;
      color: #0f172a;
      font-variant-numeric: tabular-nums;
    }
    .kpi-value.ok { color: #059669; }
    .kpi-value.blue { color: #0284c7; }
    .kpi-sub { font-size: 12.5px; color: #64748b; margin-top: 4px; }
    .modules {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 16px;
    }
    .mod-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 8px;
    }
    .mod-head h2 { font-size: 15px; font-weight: 700; color: #0f172a; }
    .tag {
      font-size: 11px;
      font-weight: 700;
      color: #0369a1;
      background: #e0f2fe;
      padding: 3px 8px;
      border-radius: 6px;
    }
    .card p.desc { font-size: 13.5px; color: #334155; line-height: 1.5; }
    footer {
      margin-top: auto;
      padding: 14px 28px;
      font-size: 12px;
      color: #475569;
      border-top: 1px solid #e2e8f0;
      background: #ffffff;
      display: flex;
      justify-content: space-between;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="logo">NT</div>
      <div>
        <h1>NovaTech SME — Cổng Dịch vụ Nội bộ (ERP &amp; Kho vận)</h1>
        <p>Máy chủ ứng dụng Ubuntu-SentinelXDR (192.168.56.20:8080) • Giám sát liên tục bởi SentinelXDR</p>
      </div>
    </div>
    <div id="status-pill" class="status-pill">
      <span class="dot"></span>
      <span id="status-text">● ĐANG HOẠT ĐỘNG (HTTP 200 OK)</span>
    </div>
  </header>

  <main>
    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Giờ máy chủ (Live)</div>
        <div id="server-time" class="kpi-value blue">--:--:--</div>
        <div id="server-date" class="kpi-sub">Đang đồng bộ /health...</div>
      </div>
      <div class="card">
        <div class="kpi-label">Nhịp kiểm tra (Heartbeat)</div>
        <div id="beat-count" class="kpi-value">0</div>
        <div id="latency" class="kpi-sub">Chu kỳ 1 giây / lần</div>
      </div>
      <div class="card">
        <div class="kpi-label">Trạng thái gián đoạn</div>
        <div id="downtime" class="kpi-value ok">0 ms gián đoạn dịch vụ</div>
        <div class="kpi-sub">Bảo vệ cô lập riêng IP tấn công</div>
      </div>
    </section>

    <section class="modules">
      <div class="card">
        <div class="mod-head">
          <h2>Quản lý Đơn hàng &amp; Khách hàng</h2>
          <span class="tag">ERP Online</span>
        </div>
        <p class="desc">Tiếp nhận đơn hàng nội bộ, tra cứu công nợ và đồng bộ hóa đơn thời gian thực cho khối kinh doanh.</p>
      </div>
      <div class="card">
        <div class="mod-head">
          <h2>Điều phối Kho vận &amp; Tồn kho</h2>
          <span class="tag">WMS Sync</span>
        </div>
        <p class="desc">Theo dõi xuất nhập kho và vận đơn liên chi nhánh. Duy trì hoạt động xuyên suốt khi có sự cố SSH.</p>
      </div>
    </section>
  </main>

  <footer>
    <span>Môi trường trình diễn SentinelXDR — HUTECH IT Got Talent 2026 (Đội A41)</span>
    <span id="endpoint-info">GET /health • HTTP 200 OK</span>
  </footer>

  <script>
    let beats = 0;
    let fails = 0;
    const pill = document.getElementById("status-pill");
    const statusText = document.getElementById("status-text");
    const timeEl = document.getElementById("server-time");
    const dateEl = document.getElementById("server-date");
    const beatEl = document.getElementById("beat-count");
    const latEl = document.getElementById("latency");
    const downEl = document.getElementById("downtime");
    const infoEl = document.getElementById("endpoint-info");

    async function pollHealth() {
      const t0 = performance.now();
      try {
        const res = await fetch("/health", { cache: "no-store" });
        const ms = Math.max(1, Math.round(performance.now() - t0));
        if (!res.ok) throw new Error("HTTP " + res.status);
        const data = await res.json();
        beats += 1;
        pill.classList.remove("down");
        statusText.textContent = "● ĐANG HOẠT ĐỘNG (HTTP 200 OK)";
        timeEl.textContent = data.time_hms || "--:--:--";
        dateEl.textContent = (data.service || "NovaTech SME ERP Portal") + " • " + (data.date || "");
        beatEl.textContent = beats.toLocaleString("vi-VN");
        latEl.textContent = "Độ trễ /health: " + ms + " ms • 1 giây/lần";
        downEl.textContent = fails === 0 ? "0 ms gián đoạn dịch vụ" : (fails + " lần lỗi kết nối");
        downEl.className = fails === 0 ? "kpi-value ok" : "kpi-value";
        infoEl.textContent = "GET /health • HTTP 200 OK • #" + beats;
      } catch (err) {
        fails += 1;
        pill.classList.add("down");
        statusText.textContent = "● MẤT KẾT NỐI MÁY CHỦ";
        infoEl.textContent = "GET /health • Lỗi: " + err.message;
      }
    }

    pollHealth();
    setInterval(pollHealth, 1000);
  </script>
</body>
</html>
EOF

cat << 'EOF' > "${PORTAL_DIR}/server.py"
#!/usr/bin/env python3
"""Cổng Web SME giả lập nhẹ (stdlib ThreadingHTTPServer) phục vụ demo Chung kết SentinelXDR."""

from __future__ import annotations

import json
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
INDEX_BYTES = (BASE_DIR / "index.html").read_bytes()


class SmePortalHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            now = datetime.now()
            body = json.dumps(
                {
                    "status": "ok",
                    "service": "NovaTech SME ERP Portal",
                    "time": now.isoformat(timespec="seconds"),
                    "time_hms": now.strftime("%H:%M:%S"),
                    "date": now.strftime("%d/%m/%Y"),
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path in ("/", "/index.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(INDEX_BYTES)))
            self.end_headers()
            self.wfile.write(INDEX_BYTES)
            return

        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8080), SmePortalHandler)
    print("NovaTech SME ERP Portal listening on http://0.0.0.0:8080", flush=True)
    server.serve_forever()
EOF

chmod 0755 "$PORTAL_DIR"
chmod 0644 "${PORTAL_DIR}/index.html" "${PORTAL_DIR}/server.py"
chown -R root:root "$PORTAL_DIR"

# 4. Cai dat systemd service (User=nobody - least privilege)
echo "[*] 4/5. Cai dat va khoi dong sentinelxdr-sme-portal.service..."
cat << EOF > "$SERVICE_FILE"
[Unit]
Description=NovaTech SME Demo Portal (SentinelXDR Final Round)
After=network.target

[Service]
Type=simple
User=nobody
Group=nogroup
ExecStart=/usr/bin/python3 ${PORTAL_DIR}/server.py
Restart=always
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now sentinelxdr-sme-portal.service
sleep 1

# 5. Mo cong 8080/tcp tren UFW va don rule chan cu cua Kali de bat dau test sach
echo "[*] 5/5. Cau hinh UFW & kiem tra suc khoe dich vu..."
if command -v ufw >/dev/null 2>&1; then
    ufw allow 8080/tcp >/dev/null 2>&1 || true
    ufw delete deny from "$ATTACKER_IP" to any >/dev/null 2>&1 || true
    ufw delete deny from "$ATTACKER_IP" >/dev/null 2>&1 || true
fi

echo ""
echo "=============================================================================="
echo "  KIEM TRA SAN SANG LAB CHUNG KET"
echo "=============================================================================="
echo "  - wazuh-manager          : $(systemctl is-active wazuh-manager 2>/dev/null || echo unknown)"
echo "  - ssh                    : $(systemctl is-active ssh 2>/dev/null || echo unknown)"
echo "  - sentinelxdr-sme-portal : $(systemctl is-active sentinelxdr-sme-portal.service 2>/dev/null || echo unknown)"
echo "  - soc-block-ip           : $([ -x /usr/local/sbin/soc-block-ip ] && echo OK || echo MISSING)"
echo "  - soc-kill-session       : $([ -x /usr/local/sbin/soc-kill-session ] && echo OK || echo MISSING)"
echo "  - user deploy            : $(id -u deploy >/dev/null 2>&1 && echo OK || echo MISSING)"
echo -n "  - GET /health (:8080)    : "
curl -sf http://127.0.0.1:8080/health || echo "FAILED"
echo ""
echo "=============================================================================="
