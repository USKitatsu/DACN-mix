#!/usr/bin/env bash
# ==============================================================================
# scripts/setup_wazuh_integration.sh
# Kịch bản tự động cấu hình Wazuh SIEM Manager nhả Alert cho AI SOC Agent
# Hỗ trợ xác thực bảo mật Token qua <api_key> + Header X-SOC-Token và HTTPS TLS.
# Chạy script này trên máy chủ Wazuh Manager (Ubuntu/Debian) bằng quyền root:
#   sudo bash setup_wazuh_integration.sh <WINDOWS_HOST_IP> [PORT] [AUTH_TOKEN] [TLS_CERT_PATH]
# ==============================================================================

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
    echo "[-] Vui lòng chạy kịch bản này bằng quyền root: sudo bash $0 <WINDOWS_HOST_IP> [PORT] [AUTH_TOKEN] [TLS_CERT_PATH]"
    exit 1
fi

AGENT_HOST="${1:-192.168.56.1}"
AGENT_PORT="${2:-5000}"
AUTH_TOKEN="${3:-<WEBHOOK_AUTH_TOKEN>}"
TLS_CERT_PATH="${4:-/var/ossec/etc/soc-webhook-cert.pem}"

if [ -f "$TLS_CERT_PATH" ]; then
    HOOK_SCHEME="https"
else
    HOOK_SCHEME="http"
fi
HOOK_URL="${HOOK_SCHEME}://${AGENT_HOST}:${AGENT_PORT}/api/v1/wazuh-alert"
OSSEC_CONF="/var/ossec/etc/ossec.conf"
INTEGRATION_SCRIPT="/var/ossec/integrations/custom-ai-soc"

echo "=============================================================================="
echo "🛡️  CẤU HÌNH WAZUH SIEM MANAGER NHẢ ALERT CHO AI SOC AGENT (BẢO MẬT)"
echo "=============================================================================="
echo "[*] Địa chỉ AI SOC Agent Host: ${AGENT_HOST}:${AGENT_PORT}"
echo "[*] Webhook Endpoint:          ${HOOK_URL}"
echo "[*] TLS Certificate:           ${TLS_CERT_PATH} ($([ -f "$TLS_CERT_PATH" ] && echo 'BẬT HTTPS' || echo 'Chưa có cert -> dùng HTTP'))"
echo "[*] Tệp cấu hình Wazuh:        ${OSSEC_CONF}"
echo "------------------------------------------------------------------------------"

if [ ! -f "$OSSEC_CONF" ]; then
    echo "[-] Không tìm thấy tệp ${OSSEC_CONF}. Máy này đã cài đặt Wazuh Manager chưa?"
    exit 1
fi

# 1. Tạo script tích hợp /var/ossec/integrations/custom-ai-soc
echo "[*] 1/3. Đang tạo script chuyển tiếp Webhook an toàn tại ${INTEGRATION_SCRIPT}..."
cat << EOF > "${INTEGRATION_SCRIPT}"
#!/usr/bin/env python3
import sys
import json
import os
import ssl
import urllib.request
import urllib.error

TLS_CERT_FILE = "${TLS_CERT_PATH}"

if len(sys.argv) < 2:
    sys.exit(0)

alert_file = sys.argv[1]
api_key = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else ""
hook_url = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else "${HOOK_URL}"

try:
    with open(alert_file, "r", encoding="utf-8") as f:
        alert_json = json.load(f)
except Exception:
    sys.exit(0)

try:
    data_bytes = json.dumps(alert_json).encode("utf-8")
    req = urllib.request.Request(
        hook_url,
        data=data_bytes,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "X-SOC-Token": api_key
        },
        method="POST"
    )
    ssl_ctx = None
    if hook_url.startswith("https://") and os.path.exists(TLS_CERT_FILE):
        ssl_ctx = ssl.create_default_context(cafile=TLS_CERT_FILE)
    with urllib.request.urlopen(req, timeout=5, context=ssl_ctx) as resp:
        pass
except Exception:
    pass

sys.exit(0)
EOF

chmod 750 "${INTEGRATION_SCRIPT}"
if getent group wazuh >/dev/null 2>&1; then
    chown root:wazuh "${INTEGRATION_SCRIPT}"
else
    chown root:root "${INTEGRATION_SCRIPT}"
fi
echo "[+] Đã tạo script ${INTEGRATION_SCRIPT} thành công."

# 2. Cấu hình ossec.conf (loại bỏ khối trùng lặp & chèn đúng 1 khối trước thẻ </ossec_config> cuối cùng)
echo "[*] 2/3. Đang cập nhật khối <integration> duy nhất trong ${OSSEC_CONF}..."
RULE_FILTER="5710,5712,5715,5716,5760,5763,5401,5402,5403,5404,5405,550,5902"

python3 - "$OSSEC_CONF" "$HOOK_URL" "$AUTH_TOKEN" "$RULE_FILTER" << 'PYEOF'
import re
import sys
from pathlib import Path

conf_path = Path(sys.argv[1])
hook_url = sys.argv[2]
auth_token = sys.argv[3]
rule_filter = sys.argv[4]

content = conf_path.read_text(encoding="utf-8")

# Giữ token cũ nếu người dùng truyền placeholder <WEBHOOK_AUTH_TOKEN>
existing_tok = None
m_old = re.search(
    r"<integration>\s*<name>custom-ai-soc</name>.*?<api_key>(.*?)</api_key>.*?</integration>",
    content,
    flags=re.DOTALL,
)
if m_old:
    existing_tok = m_old.group(1).strip()

final_token = existing_tok if (auth_token == "<WEBHOOK_AUTH_TOKEN>" and existing_tok) else auth_token

# Xóa toàn bộ khối <integration> chứa custom-ai-soc để tránh lỗi integratord gửi trùng 2 lần
content_cleaned = re.sub(
    r"\s*<integration>\s*(?:(?!</integration>).)*?<name>custom-ai-soc</name>(?:(?!</integration>).)*?</integration>",
    "",
    content,
    flags=re.DOTALL,
)

new_block = (
    "\n  <integration>\n"
    "    <name>custom-ai-soc</name>\n"
    f"    <hook_url>{hook_url}</hook_url>\n"
    f"    <api_key>{final_token}</api_key>\n"
    f"    <rule_id>{rule_filter}</rule_id>\n"
    "    <alert_format>json</alert_format>\n"
    "  </integration>\n"
)

idx = content_cleaned.rfind("</ossec_config>")
if idx == -1:
    raise SystemExit("ERROR: Không tìm thấy thẻ đóng </ossec_config> trong ossec.conf")

updated = content_cleaned[:idx] + new_block + content_cleaned[idx:]
conf_path.write_text(updated, encoding="utf-8")
print("[+] Đã cập nhật đúng 1 khối <integration> (custom-ai-soc) vào ossec.conf.")
PYEOF

# 3. Khởi động lại dịch vụ wazuh-manager
echo "[*] 3/3. Đang khởi động lại dịch vụ wazuh-manager..."
if command -v systemctl >/dev/null 2>&1; then
    systemctl restart wazuh-manager
    echo "✅ Wazuh Manager đã được khởi động lại thành công!"
elif command -v service >/dev/null 2>&1; then
    service wazuh-manager restart
    echo "✅ Wazuh Manager đã được khởi động lại thành công!"
else
    /var/ossec/bin/wazuh-control restart || true
fi

echo "=============================================================================="
echo "🎉 HOÀN TẤT THIẾT LẬP WAZUH SIEM INTEGRATION!"
echo "   Rule Filter:  ${RULE_FILTER}"
echo "   Endpoint:     ${HOOK_URL}"
echo "   Phân quyền:   chmod 750 ${INTEGRATION_SCRIPT} (root:wazuh)"
echo "=============================================================================="
