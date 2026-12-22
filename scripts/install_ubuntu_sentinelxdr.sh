#!/usr/bin/env bash
# ==============================================================================
# scripts/install_ubuntu_sentinelxdr.sh
# Cai dat tron goi SentinelXDR Live Lab (Wazuh Manager nhe + Guardrails + NIDS)
# tren may ao Linked Clone Ubuntu-SentinelXDR (192.168.56.20).
# KHONG cai Wazuh Indexer/Dashboard (tiet kiem RAM & o dia).
#
# Su dung (chay tu deploy_to_ubuntu.ps1 hoac root):
#   sudo bash install_ubuntu_sentinelxdr.sh [WINDOWS_HOST_IP] [WEBHOOK_PORT] [BUNDLE_DIR]
# ==============================================================================

set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[-] Vui long chay bang quyen root (sudo bash $0 ...)."
    exit 1
fi

WINDOWS_HOST="${1:-192.168.56.1}"
WEBHOOK_PORT="${2:-5000}"
BUNDLE_DIR="${3:-/tmp/sentinelxdr_bundle}"
TOKEN_FILE="${BUNDLE_DIR}/.webhook_token"
CERT_SRC="${BUNDLE_DIR}/webhook_cert.pem"
PUBKEY_SRC="${BUNDLE_DIR}/soc_agent_key.pub"
GUARDRAILS_SH="${BUNDLE_DIR}/setup_lab_guardrails.sh"
WAZUH_INTEG_SH="${BUNDLE_DIR}/setup_wazuh_integration.sh"

echo "=============================================================================="
echo "  SENTINELXDR - CAI DAT TU DONG TREN UBUNTU-SENTINELXDR (CLONE)"
echo "=============================================================================="
echo "[*] Windows Coordinator : ${WINDOWS_HOST}:${WEBHOOK_PORT}"
echo "[*] Bundle directory    : ${BUNDLE_DIR}"

if [ ! -f "$TOKEN_FILE" ] || [ ! -f "$CERT_SRC" ] || [ ! -f "$PUBKEY_SRC" ]; then
    echo "[-] Thieu tep cau hinh trong ${BUNDLE_DIR} (.webhook_token / webhook_cert.pem / soc_agent_key.pub)."
    exit 1
fi

WEBHOOK_TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"
if [ -z "$WEBHOOK_TOKEN" ]; then
    echo "[-] .webhook_token rong."
    exit 1
fi

# 1. Tat fail2ban neu dang chay de tranh tranh chap chan SSH voi SentinelXDR
echo "[*] 1/7. Kiem tra fail2ban..."
if systemctl list-unit-files 2>/dev/null | grep -q '^fail2ban\.service'; then
    systemctl stop fail2ban || true
    systemctl disable fail2ban || true
    echo "[+] Da tam tat fail2ban trong may ao clone."
fi

# 2. Cai cac goi nen nhe (khong nang o dia)
echo "[*] 2/7. Cai dat rsyslog, openssh-server, ufw, curl, gnupg, python3-venv..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq rsyslog openssh-server ufw curl gnupg apt-transport-https ca-certificates python3-venv python3-pip
systemctl enable --now rsyslog ssh || true
touch /var/log/auth.log
chown syslog:adm /var/log/auth.log 2>/dev/null || true
chmod 640 /var/log/auth.log 2>/dev/null || true

# 3. Cau hinh SSH phuc vu kiem thu lab (Password + Pubkey, cam root login)
echo "[*] 3/7. Cau hinh SSHD va UFW..."
mkdir -p /etc/ssh/sshd_config.d
cat << 'EOF' > /etc/ssh/sshd_config.d/99-sentinelxdr-lab.conf
PasswordAuthentication yes
PubkeyAuthentication yes
PermitRootLogin no
EOF
sshd -t
systemctl reload ssh || systemctl restart ssh

ufw allow 22/tcp >/dev/null 2>&1 || true
ufw allow from "${WINDOWS_HOST}" to any >/dev/null 2>&1 || true
ufw --force enable >/dev/null 2>&1 || true

# 4. Tao tai khoan dich demo 'ubuntu' (khong dung tai khoan chinh 'thang')
echo "[*] 4/7. Thiet lap tai khoan demo va Guardrails..."
if ! id "ubuntu" >/dev/null 2>&1; then
    useradd -m -s /bin/bash ubuntu
    usermod -aG sudo ubuntu || true
    echo "ubuntu:ubuntu123" | chpasswd
    echo "[+] Da tao tai khoan demo 'ubuntu' (mat khau lab: ubuntu123)."
fi

bash "$GUARDRAILS_SH"

# Cai SSH public key cho agent_soc (Zero-Trust SSH Key) va soc_admin (Trusted Admin Guard)
PUBKEY_CONTENT="$(tr -d '\r' < "$PUBKEY_SRC")"
for target_u in agent_soc soc_admin; do
    mkdir -p "/home/${target_u}/.ssh"
    touch "/home/${target_u}/.ssh/authorized_keys"
    if ! grep -qxF "$PUBKEY_CONTENT" "/home/${target_u}/.ssh/authorized_keys"; then
        echo "$PUBKEY_CONTENT" >> "/home/${target_u}/.ssh/authorized_keys"
    fi
    chown -R "${target_u}:${target_u}" "/home/${target_u}/.ssh"
    chmod 700 "/home/${target_u}/.ssh"
    chmod 600 "/home/${target_u}/.ssh/authorized_keys"
done

# Cap quyen sudo NOPASSWD cho soc_admin de test nhanh kich ban Trusted Admin Shell Guard
cat << 'EOF' > /etc/sudoers.d/soc_admin_lab
soc_admin ALL=(ALL) NOPASSWD: /usr/bin/apt, /usr/bin/apt-get, /bin/su, /usr/sbin/ufw
EOF
chmod 440 /etc/sudoers.d/soc_admin_lab
chown root:root /etc/sudoers.d/soc_admin_lab
visudo -cf /etc/sudoers.d/soc_agent_ufw >/dev/null
visudo -cf /etc/sudoers.d/soc_admin_lab >/dev/null

# 5. Cai duy nhat goi nhe wazuh-manager (KHONG cai Indexer/Dashboard)
echo "[*] 5/7. Cai dat wazuh-manager nhe (~300 MB RAM)..."
if ! dpkg -s wazuh-manager >/dev/null 2>&1; then
    if [ ! -f /usr/share/keyrings/wazuh.gpg ]; then
        curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
        chmod 644 /usr/share/keyrings/wazuh.gpg
    fi
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
    apt-get update -qq
    apt-get install -y -qq wazuh-manager
    apt-get clean
fi

# Tat vulnerability-detection de tranh tai kho CVE 4.2GB lam day o dia VM
python3 -c '
import re, pathlib
p = pathlib.Path("/var/ossec/etc/ossec.conf")
t = p.read_text(encoding="utf-8")
t2 = re.sub(r"(<vulnerability-detection>.*?)<enabled>yes</enabled>", r"\1<enabled>no</enabled>", t, flags=re.S)
p.write_text(t2, encoding="utf-8")
' || true
rm -rf /var/ossec/tmp/* /var/ossec/queue/vd* || true
systemctl enable --now wazuh-manager

# 6. Copy TLS public cert va cau hinh Wazuh Integration -> HTTPS Webhook Windows
echo "[*] 6/7. Tich hop Wazuh Manager -> https://${WINDOWS_HOST}:${WEBHOOK_PORT}/api/v1/wazuh-alert..."
cp "$CERT_SRC" /var/ossec/etc/soc-webhook-cert.pem
chown root:wazuh /var/ossec/etc/soc-webhook-cert.pem 2>/dev/null || chown root:root /var/ossec/etc/soc-webhook-cert.pem
chmod 644 /var/ossec/etc/soc-webhook-cert.pem

bash "$WAZUH_INTEG_SH" "$WINDOWS_HOST" "$WEBHOOK_PORT" "$WEBHOOK_TOKEN" /var/ossec/etc/soc-webhook-cert.pem

# 7. Cai bo cam bien mang NIDS doc lap tai /opt/sentinelxdr/
echo "[*] 7/7. Cai dat cam bien NIDS (XGBoost-CPU E2 + Exact TreeSHAP + Scapy) tai /opt/sentinelxdr/..."
mkdir -p /opt/sentinelxdr
rm -rf /opt/sentinelxdr/nids
cp -r "${BUNDLE_DIR}/nids" /opt/sentinelxdr/nids

# Don sach cache / venv do dang cu de thu hoi dung luong o dia (xgboost CUDA keo ~2.8 GB)
apt-get clean || true
rm -rf /root/.cache/pip /tmp/pip-* /opt/sentinelxdr/.venv

python3 -m venv /opt/sentinelxdr/.venv
/opt/sentinelxdr/.venv/bin/pip install --no-cache-dir -q --upgrade pip
/opt/sentinelxdr/.venv/bin/pip install --no-cache-dir -q numpy pandas xgboost-cpu scapy httpx joblib

printf '%s' "$WEBHOOK_TOKEN" > /opt/sentinelxdr/webhook_token
chown root:root /opt/sentinelxdr/webhook_token
chmod 600 /opt/sentinelxdr/webhook_token

cat << EOF > /opt/sentinelxdr/run_nids_live.sh
#!/usr/bin/env bash
set -euo pipefail
IFACE="\${1:-enp0s8}"
TOKEN="\$(cat /opt/sentinelxdr/webhook_token)"
export WEBHOOK_HOST="${WINDOWS_HOST}"
exec /opt/sentinelxdr/.venv/bin/python /opt/sentinelxdr/nids/soc_bridge.py \\
    --live "\${IFACE}" \\
    --dst-ip "192.168.56.20" \\
    --webhook "https://${WINDOWS_HOST}:${WEBHOOK_PORT}/api/v1/nids-alert" \\
    --token "\${TOKEN}" \\
    --insecure
EOF
chmod 750 /opt/sentinelxdr/run_nids_live.sh
chown root:root /opt/sentinelxdr/run_nids_live.sh

# Don dep file token tam trong /tmp
rm -rf "$BUNDLE_DIR"

echo ""
echo "=============================================================================="
echo "  HOAN TAT CAI DAT SENTINELXDR TREN UBUNTU-SENTINELXDR!"
echo "  - wazuh-manager: $(systemctl is-active wazuh-manager || echo unknown)"
echo "  - NIDS launcher: sudo /opt/sentinelxdr/run_nids_live.sh enp0s8"
echo "  - O dia con lai:"
df -h / | tail -n 1
echo "=============================================================================="
