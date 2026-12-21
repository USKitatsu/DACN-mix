#!/usr/bin/env bash
# ==============================================================================
# scripts/setup_lab_guardrails.sh
# Thiết lập các Wrapper Scripts an toàn và cấp quyền đặc quyền tối thiểu (Least Privilege)
# cho tài khoản agent_soc trên máy ảo Linux Lab (Ubuntu/Debian).
#
# Chạy với quyền root trên máy ảo Lab:
# sudo bash setup_lab_guardrails.sh
# ==============================================================================

set -euo pipefail

echo "[*] Bắt đầu thiết lập Lớp Phản Ứng Có Kiểm Soát (Guardrails) trên Lab Linux..."

# 0. Tạo tài khoản đặc quyền tối thiểu agent_soc và admin mẫu nếu chưa tồn tại
if ! id "agent_soc" >/dev/null 2>&1; then
    useradd -m -s /bin/bash agent_soc
    echo "[+] Đã tạo tài khoản agent_soc."
fi
mkdir -p /home/agent_soc/.ssh
chown -R agent_soc:agent_soc /home/agent_soc/.ssh
chmod 700 /home/agent_soc/.ssh

if ! id "admin_duytien" >/dev/null 2>&1; then
    useradd -m -s /bin/bash admin_duytien
    usermod -aG sudo admin_duytien || true
    mkdir -p /home/admin_duytien/.ssh
    chown -R admin_duytien:admin_duytien /home/admin_duytien/.ssh
    chmod 700 /home/admin_duytien/.ssh
    echo "[+] Đã tạo tài khoản quản trị mẫu admin_duytien (nhóm sudo)."
fi

# 1. Tạo script kiểm soát chặn IP: /usr/local/sbin/soc-block-ip
cat << 'EOF' > /usr/local/sbin/soc-block-ip
#!/usr/bin/env bash
set -euo pipefail

is_valid_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    read -r o1 o2 o3 o4 <<< "$ip"
    for oct in "$o1" "$o2" "$o3" "$o4"; do
        (( 10#$oct >= 0 && 10#$oct <= 255 )) || return 1
    done
    return 0
}

IP="${1:-}"

if [[ -z "$IP" ]]; then
    echo "ERROR: Thiếu địa chỉ IP cần chặn." >&2
    exit 1
fi

if ! is_valid_ipv4 "$IP"; then
    echo "ERROR: Địa chỉ IP '$IP' không đúng định dạng IPv4 (0-255)." >&2
    exit 1
fi

# Whitelist các IP sống còn trên máy ảo Linux (CẤM CHẶN TUYỆT ĐỐI)
PROTECTED_IPS=("127.0.0.1" "192.168.56.1" "192.168.56.20" "192.168.56.101" "10.0.2.2" "192.168.56.254")
for host_ip in $(hostname -I 2>/dev/null || true); do
    PROTECTED_IPS+=("$host_ip")
done
for prot in "${PROTECTED_IPS[@]}"; do
    if [[ "$IP" == "$prot" ]]; then
        echo "SECURITY ERROR: IP '$IP' nằm trong Whitelist bảo vệ sống còn của máy chủ. Cấm chặn!" >&2
        exit 2
    fi
done

# Đảm bảo cổng SSH (22/tcp) luôn được ALLOW trước khi chặn để không tự khóa SSH
/usr/sbin/ufw allow 22/tcp >/dev/null 2>&1 || true

# Thực thi chèn luật chặn lên đầu bảng (insert 1)
OUTPUT=$(/usr/sbin/ufw insert 1 deny from "$IP" to any 2>&1)
echo "SUCCESS: $OUTPUT"
EOF

chmod 0750 /usr/local/sbin/soc-block-ip
chown root:root /usr/local/sbin/soc-block-ip
echo "[+] Đã tạo /usr/local/sbin/soc-block-ip thành công."

# 2. Tạo script kiểm soát gỡ chặn IP: /usr/local/sbin/soc-unblock-ip
cat << 'EOF' > /usr/local/sbin/soc-unblock-ip
#!/usr/bin/env bash
set -euo pipefail

is_valid_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    read -r o1 o2 o3 o4 <<< "$ip"
    for oct in "$o1" "$o2" "$o3" "$o4"; do
        (( 10#$oct >= 0 && 10#$oct <= 255 )) || return 1
    done
    return 0
}

IP="${1:-}"

if [[ -z "$IP" ]]; then
    echo "ERROR: Thiếu địa chỉ IP cần gỡ chặn." >&2
    exit 1
fi

if ! is_valid_ipv4 "$IP"; then
    echo "ERROR: Địa chỉ IP '$IP' không đúng định dạng IPv4 (0-255)." >&2
    exit 1
fi

# Thử xóa cả 2 dạng cú pháp UFW
OUTPUT1=$(/usr/sbin/ufw delete deny from "$IP" to any 2>&1 || true)
OUTPUT2=$(/usr/sbin/ufw delete deny from "$IP" 2>&1 || true)

echo "SUCCESS: $OUTPUT1 | $OUTPUT2"
EOF

chmod 0750 /usr/local/sbin/soc-unblock-ip
chown root:root /usr/local/sbin/soc-unblock-ip
echo "[+] Đã tạo /usr/local/sbin/soc-unblock-ip thành công."

# 2.5. Tạo script ngắt phiên SSH chính xác theo (user, attacker_ip): /usr/local/sbin/soc-kill-session
cat << 'EOF' > /usr/local/sbin/soc-kill-session
#!/usr/bin/env bash
set -euo pipefail

is_valid_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    read -r o1 o2 o3 o4 <<< "$ip"
    for oct in "$o1" "$o2" "$o3" "$o4"; do
        (( 10#$oct >= 0 && 10#$oct <= 255 )) || return 1
    done
    return 0
}

TARGET_USER="${1:-}"
ATTACKER_IP="${2:-}"

if [[ -z "$TARGET_USER" ]] || ! [[ "$TARGET_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    echo "ERROR: Tên tài khoản không hợp lệ." >&2
    exit 1
fi

for prot in "root" "agent_soc" "wazuh" "sshd" "daemon" "www-data"; do
    if [[ "$TARGET_USER" == "$prot" ]]; then
        echo "SECURITY ERROR: Cấm ngắt phiên tài khoản hệ thống '$TARGET_USER'." >&2
        exit 2
    fi
done

if [[ -n "$ATTACKER_IP" ]]; then
    if ! is_valid_ipv4 "$ATTACKER_IP"; then
        echo "ERROR: Địa chỉ IP nguồn '$ATTACKER_IP' không hợp lệ." >&2
        exit 1
    fi

    PROTECTED_IPS=("127.0.0.1" "192.168.56.1" "192.168.56.20" "192.168.56.101" "10.0.2.2" "192.168.56.254")
    for host_ip in $(hostname -I 2>/dev/null || true); do
        PROTECTED_IPS+=("$host_ip")
    done
    for prot in "${PROTECTED_IPS[@]}"; do
        if [[ "$ATTACKER_IP" == "$prot" ]]; then
            echo "SECURITY ERROR: Cấm ngắt phiên SSH từ IP quản trị được bảo vệ '$ATTACKER_IP'." >&2
            exit 2
        fi
    done

    KILLED_COUNT=0

    # 1. Tìm đúng TTY & PID của cặp (TARGET_USER, ATTACKER_IP) qua `who -u`
    while read -r TTY PID; do
        if [[ -n "${TTY:-}" ]] && [[ "$TTY" =~ ^pts/[0-9]+$ ]]; then
            /usr/bin/pkill -KILL -t "$TTY" 2>/dev/null || true
            KILLED_COUNT=$((KILLED_COUNT + 1))
        fi
        if [[ -n "${PID:-}" ]] && [[ "$PID" =~ ^[0-9]+$ ]]; then
            /usr/bin/kill -KILL "$PID" 2>/dev/null || true
        fi
    done < <(who -u 2>/dev/null | awk -v u="$TARGET_USER" -v ip="($ATTACKER_IP)" '$1==u && index($0, ip)>0 {print $2, $(NF-1)}')

    # 2. Kiểm tra thêm tiến trình sshd đang giữ socket TCP từ ATTACKER_IP (kể cả phiên non-PTY)
    while read -r SPID; do
        if [[ -n "${SPID:-}" ]] && [[ "$SPID" =~ ^[0-9]+$ ]]; then
            OWNER=$(ps -o user= -p "$SPID" 2>/dev/null | xargs || true)
            if [[ "$OWNER" == "$TARGET_USER" ]]; then
                /usr/bin/kill -KILL "$SPID" 2>/dev/null || true
                KILLED_COUNT=$((KILLED_COUNT + 1))
            fi
        fi
    done < <(ss -tnp state established "( sport = :22 )" 2>/dev/null | awk -v ip="${ATTACKER_IP}:" 'index($0, ip)>0 {while (match($0, /pid=[0-9]+/)) {print substr($0, RSTART+4, RLENGTH-4); $0=substr($0, RSTART+RLENGTH)}}' | sort -u)

    echo "SUCCESS: Terminated ${KILLED_COUNT} targeted session handle(s) for user '$TARGET_USER' from IP '$ATTACKER_IP'"
    exit 0
fi

/usr/bin/pkill -KILL -u "$TARGET_USER" sshd 2>/dev/null || true
echo "SUCCESS: Terminated SSH sessions for user '$TARGET_USER'"
EOF

chmod 0750 /usr/local/sbin/soc-kill-session
chown root:root /usr/local/sbin/soc-kill-session
echo "[+] Đã tạo /usr/local/sbin/soc-kill-session thành công."

# 3. Cập nhật cấu hình sudoers tối thiểu: /etc/sudoers.d/soc_agent_ufw
cat << 'EOF' > /etc/sudoers.d/soc_agent_ufw
# Đặc quyền tối thiểu cho agent_soc (Least Privilege Guardrails)
agent_soc ALL=(ALL) NOPASSWD: /usr/local/sbin/soc-block-ip, /usr/local/sbin/soc-unblock-ip, /usr/local/sbin/soc-kill-session, /usr/sbin/ufw status numbered, /usr/sbin/ufw status
EOF

chmod 0440 /etc/sudoers.d/soc_agent_ufw
chown root:root /etc/sudoers.d/soc_agent_ufw
echo "[+] Đã cập nhật /etc/sudoers.d/soc_agent_ufw thành công."

echo ""
echo "=========================================================================="
echo "🎉 THIẾT LẬP HOÀN TẤT! Máy chủ Lab đã được bảo vệ bởi Defense-in-Depth."
echo "Tài khoản agent_soc KHÔNG THỂ chạy lệnh ufw disable/reset tự do."
echo "=========================================================================="
