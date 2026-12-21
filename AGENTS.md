# AGENTS.md — SentinelXDR (`DACN-mix`)

Hướng dẫn và quy tắc làm việc cho dự án **SentinelXDR - Hệ thống phòng thủ đa tầng kết hợp XAI (SHAP) và tác tử AI tự trị phản ứng sự cố mạng** (HUTECH IT Got Talent 2026 — Bảng A: An ninh mạng / Cybersecurity).

- Đội thi: Lê Đức Thắng (Nhóm trưởng — MSSV `2380602073`, Lớp `23DTHD7`) & Ngô Duy Tiến (MSSV `2380602228`, Lớp `23DTHD7`).
- Khoa Công nghệ Thông tin, Trường Đại học Công nghệ TP.HCM (HUTECH).

## 1. Ranh giới cô lập bất biến (Isolation Boundary)

- **Thư mục đồ án riêng `c:\Data\homework\doancn\Lightweight_IDS` là CHỈ ĐỌC / BẤT BIẾN.** Tuyệt đối không tạo, sửa, xóa tệp hay thay đổi trạng thái Git trong đó khi làm việc với `DACN-mix`.
- **Máy ảo gốc của `Lightweight_IDS` trên VirtualBox phải giữ nguyên bản.** Mọi cài đặt `wazuh-manager`, `agent_soc`, `soc-block-ip`, `soc-kill-session` của SentinelXDR chỉ thực hiện trên máy ảo **Linked Clone riêng (`Ubuntu-SentinelXDR`)**.
- Repo gốc của đồng đội (`dziti3n/DACN-NgoDuyTien-2380602228`) không bị ảnh hưởng; nhánh `backup/baseline-ngo-duy-tien` trong `DACN-mix` lưu trạng thái gốc để đối chiếu.
- Mọi thay đổi mã nguồn, quy tắc, cấu hình `.env` và chứng chỉ TLS chỉ nằm bên trong `c:\Data\homework\doancn\DACN-mix`.

## 2. Quy tắc an toàn & vận hành Live Lab

1. **Bảo vệ IP sống còn (`PROTECTED_IPS`):**
   - Luôn bảo vệ `127.0.0.1`, `::1`, `192.168.56.1` (Windows Coordinator), `192.168.56.20` & `192.168.56.101` (Ubuntu Lab Server), `10.0.2.2`, `192.168.56.254` và biến động `SSH_HOST` / `WEBHOOK_HOST` đọc từ `.env`.
   - Cả `core/policy_engine.py` lẫn wrapper `sudoers` trên Ubuntu (`/usr/local/sbin/soc-block-ip`, `/usr/local/sbin/soc-kill-session`) đều phải từ chối tác động vào các IP này.
2. **Bảo vệ lệch miền (`Domain-Shift Guard`):**
   - Cảnh báo `ARP_poisioning` đơn lẻ từ mô hình `RT-IoT2022 E2` trên lưu lượng ICMP hoặc HTTP/HTTPS (`dst_port` trong `80, 443, 8000, 8080, 8443` hoặc `service` trong `http, https, ssl`, `confidence < 0.95`, `burst_flows < 3`) trên máy chủ Linux phải chuyển sang `DEFER_TO_LLM`: không tự động `FAST_BLOCK` và không thêm vào `nids_attack_labels` (giữ nguyên quyền miễn trừ `Anti-Lockout` cho quản trị viên).
3. **Chống vòng lặp SOAR trên cảm biến NIDS:**
   - `nids/soc_bridge.py --live` mặc định bỏ qua các cổng quản trị (`5000, 8000, 8501`) và IP máy điều phối `WEBHOOK_HOST` (`192.168.56.1`) để truy vấn SSH Forensics của `agent_soc` không tự sinh cảnh báo NIDS giả.
4. **Quản lý bí mật (Zero Secret Leakage):**
   - Tuyệt đối không commit `.env`, khóa SSH (`soc_agent_key*`), chứng chỉ (`certs/`, `*.pem`, `*.key`), dữ liệu runtime (`runs/*.json*`, `runs/*.db*`).
   - Không ghi token/khóa thật vào mã nguồn, tài liệu hay lịch sử Git. Kiểm tra bằng `scripts/security_audit.py` phải đạt `0` rò rỉ.
5. **Trung thực dữ liệu & văn phong học thuật:**
   - Giá trị **Exact TreeSHAP** được tính trên thang **`raw margin` (log-odds)** với sai số cộng tính `< 1e-4`; không diễn giải thành `%` xác suất chắc chắn hay bằng chứng nhân quả.
   - Phân biệt rõ chế độ chạy **Live Lab thật** (Wazuh Webhook + Scapy NIDS + Local Ollama `qwen3:4b` + UFW thật) với chế độ **Replay Showcase** (`cli.py replay-xdr`).
   - Tài liệu thuyết minh tiếng Việt dùng dấu phẩy thập phân (`0,9692`, `96,2%`, `6,36 ms`), dấu chấm hàng nghìn (`123.117`), trung thực về hạn chế thực nghiệm (ca biên `E3_ADMIN_EXTREME_TYPO_12X`, lệch miền `RT-IoT2022`).

## 3. Lệnh kiểm chứng bắt buộc trước khi push

```powershell
.\.venv\Scripts\python.exe -m unittest discover tests
.\.venv\Scripts\python.exe tests\test_detection_rules.py
.\.venv\Scripts\python.exe scripts\compare_wazuh_vs_agent.py --cross-layer
.\.venv\Scripts\python.exe scripts\security_audit.py
git -C "c:\Data\homework\doancn\Lightweight_IDS" status --porcelain
```
