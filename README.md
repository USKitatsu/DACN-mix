# SentinelXDR - Hệ thống phòng thủ đa tầng kết hợp XAI (SHAP) và tác tử AI tự trị phản ứng sự cố mạng

Dự án dự thi **HUTECH IT Got Talent 2026** (Bảng A: An ninh mạng / Cybersecurity), hợp nhất và nâng cấp từ hai đồ án chuyên ngành độc lập của Khoa Công nghệ Thông tin, Trường Đại học Công nghệ TP.HCM (HUTECH):

- **Lê Đức Thắng** (Nhóm trưởng, MSSV `2380602073`, Lớp `23DTHD7`): lõi NIDS nhẹ `RT-IoT2022` (`XGBoost E2` + `Exact TreeSHAP`).
- **Ngô Duy Tiến** (MSSV `2380602228`, Lớp `23DTHD7`): hệ thống `AI SOC Agent` (`Wazuh` + `Kill-Chain Correlator` + `Local Ollama ReAct` + `UFW Guardrails`).
- **Video Demo Live Lab (End-to-End):** https://youtu.be/ZYuTyxpLqso

> Ghi chú nguồn gốc: Toàn bộ mã nguồn hợp nhất phát triển độc lập trong kho mã nguồn `DACN-mix` (nhánh `backup/baseline-ngo-duy-tien` lưu nguyên trạng repo gốc của đồng đội). Thư mục đồ án riêng `Lightweight_IDS` không bị chỉnh sửa.

---

## 1. Kiến trúc phòng thủ đa tầng (Cross-Layer Dual-AI XDR)

```text
Lưu lượng mạng (Nmap, hping3, ARP MITM)       Nhật ký máy chủ (auth.log, sudo, FIM)
                 │                                              │
                 ▼                                              ▼
  [Tầng 0 - NIDS Sensor]                           [Wazuh 4.9.2 Manager]
  Scapy / PCAP / CSV                               custom-ai-soc integration
  XGBoost E2 (3,72 MB) + Exact TreeSHAP                         │
                 │                                              │
                 ▼ POST /api/v1/nids-alert                      ▼ POST /api/v1/wazuh-alert
         ┌───────────────────────────────────────────────────────────────────┐
         │   Unified HTTPS Webhook :5000 (TLS + X-SOC-Token + IP ACL)        │
         │                               │                                   │
         │                               ▼                                   │
         │   [Tầng 1 - Thời gian thực, xác định]                             │
         │   KillChainCorrelator (Stage 0 -> Stage 3)                        │
         │   • Nối Nmap/DoS/MITM tầng mạng vào SSH/sudo/FIM                  │
         │   • Chống rải mật khẩu phân tán liên-IP (T1110.003)               │
         │   • Domain-Shift Guard (chống chặn nhầm HTTP/ICMP từ RT-IoT2022)  │
         │   • Hủy miễn trừ Anti-Lockout khi IP có trinh sát NIDS thật       │
         │                               │                                   │
         │          ┌────────────────────┴────────────────────┐              │
         │          ▼                                         ▼              │
         │   [PolicyEngine + Guardrails]         [Tầng 2 - Local Ollama LLM] │
         │   PROTECTED_IPS, TTL 15 phút,         qwen3:4b ReAct (On-Prem)    │
         │   Rate Limit, SSH Key Pinning         7 công cụ Zero-Trust        │
         │   sudoers wrapper đặc quyền tối thiểu (gồm query_nids_shap_flows) │
         └──────────┬─────────────────────────────────────────┬──────────────┘
                    ▼                                         ▼
        UFW & soc-kill-session (Ubuntu)         SentinelXDR Cockpit (:8501)
                                                Biểu đồ TreeSHAP + ReAct Trace
```

### Điểm nâng cấp cốt lõi so với từng đồ án riêng lẻ
1. **Lấp điểm mù đơn tầng (`Stage 0 -> Stage 3`):** cảnh báo `Nmap` (`T1595.002`), `SYN Flood` / `Slowloris` (`T1498`), `ARP_poisioning` (`T1557.002`) từ Tầng 0 được đưa trực tiếp vào bộ tương quan chuỗi tấn công của máy chủ.
2. **XAI kết hợp Agentic AI:** `Exact TreeSHAP` tính trên lõi C++ của `xgb.Booster` (không phụ thuộc `scikit-learn`) theo thang **`raw margin`** (sai số cộng tính `< 1e-4`), cung cấp bằng chứng trực tiếp cho tác tử `qwen3:4b` qua công cụ chỉ đọc `query_nids_shap_flows`. *(Ghi chú khoa học: giá trị SHAP phản ánh đóng góp lên raw margin, không diễn giải thành xác suất phần trăm hay quan hệ nhân quả).*
3. **Vá hạn chế thực nghiệm:** bổ sung phát hiện **Distributed Botnet Password Spraying (`T1110.003`)** theo bộ đếm trượt `target_user` liên-IP (`>= 3` IP khác nhau, `>= 6` lần sai trong `300s`), đồng thời thêm **Domain-Shift Guard** để tránh chặn nhầm lưu lượng ICMP/HTTP đơn lẻ trên máy chủ Linux.
4. **Phòng vệ chiều sâu 6 lớp:** HTTPS TLSv1.2+ Fail-Closed Token, IP ACL, bọc `<untrusted_tool_output>` chống Prompt Injection, `PolicyEngine` bảo vệ `PROTECTED_IPS` (gồm cả `192.168.56.1`, `192.168.56.20`, `192.168.56.101` và biến động `SSH_HOST`/`WEBHOOK_HOST`), TTL tự gỡ chặn 15 phút, và wrapper `sudoers` đặc quyền tối thiểu.

---

## 2. Kết quả kiểm chứng thực nghiệm

### 2.1. Lõi NIDS tầng mạng (`RT-IoT2022 E2`, dữ liệu kiểm thử độc lập)
| Chỉ số | Mô hình nền `E1` (82 đặc trưng gốc / 93 cột) | Mô hình chọn `E2` (40 đặc trưng gốc / 49 cột) |
| :--- | :---: | :---: |
| Test Macro-F1 | `0,9623` | **`0,9692`** |
| Test MCC | `0,9953` | **`0,9943`** |
| Test FPR (% Benign báo nhầm) | `0,76%` | **`0,96%`** |
| Kích thước tệp `.ubj` | `4,14 MB` | **`3,72 MB`** |
| Tiền xử lý 1 mẫu (NumPy `float32`) | - | **`0,0369 ms`** (giảm ~348 lần so với Pandas/sklearn) |

### 2.2. Đối chứng 26 kịch bản (`scripts/compare_wazuh_vs_agent.py --cross-layer`)
| Phương pháp | Xử lý đúng (26 kịch bản) | Attack Recall (16 ca tấn công) | Hành động sai (FP / FN) |
| :--- | :---: | :---: | :---: |
| Playbook tĩnh (Wazuh Active Response, mô phỏng) | `42,3% (11/26)` | `31,2% (5/16)` | `15 (4 / 11)` |
| **SentinelXDR (Cross-Layer Dual-AI, Tầng 0/1)** | **`96,2% (25/26)`** | **`100,0% (16/16)`** | **`1 (1 / 0)`** |

- Thời gian quyết định logic Tầng 1 trung bình: **`~6,4 ms`** (chưa tính độ trễ truyền mạng và thực thi SSH/UFW trên máy ảo).
- Hạn chế giữ nguyên trung thực: ca biên `E3_ADMIN_EXTREME_TYPO_12X` (quản trị viên gõ sai 12 lần trong 5 phút, vượt trần an toàn `10` lần) vẫn tạm chặn 15 phút để phòng ngừa dò chậm mạo danh.

### 2.3. Kiểm thử tự động & an toàn mã nguồn
- Unit & Integration tests (`tests/`): **102/102 PASS** (gồm 11 bài tích hợp xuyên tầng `tests/test_cross_layer_xdr.py`, Domain-Shift Guard và Dynamic Protected IPs).
- Quy tắc phát hiện (`tests/test_detection_rules.py`): **11 PASS, 0 FAIL**.
- Kiểm toán rò rỉ bí mật (`scripts/security_audit.py`): **100% an toàn (`0` rò rỉ)**.

---

## 3. Hướng dẫn chạy nhanh

### Cài đặt môi trường (Windows)
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Chế độ A: Trình diễn nhanh 1-Click Replay (không cần máy ảo)
```powershell
.\.venv\Scripts\python.exe cli.py replay-xdr --reset
.\.venv\Scripts\python.exe cli.py ui
```
Mở trình duyệt tại `http://localhost:8501`. *(Chế độ này chạy thật lõi `E2.ubj` + `Exact TreeSHAP` trên mẫu `rt_test_sample_100.csv`, còn chuỗi sự kiện Wazuh/ReAct là kịch bản phát lại có gắn nhãn `Replay Showcase`).*

### Chế độ B: Live Lab thật (VirtualBox Clone + Wazuh Manager + Local Ollama)
1. **Trên Windows Coordinator (`192.168.56.1`):**
   - Tạo `.env` từ `.env.example` (đặt `WEBHOOK_AUTH_TOKEN`, `SSH_HOST=192.168.56.20`, `WEBHOOK_TLS_ENABLED=true`).
   - Sinh chứng chỉ TLS: `.\.venv\Scripts\python.exe scripts\generate_webhook_tls.py --host 192.168.56.1`.
   - Mở Firewall cổng `5000` (PowerShell Admin): `powershell -ExecutionPolicy Bypass -File scripts\setup_windows_firewall.ps1`.
   - Bật Ollama (`ollama pull qwen3:4b`), rồi chạy song song 2 cửa sổ:
     - `.\.venv\Scripts\python.exe cli.py listen --tls`
     - `.\.venv\Scripts\python.exe cli.py ui`
2. **Trên Ubuntu Linked Clone (`Ubuntu-SentinelXDR`, `192.168.56.20`):**
   - Cài `wazuh-manager`, chạy `sudo bash scripts/setup_lab_guardrails.sh` và `sudo bash scripts/setup_wazuh_integration.sh 192.168.56.1 5000 <TOKEN> /var/ossec/etc/soc-webhook-cert.pem`.
   - Bật cảm biến NIDS trực tiếp (bỏ qua cổng quản trị `5000, 8000, 8501` và IP điều phối `192.168.56.1`):
     ```bash
     sudo .venv/bin/python nids/soc_bridge.py --live enp0s8 --webhook https://192.168.56.1:5000/api/v1/nids-alert --token <TOKEN> --insecure
     ```

---

## 4. Cấu trúc thư mục chính

- `nids/`: lõi suy luận `XGBoost E2` (`xgb.Booster`), `Exact TreeSHAP`, bộ trích xuất luồng `Scapy` và cầu nối `soc_bridge.py`.
- `integrations/`: Webhook HTTPS hợp nhất (`/api/v1/nids-alert`, `/api/v1/wazuh-alert`) và thông báo Gmail SMTP.
- `core/`: `KillChainCorrelator` xuyên tầng, `PolicyEngine` xác định và tác tử `ReAct` (`agent.py`).
- `telemetry/`: 7 công cụ chỉ đọc Zero-Trust (gồm `query_nids_shap_flows`) và wrapper SSH/UFW.
- `app.py` & `index.html`: giao diện giám sát hợp nhất `SentinelXDR Cockpit`.
- `scripts/`: kịch bản thiết lập Guardrails, tích hợp Wazuh, tạo TLS, kiểm toán bảo mật và đối chứng 26 kịch bản.
- `tests/`: bộ kiểm thử tự động 102 bài.

---

## 5. Lệnh kiểm chứng

```powershell
.\.venv\Scripts\python.exe -m unittest discover tests
.\.venv\Scripts\python.exe tests\test_detection_rules.py
.\.venv\Scripts\python.exe scripts\compare_wazuh_vs_agent.py --cross-layer
.\.venv\Scripts\python.exe scripts\security_audit.py
```
