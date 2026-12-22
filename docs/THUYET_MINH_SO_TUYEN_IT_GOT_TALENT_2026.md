# BẢN THUYẾT MINH Ý TƯỞNG & SẢN PHẨM DỰ THI
## HUTECH IT GOT TALENT 2026 — BẢNG A: AN NINH MẠNG / CYBERSECURITY

> **Tên đề tài:** `SentinelXDR - Hệ thống phòng thủ đa tầng kết hợp XAI (SHAP) và tác tử AI tự trị phản ứng sự cố mạng`  
> **Đội thi:** Lê Đức Thắng (Nhóm trưởng — MSSV `2380602073`, Lớp `23DTHD7`) & Ngô Duy Tiến (MSSV `2380602228`, Lớp `23DTHD7`)  
> **Đơn vị:** Khoa Công nghệ Thông tin — Trường Đại học Công nghệ TP.HCM (HUTECH)  
> **Mã nguồn dự án:** Bản nâng cấp hợp nhất tại nhánh làm việc `DACN-mix` (từ `Lightweight_IDS` & `DACN-NgoDuyTien-2380602228`)

---

## 1. Đặt vấn đề & Tính cấp thiết

Các doanh nghiệp vừa và nhỏ (SME), phòng thí nghiệm trường đại học và hạ tầng nội bộ thường đối mặt với hai nghịch lý lớn trong vận hành an ninh mạng (SOC):

1. **Điểm mù đơn tầng (Single-Layer Blind Spot):**
   - Các hệ thống **SIEM/HIDS** (như Wazuh đọc `/var/log/auth.log` và `sudo`/`FIM`) không quan sát được lưu lượng tầng mạng (L2/L3/L4) như trinh sát cổng `Nmap`, `SYN Flood`, `Slowloris`, hay giả mạo `ARP Poisoning`.
   - Ngược lại, các mô hình **NIDS học máy** phát hiện lưu lượng bất thường rất nhanh nhưng mang tính thụ động, không thấy hành vi hậu xâm nhập trong hệ điều hành (đăng nhập thành công, leo quyền `sudo`, tạo tài khoản cửa hậu, sửa `cron`) và không có cơ chế tự động cô lập an toàn.
2. **Đánh đổi giữa tốc độ chặn, báo giả và quyền riêng tư dữ liệu:**
   - Luật tĩnh (*Static Active Response*) chặn nhanh nhưng dễ khóa nhầm quản trị viên gõ sai mật khẩu và bỏ lọt tấn công chậm (*Low-and-Slow*) hoặc rải mật khẩu phân tán (*Botnet Password Spraying*).
   - Đẩy nhật ký thô lên API LLM đám mây tiềm ẩn nguy cơ rò rỉ dữ liệu nhạy cảm, chi phí định kỳ cao và rủi ro bị tấn công chèn chỉ thị gián tiếp (**OWASP LLM01: Prompt Injection**).

**SentinelXDR** giải quyết đồng thời hai nghịch lý trên bằng cách hợp nhất **NIDS nhẹ có thể giải thích (XGBoost E2 + Exact TreeSHAP)** với **tác tử AI SOC cục bộ (Wazuh 4.9.2 + Local Ollama ReAct + Guardrails xác định)**.

---

## 2. Kiến trúc hệ thống & Điểm sáng tạo công nghệ

```mermaid
flowchart TD
    Attacker["Nguồn tấn công (Nmap, hping3, Hydra, SSH, Sudo)"]
    subgraph Sensors["Tầng thu thập đa lớp"]
        NIDS["NIDS Sensor: Scapy/PCAP/CSV + XGBoost E2 (3,7 MB) + Exact TreeSHAP"]
        Wazuh["Wazuh 4.9.2 SIEM: auth.log, sudo, FIM (syscheck)"]
    end
    subgraph Core["SentinelXDR Coordinator (On-Premises, 100% cục bộ)"]
        WH["Unified HTTPS Webhook :5000 (Fail-Closed Token + IP ACL + Schema Check)"]
        T1["Tầng 1 thời gian thực: 5-Stage Kill-Chain FSM + Cross-IP Spray Guard + Anti-Lockout"]
        PE["PolicyEngine xác định (PROTECTED_IPS, TTL 15p, Rate Limit)"]
        T2["Tầng 2 bất đồng bộ: Ollama qwen3:4b ReAct + 7 công cụ chỉ đọc Zero-Trust"]
        UI["Unified Web Cockpit (TreeSHAP Bar Chart + ReAct Trace + HITL)"]
    end
    Target["Máy chủ Linux Ubuntu 24.04 (UFW & soc-kill-session)"]

    Attacker --> NIDS
    Attacker --> Wazuh
    NIDS -->|"POST /api/v1/nids-alert (Nhãn + Top-8 TreeSHAP)"| WH
    Wazuh -->|"POST /api/v1/wazuh-alert"| WH
    WH --> T1
    T1 --> PE
    PE -->|"SSH Key Pinning (Đặc quyền tối thiểu)"| Target
    T1 -->|"Post-Containment / Gray Zone"| T2
    T2 -->|"query_nids_shap_flows & 6 công cụ Live Forensics"| Target
    T1 --> UI
    T2 --> UI
```

### 4 điểm đột phá cốt lõi
1. **Hợp nhất chuỗi tấn công xuyên tầng (`Stage 0 → Stage 3`):** Nối trực tiếp cảnh báo trinh sát mạng (`Nmap` — `T1595.002`), từ chối dịch vụ (`SYN Flood`/`Slowloris` — `T1498`), MITM (`ARP_poisioning` — `T1557.002`) vào chuỗi SSH (`T1110`/`T1078`), leo quyền `sudo` (`T1548.003`) và duy trì truy cập `cron`/FIM (`T1053.003`).
2. **AI Kép (Dual-Explainable AI — XAI + Agentic AI):**
   - **XGBoost E2 + Exact TreeSHAP** phân loại luồng mạng với độ trễ mili-giây và sinh đóng góp đặc trưng toán học trên *raw margin* (không bịa đặt). *(Ghi chú khoa học: giá trị TreeSHAP biểu diễn đóng góp trên thang raw margin, không diễn giải thành % xác suất hay quan hệ nhân quả).*
   - **Local LLM ReAct (`qwen3:4b` qua Ollama)** sử dụng **7 công cụ chỉ đọc Zero-Trust** (mới bổ sung `query_nids_shap_flows`) để đối chiếu chéo bằng chứng mạng và máy chủ, sinh kết luận điều tra tiếng Việt mạch lạc.
3. **Liên kết an toàn Anti-Lockout & Chống Botnet Spray liên-IP:**
   - Hủy ngay miễn trừ "Admin gõ nhầm mật khẩu" nếu IP nguồn đã có tiền sử quét mạng NIDS (`Nmap`/DoS/MITM).
   - Bổ sung bộ đếm trượt toàn cục theo `target_user` để phát hiện **Distributed Botnet Password Spraying (`T1110.003`)** (`>= 3` IP khác nhau, `>= 6` lần sai trong `300s`), vá trực tiếp hạn chế thực nghiệm của phiên bản tiền nhiệm.
4. **Phòng vệ chiều sâu cho AI Agent & Triển khai 100% On-Premises:** Giữ nguyên **6 lớp Guardrails** độc lập với LLM (TLSv1.2+ Fail-Closed Token, bọc `<untrusted_tool_output>`, `PolicyEngine` bảo vệ `PROTECTED_IPS`, TTL tự gỡ chặn 15 phút, `sudoers` wrapper đặc quyền tối thiểu + `soc-kill-session` đúng cặp `(user, IP)`, chống vòng lặp SOAR).

---

## 3. Kết quả kiểm chứng thực nghiệm (số liệu thực đo)

### 3.1. Chất lượng mô hình phát hiện xâm nhập tầng mạng (`RT-IoT2022 E2`)
| Chỉ số | Toàn bộ đặc trưng (`E1`: 82 đặc trưng gốc / 93 cột mã hóa) | **Mô hình chọn (`E2`: 40 đặc trưng gốc / 49 cột mã hóa)** |
| :--- | :---: | :---: |
| **Test Macro-F1** | `0.9623` | **`0.9692`** |
| **Test MCC** | `0.9953` | **`0.9943`** |
| **Test FPR (% Benign báo nhầm)** | `0.76%` | **`0.96%`** |
| **Test Accuracy** | `99.81%` | **`99.78%`** |
| **Kích thước tệp mô hình** | `4.14 MB` | **`3.72 MB`** *(giảm 51% số đặc trưng gốc)* |

*Nguồn: `Lightweight_IDS/models/rt_iot2022/test_summary.csv` và kiểm tra độc lập bằng `nids/models/rt_iot2022/E2.ubj` (chạy trực tiếp bằng `xgb.Booster`, không phụ thuộc `scikit-learn`).*

### 3.2. So sánh đối chứng 26 kịch bản (`scripts/compare_wazuh_vs_agent.py --cross-layer`)
| Phương pháp | Xử lý đúng (26 kịch bản) | Recall tấn công (16 ca tấn công) | Hành động sai (FP / FN) |
| :--- | :---: | :---: | :---: |
| **Playbook cố định (Wazuh Active Response, mô phỏng)** | `42.3% (11/26)` | `31.2% (5/16)` | `15 (4 / 11)` |
| **SentinelXDR (Cross-Layer Dual-AI, Tầng 0/1)** | **`96.2% (25/26)`** | **`100.0% (16/16)`** | **`1 (1 / 0)`** |

- **Thời gian quyết định logic Tầng 1:** trung bình **`6.36 ms`** (chưa tính độ trễ truyền mạng và thực thi SSH/UFW ~3–5s trên máy ảo thật).
- **Cải tiến nổi bật so với bản gốc:** Phát hiện trọn vẹn **Botnet Password Spraying liên-IP (`E1`)** và **6/6 kịch bản xuyên tầng NIDS + HIDS (`F1–F6`)**, giữ **0%** chặn nhầm trên toàn bộ IP bảo vệ (`PROTECTED_IPS`) và phiên quản trị SSH Key.
- **Minh bạch hạn chế còn lại (1/26):** Ca biên `E3_ADMIN_EXTREME_TYPO_12X` (Admin gõ sai liên tiếp 12 lần vượt trần an toàn `N_max = 10` trong 5 phút) vẫn chủ động chặn tạm 15 phút để ưu tiên an toàn trước nguy cơ dò chậm mạo danh.
- *Lưu ý phương pháp:* Bộ đối chứng 26 kịch bản trên chạy mã nguồn thật của Tầng 0 (XGBoost E2 + TreeSHAP thật trên mẫu `rt_test_sample_100.csv`) và Tầng 1 (`KillChainCorrelator` + `PolicyEngine`, UFW `test_mode`). Playbook cố định là mô phỏng quy tắc tĩnh Wazuh.

### 3.3. Kiểm thử tự động & Kiểm toán bảo mật mã nguồn
- **Bộ kiểm thử tự động (`tests/`):** **102/102 bài unit & integration test PASS** (gồm 91 bài gốc + 11 bài kiểm thử xuyên tầng `tests/test_cross_layer_xdr.py`) và **11/11 PASS** quy tắc phát hiện (`tests/test_detection_rules.py`).
- **Kiểm toán bảo mật (`scripts/security_audit.py`):** **100% an toàn (`0` rò rỉ Secret / Private Key)**.

---

## 4. Khả năng ứng dụng thực tiễn & Lộ trình phát triển

- **Đối tượng ứng dụng:** SME, trường đại học, trung tâm dữ liệu nội bộ cần giám sát an ninh mạng 24/7 với chi phí phần cứng thấp (không tốn phí API cloud, bảo toàn dữ liệu nhật ký nội bộ).
- **Tính sẵn sàng trình diễn:** Hỗ trợ song song cả **Live Lab 3 máy** (`Kali` → `Ubuntu Wazuh` → `Windows`) lẫn **1-Click Offline Replay (`cli.py replay-xdr`)** chạy ngay trên một laptop Windows duy nhất.
- **Hướng nâng cấp tiếp theo:** Mở rộng hỗ trợ Windows Event Log/Sysmon, tích hợp tra cứu IOC (AbuseIPDB/MISP), RAG playbook NIST SP 800-61 nội bộ, và tín hiệu MFA/SSO để xử lý ca biên `E3`.

---

## 5. Dàn ý Slide thuyết trình (12 trang — chia vai 50/50)

| Slide | Nội dung trọng tâm | Người trình bày |
| :---: | :--- | :--- |
| 1 | Trang bìa: Tên đề tài `SentinelXDR`, bảng thi A, 2 thành viên | Lê Đức Thắng |
| 2 | Bài toán thực tiễn & điểm mù giữa NIDS và SIEM/HIDS truyền thống | Lê Đức Thắng |
| 3 | Kiến trúc tổng thể Cross-Layer Dual-AI XDR (sơ đồ 2 mặt trận + 2 tầng) | Ngô Duy Tiến |
| 4 | Tầng 0 NIDS nhẹ: lựa chọn đặc trưng MI (`82 -> 40`) & kết quả `RT-IoT2022 E2` | Lê Đức Thắng |
| 5 | Giải thích minh bạch với **Exact TreeSHAP** (raw margin, ví dụ `Nmap` & `SYN Flood`) | Lê Đức Thắng |
| 6 | Tầng 1 tương quan xuyên tầng (`Stage 0 -> Stage 3`), vá lỗi `E1` Botnet Spray | Ngô Duy Tiến |
| 7 | Cơ chế chống khóa nhầm `Anti-Lockout`, `Trusted Admin Shell Guard` & liên kết NIDS | Ngô Duy Tiến |
| 8 | Tầng 2 tác tử **Local LLM ReAct** (`qwen3:4b`) + 7 công cụ Zero-Trust (`query_nids_shap_flows`) | Ngô Duy Tiến |
| 9 | 6 lớp phòng vệ **OWASP LLM01/LLM06** & thực thi `UFW` / `soc-kill-session` | Ngô Duy Tiến |
| 10 | **Demo trực tiếp:** `SentinelXDR Cockpit` (biểu đồ TreeSHAP + ReAct + chặn UFW + bảo vệ Admin) | Thắng & Tiến |
| 11 | Kết quả đối chứng **26 kịch bản** (`96.2%` vs `42.3%`), 102/102 test PASS & hạn chế `E3` | Lê Đức Thắng |
| 12 | Giá trị ứng dụng, hướng phát triển & lời cảm ơn / Hỏi–đáp | Thắng & Tiến |
