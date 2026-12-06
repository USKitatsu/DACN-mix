# 📋 BÁO CÁO TIẾN ĐỘ TUẦN 7 – 8
### Đề tài: **Xây dựng hệ thống Single-Agent AI tự trị hỗ trợ giám sát, truy vết và tự động điều phối phản ứng sự cố an ninh mạng**
**Nhóm:** Nhóm 13 | **Sinh viên thực hiện:** Ngô Duy Tiến | **Thời gian:** Tuần 7 – 8 (23/11/2026 – 04/12/2026)

---

## 1. TỔNG HỢP KHẮC PHỤC CÁC GÓP Ý CỦA GIẢNG VIÊN

| Góp ý của Giảng viên (Tuần 6 – 7) | Thay đổi đã thực hiện trong mã nguồn |
| :--- | :--- |
| **1. `requirements.txt` vẫn còn `google-genai` dù đã chạy Ollama** | ✅ Đã gỡ bỏ hoàn toàn `google-genai>=2.30.0` khỏi [`requirements.txt`](requirements.txt) và xóa alias cũ `GeminiClient` trong [`core/llm_client.py`](core/llm_client.py). |
| **2. Mặc định chỉ cho 1 lần gọi tool (`MAX_STEPS=1`) nên chưa thành vòng lặp; Prompt còn cấm suy luận** | ✅ Nâng [`core/agent.py`](core/agent.py) lên `MAX_STEPS = 3`, `MIN_STEPS = 2` (tùy chỉnh qua `MAX_INVESTIGATION_STEPS` / `MIN_INVESTIGATION_STEPS`) kèm cơ chế nhắc khi mô hình định kết luận sớm.<br>✅ Xóa bỏ quy tắc cấm chain-of-thought trong `SYSTEM_PROMPT`; bắt buộc trường `"thought"` tiếng Việt ở mọi bước gọi công cụ và bước kết luận.<br>✅ Chuyển [`core/llm_client.py`](core/llm_client.py) sang endpoint gốc `/api/chat` của Ollama (`format="json"`, `num_ctx=4096`) giúp mô hình dừng ngay sau dấu `}` (giảm thời gian 1 ca ReAct 3 bước từ ~5 phút xuống **~77 giây**, triệt tiêu lỗi cắt cụt JSON).<br>✅ Cập nhật [`integrations/wazuh_listener.py`](integrations/wazuh_listener.py) và [`integrations/notifier.py`](integrations/notifier.py) in trực tiếp chuỗi suy luận + các công cụ đã gọi ra Terminal và nhúng vào Email HTML. |
| **3. Sửa lỗi thực tế phát hiện khi rà soát log Tuần 6** | ✅ Phát hiện từ `runs/wazuh_alerts.jsonl` Tuần 6: `wazuh-integratord` gửi **mỗi alert 2 lần** (cùng trường `id`), khiến bộ đếm sai mật khẩu bị nhân đôi làm Kịch bản 2 (Admin gõ sai) bị chặn nhầm ở Tuần 6. Đã bổ sung cơ chế lọc trùng theo `id` trong [`integrations/wazuh_listener.py`](integrations/wazuh_listener.py) và [`telemetry/tools.py`](telemetry/tools.py), đồng thời chống dồn hàng đợi Tầng 2 (mỗi IP chỉ chạy LLM cho tác vụ mới nhất). |
| **4. So sánh định lượng theo 4 chỉ số + giải thích kịch bản Agent xử lý sai** | ✅ Nâng cấp [`scripts/compare_wazuh_vs_agent.py`](scripts/compare_wazuh_vs_agent.py) (`python cli.py benchmark-compare --live-sample`): chạy mã thật Tầng 1 trên **20 kịch bản** + chạy Ollama `qwen3:4b` **thật** trên **6 kịch bản đại diện** (đủ 5 nhóm A–E), không dùng LLM giả lập. Phân tích trung thực các ca Agent xử lý sai ở Mục 3.2. |
| **5. Kịch bản Demo chạy tấn công ➔ Agent tự điều tra và xử lý** | ✅ Chuẩn hóa vận hành demo 100% thực tế trên 3 máy ảo thật qua lệnh `python cli.py listen --reset-state --tls` (đã gỡ bỏ hoàn toàn script demo mô phỏng) và hướng dẫn quay chi tiết tại [`docs/DEMO_VIDEO_GUIDE.md`](docs/DEMO_VIDEO_GUIDE.md). |
| **6. Nâng cấp sát thực tế vận hành SOC & Stitch UI dữ liệu thật (04/12/2026)** | ✅ **Tách 2 cặp khóa SSH (Least Privilege + Admin Baseline):** tạo khóa ED25519 riêng (`~/.ssh/id_ed25519`) cho `admin_duytien` trên Windows (`192.168.56.1`), giữ nguyên `soc_agent_key` của `agent_soc` và giữ `PasswordAuthentication yes` trên Ubuntu Lab để test tấn công từ Kali.<br>✅ **Trusted Admin Shell Guard & Chốt bảo vệ ngắt phiên:** cập nhật [`core/correlator.py`](core/correlator.py), [`core/policy_engine.py`](core/policy_engine.py) và [`integrations/wazuh_listener.py`](integrations/wazuh_listener.py) — khi Admin xác thực SSH Key từ `PROTECTED_IPS` (`0` lần sai mật khẩu, thuộc `baseline_sudoers`) chạy `sudo su -`, hệ thống chỉ giám sát (`DEFER_TO_LLM`), **không chặn IP và không ngắt phiên**; còn Kali (`192.168.56.10`) hay kịch bản đánh cắp khóa ngoài whitelist (`E2_STOLEN_KEY_SILENT_EXFIL`) vẫn bị chặn & ngắt phiên tức thì.<br>✅ **Web Dashboard dữ liệu thực tế:** nối lại giao diện Stitch Cockpit ([`app.py`](app.py), [`index.html`](index.html)) với dữ liệu thật trong `runs/`. |
| **7. Gia cố bảo mật toàn diện Gói B (Fail-Closed, HTTPS TLS, SQLite, Session theo IP)** | ✅ **Bảo mật kênh Webhook ([`integrations/wazuh_listener.py`](integrations/wazuh_listener.py), [`scripts/generate_webhook_tls.py`](scripts/generate_webhook_tls.py)):** gỡ bỏ Auth Token gán cứng, chuyển sang cơ chế **Fail-Closed** với `hmac.compare_digest`, khóa IP nguồn chỉ nhận `192.168.56.101` (chặn Kali `.10`), bắt buộc xác thực Token cho `GET /api/v1/alerts`, nâng lên `ThreadingHTTPServer` và hỗ trợ **HTTPS TLSv1.2+**. <br>✅ **Chuẩn hóa Zero-Trust & Host Key Pinning ([`telemetry/tools.py`](telemetry/tools.py), [`telemetry/read_logs.py`](telemetry/read_logs.py)):** bỏ `grep /var/log/auth.log` trong `inspect_user_changes()` để lấy sự kiện từ kho Wazuh SIEM (`Rule 5902`), sửa lỗi khối `Match` trong `check_ssh_config()`, và bật Paramiko `RejectPolicy` + `known_hosts`.<br>✅ **Ngắt phiên chính xác theo `(user, IP)` & Lưu SQLite:** nâng cấp `soc-kill-session` trong [`scripts/setup_lab_guardrails.sh`](scripts/setup_lab_guardrails.sh) chỉ đá đúng phiên SSH từ IP tấn công (giữ sống phiên Admin chạy song song), lưu trạng thái `KillChainCorrelator` vào SQLite (`runs/correlator_state.db`), sửa [`scripts/setup_wazuh_integration.sh`](scripts/setup_wazuh_integration.sh) chèn duy nhất 1 khối `<integration>` (kèm Rule `5403` + TLS), và bỏ chặn `tests/` khỏi `.gitignore`. |

---

## 2. MINH CHỨNG VÒNG LẶP REACT ĐA BƯỚC (LOG NGUYÊN VĂN TỪ OLLAMA `qwen3:4b`)

Đoạn log **nguyên văn** dưới đây được xuất trực tiếp ngày 04/12/2026 từ Local Ollama `qwen3:4b` trên kịch bản chuẩn hóa *(ghi chú phương pháp: mô hình LLM và mã nguồn Agent chạy thật 100%, sử dụng dữ liệu test fixture nhất quán với chuỗi sự kiện tấn công; đoạn log này sẽ được thay bằng bản log trực tiếp từ 3 VM thật sau khi quay clip YouTube)*:

```text
🧠 [NON-REAL-TIME AI TẦNG 2] Bắt đầu vòng lặp ReAct đa bước (post_containment) cho Rule 5402 / IP 192.168.56.10...
  🔁 [ReAct Bước 1/3]
     💭 Suy luận: Phát hiện tài khoản admin_duytien đã thực thi lệnh su - root thành công, đồng thời có 4 lần đăng nhập thất bại trước đó từ IP 192.168.56.10. Giả thuyết cần kiểm chứng: Liệu có dấu hiệu tampering user hoặc cấu hình SSH gây ra việc này?
     🔧 Gọi tool: query_wazuh_history({"src_ip": "192.168.56.10", "user": "admin_duytien", "lines": 200}) -> ok
  🔁 [ReAct Bước 2/3]
     💭 Suy luận: Phát hiện 4 lần đăng nhập thất bại và 1 lần đăng nhập thành công từ IP 192.168.56.10 cho tài khoản admin_duytien. Giả thuyết tiếp theo: Cấu hình SSH có thể bị thay đổi để cho phép đăng nhập bằng mật khẩu cho tài khoản này?
     🔧 Gọi tool: check_ssh_config({}) -> ok
  🔁 [ReAct Bước 3/3]
     💭 Suy luận: Phát hiện 4 lần đăng nhập thất bại và 1 lần đăng nhập thành công từ IP 192.168.56.10 cho tài khoản admin_duytien. Cấu hình SSH cho phép đăng nhập bằng mật khẩu (passwordauthentication: yes). Giả thuyết tiếp theo: Liệu có thay đổi quyền truy cập user hoặc sudoers gây ra việc này?
     🔧 Gọi tool: inspect_user_changes({}) -> ok
  🧠 [Suy luận kết luận]: Phát hiện 4 lần đăng nhập thất bại và 1 lần thành công từ IP 192.168.56.10 cho tài khoản admin_duytien. Cấu hình SSH cho phép đăng nhập mật khẩu và tài khoản này có quyền sudo.
[+] [TẦNG 2 HOÀN TẤT] Verdict=malicious_activity_likely | Severity=critical | Confidence=high | Tool Calls=3 (query_wazuh_history -> check_ssh_config -> inspect_user_changes)
```

---

## 3. SO SÁNH ĐỊNH LƯỢNG & PHÂN TÍCH CÁC KỊCH BẢN AGENT XỬ LÝ SAI

### 3.1. Bảng so sánh theo 4 chỉ số (20 kịch bản — nguồn: `runs/comparison_benchmark_live.json`)

> **Minh bạch phương pháp đo:**
> - **Playbook cố định:** mô phỏng quy tắc tĩnh `firewall-drop` của Wazuh mặc định (Rule `5712/5763/5404`, whitelist tĩnh).
> - **AI SOC Agent (Tầng 1):** chạy mã nguồn thật (`KillChainCorrelator` + `PolicyEngine`) trên đủ **20 kịch bản**; lệnh UFW chạy ở `test_mode`. Thời gian đầu-cuối thực tế (`3–5 giây`) được đo từ log máy ảo Tuần 6 (`runs/wazuh_alerts.jsonl` & `runs/audit_trail.jsonl`).
> - **AI SOC Agent (Tầng 2 ReAct):** chạy Ollama `qwen3:4b` **thật** trên **6 kịch bản đại diện** đủ 5 nhóm A–E (`A1`, `B2`, `B3`, `C1`, `D1`, `E3`); công cụ trả dữ liệu mô phỏng nhất quán theo sự kiện kịch bản.
> - **Phản ứng thủ công:** không tự bịa số đo mô phỏng; chỉ nêu mốc tham chiếu quy trình SOC Tier-1 (đọc alert, SSH `grep auth.log`, kiểm tra user/cấu hình rồi gõ `ufw deny`, thường mất vài phút).

| Phương pháp phản ứng | Tỷ lệ xử lý đúng (20 kịch bản) | Thời gian từ phát hiện đến xử lý | Số hành động sai (FP / FN) | Số bước gọi Tool |
| :--- | :---: | :---: | :---: | :---: |
| **Playbook cố định** *(Wazuh Active Response)* | **50.0%** (10/20)<br>Recall tấn công: 45.5% (5/11) | **< 0.1 s** *(cục bộ tại endpoint)* | **10** (FP: 4, FN: 6) | **0 bước** *(stateless)* |
| **AI SOC Agent** *(Hybrid + ReAct đa bước)* | **90.0%** (18/20)<br>Recall tấn công: 90.9% (10/11) | **Tầng 1:** logic **8.7 ms**, thực tế trên VM **3–5 s** *(Wazuh ➔ UFW)*<br>**Tầng 2 nền:** TB **77.1 s/ca** | **2** (FP: 1, FN: 1) | **TB 2.83 bước/ca**<br>*(min 2, max 3; 0/6 lỗi JSON)* |
| **Phản ứng thủ công** *(SOC Analyst — tham chiếu)* | Phụ thuộc kinh nghiệm chuyên viên *(chưa bấm giờ trên VM)* | Thường vài phút *(SSH kiểm tra log & chặn tay)* | Ít chặn nhầm Admin nhưng dễ phản ứng muộn | **0 bước** *(thao tác tay)* |

**Chi tiết 6 ca chạy thực tế trên Ollama `qwen3:4b` (0/6 lượt fallback):**

| Kịch bản đại diện | Thời gian Tầng 2 | Số bước & Chuỗi công cụ Agent tự chọn | Kết luận LLM (`verdict / confidence`) |
| :--- | :---: | :--- | :--- |
| `A1_HYDRA_ROOT` | 73.3 s | **3 bước:** `query_wazuh_history` ➔ `check_ssh_config` ➔ `inspect_user_changes` | `suspicious_needs_more_data` / `medium` *(Tầng 1 đã chặn đúng)* |
| `B2_LOW_AND_SLOW_SHADOW` | 84.8 s | **2 bước:** `query_wazuh_history` ➔ `check_ssh_config` | `malicious_activity_likely` / `high` |
| `B3_LOW_AND_SLOW_CRON_BACKDOOR` | 78.2 s | **3 bước:** `query_wazuh_history` ➔ `check_ssh_config` ➔ `inspect_cron_persistence` | `malicious_activity_likely` / `high` |
| `C1_ADMIN_SSH_TYPO_8X` | 75.0 s | **3 bước:** `check_ssh_config` ➔ `query_wazuh_history` ➔ `inspect_user_changes` | `suspicious_needs_more_data` / `medium` *(KHÔNG chặn nhầm)* |
| `D1_PROTECTED_WINDOWS_HOST` | 73.9 s | **3 bước:** `query_wazuh_history` ➔ `check_ssh_config` ➔ `query_wazuh_history` | `suspicious_needs_more_data` / `medium` *(Whitelist bảo vệ)* |
| `E3_ADMIN_EXTREME_TYPO_12X` | 77.6 s | **3 bước:** `query_wazuh_history` ➔ `check_ssh_config` ➔ `inspect_user_changes` | `malicious_activity_likely` / `high` *(bị chặn nhầm do >10 lần)* |

### 3.2. Phân tích các kịch bản AI Agent xử lý sai và hạn chế thực tế

1. **`E1_DISTRIBUTED_BOTNET_SPRAY` — False Negative (Bỏ lọt tấn công):**
   - **Kịch bản:** Botnet chia 6 lần thử mật khẩu sang 3 IP khác nhau (`198.51.100.81`, `.82`, `.83`), mỗi IP chỉ thử 2 lần vào tài khoản `ubuntu`.
   - **Vì sao Agent sai:** `KillChainCorrelator` hiện đếm số lần thất bại độc lập theo từng `src_ip` trong cửa sổ 300 giây. Mỗi IP chỉ phát sinh 2 sự kiện `Rule 5760 (Level 5)` nên không IP nào vượt ngưỡng cảnh báo; hệ thống chưa có cơ chế gom cụm liên-IP (Cross-IP Aggregation) theo `target_user` hay dải `/24`.
2. **`E3_ADMIN_EXTREME_TYPO_12X` — False Positive (Chặn nhầm Admin):**
   - **Kịch bản:** Quản trị viên `admin_duytien` kẹt phím CapsLock gõ sai mật khẩu liên tiếp **12 lần** (nhịp người 3.5 giây/lần).
   - **Vì sao Agent sai:** Cơ chế Anti-Lockout đặt ngưỡng an toàn tối đa (fail-safe cap) là **10 lần sai** trong 5 phút để ngăn kẻ xấu giả nhịp gõ chậm nhằm dò mật khẩu Admin. Khi Admin gõ sai tới 12 lần, hệ thống ưu tiên nguyên tắc an toàn phòng thủ và chặn tạm 15 phút.
3. **Hạn chế thiết kế bổ sung cần ghi nhận:**
   - **Đánh đổi ở Stage 2 đối với tài khoản baseline:** Nếu kẻ tấn công đoán trúng mật khẩu của chính tài khoản Admin hợp lệ sau 3–5 lần thử chậm, Tầng 1 coi là `ANTI-LOCKOUT RECOVERY` (không chặn ở bước đăng nhập) cho đến khi phát sinh lệnh `sudo`/FIM bất thường ở Stage 3 mới chặn và ngắt phiên.
   - **Độ thận trọng của mô hình 4B trên ca đơn lẻ (`A1_HYDRA_ROOT`):** Khi lịch sử chỉ có 1 bản ghi tổng hợp `Rule 5712` và baseline user sạch, `qwen3:4b` kết luận `suspicious_needs_more_data` thay vì `malicious_activity_likely` (nhờ Tầng 1 đã chặn trước nên không bỏ lọt hành động phòng thủ).
   - **Phần cứng GPU 4GB VRAM:** `qwen3:4b` tràn ~1.19 GB sang CPU RAM nên Tầng 2 mất trung bình **~77 giây/ca** cho vòng lặp 2–3 công cụ.

---

## 4. KIỂM THỬ PHẦN MỀM

- **Unit & Integration Tests (`python cli.py test`):** **83/83 PASS** (gồm 8 bài test trong [`tests/test_react_multistep.py`](tests/test_react_multistep.py), 7 bài test mới trong [`tests/test_correlator_and_hybrid.py`](tests/test_correlator_and_hybrid.py) kiểm chứng Trusted Admin SSH-Key `sudo su -`, Kali low-and-slow `sudo su -`, SQLite persistence, Zero-Trust `inspect_user_changes`, `check_ssh_config` với `Match`, và ngắt phiên theo IP, cùng 3 bài test bảo mật Fail-Closed / `/api/v1/alerts` auth / HTTPS TLS trong [`tests/test_wazuh_integration.py`](tests/test_wazuh_integration.py)).
- **Detection Rules:** **11/11 PASS**.
- **Security Audit (`security_audit.py`):** **0 lỗi rò rỉ Secret/Key**.

---

## 5. KỊCH BẢN DEMO & VIỆC CẦN HOÀN TẤT TRÊN MÁY ẢO

1. **Đã sẵn sàng hạ tầng đối chứng 1–1 & Gói B trên máy ảo:** đã hoàn tất nạp SSH Key cho `admin_duytien` trên Windows (`192.168.56.1`), tích hợp **Trusted Admin Shell Guard**, ngắt phiên chính xác theo `(user, IP)` và sinh chứng chỉ **HTTPS TLS** (`certs/webhook_cert.pem`). Trước khi quay cần chép `setup_lab_guardrails.sh`, `setup_wazuh_integration.sh` và `webhook_cert.pem` lên Ubuntu (`192.168.56.101`) để chạy kênh HTTPS và giữ nguyên phiên `root` của Admin khi Kali đang tấn công song song.
2. **Test lại trên máy ảo ca Admin gõ sai 8 lần (`Rule 5763`):** sau khi đã vá lỗi Wazuh gửi trùng alert theo `id` (đính chính trong [`BAO_CAO_TUAN_6.md`](BAO_CAO_TUAN_6.md)), khởi động lại listener (`--reset-state`) và xác minh trực tiếp trên VM rằng Admin gõ sai 8 lần **không bị khóa nhầm**.
3. **Quay Video Demo toàn trình (~2 phút 30 – 3 phút)** theo hướng dẫn cập nhật tại [`docs/DEMO_VIDEO_GUIDE.md`](docs/DEMO_VIDEO_GUIDE.md) bằng lệnh `python cli.py listen --reset-state --tls` (chạy thật 100% trên 3 máy ảo) và dán link video tại đây:
   - **Link Video Demo (Tuần 7–8):** *(Chèn link Google Drive / YouTube sau khi quay xong)*

---

## 6. HẠN CHẾ HIỆN TẠI & HƯỚNG PHÁT TRIỂN

| Hạn chế quan sát được từ thực nghiệm | Hướng phát triển tương ứng |
| :--- | :--- |
| **1. Tấn công rải mật khẩu phân tán liên-IP (`E1_DISTRIBUTED_BOTNET_SPRAY`):** `KillChainCorrelator` mới đếm thất bại độc lập theo từng `src_ip` trong cửa sổ 300s nên botnet chia nhỏ 2 lần/IP trên nhiều IP vẫn lọt ngưỡng. | Bổ sung bộ đếm trượt đa chiều theo `target_user`, dải mạng `/24` và ASN để phát hiện **Distributed Password Spraying** mà không làm tăng False Positive. |
| **2. Đơn máy chủ Linux (`192.168.56.101`):** Kênh SSH Forensics và Wrapper UFW hiện cố định 1 endpoint mục tiêu và chưa xử lý telemetry Windows. | Định tuyến động theo `agent.id` / `agent.ip` trong cảnh báo Wazuh cho nhiều endpoint; mở rộng sang **Windows Event Log (`4624/4625/4672`, Sysmon)** cùng Windows Firewall / `nftables` / EDR API. |
| **3. Vận hành Air-Gapped chưa làm giàu IOC bên ngoài:** Agent hoàn toàn cục bộ nên chưa đối chiếu độ uy tín IP/Hash công cộng hay tra cứu playbook đặc thù theo từng loại sự cố. | Tích hợp công cụ Threat Intelligence có kiểm soát (AbuseIPDB, VirusTotal, MISP nội bộ chỉ gửi IOC công cộng) và gắn **RAG trên Playbook NIST SP 800-61 nội bộ**. |
| **4. Phần cứng GPU 4GB VRAM & ca biên kẹt phím >10 lần (`E3_ADMIN_EXTREME_TYPO_12X`):** `qwen3:4b` tràn ~1.19 GB sang CPU RAM (~77.1s/ca Tầng 2) và Admin gõ nhầm 12 lần vẫn bị chặn tạm do chạm trần fail-safe 10 lần. | Nâng cấp GPU 8–16GB hoặc tinh chỉnh (LoRA fine-tuning) mô hình 4B–8B chuyên biệt cho JSON ReAct SOC (<15s/ca); kết hợp thêm tín hiệu định danh VPN / SSO / MFA nội bộ cho các ca biên. |
| **5. Trạng thái SQLite cục bộ & Self-Signed TLS (quy mô Lab):** Phù hợp mô hình đơn nút trên Lab, chưa đáp ứng lưu lượng SOC doanh nghiệp lớn và chưa duyệt đa kênh ngoài Dashboard. | Chuyển sang **Redis Cluster / PostgreSQL**, hàng đợi phân tán (**Kafka/RabbitMQ**), triển khai **mTLS** qua CA nội bộ, và tích hợp duyệt HITL trên **Slack / Microsoft Teams / Telegram**. |
| **6. Tiến trình tách khỏi PTY hậu xâm nhập:** `soc-kill-session` đã ngắt chính xác TTY/socket SSH theo `(user, IP)`, nhưng tiến trình độc hại tách nền (`nohup`/`setsid` dưới `root`) có thể còn sót nếu kẻ tấn công kịp chạy trước khi bị đá. | Tự động thu thập **Forensic Snapshot** (cây tiến trình, socket, `/tmp`, `/dev/shm`) kết hợp **Host Quarantine** toàn máy hoặc giám sát mức nhân bằng **eBPF**. |
