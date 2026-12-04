# 📋 BÁO CÁO TIẾN ĐỘ TUẦN 6
### Đề tài: **Xây dựng hệ thống Single-Agent AI tự trị hỗ trợ giám sát, truy vết và tự động điều phối phản ứng sự cố an ninh mạng**
**Sinh viên thực hiện:** Ngô Duy Tiến | **Thời gian:** Tuần 6 (15/11/2026 – 22/11/2026)

---

## 1. ĐANG LÀM ĐẾN ĐÂU RỒI & HỆ THỐNG VẬN HÀNH NHƯ THẾ NÀO

### 1.1. Đang làm đến đâu rồi
Tuần 6 đã hoàn thành xuất sắc mục tiêu quan trọng nhất theo đúng chỉ dẫn của Giảng viên: **Chuyển toàn bộ việc kiểm thử từ mô phỏng sang thực chiến 100% bằng tay trên hệ thống 3 máy ảo thật** (Kali `192.168.56.10` ➔ Ubuntu Server/Wazuh `192.168.56.101` ➔ Windows Agent `192.168.56.1`), không sử dụng script giả lập.

Hệ thống đã chạy 3 kịch bản thực tế trên máy ảo:
1. **Kịch bản 1 — Tấn công nhiều bước thật (Multi-step Kill-Chain):**
   - Từ Kali: Dò mật khẩu chậm 4 lần (né ngưỡng 8 lần của Wazuh) ➔ Đăng nhập SSH thành công vào `admin_duytien` ➔ Gõ `sudo su -` leo quyền root.
   - **Kết quả thực tế:** Dù log `sudo` không chứa IP nguồn, Agent Tầng 1 đã tự động truy vết ngược ra IP Kali, chèn lệnh chặn UFW và **ngắt phiên SSH đang chiếm root** (`Connection closed by remote host`). Theo log: lệnh `sudo` lúc 00:55:36 ➔ chặn UFW lúc 00:55:40 ➔ ngắt phiên lúc 00:55:41 (**khoảng 4–5 giây** đầu-cuối).
2. **Kịch bản 2 — Admin gõ sai mật khẩu (kiểm tra chống chặn nhầm):**
   - **Kết quả thực tế: CHƯA ĐẠT.** IP vẫn bị chặn lúc 01:04:14 với bộ đếm "tổng thất bại = 23". Nguyên nhân (phát hiện ở Tuần 7–8): Wazuh gửi **mỗi alert 2 lần** (cùng `id`) nên bộ đếm bị nhân đôi, cộng dồn với số lần sai của Kịch bản 1, vượt ngưỡng an toàn 10 lần. Đã sửa (lọc alert trùng theo `id`) và cần test lại trên máy ảo.
   - Email cảnh báo được gửi về `duytien0125@gmail.com`.
3. **Kịch bản 3 — Tấn công Hydra tốc độ cao:**
   - Dùng Hydra quét mật khẩu `root`: alert đầu tiên do Wazuh tạo lúc 01:15:33.7 ➔ chặn UFW lúc 01:15:37 (**khoảng 3–4 giây**, chủ yếu do thời gian gọi lệnh UFW qua SSH). Tầng 2 AI kết luận `malicious_activity_likely`.

> **Đính chính (04/12/2026):** Bản trước của báo cáo này ghi "Tầng 1 chặn dưới 0.5 giây" và "không khóa nhầm IP quản trị" ở Kịch bản 2. Hai ý này không đúng với log thực tế ở trên: 0.5 giây chỉ là phần tính toán logic, chưa gồm thời gian Wazuh gửi alert và thời gian thực thi UFW qua SSH; Kịch bản 2 thực tế đã bị chặn. Con số "2.132 sự kiện" cũng bị thổi phồng do alert trùng lặp.

---

### 1.2. Hệ thống vận hành như thế nào trong thực tế (Hình ảnh minh chứng)

```
[Máy Tấn công Kali 192.168.56.10]
          │ (SSH Brute force / Leo quyền sudo)
          ▼
[Ubuntu Server 192.168.56.101 - Wazuh Manager]
          │ (Webhook đẩy alert JSON, ~1 giây sau khi có log)
          ▼
[Windows Host 192.168.56.1 - SOC Agent Hybrid 2 Tầng]
          ├── TẦNG 1 (không chờ LLM; logic ~8 ms, thực thi UFW qua SSH ~2–3 giây):
          │    ├── Tương quan Kill-Chain & Kiểm tra Policy Whitelist
          │    ├── Chặn ngay IP trên UFW (Rule Deny #1)
          │    └── Ngắt phiên SSH kẻ xâm nhập (/usr/local/sbin/soc-kill-session)
          │
          └── TẦNG 2 (Chạy nền ~15-20s):
               ├── Local LLM (qwen3:4b) phân tích sâu, gắn MITRE ATT&CK
               └── Gửi Email báo cáo HTML chuẩn SOC tới duytien0125@gmail.com
```

#### 📸 Hình ảnh minh chứng thực tế thu thập từ Lab:

![Kịch bản 1: Kali bị ngắt kết nối SSH khi leo quyền](docs/images/kali_multistep_terminated.png)

*Hình 1: Kịch bản 1 — Kẻ tấn công trên Kali vừa gõ `sudo su -` lập tức bị Agent ngắt phiên và chặn IP triệt để.*

![Bản tin HTML cảnh báo an ninh chuẩn SOC](docs/images/email_alert_rendered.png)

*Hình 2: Bản tin cảnh báo do AI sinh ra (Rule 5763, MITRE T1110, qwen3:4b) kèm thông báo cách ly UFW 15 phút. Đây là lần chặn ở Kịch bản 2 (chặn nhầm admin, xem đính chính ở trên).*

![Minh chứng toàn trình Tầng 1 và Tầng 2 trong thực tế](docs/images/tier1_tier2_full_cycle.png)

*Hình 3: Kịch bản 3 — Toàn trình vận hành: Tầng 1 kiểm tra thấy IP đã bị chặn và ngắt lặp lại, Tầng 2 AI phân tích hoàn tất và tự động gửi Email tới duytien0125@gmail.com.*

![Báo cáo phân tích chuyên sâu của AI cho Hydra](docs/images/hydra_root_bruteforce_report.png)

*Hình 4: Kịch bản 3 — Báo cáo Tầng 2 cho cuộc tấn công Hydra (số sự kiện lịch sử trong ảnh bị thổi phồng do alert trùng lặp, đã sửa ở Tuần 7–8).*

---

## 2. CÁC VẤN ĐỀ ĐANG GẶP PHẢI

1. **Bộ nhớ RAM/VRAM khi LLM chạy nền liên tục:**
   - Khi chạy Local LLM (`qwen3:4b`) trên GPU laptop 4GB VRAM, mô hình vẫn chiếm ~2.34 GB VRAM và tràn ~1.19 GB sang RAM. Nếu có nhiều cảnh báo dồn dập, hàng đợi Tầng 2 cần xử lý tuần tự (FIFO) để tránh quá tải tài nguyên máy tính.
2. **Đồng bộ hóa trạng thái bộ nhớ đệm (Cache Invalidation):**
   - Trạng thái tương quan lưu trong RAM tiến trình Agent (`self._ip_states`) cần có cơ chế dọn dẹp định kỳ sau khi hết hạn cách ly TTL để tránh tích lũy số đếm của phiên làm việc cũ.
3. **Phụ thuộc vào dịch vụ Wazuh Integratord:**
   - Cơ chế Webhook yêu cầu tiến trình `wazuh-integratord` trên Ubuntu Server hoạt động liên tục; nếu service này bị dừng đột ngột, Agent sẽ không nhận được alert đẩy sang.

---

## 3. KẾ HOẠCH CHO TUẦN TIẾP THEO

1. **Tổng hợp toàn bộ số liệu và hình ảnh vào báo cáo:**
   - Đưa bảng so sánh định lượng (Wazuh mặc định vs. AI Agent) và 4 hình ảnh minh chứng thực tế vào Chương Thực nghiệm & Đánh giá kết quả.
