# 🎬 HƯỚNG DẪN QUAY VIDEO DEMO (TUẦN 7–8)

> **Đề tài:** Xây dựng hệ thống Single-Agent AI tự trị hỗ trợ giám sát, truy vết và tự động điều phối phản ứng sự cố an ninh mạng  
> **Thời lượng:** 2 phút 30 giây – 3 phút (tua nhanh đoạn chờ LLM)  
> **Video cần cho thầy thấy:**
> 1. **Đối chiếu trực tiếp 1–1 Admin thật vs. Kẻ tấn công (cùng lệnh `sudo su -`):** Admin từ Windows (`192.168.56.1`) đăng nhập bằng **SSH Key** rồi chạy `sudo su -` ➔ vào root bình thường, chỉ ghi nhận giám sát (không chặn, không ngắt phiên).
> 2. **Một cuộc tấn công nhiều bước chạy thật từ Kali (`192.168.56.10`):** dò mật khẩu chậm 4 lần (né ngưỡng 8 của Wazuh) ➔ đăng nhập mật khẩu ➔ `sudo su -`.
> 3. **Phản ứng Tầng 1 tức thì:** Agent truy ngược IP từ log `sudo` (vốn không chứa IP), chặn UFW và ngắt phiên SSH của Kali **sau vài giây**, không chờ LLM.
> 4. **Điều tra Tầng 2 ReAct đa bước:** in từng bước `💭 Suy luận` ➔ `🔧 Gọi tool` (2–3 công cụ khác nhau) rồi mới kết luận và xuất báo cáo HTML/Email.

---

## 1. Nên quay bằng chế độ nào?

| Chế độ | Lệnh | Mức độ thật | Dùng khi |
| :--- | :--- | :--- | :--- |
| **`live-vm` (khuyến nghị)** | `.\.venv\Scripts\python.exe cli.py demo --mode live-vm --tls` *(hoặc bỏ `--tls` nếu chưa chép cert)* | Tấn công, Wazuh, HTTPS TLS, UFW, ngắt phiên theo IP, LLM và công cụ điều tra **đều thật** | Video chính nộp cho thầy |
| `replay` (dự phòng) | `.\.venv\Scripts\python.exe cli.py demo --mode replay` | Chỉ LLM chạy thật; **dữ liệu công cụ là mô phỏng**, UFW không thực thi | Khi không bật được máy ảo — **phải ghi rõ trong video là chế độ replay** |

---

## 2. Chuẩn bị trước khi bấm quay (chế độ `live-vm`)

1. Bật máy ảo **Ubuntu-server (`192.168.56.101`)** và **Kali (`192.168.56.10`)**, mở **Ollama** (đảm bảo đã nạp 1 lần các script Gói B `setup_lab_guardrails.sh`, `setup_wazuh_integration.sh` và `certs/webhook_cert.pem` lên Ubuntu nếu quay với `--tls` và ngắt phiên theo IP).
2. Kiểm tra nhanh đăng nhập SSH Key không cần mật khẩu của Admin từ PowerShell Windows:
   ```powershell
   ssh admin_duytien@192.168.56.101 "whoami"
   ```
   *(Phải trả về `admin_duytien` ngay mà không hỏi mật khẩu.)*
3. Gỡ chặn Kali nếu còn sót từ lần trước:
   ```powershell
   .\.venv\Scripts\python.exe cli.py unblock 192.168.56.10
   ```
4. **Khởi động mới listener trước mỗi lần quay:** `cli.py demo --mode live-vm` đã tự bật `reset_state=True` để làm sạch `runs/correlator_state.db` và bộ nhớ tương quan từ lần test trước *(nếu dùng `cli.py listen` thì chạy kèm `--reset-state`)*.
5. Chia màn hình 50/50: **trái** chuẩn bị sẵn tab PowerShell Windows (Admin) + terminal Kali, **phải** là PowerShell chạy `.\.venv\Scripts\python.exe cli.py demo --mode live-vm --tls` *(hoặc bỏ `--tls` nếu dùng HTTP)*.
6. Phóng to chữ (`Ctrl +`) để đọc rõ `💭 Suy luận` và tên công cụ.

---

## 3. Kịch bản quay

| Thời điểm | Thao tác | Lời thuyết minh gợi ý |
| :--- | :--- | :--- |
| **0:00 – 0:15** | Giới thiệu 3 máy + Local Ollama `qwen3:4b` và cửa sổ Agent đang lắng nghe (bên phải). | *"Hệ thống Single-Agent AI SOC chạy hoàn toàn cục bộ với Ollama qwen3:4b. Bên phải là Agent nhận cảnh báo thời gian thực qua HTTPS từ Wazuh."* |
| **0:15 – 0:45** | **Màn đối chứng Admin thật (Windows `192.168.56.1`):** chạy `ssh admin_duytien@192.168.56.101` (vào thẳng bằng SSH Key ➔ `FAST_BENIGN`), gõ `sudo su -` (Agent in `TRUSTED ADMIN SHELL GUARD`, vào được `root`). **Giữ nguyên cửa sổ root này đang mở!** | *"Khi quản trị viên thật đăng nhập bằng SSH Key từ máy quản trị tin cậy và mở `sudo su -`, hệ thống hiểu ngữ cảnh nên chỉ giám sát, không chặn và không đá phiên."* |
| **0:45 – 1:25** | **Màn tấn công song song từ Kali (`192.168.56.10`):** `ssh admin_duytien@192.168.56.101`, nhập sai 3 lần (bị đá), kết nối lại nhập sai thêm 1 lần (tổng 4 lần), rồi nhập **đúng mật khẩu**. Sau đó tự tay gõ `sudo su -`. | *"Cùng lúc đó, kẻ tấn công từ Kali dò mật khẩu chậm 4 lần để né ngưỡng 8 lần của Wazuh, đăng nhập được rồi leo quyền `sudo su -`."* |
| **1:25 – 1:45** | Kali hiện `Connection ... closed by remote host`, **cửa sổ Admin trên Windows vẫn sống nguyên (`whoami` ra `root`)!** Agent hiện `KILL-CHAIN STAGE 3`, `AUTO-BLOCK`, `MULTI-STEP CONTAINMENT`. | *"Dù log sudo không chứa IP và Admin đang mở cùng tài khoản, Agent truy ngược ra đúng IP Kali, chặn trên UFW và ngắt riêng phiên của Kali trong vài giây mà không làm gián đoạn Admin."* |
| **1:45 – 2:35** | Giữ khung cửa sổ Agent khi Tầng 2 in `🔁 [ReAct Bước 1/3]` … `[TẦNG 2 HOÀN TẤT] ... Tool Calls=3`. **Tua nhanh 2–4x** đoạn chờ mô hình. | *"Tầng 2 chạy nền: mô hình tự suy luận và lần lượt gọi nhiều công cụ để kiểm chứng chéo trước khi kết luận."* |
| **2:35 – 3:00** | Trên Kali gõ lại `ssh ...` ➔ bị treo. Mở file HTML mới nhất trong `runs/alerts/` (hoặc email), cuộn tới mục **Chuỗi Điều Tra ReAct Đa Bước**. | *"Kali đã bị chặn; báo cáo ghi lại đầy đủ các bước điều tra của Agent."* |

---

## 4. Checklist trước khi nộp
- [ ] Thấy rõ đối chứng 1–1 song song: phiên `sudo su -` của Admin từ Windows (`192.168.56.1`) **vẫn sống nguyên**, trong khi phiên của Kali (`192.168.56.10`) bị đá văng và chặn UFW ngay.
- [ ] Đọc được rõ chữ `💭 Suy luận` và tên từng công cụ được gọi.
- [ ] Thấy Agent gọi **ít nhất 2 công cụ khác nhau** trước khi kết luận, và kết luận **không** phải `insufficient_data`.
- [ ] Thấy Kali bị ngắt phiên / bị chặn.
- [ ] Không nói "dưới 0.5 giây" trong video: logic quyết định chỉ khoảng 8–9 ms, nhưng cả chuỗi Wazuh ➔ UFW thực tế mất vài giây.
- [ ] Nếu dùng chế độ `replay`, có ghi chú rõ trên video.
- [ ] Tải lên Google Drive / YouTube (Unlisted) và dán link vào Mục 5 của `BAO_CAO_TUAN_7_8.md`.
