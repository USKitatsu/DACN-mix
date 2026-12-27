# Kịch Bản Trình Bày & Phản Biện Vòng Bán Kết — Đội `A41`
## HUTECH IT Got Talent 2026 (Lần thứ 11) — Bảng A (Tiểu ban A1)

> **Đề tài:** `SentinelXDR - Hệ thống phòng thủ đa tầng kết hợp XAI (SHAP) và tác tử AI tự trị phản ứng sự cố mạng`  
> **Mã nhóm (SBD):** **`A41`**  
> **Thành viên:** **Lê Đức Thắng** (Nhóm trưởng — `2380602073`) & **Ngô Duy Tiến** (`2380602228`) — Lớp `23DTHD7`, Khoa CNTT HUTECH  
> **Lịch chấm Bán kết:** **`18h30, Thứ Ba ngày 29/12/2026`** *(vào phòng trước 10 phút lúc **`18h20`**)*  
> **Google Meet:** https://meet.google.com/vqb-ksno-mjs  
> **Nhóm Zalo Tiểu ban A1:** https://zalo.me/g/lq239zierbha7vdidja1  
> **Slide Canva (15 trang):** https://www.canva.com/d/pWuTpu_jmtXakN6  
> **Video Demo Live đã nộp:** https://youtu.be/ZYuTyxpLqso  
> **Kho mã nguồn:** https://github.com/USKitatsu/DACN-mix

---

## 1. Phân vai 50/50 & Quy ước phối hợp trên Google Meet

- **Người chia sẻ màn hình xuyên suốt (Slide + Demo Live):** **Lê Đức Thắng** (giữ máy chạy Live Lab `Windows + VirtualBox` để không tốn thời gian đổi quyền chia sẻ giữa chừng).
- **Quy ước chuyển slide:** Khi **Tiến** nói câu cuối mỗi slide chỉ cần nói gọn *"xin mời Thắng chuyển slide"* (hoặc dùng tín hiệu mắt/tin nhắn ngắn trên Zalo riêng 2 bạn để tránh làm loãng mạch nói).
- **Cân bằng đóng góp (50/50):**
  - **Thắng:** Slide 1–6 (Mở đầu, Bài toán, Kiến trúc, Tầng 0 NIDS + Exact TreeSHAP) · Bấm thao tác Live Kali/UI ở phần Demo · Slide 12–15 (Thực nghiệm 26 kịch bản, Bảng đối chứng, Hạn chế & Kết luận).
  - **Tiến:** Slide 7–8 (Tầng 1 XDR/Anti-Lockout/Botnet Spray, Tầng 2 ReAct & 6 lớp bảo vệ OWASP LLM) · Thuyết minh trực tiếp trong Demo Live · Slide 10–11 (Minh chứng Live XDR & Guardrails).
- **Cấu trúc Google Meet:** Đổi tên theo mẫu BTC yêu cầu (ví dụ `A41 - Lê Đức Thắng` và `A41 - Ngô Duy Tiến`), bật camera cả hai, kiểm tra micro chống vọng.

---

## 2. Kịch bản lời thoại chi tiết (Bản chuẩn **7 phút** + Bản rút gọn **5 phút**)

### 2.1. Bản chuẩn **7 phút** (khớp 15 slide Canva)

| Mốc giờ | Slide | Người nói | Lời thoại gợi ý (nói tự nhiên, không đọc nguyên văn) |
| :---: | :---: | :---: | :--- |
| `0:00–0:15` | **1** | Thắng | *"Kính chào quý Thầy Cô trong Hội đồng Ban Giám khảo Tiểu ban A1. Chúng em là đội **A41**, gồm Lê Đức Thắng và Ngô Duy Tiến, lớp 23DTHD7. Hôm nay nhóm xin trình bày đề tài **SentinelXDR**."* |
| `0:15–0:30` | **2** | Thắng | *"Tên đầy đủ là Hệ thống phòng thủ đa tầng kết hợp XAI (SHAP) và tác tử AI tự trị phản ứng sự cố mạng — vận hành 100% cục bộ On-Premises, nối liền tầng mạng XGBoost + Exact TreeSHAP với tầng máy chủ Wazuh 4.9.2 và Ollama ReAct."* |
| `0:30–0:45` | **3** | Thắng | *"Bài trình bày gồm 5 phần: Đặt vấn đề & Kiến trúc, Tầng 0 NIDS nhẹ & XAI, Tầng 1–2 XDR & 6 lớp bảo vệ, Demo trực tiếp trên Lab 3 máy, và Kết quả kiểm chứng 26 kịch bản. Phần 1–2–5 do em phụ trách; phần 3 và thuyết minh demo do Tiến trình bày."* |
| `0:45–1:25` | **4** | Thắng | *"Thực tế tại các doanh nghiệp SME và phòng Lab trường học có hai điểm mù song song: SIEM/HIDS như Wazuh đọc auth.log và sudo nên mù lưu lượng mạng như Nmap hay SYN Flood; ngược lại NIDS học máy chỉ cảnh báo thụ động, không thấy hậu xâm nhập. Ngoài ra, đẩy log thô lên Cloud LLM vừa tốn phí API vừa lộ dữ liệu. **SentinelXDR** dùng kiến trúc Dual-AI chạy 100% nội bộ, tách đường phản ứng nhanh mili-giây khỏi hậu kiểm AI."* |
| `1:25–2:05` | **5** | Thắng | *"Sơ đồ kiến trúc gồm 2 cảm biến song song: **Tầng 0 NIDS** dùng Scapy bắt gói và **Wazuh Manager 4.9.2** giám sát máy chủ Ubuntu. Cả hai đẩy về Webhook HTTPS TLSv1.2+ cổng 5000. **Tầng 1** phản ứng xác định trong vài mili-giây qua PolicyEngine và UFW — không phải chờ LLM. **Tầng 2** đẩy bất đồng bộ sang Ollama `qwen3:4b` để điều tra chuyên sâu mà không làm nghẽn tốc độ chặn."* |
| `2:05–2:50` | **6** | Thắng | *"Ở **Tầng 0**, nhóm dùng bộ dữ liệu `RT-IoT2022` (123.117 mẫu, 10 lớp), chia nhóm theo toàn bộ đặc trưng đầu vào để chống rò rỉ dữ liệu. Nhờ chọn lọc **40/82 đặc trưng** bằng Mutual Information, tệp mô hình `E2.ubj` chỉ nặng **3,72 MB** (giảm 51%), đạt **Macro-F1 0,9692**, **MCC 0,9943**, **FPR 0,96%**. Tầng tiền xử lý NumPy `float32` chỉ mất **0,0369 ms/mẫu**. Đặc biệt, **Exact TreeSHAP** tính trên thang **raw margin** (sai số cộng tính `< 1e-4`), không diễn giải thành % xác suất hay quan hệ nhân quả. Tiếp theo, xin mời Tiến trình bày Tầng 1 và Tầng 2."* |
| `2:50–3:40` | **7** | Tiến | *"Cảm ơn Thắng. Ở **Tầng 1**, `KillChainCorrelator` giải quyết 3 bài toán cốt lõi: Thứ nhất, nối trinh sát mạng `Nmap/DoS/ARP` ở Stage 0 vào chuỗi SSH, `sudo` và FIM ở Stage 1–3, kể cả khi log `sudo` không có IP nguồn. Thứ hai, gắn thẳng vào cơ chế **Anti-Lockout**: nếu IP đã có tiền sử quét mạng NIDS thì hủy ngay quyền miễn trừ gõ nhầm mật khẩu. Thứ ba, bổ sung bộ đếm trượt toàn cục bắt **Botnet Password Spraying liên-IP** (`≥ 3` IP, `≥ 6` lần trong 300s) và **Domain-Shift Guard** để tránh chặn nhầm lưu lượng HTTP/ICMP đơn lẻ."* |
| `3:40–4:25` | **8** | Tiến | *"Ở **Tầng 2**, mô hình cục bộ `qwen3:4b` chạy vòng lặp **ReAct** với **7 công cụ chỉ đọc Zero-Trust**, nổi bật là `query_nids_shap_flows` giúp AI đọc trực tiếp bằng chứng TreeSHAP tầng mạng. Hệ thống áp dụng 6 lớp phòng vệ chống **OWASP LLM01** (bọc log trong `<untrusted_tool_output>`) và **LLM06** (LLM không có quyền tự chặn; mọi lệnh UFW TTL 15 phút và ngắt phiên SSH `(user, IP)` đều đi qua `PolicyEngine` và wrapper `sudoers` đặc quyền tối thiểu)."* |
| `4:25–4:40` | **9** | Tiến | *"Sau đây nhóm xin trình diễn trực tiếp trên **cụm Lab 3 máy ảo**: `Kali (.10)` tấn công vào `Ubuntu (.20)` chạy Wazuh Manager và Scapy NIDS, điều phối bởi máy `Windows (.1)` chạy Ollama `qwen3:4b`."* |
| `4:40–6:00` | *(Live)* | Thắng (bấm) & Tiến (nói) | *Thực hiện đúng **Lớp 1 Demo Live Hybrid (80–90 giây)** ở Mục 3 bên dưới: Ca Whitelist `AN TOÀN` (`15s`) → bắn Live `hping3` trên Kali → `DOS_SYN_Hping 99,9%` + TreeSHAP + tự chặn UFW (`30s`) → bấm **`Gỡ chặn UFW ngay`** HITL (`10s`) → mở thẻ **`XDR • CROSS-LAYER`** & tab **Gmail** (`25s`).* |
| `6:00–6:15` | **10–11** | Tiến | *(Lướt nhanh 5–10s mỗi slide chốt lại)* *"Hai slide này lưu lại minh chứng rõ nét ca `XDR • CROSS-LAYER`, `DOS_SYN_Hping 99,9%` và `Whitelist bảo vệ 192.168.56.1` đã chạy trực tiếp. Em xin nhường lại cho Thắng chốt phần thực nghiệm."* |
| `6:15–6:35` | **12–13** | Thắng | *"Trên bộ **26 kịch bản đối chứng** (gồm 6 ca xuyên tầng NIDS+HIDS chạy XGBoost và TreeSHAP thật trên mẫu `RT-IoT2022`, UFW `test_mode`), **SentinelXDR đạt 96,2% (25/26)**, **Attack Recall 100% (16/16)**, **0 FN**, quyết định logic Tầng 1 trung bình **6,32 ms** — vượt xa Playbook tĩnh Wazuh mô phỏng (`42,3%`). Mã nguồn vượt qua **105/105 tests**, **11/11 quy tắc** và **0 rò rỉ bí mật**."* |
| `6:35–6:55` | **14** | Thắng | *"Nhóm ghi nhận trung thực 2 hạn chế: ca biên **E3** (Admin gõ sai 12 lần liên tiếp vượt trần an toàn 10 lần nên bị tạm chặn 15 phút) và lệch miền `RT-IoT2022` cùng độ trễ LLM cục bộ trên GPU 4 GB. Hướng tới SME/phòng Lab HUTECH với chi phí **0đ phí API Cloud**, nhóm định hướng mở rộng Windows/Sysmon, đa máy chủ, RAG NIST SP 800-61, tích hợp MFA/SSO và tinh chỉnh LoRA."* |
| `6:55–7:00` | **15** | Thắng & Tiến | *"Cảm ơn quý Thầy Cô đã lắng nghe. Đội **A41** rất mong nhận được câu hỏi và góp ý từ Hội đồng ạ!"* |

### 2.2. Bản rút gọn **5 phút** (dùng ngay nếu Tiểu ban A1 chốt 5 phút!)

- **`0:00–0:20` (Slide 1–3 | Thắng):** Chào BGK, SBD `A41`, tên đề tài SentinelXDR & mục tiêu On-Premises.
- **`0:20–0:55` (Slide 4–5 | Thắng):** 2 điểm mù đơn tầng + chỉ nhanh luồng kiến trúc Tầng 0/1 nóng vs Tầng 2 lạnh.
- **`0:55–1:25` (Slide 6 | Thắng):** `RT-IoT2022 E2` (`40/82`, `3,72 MB`, `Macro-F1 0,9692`, `0,0369 ms`) & `Exact TreeSHAP raw margin`.
- **`1:25–2:15` (Slide 7–8 | Tiến):** Nối `Stage 0 → 3`, hủy Anti-Lockout khi có NIDS, Botnet Spray + `ReAct 7 công cụ` & OWASP LLM01/06.
- **`2:15–3:45` (Demo Live | Thắng & Tiến):** Chỉ chạy **1 pha Live đắt nhất** (`hping3` → TreeSHAP + tự chặn UFW → `Gỡ chặn UFW ngay`), rồi mở nhanh thẻ `XDR • CROSS-LAYER` có sẵn + tab Gmail (bỏ qua nói dài Slide 10–11).
- **`3:45–4:30` (Slide 12–13 | Thắng):** `96,2% (25/26)` vs `42,3%`, `100%` Recall, `6,32 ms`, `105/105 tests`, `0` rò rỉ.
- **`4:30–5:00` (Slide 14–15 | Thắng & Tiến):** Nêu thẳng hạn chế `E3` + lợi thế SME 0đ API + Cảm ơn!

---

## 3. Kịch bản Demo 3 lớp Zero-Fail trên Google Meet

### Lớp 1 — Chính (Live Hybrid 80–90 giây)
**Chuẩn bị trước giờ thi (`17h45–18h05` ngày `29/12`):**
1. Bật `Ubuntu-SentinelXDR` (`192.168.56.20`) và `Kali-SentinelXDR` (`192.168.56.10`).
2. Bật 4 tab PowerShell trên Windows (nhớ cắm chắc ổ `D:`):
   - Tab 1: `$env:OLLAMA_MODELS = "D:\ollama_models"; ollama serve`
   - Tab 2: `cd C:\Data\homework\doancn\DACN-mix; .\.venv\Scripts\python.exe cli.py listen --tls`
   - Tab 3: `cd C:\Data\homework\doancn\DACN-mix; ssh -t -i certs\soc_agent_key -o UserKnownHostsFile=certs\known_hosts soc_admin@192.168.56.20 "sudo /bin/su -c '/opt/sentinelxdr/run_nids_live.sh enp0s8'"`
   - Tab 4: `cd C:\Data\homework\doancn\DACN-mix; .\.venv\Scripts\python.exe cli.py ui`
3. Tạo sẵn **2 thẻ ReAct đẹp** trước giờ thi (đỡ tốn 2 phút chờ LLM lúc BGK đang xem):
   - Ca 1 (`Whitelist AN TOÀN`): chạy trên Windows `ssh -i certs\soc_agent_key -o UserKnownHostsFile=certs\known_hosts soc_admin@192.168.56.20 "sudo /bin/su -c 'id'"`
   - Ca 3 (`XDR • CROSS-LAYER` + Gmail tự động): chạy trên Kali `sudo nmap -sX -p 20-35 192.168.56.20 && ssh soc_admin@192.168.56.20` (cố tình sai mật khẩu 3 lần → chờ ReAct kết luận `NGUY HIỂM` và Tab 2 báo `✅ [EMAIL SENT]`).
4. **Gỡ chặn UFW cho Kali (`IP ĐANG CHẶN UFW` về `00`)**, mở sẵn 4 tab trình duyệt:
   - Tab 1: **Canva Slide** (chế độ Present)
   - Tab 2: **`http://localhost:8501`** (2 chấm xanh Live đều sáng!)
   - Tab 3: **Gmail** (đang mở bản tin Email HTML cảnh báo XDR mới nhận — *nhớ đóng tab `apppasswords`!*)
   - Tab 4: **Dự phòng Video Demo** (`https://youtu.be/ZYuTyxpLqso` hoặc file `.mp4` cục bộ)
5. Trên **Kali**: gõ sẵn `sudo -v && clear` (nhập sẵn mật khẩu `sudo`), rồi gõ sẵn dòng `sudo hping3 -S -p 21 -d 120 -c 50 -i u50000 192.168.56.20` *(chưa nhấn Enter)*.

**Thao tác trực tiếp khi tới Slide 9 (`DEMO LIVE`):**
1. Chuyển sang **Tab 2 (`localhost:8501`)** → chỉ **Ca 1 `Whitelist bảo vệ`** (`AN TOÀN`, `192.168.56.1`) — `15s`.
2. Alt+Tab sang **Kali** → nhấn **Enter** bắn `hping3` (chờ 2–3s hết 50 gói) → Alt+Tab về **Cockpit** → sau ~5–10s thấy **`IP ĐANG CHẶN UFW`** nhảy **`01`**, mở thẻ **`DOS_SYN_Hping (99,9%)`** chỉ biểu đồ **Exact TreeSHAP** & `[AUDIT] block_ip` → bấm **`Gỡ chặn UFW ngay`** về `00` (`45s`).
3. Bấm thẻ **`XDR • CROSS-LAYER`** (`NGUY HIỂM`, `3 tools ReAct`, `query_nids_shap_flows`) → chuyển **Tab 3 Gmail** khoe bản tin Email HTML (`25s`).

### Lớp 2 — Dự phòng 1 (nếu VirtualBox hoặc VM lag)
Chạy cục bộ hoàn toàn trên Windows (mất 5 giây):
```powershell
cd C:\Data\homework\doancn\DACN-mix
.\.venv\Scripts\python.exe cli.py replay-xdr --reset
.\.venv\Scripts\python.exe cli.py ui
```
*(Chủ động nói rõ với BGK đây là chế độ Replay chạy thật `E2.ubj + Exact TreeSHAP` trên mẫu `rt_test_sample_100.csv`).*

### Lớp 3 — Dự phòng 2 (nếu cả máy lẫn mạng đơ)
Bật ngay **Tab 4** phát video Demo Live đã nộp (`https://youtu.be/ZYuTyxpLqso`) hoặc lướt trực tiếp **Slide 10–11** đã nhúng sẵn ảnh Live sắc nét.

---

## 4. Ngân hàng 18 câu hỏi phản biện BGK Bảng A (30–45 giây/câu)

### Nhóm 1 — Dữ liệu, Học máy & Exact TreeSHAP (Thắng chính)

1. **BGK:** *Mô hình huấn luyện trên `RT-IoT2022` (IoT) khi mang sang bảo vệ máy chủ Ubuntu Linux có bị lệch miền (domain shift) không?*
   - **Trả lời (Thắng):** Dạ **có** — đây là hạn chế nhóm chủ động ghi nhận và xử lý. Thực tế khi chạy trên Ubuntu, lưu lượng ICMP/HTTP thông thường đôi khi bị `RT-IoT2022 E2` đoán nhầm thành `ARP_poisioning`. Vì vậy nhóm đã thêm **`Domain-Shift Guard`** trong `core/correlator.py`: cảnh báo `ARP_poisioning` đơn lẻ trên ICMP hoặc cổng HTTP/HTTPS (`80, 443, 8000, 8080, 8443`, `confidence < 0,95`, `burst < 3`) sẽ chuyển sang **`DEFER_TO_LLM`** hậu kiểm chứ không tự chặn cứng. Hướng tiếp theo là tái huấn luyện trên dữ liệu đa miền thực tế hơn.

2. **BGK:** *Tại sao chọn XGBoost + Mutual Information thay vì Deep Learning (LSTM/Transformer)?*
   - **Trả lời (Thắng):** Với dữ liệu dạng bảng 40 đặc trưng luồng mạng, XGBoost đạt độ chính xác rất cao (`Macro-F1 0,9692`), chạy nhẹ trên CPU không cần GPU (`E2.ubj` chỉ `3,72 MB`, tiền xử lý `0,0369 ms/mẫu`), và đặc biệt tương thích **Exact TreeSHAP** tính giải thích chính xác toán học thay vì xấp xỉ như Deep Learning.

3. **BGK:** *Giải thích giá trị Exact TreeSHAP trong giao diện của nhóm? Có phải phần trăm xác suất gây tấn công không?*
   - **Trả lời (Thắng):** Tuyệt đối **không phải `%` xác suất hay bằng chứng nhân quả**. Giá trị Exact TreeSHAP được tính trên lõi C++ của `xgb.Booster` theo thang **`raw margin` (log-odds)** với sai số cộng tính `< 1e-4`. Ví dụ dương `+0,712` ở `fwd_pkts_payload.min=120` nghĩa là đặc trưng này đẩy điểm log-odds của lớp `DOS_SYN_Hping` tăng lên so với giá trị nền — mô tả hành vi mô hình để chuyên viên SOC kiểm chứng.

4. **BGK:** *Con số `0,0369 ms` đo khâu nào? Có tính thời gian bắt gói Scapy không?*
   - **Trả lời (Thắng):** Dạ không — `0,0369 ms` chỉ đo riêng **thời gian tiền xử lý NumPy `float32` cho 1 mẫu đơn** (giảm ~348 lần so với Pandas/sklearn `12,84 ms`). Trên Live Lab thực tế, tổng độ trễ từ lúc Kali bắn gói đến lúc UFW chặn còn cộng thêm cửa sổ gom luồng Scapy, truyền HTTPS và thực thi SSH/UFW (~2 giây trên mạng Host-Only).

5. **BGK:** *Nhóm xử lý trùng lặp và 128 dòng mâu thuẫn nhãn trong `RT-IoT2022` ra sao để tránh rò rỉ dữ liệu?*
   - **Trả lời (Thắng):** Nhóm bỏ cột chỉ số `Unnamed: 0`, giữ nguyên 128 dòng mâu thuẫn nhằm bảo toàn dữ liệu khi chưa biết nhãn đúng, và **chia tập theo nhóm dựa trên toàn bộ đặc trưng đầu vào** (không chứa nhãn hay chỉ số). Nhờ đó các bản ghi trùng hoặc đa nhãn luôn nằm trọn trong 1 tập (`train` hoặc `val` hoặc `test`), tránh rò rỉ chéo. Mọi bước học (lọc hằng, one-hot, MI, Optuna) chỉ fit trên `train`.

### Nhóm 2 — Bảo mật hệ thống, Bypass & OWASP LLM (Tiến chính)

6. **BGK:** *Nếu kẻ tấn công giả mạo IP nguồn (`IP Spoofing`) thành IP nằm trong `PROTECTED_IPS` thì sao?*
   - **Trả lời (Tiến):** Với giao thức UDP/SYN không bắt tay 3 bước, đúng là có thể giả mạo IP nguồn. Trong lab, `PROTECTED_IPS` bảo vệ các IP sống còn (`127.0.0.1`, `192.168.56.1`, `192.168.56.20`) nhằm ngăn kẻ tấn công lợi dụng hệ thống để **tự khóa quản trị viên (DoS vào Admin)**. Đổi lại, các hành vi bất thường từ IP bảo vệ vẫn bị **ghi nhật ký & chuyển AI hậu kiểm** (`DEFER_TO_LLM`), và tầng mạng thực tế cần kết hợp `uRPF / Ingress Filtering` trên router để chặn giả mạo từ nguồn.

7. **BGK:** *Nếu kẻ tấn công chèn câu lệnh Prompt Injection vào username SSH hoặc payload mạng (**OWASP LLM01**) thì có đánh lừa được AI không?*
   - **Trả lời (Tiến):** Nhóm phòng thủ theo nguyên tắc **phòng vệ chiều sâu 6 lớp**: (1) Toàn bộ dữ liệu thô từ syslog/NIDS được bọc trong thẻ `<untrusted_tool_output>` và chỉ dẫn coi là dữ liệu thụ động; (2) Quan trọng nhất là **LLM không được tin cậy làm chốt chặn an ninh** — ngay cả khi bị lừa, LLM **không có công cụ ghi/chặn** (`LLM06`), mọi quyết định chặn UFW và bảo vệ `PROTECTED_IPS` đều nằm ở `PolicyEngine` xác định.

8. **BGK:** *Kẻ tấn công dò mật khẩu cực chậm (mỗi 20 phút 1 lần) hoặc dùng 1.000 IP mỗi IP thử 1 lần thì có qua mặt được không?*
   - **Trả lời (Tiến):** Với rải mật khẩu phân tán **Botnet Password Spraying (`T1110.003`)**, nhóm đã có bộ đếm trượt toàn cục theo `target_user` (`≥ 3` IP khác nhau, `≥ 6` lần sai trong `300s`). Còn với tấn công dò siêu chậm vượt cửa sổ 300s hoặc 1.000 IP rải quá thưa, cửa sổ trượt hiện tại sẽ bỏ sót nếu chưa nối dài — hướng phát triển là bổ sung bộ đếm dài hạn theo giờ/ngày trên cơ sở dữ liệu tập trung (PostgreSQL/Redis) kết hợp tín hiệu MFA/SSO.

9. **BGK:** *Tại sao kết quả 26 kịch bản vẫn còn `1/26` False Positive ở ca `E3_ADMIN_EXTREME_TYPO_12X`?*
   - **Trả lời (Tiến):** Đây là đánh đổi an toàn **fail-safe có chủ đích**. Bộ chống khóa nhầm `Anti-Lockout` đặt trần an toàn `N_max = 10` lần sai trong 5 phút. Khi Admin gõ sai tới 12 lần (vượt trần 10), hệ thống ưu tiên chặn tạm **15 phút** để ngăn kẻ tấn công mạo danh dò chậm tài khoản Admin, và có thể gỡ chặn ngay bằng 1 nút HITL hoặc qua SSH Key/MFA trong tương lai.

10. **BGK:** *Nếu kẻ tấn công đánh cắp được SSH Key của `soc_admin` hoặc tấn công tràn Webhook cổng 5000 thì sao?*
    - **Trả lời (Tiến):** Với SSH Key bị đánh cắp, nếu có hành vi bất thường sau đăng nhập (`sudo`/FIM/sửa cron), Tầng 1 vẫn tương quan `Stage 2–3` và Tầng 2 đối chiếu `inspect_user_changes`/`inspect_cron_persistence` để cảnh báo ngay. Với Webhook cổng 5000: bắt buộc **HTTPS TLSv1.2+**, xác thực **`X-SOC-Token` Fail-Closed**, kiểm tra **IP ACL**, giới hạn kích thước gói, lọc trùng lặp và trả HTTP `< 5 ms` qua hàng đợi FIFO kép.

### Nhóm 3 — Kiến trúc vận hành & Mở rộng thực tế (Phối hợp)

11. **BGK:** *Tại sao dùng Local Ollama `qwen3:4b` mất 1–2 phút/ca thay vì gọi API OpenAI/Gemini chỉ mất vài giây?*
    - **Trả lời (Tiến):** Vì 2 lý do thiết yếu trong An ninh mạng: **bảo mật dữ liệu nhật ký nội bộ** (không đẩy `auth.log`, tài khoản, cấu trúc mạng ra đám mây bên thứ ba) và **chi phí vận hành 0đ** cho SME/trường học. Ngoài ra độ trễ 1–2 phút của LLM **không ảnh hưởng thời gian chặn** vì Tầng 0/1 đã chặn tự động trong vài giây.

12. **BGK:** *Cơ chế `soc-kill-session` ngắt phiên thế nào để không đá nhầm Admin đang đăng nhập cùng tài khoản?*
    - **Trả lời (Tiến):** Wrapper `/usr/local/sbin/soc-kill-session` chạy qua `sudoers` đặc quyền tối thiểu và **chỉ ngắt đúng cặp `(user, IP nguồn tấn công)`** thay vì chạy `pkill -u user` toàn bộ, đồng thời kiểm tra từ chối tác động vào các IP nằm trong danh sách bảo vệ sống còn.

13. **BGK:** *Nếu triển khai cho 50–100 máy chủ gồm cả Linux và Windows Server thì cần nâng cấp gì?*
    - **Trả lời (Thắng):** Cần 3 nâng cấp chính: (1) Định tuyến lệnh forensics và cô lập động theo cặp `(agent.id, agent.ip)` từ Wazuh; (2) Mở rộng bộ phân tích cho Windows Event Log/Sysmon và tường lửa `Windows Firewall` / `nftables`; (3) Chuyển trạng thái tương quan từ `SQLite` sang `PostgreSQL` / `Redis` và hàng đợi phân tán.

14. **BGK:** *SentinelXDR khác gì so với Wazuh Active Response mặc định hoặc các sản phẩm thương mại như Elastic SIEM / CrowdStrike?*
    - **Trả lời (Thắng):** So với Wazuh Active Response tĩnh (`42,3%` trên 26 kịch bản), SentinelXDR bổ sung tầng NIDS ML + TreeSHAP, tương quan chuỗi đa bước, chống khóa nhầm thông minh và tác tử AI điều tra chéo `7` công cụ Zero-Trust. So với giải pháp thương mại giá cao, SentinelXDR là lựa chọn **mã nguồn mở, nhẹ, 100% On-Premises và minh bạch thuật toán** phù hợp SME/phòng Lab ĐH.

### Nhóm 4 — Đóng góp đội thi, Tính mới & Vòng Chung kết (Phối hợp)

15. **BGK:** *Đề tài này có phải chỉ "ghép cơ học" 2 đồ án chuyên ngành lại với nhau không?*
    - **Trả lời (Thắng):** Không ạ. Bản nâng cấp bổ sung **4 thành phần mới không hề tồn tại ở từng đồ án riêng**: (1) Cầu nối `Scapy -> HTTPS Webhook /api/v1/nids-alert` + `Stage 0 → Stage 3` nối mạng vào host; (2) Công cụ chỉ đọc thứ 7 `query_nids_shap_flows` cho tác tử ReAct đọc bằng chứng TreeSHAP; (3) Hủy miễn trừ `Anti-Lockout` dựa trên tiền sử quét mạng NIDS + bắt `Botnet Password Spraying` liên-IP (`T1110.003`); (4) `Domain-Shift Guard`, chống vòng lặp SOAR và giao diện hợp nhất `SentinelXDR Cockpit`.

16. **BGK:** *Phân công thực tế giữa Lê Đức Thắng và Ngô Duy Tiến trong dự án hợp nhất này?*
    - **Trả lời (Cả hai):** Thắng xây dựng lõi NIDS nhẹ `RT-IoT2022 E2` + `Exact TreeSHAP`, thiết kế cầu nối cảm biến `Scapy`, triển khai Live Lab `Ubuntu-SentinelXDR` (cùng `Kali-SentinelXDR`), vá `Domain-Shift Guard` & bộ chuẩn hóa JSON cho `qwen3:4b`, hoàn thiện giao diện/biểu đồ. Tiến xây dựng nền tảng `AI SOC Agent` (Wazuh Webhook TLS, `KillChainCorrelator`, `PolicyEngine`, `ReAct`, wrapper `sudoers`, Gmail SMTP) và phối hợp hoàn thiện kịch bản kiểm thử 26 ca, thuyết minh & phản biện.

17. **BGK:** *Con số `96,2% (25/26)` được đo trong môi trường thật hay mô phỏng?*
    - **Trả lời (Thắng):** Nhóm báo cáo **rất minh bạch hai tầng kiểm chứng**: (1) Bộ đối chứng 26 kịch bản (`scripts/compare_wazuh_vs_agent.py --cross-layer`) chạy mã nguồn thật của Tầng 0 (`E2.ubj + Exact TreeSHAP` trên mẫu `rt_test_sample_100.csv`) và Tầng 1 (`KillChainCorrelator + PolicyEngine`) với UFW ở chế độ **`test_mode`**, đối chiếu với mô phỏng Playbook tĩnh Wazuh. (2) Ngoài ra nhóm đã kiểm chứng **Live Lab End-to-End thật** (Wazuh Manager thật + Scapy thật + Ollama `qwen3:4b` thật + UFW thật + Gmail SMTP thật) như trình diễn trong demo và video.

18. **BGK:** *Nếu tiến vào Vòng Chung kết (`08/01/2027`), nhóm sẽ hoàn thiện thêm tính năng gì để tạo đột phá?*
    - **Trả lời (Cả hai):** Ưu tiên 3 mục rõ rệt nhất: (1) Tinh chỉnh/prompt-tune nhẹ mô hình cục bộ (hoặc dùng model mạnh hơn trên GPU 8–16 GB) đưa thời gian điều tra Tầng 2 xuống `< 15 giây`; (2) Bổ sung **RAG trên playbook NIST SP 800-61** + **duyệt HITL qua Telegram/Discord**; (3) Mở rộng thêm kịch bản **Windows Agent / Sysmon** và kiểm thử lưu lượng doanh nghiệp đa miền giảm Domain Shift.

---

## 5. Checklist Tổng Duyệt & Ngày Thi (`28–29/12/2026`)

### Tối Thứ Hai `28/12` (Tổng duyệt Google Meet — ~45 phút)
- [ ] Cả 2 bạn vào nhóm Zalo Tiểu ban A1 xác nhận **thời lượng** (5 hay 7 phút) & **thứ tự thi `A41`**.
- [ ] Tạo 1 link Google Meet test 2 người, bấm đồng hồ chạy thử **2 lượt trọn bài** (Lượt 1: bản chuẩn 7 phút; Lượt 2: nếu cần nén 5 phút).
- [ ] Chốt chuyển lời mượt giữa Thắng & Tiến, không dẫm chân nhau, test share toàn màn hình rõ chữ trên điện thoại/laptop.
- [ ] Tập hỏi–đáp ngẫu nhiên **6 câu khó nhất** trong Mục 4 (nhất là câu 1, 3, 6, 7, 15, 17).
- [ ] Chạy thử 1 ca Live `DOS_SYN_Hping` + `XDR Cross-Layer` sau bản vá `core/agent.py` mới để xác nhận `qwen3:4b` ra kết luận sạch đẹp.

### Chiều – Tối Thứ Ba `29/12` (`T-60 phút` trước giờ thi `18h30`)
- [ ] **`17h30`:** Cắm sạc laptop, kiểm tra ổ `D:` gắn chắc, bật sẵn 4G điện thoại làm mạng dự phòng, tắt thông báo Windows (*Do Not Disturb*).
- [ ] **`17h40`:** Bật 2 VM clone + 4 tab PowerShell → kiểm tra `http://localhost:8501` **cả 2 chấm đều XANH**.
- [ ] **`17h50`:** Chạy trước Ca 1 (`Whitelist AN TOÀN`) và Ca 3 (`XDR • CROSS-LAYER` + Gmail tự gửi) → gỡ chặn UFW về **`00`**.
- [ ] **`18h05`:** Đóng tab `apppasswords` và các tab riêng tư; mở sẵn 4 tab sạch (`Canva`, `Cockpit`, `Gmail`, `Video Demo YouTube dự phòng`); trên Kali chạy `sudo -v && clear` và gõ sẵn lệnh `hping3`.
- [ ] **`18h20`:** Cả 2 bạn vào phòng Google Meet https://meet.google.com/vqb-ksno-mjs (đúng 10 phút trước giờ thi), test nhanh mic & cam.
- [ ] **`18h30`:** Bình tĩnh, rõ ràng, tự tin tỏa sáng! 🎉

> *Lưu ý an toàn dữ liệu sau khi thi xong:* nhấn `Ctrl + C` tắt 4 tab PowerShell (Tab 1 `ollama serve` tắt cuối) rồi `sudo poweroff` cả 2 máy ảo clone trước khi Eject/rút ổ cứng di động `D:`.
