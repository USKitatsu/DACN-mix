<!-- Sinh tự động bởi scripts/compare_wazuh_vs_agent.py lúc 2026-12-04T14:53:03 | live_llm=False -->
| Phương pháp | Xử lý đúng | Recall tấn công | Hành động sai (FP / FN) |
| :--- | :---: | :---: | :---: |
| **Playbook cố định (Wazuh Active Response)** | 50.0% (10/20) | 45.5% (5/11) | 10 (4 / 6) |
| **AI SOC Agent (Hybrid + ReAct đa bước)** | 90.0% (18/20) | 90.9% (10/11) | 2 (1 / 1) |

- Thời gian quyết định Tầng 1 (logic, chưa gồm SSH/UFW): TB **8.7 ms**
- Tầng 2 ReAct (Ollama qwen3:4b thật, công cụ trả dữ liệu mô phỏng theo kịch bản): 6 lượt, TB **2.83 tool/lượt** (min 2, max 3), TB **77.1 s/lượt**, 0 lượt không ra kết luận hợp lệ

### Kịch bản Agent xử lý sai (2/20)
1. **`E1_DISTRIBUTED_BOTNET_SPRAY` — False Negative (bỏ lọt)**: Thách thức 1: Botnet rải mật khẩu phân tán từ 3 IP (mỗi IP chỉ thử 2 lần vào 1 user)
   - Nguyên nhân: Bỏ lọt (False Negative): Bộ tương quan KillChainCorrelator theo dõi bộ đếm thất bại độc lập theo từng src_ip trong cửa sổ 300s. Khi botnet chia nhỏ 6 lần thử sang 3 IP khác nhau (mỗi IP chỉ 2 lần Rule 5760 Level 5), không IP nào chạm ngưỡng cảnh báo Level >= 7 nên tất cả chỉ lưu vào Telemetry Buffer mà chưa kích hoạt phân tích liên-IP (Cross-IP Spray Aggregation).
   - Hướng khắc phục: Bổ sung bộ đếm toàn cục theo target_user / subnet /24 trong cửa sổ trượt để phát hiện Password Spraying phân tán.
2. **`E3_ADMIN_EXTREME_TYPO_12X` — False Positive (chặn nhầm)**: Thách thức 3: Admin 'admin_duytien' kẹt phím CapsLock gõ sai liên tiếp 12 lần (> ngưỡng fail-safe 10)
   - Nguyên nhân: Chặn nhầm (False Positive): Cơ chế Anti-Lockout đặt ngưỡng an toàn tối đa (fail-safe cap) là 10 lần sai trong cửa sổ 5 phút để phòng ngừa tấn công chậm mạo danh tài khoản Admin. Khi Admin thực sự kẹt phím gõ sai tới 12 lần, hệ thống ưu tiên nguyên tắc an toàn phòng thủ và kích hoạt chặn tạm thời 15 phút.
   - Hướng khắc phục: Tích hợp xác thực MFA/OTP hoặc danh sách dải IP VPN quản trị nội bộ để nới ngưỡng an toàn riêng cho phiên quản trị tin cậy.
