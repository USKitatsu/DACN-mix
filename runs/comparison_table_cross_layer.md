<!-- Sinh tự động bởi scripts/compare_wazuh_vs_agent.py lúc 2026-12-22T00:51:30 | live_llm=False -->
| Phương pháp | Xử lý đúng | Recall tấn công | Hành động sai (FP / FN) |
| :--- | :---: | :---: | :---: |
| **Playbook cố định (Wazuh Active Response)** | 42.3% (11/26) | 31.2% (5/16) | 15 (4 / 11) |
| **SentinelXDR (Cross-Layer Dual-AI)** | 96.2% (25/26) | 100.0% (16/16) | 1 (1 / 0) |

- Thời gian quyết định Tầng 1 (logic, chưa gồm SSH/UFW): TB **7.75 ms**

### Kịch bản Agent xử lý sai (1/26)
1. **`E3_ADMIN_EXTREME_TYPO_12X` — False Positive (chặn nhầm)**: Thách thức 3: Admin 'admin_duytien' kẹt phím CapsLock gõ sai liên tiếp 12 lần (> ngưỡng fail-safe 10)
   - Nguyên nhân: Chặn nhầm (False Positive): Cơ chế Anti-Lockout đặt ngưỡng an toàn tối đa (fail-safe cap) là 10 lần sai trong cửa sổ 5 phút để phòng ngừa tấn công chậm mạo danh tài khoản Admin. Khi Admin thực sự kẹt phím gõ sai tới 12 lần, hệ thống ưu tiên nguyên tắc an toàn phòng thủ và kích hoạt chặn tạm thời 15 phút.
   - Hướng khắc phục: Tích hợp xác thực MFA/OTP hoặc danh sách dải IP VPN quản trị nội bộ để nới ngưỡng an toàn riêng cho phiên quản trị tin cậy.
