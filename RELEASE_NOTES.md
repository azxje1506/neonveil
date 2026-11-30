## NeonVeil 0.2.1

Bản phát hành đầu tiên của NeonVeil: DNS mã hoá, vượt DPI và proxy cục bộ cho macOS 13+.

### Cài đặt
1. Tải **NeonVeil-0.2.1.dmg** bên dưới, mở ra rồi kéo **NeonVeil** vào **Applications**.
2. Lần đầu mở: **chuột phải → Open → Open**. App chưa được Apple notarize nên phải mở theo cách này.
   macOS 15+: *System Settings → Privacy & Security → Open Anyway*.
3. Bấm **Cài dịch vụ**, nhập mật khẩu máy, rồi bấm nút nguồn.

### Có gì
- DNS mã hoá toàn hệ thống qua DoH / DoT / DoQ. Tự chọn máy chủ nhanh nhất và nhớ theo từng mạng.
- Kiểm tra rò rỉ DNS sau khi kết nối.
- Vượt DPI: tách TLS ClientHello, tự phát hiện trang bị chặn, tự dò chiến lược, chặn QUIC.
- Proxy HTTP / HTTPS / SOCKS5, chia sẻ LAN, rule `proxy` đi qua proxy phía trên.
- Rule và list chặn quảng cáo: AdGuard, StevenBlack, OISD, HaGeZi, hostsVN…
- Chế độ Simple (một nút nguồn) và Full, menu bar, biểu đồ độ trễ 60 giây, giao diện cyberpunk.
- Tiếng Việt / English.
- Tự khôi phục DNS khi ngắt kết nối, khi lỗi, khi khởi động lại máy, và qua tác vụ khôi phục mỗi phút.

### Lưu ý
- Vượt DPI chỉ áp dụng cho app dùng proxy hệ thống (trình duyệt và đa số app).
- Trang trả về HTTP 403 nghĩa là chính website chặn theo IP; vượt DPI không xử lý được trường hợp này.
- Chưa hỗ trợ DNSCrypt và Fake SNI.
