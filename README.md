<p align="center">
  <img src="Resources/AppIcon.png" width="128" alt="NeonVeil icon">
</p>

<h1 align="center">NeonVeil</h1>

<p align="center">
  <b>DNS mã hoá toàn hệ thống · vượt DPI · proxy cục bộ — cho macOS</b><br>
  Native Swift + SwiftUI · menu bar · Tiếng Việt / English
</p>

<p align="center">
  <a href="https://github.com/azxje1506/neonveil/actions/workflows/ci.yml"><img alt="ci" src="https://img.shields.io/github/actions/workflow/status/azxje1506/neonveil/ci.yml?branch=main&label=ci&logo=github"></a>
  <a href="https://github.com/azxje1506/neonveil/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/azxje1506/neonveil?label=release&color=orange"></a>
  <a href="https://github.com/azxje1506/neonveil/releases"><img alt="downloads" src="https://img.shields.io/github/downloads/azxje1506/neonveil/total?label=downloads&color=brightgreen"></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-GPL--3.0-blue"></a>
  <img alt="platform" src="https://img.shields.io/badge/platform-macOS%2013%2B%20%7C%20Apple%20Silicon%20%26%20Intel-blue">
</p>

<p align="center">
  <a href="https://github.com/azxje1506/neonveil/releases/latest"><b>⬇︎ Tải bản mới nhất (.dmg)</b></a>
</p>

---

**English:** NeonVeil is a native macOS app that encrypts every DNS query on your Mac (DoH / DoT / DoQ), bypasses DPI filtering with a built-in desync proxy, blocks ads with rule lists, and always restores your original network settings. macOS port inspired by [hashcott/ghostline](https://github.com/hashcott/ghostline).

> Dành cho quyền riêng tư, bảo mật và nghiên cứu. Bạn tự chịu trách nhiệm tuân thủ pháp luật địa phương và điều khoản của nhà mạng. Phần mềm cung cấp "nguyên trạng", không bảo hành.

## Tính năng

| Nhóm | Có gì |
|---|---|
| DNS mã hoá | DNS server cục bộ trên `127.0.0.1:53` / `[::1]:53`, trỏ DNS hệ thống vào đó, chuyển tiếp qua **DoH / DoT / DoQ**. Cache theo TTL, tự chuyển máy chủ khi lỗi. |
| Chọn máy chủ | Quét song song, loại máy chủ bị đầu độc, chọn nhanh nhất, **nhớ máy chủ tốt nhất theo từng mạng**, tự quét lại khi đổi mạng. |
| Kiểm tra rò rỉ | Xác minh resolver hệ thống trỏ về NeonVeil **và** truy vấn thử thật sự đi qua NeonVeil. |
| Vượt DPI | Engine kiểu tpws/zapret viết bằng Swift: tách ClientHello thành 2 TLS record, tách TCP giữa SNI, trễ giữa các gói, đảo hoa/thường header `Host`. **Tự phát hiện trang bị chặn**, **tự dò chiến lược**, **chặn QUIC**, **phân mảnh DoH**. |
| Proxy cục bộ | HTTP, HTTPS, SOCKS4/5 chung một cổng; tự đặt làm proxy hệ thống; chia sẻ LAN kèm QR; rule `proxy` đi qua proxy phía trên. |
| Rule & list | block / allow / `ip=` / `fragment` / `proxy` / `direct`; khớp domain, `full:`, `keyword:`, `regexp:`, `cidr:`. Nhập list hosts, AdBlock/AdGuard, dnsmasq, Unbound, RPZ, Clash, v2ray, sing-box. Preset: AdGuard, StevenBlack, OISD, HaGeZi, hostsVN. |
| DNS cho mạng LAN | Điện thoại / TV / router dùng NeonVeil qua cổng 53. |
| Chẩn đoán | Biểu đồ độ trễ 60 giây, tra cứu DNS nhiều nguồn & phát hiện đầu độc, quét máy chủ (độ trễ, mất gói, DNSSEC, lọc quảng cáo), tìm IP sạch Cloudflare, đọc/tạo DNS stamp. |
| Giao diện | Chế độ **Simple** (một nút nguồn) và **Full**, menu bar, phong cách cyberpunk neon. |

## Cài đặt

**Yêu cầu:** macOS 13 Ventura trở lên (Apple Silicon hoặc Intel).

1. Tải `NeonVeil-x.y.z.dmg` ở mục [**Releases**](https://github.com/azxje1506/neonveil/releases/latest).
2. Mở file DMG, **kéo NeonVeil vào Applications**.
3. Lần đầu mở: app chưa được Apple notarize nên macOS sẽ chặn. **Chuột phải vào NeonVeil → Open → Open**.
   (macOS 15+: *System Settings → Privacy & Security → Open Anyway*, hoặc chạy `xattr -dr com.apple.quarantine /Applications/NeonVeil.app`.)
4. Bấm **Cài dịch vụ** và nhập mật khẩu máy. Việc này chỉ cần làm một lần. Dịch vụ nền cần quyền root để đổi DNS hệ thống và lắng nghe cổng 53.

## Hướng dẫn sử dụng

### Chế độ Simple

Đây là màn hình hiện ra khi mở app, và cũng là bảng hiện ra khi bấm icon trên menu bar.

1. **Bấm nút nguồn.** App quét máy chủ khoảng 5–15 giây rồi hiện `[ PROTECTED ]_`. Từ lúc này mọi truy vấn DNS đều được mã hoá.
2. **Chọn chế độ bảo vệ:**

   | Chế độ | Khi nào dùng |
   |---|---|
   | **Chỉ DNS** | Chỉ muốn mã hoá DNS, không đụng tới gì khác. |
   | **DNS + vượt DPI** *(khuyên dùng)* | Thêm vượt DPI cho các trang bị nhà mạng chặn theo SNI. App tự phát hiện trang bị chặn. |
   | **Tối đa** | Áp dụng vượt DPI cho mọi trang, chặn QUIC, phân mảnh cả DoH. Dùng khi chế độ trên chưa đủ. |
   | **Tuỳ chỉnh** | Mở chế độ Full để tự chỉnh từng thông số. |

3. Ô thông tin hiển thị máy chủ đang dùng, độ trễ, trạng thái vượt DPI, số truy vấn đã chặn và thời gian chạy.

Thoát app hay đóng cửa sổ **không** dừng bảo vệ, vì dịch vụ nền vẫn chạy. Muốn tắt thì bấm nút nguồn.

### Chế độ Full

Bấm tab **FULL** để mở các trang sau:

- **Tổng quan:** trạng thái, biểu đồ độ trễ 60 giây, kết quả kiểm tra rò rỉ, thống kê.
- **Máy chủ:** bật/tắt từng máy chủ, chọn máy chủ ưu tiên, quét, thêm máy chủ mới hoặc dán stamp `sdns://`.
- **Rule & danh sách:** viết rule riêng, thêm list chặn quảng cáo (có preset), chọn cách trả lời cho tên miền bị chặn.
- **Vượt DPI:** chọn phạm vi, chiến lược, nút **Tự dò** để tìm chiến lược hợp với nhà mạng của bạn, và **Thử một trang**.
- **Proxy:** cổng, đặt làm proxy hệ thống, chia sẻ LAN, proxy phía trên, danh sách kết nối trực tiếp.
- **DNS cho LAN:** cho điện thoại/TV dùng chung, có mã QR.
- **Công cụ:** tra cứu DNS, quét máy chủ, tìm IP sạch Cloudflare, đọc/tạo DNS stamp.
- **Nhật ký:** log dịch vụ và log truy vấn. Log truy vấn chỉ lưu trong RAM.
- **Cài đặt:** ngôn ngữ, tự kết nối khi khởi động, sao lưu/khôi phục, gỡ cài đặt.

### Kiểm tra hoạt động

```bash
scutil --dns | grep "nameserver\[0\]" | head -1   # → 127.0.0.1
dig example.com                                     # → SERVER: 127.0.0.1#53
```
Hoặc mở <https://1.1.1.1/help> / <https://dnsleaktest.com>: kết quả phải là máy chủ đang dùng, không phải DNS của nhà mạng.

### Cú pháp rule

```
ads.example.com              # chặn (gồm cả tên miền con)
allow good.ads.example.com   # không bao giờ chặn
full:exact.example.com       # chỉ đúng tên này
example.org ip=1.2.3.4       # trả IP cố định
keyword:tracker
regexp:^ad[0-9]+\.
cidr:203.0.113.0/24          # chặn câu trả lời thuộc dải này
youtube.com fragment         # luôn áp dụng vượt DPI
example.net proxy            # đi qua proxy phía trên
bank.example direct          # không bao giờ vượt DPI
```

### Mất mạng? Khôi phục DNS

NeonVeil lưu cài đặt DNS và proxy gốc trước mỗi lần thay đổi, rồi khôi phục chúng trong 5 trường hợp:

- khi ngắt kết nối;
- khi dịch vụ bị tắt;
- khi dịch vụ crash (launchd khởi động lại nó và nó khôi phục trước);
- khi khởi động lại máy;
- bởi một **tác vụ khôi phục chạy mỗi phút**, kể cả khi app đã bị xoá.

Nếu vẫn cần khôi phục bằng tay:

- Trong app: **Cài đặt → Khôi phục DNS ngay**.
- Bằng Terminal:
  ```bash
  sudo "/Library/Application Support/Ghostline/restore.sh"
  ```

### Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| *Cannot start local DNS server on port 53* | Có app khác đang dùng cổng 53 (Docker, dnsmasq, VPN). Kiểm tra bằng `sudo lsof -nP -i :53`. |
| Kiểm tra rò rỉ báo lỗi | VPN hoặc profile MDM đang ghi đè DNS. Tắt VPN, hoặc dùng NeonVeil khi không bật VPN. |
| Trang vẫn không vào được dù đã bật vượt DPI | Thử chế độ **Tối đa**, hoặc chạy **Tự dò** ở tab Vượt DPI. Nếu trang trả về **HTTP 403** thì chính website đang chặn IP Việt Nam; vượt DPI không xử lý được trường hợp này. |
| Dịch vụ không phản hồi | **Cài đặt → Cài lại dịch vụ**, hoặc xem `/Library/Logs/Ghostline/ghostlined.log`. |

### Gỡ cài đặt

Vào **Cài đặt → Gỡ cài đặt…**. App sẽ khôi phục DNS và proxy, xoá dịch vụ, rồi anh/chị kéo NeonVeil vào Thùng rác.

## Build từ mã nguồn

Cần Xcode 15+ hoặc Command Line Tools có Swift 5.9+.

```bash
git clone https://github.com/azxje1506/neonveil.git neonveil && cd neonveil
bash scripts/build-app.sh                 # → build/NeonVeil.app
INSTALL=1 bash scripts/build-app.sh       # + chép vào /Applications
DMG=1 bash scripts/build-app.sh           # + tạo build/NeonVeil-x.y.z.dmg
swift test                                # test phần lõi
```

### Kiến trúc

```
apps → DNS hệ thống → 127.0.0.1:53 (ghostlined, root) → DoH · DoT · DoQ
browser → proxy hệ thống → 127.0.0.1:8881 (ghostlined) → desync ClientHello → website
NeonVeil.app (user) ⇄ /var/run/com.ghostline.sock ⇄ ghostlined (launchd, KeepAlive)
```

```
Sources/GhostlineCore/   model, DNS message, rule & list parser, DNS stamp, IPC (dùng chung)
Sources/ghostlined/      DNS server, resolver, DoH/DoT/DoQ, networksetup & pf, proxy + DPI desync, chẩn đoán
Sources/Ghostline/       app SwiftUI (NeonVeil): Simple, menu bar, Full
Resources/               install.sh (cài/gỡ/khôi phục), Info.plist, icon
scripts/                 build-app.sh, publish-github.sh
```

Dịch vụ nền vẫn giữ tên kỹ thuật `ghostline` (`com.ghostline.daemon`, `/Library/Application Support/Ghostline`).

### Khác biệt so với Ghostline (Windows/Linux)

- **Vượt DPI** dùng engine desync trong proxy thay vì WinDivert hoặc NFQUEUE, vì macOS không có hai cơ chế này. Do đó chỉ áp dụng cho app dùng proxy hệ thống, gồm trình duyệt và đa số app.
- **Chưa có:** DNSCrypt, Fake SNI, danh sách máy chủ có chữ ký số, tự cập nhật.
- **DoQ** mở một kết nối QUIC cho mỗi truy vấn, nên chậm hơn DoH/DoT.

## Giấy phép

GPL-3.0. Cảm ơn [hashcott/ghostline](https://github.com/hashcott/ghostline), AdGuard dnsproxy, zapret và GoodbyeDPI vì ý tưởng.
