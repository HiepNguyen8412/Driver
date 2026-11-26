# Driver-NCS v1.9 — USB Whitelist / Source-only

## Đây là cây dự án đầy đủ, không phải bản vá lẻ

Khi giải nén, thư mục đầu tiên phải là `Driver-NCS/`. Bên trong có
`DlpUsbProtection.sln`, `Driver/`, `Common/`, `UserMode/`, `tools/`, `tests/`,
và các script cài đặt.

**Không có DlpGui.exe / DlpMinifilter.sys / DlpCli.exe đã build sẵn.**
Các binary Release đính kèm ở các phiên bản cũ không chứa các sửa đổi mới;
đóng gói lại chúng sẽ khiến giao diện vẫn y như cũ. Cần build lại trên máy
Windows có Visual Studio/WDK và kiểm tra thời gian tạo file trước khi cài.

## Thay đổi v1.9 (tiếp nối v1.8)

1. **F5 có thể bật khi whitelist trống.** Chế độ Enforce được gửi trực tiếp
   xuống Kernel ngay cả khi chưa có USB nào được duyệt. Kernel chỉ chấp nhận
   bật sau khi đã xác minh SystemRoot; USB trong phạm vi F5 chưa được duyệt
   sẽ bị từ chối truy cập.
2. Trang USB Whitelist nêu rõ: **0 USB đã duyệt + F5 bật = USB chưa duyệt
   bị chặn**. Không còn hộp thoại ép Admin thêm USB trước khi bật.
3. Thêm `tools/Inspect-F5Usb.ps1` để thu thập bằng chứng PnP từ VM khi Windows
   nhận USB nhưng Kernel không lấy được ID. Đây là công cụ **chỉ đọc**, không
   thay đổi chính sách.

## Giữ lại các thay đổi giao diện v1.8

1. Công tắc **USB Whitelist (F5)** nằm tại **Tổng quan & USB**, cạnh F1/F2.
2. Trang **USB Whitelist** liệt kê USB đang cắm và luôn có nút
   **Thêm whitelist / Xóa whitelist**, không còn nút xám `Chưa xác minh`.
3. Nếu Kernel chưa trả ID thiết bị, nhấn **Thêm whitelist** sẽ yêu cầu Kernel
   thử nhận dạng lại, **không** tự phê duyệt theo ký tự ổ đĩa E:/F:.
4. **Khung góc trái** hiển thị đồng thời cả ba trạng thái:
   `F1 Chống ghi`, `F2 Chặn thực thi`, `F5 Whitelist`.
   Từng dòng có `BẬT`/`TẮT`; F5 còn có `Audit`; nếu không đọc được Kernel
   thì hiện `Chưa rõ`, tránh báo sai `TẮT`.
5. F1/F2 không phụ thuộc vào trạng thái F5. Không tự bật F5 khi cắm USB.
6. Giữ nguyên quy trình installer chung 6 bước, không có yêu cầu nhập `VM`.

## Build rồi mới kiểm tra trên VM

1. Sao lưu thư mục cũ, tạo VM snapshot. Giải nén ZIP này vào thư mục làm việc:
   sẽ thấy `Driver-NCS\DlpUsbProtection.sln`.
2. Mở solution trong Visual Studio; chọn **Release | x64**. **Rebuild** cả
   `DlpMinifilter`, `DlpGui` và `DlpCli`.
3. Kiểm tra ba tệp mới:
   - `Driver-NCS\x64\Release\DlpMinifilter\DlpMinifilter.sys`
   - `Driver-NCS\x64\Release\DlpMinifilter\DlpGui.exe`
   - `Driver-NCS\x64\Release\DlpCli.exe`
4. Cài lại driver mới trên **VM** theo `InstallDriver-Release.bat`, sử dụng
   chứng chỉ **đúng với SYS đã ký**, sau đó đóng hẳn GUI cũ và mở GUI mới.
5. **Có thể bật F5 ngay cả khi whitelist đang trống**. Sau đó cắm USB và
   mở trang **USB Whitelist** → **Thêm whitelist**. Nếu nhận dạng chưa xong,
   đợi vài giây rồi bấm lại. Kiểm tra USB được duyệt và USB chưa duyệt
   riêng biệt trên VM.

Nếu F5 vẫn báo không nhận dạng được USB `E:`, mở PowerShell trong VM và chạy:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\Inspect-F5Usb.ps1 -DriveLetter E
```

Gửi lại `DiskNumber`, `BusType`, `PNPDeviceID` và `ParentID` để đối chiếu với
Kernel. Bạn có thể che phần serial nếu chia sẻ log ra ngoài môi trường test.

## Phạm vi kiểm chứng

- Kiểm tra tĩnh được chạy trên bản source này. Chưa có build WDK/Visual Studio
  hay test driver thực trên Windows VM tại môi trường tạo gói này.
- **Lỗi gốc PnP vẫn cần bằng chứng VM**: nếu Kernel không có ID thiết bị hợp lệ sau retry, chức năng phê duyệt
  **chưa thể hoạt động** cho USB đó. Không dùng tên ổ đĩa làm whitelist để
  tránh phê duyệt nhầm thiết bị sau khi ký tự ổ bị tái sử dụng.
- Không kiểm thử tính năng bảo mật trên máy thật khi chưa qua VM.
