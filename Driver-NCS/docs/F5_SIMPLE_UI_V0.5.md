# Feature 5 v0.5 · Bật/Tắt và Thêm/Xóa whitelist trực tiếp

> **TÀI LIỆU LỊCH SỬ v0.5.** Bản v0.6 đã bổ sung Registry persistence;
> đọc [F5_REGISTRY_PERSISTENCE_V0.6.md](F5_REGISTRY_PERSISTENCE_V0.6.md).

## UX mục tiêu

1. Mở GUI: F1, F2, F5 là ba công tắc độc lập. Tắt F5 không xóa whitelist.
2. Cắm USB: card USB xuất hiện khi Windows đã mount ổ có ký tự drive.
3. Worker Kernel tự đọc PnP ID; GUI hiển thị **Thêm whitelist** chỉ khi
   Kernel xác minh được ID. Nếu không, hiện lỗi và không tạo phê duyệt giả.
4. Bật F5: Kernel chuyển Enforce. Nếu whitelist trống, GUI chỉ hỏi một
   xác nhận ngắn vì mọi USB chưa duyệt có thể bị chặn.
5. Bấm **Xóa whitelist** để thu hồi. Không cần đổi sang Audit để quét.

## Những gì đã sửa trong mã

- `UserMode/GUI/main.cpp`: bỏ nút Quét ID (Audit) và hướng dẫn nhiều bước;
  nút thiết bị là Thêm/Xóa whitelist. Công tắc không còn từ chối Enforce chỉ
  vì số lượng thiết bị đã duyệt bằng 0. Không tự thay đổi Mode khi nhận USB.
- `Driver/Features/UsbAllowlist/UsbAllowlist.c`: lỗi PnP property tạm thời
  có thể quay về trạng thái chờ để worker thử lại. Không cấp phép bằng tên
  USB hoặc ký tự ổ đĩa; có log NTSTATUS khi thất bại.
- `Driver/Core/VolumeContext.c`: cho phép retry identity trên origin đã xác
  định USB, giới hạn tối đa 3 lần; trạng thái cuối cùng là lỗi nếu không lấy
  được identity hợp lệ.

## Cài đặt trên máy ảo Windows

1. Tạo snapshot VM, giải nén source v0.5 vào thư mục mới.
2. Mở `DlpUsbProtection.sln` và **Rebuild 3 project** ở x64 Debug bằng VS/WDK.
3. Ký test SYS mới, chuẩn bị chứng chỉ `.cer` phù hợp; chạy
   `tools\Verify-F5Vm.ps1 -Phase Preflight` bằng quyền Admin.
4. Nếu kiểm tra đạt, chạy `InstallDriver.bat`, xác minh
   `x64\Debug\DlpCli.exe f5 status`, rồi mở `RunF5Gui-VM.bat`.
5. Cắm USB. **Không bật Audit.** Quan sát USB card và nút Thêm whitelist.
6. Phê duyệt USB thử nghiệm rồi bật/tắt F5 qua switch. Kiểm tra độc lập F1/F2.

## Trường hợp vẫn hiện lỗi nhận diện

Chạy `x64\Debug\DlpCli.exe f5 inspect E:` và gửi output kèm log Kernel
(DebugView/WinDbg). Mã mới ghi trạng thái truy vấn PnP trong log, giúp
phân biệt thiếu thuộc tính, PDO không phù hợp và timeout. Không có bằng
chứng WDK build / USB hotplug VM ở môi trường bàn giao hiện tại, vì thế
**chưa tuyên bố lỗi định danh đã hết trên mọi USB**.

Minifilter này chặn *file I/O trên USB volume* khi Enforce, không phải USB
bus blocker. USB vẫn được Windows nhận và hiện trong Explorer; thiết bị
không có volume/drive letter cần cơ chế PnP notification khác. Whitelist
đang lưu RAM, không khôi phục sau khi reboot. Không dùng trên host/production.
