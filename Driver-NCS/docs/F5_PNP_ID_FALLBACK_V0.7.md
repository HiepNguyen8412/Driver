# Feature 5 v0.7 · Sửa hướng truy xuất PnP ID khi USB đã mount

**Vấn đề báo từ VM:** `USB Flash Drive (E:)` có trong GUI nhưng Kernel
trả `IdentityState=3`, nút Thêm whitelist không khả dụng. Ổ đôi khi hiển thị
`FAT32` và `0.0 / 0.0 GB` dù không đọc được metadata trong chế độ Enforce.

## Thay đổi

- Kernel (`UsbAllowlist.c`): worker truy vấn `DEVPKEY_Device_InstanceId` từ
  storage PDO. Nếu property không có hoặc thuộc namespace khác USB/SCSI,
  thử `DEVPKEY_Device_Parent` từ **cùng PDO**. Chỉ xét nhánh này khi BusType
  đã được xác minh USB; yêu cầu chuỗi hợp lệ, có NUL, độ dài trong giới hạn
  và namespace USB/SCSI. Không dựa vào chữ cái `E:` để cấp quyền.
- Nếu cả hai không dùng được, log cả NTSTATUS của direct/parent. Tiếp tục
  retry hữu hạn của v0.5 và hiển thị lỗi thay vì treo chờ vĩnh viễn.
- GUI (`main.cpp`): ổ USB đã nhận vẫn được hiển thị. Khi không lấy được
  filesystem hoặc capacity, hiện `Chưa xác định` / `Không đọc được thông
  tin dung lượng`; không suy đoán FAT32 hoặc 0.0 GB.
- Registry persistence của v0.6 không thay đổi.

## Các bước kiểm thử BẮT BUỘC

1. Snapshot VM. Rebuild đồng bộ cả SYS/GUI/CLI từ **source v0.7** ở x64
   Debug, ký test SYS và chạy preflight. Đóng hết GUI v0.6 trước khi cài.
2. Trước khi bật F5, cắm USB thử nghiệm. Xem USB card hiện ra. Kernel phải
   trả IdentityState=2 để nút **Thêm whitelist** hoạt động.
3. Trong Command Prompt Admin:

   ```cmd
   x64\Debug\DlpCli.exe f5 status
   x64\Debug\DlpCli.exe f5 inspect E:
   fltmc instances
   ```

4. Nếu IdentityState vẫn là 3: ghi log DebugView/WinDbg chứa chuỗi
   `[DLP][F5] PnP identity unavailable: direct=..., parent=...`, gửi
   output cùng thông tin thiết bị từ Device Manager. Không tự sửa Registry
   whitelist hoặc cố duyệt theo tên ổ đĩa.
5. Chỉ khi ID hợp lệ mới nhấn Thêm whitelist, bật F5, kiểm tra USB chưa
   duyệt bị chặn và USB đã duyệt được phép đi qua gate F5.

## Giới hạn cần hiểu rõ

Đây là **bản vá có cơ sở kỹ thuật nhưng chưa chứng minh trên USB thực tế**.
Parent device ID là một cấp trong cây PnP; có thiết bị cần truy ngược
nhiều cấp. Nếu cả direct và parent đều không có namespace USB/SCSI,
phải thiết kế thêm mapping từ disk PDO tới USB PnP ancestry, có kiểm thử
định danh / multi-LUN / VHD. Không nới lỏng kiểm tra ID để hiển thị
“Thêm whitelist” giả.

Không chạy trên máy thật/production. Không tuyên bố G1 PASS cho tới khi
rebuild WDK + test hotplug/approve/restart trên VM hoàn tất.
