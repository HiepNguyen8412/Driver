# F5 VM Installer v0.8: sửa nhầm Release và báo sai Test Mode

**Phạm vi:** Chỉ thay đổi launcher, preflight, hướng dẫn và kiểm tra tĩnh.
Không sửa Kernel F5/F1/F2, không thay đổi whitelist, không bật Enforce tự động.
**Trạng thái:** SOURCE ONLY, chỉ dùng trên VM có snapshot; chưa xác nhận build WDK hoặc runtime.

## Vì sao ảnh trước đó báo sai?

- Ảnh hiển thị watermark `Test Mode` nhưng `InstallDriver.bat` trong
  `x64\Release\DlpMinifilter` lại báo Test Mode chưa bật.
- Trong source F5 v0.7, installer chuẩn chỉ được nối với `x64\Debug` và
  kiểm tra chuỗi tiếng Anh `testsigning *Yes`. Launcher cũ ở thư mục Release
  không được mã nguồn mới quản lý, nên build xong vẫn có thể chạy script cũ.
- Các điểm này **được chứng minh từ source và ảnh**, còn nguyên nhân lỗi mới
  trên máy sau khi áp dụng v0.8 vẫn phải đọc `Driver\InstallDriver.log`.

## Thay đổi ở v0.8

1. `InstallDriver.bat` mặc định chọn **Debug**; `InstallDriver-Release.bat`
   chọn **Release** tường minh. Không fallback giữa hai cấu hình.
2. `DlpGui.vcxproj` khi build Release **copy lại launcher**
   `tools\ReleaseOutputInstallDriver.bat` vào
   `x64\Release\DlpMinifilter\InstallDriver.bat` để file cũ không tiếp tục
   nằm đó. Launcher này điều hướng về gốc source; không hỗ trợ tách riêng
   thư mục Release ra khỏi cây source để cài thử F5.
3. `tools\Test-F5TestMode.ps1` chỉ đọc chính sách Code Integrity **đang chạy**
   từ `NtQuerySystemInformation(SystemCodeIntegrityInformation)`.
   Bit `CODEINTEGRITY_OPTION_TESTSIGN` (`0x02`) mới là điều kiện qua cổng.
   In toàn bộ BCDEdit vào log để đối chiếu nhưng không phụ thuộc chuỗi
   tiếng Anh được định dạng bởi `findstr`. Nếu API không khả dụng, **dừng
   an toàn** và báo lỗi; không vượt qua kiểm tra bảo vệ của Windows.
4. `tools\Verify-F5Vm.ps1` nhận `-Configuration Debug|Release`, xác minh
   GUI, CLI, SYS và cert đúng cấu hình, SHA-256 SYS đã cài, trạng thái
   `fltmc` và lệnh `DlpCli f5 status`. Kiểm tra thời gian file chỉ là
   hàng rào chống nhầm binary, **không thay cho xác minh build/phân tích kernel**.

## Chạy thử trên Windows VM

1. Snapshot VM. Giải nén **toàn bộ** bản nguồn v0.8 vào thư mục mới,
   ví dụ `C:\DriverNCS\F5-v08` (tránh overlay vào output Release v0.7).
2. Visual Studio: `DlpUsbProtection.sln` → **x64 | Release** →
   **Rebuild Solution** (cả `DlpMinifilter`, `DlpGui`, `DlpCli`).
   Mở thư mục `x64\Release\DlpMinifilter` và kiểm tra `InstallDriver.bat`
   mới. Trong file phải có `ReleaseOutputInstallDriver` ở dòng chú thích.
3. Mở CMD với quyền Administrator tại thư mục **gốc** source, kiểm tra:

   ```cmd
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Test-F5TestMode.ps1
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Verify-F5Vm.ps1 -Phase Preflight -Configuration Release
   ```

4. Chỉ khi cả hai PASS, đóng GUI cũ trong tray, chạy:

   ```cmd
   InstallDriver-Release.bat
   ```

   Nhập `VM` để xác nhận; sau khi cài xong:

   ```cmd
   RunF5Gui-VM.bat Release
   ```

5. Nếu lỗi, **không bật thử F5 Enforce**. Gửi nội dung log
   `Driver\InstallDriver.log` tính từ dòng `[FAIL]` đầu tiên và output:

   ```cmd
   fltmc filters
   sc query DlpMinifilter
   ```

   Không khuyến nghị dùng `bcdedit /set testsigning on` lặp lại khi VM
   đã hiển thị Test Mode; kiểm tra chính sách runtime và chữ ký SYS trước.

## Giới hạn còn tồn tại

- Không xác minh WDK compile/runtime ở Linux; trạng thái triển khai **NO-GO**
  ngoài VM. Cài minifilter có thể gây BSOD nên cần snapshot trước khi thử.
- `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` của driver có thể khiến
  unload phiên bản đang chạy thất bại. Installer cố ý dừng nếu kernel vẫn
  giữ bản cũ; cần dừng kiểm thử, không cưỡng chế copy SYS đang được sử dụng.
- `NtQuerySystemInformation` là API nội bộ, có thể thay đổi trong các bản
  Windows tương lai. Khi không truy vấn được, script dừng với log chi tiết.
- Release trong bản này **vẫn là test-signed VM build**, không phải bản ký
  chính thức để cài trên máy thật.
