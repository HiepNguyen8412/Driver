# F5 VM v0.9 — Rà soát và khắc phục Preflight Release

**Trạng thái:** Source-only, chỉ thử trên VM có snapshot. Chưa build WDK
hay nạp driver trên Windows từ môi trường soạn bản này. Không sửa mã Kernel,
không chỉnh logic F1/F2/F5 hoặc dữ liệu whitelist.

## Bằng chứng từ lỗi của người dùng

Ảnh bộ cài có dòng:

```text
[LOI] Binary Release cu hon source hoac thieu GUI/CLI. Xem InstallDriver.log.
```

Lỗi đến từ `Verify-F5Vm.ps1 -Phase Preflight -Configuration Release`
trước khi kiểm tra Test Mode, nhập `VM`, cài certificate hoặc copy `.sys`.
Đây không phải bằng chứng Test Mode tắt. **Chưa có `InstallDriver.log`
trên VM** nên không thể chỉ đích danh file nào đang thiếu/cũ.

## Các phát hiện trực tiếp trong source v0.8

| Phát hiện | Bằng chứng | Sửa trong v0.9 |
|---|---|---|
| CLI OutDir chưa tường minh | `DlpCli.vcxproj` không có `OutDir` trong Debug/Release, nhưng Preflight giả định `x64\<Config>\DlpCli.exe` | Khóa OutDir trên cả Debug/Release |
| Console che lỗi gốc | Batch gom mọi lỗi Preflight thành một câu chung; chi tiết chỉ ở log | In `[FAIL]` gốc ngay trên console và giữ log |
| Không phân biệt file thiếu/file cũ | PowerShell `throw` có chi tiết nhưng thiếu timestamp trong log | Log đường dẫn và UTC timestamp của source/binary |
| PostInstall dùng Get-Service cho kernel driver | `Get-Service -Name` không phải công cụ phù hợp để liệt kê device-driver services | Dùng `sc.exe query DlpMinifilter` và kiểm tra số trạng thái `4` |

## Mục tiêu triển khai trên VM

1. Giải nén **nguyên cây nguồn v0.9** vào thư mục mới, ví dụ
   `C:\DriverNCS\F5-v09\`.
2. Mở `DlpUsbProtection.sln`; chọn `Release | x64` rồi **Rebuild Solution**.
   Kiểm tra cả ba project thành công; phải có:

   ```text
   x64\Release\DlpMinifilter\DlpMinifilter.sys
   x64\Release\DlpMinifilter\DlpGui.exe
   x64\Release\DlpCli.exe
   x64\Release\DlpMinifilter.cer
        HOẶC x64\Release\DlpMinifilter\DlpMinifilter.cer
   ```

3. CMD **Run as administrator** tại thư mục gốc, chạy Preflight trực tiếp:

   ```cmd
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Verify-F5Vm.ps1 -Phase Preflight -Configuration Release
   ```

   Nếu `[FAIL] Thiếu ...` → tìm đường dẫn cụ thể rồi kiểm tra project build.
   Nếu `[FAIL] ... binary cũ hơn source` → so thời gian UTC trong output,
   Rebuild Solution tại đúng thư mục source (không copy `.exe` từ bản cũ).
   Nếu lỗi SDK/WDK → xem Build Output trong Visual Studio; không đổi mục
   tiêu SDK một cách đoán mò.

4. Nếu Preflight PASS, tiếp tục kiểm tra chính sách Test Mode runtime:

   ```cmd
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Test-F5TestMode.ps1
   ```

5. **Chỉ khi cả hai PASS**, snapshot VM, đóng GUI cũ và cài thử:

   ```cmd
   InstallDriver-Release.bat
   ```

6. Nếu bộ cài xác nhận F5 IPC thành công, mở:

   ```cmd
   RunF5Gui-VM.bat Release
   ```

   Kiểm tra F1/F2/F5 trạng thái, thêm whitelist và thử USB trên VM trước
   khi bật Enforce. Không xem các kiểm tra tĩnh như bằng chứng USB đã bị chặn.

## Khi vẫn lỗi

Gửi `Driver\InstallDriver.log` và kết quả:

```cmd
fltmc filters
sc.exe query DlpMinifilter
```

**Cổng chưa đạt:** build/driver runtime, chữ ký cert đối chiếu với SYS và
hành vi cắm/rút USB. Chưa kết luận triển khai thành công khi thiếu log VM.

Nguồn tham khảo:

- Microsoft Learn — Change the build output directory:
  https://learn.microsoft.com/en-us/visualstudio/ide/how-to-change-the-build-output-directory
- Microsoft Learn — Get-Service: enumeration excludes device-driver services:
  https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-service
- Microsoft Learn — Sc.exe query supports `type= driver`:
  https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-query
