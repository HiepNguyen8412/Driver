# F5 USB Allowlist — VM Release v1.0 (bản gỡ lỗi cài đặt)

**Phạm vi:** Chỉ thử trong Windows VM có snapshot. Giữ nguyên mã Kernel
F1/F2/F5 và GUI/CLI từ `Driver(6).zip` do người dùng gửi. Gói này đã mang
theo các binary Release có trong ZIP gốc; không yêu cầu rebuild chỉ để
thử chạy bộ cài. Không tuyên bố đã chạy được driver trên VM vì ở đây không
có Windows/WDK runtime.

## Bằng chứng trực tiếp từ Driver(6).zip

- Build log **DlpMinifilter/GUI/CLI Release đều thành công**, SYS test-signed.
- `DlpMinifilter.sys` ký bằng `WDKTestCert Admin,134377416296364928`.
- Chứng chỉ **cũ** tại `x64\Release\DlpMinifilter.cer` có fingerprint
  `DF77ECC361229977C72FFA8F026407A0CC96D486BA9EE1FCCFCC990F144F3F54`.
- Chứng chỉ **đúng** nằm cạnh SYS tại
  `x64\Release\DlpMinifilter\DlpMinifilter.cer` có fingerprint
  `D07A46AD4D854A961D218CB6C15CF7568E2354D4EF1F367BA170635ECF208CC0`,
  trùng với signer của chữ ký nhúng trong SYS.
- Installer v0.9 **ưu tiên chứng chỉ cũ** (nằm ở `x64\Release`), sau đó
  mới thử chứng chỉ cạnh SYS. Đây là một lỗi lựa chọn chứng chỉ có thật.
- Ảnh người dùng cho thấy Preflight trả nonzero nhưng không in ra lỗi
  PowerShell chi tiết. Không có `Driver\InstallDriver.log` trong ZIP nên
  chưa xác định chính xác lý do lỗi đó.

## Những thay đổi trong v1.0

1. Preflight ưu tiên `x64\Release\DlpMinifilter\DlpMinifilter.cer` và
   dùng `Get-AuthenticodeSignature` đối chiếu dấu vân tay chứng chỉ
   với signer thực của `.sys`. **Sai signer sẽ dừng trước khi thay đổi Windows.**
2. `LastWriteTimeUtc` vẫn được ghi để chẩn đoán nhưng **không chặn** chỉ
   vì mốc thời gian thay đổi khi giải nén/copy giữa hai máy.
3. Installer hiển thị **toàn bộ** output Preflight trên console, kể cả
   lỗi PowerShell Parser (không còn chỉ tìm dòng `[FAIL]` rồi để trống).
4. Kèm binary Release do người dùng cung cấp, không đưa chứng chỉ cũ
   vào bản đóng gói v1.0. Hash các file ở dưới để kiểm tra chuyển máy.
5. Không đụng tới đường quyết định Kernel và không tự bật `F5 Enforce`.

## Bảng SHA-256 của các binary bàn giao

| File | SHA-256 |
|---|---|
| `x64\Release\DlpMinifilter\DlpMinifilter.sys` | `42eda1eb5c9d919c2898ae7ebca661d55cee384bcafa0f021a94406e7d10e6be` |
| `x64\Release\DlpMinifilter\DlpMinifilter.cer` | `d07a46ad4d854a961d218cb6c15cf7568e2354d4ef1f367ba170635ecf208cc0` |
| `x64\Release\DlpMinifilter\DlpGui.exe` | `f2a36b5579e995a610f3df509d0fb92981679057da2c148f39eafeb3b913e3ec` |
| `x64\Release\DlpCli.exe` | `a90487ce37a09fdd53cacb4f0a38434d4244056cb7cd6207ce2947d9112b4f5a` |

## Hướng dẫn chạy trên VM

1. Snapshot VM. **Giải nén nguyên cây `Driver-NCS`** vào thư mục mới,
   ví dụ `C:\F5-v10\Driver-NCS`. Đừng copy đè lên nguồn/Release cũ.
2. CMD **Run as administrator**, chuyển vào `Driver-NCS`, kiểm tra
   nhị phân và signer **không cần cài lại**:

   ```cmd
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Verify-F5Vm.ps1 -Phase Preflight -Configuration Release
   ```

   Cần thấy dòng `[OK] Preflight PASS`. Nếu không PASS, toàn bộ lỗi sẽ
   hiện trên console; gửi lại output đó và `Driver\InstallDriver.log`.
3. Kiểm tra Test Mode runtime:

   ```cmd
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\Test-F5TestMode.ps1
   ```

4. Chỉ khi cả hai bước đạt và đã đóng GUI cũ, chạy:

   ```cmd
   InstallDriver-Release.bat
   ```

5. Nếu kết thúc bằng `F5 IPC ACK`, khởi động GUI đúng bản:

   ```cmd
   RunF5Gui-Release-VM.bat
   ```

6. Test trạng thái F1/F2/F5 và cắm USB khi F5 Disabled trước. Thử
   **Thêm whitelist → Bật F5** trên VM, xác minh cả đường Approved/Deny.

## Kỹ thuật chưa xác minh

- Chưa chạy WDK trên Windows/VM, chưa thực sự nạp `.sys`, chưa kiểm tra
  BitLocker, phân loại PnP hotplug, reboot whitelist và revocation.
- Test Mode không loại trừ HVCI/Memory Integrity, policy ký số hoặc
  driver bị khóa bởi phiên bản đang chạy. Nếu `fltmc unload` thất bại,
  installer cố ý dừng thay vì chép đè driver đang nạp.
- Nếu sau này rebuild, phải dùng `.sys` và `.cer` **cùng lần ký**, rồi
  đối chiếu signer trước khi cài. Gói v1.0 này ghi hash của lần build
  đã nhận từ người dùng, không phải chứng nhận phát hành chính thức.
