# Feature 5 v0.3 — Chạy bản Debug đồng bộ trên VM

> **TÀI LIỆU LỊCH SỬ CHỈ DÀNH CHO GÓI v0.3.** Gói nguồn **v0.4 không chứa
> binary/chứng chỉ**. Không dùng các hash v0.3 dưới đây để xác nhận binary
> v0.4. Quy trình v0.4 ở [F5_AUTO_DISCOVERY_V0.4.md](F5_AUTO_DISCOVERY_V0.4.md).

> **Chỉ máy ảo cách ly có snapshot và Test Mode. Không chạy trên host/production.**
> Gói này kèm các binary **x64 Debug ngày 24/11/2026, 15:27** trích đúng từ
> `Driver(5).zip` do người dùng cung cấp. Chưa có xác nhận boot hoặc test F5
> thực tế từ môi trường Windows/WDK tại đây.

## Điều đã thay đổi

- `InstallDriver.bat` và `Driver/InstallDriver.bat` chỉ ủy quyền cho
  `Driver/InstallDriver-Debug.bat` — không còn tự chọn `x64\Release` cũ.
- Installer dùng **duy nhất** `x64\Debug\DlpMinifilter\DlpMinifilter.sys`, không
  fallback sang `Driver\DlpMinifilter.sys` hoặc `x64\Debug\DlpMinifilter.sys`
  (hai vị trí có thể chứa driver cũ không có F5).
- Preflight kiểm tra tồn tại `DlpGui.exe`, `DlpCli.exe`, `DlpMinifilter.sys`,
  `.cer` và ngày sửa cuối của source so với binary tương ứng. Nếu source đã
  sửa sau khi build, dừng và yêu cầu **Rebuild x64 Debug**.
- Trước khi unload/copy, installer yêu cầu Test Mode và xác nhận thủ công `VM`.
  Có sao lưu SYS cũ lần đầu vào `VM_Backups` để khôi phục bằng tay nếu cần.
- Sau khi nạp, kiểm tra hash của `C:\Windows\System32\drivers\DlpMinifilter.sys`
  trùng với bản Debug và chạy `DlpCli.exe f5 status` để xác nhận Kernel ACK.
- `RunF5Gui-VM.bat` từ chối chạy nếu còn `DlpGui.exe` cũ (GUI dùng mutex một
  instance), kiểm tra F5 protocol rồi mở GUI Debug mới.

## Quy trình thao tác

1. Chụp snapshot VM; bảo đảm có đường phục hồi console/hypervisor.
2. Giải nén ZIP vào một thư mục **mới** trên VM; không trộn với V3.3 cũ.
3. Nếu bạn sửa mã nguồn trong gói: mở `DlpUsbProtection.sln` trên VS/WDK,
   rebuild **DlpMinifilter, DlpGui, DlpCli** ở **x64 Debug**. Không dùng Release.
4. Trong PowerShell Admin, có thể kiểm tra không thay đổi hệ thống:

   ```powershell
   powershell.exe -NoProfile -File .\tools\Verify-F5Vm.ps1 -Phase Preflight
   ```

5. Với VM đã bật Windows Test Mode, nhấp phải **InstallDriver.bat** và chọn
   **Run as administrator**. Khi được hỏi, gõ `VM` để xác nhận. Nếu driver
   cũ không unload được, installer sẽ dừng mà không copy đè SYS đang dùng.
6. Nếu installer in **F5 query ACK thành công**, chạy **RunF5Gui-VM.bat** với
   quyền Admin. Không chạy `DlpGui.exe` V3.3 cũ hoặc `--client-viewer`.
7. Trong GUI: vào **Tổng quan & USB**, bấm **Quét ID (Audit)**, đợi phân loại,
   phê duyệt một USB thử nghiệm, rồi mới bật công tắc **Enforce** để làm các
   ca kiểm thử USB chưa duyệt. F1/F2 vẫn độc lập.

## Kiểm tra khi không chạy

```powershell
fltmc filters
Get-FileHash "$env:WINDIR\System32\drivers\DlpMinifilter.sys" -Algorithm SHA256
.\x64\Debug\DlpCli.exe f5 status
powershell.exe -NoProfile -File .\tools\Verify-F5Vm.ps1 -Phase PostInstall
```

Hash của SYS Debug được bàn giao từ `Driver(5).zip`:

```text
75b667ab8e843e949d0b06c8b462dc00b4fcda25589f952141cd654e3c82a9c6
```

Hash các binary đi kèm (để đối chiếu bộ ZIP trước khi rebuild):

| File Debug | SHA-256 |
|---|---|
| `DlpGui.exe` | `6baf28ed53ade802d187ff56ddb90f84bf7e4455aba53b52074d6b25904b1970` |
| `DlpCli.exe` | `77c004749101263995f6e36605622e7a1a462a9d9d9048b8493aa9853eba0a69` |
| `DlpMinifilter.cer` | `d07a46ad4d854a961d218cb6c15cf7568e2354d4ef1f367ba170635ecf208cc0` |

Installer sẽ thêm chứng chỉ test này vào kho `Root` và `TrustedPublisher` của
**VM** để kiểm thử driver tự ký. Vì thế phải có snapshot; không thử trên host.

- **Preflight fail:** binary thiếu/cũ hơn source; cần rebuild hoặc xác minh
  đường dẫn, không dùng file từ Release để thay thế.
- **Filter không unload:** xem `Driver\InstallDriver.log`, khôi phục từ snapshot
  và dùng quy trình restart của VM; đừng cố ghi đè SYS đang hoạt động.
- **Hash khác:** file đã cài không phải SYS Debug mới.
- **F5 IPC fail:** GUI/CLI không được kết luận Feature 5 đang chạy, ngay cả
  nếu `fltmc filters` thấy filter.
- **Có GUI cũ:** thoát qua tray và Task Manager trước khi chạy bản Debug.

## Ranh giới chức năng hiện tại

- **Đã có:** công tắc GUI, Audit, Approve/Revoke theo PnP ID, gate PreOp và
  IPC F5 từ Kernel; gói này cải thiện **triển khai và xác nhận giao thức**.
- **Chưa kiểm chứng:** hành vi USB Approved/Denied trong VM, BitLocker To Go,
  VHD/VHDX, paging, hủy IRP, 36 ca T01–T36; không tự tuyên bố G1 PASS.
- **Chưa triển khai:** policy A/B Registry, Windows Service bền vững, thu hồi
  file handle toàn diện. Allowlist đang ở RAM và F5 khởi động ở `Disabled`.
- **Không phải USB PnP blocker:** thiết bị vẫn có thể được Windows nhận diện;
  Minifilter ở bản này thực thi chặn **file I/O trên volume**, không chặn cắm
  USB ở tầng bus/PnP.

Nếu cài đặt thất bại sau bước copy, không cố thao tác trên host: dùng snapshot
VM. `VM_Backups\DlpMinifilter.sys.before-f5` chỉ là bản sao tham khảo, không
phải cơ chế rollback tự động.
