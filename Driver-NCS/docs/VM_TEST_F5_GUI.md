# Kiểm thử Feature 5 · v0.7 hotplug + whitelist qua restart

> **Chỉ VM Windows cô lập có snapshot.** Gói v0.7 chỉ có SOURCE; hãy
> rebuild Kernel + GUI + CLI x64 Debug và ký SYS bằng chứng chỉ test phù hợp
> trước khi cài. Chưa có chứng cứ hotplug thật đạt PASS.
>
> Đọc [F5_PNP_ID_FALLBACK_V0.7.md](F5_PNP_ID_FALLBACK_V0.7.md) và
> [F5_REGISTRY_PERSISTENCE_V0.6.md](F5_REGISTRY_PERSISTENCE_V0.6.md) trước.

## Trình tự thử trên VM

1. Snapshot VM; mở VS + WDK, rebuild **DlpMinifilter, DlpGui, DlpCli**
   ở **x64 Debug**, ký SYS test và chuẩn bị `x64\Debug\DlpMinifilter.cer`.
2. Trong PowerShell Admin chạy
   `powershell.exe -NoProfile -File .\tools\Verify-F5Vm.ps1 -Phase Preflight`.
   Nếu FAIL, không chạy GUI hay installer bằng binary cũ.
3. Cài với `InstallDriver.bat`; xác thực `x64\Debug\DlpCli.exe f5 status`
   nhận ACK từ Kernel. Thoát mọi GUI cũ, mở `RunF5Gui-VM.bat`.
4. Giữ F5 **Disabled**, cắm USB đã mount có drive-letter (ví dụ `E:`).
   Kiểm tra card USB tự xuất hiện, PnP ID tự chuyển từ `Đang xác minh ID`
   sang nút **Thêm whitelist** (thành công), hoặc báo lỗi/timeout cụ thể.
   **Không có bước Quét ID (Audit)** trong GUI.
5. Xác nhận trạng thái F5 **vẫn Disabled** sau khi tự nhận diện.
6. Nhấn **Thêm whitelist** trên USB tin cậy, rồi dùng **công tắc F5** để
   bật Enforce. Tắt F5 phải giữ nguyên tính năng F1/F2.

## Ma trận bắt buộc kiểm chứng

| Tình huống | Kỳ vọng |
|---|---|
| GUI mở trước, cắm USB mới | Tự thêm card và tự thử lấy PnP ID |
| USB cắm trước khi mở GUI | Tự nhận diện lúc GUI khởi động |
| F5 đang `Disabled` | Lấy ID nền, **không** tự chuyển sang Audit/Enforce |
| PnP trả identity hợp lệ | Hiện **Thêm whitelist**, không dùng `E:` làm ID |
| PnP lỗi tạm thời sau khi mount | Worker retry tối đa 3 lần rồi dừng |
| PnP không hỗ trợ identity | Báo **Lỗi nhận diện ID**, không phê duyệt |
| Worker/IPC lâu hoặc không phản hồi | Sau cửa sổ thăm dò 16 giây báo **ID quá thời gian** |
| Rút, cắm lại cùng ký tự ổ | Reset số lần probe và nhận diện Incarnation mới |
| USB chưa phê duyệt, F5 Enforce | I/O mới bị từ chối theo F5 gate, chấp nhận khả năng chưa attach |
| Chuyển F5 Disabled, F1/F2 đang bật | F1/F2 tiếp tục chính sách riêng |
| Bật F5 khi whitelist trống | GUI cảnh báo; chấp nhận thì Enforce có thể chặn mọi USB chưa duyệt |
| Locked BitLocker / VHD / volume không drive-letter | **Chưa chứng minh tương thích**, kiểm thử riêng; không khẳng định tự phát hiện |

## Khi không nhận diện được

```cmd
fltmc filters
sc.exe qc DlpMinifilter
x64\Debug\DlpCli.exe f5 status
x64\Debug\DlpCli.exe f5 inspect E:
```

- `CHƯA CÓ F5`: Binary Kernel/GUI không đồng bộ hoặc đang chạy kernel cũ.
- Không thấy USB card: kiểm tra Windows đã mount drive-letter, USB có phải
  ổ `DRIVE_REMOVABLE`/bus USB hay không; GUI chưa thay thế PnP notification
  service để phát hiện các thiết bị **không có volume**.
- `Lỗi nhận diện ID`: PnP property query không lấy được identity theo tiêu
  chí Kernel; ghi lại thông báo CLI, Event Viewer và log trước khi sửa code.
- `ID quá thời gian`: kiểm tra `DlpCli.exe f5 inspect`, tình trạng filter
  attached (`fltmc instances`) và storage stack. Không tăng timeout vô hạn.

**Giới hạn:** PnP InstanceId không phải hardware attestation. v0.6 đã có
code Registry A/B để lưu whitelist qua reboot nhưng **chưa test reboot thực tế**.
Test này chưa thay thế G1 và ma trận
36 ca T01–T36 của thiết kế.
