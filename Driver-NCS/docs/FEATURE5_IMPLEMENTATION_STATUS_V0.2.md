# Feature 5 — USB Allowlist · VM prototype v0.2

> **NO-GO cho máy thật/Release.** Chỉ dùng source này trong VM cô lập sau khi
> biên dịch WDK và rà soát Driver Verifier. Chưa đủ tiêu chuẩn G1/G2/G3.

## Trạng thái đã thực hiện

| Hạng mục | Mức hoàn thành |
|---|---|
| Nhánh phát triển `feature/usb-allowlist-f5` | Đã tạo từ bản ZIP, giữ nguyên archive gốc |
| F1 Read-Only, F2 PE/ScriptHost | Source vẫn hiện diện, không đổi ABI legacy |
| F5 policy lock + approval list max 16 | Prototype RAM-only (không bền vững) |
| Identity theo PnP InstanceId của PDO | Prototype, chưa xác nhận đủ USBSTOR/UASP trên VM |
| Quarantine khi origin Unknown/Virtual | Có trên callback F5 khi Enforce |
| Bỏ qua boot/system + network/optical | Theo VolumeContext / SystemVolumeVerified |
| `IRP_MJ_READ`, WRITE, CREATE và metadata | Có các PreOp gate F5 |
| Worker quota | 4 active / 16 FIFO waiting; overflow giữ Unknown/Denied |
| Watchdog storage query | Request cancel sau 3s; completion có thể lâu hơn |
| BypassIO | Có veto cho InScope/Unknown trong FSCTL path (cần VM test) |
| CLI | `f5 status/inspect/approve/revoke/mode` |
| GUI | **v0.2:** Có F5 toggle, nút Audit/Quét ID, phê duyệt/thu hồi trên card USB, kiểm tra Kernel capability |
| AuditOnly | Đếm quyết định không approve trong RAM, **không phải audit log bền vững** |
| Tự động bật F5 sau reboot | **Không** — luôn Disabled lúc boot |

## Hạn chế bắt buộc hoàn tất trước khi phát hành

1. **Chưa có lưu Registry hai pha A/B, PolicyValidity bền vững, ACK transaction
   và LocalSystem service**. Policy F5 hiện chỉ tồn tại trong RAM; mọi thay đổi
   bị mất sau reboot. `--vm` là chủ đích hạn chế thao tác Enforce từ CLI.
2. **Identity chưa chứng minh được quan hệ vật lý với USB parent**: PDO
   InstanceId (thường USBSTOR/SCSI) có thể không đủ cho UASP, composite,
   multi-LUN hoặc VHD-backed volume. Không có ID hợp lệ thì không approve.
   PnP InstanceId/serial không chống được giả mạo phần cứng.
3. **F5 VolumeContext missing**: hiện cho qua để không khóa nhầm ổ hệ thống;
   cần triệt tiêu lỗ hổng coverage này với ma trận InstanceSetup/teardown.
4. **Cached pages, writable mappings, existing handles, raw DASD I/O**: còn
   đường vượt phạm vi Minifilter; chưa có process teardown phối hợp service.
   Paging read/write được cho qua để tránh lỗi Memory Manager, nhưng F1 V3.3
   vẫn có logic chặn paging write riêng khi Read-Only bật.
5. **BitLocker To Go/VM/volume mount lifecycle, worker cancellation, BypassIO**
   chưa có kiểm thử động. BypassIO đã enable trước khi filter attach chưa được
   xác minh có bị buộc dừng trong mọi trường hợp.
6. **Không có Windows SDK/WDK trong môi trường chỉnh sửa này**. `verify_static.py`
   kiểm tra cấu trúc, **không xác nhận C compile, SAL, Driver Verifier hay BSOD**.
   Giao diện F5 ở v0.2 chưa được Windows GUI build/render nghiệm thu; không
   coi mã nguồn giao diện tương đương binary `.exe` đã chạy.
7. Quota 4/16 là chính sách chung của worker hiện tại; cần regression test F1/F2
   và proof khi nhánh `IoCancelIrp` hoàn tất trễ. 3 giây không phải hard deadline.

## Lệnh CLI thử nghiệm (trong VM)

```powershell
DlpCli.exe f5 status
DlpCli.exe f5 mode audit
DlpCli.exe f5 inspect E:
# Sau khi kernel đã xác nhận ID, copy CHÍNH XÁC identity từ lệnh inspect:
DlpCli.exe f5 approve "USBSTOR\\DISK&VEN_...\\SERIAL&0"
DlpCli.exe f5 mode enforce --vm
DlpCli.exe f5 revoke "USBSTOR\\DISK&VEN_...\\SERIAL&0"
DlpCli.exe f5 mode disabled
```

Không dùng ID minh họa làm khóa whitelist. Không thử Enforce trên máy dùng
để làm việc. Không tự động cài driver vào host.

## Gating trước G1

- Build x64 Debug/Release bằng VS/WDK được cấu hình thực tế, `/W4` và static analysis.
- Kiểm thử T01–T36 trên VM (USB flash, USB SSD RMB=0, BitLocker locked/unlocked,
  VHD từ external backing, 20+ simultaneous volumes, hot-unplug).
- So sánh regression F1/F2 với commit `de5375a`.
- Hoàn thiện Registry/Service, signed policy, policy provenance, event audit,
  cancel/rundown/tear-down và đồng bộ trạng thái UI trước khi G1 sign-off.
- G0 trong hồ sơ đính kèm đang `PENDING SIGN-OFF`, không được tự đổi sang PASS.
