# Feature 5 v0.6 · Registry A/B Persistence Contract

> **VM-only prototype. Chưa build bằng WDK, chưa kiểm chứng restart trên VM.**
> Không cài trên host/production. V3.3 và các gói v0.5 cũ được giữ nguyên.

## Kết quả mong đợi

1. Khi GUI thấy USB có **PnP ID được Kernel xác minh**: nhấn **Thêm
   whitelist** một lần. Driver ghi snapshot Registry rồi mới ACK.
2. Người dùng nhấn công tắc F5: chế độ Enforce/Disabled được ghi cùng danh
   sách. Nhấn **Xóa whitelist** phải cập nhật cả RAM và Registry.
3. Sau restart: driver nạp snapshot hợp lệ trước `FltStartFiltering`; USB
   cũ không phải phê duyệt lại. F5 Enforce chỉ tự khôi phục nếu việc xác
   minh `SystemRoot` thành công và snapshot không suy thoái.
4. Nếu cấu hình Registry hỏng / sai version / checksum, driver không tự bật
   Enforce. Không khóa ổ hệ thống vì lỗi cấu hình.

## Dữ liệu & ownership

- Đường dẫn: `HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Parameters\Feature5`.
- `SlotA` và `SlotB`: `REG_BINARY`, cùng định dạng cố định gồm Magic `DLP5`,
  Version 1, Generation, Mode, ApprovalCount, 16 PnP IDs tối đa (128 WCHAR/ID)
  và FNV-1a checksum (chỉ phát hiện lỗi ngẫu nhiên, **không phải MAC**).
- `ActiveSlot`: `REG_DWORD`, 0 = A, 1 = B. Được cập nhật sau khi snapshot
  không hoạt động đã ghi, flush, được đọc lại và so sánh.
- Registry phải giữ ACL chỉ SYSTEM/Administrators có quyền thay đổi.
- Kernel sở hữu bản policy đang có hiệu lực; GUI chỉ gửi lệnh IPC.
- Sử dụng `KMUTEX` cho các mutation; **không giữ spinlock** trong lúc gọi
  `ZwSetValueKey` / `ZwFlushKey`. Callback I/O chỉ kiểm tra snapshot RAM.

## Chính sách lỗi & giới hạn

| Sự cố | Kết quả |
|---|---|
| Chưa từng có Feature5 Registry key | Khởi động F5 Disabled và whitelist rỗng; lần ghi đầu tạo key |
| Slot hiện tại hỏng, slot dự phòng hợp lệ | Nạp danh sách dự phòng, nhưng giữ F5 Disabled; ghi log degraded |
| Không có slot hợp lệ | Không nạp approval, giữ F5 Disabled và ghi log |
| Không xác minh được `SystemRoot` | F5 Disabled dù snapshot yêu cầu Enforce |
| Lỗi ghi/flush/đọc lại Registry | **Không ACK** cập nhật và không sửa policy trong RAM |
| Cấu hình Audit ở phiên trước | Boot ở Disabled; Audit là chế độ chẩn đoán tạm thời |

**Ranh giới durability:** Việc cập nhật Registry A/B và flush không thay thế
transaction filesystem. Nếu power loss xảy ra đúng thời điểm chuyển
`ActiveSlot`, lần boot sau có thể thấy chính sách cũ hoặc mới. Sự kiện ACK
chỉ gửi sau khi flush thành công, nhưng lỗi phần cứng/Registry bất thường
vẫn cần kiểm thử crash consistency độc lập. FNV checksum không chống chỉnh
sửa độc hại bởi admin/SYSTEM.

## Build + kiểm thử trên VM

1. Chụp snapshot. Mở `DlpUsbProtection.sln`, rebuild đồng bộ cả
   `DlpMinifilter`, `DlpGui`, `DlpCli` ở **x64 Debug** bằng VS/WDK.
2. Ký SYS bằng chứng chỉ test phù hợp, chạy
   `tools\Verify-F5Vm.ps1 -Phase Preflight`, sau đó `InstallDriver.bat`.
3. Chạy GUI mới; giữ F5 Disabled. Cắm USB test và chờ nút
   **Thêm whitelist** xuất hiện. **Nếu vẫn báo lỗi PnP ID, dừng ở đây**:
   không thử thêm bằng ổ `E:` hoặc tạo ID giả.
4. Nhấn Thêm whitelist, chạy `x64\Debug\DlpCli.exe f5 status`; xác nhận
   `ApprovalCount` tăng. Kiểm tra **read-only** Registry:

   ```powershell
   Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Parameters\Feature5' |
     Select-Object ActiveSlot
   ```

5. Bật F5, kiểm tra USB chưa duyệt bị từ chối và USB đã duyệt được cho qua
   F5 (F1/F2 vẫn có thể từ chối do chính sách riêng).
6. Restart VM. Chạy `DlpCli.exe f5 status`: `ApprovalCount` phải giữ nguyên,
   `Mode=Enforce` nếu SystemRoot xác minh hợp lệ. Cắm lại USB cũ: phải
   được xác nhận là Approved mà không nhấn Thêm whitelist lần nữa.
7. Xóa whitelist USB test, restart lần nữa: USB đó không còn Approved.
8. Tắt F5, restart: whitelist vẫn còn nhưng `Mode=Disabled`.
9. Thử Registry bị hỏng, mất quyền ghi hoặc power-loss **chỉ trên VM có
   snapshot** và sau khi đã lập kế hoạch khôi phục; xác nhận không có
   false-success ACK hay boot lockout.

## Các hạn chế chưa xử lý bởi persistence

- Lỗi PnP ID trên một số USB / Storage PDO còn cần log thực nghiệm.
- Thiết bị không có filesystem/drive letter, VHD provenance và BitLocker
  cần cơ chế phân loại/kiểm thử riêng.
- Existing handles, writable mapped sections, paging, revoke và full
  matrix T01–T36 chưa được chứng minh. V0.6 **chưa đạt G1**.
