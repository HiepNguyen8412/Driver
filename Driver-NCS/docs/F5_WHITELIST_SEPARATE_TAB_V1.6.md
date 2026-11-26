# Driver-NCS · GUI Feature 5 · Tab USB Whitelist riêng (source v1.6)

## Phạm vi

Thay đổi **chỉ giao diện DlpGui**. Không thay Driver Kernel, không thay
giao thức F5 IPC và không thay binary `.sys` đã ký.

- Thanh điều hướng có bốn mục: `Tổng quan & USB`, **`USB Whitelist`**,
  `Phạm vi bảo vệ`, `Nhật ký kiểm toán`.
- `Tổng quan & USB`: F1/F2 vẫn có công tắc độc lập; card F5 chỉ là
  tóm tắt và có nút `Quản lý whitelist` dẫn sang trang chuyên dụng.
- `USB Whitelist`: công tắc F5, số thiết bị đã duyệt, danh sách ổ USB
  hiện đang kết nối, trạng thái đã/chưa phê duyệt và hành động
  `Thêm whitelist` / `Xóa whitelist`. Có chuyển trang nếu cắm trên 4 USB,
  để quản lý đủ tối đa 8 thiết bị được GUI quét.
- Danh sách USB dùng đường dò USB của Windows đang có, không chờ PnP ID
  để HIỂN THỊ tên và ký tự ổ. GUI vẫn tự cập nhật khi cắm/rút USB.
- Khi Kernel trả về PnP identity hợp lệ, nút thêm/xóa mới có thể kích hoạt.
  Nếu identity chưa xác minh, GUI chỉ hiển thị trạng thái ngắn, không
  phê duyệt theo ký tự ổ đĩa. Đây là giới hạn bảo mật có chủ đích.
- Thêm whitelist chỉ cần một nhấp chuột; xóa cần xác nhận. Nếu whitelist
  trống, công tắc F5 nhắc thêm USB trước thay vì cho bật Enforce trống.
- Danh sách thiết bị được lưu persistent trong Registry bằng cơ chế
  A/B hiện tại của Kernel. Trang này chỉ liệt kê **USB đang cắm**, chưa
  có giao thức trả về toàn bộ ID thiết bị đã duyệt nhưng đang rút.

## Áp dụng và build

1. Backup source `Driver-NCS` đang dùng.
2. Chép đè `UserMode/GUI/main.cpp` bằng file trong gói patch này.
3. Nếu muốn cập nhật static checks, chép `tests/verify_static.py` cùng gói.
4. Build project `DlpGui` với **Release | x64** trong Visual Studio
   trên Windows. Đóng hẳn GUI cũ kể cả tray, sau đó chạy `.exe` mới.
5. **Không cần cài lại Driver Kernel** chỉ để kiểm thử bố cục mới.

## Các ca cần test trên VM

1. Mở GUI: thấy tab thứ tư là Nhật ký, tab thứ hai là USB Whitelist.
2. Cắm USB: tab USB Whitelist liệt kê ngay theo tên và ký tự ổ; F5 OFF
   và F1/F2 không bị đổi trạng thái.
3. Nếu Kernel đã xác minh ID: nhấn `Thêm whitelist`; đếm approved tăng.
4. Bật F5: thiết bị đã duyệt tiếp tục được xử lý theo F1/F2; thiết bị
   chưa duyệt bị F5 chặn.
5. Tắt F5, rút/cắm lại USB và restart: kiểm tra chính sách persist.
6. Nếu ID chưa được Kernel xác minh: kiểm tra giao diện chỉ hiển thị
   `Đang nhận diện`/`Chưa xác minh`, không tự phê duyệt sai thiết bị.

## Trạng thái

**70 kiểm tra tĩnh** (xác nhận lại khi chạy tests); **chưa compile GUI
trên Windows, chưa test hotplug trên VM**. Nếu bản hiện tại vẫn không
lấy được PnP ID, phải sửa tuyến định danh Kernel với log từ VM. Bản vá
UI không giả vờ biến một USB chưa xác minh thành USB đã phê duyệt.
