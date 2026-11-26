# Driver-NCS v1.5: Danh sách USB đơn giản (GUI source-only)

## Thay đổi

- GUI dùng danh sách volume do Windows cung cấp để hiện USB và tên ổ,
  không chờ kết quả F5 PnP identity trước khi hiện dòng thiết bị.
- Không hiển thị nút `Xem lỗi nhận diện`, `ID quá thời gian` hoặc hộp thoại
  giải thích Storage PDO trong danh sách USB.
- Khi Kernel đã trả về identity hợp lệ, hiện `Thêm whitelist` / `Xóa whitelist`.
  Thêm whitelist chỉ cần một lần nhấp; xóa cần xác nhận vì có thể chặn I/O mới.
- Không dùng `E:`/`F:` làm identity đã phê duyệt, giữ nguyên whitelist
  và bộ lọc Kernel hiện tại. Nếu Kernel không lấy được PnP ID thì không
  có nút phê duyệt: cần sửa chính luồng phân loại Kernel bằng log VM.
- File `Driver/InstallDriver-Debug.bat` không còn `set /p` hỏi nhập `VM`.
  Tất cả các launcher đang dùng đường dẫn source gốc tới file này.

## Áp dụng trên bản v1.4

1. Sao lưu dự án Windows đang sử dụng.
2. Chép đè `UserMode/GUI/main.cpp` và `Driver/InstallDriver-Debug.bat`
   từ bản vá vào đúng các vị trí tương ứng trong cây `Driver-NCS`.
3. Đóng `DlpGui.exe` đang chạy (kể cả biểu tượng tray).
4. Trên máy Windows có Visual Studio/SDK, Build `DlpGui` cấu hình
   **Release | x64**. Dùng file `.exe` mới từ output tương ứng.
5. Không cần build lại `.sys` vì bản vá không thay đổi Kernel. Nếu
   chỉ cập nhật GUI, không cần cài lại driver đang chạy. Nếu muốn cài
   lại toàn bộ driver thì chạy `InstallDriver-Release.bat` từ source gốc.

## Xác nhận file cài đặt đúng bản

Với source đã thay, kiểm tra file
`Driver-NCS\Driver\InstallDriver-Debug.bat` không có chuỗi `Nhap VM`
hoặc `VM_CONFIRM`. Nếu vẫn xuất hiện lời nhắc trên Windows, máy đang
chạy một bản `.bat` cũ ở thư mục khác. Không đủ bằng chứng để xác nhận
vị trí `.bat` thực sự được chạy chỉ bằng ảnh cửa sổ.

## Phạm vi kiểm chứng

Đã chạy 68 kiểm tra tĩnh nguồn. **Chưa build bằng Visual Studio và chưa
chạy GUI mới hoặc thử USB trên Windows VM**; không coi bản vá source này
là xác nhận Feature 5 đã xử lý xong vấn đề định danh USB.
