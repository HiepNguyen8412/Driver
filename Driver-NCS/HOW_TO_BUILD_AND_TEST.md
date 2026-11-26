# HƯỚNG DẪN KIỂM THỬ USB DLP MINIFILTER (TÀI LIỆU V3.3 LỊCH SỬ)

> **CẬP NHẬT F5 VM Release v1.0:** Quy trình copy riêng
> `x64\Release\DlpMinifilter\` ở bên dưới là của bản cũ, **không áp dụng**
> cho prototype F5. Để tránh chạy nhầm installer cũ hoặc binary F5 không đồng
> bộ, hãy làm theo [docs/F5_VM_RELEASE_V1.0.md](docs/F5_VM_RELEASE_V1.0.md)
> từ cây source đầy đủ trên VM có snapshot.

* **2 Chế độ bảo vệ linh hoạt tầng Kernel (Tùy chọn trực tiếp trên GUI & CLI):**
  1. **Chế độ 1: Khóa mở file hoàn toàn (Total Lockdown):** Cho phép vào USB xem và duyệt cây thư mục, nhưng **chặn tuyệt đối mở file** (Notepad, Word, VS Code, script, code...). Mọi cố gắng mở file đều bị chặn với mã lỗi `STATUS_ACCESS_DENIED (0xC0000022)`.
  2. **Chế độ 2: Chỉ đọc (Read-Only Policy):** Cho phép mở file đọc nội dung xem bình thường, nhưng **chặn tuyệt đối mọi hành vi ghi, sửa, lưu đè, tạo file mới, copy vào USB hoặc xóa file** với mã lỗi `STATUS_MEDIA_WRITE_PROTECTED (0xC00000A2)`.
* **Giao diện điều khiển (Fluent Win32 GUI):** Hiện đại, có công tắc chuyển đổi tức thì giữa 2 chế độ, tự động đồng bộ tên Volume USB vật lý (`\Device\HarddiskVolumeX`) xuống Kernel Driver, không lo bỏ sót USB.

---

## ⚡ TÓM TẮT QUY TRÌNH 4 BƯỚC (QUICK START - 3 PHÚT LÀ CHẠY)

Tất cả mọi thứ (Driver, GUI, CLI, Script cài đặt) đã được đóng gói sẵn vào **DUY NHẤT 1 THƯ MỤC**:
👉 `Driver-NCS\x64\Release\DlpMinifilter\` *(kích thước hiện tại khoảng 130 KiB; có thể thay đổi sau khi build)*

```
x64\Release\DlpMinifilter\
├── InstallDriver.bat      <-- BƯỚC 1: Click chuột phải chọn "Run as administrator" để nạp Driver
├── DlpGui.exe             <-- BƯỚC 2: Click đúp mở Giao diện điều khiển
├── DlpMinifilter.sys      <-- File nhân Kernel Driver
├── DlpMinifilter.inf      <-- File cài đặt cấu hình
├── dlpminifilter.cat      <-- File chữ ký số
├── DlpMinifilter.cer      <-- Chứng chỉ bảo mật Test Cert
├── DlpCli.exe             <-- Công cụ dòng lệnh bật/tắt chính sách bảo vệ
├── KiemTraLoiDriver.bat   <-- Chạy lại trình cài đặt có ghi log chẩn đoán
└── UninstallDriver.bat    <-- BƯỚC 3: Click chuột phải chọn "Run as administrator" để gỡ bỏ khi test xong
```

---

## Yêu cầu khi build từ source

- Cài Visual Studio workload **Desktop development with C++** và **Windows Driver Kit (WDK)** có tích hợp với đúng phiên bản Visual Studio đang dùng.
- Project driver nhắm Windows SDK `10.0.26100.0` và cần platform toolset `WindowsKernelModeDriver10.0`. Nếu WDK thiếu hoặc lệch phiên bản với Visual Studio, build sẽ lỗi trước khi tạo `.sys`; các file `.sys` cũ trong thư mục Release không chứng minh build mới đã thành công.
- Sau khi build thành công, kiểm tra thời gian và kích thước của `DlpMinifilter.sys`, `.inf` và `.cat` trong gói trước khi chép sang máy ảo.

---

## BƯỚC 1: Chuẩn bị Máy ảo kiểm thử (Chỉ cần làm 1 lần)

> [!WARNING]
> Luôn test driver trên máy ảo (**VMware**, **VirtualBox** hoặc **Hyper-V**), tuyệt đối không chạy trên máy thật để tránh lỗi màn hình xanh (BSOD).

1. **Tắt Secure Boot của máy ảo:**
   - *VMware:* Tắt máy ảo -> Vào **VM Settings** -> Tab **Options** -> **Advanced** -> Bỏ tích **Enable Secure Boot**.
   - *Hyper-V:* Tắt máy ảo -> **Settings** -> **Security** -> Bỏ tích **Enable Secure Boot**.
   - *VirtualBox:* **Settings** -> **System** -> Tab **Motherboard** -> Bỏ tích **Enable EFI / Secure Boot**.

2. **Bật chế độ Test Signing:**
   - Khởi động máy ảo lên.
   - Bấm phím `Windows`, gõ **cmd**, nhấp chuột phải vào **Command Prompt** -> Chọn **Run as administrator**.
   - Chạy lệnh sau:
     ```cmd
     bcdedit /set testsigning on
     ```
   - Khởi động lại máy ảo:
     ```cmd
     shutdown /r /t 0
     ```
   *(Sau khi máy ảo bật lên, góc dưới bên phải màn hình sẽ có dòng chữ "Test Mode" là thành công).*

---

## BƯỚC 2: Copy Thư mục vào Máy ảo

1. Trên máy thật, copy nguyên thư mục:
   `Driver-NCS\x64\Release\DlpMinifilter\`
2. Dán vào ổ `C:\` của máy ảo (đường dẫn sẽ là: `C:\DlpMinifilter\`).
3. **Kiểm tra:** Đảm bảo trong `C:\DlpMinifilter\` có đủ cả **`InstallDriver.bat`** và **`DlpGui.exe`**.

---

## BƯỚC 3: Cài đặt và Nạp Driver (1-Click)

1. Mở thư mục `C:\DlpMinifilter\` trên máy ảo.
2. Nhấp chuột phải vào file **`InstallDriver.bat`** -> Chọn **Run as administrator**.
3. Cửa sổ màu đen sẽ tự động chạy:
   - Tự nạp chứng chỉ bảo mật `.cer` vào hệ thống.
   - Sao chép `.sys`, đăng ký/cấu hình service và altitude minifilter.
   - Nạp driver, rồi chỉ báo thành công khi service ở trạng thái RUNNING và filter xuất hiện trong `fltmc filters`.
   - Ghi chi tiết các lệnh vào `InstallDriver.log`; nếu lỗi, script dừng và báo đường dẫn log.
4. Bấm phím bất kỳ để đóng cửa sổ.

*(Lúc này Driver Minifilter đã chạy ngầm trong Kernel và gắn vào hệ thống ở Altitude 370050).*

> [!TIP]
> **Xác minh Driver đã nạp và attach đúng Volume qua Command Prompt (Admin):**
> ```cmd
> fltmc filters
> fltmc instances -f DlpMinifilter
> fltmc volumes
> mountvol E: /L
> ```
> *(Thay `E:` bằng ký tự ổ USB của bạn để đối chiếu Volume GUID với danh sách `fltmc volumes`).*

---

## BƯỚC 4: Mở Giao diện Quản trị (GUI) và Kiểm thử

### 1. Mở GUI & Các Tính Năng Hiện Đại:
- Ngay trong thư mục `C:\DlpMinifilter\`, nhấp chuột phải vào file **`DlpGui.exe`** -> Chọn **Run as administrator** (hoặc click đúp).
- **Giao diện quản trị gồm 3 trang chính**:
  1. **Tổng quan & Thiết bị USB**:
     - Hiển thị trạng thái Driver Kernel (Altitude 370050), nút Quét lại USB và Thử kết nối.
     - **Công tắc tổng:** Bật/tắt bảo vệ USB.
     - **Bộ chọn 2 Chế độ:**
       - `[ 1. Khóa mở file hoàn toàn (Lockdown) ]`: Chặn mở bất kỳ file nào trên USB (`STATUS_ACCESS_DENIED / 0xC0000022`).
       - `[ 2. Chế độ Chỉ đọc (Read-Only) ]`: Mở file đọc xem được bình thường, cấm ghi sửa/xóa/đổi tên (`STATUS_MEDIA_WRITE_PROTECTED / 0xC00000A2`).
     - **Danh sách USB:** Tự động nhận diện cắm/rút USB, hiển thị nhãn ổ, định dạng và dung lượng. Nút **[Mở USB (Explorer)]** mở trực tiếp ổ USB trong Windows Explorer để người dùng kiểm thử.
     - Tự động đăng ký Volume USB vật lý xuống Kernel Driver để chặn I/O tuyệt đối.
     - Banner cảnh báo vi phạm gần nhất kèm thời gian, PID và file mục tiêu.
  2. **Kiểm tra & Giả lập**:
     - Chọn ổ USB trong danh sách. **Thử ghi** chỉ PASS khi driver gửi sự kiện chặn đúng PID, đường dẫn và trạng thái.
     - **Thử đọc file:** Nhập đường dẫn đầy đủ; GUI đọc thử 1 byte và chỉ PASS khi đọc file thật sự thành công.
     - **Chạy kiểm tra:** Bật chính sách, xác nhận chặn ghi rồi kiểm tra đọc file đã nhập.
  3. **Phạm vi bảo vệ**:
     - Cho phép client và antivirus đọc file; không có ngoại lệ cho thao tác ghi, kể cả antivirus.
     - Nêu rõ minifilter chỉ chặn thay đổi trên USB. Nếu cho phép đọc, nó không thể ngăn ứng dụng lưu bản sao sang ổ khác.
  4. **Nhật ký**:
     - Bảng nhật ký nhiều sự kiện trực quan: Thời gian, Tiến trình (PID), File mục tiêu, Hành vi & Kết quả.
     - Nút **[📄 Mở File DlpEvents.log]** để mở file log vật lý trong Notepad.
     - Nút **[🧹 Xóa hiển thị]** để làm sạch màn hình.
  - **Điều khiển cửa sổ chuẩn Windows:** Thu nhỏ xuống Taskbar giữ nguyên bảo vệ, nút [X] đóng GUI độc lập với Driver.

---

### Cấu hình tài khoản client chỉ chạy DLP Viewer

Để ngăn người dùng chọn **Open with** hoặc mở Notepad/Word trực tiếp, dùng tài khoản Windows chuẩn riêng cho client. Từ thư mục Release, mở PowerShell bằng quyền Administrator và chạy:

```powershell
.\InstallReadOnlyClient.ps1 -ClientAccount "DlpClient"
```

Thay `DlpClient` bằng tên tài khoản chuẩn đã tạo trên máy. Script cài GUI vào `Program Files`, đưa tài khoản vào nhóm `DlpReadOnlyClients` và áp dụng Assigned Access với danh sách ứng dụng chỉ có DLP Viewer. Đăng xuất rồi đăng nhập lại bằng tài khoản client để áp dụng. Driver/antivirus chạy ngoài phiên client nên vẫn có thể đọc file.

Nếu máy đã có Assigned Access, script mặc định dừng và lưu cấu hình cũ. Chỉ dùng `-ReplaceExistingAssignedAccess` khi bạn chủ ý thay cấu hình đó. Khôi phục bằng:

```powershell
.\InstallReadOnlyClient.ps1 -Remove -ClientAccount "DlpClient"
```

Chế độ này yêu cầu Windows Pro, Enterprise hoặc Education và tài khoản client không phải Administrator. Trình xem hiện hỗ trợ văn bản; `.docx` và PDF chưa được bật cho client vì chưa có renderer chỉ đọc trong dự án.

---

#### 🧪 Kịch bản 1: Xác minh đọc được file USB ở chế độ chỉ đọc
1. Giữ công tắc *"Ngăn chặn rò rỉ dữ liệu"* ở trạng thái **BẬT (ON)**.
2. Cắm một chiếc USB vào máy ảo.
3. Từ trang **Tổng quan**, bấm **[Xem file]** trên ổ USB. Chọn một tệp văn bản được hỗ trợ để đọc trong cửa sổ chỉ đọc.
4. **Kết quả:**
   - Trình xem hiển thị nội dung văn bản không thể sửa/lưu bằng các điều khiển của cửa sổ. Antivirus vẫn đọc file trực tiếp để quét.

---

#### 🧪 Kịch bản 2: Xác minh client chỉ xem, không mở ứng dụng sửa
1. Đăng nhập bằng tài khoản client đã cấu hình Assigned Access; bảo vệ USB đang **BẬT (ON)**.
2. Mở một tệp văn bản được hỗ trợ bằng DLP Viewer. Thử gõ, dán, sao chép bằng phím tắt và lưu; các thao tác này phải bị vô hiệu hóa trong viewer.
3. Thử mở Notepad, Word, Explorer hoặc hộp thoại chọn ứng dụng khác từ phiên client; Windows phải giữ phiên trong ứng dụng viewer được cho phép. Với `.docx`/PDF, viewer báo chưa hỗ trợ và không chuyển file sang ứng dụng ngoài.
4. Antivirus chạy như dịch vụ hệ thống vẫn có thể đọc file để quét. Kiểm tra log/AV trên máy đích để xác nhận theo sản phẩm antivirus đã cài.

#### 🧪 Kịch bản 3: Driver chặn ghi trên USB (kiểm tra bằng tài khoản quản trị)
1. Dùng tài khoản quản trị riêng để kiểm tra driver; tài khoản này không bị đưa vào Assigned Access client.
2. Vẫn giữ công tắc bảo vệ ở trạng thái **BẬT (ON)**. Thử tạo, ghi, đổi tên hoặc xóa tệp trên USB.
3. **Kết quả mong đợi:**
   - **Ứng dụng bị chặn ngay lập tức:** Windows và các ứng dụng (Word, Notepad, Explorer...) sẽ bật thông báo lỗi chống ghi của hệ thống: *"The disk is write-protected. Remove the write-protection or use another disk"* hoặc *"Word cannot save this document because the disk is write-protected"*.
   - **Cảnh báo Popup khay hệ thống (Tray Balloon):** Góc dưới màn hình Taskbar sẽ bung ngay thông báo màu vàng: `USB DLP - CẢNH BÁO CHẶN CHỈNH SỬA / GHI FILE!` hiển thị rõ tên tiến trình (ví dụ `WINWORD.EXE`, `NOTEPAD.EXE`) và đường dẫn file mục tiêu.
   - **Giao diện DlpGui:** Nhật ký hiển thị tên tiến trình, PID, file mục tiêu, hành vi bị chặn và mã lỗi `0xC00000A2 (STATUS_MEDIA_WRITE_PROTECTED)`.
   - **Tự động lưu vào file Log vật lý:**
     - Toàn bộ lịch sử các lần chặn được tự động ghi (append) vào tệp: **`DlpEvents.log`** (nằm ngay cùng thư mục chạy của file `DlpGui.exe`, ví dụ `C:\DlpMinifilter\DlpEvents.log`).
     - Có thể bấm trực tiếp vào nút **[📄 Xem File Log (DlpEvents.log)]** ngay trên giao diện `DlpGui.exe` để mở xem bằng Notepad.
     - Định dạng log chuẩn kiểm toán:
       ```text
       [2026-10-27 18:20:15] [BLOCKED] Tien trinh: WINWORD.EXE (PID: 3824) | File muc tieu: E:\BaoCao.docx | Trang thai: STATUS_MEDIA_WRITE_PROTECTED (0xC00000A2) | Hanh vi: Phat hien va chan ghi vao USB Chi Doc
       ```

---

#### 🧪 Kịch bản 4: Kiểm tra khi tắt chính sách (chỉ trên tài khoản quản trị)
1. Trên cửa sổ quản trị `DlpGui.exe`, chuyển chính sách chung sang **TẮT (OFF)**.
2. Thử ghi file trên USB -> thao tác được phép theo chính sách driver hiện tại. Không thực hiện phép thử này trong phiên client.

> **Giới hạn:** Chế độ client chỉ hiển thị văn bản được hỗ trợ trong viewer nội bộ và dùng Assigned Access để giới hạn ứng dụng của tài khoản client. Đây không phải giải pháp chống chụp ảnh bằng thiết bị bên ngoài; `.docx` và PDF chưa có renderer chỉ đọc nên hiện không mở được trong viewer.

---

## BƯỚC 5: Gỡ bỏ Driver và xác minh trạng thái

1. Khi không cần sử dụng hoặc muốn gỡ sạch khỏi máy tính, nhấp chuột phải vào file **`UninstallDriver.bat`** -> Chọn **Run as administrator**.
2. Xác nhận bằng cách nhập `Y` khi được hỏi.
3. Script sẽ unload filter, xóa service và Registry, xóa file `.sys`, rồi kiểm tra lại các trạng thái đó. Nếu chưa xóa được, nó báo lỗi và ghi vào `UninstallDriver.log`.

---

## 🛠️ Xử lý một số tình huống thường gặp

| Hiện tượng | Nguyên nhân | Cách xử lý |
| :--- | :--- | :--- |
| **Chạy `InstallDriver.bat` báo lỗi quyền** | Chưa chọn quyền Admin. | Click chuột phải vào file `.bat` chọn **Run as administrator**. |
| **`bcdedit` báo: "The value is protected by Secure Boot policy"** | Máy ảo chưa tắt Secure Boot. | Tắt máy ảo, vào Settings của máy ảo bỏ chọn **Enable Secure Boot** rồi bật lại máy. |
| **Mở `DlpGui.exe` báo đèn Đỏ (Chưa kết nối)** | Driver chưa được nạp. | Chạy lại `InstallDriver.bat` (Run as Admin) để driver nạp vào Kernel trước, sau đó mới mở GUI. |
| **Cắm USB nhưng máy ảo không nhận** | USB chưa kết nối vào máy ảo. | Trên menu VMware / VirtualBox: chọn **VM** -> **Removable Devices** -> Chọn USB của bạn -> bấm **Connect (Disconnect from Host)**. |
