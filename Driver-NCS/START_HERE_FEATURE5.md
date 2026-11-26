# Driver-NCS v1.9 · MÃ NGUỒN đầy đủ trong thư mục `Driver-NCS`

> **ĐỌC TRƯỚC:** Bản v1.9 không kèm EXE/SYS cũ. Cần rebuild
> **Release | x64** trong Visual Studio/WDK rồi mới cài trên VM.
> Hướng dẫn đúng cho bản này: [README_QUAN_TRONG_V1.9.md](README_QUAN_TRONG_V1.9.md).
> Công tắc F5 và trạng thái F1/F2/F5 ở góc trái đã được sửa trong source GUI.
> F5 có thể bật khi **0 USB được duyệt**; USB chưa duyệt sẽ bị chặn.

## Các ghi chú phiên bản cũ dưới đây chỉ để tham khảo lịch sử

> **Sửa v1.4:** Bỏ xác nhận thủ công `Nhập VM` trong quá trình cài.
> Bộ cài chạy liền mạch 6 bước sau khi Run as administrator; vẫn kiểm tra
> quyền, Test Mode đang chạy và chứng chỉ/test signer. Chỉ triển khai
> gói ký thử nghiệm trên VM có snapshot; không dùng cho máy thật.

> **Sửa v1.3:** Sau bước 6, console chỉ báo kết quả cài đặt và đường
> dẫn mở GUI. Bỏ hai dòng hậu kiểm F2/F5 và nhắc kiểm thử khỏi console
> theo yêu cầu; kết quả kiểm tra vẫn lưu đầy đủ trong InstallDriver.log.

> **Sửa v1.2:** `InstallDriver-Release.bat` cài **toàn bộ Driver-NCS**, gồm
> F1 chống ghi USB, F2 chặn thực thi USB và F5 danh sách thiết bị được
> phê duyệt. Bước 6 hậu kiểm service, file SYS và kết nối truy vấn F2/F5;
> không tuyên bố riêng F5 đã hoạt động hoặc mọi tính năng đã qua test.
> F1/F2/F5 phải được kiểm thử hành vi độc lập trên máy ảo sau khi cài.
> Bộ cài vẫn giữ đúng sáu bước, thông tin dài vẫn ghi trong log.
> Không có thay đổi Kernel/GUI/CLI binary trong v1.2.

> **Mới v1.1:** Bộ cài trên VM hiển thị đúng `[1/6]` đến `[6/6]`.
> Chi tiết Preflight, chữ ký và Code Integrity vẫn được kiểm tra nhưng
> chỉ ghi vào `Driver/InstallDriver.log`, không còn tràn màn hình console.
> Mã nguồn Kernel/GUI và các binary Release giữ nguyên v1.0; vì vậy **chưa
> sửa được lỗi nhận diện PnP ID của USB trong ảnh**, cần log USB thực tế
> trước khi thay thuật toán định danh. Không approve theo ký tự ổ đĩa.

**Cách chạy nhanh trên VM:** giải nén toàn bộ thư mục `Driver-NCS`,
nhấp phải `InstallDriver-Release.bat` → **Run as administrator**.
Không cần nhập xác nhận nữa. Nếu thất bại,
gửi `Driver/InstallDriver.log`, không cần chụp toàn bộ console.

> **Mới v1.0:** Bản này có sẵn Release `.sys/.exe/.cer` được người dùng
> gửi trong `Driver(6).zip`. Bắt buộc kiểm tra chữ ký SYS trùng CER, ưu tiên
> chứng chỉ cạnh SYS; timestamp không còn là điều kiện chặn cứng.
> Xem [docs/F5_VM_RELEASE_V1.0.md](docs/F5_VM_RELEASE_V1.0.md).
> **Chỉ dành cho VM có snapshot, chưa có xác nhận load driver thực tế.**

> **Lịch sử v0.9:** Sửa sai lệch CLI OutDir, hiển thị nguyên nhân lỗi gốc
> ngay trên console và dùng `sc.exe query` để hậu kiểm minifilter.
> Xem [docs/F5_VM_PREFLIGHT_AUDIT_V0.9.md](docs/F5_VM_PREFLIGHT_AUDIT_V0.9.md).
> Chưa có log VM nên chưa xác nhận nguyên nhân thực tế ở file nào.

> **Lịch sử v0.8:** Sửa launcher Release bị cũ và kiểm tra Test Mode dựa trên
> trạng thái Code Integrity của Windows đang chạy. Xem ngay
> [docs/F5_VM_INSTALLER_FIX_V0.8.md](docs/F5_VM_INSTALLER_FIX_V0.8.md).
> Kernel F5, F1, F2 giữ nguyên v0.7. Các bản cũ cần Rebuild; bản v1.0
> đã kèm binary Release từ ZIP mới nhất, nên không cần rebuild để thử bộ cài.

**Trạng thái:** VM prototype; **NO-GO cho máy thật/production**. Dựa trên
baseline V3.3 và bản nguồn F5 v0.6. Có log WDK build Release từ máy người
dùng trong ZIP; **chưa tự build tại môi trường này và chưa thử hotplug trên VM**.

## Điều chỉnh theo yêu cầu người dùng

- **Vẫn giữ từ v0.7:** Khi PDO trực tiếp không có USB/SCSI Instance ID hợp lệ,
  worker thử truy vấn `DEVPKEY_Device_Parent`, chỉ chấp nhận kết quả sau
  khi đã xác định BusType USB. Ghi cả mã lỗi direct/parent để debug trên VM.
- GUI vẫn liệt kê USB khi ID chưa có; không gán giả `FAT32`/`0.0 GB` nếu
  metadata bị từ chối. Hiển thị thiết bị là đã kết nối và lỗi nhận diện
  tách khỏi trạng thái USB đã được phê duyệt hay chưa.

- **Mới v0.6:** Danh sách USB đã duyệt và chế độ F5 được lưu trong Registry
  bằng hai snapshot A/B có version, generation và checksum. Khởi động lại
  tự nạp cấu hình trước `FltStartFiltering`; dữ liệu lỗi không tự bật Enforce.
- Thêm/Xóa whitelist hoặc Bật/Tắt chỉ ACK khi Registry snapshot mới đã
  ghi, flush và được đọc kiểm chứng. Không phụ thuộc GUI để chặn I/O.

- **Bật / Tắt F5 trực tiếp** như F1 và F2. Không còn bắt buộc bật Audit
  hoặc nhấn “Quét ID”. Với danh sách trống, GUI cảnh báo một lần vì việc
  bật F5 sẽ chặn tất cả USB chưa duyệt.
- **Danh sách USB hiện tại luôn xuất hiện** bất kể công tắc F5 đang ở Mode
  nào. Mỗi USB được xác minh ID có nút **Thêm whitelist / Xóa whitelist**.
- Khi mới mount, Kernel thử lại truy vấn PnP thất bại tạm thời tối đa
  3 lần; nếu không thể xác minh, không cho phép add bừa theo ký tự `E:`.

## Kế thừa cơ chế nhận diện tự động v0.4

- Khi GUI nhận `WM_DEVICECHANGE` hoặc khởi động với USB đã cắm, nó cập nhật
  danh sách ổ và chủ động kích hoạt một *root probe* đọc thuộc tính trên
  thread-pool. Không còn yêu cầu bật F5 Audit hoặc nhấn **Quét ID (Audit)**
  mới bắt đầu lấy PnP ID.
- `DlpPreCreate` xếp lịch phân loại PnP bất đồng bộ **kể cả khi F5 Disabled**.
  Công việc lấy ID nằm ở worker, không chờ IOCTL Storage tại PreCreate.
- Worker dùng lại kết quả phân loại USB từ fast path nếu có, không buộc
  đợi thêm Storage IOCTL (có thể kéo dài tới 3 giây) chỉ để lấy PnP ID.
- GUI thăm dò tối đa 16 giây, chỉ tạo tối đa 3 lần thử probe/drive-letter
  trong một đợt; phân biệt `Đang nhận diện`, `Lỗi nhận diện ID`,
  `ID quá thời gian`.
- **Không tự đổi Mode F5**. Mặc định `Disabled`; chỉ Admin chủ động bật
  `Enforce`. Chế độ Audit vẫn có thể dùng qua CLI để chẩn đoán nâng cao.
  Feature 1 và Feature 2 hoạt động độc lập.

## Cấu trúc bàn giao

```text
Driver-NCS/
  Common/                       # Kernel/UserMode F5 IPC ABI
  Driver/
    Core/                       # VolumeContext, async dispatcher, IPC
    Features/
      DataLeak/                 # F1 + F5 gates
      ExecutionControl/         # F2
      UsbAllowlist/             # F5 identity / allowlist
    DlpMinifilter.vcxproj
    InstallDriver-Debug.bat
  UserMode/
    GUI/                        # Tự phát hiện USB, F5 toggle/approve/revoke
    CLI/
  docs/
    F5_PNP_ID_FALLBACK_V0.7.md
    F5_REGISTRY_PERSISTENCE_V0.6.md
    F5_SIMPLE_UI_V0.5.md
    F5_AUTO_DISCOVERY_V0.4.md
    VM_TEST_F5_GUI.md
    VM_DEPLOY_F5_V0.3.md         # Tài liệu v0.3 lịch sử
  tools/Verify-F5Vm.ps1
  tests/verify_static.py
  x64/Release/DlpCli.exe                 # CLI từ build người dùng cung cấp
  x64/Release/DlpMinifilter/             # SYS + GUI + CER trùng signer
  DlpUsbProtection.sln
  InstallDriver.bat
  RunF5Gui-VM.bat
  RunF5Gui-Release-VM.bat
```

**Quan trọng:** Bản v1.0 chỉ đóng gói binary Release trong ZIP vừa được người
dùng cung cấp, **không lấy binary cũ v0.3**. Chứng chỉ phải trùng signer SYS.
Nếu muốn sửa code/rebuild, hãy Rebuild cả 3 project cùng một cấu hình và
xác nhận chữ ký mới trước khi chạy installer. Không copy binary cũ để
lấp chỗ thiếu.

Quy trình triển khai, test và giới hạn thực tế:
[docs/F5_VM_RELEASE_V1.0.md](docs/F5_VM_RELEASE_V1.0.md).

Đối chiếu tĩnh (không thay cho WDK build/VM test):

```powershell
python tests\verify_static.py
```

Không sửa và không triển khai trực tiếp trên nhánh baseline V3.3 `main`.
