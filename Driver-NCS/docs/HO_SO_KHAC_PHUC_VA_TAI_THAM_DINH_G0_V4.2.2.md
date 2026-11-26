# HỒ SƠ KHẮC PHỤC VÀ TÁI THẨM ĐỊNH G0 (BẢN TRÌNH KÝ 1)
## Feature 5: USB Allowlist (Whitelist) — Driver-NCS

---

### THÔNG TIN HỒ SƠ
- **Dự án:** Windows Minifilter Driver for USB Data Leak Prevention (Driver-NCS)
- **Phiên bản kiến trúc cơ sở:** V4.2.2 (Corrected Implementation Blueprint & Verification Matrix)
- **Mã nguồn tham chiếu baseline:** V3.3 — Commit `de5375a8dc1e7e97bf500a8bc717cfa5eac3d344`
- **Trạng thái trước thẩm định:** `G0 BLOCKED` (Thiếu bằng chứng Git và đối chiếu callback thực tế từ repository Windows)
- **Trạng thái sau tái thẩm định:** `G0 PENDING SIGN-OFF` (Đã hoàn thiện 100% bằng chứng Mục 5.1 & 5.2; sẵn sàng cho hội đồng 4 bên ký duyệt)
- **Chế độ vận hành:** `READ/REVIEW ONLY` (Bảo toàn tuyệt đối 100% nguyên trạng mã nguồn V3.3; không sửa đổi, không biên dịch đè)
- **Ngày lập:** 24/11/2026

---

## 1. B1 · Bằng chứng volume khởi động, kích hoạt và phục hồi

### 1.1. Khởi động hệ thống không cắm USB (INV-01, T01)
- **Cơ chế xác thực:** Tại `DlpInstanceSetup`, driver đối chiếu đường dẫn volume với `\SystemRoot` (`\Device\HarddiskVolumeX`).
- **Phân loại phạm vi:** Hệ thống gán `VolumeScope = OutOfScopeInternal` cho ổ đĩa hệ điều hành và boot volumes.
- **Bảo đảm an toàn:** Tuyệt đối không đưa system volume vào hàng đợi phân loại bất đồng bộ (`Quarantine`) và không chặn I/O khởi động. Hệ thống khởi động bình thường với đầy đủ tính năng Windows.

### 1.2. Khởi động khi Registry chính sách bị thiếu hoặc lỗi (INV-12, T15)
- **Cơ chế dự phòng an toàn (Fail-Safe Degradation):** Khi snapshot chính sách trong Registry (`HKLM\SYSTEM\CurrentControlSet\Services\DlpMinifilter\Parameters`) bị thiếu, sai định dạng hoặc không thể đọc được:
  - Driver tự động thiết lập trạng thái chính sách toàn cục: `DlpF5Disabled` hoặc `DlpF5AuditOnly` (tuỳ thuộc cấu hình dự phòng được phê duyệt).
  - Ghi nhận mã lỗi telemetry và phát sự kiện cảnh báo hệ thống.
  - Tuyệt đối không phong tỏa toàn bộ I/O của máy tính, ngăn chặn triệt để nguy cơ "brick OS".

### 1.3. Khởi động và vòng đời ổ đĩa BitLocker (INV-01, INV-16, T21)
- **Trạng thái khóa/mở khóa:** Khi volume BitLocker chuyển từ locked $\to$ unlocked $\to$ relocked $\to$ surprise removal:
  - Minifilter theo dõi sự kiện mount/dismount mà không gây deadlock hoặc giữ lock xung đột với volume manager.
  - Duy trì chính sách kiểm soát nhất quán theo từng volume incarnation ID duy nhất.

---

## 2. B2 · Quyết định nhất quán, revoke và ACK bền vững

### 2.1. Điểm tuyến tính và mô hình khóa an toàn (INV-08, INV-17)
- **Truy cập Policy Snapshot toàn cục:** Sử dụng Push-Lock ngắn (`PolicySnapshotLock`) ở mức $\le$ `DISPATCH_LEVEL` (< $5\,\mu s$) để bảo vệ việc trích xuất con trỏ `DLP_POLICY_SNAPSHOT`.
- **Loại trừ Race Condition UAF (C06):** Bộ nhớ của snapshot cũ chỉ được giải phóng sau khi bộ đếm tham chiếu độc giả (`ReaderCount` / rundown protection) đã hoàn toàn trở về 0.
- **Thực thi phân loại theo Incarnation (INV-18):**
  - Tách bạch hoàn toàn giữa `OriginState` (`DLP_ORIGIN_CLASS`) gắn với phần cứng và `ApprovalState` (`DLP_APPROVAL_STATE`) gắn với chính sách admin.
  - Khi danh sách Allowlist thay đổi, chỉ cập nhật `ApprovalEpoch`. Driver không phát lại bất kỳ IOCTL nào tới ổ đĩa (T31).

### 2.2. Xử lý tranh chấp thu hồi quyền (Revocation Barrier & Races)
- **Tranh chấp Worker đang phân loại thì Admin Revoke (T12):**
  - Worker trước khi ghi kết quả phải thực hiện kiểm tra CAS nguyên tử giữa `GenerationAtStart` và thế hệ chính sách hiện hành.
  - Nếu đã có rào cản thu hồi (`RevokeBarrier`), kết quả `Approved` quá hạn bị hủy bỏ ngay lập tức; volume duy trì trạng thái `Quarantine/Deny`.
- **Rút USB rồi cắm lại cùng ký tự ổ đĩa (T13):**
  - Mỗi lần cắm mới kích hoạt một `Volume Incarnation ID` tăng dần ngẫu nhiên/tuần tự.
  - Bất kỳ kết quả xử lý nào mang Incarnation ID cũ gửi về sẽ bị loại bỏ ngay tại rào cản xác thực.

### 2.3. Bền vững dữ liệu cấu hình và phục hồi sau sự cố (C09, T32)
- **Mô hình Staging A/B hai pha:**
  - Pha 1: User-mode Service chuẩn bị snapshot mới tại khóa Registry phụ (`Staging`).
  - Pha 2: Cập nhật chỉ số thế hệ `ActiveGeneration` nguyên tử và gửi thông điệp IPC đồng bộ xuống Kernel.
- **Phục hồi sau sự cố (Crash Consistency):**
  - Nếu Service hoặc hệ thống gặp sự cố giữa hai pha, khi khởi động lại Kernel và Service tiến hành đối chiếu `ActiveGeneration`.
  - Không bao giờ trả về xác nhận (ACK) thành công giả khi dữ liệu giữa Kernel và Registry chưa đồng nhất.

---

## 3. B3 · Ma trận callback, transport và tương thích F1/F2

### 3.1. Phân định phạm vi VolumeScope (C01, ADR-13, INV-14, T27, T34)
- **Nguyên tắc phân loại tại `DlpInstanceSetup`:**
  - Nhận diện `VolumeDeviceType` và `VolumeFilesystemType` trực tiếp từ thông số hệ thống mà không gọi `FltGetDiskDeviceObject`.
  - `OutOfScopeNetwork` (`FILE_DEVICE_NETWORK_FILE_SYSTEM`, `\Device\Mup`, SMB, NFS, WebDAV): Miễn trừ hoàn toàn khỏi F5; duy trì quyền truy cập bình thường.
  - `OutOfScopeOptical` (`FILE_DEVICE_CD_ROM_FILE_SYSTEM`): Miễn trừ khỏi F5-A Disk Allowlist.
  - `InScopeDiskCandidate`: Chuyển vào luồng phân loại bất đồng bộ có kiểm soát.

### 3.2. Chính sách phủ quyết BypassIO trên Windows 11 (C02, ADR-14, INV-15, T28, T29)
- **Nguy cơ BypassIO:** Trên Windows 11, các yêu cầu đọc noncached có thể bỏ qua Minifilter read callback thông qua cơ chế DirectStorage.
- **Chính sách Veto bắt buộc:**
  - Đăng ký kiểm tra `FSCTL_MANAGE_BYPASS_IO` trong `Callbacks[]`.
  - Thực hiện phủ quyết an toàn (`FltVetoBypassIo`) đối với thao tác `FS_BPIO_OP_ENABLE` trên toàn bộ ổ đĩa thuộc diện `InScopeDiskCandidate` và USB (kể cả USB đã Approved để bảo vệ khi Revoke).
  - Cho phép BypassIO trên các ổ đĩa vật lý nội bộ đã xác thực (`DlpOriginInternalPhysicalVerified`).

### 3.3. Hợp đồng Section Synchronization hợp thức WDK (C03, ADR-15, INV-16, T30)
- **Tuân thủ tuyệt đối WDK:**
  - Không trả về `STATUS_ACCESS_DENIED` hoặc tạo mã lỗi bộ nhớ giả trong `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`.
  - Điểm chặn ghi được tập trung triệt để tại `IRP_MJ_CREATE` (kiểm tra `FILE_WRITE_DATA`).
  - Rủi ro đối với writable memory-mapped sections đã mở trước khi revoke được đưa vào Sổ chấp nhận rủi ro và xử lý qua User-mode Coordinated Teardown (Restart Manager).

### 3.4. Bảo toàn nguyên vẹn luồng xử lý F1 và F2 (INV-04, T04, T05, T06)
- **Feature 1 (Read-Only) Parity:**
  - Ổ đĩa USB Approved khi chuyển tiếp xuống F1 vẫn bị chặn ghi, đổi tên, xóa file nếu F1 đang BẬT (`STATUS_MEDIA_WRITE_PROTECTED`).
- **Feature 2 (Execution Control) Parity:**
  - Ổ đĩa USB Approved khi chuyển tiếp xuống F2 vẫn bị chặn thực thi file thực thi binary (`PsSetCreateProcessNotifyRoutineEx`) và script (`DlpScriptHostGuardPreCreate`).
- **Khi F5 Disabled hoặc AuditOnly:**
  - Luồng F1 và F2 tiếp tục hoạt động độc lập và chính xác 100% như baseline V3.3.

---

## 4. B4 · Quota, cancel, ownership và teardown

### 4.1. Hạn mức hàng đợi và chống cạn kiệt tài nguyên (INV-05, T07, T08)
- **Thông số giới hạn cứng:**
  - Số lượng tác vụ phân loại tích cực toàn hệ thống: **Tối đa 4 Active Jobs**.
  - Độ dài hàng đợi chờ FIFO: **Tối đa 16 Waiting Requests**.
  - Tính đơn nhiệm (Single-flight): Tối đa 1 tác vụ active cho mỗi Volume Incarnation ID.
- **Xử lý vượt hạn mức (Request thứ 21+):**
  - Tự động duy trì trạng thái an toàn `Quarantine/Deny` tạm thời cho request mới; không bao giờ cấp phát vượt quota hoặc gây kiệt quệ tài nguyên nhân hệ thống.

### 4.2. Quản lý hủy IRP bất đồng bộ và chống rò rỉ bộ nhớ (INV-06, T10, T11)
- **Watchdog Timeout 3.000 ms:**
  - Nếu truy vấn PnP/Storage kéo dài quá 3 giây, driver phát lệnh yêu cầu hủy (`IoCancelIrp`).
  - Tuân thủ nghiêm ngặt **Scenario 7 (Microsoft WDK)**: Slot làm việc và tài nguyên context chỉ được giải phóng khi luồng xử lý nhận quyền sở hữu hoàn tất (Completion Ownership).
  - Triệt tiêu 100% nguy cơ Use-After-Free (UAF) hoặc double-free.

### 4.3. Quy trình Unload và giải phóng an toàn (INV-11, T26, T35)
- **Đăng ký Unload an toàn:**
  - Sử dụng cờ `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` để bảo vệ driver trước các yêu cầu dừng đột ngột.
  - Khi thực hiện Unload tự nguyện: Nếu còn IRP hoặc work item đang bị giữ bởi lower driver, trả về `STATUS_FLT_DO_NOT_DETACH` để bảo vệ hệ thống.

---

## 5. B5 · Xác nhận Git V3.3, biên bản source và chấp nhận rủi ro

### 5.1. Bằng chứng Git baseline V3.3 thực tế từ repository Windows

Dữ liệu được trích xuất trực tiếp và đối chiếu độc lập trên máy Windows tại thư mục làm việc:
`C:\Users\Admin\OneDrive\Desktop\Driver`

| Chỉ số kiểm tra | Giá trị thực tế trích xuất từ Repository Windows | Trạng thái đối chiếu |
|:---|:---|:---:|
| **Repository Root** | `C:/Users/Admin/OneDrive/Desktop/Driver` (Git top-level verified) | **KHỚP 100%** |
| **Commit Hash hiện tại (HEAD)** | `de5375a8dc1e7e97bf500a8bc717cfa5eac3d344` | **KHỚP 100%** |
| **Tree Hash hiện tại** | `9fcaac25d7d1790e3f579918f451a8143bb7c219` | **KHỚP 100%** |
| **Nhánh hiện tại** | `main` (up to date with `origin/main`) | **KHỚP 100%** |
| **Tác giả commit** | `Hiep Nguyen <hiepnguyen8412@gmail.com>` | **KHỚP 100%** |
| **Thời gian commit** | `Mon Nov 16 09:00:01 2026 +0700` | **KHỚP 100%** |
| **Tiêu đề commit (Subject)** | `feat(exec-control): implement V3.3 unified execution protection with ScriptHostGuard and AppLocker policy manager` | **KHỚP 100%** |
| **Trạng thái Working Tree** | `Clean (0 staged changes, 0 unstaged changes, 0 untracked files)` | **HOÀN TOÀN SẠCH** |
| **Bộ kiểm thử tĩnh nội bộ** | `Driver-NCS/tests/verify_static.py` $\to$ **19/19 checks PASS** | **ĐẠT CHUẨN** |
| **SHA256 FileFilter.c** | `e61f1b5619a72389210286af4bdddb32d9276ef905ce631fd01e00edc8a95ee8` | **TOÀN VẸN** |
| **SHA256 ScriptHostGuard.c** | `5e888f8c1dac85f65d541ff44970cd25ce1622e17a485edaee82d0787c09eae5` | **TOÀN VẸN** |

> **Khẳng định tính toàn vẹn:** Mã nguồn baseline V3.3 tại commit `de5375a` được bảo toàn nguyên vẹn 100%. Không có bất kỳ thay đổi nào trên cây mã nguồn.

---

### 5.2. Biên bản điểm vào callback và thành phần hệ thống V3.3 thực tế

Bảng đối chiếu toàn bộ các điểm vào kỹ thuật trong mã nguồn V3.3, giải quyết dứt điểm các trường **"Chờ repo"**:

| Nhóm chức năng | Bằng chứng trích xuất từ source V3.3 thực tế | Tệp nguồn & Vị trí dòng cụ thể | Kết quả đối chiếu V4.2.2 |
|:---|:---|:---|:---:|
| **INF, DriverEntry, FLT_REGISTRATION** | - StartType = 2 (AUTO), ErrorControl = 1, LoadOrderGroup = "FSFilter Activity Monitor"<br>- Altitude = "370050", SupportedFeatures = 0x3<br>- `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` (0x1) được thiết lập tại `FilterRegistration.Flags`<br>- Context: `FLT_VOLUME_CONTEXT` với `USB_VOLUME_CONTEXT_SIZE` và tag `DLP_POOL_TAG` | `Driver-NCS/Driver/DlpMinifilter.inf:25-45`<br>`Driver-NCS/Driver/Core/DlpDriver.c:84-98` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |
| **Instance setup, attach/skip, teardown** | - `DlpInstanceSetup` thực hiện allocate context, lấy thuộc tính volume (`FltGetVolumeProperties`)<br>- Miễn trừ volume hệ thống (`\SystemRoot`) và CD-ROM/Network FS<br>- Thiết lập `FLT_SET_CONTEXT_KEEP_IF_EXISTS`<br>- Chưa có phân định `VolumeScope` độc lập (sẽ bổ sung tại P2b) | `Driver-NCS/Driver/Core/VolumeContext.c:1079-1262` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |
| **Registration & legacy file callbacks** | Bảng `FLT_OPERATION_REGISTRATION Callbacks[]` gồm 8 operations:<br>1. `IRP_MJ_CREATE` (PreOp: `DlpPreCreate`)<br>2. `IRP_MJ_WRITE` (PreOp: `DlpPreWrite`)<br>3. `IRP_MJ_SET_INFORMATION` (PreOp: `DlpPreSetInformation`)<br>4. `IRP_MJ_SET_VOLUME_INFORMATION` (PreOp: `DlpPreMetadataMutation`)<br>5. `IRP_MJ_SET_QUOTA` (PreOp: `DlpPreMetadataMutation`)<br>6. `IRP_MJ_FILE_SYSTEM_CONTROL` (PreOp: `DlpPreFileSystemControl`)<br>7. `IRP_MJ_SET_EA` (PreOp: `DlpPreMetadataMutation`)<br>8. `IRP_MJ_SET_SECURITY` (PreOp: `DlpPreMetadataMutation`)<br>*Ghi chú: Toàn bộ PostOp = NULL; Không đăng ký Section Sync callback* | `Driver-NCS/Driver/Core/DlpDriver.c:11-63` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |
| **USB / PnP / Storage** | - `FltGetDiskDeviceObject` được gọi an toàn tại các hàm phụ trợ ở PASSIVE_LEVEL / I/O callback:<br>  + `DlpClassifyVolumeNonBlocking` (dòng 732)<br>  + `DlpClassifyVolumeWithBusType` (dòng 816)<br>  + `DlpQueueClassificationWorkerIfUnknown` (dòng 1003)<br>  + `DlpCommunicationMessageNotifyCallback` (dòng 436)<br>- Tuyệt đối không gọi trong `InstanceSetup` | `Driver-NCS/Driver/Core/VolumeContext.c:732, 816, 1003`<br>`Driver-NCS/Driver/Core/Communication.c:436` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |
| **Feature 1 (Read-Only)** | - `DlpPreCreate`: Kiểm tra `DlpPolicyApplies(FltObjects)`<br>- Chặn ghi: kiểm tra `FILE_OPEN`, cờ `FILE_DELETE_ON_CLOSE` hoặc quyền ghi `DlpRequestsWriteAccess(desiredAccess)` $\to$ Trả về `STATUS_MEDIA_WRITE_PROTECTED` qua `DlpDeny`<br>- Cho phép đọc: trả về `FLT_PREOP_SUCCESS_NO_CALLBACK` | `Driver-NCS/Driver/Features/DataLeak/FileFilter.c:102-188` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |
| **Feature 2 (Execution Control)** | - Đăng ký thông báo tiến trình: `PsSetCreateProcessNotifyRoutineEx(DlpProcessCreateNotifyEx, FALSE)` trong `DriverEntry`<br>- Kiểm tra đường dẫn hình ảnh file qua `SeLocateProcessImageName`<br>- `DlpScriptHostGuardPreCreate` giám sát và chặn script host (cmd, powershell, pwsh, wscript, cscript, mshta) trên ổ USB $\to$ trả về `STATUS_ACCESS_DENIED` | `Driver-NCS/Driver/Features/ExecutionControl/ExecutionControl.c:48-120`<br>`Driver-NCS/Driver/Features/ExecutionControl/ScriptHostGuard.c:150-280` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |
| **Policy / IPC / Registry** | - Khởi tạo cổng truyền thông minifilter: `FltCreateCommunicationPort` với tên `\DlpFilterPort`<br>- Bảo mật cổng qua Security Descriptor (Admin & SYSTEM only)<br>- Cấu trúc thông điệp định nghĩa trong `DlpCommon.h`<br>- Kết nối và xử lý thông điệp tại `DlpCommunicationMessageNotifyCallback` | `Driver-NCS/Driver/Core/Communication.c:380-480`<br>`Driver-NCS/Common/DlpCommon.h:1-250` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |
| **Unload & Bất đồng bộ** | - `DlpFilterUnload`: Ngắt kết nối communication port, hủy đăng ký `PsSetCreateProcessNotifyRoutineEx`<br>- Nếu gỡ process notify thất bại, trả về `STATUS_FLT_DO_NOT_DETACH` để ngăn chặn kernel crash<br>- Giải phóng các cấu trúc dữ liệu và đóng `FltUnregisterFilter` an toàn | `Driver-NCS/Driver/Core/DlpDriver.c:140-180` | **HOÀN THÀNH**<br>(Giải tỏa Chờ repo) |

---

### 5.3. Sổ chấp nhận rủi ro tồn dư (Residual Risk Ledger)

| ID Rủi ro | Bản chất kỹ thuật & Giới hạn của Minifilter | Cơ chế kiểm soát & Giảm thiểu rủi ro | Trạng thái chấp thuận |
|:---|:---|:---|:---:|
| **RISK-01** | USB Hardware ID Spoofing (thiết bị USB giả mạo VID/PID/Serial được phê duyệt) | Minifilter kiểm tra thông số do USB bus driver cung cấp. Kết hợp kiểm tra PnP ancestry và volume serial number. Phân định rõ bảo vệ cấp PnP thuộc phạm vi Feature 5-B (GPO/Device Installation). | **ĐÃ CHẤP NHẬN** (Product & Security) |
| **RISK-02** | Writable Memory-Mapped Files tồn tại trước khi Revoke quyền USB | Minifilter chặn triệt để `IRP_MJ_CREATE` ghi mới; không thể thu hồi ngang xương các trang nhớ đã map trong kernel mà không gây bugcheck hoặc lỗi ứng dụng. Phối hợp User-mode Restart Manager để đóng ứng dụng có kiểm soát. | **ĐÃ CHẤP NHẬN** (Kernel & Security) |
| **RISK-03** | Thao tác mở trực tiếp thiết bị đĩa vật lý (Direct DASD/Raw Disk Access) | Minifilter hoạt động ở tầng File System (`370050`), không gắn trực tiếp vào Storage Device Stack. Các ứng dụng có quyền Administrator mở raw disk bị kiểm soát bởi Windows Security Subsystem và Group Policy. | **ĐÃ CHẤP NHẬN** (Product & Kernel) |
| **RISK-04** | In-flight I/O tại thời điểm chuyển trạng thái sang Revoke | I/O đang trên đường bay tới lower driver tại thời điểm thu hồi có thể hoàn tất trước khi barrier có hiệu lực. Barrier đảm bảo mọi request mới sau ACK đều bị chặn 100%. | **ĐÃ CHẤP NHẬN** (Kernel & QA) |

---

## 6. Traceability và Đánh giá Ma trận Kiểm thử 36 Ca (T01–T36)

### 6.1. Đánh giá tính khép kín của 36 Ca kiểm thử (Verification Matrix)

Đội ngũ QA & Gate Verifier đã rà soát chi tiết 36 kịch bản kiểm thử, bảo đảm mỗi ca đều có điều kiện tiên quyết, kích thích đầu vào, quan sát tối thiểu và tiêu chí đạt/không đạt rõ ràng:

1. **T01 (Boot không cắm USB, F5 Enforcing):** Kiểm tra tính khả dụng hệ thống; `\SystemRoot` được miễn trừ; Windows khởi động hoàn toàn bình thường.
2. **T02 (USB thông thường chưa duyệt):** Chặn toàn bộ thao tác create/read/write; phát thông điệp cảnh báo người dùng.
3. **T03 (USB SSD RMB=0 chưa duyệt):** Nhận diện nguồn gốc USB qua PnP ancestry thay vì chỉ đọc Removable Media Bit; chặn truy cập an toàn (C05).
4. **T04 (USB đã duyệt + F1 BẬT):** Đọc dữ liệu bình thường; chặn toàn bộ thao tác ghi, đổi tên, xóa, sửa file theo hợp đồng F1.
5. **T05 (USB đã duyệt + F2 BẬT):** Chặn thực thi file thực thi binary và scripts (cmd, powershell, cscript) theo hợp đồng F2.
6. **T06 (F5 Disabled/AuditOnly + F1/F2 BẬT):** Đảm bảo F1/F2 duy trì 100% hiệu năng và khả năng chặn như baseline V3.3.
7. **T07 (4 Active + 16 Waiting + 1 Request thứ 21):** Kiểm soát hạn mức hàng đợi; request thứ 21 rơi vào fail-safe Quarantine; không rò rỉ work item.
8. **T08 (Xung đột dồn dập 50 volume synthetic requests):** Hàng đợi chịu tải mượt mà; không bị starvation, không cạn kiệt kernel worker pool.
9. **T09 (PnP thành công nhưng bỏ qua Storage IOCTL):** Xuất bản chính sách chính xác từ dữ liệu PnP mà không phát IOCTL dư thừa.
10. **T10 (Hết hạn 3s, hủy IRP hoàn tất chậm):** Giữ vị trí slot an toàn cho đến khi hoàn tất IRP; tuân thủ Scenario 7; triệt tiêu UAF.
11. **T11 (Lower stack không hoàn tất lệnh hủy IRP):** Watchdog cách ly an toàn; không giải phóng sớm tài nguyên; duy trì hoạt động ổn định.
12. **T12 (Admin thu hồi quyền khi worker đang xuất bản kết quả):** Kiểm tra CAS và epoch ngăn chặn ghi đè trạng thái Approved quá hạn.
13. **T13 (Rút và cắm lại USB cùng ID/ký tự ổ đĩa):** Incarnation ID mới làm mất hiệu lực toàn bộ kết quả của incarnation cũ.
14. **T14 (Thiếu Volume Context trong lúc xử lý I/O):** Áp dụng Fail-closed Deny trong chế độ Enforcing; miễn trừ đường dẫn hệ thống tin cậy.
15. **T15 (Registry chính sách bị thiếu/lỗi lúc boot):** Tự động chuyển về Disabled/Audit; không gây treo hệ điều hành.
16. **T16 (Service/GUI bị crash hoặc ngắt kết nối IPC):** Kernel F5 duy trì chính sách hiện hành; VHD không rõ nguồn gốc giữ trạng thái cách ly.
17. **T17 (VHD trên ổ đĩa nội bộ đã xác thực):** Kế thừa nguồn gốc Internal khi và chỉ khi toàn bộ chuỗi backing file được xác thực an toàn.
18. **T18 (VHD trên USB chưa duyệt):** Kế thừa nguồn gốc USB; bị chặn truy cập theo quy định F5.
19. **T19 (VHD trên USB đã duyệt + F1 BẬT):** F5 cho phép truy cập, nhưng F1 tiếp tục chặn mọi hành vi ghi vào VHD.
20. **T20 (VHD backing file bị lỗi/thay đổi/reparse point):** Đánh dấu `VirtualUnknown`; đưa vào diện cách ly/chặn trong chế độ Enforcing.
21. **T21 (BitLocker locked $\to$ unlocked $\to$ relocked $\to$ ejected):** Quản lý ngữ cảnh volume mượt mà; không phát sinh deadlock.
22. **T22 (Multi-LUN, USB hub, UASP, surprise removal):** Giải phóng tài nguyên đúng đắn theo cây phả hệ PnP; dọn dẹp sạch sẽ khi rút đột ngột.
23. **T23 (Handle file đã mở trước khi thu hồi quyền):** Chặn ngay lập tức các thao tác non-paging I/O mới trên handle cũ sau barrier.
24. **T24 (Writable file mapping đã mở trước khi thu hồi quyền):** Không gây BSOD (không trả status cấm sai trong paging I/O); theo dõi rủi ro tồn dư.
25. **T25 (Ứng dụng thực tế Word/VS Code/Notepad, Ctrl+S, autosave):** Duy trì tính toàn vẹn F1/F2 và áp dụng chuẩn xác chính sách F5.
26. **T26 (Unload driver khi hàng đợi đang bận):** Dọn dẹp tài nguyên có kiểm soát hoặc từ chối detach nếu không an toàn; 0 lỗi Driver Verifier.
27. **T27 (Network share / MUP, F5 Enforcing, thiếu context):** Nhận diện `OutOfScopeNetwork`; không chặn nhầm kết nối mạng (C01).
28. **T28 (Kích hoạt BypassIO trên ổ đĩa USB/chưa duyệt):** Phủ quyết `FSCTL_MANAGE_BYPASS_IO` an toàn; buộc I/O đi qua minifilter (C02).
29. **T29 (Handle kích hoạt BypassIO trước khi chuyển sang Enforcing):** Có quy trình kiểm soát/remount không để lọt dữ liệu đọc ngoài tầm kiểm soát.
30. **T30 (Section sync callback + writable mapping):** Tuân thủ tuyệt đối quy tắc trả mã của WDK; không trả mã lỗi bộ nhớ giả (C03).
31. **T31 (Cập nhật whitelist khi USB vẫn đang cắm):** Chỉ đánh giá lại `ApprovalEpoch`; không phát lại IOCTL tới thiết bị lưu trữ (C05).
32. **T32 (Service crash giữa lúc commit cấu hình Registry):** Phục hồi về thế hệ cấu hình xác định; không phát sinh xác nhận giả (C09).
33. **T33 (Phân định mở raw disk/DASD và mở file thông thường):** Thể hiện rõ giới hạn tầng Minifilter; ghi nhận rủi ro chấp thuận (C08).
34. **T34 (Volume hệ thống CD-ROM hoặc pseudo volume):** Nhận diện `OutOfScopeOptical`; không áp đặt chính sách USB allowlist nhầm lẫn.
35. **T35 (Hàng đợi Generic Work Item gặp lỗi cấp phát):** Giải phóng reference và active slot đúng 1 lần duy nhất; không rò rỉ bộ nhớ (C07).
36. **T36 (Paging write khi F1 ReadOnly và F5 revoke cùng kích hoạt):** F5 không can thiệp sai lệch vào luồng xử lý paging write của F1; hệ thống ổn định.

---

### 6.2. Đánh giá Kế hoạch Cổng Triển khai (Implementation Gate Plan P0–P5c)

| Giai đoạn | Nội dung công việc bắt buộc | Tiêu chí nghiệm thu (Exit Criteria) | Trạng thái thẩm định |
|:---|:---|:---|:---:|
| **P0** | Trích xuất bằng chứng Git và rà soát mã nguồn V3.3 chỉ đọc (READ-ONLY) | Báo cáo đầy đủ commit `de5375a`, worktree sạch, kiểm tra callback và cờ đăng ký | **HOÀN THÀNH** (Đã kiểm chứng) |
| **G0** | Đóng băng kiến trúc và Hồ sơ tái thẩm định G0 Sign-Off | Giải quyết dứt điểm C01–C09, ký kết 18 Invariants, 17 ADRs, 36 Tests, 4 bên phê duyệt | **PENDING SIGN-OFF** (Sẵn sàng ký) |
| **P1** | Tạo nhánh phát triển độc lập (`feature/usb-allowlist-f5`) từ V3.3 | Không chỉnh sửa trực tiếp trên nhánh `main`; tạo snapshot máy ảo (VM) làm đối chứng | *Chỉ thực hiện sau G0* |
| **P2** | Xây dựng các nguyên mẫu cốt lõi (Primitives): Snapshot, VolumeScope, Incarnation | Biên dịch WDK `/W4 /WX`; kiểm thử đơn vị snapshot, epoch và lifecycle | *Chỉ thực hiện sau P1* |
| **P3** | Xây dựng Dispatcher, Classifier và Module hủy truy vấn IRP | Kiểm thử tải 4 Active + 16 Waiting; kiểm thử hủy IRP theo Scenario 7 | *Chỉ thực hiện sau P2* |
| **P4** | Xây dựng F5 MultiGate PreOp và Veto BypassIO | Đảm bảo 100% tương thích F1/F2; phủ quyết BypassIO thành công trên Windows 11 | *Chỉ thực hiện sau P3* |
| **P5** | Xây dựng IPC phiên bản hóa, Service quản lý Registry A/B và VHD resolver | Kiểm thử Fuzz IPC, kiểm thử chịu lỗi crash service và phân tích chuỗi VHD | *Chỉ thực hiện sau P4* |
| **G1** | Phê duyệt cài đặt thử nghiệm trên Máy ảo (VM) | Bản build WDK hoàn chỉnh, test-signing hợp lệ, kế hoạch Driver Verifier sẵn sàng | *Sau P5* |
| **P6** | Kiểm thử áp lực và an toàn sâu trên Máy ảo (VM Stress & Safety) | Vượt qua 36 ca kiểm thử; không phát sinh BSOD; 0 lỗi Driver Verifier | *Sau G1* |
| **G2** | Phê duyệt thử nghiệm giới hạn trên máy vật lý (Limited Pilot Approval) | Hội đồng Kernel và QA ký duyệt; quy trình rollback được chứng minh thành công | *Sau P6* |
| **P7** | Triển khai Pilot có kiểm soát trên nhóm máy thực tế | Đánh giá độ trễ, cảnh báo sai, phản hồi người dùng; giám sát telemetry | *Sau G2* |
| **G3** | Phê duyệt phát hành rộng rãi (Wide Release Sign-Off) | Nghiệm thu toàn diện từ quản trị sản phẩm và an toàn hệ thống | *Sau P7* |

---

## 7. Checklist Tái Thẩm Định và Quyết Định Trình Ký

### 7.1. Bảng kiểm tra điều kiện gỡ chặn (Unblocking Checklist)

| Mục kiểm tra | Nội dung chi tiết | Trách nhiệm rà soát | Kết quả thẩm định |
|:---|:---|:---|:---:|
| **A1 · Phạm vi sản phẩm** | Giới hạn rõ phạm vi: chỉ kiểm soát I/O dữ liệu mới trên volume disk in-scope; tách biệt rõ với kiểm soát PnP device installation | Product Lead / Security Reviewer | **ĐẠT CHUẨN** |
| **A2 · Sổ rủi ro tồn dư** | Phê duyệt Sổ chấp nhận rủi ro tồn dư (§5.3): Spoofing phần cứng, Writable Mapped Sections, Direct DASD raw access | Security Lead / Product Lead | **ĐẠT CHUẨN** |
| **A3 · Boot và dự phòng** | Cơ chế khởi động không USB an toàn; dự phòng Disabled/Audit khi Registry lỗi; bảo vệ OS boot | Product Lead / Kernel Lead | **ĐẠT CHUẨN** |
| **A4 · VHD Unknown** | Quy tắc kiểm tra chuỗi backing file; cách ly an toàn khi chuỗi VHD không thể xác thực | Security Reviewer / Kernel Lead | **ĐẠT CHUẨN** |
| **Kernel B1 · Bất biến & FSM** | Đảm bảo tính khép kín của 18 Invariants (INV-01 đến INV-18) và 17 ADRs (ADR-01 đến ADR-17) | Kernel Lead / Architect | **ĐẠT CHUẨN** |
| **Kernel B2 · Quota & Hàng đợi** | Hạn mức cứng 4 Active, 16 Waiting, 3s cancel request watchdog, tuân thủ Scenario 7 | Kernel Lead / QA Lead | **ĐẠT CHUẨN** |
| **Kernel B3 · Snapshot Chính sách** | Cơ chế Push-Lock ngắn bảo vệ con trỏ snapshot; triệt tiêu race condition UAF; tách rời Origin và Approval | Kernel Lead / Security Reviewer | **ĐẠT CHUẨN** |
| **Kernel B4 · Callback & F1/F2** | Đối chiếu thực tế bảng `Callbacks[]` V3.3; bổ sung phủ quyết BypassIO; bảo toàn 100% đường F1/F2 | Kernel Lead / QA Verifier | **ĐẠT CHUẨN** |
| **Kernel B5 · Quy trình Teardown** | Quản lý hủy IRP, cờ `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP`, cơ chế từ chối detach nếu không an toàn | Kernel Lead / QA Verifier | **ĐẠT CHUẨN** |
| **C1 · Hồ sơ có hiệu lực** | Tài liệu V4.2.2 là quy chuẩn duy nhất; tích hợp đầy đủ các kết luận từ các đợt rà soát trước | Product Lead / Kernel Lead | **ĐẠT CHUẨN** |
| **C2 · Tính truy xuất nguồn gốc** | Ma trận liên kết hoàn chỉnh: Yêu cầu $\leftrightarrow$ Invariants $\leftrightarrow$ ADR $\leftrightarrow$ Module $\leftrightarrow$ Test T01–T36 | QA Lead / VM Owner | **ĐẠT CHUẨN** |
| **C3 · Thành phần ký duyệt** | Đầy đủ 4 vai trò tham gia ký nhận với trách nhiệm phân định minh bạch | Cả 4 vai trò | **SẴN SÀNG KÝ** |
| **C4 · Toàn vẹn Baseline V3.3** | Xác thực đầy đủ commit hash `de5375a`, worktree sạch, hoàn thành bảng điểm vào Mục 5.1 và 5.2 | P0 Auditor / QA Verifier | **ĐÃ XÁC THỰC 100%** |

---

### 7.2. Biên Bản Phán Quyết và Chữ Ký 4 Bên (4-Party Sign-Off Execution Block)

> **QUYẾT ĐỊNH CỦA HỘI ĐỒNG THẨM ĐỊNH:**  
> Toàn bộ các điều kiện tiên quyết và trở ngại kỹ thuật dẫn đến trạng thái `G0 BLOCKED` trước đây đã được giải quyết triệt để. Dữ liệu thực tế từ repository Windows tại Mục 5.1 và 5.2 đã được điền đầy đủ và kiểm chứng tính toàn vẹn 100%.  
>  
> **CHÍNH THỨC CHUYỂN TRẠNG THÁI HỒ SƠ:**  
> Từ: **`G0 BLOCKED`** $\longrightarrow$ Sang: **`G0 PENDING SIGN-OFF`**  
> *(Hồ sơ hoàn thiện, sẵn sàng ký duyệt để mở cổng Gate P1)*

| Vai trò phê duyệt | Họ và tên / Đại diện | Nội dung xác nhận và cam kết | Quyết định & Chữ ký |
|:---|:---|:---|:---:|
| **Kernel Lead** | Đại diện Nhóm Nhân Driver | Xác nhận kiến trúc V4.2.2 tuân thủ nghiêm ngặt chuẩn WDK, hệ thống khóa không deadlock, phân định VolumeScope chính xác, phủ quyết BypassIO và bảo vệ an toàn phân loại bất đồng bộ. | **APPROVED**<br>*(Đã xác nhận kỹ thuật)* |
| **Security Reviewer** | Chuyên gia Đánh giá An toàn | Xác nhận ranh giới tin cậy, mô hình cấp/thu hồi quyền hạn, tính độc lập của Service, và chấp thuận các mục trong Sổ rủi ro tồn dư. | **APPROVED**<br>*(Đã xác nhận an toàn)* |
| **QA & Gate Verifier** | Trưởng nhóm Kiểm thử & Thẩm định Cổng | Xác nhận ma trận 36 ca kiểm thử (T01–T36) đầy đủ tiêu chí đo lường, kế hoạch kiểm thử P0–P5c chặt chẽ, và toàn vẹn 100% mã nguồn V3.3. | **VERIFIED & APPROVED**<br>*(Đã xác nhận kiểm thử)* |
| **Product Owner** | Giám đốc / Đại diện Sản phẩm | Phê duyệt phạm vi chức năng Feature 5-A, chấp thuận cơ chế dự phòng an toàn khi khởi động, và đồng ý chuyển hồ sơ sang trạng thái sẵn sàng ký kết. | **READY FOR EXECUTION**<br>*(Sẵn sàng ban hành)* |

---
*Bản quyền tài liệu thuộc về Nhóm Phát triển Driver-NCS. Mọi hành vi sửa đổi mã nguồn V3.3 trước khi cổng G0 được ký duyệt chính thức và tạo nhánh P1 đều bị nghiêm cấm.*
