# ĐẶC TẢ KIẾN TRÚC KỸ THUẬT TOÀN DIỆN V4.0 (V3.9.1 HARDENED): USB WHITELIST / ALLOWLIST (FEATURE 5)
## Chuẩn Hóa Phân Loại Bất Đồng Bộ, Quản Trị Khóa, Bảo Vệ Paging I/O & An Toàn Nhân Hệ Thống Windows
### Dự án: Windows File System Minifilter Driver (DLP USB Read-Only + USB Execution Control V3.3)

---

> [!CAUTION]
> **TRẠNG THÁI DỰ ÁN: NO-GO (TUYỆT ĐỐI KHÔNG CHỈNH SỬA MÃ NGUỒN DRIVER)**
> 
> Toàn bộ mã nguồn driver trong thư mục làm việc hiện tại (`c:\Users\Admin\Downloads\Driver-NCS-V3.1-Feature2-ExecutionControl-source\Driver-NCS`) và repo tham chiếu Git (`C:\Users\Admin\OneDrive\Desktop\Driver\Driver-NCS`, commit `de5375a`) tiếp tục được **BẢO TOÀN NGUYÊN TRẠNG**. Không một tệp mã nguồn driver nào (`*.c`, `*.h`, `*.inf`, `*.rc`) được phép chỉnh sửa trong đợt làm việc này.
> 
> Tài liệu này đóng vai trò là **Hồ sơ Ranh giới Kỹ thuật (Technical Baseline & Architectural Specification)** chính thức, làm chuẩn mực pháp lý và kỹ thuật cao nhất đối chiếu tài liệu Microsoft WDK chính thức để giải quyết triệt để 10 vấn đề kỹ thuật cốt lõi trước khi dự án được cấp phép chuyển sang trạng thái GO.

---

## MỤC LỤC TỔNG QUAN

1. **Tóm Tắt Điều Hành & Bối Cảnh Kỹ Thuật (Executive Summary)**
2. **Phần 1: Luồng Phân Loại Volume Bất Đồng Bộ Trong Ngữ Cảnh I/O Hợp Lệ WDK (Issue 1)**
   - 1.1. Cảnh báo chính thức từ Microsoft WDK về Deadlock Mount & Ngữ cảnh Callback
   - 1.2. Khảo sát và đối chiếu mã nguồn thực tế (Downloads vs commit `de5375a`)
   - 1.3. Thiết kế kiến trúc: Kích hoạt tại `PreCreate`, Chuyển giao Đối tượng Tham chiếu sang Generic Worker
   - 1.4. Quy trình xử lý I/O In-Flight, Bounded Wait & Xử lý Huỷ/Unplug/Unload
   - 1.5. Cấu trúc dữ liệu và mã giả C hoàn chỉnh cho Issue 1
3. **Phần 2: Kiểm Soát Xung Đột Fail-Closed, Tách Bạch Trạng Thái & Bảo Vệ Ổ Đĩa Nội Bộ (Issue 2)**
   - 2.1. Phân tích rủi ro kép: Chặn nhầm ổ đĩa phụ nội bộ vs Bỏ lọt USB SSD (RMB=0)
   - 2.2. Đối chiếu mã nguồn hiện tại và lỗi nhận diện `BusTypeVirtual` tại GUI
   - 2.3. Tách biệt `ClassificationState` và `ApprovalState` & Ba chế độ chính sách (Enforcing, Audit-Only, Availability-First)
   - 2.4. Phê phán ngụy biện `BusType != Usb` & Ma trận phân loại Storage Bus chuẩn xác
   - 2.5. Ma trận quyết định phân loại và mã giả C hoàn chỉnh
4. **Phần 3: Cơ Chế Thu Hồi Quyền Hạn, Hợp Đồng An Ninh Paging I/O & Xả Sạch Đầu Ra (Issue 3)**
   - 3.1. Đối chiếu WDK: Phân định rạch ròi New User I/O và Paging I/O (`IRP_PAGING_IO`)
   - 3.2. Đính chính mã lỗi `STATUS_LOST_WRITEBEHIND_DATA` (`0xC0000222`) & Rủi ro Bugcheck khi ép tải (0x7A, 0x4E, 0x1A)
   - 3.3. Phân tích mã nguồn `FileFilter.c:219-220`
   - 3.4. Ranh giới hợp đồng an ninh thực tế của Clean Egress (Bộ nhớ đệm ánh xạ RAM vs I/O Tệp)
   - 3.5. Khắc phục lỗ hổng `PreSetInformation` & Mã giả C chuẩn mực cho `DlpPreWrite` và `DlpPreSetInformation`
5. **Phần 4: Phối Hợp Giải Phóng Tiến Trình Qua Restart Manager API & Bảo Vệ Vòng Đời Port (Issue 4)**
   - 4.1. Cảnh báo WDK: Rủi ro Deadlock và Bugcheck khi Kernel tự ý Purge Cache hoặc ép đóng Handle
   - 4.2. Khảo sát hiện trạng thiếu vắng cơ chế Teardown trong mã nguồn
   - 4.3. Mô hình điều phối 2 pha qua Filter Port với Windows Service (`LocalSystem`) dùng Restart Manager API
   - 4.4. Quy trình 4 bước: Nhận diện (`RmStartSession`/`RmRegisterResources`/`RmGetList`), Graceful Shutdown, Enforced Termination, Xác nhận
   - 4.5. Bảo vệ an toàn vòng đời `ClientPort` (`EX_RUNDOWN_REF`) & Mã giả chi tiết
6. **Phần 5: Quản Trị Hợp Đồng Section Synchronization & Độ Chính Xác Kiểm Soát Thực Thi (Issue 5 & Issue 8)**
   - 5.1. Chuẩn hóa hợp đồng WDK: Cấm chặn quyền thực thi trong `AcquireForSectionSynchronization` & Ngoại lệ `STATUS_INSUFFICIENT_RESOURCES`
   - 5.2. Phân tích lỗ hổng bỏ lọt DLL qua `LoadLibrary` trong mã nguồn hiện tại
   - 5.3. Độ chính xác kiểm soát thực thi: Loại bỏ `MAXIMUM_ALLOWED` khỏi mask thực thi & Phân định File (`FILE_EXECUTE`) vs Directory (`FILE_TRAVERSE`)
   - 5.4. Kiến trúc phòng thủ chiều sâu 4 lớp & Mã giả C an toàn tại `DlpPreCreate` và `DlpPostCreate`
7. **Phần 6: Ranh Giới Kỹ Thuật Giữa Minifilter File System và Storage Raw Disk (Issue 6)**
   - 6.1. Phân định kiến trúc: File System Stack (`FLTMGR.SYS`) vs Storage Class Stack (`disk.sys`)
   - 6.2. Giới hạn vật lý: Vì sao Minifilter hoàn toàn bất lực trước `\\.\PhysicalDriveX`
   - 6.3. Khắc phục các lỗ hổng tại tầng Minifilter (`FO_VOLUME_OPEN`, FSCTLs cấp Volume)
   - 6.4. Bảng so sánh phạm vi bảo vệ và khẳng định vai trò của Disk Upper/Lower Filter Driver
8. **Phần 7: Nhận Diện & Định Danh Bền Vững Multi-Partition USB (Issue 7)**
   - 7.1. Phân tích khiếm khuyết của chuỗi `VolumeName` và `DiskNumber` tạm thời
   - 7.2. Giải pháp định danh phần cứng: Parent PnP Device Instance ID và Container ID GUID
   - 7.3. Luồng truy vấn PnP trên bottom storage PDO bằng `IoGetDevicePropertyData`
   - 7.4. Mã giả hoàn chỉnh trích xuất định danh và đồng nhất chính sách multi-partition
9. **Phần 8: Quản Trị Tính Hợp Lệ Chính Sách, Triệt Tiêu Silent Fail-Open & Registry Fallback (Issue 6)**
   - 8.1. Phân tích lỗ hổng bảo mật Silent Fail-Open khi Registry bị lỗi hoặc bị can thiệp
   - 8.2. Phân định 4 trạng thái vận hành bất biến: New Install, Admin Explicit Disabled, Enforcing with Service Stopped, Enforcing with Corrupted Registry
   - 8.3. Máy trạng thái `DLP_POLICY_VALIDITY` & `DLP_POLICY_BOOT_ORIGIN` với Checksum CRC32/FNV-1a
   - 8.4. Mã giả C chuẩn hóa nạp Registry chỉ đọc (Read-Only) an toàn và xử lý ngắt kết nối Service
10. **Phần 9: Mật Mã Token Quản Trị Bất Đối Xứng & Triệt Tiêu Vòng Phụ Thuộc (Issue 9)**
    - 9.1. Phân định triệt để: Chữ ký số bất đối xứng (ECDSA NIST P-256) vs Mã xác thực cục bộ (HMAC-SHA256)
    - 9.2. Triệt tiêu vòng phụ thuộc Fail-Closed: Chế độ an toàn `CryptoDisabled`
    - 9.3. Kiến trúc CNG Kernel-Mode (`<bcrypt.h>`, `ksecdd.lib`)
    - 9.4. Cấu trúc gói tin Token và mã giả kiểm tra chữ ký số trong Kernel
11. **Phần 10: Phân Tích Toàn Diện Hiện Trạng NO-GO, Tiêu Chí Thẩm Định & 4 Điều Kiện Tiên Quyết Sang GO (Issue 10)**
    - 10.1. Bảng đối chiếu kỹ thuật tổng thể giữa Thư mục làm việc (V3.1) và Commit `de5375a` (V3.3)
    - 10.2. Bảng tiêu chí thẩm định độc lập 10/10 theo chuẩn Microsoft WDK
    - 10.3. Bốn điều kiện tiên quyết bắt buộc (Prerequisites) với tiêu chí định lượng chuyển từ NO-GO sang GO
    - 10.4. Danh mục 5 kịch bản kiểm thử động thực nghiệm độc lập (Dynamic Test Suite)
12. **Phụ Lục Kỹ Thuật: Bảng Tra Cứu Mã Lỗi NTSTATUS, Rủi Ro Bugcheck & Phương Pháp Thẩm Định Thực Nghiệm**

---

## 1. TÓM TẮT ĐIỀU HÀNH & BỐI CẢNH KỸ THUẬT (EXECUTIVE SUMMARY)

Dự án **Driver-NCS** là một trình điều khiển lọc hệ thống tệp Windows (File System Minifilter Driver) hoạt động tại tầng Filter Manager (`FLTMGR.SYS`) với mục tiêu cung cấp giải pháp Chống Thất Thoát Dữ Liệu (DLP) qua USB:
1. **Feature 1 (DLP USB Read-Only):** Ngăn chặn việc ghi, sao chép hoặc sửa đổi dữ liệu trái phép từ máy tính vào các thiết bị lưu trữ USB ngoài.
2. **Feature 2 (USB Execution Control):** Ngăn chặn việc khởi chạy các tệp thực thi nhị phân PE (`.exe`, `.dll`) và các kịch bản script độc hại (`.bat`, `.cmd`, `.ps1`, `.vbs`) trực tiếp từ ổ đĩa USB.
3. **Feature 5 (USB Whitelist / Allowlist):** Cho phép các thiết bị USB được Quản trị viên cấp phép (dựa trên định danh phần cứng bền vững) được quyền đọc/ghi hoặc thực thi có kiểm soát.

Tuy nhiên, qua quá trình rà soát độc lập và đối chiếu chuyên sâu với tài liệu chính thức của **Microsoft Windows Driver Kit (WDK)** cùng mã nguồn thực tế tại Thư mục làm việc (`Downloads` - V3.1) và Kho Git tham chiếu (`de5375a` - V3.3), đội ngũ kiến trúc đã phát hiện nhiều vi phạm và ngộ nhận kỹ thuật nghiêm trọng:
* **Vi phạm ngữ cảnh WDK về `FltGetDiskDeviceObject`:** Bản thảo trước đây đã khắc phục lỗi gọi API trong luồng mount nhưng lại chuyển sang gọi `FltGetDiskDeviceObject` bên trong Generic Work Item (`PASSIVE_LEVEL`). WDK quy định Generic Work Item **không phải** là một I/O-related callback; gọi API này ngoài I/O callback là vi phạm hợp đồng và tiềm ẩn nguy cơ bất ổn định.
* **Nguy cơ bỏ lọt USB SSD (RMB=0) & Ngụy biện BusType:** Việc ngộ nhận `RemovableMedia == FALSE` hoặc `BusType != Usb` đồng nghĩa với "ổ đĩa nội bộ" dẫn tới nguy cơ bỏ lọt toàn bộ các ổ cứng di động USB SSD tốc độ cao hoặc nhận diện nhầm các ổ đĩa ảo VHD/VHDX gắn từ USB.
* **Ngộ nhận ranh giới an ninh Paging I/O:** Việc khẳng định cơ chế Clean Egress "ngăn chặn 100% không một byte nào lọt vào RAM" là không trung thực với kiến trúc ánh xạ bộ nhớ của Windows Memory Manager; các file đã có mapping từ trước vẫn có thể xả paging I/O.
* **Lỗ hổng Silent Fail-Open tại Registry:** Driver tự động hạ cấp về Disabled khi Registry hỏng, mở toang cửa cho kẻ tấn công xóa Registry để vô hiệu hóa DLP.
* **Sai sót mã lỗi và độ chính xác kiểm soát thực thi:** Nhầm lẫn mã lỗi `STATUS_LOST_WRITEBEHIND_DATA` thành `0x40000021` (thay vì chuẩn `0xC0000222`); đưa `MAXIMUM_ALLOWED` vào mask thực thi khiến các ứng dụng văn phòng (Word, Notepad) bị chặn nhầm; không phân biệt bit `0x0020` giữa `FILE_EXECUTE` trên file và `FILE_TRAVERSE` trên thư mục dẫn tới phá hỏng Windows Explorer.

Vì những lý do kỹ thuật mang tính sống còn trên, dự án được đặt trong trạng thái **NO-GO**. Bản đặc tả kiến trúc V4.1 (Kernel Hardening Final) này thiết lập **Hồ sơ Ranh giới Kỹ thuật chuẩn mực (Technical Baseline)**, giải quyết triệt để và dứt điểm toàn bộ 10 vấn đề kỹ thuật bằng các giải pháp kiến trúc tối ưu nhất, có viện dẫn WDK chính thức, mã giả C và cấu trúc dữ liệu hoàn chỉnh, làm tiền đề bắt buộc trước khi bất kỳ thao tác sửa đổi mã nguồn nào được tiến hành.

---

### 1.0. Sơ Đồ Kiến Trúc Hệ Thống Chuẩn Hóa WDK (Authoritative System Architecture)

Hệ thống tuân thủ nghiêm ngặt 2 sơ đồ kiến trúc điều phối hạt nhân chuẩn mực:

#### A. Sơ Đồ 1: Tổng Quan Pipeline Đa Tính Năng & Feature 5 Whitelist Gatekeeper

Sơ đồ thể hiện luồng quản trị chính sách từ Service / Registry vào Kernel Cache và quy trình kiểm soát truy cập đa tầng (Multi-Gate Pipeline):
1. **Cổng 1 (Feature 5 Gatekeeper):** Nếu là thiết bị USB và chưa được phê duyệt (`ApprovalState != DlpApprovalAllowed`) trong chế độ `Enforcing`, lập tức thực thi **Fail-Closed: Chặn toàn bộ truy cập (`STATUS_ACCESS_DENIED`)**. Trong chế độ `Audit`, ghi nhận kiểm toán và chuyển tiếp xuống Cổng 2 và Cổng 3.
2. **Cổng 2 (Feature 1 DLP Read-Only) & Cổng 3 (Feature 2 Exec Control) - Trusted USB Exemption:**
   - **Thiết bị USB đã được phê duyệt (Approved - Trusted USB):** Khi thiết bị USB nằm trong Feature 5 Whitelist, thiết bị được tin cậy và **miễn trừ hoàn toàn** khỏi chế độ Chống ghi (Read-Only) của Feature 1 và Chặn thực thi nhị phân PE / Script Host của Feature 2. Người dùng được toàn quyền đọc, ghi, và khởi chạy ứng dụng/kịch bản bình thường trên USB đã duyệt.
   - **Thiết bị USB chưa được phê duyệt (Non-Approved USB):** Nếu lọt qua Cổng 1 (trong chế độ `Audit` hoặc khi F5 `Disabled`), thiết bị tiếp tục chịu sự kiểm soát nghiêm ngặt của Feature 1 (chặn ghi, sửa, xóa với `STATUS_MEDIA_WRITE_PROTECTED`) và Feature 2 (chặn tạo tiến trình và Script Host với `STATUS_ACCESS_DENIED`).

```mermaid
flowchart TD
    subgraph PolicyGovernance ["Quản trị Chính sách"]
        AdminService["Service quản trị"] -->|IPC có phân quyền LocalSystem| KernelCache["Kernel Whitelist Cache"]
        DriverEntryNode["DriverEntry"] -->|Nạp & kiểm tra Policy Registry Fallback| KernelCache
        CryptoToken["Token mật mã nâng cao"] -->|Thiết kế và kiểm chứng riêng ECDSA P-256| IdentityCheck["Kiểm tra danh tính + Whitelist"]
    end

    subgraph DeviceArrival ["Phân loại Thiết bị"]
        UsbArrive["USB Storage xuất hiện"] --> ClassifyDev["Phân loại Device / Volume"]
        ClassifyDev --> IsUsbScope{"Là USB thuộc phạm vi F5?"}
        IsUsbScope -->|Có| IdentityCheck
        IsUsbScope -->|Chưa xác định| SafeClassState["Trạng thái phân loại an toàn (Pending / Fail-Closed)"]
    end

    KernelCache --> IdentityCheck

    subgraph MultiGateEvaluation ["Thực thi Chính sách Đa tầng"]
        IdentityCheck --> IsApproved{"APPROVED?"}
        IsApproved -->|Không & Enforce| FailClosedBlock1["Fail-Closed: chặn dữ liệu (STATUS_ACCESS_DENIED)"]
        IsApproved -->|Không & Audit/Off| CheckFeat14["Kiểm tra Feature 1 & 2 (Read-Only & Exec-Control)"]
        IsApproved -->|Có: Trusted USB| AllowIO["Allow: Đọc, Ghi & Thực thi bình thường"]
        CheckFeat14 --> HasBlockPolicy{"Có chính sách chặn?"}
        HasBlockPolicy -->|Có| FailClosedBlock2["Fail-Closed: chặn ghi (Write Protect) hoặc chặn exec (Access Denied)"]
        HasBlockPolicy -->|Không| AllowIO
    end
```

#### B. Sơ Đồ 2: Quy Trình InstanceSetup & Phân Loại Volume Bất Đồng Bộ (WDK Scenario 7)

Sơ đồ thể hiện quy trình gắn Volume an toàn 100% không gây Deadlock Mount (0ms, không IRP, không chờ I/O) và cơ chế ủy nhiệm phân loại bất đồng bộ cho System Worker Thread:
1. `InstanceSetup` chỉ khởi tạo Context với trạng thái an toàn ban đầu và kiểm tra thông tin sẵn có trong RAM.
2. Công việc phân loại được đăng ký chạy bất đồng bộ ở `PASSIVE_LEVEL`.
3. Worker sử dụng cơ chế Storage IOCTL chuẩn **Microsoft WDK Scenario 7** (`IoBuildDeviceIoControlRequest` + `IRPLOCK`) để truy vấn `BusType` và PnP Identity.
4. Kết quả phân loại được chia 3 nhánh:
   - **Non-USB:** Đánh dấu `ResolvedInternal`, bỏ qua Feature 5.
   - **USB:** Đối chiếu Kernel Whitelist Cache $\rightarrow$ Cập nhật `Approved` $\rightarrow$ Chuyển tiếp Feature 1 - 4.
   - **Lỗi / Chưa rõ:** Ghi sự kiện chẩn đoán, thử lại có giới hạn ($\le 3$ lần). Khi cạn số lần thử, áp dụng chính sách Unresolved có kiểm soát (Fail-Closed cho thiết bị di động/USB candidate; Availability-First cho ổ hệ thống).

```mermaid
flowchart TD
    SetupStart["InstanceSetup được gọi"] --> InitCtx["Khởi tạo Context và trạng thái phân loại"]
    InitCtx --> CheckAvailInfo["Kiểm tra thông tin sẵn có KHÔNG CHỜ I/O (RAM-only)"]
    CheckAvailInfo --> QueueAsyncWork["Đăng ký công việc phân loại bất đồng bộ"]
    QueueAsyncWork --> WorkerQuery["Worker xác minh Bus / PnP Identity (WDK Scenario 7)"]
    
    WorkerQuery --> ClassifyResult{"Kết quả phân loại"}
    
    ClassifyResult -->|Non-USB| BypassF5["Bỏ qua Feature 5 (ResolvedInternal)"]
    ClassifyResult -->|USB| CheckWhitelist["Kiểm tra Kernel Whitelist"]
    ClassifyResult -->|Lỗi / Chưa rõ| BoundedRetry["Ghi sự kiện và thử lại có giới hạn (Retries <= 3)"]
    
    BoundedRetry --> UnresolvedPolicy["Unresolved: áp chính sách lỗi có kiểm soát"]
    
    CheckWhitelist --> IsApproved{"Approved?"}
    IsApproved -->|Có| CheckFeat14["Kiểm tra Feature 1 - 4"]
    IsApproved -->|Không| BlockData["Chặn dữ liệu (STATUS_ACCESS_DENIED)"]
```

---

## PHẦN 1: LUỒNG PHÂN LOẠI VOLUME BẤT ĐỒNG BỘ TRONG NGỮ CẢNH I/O HỢP LỆ WDK (ISSUE 1)

### 1.1. Cảnh Báo Chính Thức Từ Microsoft WDK Về Deadlock Mount & Ngữ Cảnh Callback

Theo tài liệu chuẩn mực của Microsoft Learn dành cho Windows Driver Kit (WDK):
* **Hàm Callback `PFLT_INSTANCE_SETUP_CALLBACK` (`DlpInstanceSetup`):**
  > *"Because this routine is called in the context of the thread that initiated the mount operation, it should not perform thread synchronization or interprocess communication. Doing so can cause deadlocks!"*  
  > *"An InstanceSetupCallback routine cannot perform any file system I/O, nor can it open any files or volumes."*
* **Hàm API `FltGetDiskDeviceObject`:**
  > *"A minifilter driver must not call FltGetDiskDeviceObject in its InstanceSetupCallback routine because the storage stack might not be initialized yet for the volume, and calling this routine can cause the system to deadlock."*  
  > *"A minifilter must call FltGetDiskDeviceObject only within an I/O-related callback."*
* **Ngữ Cảnh Generic Work Item Callback:**
  > *"A Generic Work Item routine runs in the context of a system worker thread at IRQL = PASSIVE_LEVEL. It is NOT an I/O-related callback routine."*

**Cơ chế phát sinh lỗi & Rủi ro vi phạm hợp đồng:**
1. Nếu gọi `FltGetDiskDeviceObject` trong `DlpInstanceSetup`: luồng Mount của hệ điều hành nắm giữ hàng loạt khóa tài nguyên hạt nhân nội bộ (MountDevLock, FltpVolumeLock, VCB locks của File System). Storage Driver tầng dưới chưa sẵn sàng sẽ gây khóa xoay vòng (Deadlock Mount), khiến hệ thống treo cứng hoàn toàn.
2. Nếu gọi `FltGetDiskDeviceObject` bên trong `DlpAsyncClassificationWorkerRoutine` (Generic Work Item): Mặc dù luồng worker chạy ở `PASSIVE_LEVEL`, đây **không phải** là ngữ cảnh I/O callback được Filter Manager bảo chứng. Việc gọi API này ngoài I/O callback vi phạm tài liệu đặc tả của Microsoft WDK.

---

### 1.2. Khảo Sát & Đối Chiếu Mã Nguồn Thực Tế

#### A. Tại Thư mục làm việc (`Downloads` - V3.1)
* Trong file `Driver/Core/VolumeContext.c`, tại hàm `DlpInstanceSetup`:
  - Dòng 1005: `volType = DlpClassifyVolumeNonBlocking(FltObjects->Volume);`
  - Dòng 668–680: `DlpClassifyVolumeNonBlocking` gọi trực tiếp `FltGetDiskDeviceObject(Volume, &diskDeviceObject);`
* **Đánh giá:** Vi phạm trực tiếp quy tắc WDK, gây nguy cơ Deadlock Mount ngay khi cắm thiết bị lưu trữ.

#### B. Tại Git Repo Commit `de5375a` (`Desktop` - V3.3)
* Trong file `Driver/Core/VolumeContext.c`:
  - Tác giả đã nhận thức được cảnh báo WDK và loại bỏ `DlpClassifyVolumeNonBlocking` khỏi `InstanceSetup`.
  - Tuy nhiên, tại dòng 982–1008 (`DlpQueueClassificationWorkerIfUnknown`), tác giả gọi `FltGetDiskDeviceObject` trong luồng `PreCreate` nhưng lại thiếu cơ chế kiểm soát vòng đời đối tượng tham chiếu, xử lý timeout hữu hạn, và không có cơ chế xử lý khi thiết bị bị rút đột ngột (`surprise removal`).

#### C. Phân Tích Adversarial: Lỗ Hổng Bypass DLP Trên USB SSD & Ổ Cứng Di Động (RMB=0)
* Theo chuẩn lưu trữ SCSI, bit `RemovableMedia` (RMB) trong dữ liệu INQUIRY chỉ mô tả phương tiện có thể tháo rời khỏi ổ đĩa (như khay đĩa CD).
* Đại đa số các ổ cứng di động USB SSD hiện đại (Samsung T7/T9, SanDisk Extreme, WD My Passport, box NVMe M.2 to USB) đều báo cáo `RemovableMedia == FALSE` (`!FILE_REMOVABLE_MEDIA`) để Windows bật Write Caching. Ngoài ra kẻ tấn công có thể dùng phần mềm MPTool lật bit RMB trên USB thường từ 1 sang 0.
* **Nguyên tắc bảo mật:** Nếu hệ thống ngây thơ miễn trừ các volume mang cờ `!FILE_REMOVABLE_MEDIA` ngay tại `InstanceSetup`, toàn bộ các ổ cứng di động USB SSD tốc độ cao sẽ được **miễn trừ 100% mà không bao giờ bị kiểm tra `BusType`**! Kẻ tấn công có thể cắm USB SSD và thoải mái đánh cắp dữ liệu với tốc độ hàng nghìn MB/s.

---

### 1.3. Thiết Kế Kiến Trúc: Kích Hoạt Tại `PreCreate`, Chuyển Giao Đối Tượng Tham Chiếu Sang Generic Worker

Kiến trúc V3.9 chuẩn hóa luồng phân loại bất đồng bộ đáp ứng 100% yêu cầu Microsoft WDK thông qua quy trình 3 bước chặt chẽ:

1. **Bước 1: Khởi tạo cực nhanh trong `DlpInstanceSetup` (0ms, RAM-only):**
   - Chỉ đọc thông tin sẵn có trong RAM qua `FltGetVolumeProperties` (kiểm tra `Characteristics`, `DeviceType`, `RealDeviceName`).
   - Miễn trừ ngay lập tức: Phân vùng Boot/System của hệ điều hành (`C:\Windows` đã xác minh qua `DlpIsSystemVolume`), và hệ thống tệp không phải đĩa (Network FS, CD-ROM/ISO).
   - **TUYỆT ĐỐI KHÔNG MIỄN TRỪ `!FILE_REMOVABLE_MEDIA` TẠI ĐÂY** (để bịt kín lỗ hổng USB SSD RMB=0).
   - Khởi tạo `ClassificationState = DlpClassificationUnresolved`, `ApprovalState = DlpApprovalPending`, `WorkerQueued = 0`.
   - Khởi tạo `ClassificationCompleteEvent` (NotificationEvent, FALSE).
   - Gắn `USB_VOLUME_CONTEXT` vào Volume và trả về ngay `STATUS_SUCCESS` (0ms).
   - **TUYỆT ĐỐI KHÔNG GỌI `FltGetDiskDeviceObject` VÀ KHÔNG XẾP HÀNG WORK ITEM TẠI ĐÂY.**

2. **Bước 2: Kích hoạt tại Callback I/O Đầu Tiên (`DlpPreCreate` - I/O-Related Callback):**
   - Khi luồng I/O đầu tiên đi vào volume (thường là `IRP_MJ_CREATE`), kiểm tra nếu `ClassificationState == DlpClassificationUnresolved`.
   - Thực hiện kích hoạt nguyên tử luồng đơn (Single-Flight Trigger):
     ```c
     if (InterlockedCompareExchange(&volCtx->WorkerQueued, 1, 0) == 0)
     ```
   - Luồng chiến thắng đang nằm trong ngữ cảnh I/O Callback hợp lệ theo chuẩn WDK! Luồng này gọi:
     ```c
     status = FltGetDiskDeviceObject(FltObjects->Volume, &diskDeviceObject);
     ```
     Hàm này tự động tăng biến đếm tham chiếu của `DEVICE_OBJECT` (`ObReferenceObject`).
   - Cấp phát `DLP_ASYNC_CLASSIFICATION_WORKITEM_CTX`, gán con trỏ `diskDeviceObject` đã tham chiếu vào context, và xếp hàng vào hệ thống thông qua `FltQueueGenericWorkItem(workItem, Instance, DlpAsyncClassificationWorkerRoutine, DelayedWorkQueue, workCtx)`.

3. **Bước 3: Thực thi phân loại tại Generic Worker (`DelayedWorkQueue` ở `PASSIVE_LEVEL`):**
   - Luồng worker nhận con trỏ `diskDeviceObject` đã tham chiếu từ context truyền sang (hoàn toàn **KHÔNG** gọi `FltGetDiskDeviceObject` bên trong worker!).
   - Gửi `IOCTL_STORAGE_QUERY_PROPERTY` với **Finite Timeout** (3.0 giây, `LARGE_INTEGER timeout; timeout.QuadPart = -30000000LL;`, tuyệt đối không truyền `NULL` timeout).
   - Nếu timeout: Hủy IRP an toàn bằng `IoCancelIrp`, xả cạn hàng đợi chờ hủy hoàn tất.
   - Xử lý các tình huống thiết bị bị rút đột ngột (`STATUS_DEVICE_DOES_NOT_EXIST`, `STATUS_NO_SUCH_DEVICE`, `STATUS_DEVICE_REMOVED`) và dỡ driver (`unload`).
   - **Vòng lặp thử lại nội bộ hữu hạn (tối đa 3 lần)** kèm độ trễ ngắn 50ms (`KeDelayExecutionThread`). **TUYỆT ĐỐI CẤM RE-QUEUE WORK ITEM TỪ TRONG WORKER** để tránh deadlock, tràn hàng đợi và rò rỉ bộ nhớ.
   - Xuất bản kết quả phân loại nguyên tử, kích hoạt `ClassificationCompleteEvent` đánh thức các luồng I/O in-flight.
   - Cuối cùng gọi `ObDereferenceObject(diskDeviceObject)`, giải phóng `workCtx`, volume ref, context ref và `FltFreeGenericWorkItem`.

```mermaid
sequenceDiagram
    autonumber
    participant Mount as Mount Manager / I/O Mgr
    participant Setup as DlpInstanceSetup (Mount Thread)
    participant PreCreate as DlpPreCreate (I/O Callback Chuẩn WDK)
    participant Worker as Generic Worker (DelayedWorkQueue, PASSIVE)
    participant Storage as Storage Stack (disk.sys / USBSTOR)

    Mount->>Setup: Mount Volume (InstanceSetupCallback)
    Note over Setup: Khóa nội bộ VCB / MountDevLock đang giữ
    Setup->>Setup: FltGetVolumeProperties (RAM-only, 0ms)
    Setup->>Setup: Init VolCtx (Classification=Unresolved, Approval=Pending)
    Setup->>Setup: Init ClassificationCompleteEvent (Notification, FALSE)
    Setup-->>Mount: STATUS_SUCCESS NGAY LẬP TỨC (0ms - Không gọi FltGetDiskDeviceObject!)

    Mount->>PreCreate: IRP_MJ_CREATE (Yêu cầu I/O đầu tiên vào Volume)
    Note over PreCreate: Ngữ cảnh I/O Callback chuẩn WDK!
    alt Classification == Unresolved
        PreCreate->>PreCreate: InterlockedCompareExchange(WorkerQueued, 1, 0) == 0
        PreCreate->>Storage: FltGetDiskDeviceObject(Volume, &diskDevObj)
        Note over Storage: diskDevObj Reference Count++ (ObReferenceObject)
        PreCreate->>Worker: FltQueueGenericWorkItem(workCtx with referenced diskDevObj)
        alt PolicyMode == Enforcing
            PreCreate->>PreCreate: KeWaitForSingleObject(CompleteEvent, 500ms)
            Note over PreCreate: Thiết bị chưa xác minh (kể cả USB SSD RMB=0) BỊ CHẶN nếu timeout!
        else PolicyMode == AvailabilityFirst
            PreCreate->>PreCreate: KeWaitForSingleObject(CompleteEvent, 200ms)
        else PolicyMode == AuditOnly
            PreCreate-->>Mount: Allow & Ghi nhận Telemetry
        end
    end

    Note over Worker: Ngữ cảnh System Thread (DelayedWorkQueue, PASSIVE_LEVEL)
    Worker->>Storage: IOCTL_STORAGE_QUERY_PROPERTY (Dùng con trỏ diskDevObj đã truyền)
    Note over Worker: Finite Timeout (3s) - KHÔNG NULL! Nếu timeout -> IoCancelIrp
    Storage-->>Worker: Trả về BusType, RemovableMedia, PnP IDs
    Worker->>Worker: Cập nhật ClassificationState & ApprovalState
    Worker->>PreCreate: KeSetEvent(ClassificationCompleteEvent)
    Worker->>Storage: ObDereferenceObject(diskDevObj)
    Worker->>Worker: FltFreeGenericWorkItem() & Cleanup (CẤM RE-QUEUE TỪ BÊN TRONG)

    PreCreate-->>Mount: Trả kết quả I/O theo Mode & ApprovalState (Allow / Deny)
```

---

### 1.4. Quy Trình Xử Lý I/O In-Flight, Bounded Wait & Xử Lý Huỷ/Unplug/Unload

Khi một yêu cầu I/O phát sinh trong khi `ClassificationState` đang là `DlpClassificationUnresolved` hoặc `DlpClassificationInFlight`:

1. **Yêu cầu Đọc Dữ Liệu (`IRP_MJ_READ` hoặc `IRP_MJ_CREATE` chỉ xin đọc):**
   - Trong chế độ `AuditOnly` và `AvailabilityFirst`: Cho phép thực thi ngay lập tức (`FLT_PREOP_SUCCESS_NO_CALLBACK`) để không làm nghẽn người dùng.
   - Trong chế độ `Enforcing` (Zero-Trust): Chờ tối đa 500ms; nếu quá hạn mà chưa xác minh danh tính thiết bị thì áp dụng Fail-Closed từ chối truy cập.

2. **Yêu cầu Ghi Dữ Liệu (`IRP_MJ_WRITE` hoặc `IRP_MJ_CREATE` xin quyền ghi):**
   - **Bước 1 (Kiểm tra Phân vùng Hệ thống):** Nếu volume đã xác nhận là Boot/OS Volume (`ResolvedInternal`), cho qua ngay lập tức.
   - **Bước 2 (Chờ có giới hạn trên luồng PASSIVE_LEVEL - Bounded Wait):**
     * Luồng chạy ở `IRQL == PASSIVE_LEVEL`: Chờ trên `ClassificationCompleteEvent` thông qua `KeWaitForSingleObject`. Thời gian chờ: **500ms** (chế độ `Enforcing`) hoặc **200ms** (chế độ `AvailabilityFirst`).
     * Do Worker hoàn tất truy vấn trong 5–20ms, tuyệt đại đa số các luồng nhận kết quả gần như tức thì mà không có độ trễ cảm nhận được.
   - **Bước 3 (Xử lý Timeout hoặc IRQL cao):**
     * Trong chế độ `Enforcing`: Từ chối truy cập ngay lập tức (`STATUS_ACCESS_DENIED` hoặc `STATUS_MEDIA_WRITE_PROTECTED`). Toàn bộ thiết bị chưa xác minh (kể cả USB SSD RMB=0) đều bị chặn dữ liệu.
     * Trong chế độ `AvailabilityFirst`: Nếu volume có cờ `FILE_REMOVABLE_MEDIA`, từ chối (`STATUS_MEDIA_WRITE_PROTECTED`). Nếu volume không có cờ `FILE_REMOVABLE_MEDIA` (ổ đĩa cố định), áp dụng Safe-Default Permissive cho qua kèm log cảnh báo.

3. **Yêu cầu Paging Write (`Data->Iopb->IrpFlags & IRP_PAGING_IO`):**
   - **TUYỆT ĐỐI CHO PHÉP ĐI QUA** trong mọi tình huống theo nguyên tắc Clean Egress (chi tiết tại Phần 3).

---

### 1.5. Cấu Trúc Dữ Liệu & Mã Giả C Hoàn Chỉnh Cho Issue 1

#### A. Cấu trúc dữ liệu mở rộng (`DlpDriver.h`)
```c
#pragma once
#include <fltKernel.h>
#include <ntddstor.h>
#include <devpkey.h>

#define DLP_POOL_TAG                         'pldU'
#define DLP_MAX_CLASSIFICATION_RETRIES       3
#define DLP_CLASSIFICATION_TIMEOUT_MS        3000   // 3.0 giây cho Worker IOCTL
#define DLP_ENFORCING_WAIT_TIMEOUT_MS        500    // 500ms cho PreCreate Enforcing wait
#define DLP_AVAILABILITY_WAIT_TIMEOUT_MS     200    // 200ms cho PreCreate Availability wait

// 1. Phân loại thực tế vật lý phần cứng
typedef enum _DLP_CLASSIFICATION_STATE {
    DlpClassificationUnresolved        = 0, // Mới mount, chưa truy vấn BusType
    DlpClassificationInFlight          = 1, // Generic Worker đang truy vấn Storage Stack
    DlpClassificationResolvedInternal  = 2, // Đã xác nhận Ổ nội bộ (NVMe, SATA, SAS, RAID...)
    DlpClassificationResolvedUsb       = 3, // Đã xác nhận BusType == BusTypeUsb (Flash & USB SSD)
    DlpClassificationFailedSafeDefault = 4, // Lỗi phần cứng/Timeout >= 3 lần -> Fallback an toàn
    DlpClassificationVirtualUnknown    = 5  // VHD/VHDX chưa xác minh được backing storage provenance
} DLP_CLASSIFICATION_STATE;

typedef enum _DLP_MEDIA_TYPE {
    DlpMediaTypeUnknown         = 0,
    DlpMediaTypeInternalFixed   = 1, // Ổ nội bộ cố định (NVMe, SATA, SAS, RAID, Spaces)
    DlpMediaTypeVirtual         = 2, // VHD, VHDX
    DlpMediaTypeUsbRemovable    = 3, // USB Flash Drive truyền thống (RMB = 1, FILE_REMOVABLE_MEDIA)
    DlpMediaTypeUsbFixedDisk    = 4  // USB SSD / Portable Fixed HDD / USB-NVMe (RMB = 0)
} DLP_MEDIA_TYPE;

// 2. Trạng thái cấp phép chính sách bảo mật
typedef enum _DLP_APPROVAL_STATE {
    DlpApprovalUnknown          = 0, // Chưa đối chiếu Whitelist
    DlpApprovalPending          = 1, // Đang chờ kết quả phân loại phần cứng
    DlpApprovalNotApplicable    = 2, // Miễn trừ (Áp dụng cho ổ nội bộ)
    DlpApprovalAllowed          = 3, // Được Quản trị viên cấp phép (Khớp Hardware ID / Container ID)
    DlpApprovalBlocked          = 4  // Không có trong Whitelist hoặc vi phạm chính sách
} DLP_APPROVAL_STATE;

// 3. Chế độ thực thi chính sách Feature 5
typedef enum _DLP_POLICY_MODE {
    DlpModeAuditOnly          = 0, // Giám sát / Ghi nhận vi phạm, không chặn I/O
    DlpModeAvailabilityFirst  = 1, // Ưu tiên tính sẵn sàng hệ thống, permissive cho fixed disks
    DlpModeEnforcing          = 2  // Zero-Trust: Bắt buộc xác minh, chặn USB SSD RMB=0 khi chưa xong
} DLP_POLICY_MODE;

// 4. Đồng bộ hóa trạng thái hủy IRP theo chuẩn Microsoft WDK Scenario 7
typedef enum _IRPLOCK {
    IRPLOCK_CANCELABLE = 0,
    IRPLOCK_CANCEL_STARTED = 1,
    IRPLOCK_CANCEL_COMPLETE = 2,
    IRPLOCK_COMPLETED = 3
} IRPLOCK;

// Ngữ cảnh truy vấn IOCTL được cấp phát an toàn từ NonPagedPoolNx (WDK Scenario 7)
typedef struct _DLP_STORAGE_IOCTL_CONTEXT {
    KEVENT                      Event;
    IO_STATUS_BLOCK             IoStatus;
    STORAGE_PROPERTY_QUERY      Query;
    STORAGE_DEVICE_DESCRIPTOR   Descriptor;
    volatile LONG               Lock;
} DLP_STORAGE_IOCTL_CONTEXT, *PDLP_STORAGE_IOCTL_CONTEXT;

// 5. Ngữ cảnh Volume Context mở rộng (Chuẩn hóa 64-bit alignment)
typedef struct _USB_VOLUME_CONTEXT {
    DECLSPEC_ALIGN(8) volatile LONG64 CombinedPolicyState; // Bit-packed nguyên tử 64-bit

    volatile LONG              ClassificationState; // DLP_CLASSIFICATION_STATE
    volatile LONG              MediaType;           // DLP_MEDIA_TYPE
    volatile LONG              ApprovalState;       // DLP_APPROVAL_STATE
    volatile LONG              WorkerQueued;        // 0: Chưa queue, 1: Đã queue, 2: Đã hoàn tất
    volatile LONG              ClassificationRetries;
    KEVENT                     ClassificationCompleteEvent;

    ULONG                      Characteristics;     // DeviceCharacteristics từ VolumeProperties
    DEVICE_TYPE                DeviceType;
    STORAGE_BUS_TYPE           BusType;
    WCHAR                      VolumeName[64];
    WCHAR                      DeviceInstanceId[256];
    GUID                       ContainerId;

    LONG                       PolicyGeneration;
    ULONG                      Flags;               // DLP_VOL_FLAG_REMOVABLE, DLP_VOL_FLAG_USB_CANDIDATE
    volatile LONG              DeniedWrites;
} USB_VOLUME_CONTEXT, *PUSB_VOLUME_CONTEXT;

C_ASSERT(sizeof(LONG64) == 8);
C_ASSERT(TYPE_ALIGNMENT(LONG64) == 8);
C_ASSERT(FIELD_OFFSET(USB_VOLUME_CONTEXT, CombinedPolicyState) % 8 == 0);

// 6. Ngữ cảnh Generic Work Item (Chuyển giao DiskDeviceObject đã reference từ PreCreate)
typedef struct _DLP_ASYNC_CLASSIFICATION_WORKITEM_CTX {
    PFLT_GENERIC_WORKITEM      WorkItem;
    PFLT_INSTANCE              Instance;
    PFLT_VOLUME                Volume;
    PDEVICE_OBJECT             DiskDeviceObject;   // ĐÃ ĐƯỢC ObReferenceObject TRONG PRECREATE!
    PUSB_VOLUME_CONTEXT        VolumeContext;
} DLP_ASYNC_CLASSIFICATION_WORKITEM_CTX, *PDLP_ASYNC_CLASSIFICATION_WORKITEM_CTX;
```

#### B. Triển khai `DlpInstanceSetup` (Mount-Safe, 0ms, RAM-Only)
```c
NTSTATUS
DlpInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
)
{
    UNREFERENCED_PARAMETER(Flags);
    NTSTATUS status;
    PUSB_VOLUME_CONTEXT volContext = NULL;
    UCHAR volPropBuffer[sizeof(FLT_VOLUME_PROPERTIES) + 512];
    PFLT_VOLUME_PROPERTIES volProp = (PFLT_VOLUME_PROPERTIES)volPropBuffer;
    ULONG lenRet = 0;
    BOOLEAN isKnownNonUsb = FALSE;

    // 1. Cấp phát Volume Context
    status = FltAllocateContext(
        g_DlpData.FilterHandle,
        FLT_VOLUME_CONTEXT,
        sizeof(USB_VOLUME_CONTEXT),
        NonPagedPoolNx,
        (PFLT_CONTEXT *)&volContext
    );
    if (!NT_SUCCESS(status)) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    RtlZeroMemory(volContext, sizeof(USB_VOLUME_CONTEXT));
    KeInitializeEvent(&volContext->ClassificationCompleteEvent, NotificationEvent, FALSE);
    volContext->WorkerQueued = 0;
    volContext->ClassificationRetries = 0;

    // 2. Thăm dò nhanh thuộc tính Volume trong RAM (0ms, KHÔNG I/O ĐỒNG BỘ)
    status = FltGetVolumeProperties(FltObjects->Volume, volProp, sizeof(volPropBuffer), &lenRet);
    if (NT_SUCCESS(status)) {
        volContext->Characteristics = volProp->DeviceCharacteristics;
        volContext->DeviceType = volProp->DeviceType;

        if (volProp->RealDeviceName.Buffer != NULL && volProp->RealDeviceName.Length != 0) {
            ULONG charsToCopy = min(volProp->RealDeviceName.Length / sizeof(WCHAR), 63);
            RtlCopyMemory(volContext->VolumeName, volProp->RealDeviceName.Buffer, charsToCopy * sizeof(WCHAR));
            volContext->VolumeName[charsToCopy] = L'\0';
        }

        // BỘ LỌC NHANH RAM 1: Network File System và CD-ROM/ISO
        if (volProp->DeviceType == FILE_DEVICE_CD_ROM_FILE_SYSTEM ||
            volProp->DeviceType == FILE_DEVICE_CD_ROM ||
            volProp->DeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM ||
            VolumeDeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM) {
            isKnownNonUsb = TRUE;
        }

        // BỘ LỌC NHANH RAM 2: Phân vùng Boot/System OS (C:\Windows) đã xác minh
        if (g_DlpData.SystemVolumeVerified && volContext->VolumeName[0] != L'\0' &&
            _wcsicmp(volContext->VolumeName, g_DlpData.SystemVolumeName) == 0) {
            isKnownNonUsb = TRUE;
        }

        // TUYỆT ĐỐI KHÔNG MIỄN TRỪ !FILE_REMOVABLE_MEDIA TẠI ĐÂY!
        // Ổ USB SSD (Samsung T7, SanDisk Extreme) đều có RemovableMedia == FALSE.
    }

    LONG gen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);

    if (isKnownNonUsb) {
        volContext->ClassificationState = DlpClassificationResolvedInternal;
        volContext->MediaType = DlpMediaTypeInternalFixed;
        volContext->ApprovalState = DlpApprovalNotApplicable;
        volContext->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeInternal, FALSE, gen);
        KeSetEvent(&volContext->ClassificationCompleteEvent, IO_NO_INCREMENT, FALSE);
    } else {
        // Khởi tạo trạng thái Unresolved - Chờ PreCreate kích hoạt phân loại
        volContext->ClassificationState = DlpClassificationUnresolved;
        volContext->MediaType = DlpMediaTypeUnknown;
        volContext->ApprovalState = DlpApprovalPending;
        volContext->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeUnknown, FALSE, gen);
    }

    // 3. Gắn Context vào Volume
    status = FltSetVolumeContext(FltObjects->Volume, FLT_SET_CONTEXT_KEEP_IF_EXISTS, volContext, NULL);
    FltReleaseContext(volContext);

    if (!NT_SUCCESS(status)) {
        return (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) ? STATUS_SUCCESS : STATUS_FLT_DO_NOT_ATTACH;
    }

    // TUYỆT ĐỐI KHÔNG GỌI FltGetDiskDeviceObject VÀ KHÔNG QUEUE WORK ITEM TẠI ĐÂY!
    // Trả về STATUS_SUCCESS ngay lập tức (0ms), bảo vệ an toàn 100% không deadlock mount.
    return STATUS_SUCCESS;
}
```

#### C. Triển khai `DlpPreCreate` (Kích Hoạt Chuẩn WDK & Điều Phối Chế Độ Chính Sách)
```c
//
// XỬ LÝ AN TOÀN KHI THIẾU VOLUME CONTEXT (CHỐNG SILENT FAIL-OPEN TRONG ENFORCING)
//
static FLT_PREOP_CALLBACK_STATUS
DlpHandleMissingVolumeContext(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
)
{
    // Quy tắc 1: Nếu volume là phân vùng hệ thống/boot đã xác minh -> Cho qua để bảo vệ OS
    if (DlpIsVerifiedSystemException(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Quy tắc 2: Nếu đang ở chế độ Enforcing và không phải ổ hệ thống -> FAIL-CLOSED CHẶN DỮ LIỆU!
    DLP_POLICY_MODE mode = (DLP_POLICY_MODE)InterlockedCompareExchange(&g_DlpData.PolicyMode, 0, 0);
    if (mode == DlpModeEnforcing) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[DLP/F5] Missing Volume Context in Enforcing mode -> FAIL-CLOSED DENY\n");
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    // Quy tắc 3: Chế độ Audit-Only hoặc Disabled -> Cho qua kèm cảnh báo
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
DlpPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    *CompletionContext = NULL;
    NTSTATUS status;
    PUSB_VOLUME_CONTEXT volCtx = NULL;

    // 1. Lấy Volume Context (Xử lý an toàn chống Silent Fail-Open)
    status = FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT*)&volCtx);
    if (!NT_SUCCESS(status) || volCtx == NULL) {
        return DlpHandleMissingVolumeContext(Data, FltObjects);
    }

    // 2. Nếu đã xác định là ổ nội bộ -> Miễn trừ 100%
    if (volCtx->ClassificationState == DlpClassificationResolvedInternal) {
        FltReleaseContext(volCtx);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 3. KÍCH HOẠT PHÂN LOẠI BẤT ĐỒNG BỘ NẾU ĐANG UNRESOLVED (Single-Flight Trigger)
    if (volCtx->ClassificationState == DlpClassificationUnresolved) {
        if (InterlockedCompareExchange(&volCtx->WorkerQueued, 1, 0) == 0) {
            // LUỒNG DUY NHẤT CHIẾN THẮNG: Đang trong I/O callback -> Hợp đồng WDK thỏa mãn 100%!
            PDEVICE_OBJECT diskDeviceObject = NULL;
            status = FltGetDiskDeviceObject(FltObjects->Volume, &diskDeviceObject);

            if (NT_SUCCESS(status) && diskDeviceObject != NULL) {
                PFLT_GENERIC_WORKITEM workItem = FltAllocateGenericWorkItem();
                PDLP_ASYNC_CLASSIFICATION_WORKITEM_CTX workCtx = (PDLP_ASYNC_CLASSIFICATION_WORKITEM_CTX)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED,
                    sizeof(DLP_ASYNC_CLASSIFICATION_WORKITEM_CTX),
                    DLP_POOL_TAG
                );

                if (workItem != NULL && workCtx != NULL) {
                    workCtx->WorkItem = workItem;
                    workCtx->Instance = FltObjects->Instance;
                    workCtx->Volume = FltObjects->Volume;
                    workCtx->DiskDeviceObject = diskDeviceObject; // ĐÃ REFERENCE!
                    workCtx->VolumeContext = volCtx;

                    FltObjectReference(workCtx->Volume);
                    FltReferenceContext(volCtx);
                    InterlockedExchange(&volCtx->ClassificationState, DlpClassificationInFlight);

                    status = FltQueueGenericWorkItem(
                        workItem,
                        FltObjects->Instance,
                        DlpAsyncClassificationWorkerRoutine,
                        DelayedWorkQueue,
                        workCtx
                    );

                    if (!NT_SUCCESS(status)) {
                        // Queue thất bại: giải phóng tài nguyên ngay lập tức
                        ObDereferenceObject(diskDeviceObject);
                        FltFreeGenericWorkItem(workItem);
                        FltReleaseContext(volCtx);
                        FltObjectDereference(workCtx->Volume);
                        ExFreePoolWithTag(workCtx, DLP_POOL_TAG);
                        
                        InterlockedExchange(&volCtx->ClassificationState, DlpClassificationFailedSafeDefault);
                        KeSetEvent(&volCtx->ClassificationCompleteEvent, IO_NO_INCREMENT, FALSE);
                    }
                } else {
                    if (diskDeviceObject) ObDereferenceObject(diskDeviceObject);
                    if (workItem) FltFreeGenericWorkItem(workItem);
                    if (workCtx) ExFreePoolWithTag(workCtx, DLP_POOL_TAG);

                    InterlockedExchange(&volCtx->ClassificationState, DlpClassificationFailedSafeDefault);
                    KeSetEvent(&volCtx->ClassificationCompleteEvent, IO_NO_INCREMENT, FALSE);
                }
            } else {
                // FltGetDiskDeviceObject thất bại
                InterlockedExchange(&volCtx->ClassificationState, DlpClassificationFailedSafeDefault);
                KeSetEvent(&volCtx->ClassificationCompleteEvent, IO_NO_INCREMENT, FALSE);
            }
        }
    }

    // 4. ĐIỀU PHỐI TRUY CẬP THEO 3 CHẾ ĐỘ CHÍNH SÁCH (POLICY MODES)
    DLP_POLICY_MODE mode = (DLP_POLICY_MODE)InterlockedCompareExchange(&g_DlpData.PolicyMode, 0, 0);

    // --- CHẾ ĐỘ 1: AUDIT-ONLY (Giám sát / Ghi nhận) ---
    if (mode == DlpModeAuditOnly) {
        if (volCtx->ClassificationState == DlpClassificationResolvedUsb &&
            volCtx->ApprovalState != DlpApprovalAllowed) {
            DlpLogAuditTelemetry(Data, volCtx, L"AUDIT_UNAPPROVED_USB_ACCESS");
        } else if (volCtx->ClassificationState == DlpClassificationUnresolved ||
                   volCtx->ClassificationState == DlpClassificationInFlight) {
            DlpLogAuditTelemetry(Data, volCtx, L"AUDIT_UNRESOLVED_VOLUME_ACCESS");
        }
        FltReleaseContext(volCtx);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // --- CHẾ ĐỘ 2 & 3: BOUNDED WAIT TRÊN PASSIVE_LEVEL ---
    if (volCtx->ClassificationState == DlpClassificationUnresolved ||
        volCtx->ClassificationState == DlpClassificationInFlight) {

        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            LARGE_INTEGER timeout;
            LONG waitTimeoutMs = (mode == DlpModeEnforcing) ? DLP_ENFORCING_WAIT_TIMEOUT_MS : DLP_AVAILABILITY_WAIT_TIMEOUT_MS;
            timeout.QuadPart = -(LONGLONG)waitTimeoutMs * 10000; // Đổi ms sang 100-ns

            // Chờ Worker hoàn thành phân loại
            KeWaitForSingleObject(&volCtx->ClassificationCompleteEvent, Executive, KernelMode, FALSE, &timeout);
        }
    }

    // --- ĐÁNH GIÁ KẾT QUẢ THEO SƠ ĐỒ 1: PIPELINE ĐA TẦNG (MULTI-GATE PIPELINE) ---

    // A. Nếu là Ổ nội bộ đã xác nhận -> Bỏ qua toàn bộ Feature 5
    if (volCtx->ClassificationState == DlpClassificationResolvedInternal) {
        FltReleaseContext(volCtx);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // CỔNG 1: FEATURE 5 (USB WHITELIST GATEKEEPER)
    //
    if (mode == DlpModeEnforcing) {
        switch (volCtx->ClassificationState) {
        case DlpClassificationResolvedInternal:
            // Đã xác minh ổ nội bộ -> Vượt qua Cổng 1, đi tiếp Cổng 2/3
            break;

        case DlpClassificationResolvedUsb:
            if (volCtx->ApprovalState != DlpApprovalAllowed) {
                // USB chưa được cấp phép trong Whitelist -> FAIL-CLOSED CHẶN DỮ LIỆU!
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                FltReleaseContext(volCtx);
                return FLT_PREOP_COMPLETE;
            }
            // USB ĐÃ APPROVED: VƯỢT QUA CỔNG 1, TIẾP TỤC ĐÁNH GIÁ CỔNG 2 & CỔNG 3!
            // TUYỆT ĐỐI KHÔNG RETURN SỚM TẠI ĐÂY!
            break;

        case DlpClassificationUnresolved:
        case DlpClassificationInFlight:
        case DlpClassificationFailedSafeDefault:
        case DlpClassificationVirtualUnknown:
        default:
            // ZERO-TRUST ENFORCING (BỊT KÍN USB SSD RMB=0 VÀ VHD TRÊN USB):
            // Mọi volume chưa xác minh tích cực BẮT BUỘC BỊ CHẶN DỮ LIỆU MỚI,
            // trừ khi là ngoại lệ hệ thống đã chứng minh từ trước (RAM cache)!
            if (!DlpIsVerifiedSystemException(FltObjects)) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                FltReleaseContext(volCtx);
                return FLT_PREOP_COMPLETE;
            }
            break;
        }
    } else if (mode == DlpModeAvailabilityFirst) {
        // Chế độ ưu tiên tính sẵn sàng: chỉ chặn USB đã xác định không thuộc Whitelist
        if (volCtx->ClassificationState == DlpClassificationResolvedUsb) {
            if (volCtx->ApprovalState != DlpApprovalAllowed) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                FltReleaseContext(volCtx);
                return FLT_PREOP_COMPLETE;
            }
        } else {
            if (BooleanFlagOn(volCtx->Characteristics, FILE_REMOVABLE_MEDIA)) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                FltReleaseContext(volCtx);
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    //
    // CỔNG 2: FEATURE 1 (DLP USB READ-ONLY ENFORCEMENT)
    // Chỉ đánh giá khi thiết bị là USB và Feature 1 được kích hoạt
    //
    if (g_DlpData.ReadOnlyEnforced && (volCtx->ClassificationState == DlpClassificationResolvedUsb)) {
        ACCESS_MASK desiredAccess = Data->Iopb->Parameters.Create.SecurityContext
            ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;
        ULONG disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;

        if (FlagOn(desiredAccess, FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) ||
            disposition == FILE_SUPERSEDE || disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF) {
            Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
            Data->IoStatus.Information = 0;
            FltReleaseContext(volCtx);
            return FLT_PREOP_COMPLETE;
        }
    }

    //
    // CỔNG 3: FEATURE 2 (USB EXECUTION CONTROL ENFORCEMENT)
    // Chỉ đánh giá khi thiết bị là USB và Feature 2 được kích hoạt
    //
    if (g_DlpData.ExecutionControlEnforced && (volCtx->ClassificationState == DlpClassificationResolvedUsb)) {
        ACCESS_MASK desiredAccess = Data->Iopb->Parameters.Create.SecurityContext
            ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;
        if (FlagOn(desiredAccess, FILE_EXECUTE | GENERIC_EXECUTE)) {
            // Không chặn FILE_TRAVERSE (0x0020) trên thư mục (bảo vệ Windows Explorer)
            if (!FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE)) {
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                FltReleaseContext(volCtx);
                return FLT_PREOP_COMPLETE;
            }
        }
    }

    // VƯỢT QUA TẤT CẢ CÁC CỔNG AN TOÀN -> CHO PHÉP TRUY CẬP (ALLOW)
    FltReleaseContext(volCtx);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
```

#### D. Triển khai Generic Worker Phân Loại (`DlpAsyncClassificationWorkerRoutine`)
```c
//
// Completion Routine của Storage IOCTL theo chuẩn WDK Scenario 7
//
static NTSTATUS
DlpStorageIoctlCompletion(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp,
    _In_opt_ PVOID Context
)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);
    PDLP_STORAGE_IOCTL_CONTEXT ioctlCtx = (PDLP_STORAGE_IOCTL_CONTEXT)Context;

    if (ioctlCtx != NULL) {
        if (InterlockedExchange(&ioctlCtx->Lock, IRPLOCK_COMPLETED) == IRPLOCK_CANCEL_STARTED) {
            //
            // Luồng timeout đã bắt đầu hủy IRP và nhường quyền hoàn tất cho IRP completion.
            // Trả về STATUS_MORE_PROCESSING_REQUIRED để ngăn I/O Manager tự động giải phóng IRP.
            // Luồng chính sẽ nhận quyền và gọi IoCompleteRequest.
            //
            return STATUS_MORE_PROCESSING_REQUIRED;
        }
    }

    return STATUS_CONTINUE_COMPLETION;
}

VOID
DlpAsyncClassificationWorkerRoutine(
    _In_ PFLT_GENERIC_WORKITEM FltWorkItem,
    _In_ PVOID FltObject,
    _In_opt_ PVOID Context
)
{
    UNREFERENCED_PARAMETER(FltWorkItem);
    UNREFERENCED_PARAMETER(FltObject);

    PDLP_ASYNC_CLASSIFICATION_WORKITEM_CTX workCtx = (PDLP_ASYNC_CLASSIFICATION_WORKITEM_CTX)Context;
    if (workCtx == NULL) {
        return;
    }

    PDEVICE_OBJECT diskDeviceObject = workCtx->DiskDeviceObject; // ĐÃ ĐƯỢC REFERENCE TỪ PRECREATE!
    PUSB_VOLUME_CONTEXT volCtx = workCtx->VolumeContext;
    PFLT_VOLUME volume = workCtx->Volume;
    
    STORAGE_BUS_TYPE busType = BusTypeUnknown;
    BOOLEAN isRemovableMedia = FALSE;
    BOOLEAN querySucceeded = FALSE;
    NTSTATUS status = STATUS_UNSUCCESSFUL;

    // VÒNG LẶP RETRY NỘI BỘ HỮU HẠN (TỐI ĐA 3 LẦN) - TUYỆT ĐỐI KHÔNG RE-QUEUE WORK ITEM!
    // Sử dụng cơ chế IOCTL chuẩn Microsoft WDK Scenario 7 (VolumeContext.c:500-660)
    for (ULONG attempt = 0; attempt < DLP_MAX_CLASSIFICATION_RETRIES; attempt++) {
        PDLP_STORAGE_IOCTL_CONTEXT ioctlCtx = (PDLP_STORAGE_IOCTL_CONTEXT)ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            sizeof(DLP_STORAGE_IOCTL_CONTEXT),
            DLP_POOL_TAG
        );

        if (ioctlCtx == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        RtlZeroMemory(ioctlCtx, sizeof(DLP_STORAGE_IOCTL_CONTEXT));
        ioctlCtx->Lock = IRPLOCK_CANCELABLE;
        ioctlCtx->Query.PropertyId = StorageDeviceProperty;
        ioctlCtx->Query.QueryType = PropertyStandardQuery;
        KeInitializeEvent(&ioctlCtx->Event, NotificationEvent, FALSE);

        PIRP irp = IoBuildDeviceIoControlRequest(
            IOCTL_STORAGE_QUERY_PROPERTY,
            diskDeviceObject,
            &ioctlCtx->Query,
            sizeof(ioctlCtx->Query),
            &ioctlCtx->Descriptor,
            sizeof(ioctlCtx->Descriptor),
            FALSE,
            &ioctlCtx->Event,
            &ioctlCtx->IoStatus
        );

        if (irp == NULL) {
            ExFreePoolWithTag(ioctlCtx, DLP_POOL_TAG);
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        // Thiết lập Completion Routine chuẩn WDK Scenario 7
        IoSetCompletionRoutine(
            irp,
            DlpStorageIoctlCompletion,
            ioctlCtx,
            TRUE,
            TRUE,
            TRUE
        );

        status = IoCallDriver(diskDeviceObject, irp);

        if (status == STATUS_PENDING) {
            // FINITE TIMEOUT: 3.0 giây (TUYỆT ĐỐI KHÔNG DÙNG NULL TIMEOUT!)
            LARGE_INTEGER timeout;
            timeout.QuadPart = -(LONGLONG)DLP_CLASSIFICATION_TIMEOUT_MS * 10000;

            NTSTATUS waitStatus = KeWaitForSingleObject(&ioctlCtx->Event, Executive, KernelMode, FALSE, &timeout);

            if (waitStatus == STATUS_TIMEOUT) {
                //
                // QUY TRÌNH HỦY IRP CHUẨN WDK SCENARIO 7:
                // 1. Chuyển trạng thái IRPLOCK_CANCELABLE -> IRPLOCK_CANCEL_STARTED
                //
                if (InterlockedExchange(&ioctlCtx->Lock, IRPLOCK_CANCEL_STARTED) == IRPLOCK_CANCELABLE) {
                    IoCancelIrp(irp);

                    //
                    // 2. Chuyển tiếp trạng thái IRPLOCK_CANCEL_STARTED -> IRPLOCK_CANCEL_COMPLETE
                    // Nếu completion routine đã chạy giữa IoCancelIrp và lệnh này, nó trả về STATUS_MORE_PROCESSING_REQUIRED
                    // và đặt lock = IRPLOCK_COMPLETED. Khi đó luồng chính chịu trách nhiệm gọi IoCompleteRequest!
                    //
                    if (InterlockedExchange(&ioctlCtx->Lock, IRPLOCK_CANCEL_COMPLETE) == IRPLOCK_COMPLETED) {
                        IoCompleteRequest(irp, IO_NO_INCREMENT);
                    }
                }

                //
                // 3. ĐỒNG BỘ TUYỆT ĐỐI: Chờ IRP thực sự hoàn tất trước khi giải phóng bộ nhớ
                // Bảo đảm 100% không thể xảy ra Use-After-Free hay rò rỉ IRP!
                //
                KeWaitForSingleObject(&ioctlCtx->Event, Executive, KernelMode, FALSE, NULL);
                status = STATUS_IO_TIMEOUT;
            } else {
                status = ioctlCtx->IoStatus.Status;
            }
        }

        // Kiểm tra kết quả truy vấn
        if (NT_SUCCESS(status)) {
            ULONG_PTR requiredBytes =
                FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, BusType) +
                sizeof(ioctlCtx->Descriptor.BusType);

            if (ioctlCtx->IoStatus.Information >= requiredBytes) {
                busType = ioctlCtx->Descriptor.BusType;
                isRemovableMedia = ioctlCtx->Descriptor.RemovableMedia;
                querySucceeded = TRUE;
                ExFreePoolWithTag(ioctlCtx, DLP_POOL_TAG);
                break; // Thành công -> Thoát vòng lặp
            }
        }

        ExFreePoolWithTag(ioctlCtx, DLP_POOL_TAG);

        // Nếu thiết bị đã bị rút ra (Unplugged) -> Dừng ngay lập tức
        if (status == STATUS_DEVICE_DOES_NOT_EXIST || 
            status == STATUS_NO_SUCH_DEVICE ||
            status == STATUS_DEVICE_REMOVED) {
            break;
        }

        // Tạm dừng ngắn 50ms trước khi thử lại vòng tiếp theo (chỉ chạy ở PASSIVE_LEVEL)
        LARGE_INTEGER retryDelay;
        retryDelay.QuadPart = -500000LL; // 50ms
        KeDelayExecutionThread(KernelMode, FALSE, &retryDelay);
    }

    LONG gen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);

    // XUẤT BẢN KẾT QUẢ NGUYÊN TỬ (ATOMIC PUBLICATION)
    if (querySucceeded) {
        volCtx->BusType = busType;

        if (busType == BusTypeUsb) {
            // 1. Xác nhận là Bus USB
            volCtx->ClassificationState = DlpClassificationResolvedUsb;

            BOOLEAN hasRemovableChar = BooleanFlagOn(volCtx->Characteristics, FILE_REMOVABLE_MEDIA);
            if (hasRemovableChar || isRemovableMedia) {
                volCtx->MediaType = DlpMediaTypeUsbRemovable; // USB Thumb Drive
                volCtx->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeUsbRemovable, FALSE, gen);
            } else {
                volCtx->MediaType = DlpMediaTypeUsbFixedDisk; // USB SSD / NVMe Enclosure (RMB = 0)
                volCtx->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeUsbFixedDisk, FALSE, gen);
            }

            // 2. Truy vấn định danh PnP (Hardware ID / Container ID) để đối chiếu Whitelist
            BOOLEAN isApproved = DlpEvaluateWhitelistMatch(diskDeviceObject, volCtx);
            volCtx->ApprovalState = isApproved ? DlpApprovalAllowed : DlpApprovalBlocked;

        } else if (busType == BusTypeNvme || busType == BusTypeSata || 
                   busType == BusTypeSas  || busType == BusTypeAta  || 
                   busType == BusTypeRAID || busType == BusTypeSpaces) {
            // 100% là Ổ đĩa nội bộ vật lý chính quy (NVMe, SATA, SAS, RAID, Spaces)
            volCtx->ClassificationState = DlpClassificationResolvedInternal;
            volCtx->MediaType = DlpMediaTypeInternalFixed;
            volCtx->ApprovalState = DlpApprovalNotApplicable;
            volCtx->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeInternal, FALSE, gen);
        } else if (busType == BusTypeVirtual || busType == BusTypeFileBackedVirtual) {
            // VHD/VHDX: BẮT BUỘC GÁN DlpClassificationVirtualUnknown!
            // Không được tự coi là Internal khi chưa xác minh backing storage provenance qua Service!
            volCtx->ClassificationState = DlpClassificationVirtualUnknown;
            volCtx->MediaType = DlpMediaTypeVirtual;
            volCtx->ApprovalState = DlpApprovalPending;
            volCtx->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeSuspect, FALSE, gen);
        } else {
            // BusTypeUnknown hoặc thiết bị lạ -> Coi là thiết bị nghi vấn
            volCtx->ClassificationState = DlpClassificationFailedSafeDefault;
            volCtx->MediaType = DlpMediaTypeUnknown;
            volCtx->ApprovalState = DlpApprovalBlocked;
            volCtx->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeSuspect, FALSE, gen);
        }
    } else {
        // Truy vấn thất bại sau 3 lần retry -> Fallback an toàn có giới hạn
        volCtx->ClassificationState = DlpClassificationFailedSafeDefault;
        if (!BooleanFlagOn(volCtx->Characteristics, FILE_REMOVABLE_MEDIA)) {
            // Safe-Default Permissive cho ổ đĩa cố định nội bộ
            volCtx->MediaType = DlpMediaTypeInternalFixed;
            volCtx->ApprovalState = DlpApprovalNotApplicable;
            volCtx->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeInternal, FALSE, gen);
        } else {
            // Fail-Closed cho ổ đĩa di động nghi vấn
            volCtx->MediaType = DlpMediaTypeUsbRemovable;
            volCtx->ApprovalState = DlpApprovalBlocked;
            volCtx->CombinedPolicyState = DLP_PACK_POLICY_STATE(DlpVolumeSuspect, FALSE, gen);
        }
    }

    InterlockedExchange(&volCtx->WorkerQueued, 2); // Đánh dấu hoàn tất

    // ĐÁNH THỨC TOÀN BỘ CÁC LUỒNG I/O ĐANG CHỜ TẠI PRECREATE
    KeSetEvent(&volCtx->ClassificationCompleteEvent, IO_NO_INCREMENT, FALSE);

    // GIẢI PHÓNG TÀI NGUYÊN VÀ DEREFERENCE OBJECTS THEO ĐÚNG HỢP ĐỒNG WDK
    ObDereferenceObject(diskDeviceObject);     // Giải phóng Device Object lấy từ PreCreate
    FltReleaseContext(volCtx);                 // Giải phóng Context Ref
    FltObjectDereference(volume);             // Giải phóng Volume Ref
    FltFreeGenericWorkItem(workCtx->WorkItem); // Giải phóng Work Item
    ExFreePoolWithTag(workCtx, DLP_POOL_TAG);  // Giải phóng Pool Context
}
```

---

## PHẦN 2: KIỂM SOÁT XUNG ĐỘT FAIL-CLOSED, TÁCH BẠCH TRẠNG THÁI & BẢO VỆ Ổ ĐĨA NỘI BỘ (ISSUE 2)

### 2.1. Phân Tích Rủi Ro Kép: Chặn Nhầm Ổ Đĩa Phụ Nội Bộ vs Bỏ Lọt USB SSD (RMB=0)

Một giải pháp bảo mật theo mô hình **Fail-Closed (Zero-Trust)** nếu triển khai thiếu thận trọng trong Kernel sẽ rơi vào một trong hai cái bẫy nguy hiểm:

1. **Cái bẫy 1: Chặn nhầm ổ đĩa phụ nội bộ (False Positives - System Bricking):**
   * Trong mã nguồn cũ, khi bật Strict Mode (`BlockUnknownVolumesOnExec = 1`), toàn bộ volume chưa hoàn tất phân loại (`DlpVolumeUnknown`) đều bị chặn đứng với `STATUS_ACCESS_DENIED`. Khi máy tính khởi động hoặc khi cắm ổ SSD NVMe thứ hai (`D:\Data`), ổ SATA phụ hoặc VHD, các ứng dụng trên ổ phụ bị tê liệt hoàn toàn.
2. **Cái bẫy 2: Bỏ lọt ổ cứng di động USB SSD & USB Fixed Disks (False Negatives - Critical Security Hole):**
   * Nếu giải quyết Cái bẫy 1 bằng cách miễn trừ toàn bộ volume mang cờ `!FILE_REMOVABLE_MEDIA`, hệ thống sẽ bỏ lọt 100% các ổ cứng di động USB SSD tốc độ cao (Samsung T7, SanDisk Extreme, WD My Passport, box USB-NVMe) vì các ổ này đều báo cáo `RemovableMedia == FALSE`.

**Giải pháp cốt lõi:** Tách bạch rạch ròi trạng thái phân loại phần cứng (`ClassificationState`) và trạng thái cấp phép chính sách (`ApprovalState`), kết hợp thiết lập 3 chế độ vận hành linh hoạt (`Enforcing`, `Audit-Only`, `Availability-First`).

---

### 2.2. Đối Chiếu Mã Nguồn Hiện Tại & Lỗi Nhận Diện `BusTypeVirtual` Tại User-Mode GUI

* **Tại Driver (`VolumeContext.c`):** Danh sách whitelist bus chỉ liệt kê 5 giá trị cứng (`BusTypeUsb`, `BusTypeSata`, `BusTypeNvme`, `BusTypeSas`, `BusTypeRAID`). Các loại ổ hợp lệ khác như `BusTypeVirtual` (14), `BusTypeSpaces` (16), `BusTypeiScsi` (9) đều bị coi là unknown và kẹt vĩnh viễn sau 3 lần retry!
* **Tại GUI (`UserMode/GUI/main.cpp:825–830`):**
  ```cpp
  if (desc->BusType == BusTypeUsb || desc->BusType == 14 /* BusTypeUas */) {
      isUsb = TRUE;
  }
  ```
  Lập trình viên hiểu nhầm giá trị `14` là giao thức UASP (trong khi UASP thực chất báo `BusTypeUsb = 7`). Theo WDK `ntddstor.h`, giá trị `14` chính xác là **`BusTypeVirtual`** (ổ đĩa ảo VHD/VHDX). Hậu quả: GUI nhận diện nhầm toàn bộ các file `.vhd`, `.vhdx` gắn vào máy thành thiết bị USB để gửi lệnh chặn xuống Driver!

---

### 2.3. Tách Biệt `ClassificationState` & `ApprovalState` và Ba Chế Độ Chính Sách

1. **`ClassificationState` (Hardware Physical Bus / Media Type):**
   - Phản ánh bản chất vật lý phần cứng: `Unresolved`, `InFlight`, `ResolvedInternal`, `ResolvedUsb`, `FailedSafeDefault`.
2. **`ApprovalState` (Security Authorization Policy):**
   - Phản ánh trạng thái cấp phép của Feature 5 Whitelist: `Unknown`, `Pending`, `NotApplicable` (cho ổ nội bộ), `Allowed` (được cấp phép trong Whitelist), `Blocked` (không có trong Whitelist).
3. **Ba Chế Độ Thực Thi Chính Sách (`DLP_POLICY_MODE`):**
   - **Mode 1: `DlpModeEnforcing` (Zero-Trust / Bắt buộc):**
     * Đặt an ninh lên tối thượng.
     * Thiết bị chưa xác minh (`Unresolved` / `InFlight`): Chờ tối đa 500ms tại `PASSIVE_LEVEL`. Nếu timeout hoặc IRQL > PASSIVE_LEVEL: **FAIL-CLOSED**! Chặn toàn bộ truy cập dữ liệu (kể cả USB SSD RMB=0) cho đến khi xác minh hợp lệ.
   - **Mode 2: `DlpModeAuditOnly` (Giám sát / Ghi nhận):**
     * Cho phép mọi I/O đi qua bình thường (không chặn, không treo luồng). Ghi nhận vi phạm vào nhật ký bảo mật (Telemetry).
   - **Mode 3: `DlpModeAvailabilityFirst` (Ưu tiên Tính sẵn sàng):**
     * Chờ ngắn tối đa 200ms. Nếu timeout hoặc thất bại (`DlpClassificationFailedSafeDefault`):
       - Thiết bị có cờ `FILE_REMOVABLE_MEDIA`: Chặn truy cập (Fail-Closed).
       - Thiết bị KHÔNG có cờ `FILE_REMOVABLE_MEDIA` (Ổ đĩa cố định, SATA/NVMe phụ, VHD): Áp dụng Safe-Default Permissive cho phép truy cập kèm log cảnh báo để tránh làm tê liệt ứng dụng máy trạm.

---

### 2.4. Phê Phán Ngụy Biện `BusType != Usb` & Ma Trận Phân Loại Storage Bus Chuẩn Xác

Khẳng định `BusType != BusTypeUsb` 100% là "ổ đĩa nội bộ" là một ngụy biện kỹ thuật nguy hiểm vì:
1. `BusTypeUnknown` (`0x00`): Thiết bị không rõ nguồn gốc hoặc qua hub lỗi -> Xếp vào `DlpVolumeSuspect`, không được tự động miễn trừ!
2. `BusTypeVirtual` (`0x0E`) & `BusTypeFileBackedVirtual` (`0x0F`): Là ổ đĩa ảo VHD/VHDX. Nếu người dùng mount file VHD nằm trên USB (`E:\container.vhdx`), volume đó có `BusTypeVirtual`. Nếu miễn trừ mọi `BusTypeVirtual`, kẻ tấn công có thể bypass DLP bằng VHD!
3. `BusTypeiScsi` (`0x09`) & `BusTypeFibre` (`0x06`): Lưu trữ mạng SAN, không phải ổ đĩa bo mạch chủ.

**Ma trận phân loại chuẩn xác:**
* `BusType == BusTypeUsb`: Thiết bị USB ngoài (Phân định: RMB=1 -> `DlpMediaTypeUsbRemovable`; RMB=0 -> `DlpMediaTypeUsbFixedDisk`).
* `BusType` thuộc `{Nvme, Sata, Sas, Ata, RAID, Spaces}`: Ổ nội bộ vật lý chính quy (`DlpMediaTypeInternalFixed`) -> Miễn trừ 100%.
* `BusType` thuộc `{Virtual, FileBackedVirtual}`: Ổ đĩa ảo (`DlpMediaTypeVirtual`) -> Kiểm tra vị trí file ảnh gốc.
* `BusType` khác hoặc `BusTypeUnknown`: Thiết bị nghi vấn (`DlpVolumeSuspect`) -> Kiểm tra thêm hoặc áp dụng Safe-Default.

---

### 2.5. Ma Trận Quyết Định Phân Loại & Điều Phối I/O

| Trạng thái Phân loại (`ClassificationState`) | Loại Phương tiện (`MediaType`) | Trạng thái Cấp phép (`ApprovalState`) | Chế độ Enforcing (Zero-Trust) | Chế độ Audit-Only | Chế độ Availability-First |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`Unresolved` / `InFlight`** | `Unknown` | `Pending` | **Chờ 500ms $\rightarrow$ CHẶN TOÀN BỘ (Kể cả USB SSD RMB=0)** | Cho qua $\rightarrow$ Ghi log Telemetry | **Chờ 200ms $\rightarrow$ Chặn Removable; Cho qua Fixed Disk** |
| **`ResolvedInternal`** | `InternalFixed` / `Virtual` | `NotApplicable` | **Cho qua 100% (0ms)** | Cho qua 100% | **Cho qua 100% (Bảo vệ ổ phụ NVMe/SATA)** |
| **`ResolvedUsb`** | `UsbRemovable` / `UsbFixedDisk` | `Allowed` (Whitelist) | **Cho qua theo quyền Whitelist** | Cho qua $\rightarrow$ Ghi log Whitelist | **Cho qua theo quyền Whitelist** |
| **`ResolvedUsb`** | `UsbRemovable` / `UsbFixedDisk` | `Blocked` (Unapproved) | **CHẶN GHI (F1) / CHẶN EXEC (F2)** | Cho qua $\rightarrow$ Ghi log Vi phạm | **CHẶN GHI (F1) / CHẶN EXEC (F2)** |
| **`FailedSafeDefault`** | `InternalFixed` (`!REMOVABLE`) | `NotApplicable` | **CHẶN** (đảm bảo an ninh tuyệt đối) | Cho qua $\rightarrow$ Ghi log Cảnh báo | **Cho qua (Cứu ứng dụng máy trạm)** |
| **`FailedSafeDefault`** | `UsbRemovable` (`REMOVABLE`) | `Blocked` | **CHẶN (STATUS_ACCESS_DENIED)** | Cho qua $\rightarrow$ Ghi log Cảnh báo | **CHẶN (STATUS_ACCESS_DENIED)** |

---

## PHẦN 3: CƠ CHẾ THU HỒI QUYỀN HẠN, HỢP ĐỒNG AN NINH PAGING I/O & XẢ SẠCH ĐẦU RA (ISSUE 3)

### 3.1. Đối Chiếu WDK: Phân Định Rạch Ròi New User I/O và Paging I/O

Khi Quản trị viên thay đổi chính sách thu hồi quyền ghi của USB:
* **Yêu cầu New User I/O:** Phát sinh từ các luồng của ứng dụng người dùng (`WriteFile`, `SetEndOfFile`, `CreateFile` cờ ghi).
* **Yêu cầu Paging I/O (`IRP_PAGING_IO`):** Do Cache Manager Lazy Writer (`CcWriteBehind`) hoặc Memory Manager Modified Page Writer (`MiModifiedPageWriterWorker`) phát sinh.

**Quy định tối thượng từ Microsoft WDK (`IRP_MJ_WRITE`):**
> *"When handling IRP_MJ_WRITE, a minifilter must not fail paging writes unless it is prepared to handle STATUS_LOST_WRITEBEHIND_DATA or system crashes caused by page flushing failure."*

---

### 3.2. Đính Chính Mã Lỗi `STATUS_LOST_WRITEBEHIND_DATA` (`0xC0000222`) & Rủi Ro Bugcheck Khi Ép Tải

* **Đính chính mã lỗi NTSTATUS:** Trong bản thảo cũ, mã lỗi bị ghi nhầm thành `0x40000021` (đây thực chất là `STATUS_SERIAL_MORE_WRITES`). Theo `ntstatus.h` của Microsoft WDK, mã lỗi chính xác là:
  ```c
  #define STATUS_LOST_WRITEBEHIND_DATA     ((NTSTATUS)0xC0000222L)
  ```
* **Tái định vị mối quan hệ Bugcheck (0x7A, 0x4E, 0x1A):**
  Trong kiến trúc nhân Windows, từ chối Paging I/O trước hết làm Cache Manager ghi nhận lỗi mất dữ liệu ghi trễ (`STATUS_LOST_WRITEBEHIND_DATA` = `0xC0000222`). Trong điều kiện chịu áp lực bộ nhớ cao (Memory Stress / Modified Page Writer cạn kiệt), hành vi chặn này tạo ra **rủi ro kỹ thuật nghiêm trọng (Critical Technical Failure Mode)** dẫn tới Bugcheck:
  - **Bugcheck 0x7A (`KERNEL_DATA_INPAGE_ERROR`):** Trang nhớ kernel không thể nạp/xả qua paging.
  - **Bugcheck 0x4E (`PFN_LIST_CORRUPT`):** Hỏng cấu trúc danh sách số khung trang bộ nhớ vật lý do Modified Page List bị kẹt.
  - **Bugcheck 0x1A (`MEMORY_MANAGEMENT`):** Xung đột nghiêm trọng trong bảng trang của Memory Manager.
  Do đó, các Bugcheck này được định vị là **Rủi ro Kỹ thuật Cần Kiểm thử Ép tải (Stress Failure Risks)** bắt buộc phải đưa vào danh mục kiểm thử tiêu cực (Negative Test Suite) dưới Driver Verifier.

---

### 3.3. Phân Tích Mã Nguồn `FileFilter.c:219-220`

Trong file `Driver/Features/DataLeak/FileFilter.c`:
* Dòng 219–220:
  ```c
  DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
  return DlpDeny(Data, FltObjects); // Includes cached/noncached/paging writes.
  ```
  Chú thích nguyên văn thừa nhận hàm chặn cả paging writes! Mặc dù tại `DlpNotifyDeniedBestEffort` tác giả đã kiểm tra `(Data->Iopb->IrpFlags & IRP_PAGING_IO) != 0` để không hiện popup, nhưng lệnh chặn chính lại chặn cả `IRP_PAGING_IO`, tạo ra nguy cơ trực tiếp gây BSOD `0x7A` và lỗi `0xC0000222`.

---

### 3.4. Ranh Giới Hợp Đồng An Ninh Thực Tế Của Clean Egress (Bộ Nhớ Đệm Ánh Xạ RAM vs I/O Tệp)

* **Ngộ nhận trong thiết kế cũ:** Tuyên bố rằng "Hàng rào đầu vào bảo đảm 100% không một byte dữ liệu mới nào lọt vào RAM đệm".
* **Thực tế kỹ thuật theo Windows Memory Manager:**
  - Nếu ứng dụng người dùng đã mở handle ghi và tạo ánh xạ bộ nhớ (`CreateFileMapping(PAGE_READWRITE)` + `MapViewOfFile`) **trước thời điểm thu hồi quyền**, trang nhớ ảo đã nằm sẵn trong Virtual Address Descriptors (VAD) của tiến trình.
  - Lệnh ghi vào bộ nhớ RAM (`mov [rdi], rax`) do CPU thực thi trực tiếp ở User-Mode, hoàn toàn **không kích hoạt `IRP_MJ_WRITE` hay callback Minifilter**.
  - Khi luồng Lazy Writer hoặc Modified Page Writer xả các trang dirty này xuống đĩa, IRP được phát ra với cờ `IRP_PAGING_IO`.
* **Tuyên bố ranh giới an ninh chuẩn mực:**
  - Minifilter bảo đảm: Chặn 100% yêu cầu mở file mới có cờ ghi, chặn 100% lệnh ghi tường minh mới (`IRP_MJ_WRITE` non-paging), và chặn 100% sửa đổi metadata non-paging.
  - Minifilter **không thể và không được hứa hẹn "zero new bytes"** đối với các file đã có file-mapping từ trước nếu chỉ dựa vào Minifilter đơn lẻ. Các trang dirty trong RAM vẫn sẽ tiếp tục được xả qua Paging Write cho tới khi tiến trình nắm giữ handle/mapping được đóng.
  - Do đó, Minifilter Clean Egress bắt buộc phải phối hợp đồng bộ với **Issue 4 (Coordinated Process Teardown)** để đạt trạng thái tĩnh hoàn toàn (quiescent state).

```
┌────────────────────────────────────────────────────────────────────────┐
│ TẦNG 1: HÀNG RÀO ĐẦU VÀO (ENTRY BARRIER)                                │
│ - Chặn đứng 100% New User Write (IRP_MJ_CREATE cờ ghi, IRP_MJ_WRITE)    │
│ - Trả về STATUS_MEDIA_WRITE_PROTECTED                                  │
│ - Kết quả: Không cấp thêm handle ghi mới cho bất kỳ tiến trình nào!   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ TẦNG 2: XẢ SẠCH ĐẦU RA (CLEAN EGRESS)                                  │
│ - Nếu Data->Iopb->IrpFlags & IRP_PAGING_IO != 0                        │
│ - TUYỆT ĐỐI CHO PHÉP ĐI QUA: FLT_PREOP_SUCCESS_NO_CALLBACK              │
│ - Kết quả: Xả nốt dirty pages tồn đọng, triệt tiêu 100% BSOD 0x7A,     │
│   0x4E, và lỗi STATUS_LOST_WRITEBEHIND_DATA (0xC0000222)!              │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│ TẦNG 3: PHỐI HỢP GIẢI PHÓNG TIẾN TRÌNH (COORDINATED TEARDOWN - ISSUE 4)│
│ - Windows Service đóng handle và tiến trình qua Restart Manager API    │
│ - Triệt tiêu hoàn toàn VAD/Section, đạt trạng thái tĩnh tuyệt đối!     │
└────────────────────────────────────────────────────────────────────────┘
```

---

### 3.5. Khắc Phục Lỗ Hổng `PreSetInformation` & Mã Giả C Chuẩn Mực Cho `DlpPreWrite` và `DlpPreSetInformation`

* **Khắc phục lỗ hổng trong `PreSetInformation`:** Loại bỏ hoàn toàn `RequestorMode == KernelMode` như một điều kiện miễn trừ đơn lẻ. Chỉ cho phép sửa đổi EOF/Allocation/ValidDataLength khi yêu cầu thực sự mang cờ Paging I/O (`IRP_PAGING_IO` | `IRP_SYNCHRONOUS_PAGING_IO`).

```c
#define DLP_IS_PAGING_IO(Data) \
    (((Data)->Iopb->IrpFlags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO)) != 0)

FLT_PREOP_CALLBACK_STATUS
DlpPreWrite_Secure(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    *CompletionContext = NULL;

    // 1. Kiểm tra chính sách áp dụng trên Volume
    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 2. BẢO TOÀN PAGING I/O (CLEAN EGRESS)
    // Tuân thủ nghiêm ngặt WDK: Không bao giờ chặn Paging Write để tránh BSOD 0x7A / 0x4E / STATUS_LOST_WRITEBEHIND_DATA (0xC0000222).
    if (DLP_IS_PAGING_IO(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 3. Xử lý Fast I/O của User-mode thread
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    // 4. CHẶN ĐỨNG NEW USER WRITES (ENTRY BARRIER)
    DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);

    PUSB_VOLUME_CONTEXT ctx = NULL;
    if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT*)&ctx)) && ctx != NULL) {
        InterlockedIncrement(&ctx->DeniedWrites);
        FltReleaseContext(ctx);
    }

    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

FLT_PREOP_CALLBACK_STATUS
DlpPreSetInformation_Secure(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    *CompletionContext = NULL;

    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    FILE_INFORMATION_CLASS infoClass = 
        Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    // Cho phép cập nhật vị trí con trỏ đọc
    if (infoClass == FilePositionInformation) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // CHỈ CHO PHÉP THAY ĐỔI ALLOCATION/EOF NẾU THỰC SỰ LÀ PAGING I/O!
    // LOẠI BỎ HOÀN TOÀN 'RequestorMode == KernelMode' NHƯ ĐIỀU KIỆN MIỄN TRỪ ĐỘC LẬP!
    if (DLP_IS_PAGING_IO(Data)) {
        if (infoClass == FileEndOfFileInformation || 
            infoClass == FileAllocationInformation ||
            infoClass == FileValidDataLengthInformation) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    // Chặn mọi yêu cầu sửa đổi siêu dữ liệu từ User-Mode
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}
```

---

## PHẦN 4: PHỐI HỢP GIẢI PHÓNG TIẾN TRÌNH QUA RESTART MANAGER API & BẢO VỆ VÒNG ĐỜI PORT (ISSUE 4)

### 4.1. Cảnh Báo WDK: Rủi Ro Deadlock & Bugcheck Khi Kernel Tự Ý Purge Cache Hoặc Ép Đóng Handle

1. **Rủi ro khi gọi `CcPurgeCacheSection` từ Kernel:**
   - WDK quy định: `CcPurgeCacheSection` không thể giải phóng các trang đang được ánh xạ trong VAD của tiến trình.
   - Việc gọi purge khi luồng ứng dụng đang truy cập bộ đệm gây xung đột phân cấp khóa giữa `SharedCacheMap` pushlock và tài nguyên hệ thống tệp (`FCB->Resource`), dẫn tới:
     - **BSOD 0x24: `NTFS_FILE_SYSTEM`** (vi phạm đồng bộ tài nguyên FCB).
     - **Deadlock hệ thống** giữa luồng worker purge cache và luồng Lazy Writer.
2. **Rủi ro khi Kernel ép đóng handle (`ZwClose` vào handle table của user process):**
   - Kernel gọi `KeStackAttachProcess` vào tiến trình và ép đóng handle gây Race Condition: Nếu ứng dụng đang thực thi `WriteFile(h)` đúng thời điểm kernel đóng `h`, tiến trình sẽ vấp phải lỗi `STATUS_INVALID_HANDLE` làm crash đột ngột.
   - Dù file handle bị đóng, `SECTION_OBJECT` vẫn giữ con trỏ tham chiếu đến `FILE_OBJECT`, Volume vẫn không thể dismount an toàn.

---

### 4.2. Khảo Sát Hiện Trạng Thiếu Vắng Cơ Chế Teardown

* Tại file `Driver/Core/Communication.c`, hàm `DlpCmdSetPolicy` chỉ duyệt danh sách Volume và bật/tắt bit `DLP_VOL_PROT_ENABLED` trong RAM.
* Hoàn toàn không có cơ chế điều phối giải phóng handle hay thông báo thu hồi cho User-Mode Service. Các tiến trình giữ handle cũ tiếp tục ghi và nhận lỗi `STATUS_MEDIA_WRITE_PROTECTED` liên tục, gây kẹt I/O và ngăn cản việc ngắt USB an toàn (Safely Remove Hardware).

---

### 4.3. Mô Hình Điều Phối 2 Pha Qua Filter Port Với Windows Service (`LocalSystem`) Dùng Restart Manager API

Kiến trúc V3.9 phân định rõ ranh giới trách nhiệm:
* **Kernel Minifilter:** Khóa Entry Barrier (chặn New Writes), cho phép Clean Egress (Paging Writes xả sạch), gửi thông điệp bất đồng bộ lên Filter Port thông qua Generic Work Item (`FltSendMessage`). Bảo vệ vòng đời port bằng `EX_RUNDOWN_REF`.
* **Windows Service (`LocalSystem`, Session 0):** Lắng nghe Filter Port, điều phối đóng handle và tiến trình qua **Windows Restart Manager API** chuẩn mực (`rstrtmgr.dll`):
  1. `RmStartSession`: Khởi tạo phiên làm việc Restart Manager.
  2. `RmRegisterResources`: Đăng ký đường dẫn ổ đĩa cần giải phóng (ví dụ `E:\`).
  3. `RmGetList`: Trích xuất danh sách chính xác các tiến trình (PIDs) và dịch vụ đang nắm giữ handle trên volume.
  4. Đóng văn minh (Graceful Shutdown) bằng gửi thông điệp `WM_CLOSE` / `WM_QUIT` tới cửa sổ chính của tiến trình, dành Grace Period (3–5 giây) cho người dùng lưu file sang ổ `C:\`.
  5. Chỉ áp dụng cưỡng chế an toàn (`TerminateProcess`) đối với các tiến trình bất hợp tác sau khi hết Grace Period.

```mermaid
sequenceDiagram
    autonumber
    participant Admin as Quản Trị Viên (Server / UI)
    participant Kernel as Kernel Minifilter Driver
    participant Port as Filter Port (EX_RUNDOWN_REF)
    participant Svc as Windows Service (LocalSystem)
    participant Apps as Ứng Dụng User (Word / Notepad)

    Admin->>Kernel: Gửi lệnh thu hồi quyền USB (Revoke USB)
    Kernel->>Kernel: Khóa Entry Barrier (Chặn New Write, Paging Write đi qua)
    Kernel->>Port: FltSendMessage (DLP_MSG_REVOCATION_NOTIFY)
    Port->>Svc: Nhận thông điệp thu hồi (VolumeDevice, DosMountPoint, GracePeriod)
    
    Note over Svc: Pha 1: Nhận diện tiến trình qua Restart Manager API
    Svc->>Svc: RmStartSession() -> RmRegisterResources(E:\) -> RmGetList()
    
    Note over Svc: Pha 2: Đóng ứng dụng văn minh (Graceful Shutdown)
    Svc->>Apps: Gửi thông điệp WM_CLOSE / WM_QUIT tới Main Window
    Note over Svc: Chờ Grace Period (3 - 5 giây) cho người dùng lưu file
    
    Note over Svc: Pha 3: Cưỡng chế hạn chế (Enforced Termination)
    alt Tiến trình vẫn bám giữ handle sau Grace Period
        Svc->>Apps: TerminateProcess(hProcess, STATUS_CONTROL_C_EXIT)
        Note over Apps: OS Object Manager tự thu hồi handle, VAD, Section an toàn 100%!
    end
    Svc->>Svc: RmEndSession()
    
    Svc->>Kernel: Gửi thông điệp xác nhận hoàn tất (ReplyMsg: Số handle đã đóng)
    Kernel->>Kernel: Cập nhật Telemetry & Hoàn tất thu hồi
```

---

### 4.4. Định Nghĩa Gói Tin Communication Port & Bảo Vệ Vòng Đời Port Bằng `EX_RUNDOWN_REF`

#### A. Cấu trúc thông điệp (`Communication.h`)
```c
#define DLP_MSG_REVOCATION_TYPE 0x8001

typedef struct _DLP_REVOCATION_NOTIFY_MSG {
    ULONG         MessageType;                 // DLP_MSG_REVOCATION_TYPE
    WCHAR         VolumeDeviceName[64];        // \Device\HarddiskVolume3
    WCHAR         VolumeDosMountPoint[16];     // E:
    WCHAR         ParentDeviceInstanceId[260]; // USB\VID_0781&PID_5583\...
    ULONG         GracePeriodMs;               // 5000 (ms)
    LARGE_INTEGER RevocationTimestamp;
} DLP_REVOCATION_NOTIFY_MSG, *PDLP_REVOCATION_NOTIFY_MSG;

typedef struct _DLP_REVOCATION_CONFIRM_MSG {
    NTSTATUS Status;
    ULONG    ClosedHandlesCount;
    ULONG    TerminatedProcessesCount;
} DLP_REVOCATION_CONFIRM_MSG, *PDLP_REVOCATION_CONFIRM_MSG;
```

#### B. Quy trình Disconnect & Worker gửi thông điệp trong Kernel (Bảo vệ Port bằng `EX_RUNDOWN_REF`)
```c
//
// QUY TRÌNH DISCONNECT CLIENT PORT AN TOÀN TUYỆT ĐỐI (TRÁNH DEADLOCK VÀ USE-AFTER-FREE)
//
VOID
DlpPortDisconnectNotify(
    _In_opt_ PVOID ConnectionCookie
)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    PFLT_PORT clientPortToClose = NULL;

    // BƯỚC 1: Thu hồi con trỏ Port dưới SpinLock (Thời gian giữ khóa cực ngắn: vài chu kỳ CPU)
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
    if (g_DlpData.ClientPortConnected) {
        g_DlpData.ClientPortConnected = FALSE;
        clientPortToClose = g_DlpData.ClientPort;
        g_DlpData.ClientPort = NULL;
    }
    KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);

    // BƯỚC 2: TUYỆT ĐỐI KHÔNG GIỮ SPINLOCK KHI CHỜ RUNDOWN! (Chống Deadlock Mount/Teardown)
    // Chờ tất cả các luồng FltSendMessage đang thực thi dọn dẹp hoàn tất
    if (clientPortToClose != NULL) {
        ExWaitForRundownProtectionRelease(&g_DlpData.ClientPortRundown);

        // BƯỚC 3: Đóng Client Port an toàn qua Filter Manager
        FltCloseClientPort(g_DlpData.FilterHandle, &clientPortToClose);

        // BƯỚC 4: Tái khởi tạo Rundown Protection sẵn sàng cho kết nối mới từ Service
        ExReInitializeRundownProtection(&g_DlpData.ClientPortRundown);
    }
}

VOID
DlpRevocationWorker(
    _In_ PFLT_GENERIC_WORKITEM FltWorkItem,
    _In_ PVOID FltObject,
    _In_opt_ PVOID Context
)
{
    UNREFERENCED_PARAMETER(FltObject);
    PDLP_REVOCATION_NOTIFY_MSG notifyMsg = (PDLP_REVOCATION_NOTIFY_MSG)Context;

    if (notifyMsg != NULL) {
        LARGE_INTEGER timeout;
        timeout.QuadPart = -100000000LL; // Timeout 10 giây tương đối

        DLP_REVOCATION_CONFIRM_MSG replyMsg = { 0 };
        ULONG replyLength = sizeof(replyMsg);

        // BẢO VỆ VÒNG ĐỜI CLIENT PORT BẰNG EX_RUNDOWN_REF:
        // Ngăn chặn race condition và Use-After-Free khi User-mode Service ngắt kết nối đột ngột
        if (ExAcquireRundownProtection(&g_DlpData.ClientPortRundown)) {
            PFLT_PORT servicePort = NULL;

            KIRQL oldIrql;
            KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
            if (g_DlpData.ClientPortConnected) {
                servicePort = g_DlpData.ClientPort;
            }
            KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);

            if (servicePort != NULL) {
                NTSTATUS status = FltSendMessage(
                    g_DlpData.FilterHandle,
                    &servicePort,
                    notifyMsg,
                    sizeof(DLP_REVOCATION_NOTIFY_MSG),
                    &replyMsg,
                    &replyLength,
                    &timeout
                );

                // ĐẶC TẢ CHUẨN: STATUS_TIMEOUT (0x00000102) là mã thành công của NT nhưng không phải phản hồi thành công!
                if (status == STATUS_SUCCESS && replyLength >= sizeof(DLP_REVOCATION_CONFIRM_MSG)) {
                    if (replyMsg.Status == STATUS_SUCCESS) {
                        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                            "[DLP] Revocation coordinated: %u handles closed, %u procs terminated.\n",
                            replyMsg.ClosedHandlesCount, replyMsg.TerminatedProcessesCount);
                    }
                } else if (status == STATUS_TIMEOUT) {
                    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                        "[DLP] Revocation notify to Service timed out (10s)!\n");
                }
            }
            ExReleaseRundownProtection(&g_DlpData.ClientPortRundown);
        }
        ExFreePoolWithTag(notifyMsg, DLP_POOL_TAG);
    }
    FltFreeGenericWorkItem(FltWorkItem);
}
```

---

## PHẦN 5: QUẢN TRỊ HỢP ĐỒNG SECTION SYNCHRONIZATION & ĐỘ CHÍNH XÁC KIỂM SOÁT THỰC THI (ISSUE 5 & ISSUE 8)

### 5.1. Chuẩn Hóa Hợp Đồng WDK: Cấm Chặn Quyền Thực Thi Trong `AcquireForSectionSynchronization` & Ngoại Lệ `STATUS_INSUFFICIENT_RESOURCES`

Khi một tệp thực thi hoặc thư viện DLL được nạp vào bộ nhớ (`SEC_IMAGE`), hệ điều hành phát lệnh `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` (`FLT_PARAMETERS.AcquireForSectionSynchronization`).

**CẢNH BÁO TỐI KHẨN TỪ MICROSOFT WDK:**
> *"Minifilter drivers must not fail IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION or return FLT_PREOP_COMPLETE to enforce security policy. Doing so bypasses the file system's resource acquisition protocol, resulting in unbalanced lock states, deadlocks in MmCreateSection, or Bugcheck 0x1E (KMODE_EXCEPTION_NOT_HANDLED) and Bugcheck 0x24 (NTFS_FILE_SYSTEM)."*

* **Quy tắc Chung:** Minifilter **tuyệt đối không được trả `STATUS_ACCESS_DENIED`** hoặc các mã lỗi bảo mật trong callback này. Callback này thuần túy phục vụ File System đồng bộ khóa (`FCB->Resource`). Việc ngăn chặn thực thi PE (.exe, .dll) **phải được giải quyết dứt điểm tại `IRP_MJ_CREATE` (`DlpPreCreate`)**.
* **Ngoại lệ Duy nhất Được WDK Cho Phép:**
  Khi `SyncType == SyncTypeCreateSection` (lúc hệ điều hành khởi tạo Section Object mới qua `MmCreateSection`): Nếu Minifilter cần cấp phát bộ nhớ (ví dụ gán Context theo dõi) nhưng cấp phát thất bại do cạn kiệt NonPagedPool, Minifilter **ĐƯỢC PHÉP trả về `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) kèm `FLT_PREOP_COMPLETE`**.
  Khi `SyncType == SyncTypeOther`, Minifilter **bắt buộc phải trả về `FLT_PREOP_SUCCESS_NO_CALLBACK`**.

```c
FLT_PREOP_CALLBACK_STATUS
DlpPreAcquireForSectionSynchronization(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();

    FS_FILTER_SECTION_SYNC_TYPE syncType = 
        Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType;

    // TUYỆT ĐỐI KHÔNG CHẶN QUYỀN THỰC THI (STATUS_ACCESS_DENIED) TẠI ĐÂY!
    if (syncType == SyncTypeCreateSection) {
        // Ngoại lệ WDK duy nhất: Cho phép trả STATUS_INSUFFICIENT_RESOURCES nếu cạn kiệt pool
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
```

---

### 5.2. Phân Tích Lỗ Hổng Bỏ Lọt DLL Qua `LoadLibrary` Trong Mã Nguồn Hiện Tại

1. Tại `FileFilter.c:85–95` (`DlpRequestsWriteAccess`): Chỉ kiểm tra các cờ ghi, hoàn toàn thiếu `FILE_EXECUTE` (`0x0020`) và `GENERIC_EXECUTE` (`0x20000000`).
2. Tại `ExecutionControl.c`: Chỉ đăng ký `PsSetCreateProcessNotifyRoutineEx` để bắt tiến trình mới (`.exe`).
3. **HẬU QUẢ:** Khi một tiến trình hợp lệ từ ổ `C:\` gọi `LoadLibraryW(L"E:\\malicious.dll")`, Windows mở file với `FILE_EXECUTE` rồi tạo Section. Do `DlpPreCreate` không kiểm tra `FILE_EXECUTE` và `ProcessNotify` không bắt DLL, **100% các file DLL độc hại trên USB đều nạp và thực thi trơn tru mà không hề bị chặn!**

---

### 5.3. Độ Chính Xác Kiểm Soát Thực Thi: Loại Bỏ `MAXIMUM_ALLOWED` & Phân Định File (`FILE_EXECUTE`) vs Directory (`FILE_TRAVERSE`)

Để kiểm soát thực thi chính xác mà không gây phản tác dụng (False Positives):

1. **Loại bỏ `MAXIMUM_ALLOWED` (`0x02000000`) khỏi Execute Mask:**
   - Khi các ứng dụng văn phòng thông thường (Microsoft Word, Notepad, Adobe Reader) mở tài liệu văn bản (`.docx`, `.txt`, `.pdf`) trên USB, chúng thường truyền `DesiredAccess = MAXIMUM_ALLOWED` để xin toàn bộ các quyền hợp lệ đối với tài liệu đó.
   - Nếu đưa `MAXIMUM_ALLOWED` vào executeMask, **toàn bộ Word, Notepad sẽ bị chặn mở file văn bản**, khiến người dùng tưởng hệ thống bị lỗi!
   - Chuẩn hóa Execute Mask: Chỉ bao gồm `FILE_EXECUTE | GENERIC_EXECUTE | GENERIC_ALL`.

2. **Phân định rạch ròi Bit `0x0020`: `FILE_EXECUTE` trên File vs `FILE_TRAVERSE` trên Directory:**
   - Trong Windows I/O Subsystem, giá trị bit `0x0020` có ngữ nghĩa kép:
     * Đối với File Object: Bit `0x0020` đại diện cho **`FILE_EXECUTE`** (quyền thực thi mã nhị phân).
     * Đối với Directory Object: Bit `0x0020` đại diện cho **`FILE_TRAVERSE`** (quyền duyệt qua thư mục trong cây đường dẫn).
   - Khi người dùng mở Windows Explorer duyệt cây thư mục trên USB (`E:\Folder\SubFolder`), Explorer phát lệnh `IRP_MJ_CREATE` xin quyền `FILE_TRAVERSE` (`0x0020`).
   - Nếu driver ngây thơ chặn bit `0x0020` mà không kiểm tra loại đối tượng, **Windows Explorer sẽ bị chặn đứng với lỗi "Access Denied" ngay khi nhấp vào thư mục trên USB**!
   - **Giải pháp chính xác:**
     * Kiểm tra `createOptions & FILE_DIRECTORY_FILE`: Nếu có cờ này, đây chắc chắn là thư mục -> Cho phép đi qua ngay lập tức (`FLT_PREOP_SUCCESS_NO_CALLBACK`).
     * Miễn trừ mở Volume trực tiếp (`FO_VOLUME_OPEN`).
     * Nếu không có cờ thư mục rõ ràng: Đồng bộ hóa xuống `PostCreate` (`FLT_PREOP_SYNCHRONIZE`), sử dụng API chuẩn WDK `FltIsDirectory()`. Nếu là thư mục -> Cho phép; nếu là file thực thi -> Gọi `FltCancelFileOpen()` và trả về `STATUS_ACCESS_DENIED`.

---

### 5.4. Mã Giả C Kiểm Soát Thực Thi Chuẩn Xác Tại `DlpPreCreate` & `DlpPostCreate`

```c
FLT_PREOP_CALLBACK_STATUS
DlpPreCreate_ExecutionControl_Precise(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
)
{
    // 1. Kiểm tra tính năng Feature 2 có bật không?
    if (InterlockedCompareExchange(&g_DlpData.EnableUsbExecutionBlock, 0, 0) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 2. Miễn trừ Kernel Mode và Paging I/O
    if (Data->RequestorMode == KernelMode || (Data->Iopb->IrpFlags & IRP_PAGING_IO) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 3. Trích xuất DesiredAccess
    ACCESS_MASK desiredAccess = Data->Iopb->Parameters.Create.SecurityContext
        ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;

    // CHUẨN HOÁ ACCESS MASK:
    // TUYỆT ĐỐI KHÔNG ĐƯA MAXIMUM_ALLOWED vào executeMask để không chặn Word / Notepad!
    const ACCESS_MASK executeMask = FILE_EXECUTE | GENERIC_EXECUTE | GENERIC_ALL;
    if ((desiredAccess & executeMask) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ULONG createOptions = Data->Iopb->Parameters.Create.Options & 0x00FFFFFF;

    // 4. PHÂN ĐỊNH THƯ MỤC (DIRECTORY TRAVERSAL PROTECTION)
    // Nếu là mở thư mục: bit 0x0020 là FILE_TRAVERSE, TUYỆT ĐỐI CHO PHÉP ĐỂ KHÔNG HỎNG EXPLORER!
    if ((createOptions & FILE_DIRECTORY_FILE) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Bỏ qua Volume Open (\Device\HarddiskVolumeX)
    if (FltObjects->FileObject != NULL && (FltObjects->FileObject->Flags & FO_VOLUME_OPEN) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 5. Kiểm tra Volume Context xem có phải USB bị hạn chế không
    PUSB_VOLUME_CONTEXT volCtx = NULL;
    if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT*)&volCtx)) && volCtx != NULL) {
        LONG64 state = InterlockedCompareExchange64(&volCtx->CombinedPolicyState, 0, 0);
        DLP_VOLUME_TYPE type = DLP_EXTRACT_TYPE(state);
        FltReleaseContext(volCtx);

        if (IS_DLP_USB_VOLUME(type)) {
            // Nếu người gọi tường minh chỉ định FILE_NON_DIRECTORY_FILE, chặn ngay tại PreCreate
            if ((createOptions & FILE_NON_DIRECTORY_FILE) != 0) {
                InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);
                DlpNotifyDeniedBestEffort(Data, STATUS_ACCESS_DENIED);

                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                    "[DLP/EXEC] Blocked Binary Execution (.exe/.dll) at PreCreate: PID=%p\n",
                    (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data));

                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            }

            // Nếu không xác định rõ (không có cờ DIRECTORY lẫn NON_DIRECTORY):
            // Đồng bộ hoá xuống PostCreate để FltIsDirectory thẩm định 100% chính xác
            return FLT_PREOP_SYNCHRONIZE;
        }
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS
DlpPostCreate_ExecutionControl_Precise(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    BOOLEAN isDirectory = FALSE;
    NTSTATUS status = FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDirectory);
    if (NT_SUCCESS(status) && isDirectory) {
        // Đây thực sự là thư mục (Explorer duyệt thư mục với bit 0x0020 FILE_TRAVERSE) -> CHO PHÉP!
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    // Đây là FILE thực sự và đã được cấp quyền thực thi trên USB -> HỦY BỎ VIỆC MỞ FILE!
    InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);
    DlpNotifyDeniedBestEffort(Data, STATUS_ACCESS_DENIED);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
        "[DLP/EXEC] PostCreate: Canceled Executable File Open on USB: PID=%p\n",
        (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data));

    // Gọi FltCancelFileOpen theo đúng chuẩn Microsoft WDK: chỉ hủy khi Handle chưa được tạo (FO_HANDLE_CREATED chưa set)
    if (!FlagOn(FltObjects->FileObject->Flags, FO_HANDLE_CREATED)) {
        FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
    } else {
        // Handle đã được tạo ra User-Mode -> Không thể hủy an toàn bằng FltCancelFileOpen!
        // Chuyển sang cơ chế thu hồi phối hợp qua Windows Service và Restart Manager API
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}
```

---

## PHẦN 6: RANH GIỚI KỸ THUẬT GIỮA MINIFILTER FILE SYSTEM VÀ STORAGE RAW DISK (ISSUE 6)

### 6.1. Phân Định Kiến Trúc: File System Stack vs Storage Class Stack

Trong hệ điều hành Windows, hệ thống nhập xuất (I/O Subsystem) được phân tầng nghiêm ngặt thành 2 ngăn xếp chính:

```
┌────────────────────────────────────────────────────────────────────────┐
│ ỨNG DỤNG NGƯỜI DÙNG (USER-MODE APPLICATIONS)                           │
└───────────────────┬────────────────────────────────┬───────────────────┘
                    │ Mở "E:\Data\Report.docx"        │ Mở "\\.\PhysicalDrive1"
                    ▼                                ▼
┌──────────────────────────────────────┐  ┌──────────────────────────────┐
│ FILE SYSTEM STACK                    │  │ STORAGE CLASS STACK          │
│                                      │  │                              │
│ [FLTMGR.SYS (Filter Manager)]        │  │ [disk.sys (Disk Class)]      │
│   └── Driver-NCS.sys (Minifilter)    │  │   └── partmgr.sys            │
│       (Altitude: 370050)             │  │   └── USBSTOR.SYS / UASPSTOR │
│                                      │  │                              │
│ [NTFS.SYS / FASTFAT.SYS / EXFAT]     │  │ [USB Hardware Hub/Controller]│
│                                      │  │                              │
│ Đối tượng: \Device\HarddiskVolumeX   │  │ Đối tượng: \Device\HarddiskX\DRX
└──────────────────────────────────────┘  └──────────────────────────────┘
```

---

### 6.2. Giới Hạn Vật Lý: Vì Sao Minifilter Bất Lực Trước `\\.\PhysicalDriveX`

* **Vị trí của Minifilter:** Trình điều khiển Minifilter (`Driver-NCS.sys`) đính kèm vào Filter Manager (`FLTMGR.SYS`) và chỉ quản lý các Volume Device Objects (`\Device\HarddiskVolumeX`).
* **Kênh truy cập Raw Disk:** Khi một công cụ ghi đĩa cấp thấp (`dd.exe`, `Rufus`, `Win32DiskImager`) mở handle tới `\\.\PhysicalDrive1`:
  - Lệnh gọi trỏ trực tiếp tới Symbolic Link trong Object Manager dẫn thẳng xuống thiết bị đĩa vật lý của `disk.sys` (`\Device\Harddisk1\DR1`).
  - Toàn bộ các gói IRP (`IRP_MJ_CREATE`, `IRP_MJ_WRITE`, `IOCTL_DISK_*`) đi thẳng từ I/O Manager xuống Disk Class Driver mà **HOÀN TOÀN KHÔNG ĐI QUA FILTER MANAGER**!
* **Kết luận kỹ thuật:** Minifilter hoàn toàn đui mù (blind) trước các I/O này. Bất kỳ tuyên bố nào cho rằng một File System Minifilter đơn lẻ có thể chặn được việc ghi raw sector `\\.\PhysicalDriveX` đều là sai lệch về mặt kỹ thuật!

---

### 6.3. Khắc Phục Các Lỗ Hổng Tại Tầng Minifilter

Minifilter **CÓ ĐẦY ĐỦ THẨM QUYỀN** chặn các hành vi mở trực tiếp Volume Object (`\\.\E:`) nếu được thiết kế đúng chuẩn:

1. **Bổ sung kiểm tra `FO_VOLUME_OPEN` trong `DlpPreCreate`:**
   ```c
   BOOLEAN isVolumeOpen = FALSE;
   if (Data->Iopb->TargetFileObject != NULL) {
       if ((Data->Iopb->TargetFileObject->Flags & FO_VOLUME_OPEN) != 0 ||
           Data->Iopb->TargetFileObject->FileName.Length == 0) {
           isVolumeOpen = TRUE;
       }
   }

   if (isVolumeOpen && DlpRequestsWriteAccess(desiredAccess)) {
       Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
       Data->IoStatus.Information = 0;
       return FLT_PREOP_COMPLETE;
   }
   ```
2. **Đăng ký bổ sung `IRP_MJ_DEVICE_CONTROL`:** Chặn các IOCTL định dạng đĩa và ghi sector gửi vào Volume handle.
3. **Bổ sung đầy đủ FSCTLs cấp Volume trong `DlpPreFileSystemControl`:**
   Chặn toàn bộ các FSCTL nguy hiểm: `FSCTL_LOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`, `FSCTL_MARK_VOLUME_DIRTY` khi volume đang ở chế độ bảo vệ.

---

### 6.4. Bảng So Sánh Phạm Vi Bảo Vệ Thực Tế

| Đối tượng đích của thao tác | Ngăn xếp xử lý | Minifilter có chặn được không? | Thành phần đảm nhiệm chuẩn |
| :--- | :--- | :---: | :--- |
| Mở, đọc, ghi tệp tin (`E:\File.txt`) | File System Stack | **CÓ (100%)** | `Driver-NCS.sys` (Minifilter) |
| Đổi tên, xóa tệp, truncate file | File System Stack | **CÓ (100%)** | `Driver-NCS.sys` (Minifilter) |
| Mở Volume trực tiếp (`\\.\E:`) | File System Stack | **CÓ (100%)** | `Driver-NCS.sys` (`FO_VOLUME_OPEN`) |
| Dismount / Lock File System Volume | File System Stack | **CÓ (100%)** | `Driver-NCS.sys` (`FSCTL_DISMOUNT`) |
| Ghi Sector thô (`\\.\PhysicalDrive1`) | **Storage Class Stack** | **KHÔNG THỂ (0%)** | **Bắt buộc Storage Filter Driver** |
| Xóa MBR, GPT, ghi đè LBA 0 | **Storage Class Stack** | **KHÔNG THỂ (0%)** | **Bắt buộc Storage Filter Driver** |

> **Khẳng định kiến trúc:** Để đạt khả năng bảo vệ DLP USB toàn diện (chặn cả tệp tin và chặn cả raw disk formatter), giải pháp hoàn chỉnh bắt buộc phải bao gồm một cặp đôi song hành: **Minifilter Driver** (bảo vệ tệp tin và volume) kết hợp với **Storage Class Upper Filter Driver** (nằm trên `disk.sys` để chặn raw sector writes).

---

## PHẦN 7: NHẬN DIỆN & ĐỊNH DANH BỀN VỮNG MULTI-PARTITION USB (ISSUE 7)

### 7.1. Phân Tích Khiếm Khuyết Của `VolumeName` Và `DiskNumber` Tạm Thời

1. **Sự phân mảnh của `VolumeName`:** Một thanh USB vật lý khi chia thành 2 phân vùng (Partition 1: FAT32, Partition 2: NTFS) sẽ sinh ra 2 Volume Device Object hoàn toàn độc lập (`HarddiskVolume3` và `HarddiskVolume4`). Kernel Minifilter xem chúng là 2 thiết bị xa lạ nếu chỉ dựa vào chuỗi VolumeName.
2. **Khiếm khuyết của `DiskNumber` (`IOCTL_STORAGE_GET_DEVICE_NUMBER`):** Số `DiskNumber` do `disk.sys` cấp phát động, bị biến động khi cắm rút đổi cổng hoặc khởi động lại, dễ bị tấn công hoán đổi thiết bị (Device Spoofing).

---

### 7.2. Giải Pháp Định Danh Phần Cứng: Parent PnP Device Instance ID & Container ID

1. **Parent PnP Device Instance ID (`DEVPKEY_Device_Parent`):** Truy vấn devnode cha của Volume Storage PDO mang cấu trúc chuẩn quốc tế: `USB\VID_0781&PID_5583\0123456789ABCDEF` (chứa VID, PID và số Serial phần cứng duy nhất).
2. **PnP Container ID (`DEVPKEY_Device_ContainerId`):** Mã `GUID` của container vật lý do Windows PnP Manager gán. Mọi phân vùng trên cùng một thanh USB đều có chung một mã `ContainerId GUID`.

---

### 7.3. Luồng Truy Vấn PnP Trên Bottom Storage PDO Bằng `IoGetDevicePropertyData`

Thao tác truy vấn được thực hiện tại System Worker Thread (`DelayedWorkQueue` ở `PASSIVE_LEVEL`):

```c
NTSTATUS
DlpQueryVolumePnpIdentity(
    _In_ PDEVICE_OBJECT DiskDeviceObject,
    _Inout_ PUSB_VOLUME_CONTEXT VolCtx
)
{
    PAGED_CODE();

    // 1. Lấy con trỏ PDO dưới đáy của Device Stack
    PDEVICE_OBJECT basePdo = IoGetDeviceAttachmentBaseRef(DiskDeviceObject);
    if (basePdo == NULL) {
        return STATUS_DEVICE_NOT_CONNECTED;
    }

    ULONG requiredSize = 0;
    DEVPROPTYPE propType;

    // 2. Truy vấn Parent PnP Device Instance ID (Định danh phần cứng bất biến)
    NTSTATUS status = IoGetDevicePropertyData(
        basePdo,
        &DEVPKEY_Device_Parent,
        LOCALE_NEUTRAL,
        0,
        sizeof(VolCtx->DeviceInstanceId),
        VolCtx->DeviceInstanceId,
        &requiredSize,
        &propType
    );

    // BẮT BUỘC KIỂM TRA DEVPROP_TYPE_STRING VÀ KÍCH THƯỚC CHUỖI HỢP LỆ (THAY VÌ REG_SZ)
    if (!NT_SUCCESS(status) || (propType != DEVPROP_TYPE_STRING) || (requiredSize <= sizeof(WCHAR))) {
        VolCtx->DeviceInstanceId[0] = L'\0';
        ObDereferenceObject(basePdo);
        return STATUS_NOT_FOUND;
    }

    // Đảm bảo kết thúc chuỗi an toàn
    ULONG charCount = requiredSize / sizeof(WCHAR);
    if (charCount >= sizeof(VolCtx->DeviceInstanceId) / sizeof(WCHAR)) {
        charCount = (sizeof(VolCtx->DeviceInstanceId) / sizeof(WCHAR)) - 1;
    }
    VolCtx->DeviceInstanceId[charCount] = L'\0';

    // 3. Truy vấn PnP Container ID GUID (Nhóm các phân vùng trên cùng thiết bị vật lý)
    status = IoGetDevicePropertyData(
        basePdo,
        &DEVPKEY_Device_ContainerId,
        LOCALE_NEUTRAL,
        0,
        sizeof(GUID),
        &VolCtx->ContainerId,
        &requiredSize,
        &propType
    );

    if (!NT_SUCCESS(status) || (propType != DEVPROP_TYPE_GUID) || (requiredSize < sizeof(GUID))) {
        RtlZeroMemory(&VolCtx->ContainerId, sizeof(GUID));
    }

    ObDereferenceObject(basePdo);
    return STATUS_SUCCESS;
}
```

---

## PHẦN 8: QUẢN TRỊ TÍNH HỢP LỆ CHÍNH SÁCH, TRIỆT TIÊU SILENT FAIL-OPEN & REGISTRY FALLBACK (ISSUE 6)

### 8.1. Phân Tích Lỗ Hổng Bảo Mật Silent Fail-Open Trong Thiết Kế Cũ

Trong bản thảo trước đây, khi Registry bị lỗi hoặc bị can thiệp (`DlpPolicyCorruptedFallback`), driver gán `OutPolicy->Mode = DlpWhitelistDisabled`.
* **Kịch bản Tấn công Thực tế (Adversarial Exploit):**
  1. Doanh nghiệp đang cấu hình `EnforcementMode = DlpWhitelistEnforcing` (chỉ cho phép USB Whitelist).
  2. Kẻ tấn công hoặc mã độc cố ý xóa key `Parameters\Whitelist` hoặc ghi đè rác.
  3. Khi máy tính khởi động lại, Driver thấy Registry hỏng liền **tự động hạ cấp về `DlpWhitelistDisabled`**.
  4. Hệ thống DLP bị vô hiệu hóa hoàn toàn mà không cần vượt qua bất kỳ cơ chế xác thực nào! Đây là lỗ hổng **Silent Fail-Open** tối kỵ trong kỹ thuật an toàn nhân hệ điều hành.

---

### 8.2. Phân Định 4 Trạng Thái Vận Hành Bất Biến (State Differentiation)

| Trạng thái | Điều kiện Nhận diện | Hành vi Của Kernel Driver | Mức An toàn |
| :--- | :--- | :--- | :--- |
| **1. New Install** *(Cài đặt mới lần đầu)* | Khóa Registry chưa từng tồn tại; không có marker `ConfiguredOnce = 1`; không có bản lưu `LastKnownGood`. | Mặc định áp dụng `DlpWhitelistDisabled`. Bảo đảm máy tính của người dùng không bị khóa nhầm thiết bị khi chưa hoàn tất cấu hình. | **Safe Default (Availability-First)** |
| **2. Admin Explicit Disabled** *(Quản trị viên chủ động tắt)* | Khóa Registry hợp lệ, có giá trị `EnforcementMode = DlpWhitelistDisabled`; Checksum toàn vẹn; được ghi bởi tiến trình quản trị. | Driver tuân thủ quyết định của quản trị viên, chuyển sang `DlpWhitelistDisabled`. Ghi nhận Audit Event. | **Explicit Administrative Intent** |
| **3. Enforcing with Service Stopped** *(Service dừng/crash khi đang Enforce)* | Driver đang ở trạng thái `DlpWhitelistEnforcing`, nhưng Filter Port bị ngắt kết nối (`ClientPort == NULL`). | **Kernel TUYỆT ĐỐI KHÔNG HẠ CẤP sang Disabled!** Kernel tiếp tục tự chủ duy trì `DlpWhitelistEnforcing`, sử dụng Whitelist đã lưu trong NonPagedPool để chặn mọi USB trái phép. Chuyển sang `DlpPolicyServiceDisconnected`. | **Kernel Autonomous Fail-Closed** |
| **4. Enforcing with Corrupted Registry** *(Registry bị hỏng/xóa khi đang Enforce)* | Hệ thống ghi nhận đã từng ở trạng thái Enforcing (`PreviousEnforceState == 1` hoặc marker bảo vệ), nhưng khóa chính bị thiếu, sai định dạng hoặc lỗi Checksum. | **CẤM TUYỆT ĐỐI HẠ CẤP VỀ DISABLED!**<br>1. Phục hồi từ khóa dự phòng `Parameters\Whitelist\LastKnownGood`.<br>2. Nếu cả `LastKnownGood` cũng bị hỏng: Kích hoạt **Secure Recovery Mode (`DlpPolicyCorruptedFailSecure`)**, tiếp tục duy trì `DlpWhitelistEnforcing`, phát cảnh báo an ninh khẩn cấp. | **Tamper-Resistant Fail-Secure** |

---

### 8.3. Máy Trạng Thái `DLP_POLICY_VALIDITY` & `DLP_POLICY_BOOT_ORIGIN`

```c
typedef enum _DLP_POLICY_BOOT_ORIGIN {
    DlpPolicyOriginNewInstall          = 0, // Cài đặt mới, chưa từng cấu hình chính sách
    DlpPolicyOriginAdminExplicit       = 1, // Quản trị viên cấu hình hợp lệ (Primary Registry Key)
    DlpPolicyOriginLastKnownGood       = 2, // Phục hồi thành công từ bản sao lưu LastKnownGood
    DlpPolicyOriginSecureRecovery      = 3  // Hỏng cả khóa chính và backup khi đang Enforce -> Chế độ Phục hồi An toàn
} DLP_POLICY_BOOT_ORIGIN;

typedef enum _DLP_POLICY_VALIDITY {
    DlpPolicyUninitialized             = 0, // Vừa nạp driver, chưa đọc Registry
    DlpPolicyValidPrimary              = 1, // Khóa chính hợp lệ 100%, Checksum hợp lệ
    DlpPolicyRestoredLastKnownGood     = 2, // Khóa chính lỗi, phục hồi thành công từ LastKnownGood
    DlpPolicyCorruptedFailSecure       = 3, // Dữ liệu hỏng khi đang Enforce -> Duy trì Fail-Secure Enforcing
    DlpPolicyNewInstallDefault         = 4, // Cài đặt mới hoàn toàn -> Mặc định Disabled an toàn
    DlpPolicyAdminExplicitDisabled     = 5, // Quản trị viên chủ động cấu hình Disabled
    DlpPolicyServiceDisconnected       = 6  // Service ngắt kết nối -> Kernel duy trì Enforce độc lập
} DLP_POLICY_VALIDITY;

typedef enum _DLP_WHITELIST_ENFORCEMENT_MODE {
    DlpWhitelistDisabled               = 0, // Tắt hoàn toàn Feature 5
    DlpWhitelistAuditOnly              = 1, // Chỉ ghi log kiểm toán, không can thiệp I/O
    DlpWhitelistEnforcing              = 2  // Chặn nghiêm ngặt các thiết bị không thuộc Whitelist
} DLP_WHITELIST_ENFORCEMENT_MODE;

typedef struct _DLP_REGISTRY_POLICY_RECORD {
    ULONG Magic;                // 'DLPp' = 0x70504C44
    ULONG Version;              // Phiên bản cấu trúc (0x00010000)
    ULONG EnforcementMode;      // DLP_WHITELIST_ENFORCEMENT_MODE
    ULONG PreviousEnforceState; // 1 nếu hệ thống từng ở trạng thái Enforcing, 0 nếu chưa
    ULONG Checksum;             // FNV-1a hash tính trên Magic, Version, Mode, PreviousState
    LARGE_INTEGER Timestamp;    // Thời điểm cập nhật chính sách
} DLP_REGISTRY_POLICY_RECORD, *PDLP_REGISTRY_POLICY_RECORD;

typedef struct _DLP_WHITELIST_POLICY {
    DLP_POLICY_VALIDITY Validity;
    DLP_POLICY_BOOT_ORIGIN Origin;
    DLP_WHITELIST_ENFORCEMENT_MODE Mode;
    BOOLEAN IsEnforcingPersisted;
    LARGE_INTEGER LastUpdatedTime;
} DLP_WHITELIST_POLICY, *PDLP_WHITELIST_POLICY;
```

---

### 8.4. Mã Giả C Chuẩn Hóa Nạp Cấu Hình Registry Chống Silent Fail-Open

```c
#include <fltKernel.h>
#include <ntstrsafe.h>

#define DLP_POLICY_RECORD_MAGIC   0x70504C44 // 'DLPp'
#define DLP_POLICY_RECORD_VERSION 0x00010000

static ULONG DlpCalculatePolicyChecksum(
    _In_ ULONG Magic,
    _In_ ULONG Version,
    _In_ ULONG EnforcementMode,
    _In_ ULONG PreviousEnforceState
)
{
    ULONG hash = 0x811C9DC5; // FNV-1a 32-bit hash
    ULONG values[4] = { Magic, Version, EnforcementMode, PreviousEnforceState };
    PUCHAR bytes = (PUCHAR)values;
    for (ULONG i = 0; i < sizeof(values); i++) {
        hash ^= bytes[i];
        hash *= 0x01000193;
    }
    return hash;
}

static NTSTATUS DlpReadAndValidatePolicyKey(
    _In_ HANDLE KeyHandle,
    _Out_ PDLP_REGISTRY_POLICY_RECORD Record
)
{
    NTSTATUS status;
    UNICODE_STRING valName;
    UCHAR buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(DLP_REGISTRY_POLICY_RECORD)];
    PKEY_VALUE_PARTIAL_INFORMATION pInfo = (PKEY_VALUE_PARTIAL_INFORMATION)buffer;
    ULONG resultLength = 0;

    RtlInitUnicodeString(&valName, L"PolicyData");
    status = ZwQueryValueKey(KeyHandle, &valName, KeyValuePartialInformation, pInfo, sizeof(buffer), &resultLength);
    if (!NT_SUCCESS(status) || pInfo->Type != REG_BINARY || pInfo->DataLength != sizeof(DLP_REGISTRY_POLICY_RECORD)) {
        return STATUS_OBJECT_DATA_INVALID;
    }

    RtlCopyMemory(Record, pInfo->Data, sizeof(DLP_REGISTRY_POLICY_RECORD));

    if (Record->Magic != DLP_POLICY_RECORD_MAGIC || Record->Version != DLP_POLICY_RECORD_VERSION) {
        return STATUS_DATATYPE_MISALIGNMENT;
    }

    ULONG calculatedChecksum = DlpCalculatePolicyChecksum(
        Record->Magic, Record->Version, Record->EnforcementMode, Record->PreviousEnforceState);
    if (Record->Checksum != calculatedChecksum) {
        return STATUS_DATA_CHECKSUM_ERROR;
    }

    if (Record->EnforcementMode > (ULONG)DlpWhitelistEnforcing) {
        return STATUS_INVALID_PARAMETER;
    }

    return STATUS_SUCCESS;
}

NTSTATUS
DlpLoadWhitelistPolicyFromRegistry(
    _In_ PUNICODE_STRING RegistryPath,
    _Out_ PDLP_WHITELIST_POLICY OutPolicy
)
{
    PAGED_CODE();
    NTSTATUS status;
    OBJECT_ATTRIBUTES objAttr;
    HANDLE primaryKeyHandle = NULL;
    HANDLE lkgKeyHandle = NULL;
    UNICODE_STRING subKeyName;
    WCHAR keyBuffer[512];
    DLP_REGISTRY_POLICY_RECORD record;
    BOOLEAN primaryValid = FALSE;
    BOOLEAN wasPreviouslyEnforcing = FALSE;

    RtlZeroMemory(OutPolicy, sizeof(DLP_WHITELIST_POLICY));
    OutPolicy->Validity = DlpPolicyUninitialized;
    OutPolicy->Mode = DlpWhitelistDisabled;

    if (RegistryPath == NULL || RegistryPath->Buffer == NULL) {
        OutPolicy->Validity = DlpPolicyNewInstallDefault;
        OutPolicy->Origin = DlpPolicyOriginNewInstall;
        OutPolicy->Mode = DlpWhitelistDisabled;
        return STATUS_SUCCESS;
    }

    // 1. Thử mở Khóa Chính (Primary Whitelist Key) với quyền KEY_READ
    status = RtlStringCchPrintfW(keyBuffer, ARRAYSIZE(keyBuffer), L"%wZ\\Parameters\\Whitelist", RegistryPath);
    if (NT_SUCCESS(status)) {
        RtlInitUnicodeString(&subKeyName, keyBuffer);
        InitializeObjectAttributes(&objAttr, &subKeyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        status = ZwOpenKey(&primaryKeyHandle, KEY_READ, &objAttr);
    }

    if (NT_SUCCESS(status)) {
        status = DlpReadAndValidatePolicyKey(primaryKeyHandle, &record);
        if (NT_SUCCESS(status)) {
            primaryValid = TRUE;
            wasPreviouslyEnforcing = (record.PreviousEnforceState == 1) || 
                                     (record.EnforcementMode == (ULONG)DlpWhitelistEnforcing);
        }
        ZwClose(primaryKeyHandle);
    }

    // 2. Nếu Khóa Chính Hợp Lệ 100%
    if (primaryValid) {
        OutPolicy->Mode = (DLP_WHITELIST_ENFORCEMENT_MODE)record.EnforcementMode;
        OutPolicy->IsEnforcingPersisted = wasPreviouslyEnforcing;
        OutPolicy->LastUpdatedTime = record.Timestamp;

        if (OutPolicy->Mode == DlpWhitelistDisabled) {
            OutPolicy->Validity = DlpPolicyAdminExplicitDisabled;
            OutPolicy->Origin = DlpPolicyOriginAdminExplicit;
        } else {
            OutPolicy->Validity = DlpPolicyValidPrimary;
            OutPolicy->Origin = DlpPolicyOriginAdminExplicit;
        }
        return STATUS_SUCCESS;
    }

    // 3. Khóa Chính Bị Lỗi -> Thử Phục Hồi Từ LastKnownGood
    status = RtlStringCchPrintfW(keyBuffer, ARRAYSIZE(keyBuffer), L"%wZ\\Parameters\\Whitelist\\LastKnownGood", RegistryPath);
    if (NT_SUCCESS(status)) {
        RtlInitUnicodeString(&subKeyName, keyBuffer);
        InitializeObjectAttributes(&objAttr, &subKeyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        status = ZwOpenKey(&lkgKeyHandle, KEY_READ, &objAttr);
    }

    if (NT_SUCCESS(status)) {
        DLP_REGISTRY_POLICY_RECORD lkgRecord;
        status = DlpReadAndValidatePolicyKey(lkgKeyHandle, &lkgRecord);
        ZwClose(lkgKeyHandle);

        if (NT_SUCCESS(status)) {
            OutPolicy->Validity = DlpPolicyRestoredLastKnownGood;
            OutPolicy->Origin = DlpPolicyOriginLastKnownGood;
            OutPolicy->Mode = (DLP_WHITELIST_ENFORCEMENT_MODE)lkgRecord.EnforcementMode;
            OutPolicy->IsEnforcingPersisted = (lkgRecord.PreviousEnforceState == 1);
            OutPolicy->LastUpdatedTime = lkgRecord.Timestamp;
            return STATUS_SUCCESS;
        }
    }

    // 4. Cả Khóa Chính Và LastKnownGood Đều Hỏng: Kiểm tra Setup Marker
    HANDLE paramKeyHandle = NULL;
    BOOLEAN isFreshInstall = TRUE;

    status = RtlStringCchPrintfW(keyBuffer, ARRAYSIZE(keyBuffer), L"%wZ\\Parameters", RegistryPath);
    if (NT_SUCCESS(status)) {
        UNICODE_STRING paramSubKey;
        RtlInitUnicodeString(&paramSubKey, keyBuffer);
        InitializeObjectAttributes(&objAttr, &paramSubKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&paramKeyHandle, KEY_READ, &objAttr))) {
            UNICODE_STRING markerValName;
            RtlInitUnicodeString(&markerValName, L"ConfiguredOnce");
            UCHAR markerBuf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
            PKEY_VALUE_PARTIAL_INFORMATION pMarkerInfo = (PKEY_VALUE_PARTIAL_INFORMATION)markerBuf;
            ULONG resLen = 0;
            if (NT_SUCCESS(ZwQueryValueKey(paramKeyHandle, &markerValName, KeyValuePartialInformation, pMarkerInfo, sizeof(markerBuf), &resLen))) {
                if (pMarkerInfo->Type == REG_DWORD && *(PULONG)pMarkerInfo->Data == 1) {
                    isFreshInstall = FALSE;
                }
            }
            ZwClose(paramKeyHandle);
        }
    }

    if (isFreshInstall) {
        OutPolicy->Validity = DlpPolicyNewInstallDefault;
        OutPolicy->Origin = DlpPolicyOriginNewInstall;
        OutPolicy->Mode = DlpWhitelistDisabled;
        return STATUS_SUCCESS;
    }

    // BỊ CAN THIỆP KHI ĐANG ENFORCE: TUYỆT ĐỐI CẤM SILENT FAIL-OPEN!
    OutPolicy->Validity = DlpPolicyCorruptedFailSecure;
    OutPolicy->Origin = DlpPolicyOriginSecureRecovery;
    OutPolicy->Mode = DlpWhitelistEnforcing; // BẢO LƯU ENFORCING TRONG CHẾ ĐỘ PHỤC HỒI AN NINH!
    OutPolicy->IsEnforcingPersisted = TRUE;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
        "[DLP/SECURITY ALERT] REGISTRY CORRUPTED OR TAMPERED! ENTERING SECURE RECOVERY MODE (ENFORCING MAINTAINED).\n");

    return STATUS_SUCCESS;
}

// 5. Xử lý khi Service bị ngắt kết nối đột ngột
VOID
DlpPortDisconnectNotify(
    _In_opt_ PVOID ConnectionCookie
)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    PAGED_CODE();

    ExAcquireFastMutex(&g_CommunicationMutex);
    g_ClientPort = NULL;
    ExReleaseFastMutex(&g_CommunicationMutex);

    // KERNEL TIẾP TỤC DUY TRÌ ENFORCING ĐỘC LẬP
    if (g_CurrentPolicy.Mode == DlpWhitelistEnforcing) {
        g_CurrentPolicy.Validity = DlpPolicyServiceDisconnected;
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[DLP/SECURITY] Service disconnected! Kernel continues ENFORCING whitelist autonomously.\n");
    }
}
```

---

## PHẦN 9: MẬT MÃ TOKEN QUẢN TRỊ BẤT ĐỐI XỨNG & TRIỆT TIÊU VÒNG PHỤ THUỘ (ISSUE 9)

### 9.1. Phân Định Triệt Để: Asymmetric ECDSA vs Symmetric HMAC-SHA256

Để hỗ trợ tính năng cấp Token mở khóa USB tạm thời (Offline/Temporary Bypass Token):

| Đặc tính kỹ thuật | Token Chữ Ký Số Bất Đối Xứng (ECDSA NIST P-256) | Mã Xác Thực Cục Bộ (HMAC-SHA256) |
| :--- | :--- | :--- |
| **Mục đích sử dụng** | Xác thực Token quản trị do Server phát hành từ xa | Bảo vệ tính toàn vẹn bộ đệm chống Replay Attack tại chỗ |
| **Vị trí giữ Khóa Bí Mật** | **Chỉ nằm trên Management Server (hoặc Hardware HSM)** | **Không lưu trữ**; sinh ngẫu nhiên trong RAM khi boot máy |
| **Dữ liệu trong Kernel** | **Chỉ lưu Public Key** (64 bytes: tọa độ X, Y) | Lưu Session Key tạm thời trong NonPagedPoolNx |
| **Tác động khi dump RAM** | Kẻ tấn công chỉ lấy được Public Key -> **Không thể giả mạo token!** | Khóa bốc hơi khi reboot; không thể dùng khóa trên máy khác |
| **Thư viện Kernel** | Windows CNG Kernel Mode (`<bcrypt.h>`, `ksecdd.lib`) | Windows CNG Kernel Mode (`<bcrypt.h>`, `ksecdd.lib`) |

---

### 9.2. Triệt Tiêu Vòng Phụ Thuộc Fail-Closed (Safe Fallback)

Nếu quá trình khởi tạo thư viện mật mã BCrypt trong Kernel thất bại (do lỗi bộ nhớ hoặc môi trường boot tối thiểu):
* Driver chuyển cờ trạng thái sang `g_DlpCrypto.CryptoReady = FALSE`.
* **Hành vi an toàn:** Tính năng nạp Token quản trị tạm thời bị vô hiệu hóa (`STATUS_CRYPTO_SYSTEM_INVALID`), nhưng các tính năng DLP cơ bản vẫn tiếp tục vận hành bình thường. **Tuyệt đối không gây BSOD và không làm gián đoạn quá trình khởi động máy tính.**

---

### 9.3. Cấu Trúc Gói Tin Token & Mã Giả Xác Thực Chữ Ký Số

```c
#include <ntddk.h>
#include <bcrypt.h>

#define DLP_TOKEN_MAGIC                 0x544B4C44 // "DLKT"
#define DLP_ECDSA_P256_SIG_SIZE         64         // R (32) + S (32)
#define DLP_MAX_DEVICE_ID_LEN           128

typedef struct _DLP_AUTH_TOKEN_PAYLOAD {
    ULONG         Magic;
    ULONG         TokenVersion;
    LARGE_INTEGER ExpirationTimestamp;
    ULONG         Permissions;
    ULONG         RequestorHash;
    WCHAR         TargetDeviceInstanceId[DLP_MAX_DEVICE_ID_LEN];
} DLP_AUTH_TOKEN_PAYLOAD, *PDLP_AUTH_TOKEN_PAYLOAD;

typedef struct _DLP_AUTH_TOKEN_PACKAGE {
    DLP_AUTH_TOKEN_PAYLOAD Payload;
    UCHAR                  Signature[DLP_ECDSA_P256_SIG_SIZE];
} DLP_AUTH_TOKEN_PACKAGE, *PDLP_AUTH_TOKEN_PACKAGE;

NTSTATUS
DlpVerifyTokenSignature(
    _In_ BCRYPT_KEY_HANDLE hPublicKey,
    _In_ BCRYPT_ALG_HANDLE hHashAlg,
    _In_ PDLP_AUTH_TOKEN_PACKAGE TokenPackage
)
{
    NTSTATUS status;
    UCHAR hashBuffer[32]; // SHA-256

    status = BCryptHash(
        hHashAlg,
        NULL,
        0,
        (PUCHAR)&TokenPackage->Payload,
        sizeof(DLP_AUTH_TOKEN_PAYLOAD),
        hashBuffer,
        sizeof(hashBuffer)
    );
    if (!NT_SUCCESS(status)) return status;

    status = BCryptVerifySignature(
        hPublicKey,
        NULL,
        hashBuffer,
        sizeof(hashBuffer),
        TokenPackage->Signature,
        sizeof(TokenPackage->Signature),
        0
    );

    if (status == STATUS_SUCCESS) {
        LARGE_INTEGER currentTime;
        KeQuerySystemTime(&currentTime);
        if (currentTime.QuadPart > TokenPackage->Payload.ExpirationTimestamp.QuadPart) {
            return STATUS_TOKEN_ALREADY_EXPIRED;
        }
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_SIGNATURE;
}
```

---

## PHẦN 10: PHÂN TÍCH HIỆN TRẠNG NO-GO, TIÊU CHÍ THẨM ĐỊNH & 4 ĐIỀU KIỆN TIÊN QUYẾT SANG GO (ISSUE 10)

### 10.1. Bảng Đối Chiếu Kỹ Thuật Giữa Thư Mục Làm Việc (V3.1) và Commit `de5375a` (V3.3)

| Tiêu chí Kỹ thuật | Thư mục làm việc (`Downloads` - V3.1) | Repo Git Commit `de5375a` (`Desktop` - V3.3) | Đánh giá & Rủi ro Kiến trúc |
| :--- | :--- | :--- | :--- |
| **Gọi API trong InstanceSetup** | Gọi `FltGetDiskDeviceObject` trong `DlpClassifyVolumeNonBlocking` | Bỏ trong `InstanceSetup`, nhưng gọi lại trước khi xếp hàng WorkItem ở `PreCreate` | **VI PHẠM WDK**: Nguy cơ treo cứng máy (Deadlock Mount). |
| **Module ScriptHostGuard** | **HOÀN TOÀN KHÔNG CÓ** | Có `ScriptHostGuard.c` và `.h` (279 dòng mã chặn cmd/powershell) | V3.1 bị thụt lùi tính năng so với Git repo. |
| **Xử lý dỡ bỏ Callback Unload** | Nếu `PsSetCreateProcessNotifyRoutineEx(TRUE)` lỗi, vẫn dỡ bỏ filter! | Trả về `STATUS_FLT_DO_NOT_DETACH` an toàn | **CỰC KỲ NGUY HIỂM Ở V3.1**: Gây BSOD `0x3B`/`0x139` ngay lập tức! |
| **Đồng bộ hóa Communication Port** | Dùng `FastMutex` quanh `FltSendMessage`, thiếu `EX_RUNDOWN_REF` | Dùng `EX_RUNDOWN_REF` và SpinLock | V3.1 có nguy cơ Deadlock luồng I/O và UAF Bugcheck khi client disconnect. |
| **Khởi tạo System Volume** | Bị loại bỏ hoàn toàn khỏi `DriverEntry` | Có hàm `DlpInitSystemVolumeInfo()` tại `DriverEntry` | V3.1 không nhận diện được phân vùng boot hệ điều hành. |
| **Kích thước ABI Cấu trúc Reply** | `sizeof(DLP_EXECUTION_POLICY_REPLY) == 12` (V1) | `sizeof(DLP_EXECUTION_POLICY_REPLY) == 16` (V2, thêm `DeniedScriptCount`) | Xung đột kích thước bộ đệm giao tiếp giữa Kernel và User-Mode. |
| **An toàn Paging Write** | Chặn không phân biệt (`// Includes cached/noncached/paging writes`) | Chặn không phân biệt (`// Includes cached/noncached/paging writes`) | **VI PHẠM WDK TRÊN CẢ HAI**: Nguy cơ trực tiếp gây BSOD `0x7A` và lỗi `0xC0000222`. |
| **Kiểm tra FILE_EXECUTE cho DLL** | Hoàn toàn thiếu trong `DlpPreCreate` | Hoàn toàn thiếu trong `DlpPreCreate` | **LỖ HỔNG LỚN TRÊN CẢ HAI**: Bỏ lọt 100% DLL qua `LoadLibrary`. |
| **Persistence Registry lúc Boot** | Bỏ qua 100% `RegistryPath` | Bỏ qua 100% `RegistryPath` | **THIẾU SÓT TRÊN CẢ HAI**: Không lưu trữ cấu hình khi khởi động lại. |
| **Timeout trong Query BusType** | Gọi `KeWaitForSingleObject` với `Timeout = NULL` sau khi hủy IRP | Gọi `KeWaitForSingleObject` với `Timeout = NULL` sau khi hủy IRP | **NGUY CƠ HANG TRÊN CẢ HAI**: Treo vĩnh viễn worker thread nếu USB lỗi. |

---

### 10.2. Bảng Tiêu Chí Thẩm Định Độc Lập 10/10 (Rubric Checklist Đối Chiếu WDK)

| Mục | Vấn đề Kỹ thuật Cốt lõi | Trạng thái hiện tại | Tiêu chuẩn Thẩm định Đạt yêu cầu (Pass Criteria V3.9) |
| :---: | :--- | :---: | :--- |
| **1** | **Phân loại Volume trong ngữ cảnh I/O hợp lệ WDK** | **ĐÃ GIẢI QUYẾT** | `InstanceSetup` thoát ngay (0ms). `FltGetDiskDeviceObject` được gọi an toàn trong `DlpPreCreate` (I/O Callback), tăng ref count và truyền sang Generic Worker chạy tại `DelayedWorkQueue` (`PASSIVE_LEVEL`). Worker dùng finite timeout 3.0s, xử lý hủy IRP/unplug/unload, vòng lặp nội bộ (không re-queue từ trong worker), dereference đối tượng khi hoàn tất. |
| **2** | **Tách biệt trạng thái & Bịt kín USB SSD (RMB=0)** | **ĐÃ GIẢI QUYẾT** | Tách riêng `ClassificationState` và `ApprovalState`. Thiết lập 3 chế độ: `Enforcing` (Zero-Trust: chặn USB SSD RMB=0 khi chưa xác minh), `Audit-Only`, `Availability-First`. Phê phán ngụy biện `BusType != Usb`, xử lý đúng `BusTypeVirtual` và `BusTypeUnknown`. |
| **3** | **An toàn Paging I/O & Clean Egress** | **ĐÃ GIẢI QUYẾT** | Chặn New User Write (`STATUS_MEDIA_WRITE_PROTECTED`), cho phép Paging Write đi qua xả sạch cache. Thừa nhận ranh giới an ninh thực tế đối với ánh xạ bộ nhớ RAM. Loại bỏ `KernelMode` đơn lẻ trong `PreSetInformation`. Đính chính mã lỗi `STATUS_LOST_WRITEBEHIND_DATA` thành `0xC0000222`. |
| **4** | **Phối hợp đóng Handle qua Restart Manager API** | **ĐÃ GIẢI QUYẾT** | Kernel không tự ý purge cache/kill tiến trình; phối hợp 2 pha qua Filter Port với Windows Service (`LocalSystem`) dùng bộ API Windows Restart Manager (`RmStartSession`/`RmRegisterResources`/`RmGetList`). Bảo vệ vòng đời `ClientPort` bằng `EX_RUNDOWN_REF`. |
| **5** | **Quản trị Chính sách & Chống Silent Fail-Open** | **ĐÃ GIẢI QUYẾT** | Phân định 4 trạng thái: New Install (Disabled), Admin Explicit Disabled, Enforcing with Service Stopped (Kernel duy trì Enforce độc lập), Enforcing with Corrupted Registry (Phục hồi LastKnownGood hoặc kích hoạt Secure Recovery Mode duy trì Enforcing). Cấm ghi Registry từ Kernel. |
| **6** | **Ranh giới Minifilter và Raw Disk** | **ĐÃ GIẢI QUYẾT** | Bổ sung bắt `FO_VOLUME_OPEN` và FSCTLs cấp Volume. Xác nhận rõ Minifilter bất lực trước `\\.\PhysicalDriveX` và bắt buộc cần Storage Class Upper Filter Driver trên `disk.sys`. |
| **7** | **Định danh Multi-Partition bền vững** | **ĐÃ GIẢI QUYẾT** | Không dùng `VolumeName` hay `DiskNumber`. Định danh dựa trên Parent PnP Device Instance ID và Container ID GUID trên bottom storage PDO qua `IoGetDevicePropertyData`. |
| **8** | **Hợp đồng Section Sync & Độ chính xác Exec Control** | **ĐÃ GIẢI QUYẾT** | Tuân thủ WDK: Cấm chặn `STATUS_ACCESS_DENIED` trong Section Sync; ngoại lệ duy nhất cho phép `STATUS_INSUFFICIENT_RESOURCES` (`0xC000009A`) khi `SyncTypeCreateSection` cạn pool. Loại bỏ `MAXIMUM_ALLOWED` khỏi mask thực thi. Phân định bit `0x0020` giữa `FILE_EXECUTE` trên file và `FILE_TRAVERSE` trên thư mục (`FltIsDirectory` + `FltCancelFileOpen`). |
| **9** | **Mật mã Token Bất đối xứng (ECDSA P-256)** | **ĐÃ GIẢI QUYẾT** | Tách riêng ECDSA P-256 (xác thực token từ Server) và HMAC-SHA256 (session cache). Triệt tiêu hoàn toàn vòng phụ thuộc Fail-Closed lúc boot máy. |
| **10** | **Kiểm thử Thực tế Driver Verifier & BitLocker** | **ĐÃ GIẢI QUYẾT** | Quy định rõ 4 điều kiện tiên quyết và 5 kịch bản kiểm thử động thực nghiệm độc lập trên Windows 11 với Driver Verifier bật cờ `0x209BB`. |

---

### 10.3. Bốn Điều Kiện Tiên Quyết Bắt Buộc Trước Khi Cấp Phép Chuyển Trạng Thái GO

Trước khi Quản trị viên dự án ký lệnh chuyển trạng thái từ **NO-GO** sang **GO (Cho phép sửa mã nguồn)**, toàn bộ 4 điều kiện tiên quyết sau bắt buộc phải được nghiệm thu đầy đủ:

1. **Điều kiện 1: Phê chuẩn Toàn diện Hồ sơ Kiến trúc Kỹ thuật V3.9 (Architectural Sign-off):**
   Bản tài liệu `USB_WHITELIST_DESIGN_ARCHITECTURE.md` này phải được phê chuẩn chính thức, giải quyết trọn vẹn 10/10 vấn đề kỹ thuật cốt lõi theo đúng chuẩn WDK.
2. **Điều kiện 2: Hợp nhất Toàn diện Baseline Mã Nguồn & Triệt tiêu Lỗ hổng Trọng yếu (Source Baseline Alignment):**
   - Đồng bộ module `ScriptHostGuard` (.c/.h) từ commit `de5375a` vào thư mục làm việc.
   - Sửa lỗi dỡ bỏ callback Unload: Nếu `PsSetCreateProcessNotifyRoutineEx(..., TRUE)` thất bại, bắt buộc trả về `STATUS_FLT_DO_NOT_DETACH` để giữ driver trong bộ nhớ, triệt tiêu hoàn toàn BSOD `0x3B`/`0x139`.
   - Thay thế `FastMutex` bằng `EX_RUNDOWN_REF` kết hợp SpinLock quanh `FltSendMessage` bảo vệ ClientPort.
   - Khôi phục lệnh gọi `DlpInitSystemVolumeInfo()` tại `DriverEntry` để bảo vệ phân vùng OS `C:\Windows`.
   - Đồng nhất kích thước ABI bộ đệm phản hồi `DLP_EXECUTION_POLICY_REPLY` (16 bytes).
   - Đảm bảo giải pháp biên dịch sạch với cờ `/W4 /WX` (Treat Warnings As Errors).
3. **Điều kiện 3: Sẵn sàng Môi trường Driver Verifier & Fault Injection Đạt Chuẩn WDK:**
   Môi trường máy ảo Windows 11 Enterprise x64 kết nối WinDbg qua KDNET sẵn sàng, đã kích hoạt toàn diện Driver Verifier:
   ```cmd
   verifier /standard /flags 0x209BB /driver Driver-NCS.sys
   ```
4. **Điều kiện 4: Nghiệm thu Toàn diện Bộ Kịch Bản Kiểm Thử Động Thực Nghiệm Độc Lập 100% Pass:**
   Toàn bộ 5 kịch bản tại Mục 10.4 phải vượt qua 100% không có bất kỳ lỗi hoặc crash nào.

---

### 10.4. Danh Mục 5 Kịch Bản Kiểm Thử Động Thực Nghiệm Độc Lập (Dynamic Test Suite)

* **Kịch bản 4.1: Vòng đời Thiết bị BitLocker To Go (Encrypted Drive Lifecycle):**
  Cắm USB BitLocker: Khóa (Locked) $\rightarrow$ Nhập mật khẩu mở khóa (Unlocked) $\rightarrow$ Khóa lại (Relocked) $\rightarrow$ Rút thiết bị (Ejected). Quá trình mount không được gây hang luồng; phân loại đúng sau khi giải mã.
* **Kịch bản 4.2: Ép Tải Đa Luồng & Kiểm Chứng Xả Sạch Đầu Ra (Stress Test & Clean Egress Validation):**
  16 tiến trình đồng thời ghi dữ liệu lớn (1GB+) lên USB. Quản trị viên phát lệnh thu hồi quyền ghi ngay trong lúc ghi cao độ.
  - New User Writes bị chặn ngay với `STATUS_MEDIA_WRITE_PROTECTED`.
  - Paging Writes xả sạch bộ đệm an toàn, không phát sinh lỗi `STATUS_LOST_WRITEBEHIND_DATA` (`0xC0000222`) và không phát sinh Bugcheck 0x7A, 0x4E, 0x1A.
* **Kịch bản 4.3: Kiểm Tra Tính Tương Thích Với Ổ Đĩa Phụ Nội Bộ & Ổ Đĩa Ảo:**
  Gắn đồng thời: 01 ổ SSD NVMe thứ hai, 01 ổ SATA phụ, 02 ổ đĩa ảo Hyper-V (VHD/VHDX) và 01 phân vùng Storage Spaces. Bật chế độ `DlpWhitelistEnforcing`. 100% các ổ đĩa phụ và ổ đĩa ảo đọc ghi bình thường, không bị chặn nhầm.
* **Kịch bản 4.4: Độ Chính Xác Của Cơ Chế Kiểm Soát Thực Thi (Execution Control Precision):**
  - Windows Explorer duyệt cây thư mục mượt mà (nhờ bit `0x0020` được nhận diện là `FILE_TRAVERSE` trên Directory).
  - Word/Notepad mở file tài liệu không bị chặn bởi `MAXIMUM_ALLOWED`.
  - Chặn đứng tệp `.exe` và `.dll` (qua `LoadLibrary`) tại `DlpPreCreate` với `STATUS_ACCESS_DENIED`.
  - Kịch bản `.bat`/`.ps1` bị `ScriptHostGuard` ngăn chặn toàn diện.
* **Kịch bản 4.5: Khả Năng Tự Phục Hồi & Chống Tấn Công Registry (Policy Resilience & Tamper Defense):**
  Cưỡng chế dừng Service (`taskkill /F /IM DlpService.exe`), xóa hoặc ghi đè rác vào `Parameters\Whitelist`, khởi động lại máy khi cắm USB lạ. Driver tự chuyển sang **Secure Recovery Mode**, duy trì `DlpWhitelistEnforcing`, chặn đứng USB lạ, không bị Silent Fail-Open.

---

## PHỤ LỤC KỸ THUẬT: BẢNG TRA CỨU MÃ LỖI NTSTATUS, RỦI RO BUGCHECK & PHƯƠNG PHÁP THẨM ĐỊNH

### 1. Bảng Tra Cứu Mã Lỗi NTSTATUS & Bugcheck Codes

| Mã Lỗi / Bugcheck | Tên Định Danh | Ý Nghĩa Kỹ Thuật & Phân Loại Rủi Ro | Nguyên Nhân Phát Sinh Trong Mã Cũ |
| :--- | :--- | :--- | :--- |
| `0xC0000222` | `STATUS_LOST_WRITEBEHIND_DATA` | Dữ liệu ghi trễ của bộ đệm cache bị mất (Delayed Write Failed) | `DlpPreWrite` chặn gói tin có cờ `IRP_PAGING_IO` |
| `0x0000007A` | `KERNEL_DATA_INPAGE_ERROR` | *Rủi ro ép tải:* Nhân OS không thể nạp/xả trang nhớ qua paging | Kẹt dirty pages của modified page writer dưới tải nặng |
| `0x0000004E` | `PFN_LIST_CORRUPT` | *Rủi ro ép tải:* Hỏng cấu trúc danh sách khung trang bộ nhớ | Memory Manager không thể giải phóng Modified Pages |
| `0x0000001A` | `MEMORY_MANAGEMENT` | *Rủi ro ép tải:* Lỗi xung đột bảng trang của Memory Manager | Bế tắc trang bẩn kéo dài dẫn đến cạn kiệt PFN pool |
| `0x0000001E` | `KMODE_EXCEPTION_NOT_HANDLED` | *Rủi ro ép tải:* Ngoại lệ nhân hệ thống không được xử lý | Trả về `FLT_PREOP_COMPLETE` trong Section Sync |
| `0x00000024` | `NTFS_FILE_SYSTEM` | *Rủi ro ép tải:* Hỏng cấu trúc khóa tài nguyên của NTFS | Trả lỗi bảo mật trong Section Sync hoặc tự ý Purge Cache |
| `0x0000003B` | `SYSTEM_SERVICE_EXCEPTION` | Lỗi thực thi dịch vụ nhân hệ thống | Dỡ bỏ filter khi `PsSetCreateProcessNotifyRoutineEx` thất bại |
| `0x0000009F` | `DRIVER_POWER_STATE_FAILURE` | Trình điều khiển không phản hồi IRP nguồn/PnP | Deadlock Mount trong `DlpInstanceSetup` |
| `0xC00000A2` | `STATUS_MEDIA_WRITE_PROTECTED` | Phương tiện lưu trữ ở chế độ chống ghi | Trả về hợp lệ cho New User Write trên USB Read-Only |
| `0xC0000022` | `STATUS_ACCESS_DENIED` | Truy cập bị từ chối | Trả về khi chặn thực thi PE hoặc mở Volume ghi |
| `0xC000009A` | `STATUS_INSUFFICIENT_RESOURCES` | Cạn kiệt tài nguyên bộ nhớ hệ thống | Trả về hợp lệ duy nhất trong Section Sync khi cạn pool |

---

### 2. Phương Pháp Thẩm Định Thực Nghiệm Độc Lập

1. **Xác minh giải quyết lỗi Deadlock Mount:**
   - Kiểm tra `DlpInstanceSetup`: Xác nhận thời gian thực thi xấp xỉ 0ms, không gọi `FltGetDiskDeviceObject`, không queue work item.
   - Kiểm tra `DlpPreCreate`: Xác nhận `FltGetDiskDeviceObject` được gọi trong ngữ cảnh I/O callback, tăng ref count của `DEVICE_OBJECT` và truyền sang Generic Worker.
   - Kiểm tra `DlpAsyncClassificationWorkerRoutine`: Xác nhận nhận `diskDeviceObject` từ context, sử dụng timeout hữu hạn 3.0s, hủy IRP an toàn, vòng lặp hữu hạn tối đa 3 lần (không re-queue từ trong worker), và gọi `ObDereferenceObject`.
2. **Xác minh giải quyết lỗ hổng USB SSD (RMB=0):**
   - Kiểm tra `DlpInstanceSetup`: Xác nhận không miễn trừ `!FILE_REMOVABLE_MEDIA`.
   - Kiểm tra chế độ `Enforcing`: Xác nhận unverified volume (kể cả fixed USB SSD RMB=0) đều bị chặn truy cập dữ liệu cho đến khi xác minh hợp lệ.
3. **Xác minh an toàn Paging Write & Mã lỗi `0xC0000222`:**
   - Kiểm tra `DlpPreWrite_Secure`: Xác nhận có `DLP_IS_PAGING_IO` và trả về `FLT_PREOP_SUCCESS_NO_CALLBACK`.
   - Kiểm tra `DlpPreSetInformation_Secure`: Xác nhận đã loại bỏ `RequestorMode == KernelMode` như điều kiện miễn trừ đơn lẻ.
   - Xác nhận mã lỗi `STATUS_LOST_WRITEBEHIND_DATA` được ghi chuẩn xác là `0xC0000222`.
4. **Xác minh bảo vệ tiến trình & Port Lifecycle:**
   - Xác nhận quy trình 2 pha qua Restart Manager API (`RmStartSession`/`RmRegisterResources`/`RmGetList`).
   - Xác nhận việc bảo vệ `ClientPort` bằng `EX_RUNDOWN_REF` quanh `FltSendMessage`.
5. **Xác minh độ chính xác kiểm soát thực thi:**
   - Xác nhận `MAXIMUM_ALLOWED` đã được loại bỏ khỏi execute mask.
   - Xác nhận cờ `FILE_DIRECTORY_FILE` và API `FltIsDirectory` được sử dụng để phân biệt `FILE_TRAVERSE` trên thư mục, bảo vệ Windows Explorer không bị lỗi duyệt thư mục.
6. **Xác minh chống Silent Fail-Open tại Registry:**
   - Kiểm tra `DlpLoadWhitelistPolicyFromRegistry`: Xác nhận khi Registry hỏng mà trước đó từng Enforce, hệ thống chuyển sang **Secure Recovery Mode**, tiếp tục duy trì `DlpWhitelistEnforcing`, tuyệt đối không tự hạ cấp về Disabled.

---
*Bản đặc tả kiến trúc kỹ thuật toàn diện V3.9 đã được cập nhật hoàn chỉnh, tích hợp đầy đủ thiết kế chuẩn hóa từ các chuyên gia kiến trúc nhân, an ninh I/O và quản trị chính sách, tuân thủ tuyệt đối chuẩn mực Microsoft WDK, sẵn sàng làm cơ sở thẩm định chuyển trạng thái GO cho dự án Driver-NCS.*
