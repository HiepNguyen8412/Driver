# Sơ đồ Kiến trúc Nhận diện & Thực thi Feature 5 (USB Whitelist)

Tài liệu trực quan gồm 2 phần:
- **Phần A:** Cấu trúc nhận diện & thực thi **hiện tại** trên mã nguồn (và vị trí phát sinh lỗi PnP ID trên VM).
- **Phần B:** Cấu trúc **mới đề xuất (chỉ riêng F5)** để sửa dứt điểm lỗi PnP ID trên VM & máy thật.

---

## PHẦN A — CẤU TRÚC HIỆN TẠI TRÊN MÃ NGUỒN

### A1. Khởi tạo Driver & Gắn lớp Volume (`DriverEntry` + `DlpInstanceSetup`)

```mermaid
flowchart TD
    START["DriverEntry (DlpDriver.c)"] --> INIT["DlpF5Initialize & DlpClassificationQueueInitialize"]
    INIT --> REG_F["FltRegisterFilter (Altitude 370050)"]
    REG_F --> SYS["DlpInitSystemVolumeInfo - Tim SystemRoot (o C)"]
    SYS --> LOAD["DlpF5LoadPersistentPolicy - Doc Registry SlotA / SlotB"]
    LOAD --> VALID{"Du lieu hop le & SystemVolumeVerified?"}
    VALID -->|"Khong hoac hong"| OFF["Ha F5Mode = Disabled"]
    VALID -->|"Hop le"| KEEP["Giu F5Mode va 16 slot F5Approvals trong RAM"]
    OFF --> FSTART["FltStartFiltering"]
    KEEP --> FSTART

    MOUNT["Windows mount Volume moi"] --> SETUP["DlpInstanceSetup (VolumeContext.c)"]
    SETUP --> CHK{"Khop SystemRoot, CD-ROM hoac Network?"}
    CHK -->|"Co"| OOS["F5Origin = OutOfScope (1) - Khong chan"]
    CHK -->|"Khong"| UNK["F5Origin = Unknown (0), F5IdentityState = 0"]
    UNK --> WAIT["Cho thu dong lan IRP_MJ_CREATE dau tien"]
```

---

### A2. Luồng Nhận diện USB & Nguyên nhân Lỗi PnP ID trên VMware

```mermaid
sequenceDiagram
    actor User as Nguoi dung / OS
    participant GUI as DlpGui (UserMode)
    participant Pre as Kernel DlpPreCreate
    participant Wk as Async Worker (4 active / 16 queue)
    participant F5 as DlpF5ClassifyInWorker

    User->>GUI: Cam USB (Windows gui WM_DEVICECHANGE)
    GUI->>GUI: RefreshUsbDevices() quet A..Z
    GUI->>Pre: F5ProbeRootWorker mo thu o USB (CreateFileW)
    Note over GUI,Pre: Timer IDT_DLP_F5_POLL poll moi 1s (toi da 16 lan)

    Pre->>Wk: DlpQueueClassificationWorkerIfUnknown() (State 0 -> 1)
    Pre->>Pre: Goi ngay DlpF5ShouldDeny() khi Worker CHUA XONG!
    alt F5Mode == Enforce
        Pre-->>GUI: Tra STATUS_ACCESS_DENIED (0xC0000022) - Chan nham luc moi cam!
    end

    Wk->>Wk: DlpQueryStorageBusType() -> IOCTL_STORAGE_QUERY_PROPERTY
    Wk->>F5: Goi DlpF5ClassifyInWorker(DiskDeviceObject, BusType)

    alt BusType la SATA / NVMe / ATA / SAS
        F5-->>Wk: F5Origin = VerifiedInternal (2), State = 3
    else BusType == USB (7) hoac Stack la USBSTOR/UASP
        F5->>F5: F5Origin = Usb (3)
        F5->>F5: pdo = IoGetDeviceAttachmentBaseRef(DiskDeviceObject)
        Note over F5: Tren Win11/VM, pdo la volmgr Volume PDO!
        F5->>F5: Query DEVPKEY_Device_InstanceId -> STORAGE_VOLUME (Bi loai!)
        F5->>F5: Fallback DEVPKEY_Device_Parent -> ROOT_VOLMGR_0000 (Bi loai!)
        F5-->>Wk: Log "PnP identity unavailable" -> Reset State = 0
        Note over Wk,F5: Sau 3 lan thu that bai -> State = 3 (Unavailable vinh vien)
    end
```

---

### A3. Máy Trạng thái Định danh (`F5Origin` & `F5IdentityState`)

```mermaid
stateDiagram-v2
    state "State 0: Unknown (Chua xep hang)" as S0
    state "State 1: In-Flight (Worker dang chay)" as S1
    state "State 2: Valid (Co PnP ID hop le)" as S2
    state "State 3: Unavailable / Internal" as S3

    [*] --> S0: DlpInstanceSetup (Volume thuong)
    [*] --> S3: DlpInstanceSetup (SystemRoot / CDROM / Net)

    S0 --> S1: DlpPreCreate goi DlpQueueClassificationWorkerIfUnknown
    S1 --> S2: Lay duoc ID bat dau bang USB hoac SCSI (<= 127 ky tu)
    S1 --> S3: BusType la SATA/NVMe/ATA/SAS (VerifiedInternal)
    S1 --> S0: Lay PnP ID that bai & Retries < 3
    S1 --> S3: Lay PnP ID that bai >= 3 lan (Terminal failure)
    S3 --> S0: Admin gui lenh DlpCmdF5RetryVolume (reset retries = 0)
```

---

### A4. Đường đi Thực thi I/O Hiện tại (`FileFilter.c`: F5 -> F2 -> F1)

```mermaid
flowchart TD
    IO["I/O Request vao Minifilter"] --> CB{"Thuoc 6 PreOp Callbacks?"}
    CB -->|"PreFSCTL + FSCTL_MANAGE_BYPASS_IO"| VETO{"DlpF5ShouldVetoBypass?"}
    VETO -->|"Chua xac minh Internal/OutOfScope"| DO_VETO["FltVetoBypassIo - Chan BypassIO ke ca F5 TAT"]

    CB -->|"PreCreate / Read / Write / SetInfo / Meta / FSCTL"| F5CHK{"DlpF5ShouldDeny()"}
    F5CHK -->|"F5 Disabled hoac Audit"| F2CHK
    F5CHK -->|"Paging READ/WRITE, OutOfScope, VerifiedInternal"| F2CHK
    F5CHK -->|"Enforce & Approved (State==2 trong Whitelist)"| F2CHK["Chuyen tiep xuong F2 & F1"]
    F5CHK -->|"Enforce & Chua duyet hoac State != 2"| DENY{"Fast I/O hay IRP?"}
    DENY -->|"Fast I/O"| FAST["Tra FLT_PREOP_DISALLOW_FASTIO"]
    DENY -->|"Standard IRP"| BLK["Tra STATUS_ACCESS_DENIED (0xC0000022)"]

    F2CHK -->|"PreCreate"| F2["Feature 2: DlpScriptHostGuardPreCreate"]
    F2 --> F1["Feature 1: DlpPolicyApplies (Read-Only 0xC00000A2)"]
    F1 --> FS["Xuong File System (NTFS / FAT32 / exFAT)"]
```

---

## PHẦN B — KIẾN TRÚC ĐỀ XUẤT MỚI (CHỈ TẬP TRUNG F5)

### B1. Pipeline Định danh 4 Tầng & PnP Cắm nóng Chủ động

```mermaid
flowchart TD
    PLUG["Cam USB moi (VMware / May that)"] --> PNP["IoRegisterPlugPlayNotification (GUID_DEVINTERFACE_VOLUME)"]
    PLUG --> SETUP["DlpInstanceSetup (0ms)"]

    PNP -->|"WorkItem @ PASSIVE_LEVEL"| T0["Tang 0: IOCTL_STORAGE_QUERY_PROPERTY (512B) - Lay BusType, Vendor, Product, Serial"]
    T0 -->|"BusType != USB"| INT["Verify Internal / OutOfScope (Khong chan)"]
    T0 -->|"BusType == USB (7)"| T1["Tang 1: DiskNumber -> ZwOpenFile PhysicalDriveN -> Physical Disk PDO"]

    T1 -->|"DEVPKEY Parent / InstanceId (Xu ly Composite MI_xx)"| OK["IdentityState = 2 (Valid) + FriendlyName + Serial"]
    T1 -->|"Thieu Disk PDO"| T2["Tang 2: Parse chuoi USBSTOR/SCSI ben trong Volume PDO STORAGE_VOLUME"]
    T2 -->|Thanh cong| OK
    T2 -->|"VMware khong co DEVPKEY"| T3["Tang 3: Canonical STORUSB + Hardware Serial (hoac DiskGUID neu HasHwSerial=FALSE)"]
    T3 --> OK

    OK --> CACHE["Cap nhat PnP Volume Identity Cache & USB_VOLUME_CONTEXT"]
    CACHE -->|"DlpNotifyVolumeArrived (FltSendMessage)"| UI["DlpGui / DlpCli tu cap nhat tuc thi (Bo probe mo o E)"]
    SETUP -.->|"Tra cuu PnP Cache 0ms ngay luc mount"| CACHE
```

---

## Bảng đối chiếu tệp nguồn liên quan (Hiện tại)

| Thành phần | Tệp nguồn | Vai trò hiện tại |
| :--- | :--- | :--- |
| **Giao thức IPC F5** | `Common/DlpCommon.h` | `DLP_F5_COMMAND` (400B), `DLP_F5_REPLY` (296B), `DLP_F5_ID_CHARS = 128`, tối đa 16 USB. |
| **Biến toàn cục & Context** | `Driver/Core/DlpDriver.h` | `F5Origin`, `F5IdentityState`, `F5Identity[128]` và `F5Approvals[16][128]`. |
| **Khởi tạo & Worker Queue** | `Driver/Core/DlpDriver.c` / `VolumeContext.c` | Dispatcher 4 active / 16 waiting; `DlpQueryStorageBusType` qua Scenario 7 IRP. |
| **Logic Whitelist & Registry** | `Driver/Features/UsbAllowlist/UsbAllowlist.c` | Chuẩn hóa ID (`USB`/`SCSI`), so khớp SpinLock, lưu A/B `SlotA`/`SlotB` + checksum FNV-1a. |
| **Thực thi Chặn I/O** | `Driver/Features/DataLeak/FileFilter.c` | `DlpF5ShouldDeny()` ở 6 callback và veto `FSCTL_MANAGE_BYPASS_IO`. |
| **Điều phối IPC** | `Driver/Core/Communication.c` | Định tuyến lệnh `9..14` tới `DlpF5HandleCommand()`. |
| **User-Mode GUI & CLI** | `UserMode/GUI/main.cpp` / `UserMode/CLI/main.cpp` | `F5ProbeRootWorker` mở `"E:\"` + poll 16s; CLI `DlpCli.exe f5 ...`. |
