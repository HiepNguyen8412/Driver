# Driver-NCS: USB Data Loss Prevention (DLP) Minifilter Driver

**Driver-NCS** is a Windows Kernel-Mode File System Minifilter Driver designed to prevent unauthorized data exfiltration via removable USB storage devices. Operating at Altitude `370050` (`FSFilter Anti-Virus`), it provides strict, kernel-enforced Read-Only and Lockdown protections with near-zero latency and high system stability.

---

## 🚀 Key Features

- **Strict Read-Only Mode (Chế độ Chỉ Đọc)**:
  - Blocks all write operations (`IRP_MJ_WRITE`), modifications, overwrites (`FILE_SUPERSEDE`, `FILE_OVERWRITE`, `FILE_OVERWRITE_IF`), renames, moves, and deletions (`FILE_DELETE_ON_CLOSE`, `IRP_MJ_SET_INFORMATION` / `FileDispositionInformation`) on USB volumes with `STATUS_MEDIA_WRITE_PROTECTED` (`0xC00000A2`).
  - Read access remains fully permitted for documents, media, and executables.

- **Lockdown Mode (Khóa Mở File Hoàn Toàn)**:
  - Enforces strict file-open access denial (`STATUS_ACCESS_DENIED` - `0xC0000022`) for all files on USB drives.
  - Safe folder navigation: Directory traversal and browsing in Windows Explorer are preserved (`FILE_DIRECTORY_FILE`), preventing system hangs or explorer crashes.

- **Microsoft WDK Scenario 7 Compliant**:
  - Safe, non-blocking storage bus query with timeout and complete IRP cancellation state machine (`IRPLOCK_CANCELABLE`, `IRPLOCK_CANCEL_STARTED`, `IRPLOCK_CANCEL_COMPLETE`, `IRPLOCK_COMPLETED`).
  - Context allocated from `NonPagedPoolNx` to guarantee zero memory corruption or Use-After-Free during driver unload (`fltmc unload`).

- **Atomic 64-bit Policy State**:
  - `CombinedPolicyState` serves as the **Single Source of Truth** using 64-bit atomic CAS (`InterlockedCompareExchange64`), encapsulating `VolumeType`, `ProtectionEnabled`, and `PolicyGeneration`.

- **Comprehensive Micro-Telemetry**:
  - Built-in kernel telemetry counters (`PreCreateCalls`, `PreWriteCalls`, `DeniedWrites`, `PostCreateCalls`, `DeniedOpens`) visible via CLI without requiring DebugView.

---

## 📁 Repository Structure

```text
Driver/
├── .gitignore
├── README.md
└── Driver-NCS/
    ├── Common/               # Shared IOCTL definitions & telemetry headers
    │   └── DlpCommon.h
    ├── Driver/               # Kernel Minifilter Driver source
    │   ├── Core/             # DriverEntry, VolumeContext, Communication
    │   └── Features/         # FileFilter (PreCreate, PostCreate, PreWrite)
    ├── UserMode/             # User-mode applications
    │   ├── CLI/              # DlpCli - Command-line controller & test utility
    │   └── GUI/              # DlpGui - Win32 graphical dashboard
    ├── x64/Release/          # Pre-built, signed release package
    │   └── DlpMinifilter/
    ├── Backups/              # Versioned milestone snapshots (V2.9, V2.9.1)
    └── DlpUsbProtection.sln   # Visual Studio 2022 Solution
```

---

## 🛠️ Building the Solution

### Prerequisites
- Visual Studio 2022 (Community / Professional) with Desktop development with C++
- Windows Driver Kit (WDK) 10.0.26100.0 or compatible

### Command-Line Build
```cmd
MSBuild.exe DlpUsbProtection.sln /p:Configuration=Release /p:Platform=x64 /t:Rebuild
```

---

## 🧪 Testing & Verification

1. Install the driver on a test-signed machine or Virtual Machine:
   ```cmd
   InstallDriver.bat
   ```
2. Check volume and protection status:
   ```cmd
   DlpCli.exe status E:
   ```
3. Set protection policy:
   ```cmd
   DlpCli.exe lockdown     # Mode 1: Khóa mở file hoàn toàn
   DlpCli.exe readonly     # Mode 2: Chế độ chỉ đọc
   DlpCli.exe off          # Mode 3: Tắt bảo vệ
   ```
