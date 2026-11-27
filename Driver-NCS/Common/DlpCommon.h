#pragma once

#ifndef _DLP_COMMON_H_
#define _DLP_COMMON_H_

//
// Tên Communication Port để giao tiếp Kernel-User
//
#define DLP_PORT_NAME L"\\DlpFilterPort"

//
// Altitude của Minifilter trong nhóm Content Screener / Activity Monitor
//
#define DLP_MINIFILTER_ALTITUDE L"370050"

//
// Giới hạn thất bại Rollback trước khi tự động khóa toàn bộ Volume thành
// READ-ONLY
//
#define DLP_MAX_ROLLBACK_FAILURES 2

//
// Định nghĩa các loại thông điệp từ Driver gửi lên User-Mode
//
typedef enum _DLP_NOTIFICATION_TYPE {
  DlpNotifyFileBlocked = 1, // Phát hiện và chặn tạo/ghi file mới thành công
  DlpNotifyRollbackFailed,  // Legacy V2.x unused (kept for enum ordinal ABI)
  DlpNotifyVolumeLockedReadOnly, // Legacy V2.x unused (kept for enum ordinal ABI)
  DlpNotifyAvActionAllowed, // Legacy V2.x unused (kept for enum ordinal ABI)
  DlpNotifyExecBlocked // Feature 2: Chặn thực thi tiến trình có image trên USB
} DLP_NOTIFICATION_TYPE;

//
// Cấu trúc gói tin thông báo từ Kernel gửi ra User-Mode
//
typedef struct _DLP_NOTIFICATION_MSG {
  DLP_NOTIFICATION_TYPE Type;
  ULONG ProcessId;
  WCHAR ProcessImageName[260];
  WCHAR TargetFilePath[512];
  LARGE_INTEGER Timestamp;
  NTSTATUS FinalStatus;
} DLP_NOTIFICATION_MSG, *PDLP_NOTIFICATION_MSG;

//
// Định nghĩa các lệnh từ User-Mode gửi xuống Driver
//
typedef enum _DLP_COMMAND_TYPE {
  DlpCmdSetPolicy = 3, // Cập nhật cấu hình bảo vệ (Bật/Tắt, Chế độ mở file)
  DlpCmdRegisterUsbVolume = 4, // Đăng ký Volume USB từ UserMode xuống Kernel
  DlpCmdQueryVolumeStatus =
      5, // Truy vấn trạng thái chi tiết của Volume trong Kernel
  DlpCmdSetExecutionPolicy =
      6, // Feature 2: Bật/Tắt chính sách chặn thực thi USB
  DlpCmdQueryExecutionPolicy =
      7, // Feature 2: Truy vấn trạng thái chính sách chặn thực thi USB
  DlpCmdQueryGlobalPolicy = 8, // Feature 1: chỉ đọc trạng thái Kernel
  DlpCmdF5Query = 9,
  DlpCmdF5Approve = 10,
  DlpCmdF5Revoke = 11,
  DlpCmdF5SetMode = 12,
  DlpCmdF5InspectVolume = 13,
  // Explicit admin retry for a volume whose asynchronous identification failed.
  // This command never approves a device or changes the F5 mode.
  DlpCmdF5RetryVolume = 14
} DLP_COMMAND_TYPE;

// F5 dùng giao thức riêng, không thay đổi kích thước ABI V3.3.
#define DLP_F5_PROTOCOL_VERSION 1
#define DLP_F5_MAX_APPROVALS 16
#define DLP_F5_ID_CHARS 128

typedef enum _DLP_F5_MODE {
  DlpF5Disabled = 0,
  DlpF5Audit = 1,
  DlpF5Enforce = 2
} DLP_F5_MODE;

typedef enum _DLP_F5_ORIGIN {
  DlpF5OriginUnknown = 0,
  DlpF5OriginOutOfScope = 1,
  DlpF5OriginVerifiedInternal = 2,
  DlpF5OriginUsb = 3
} DLP_F5_ORIGIN;

//
// Phân quyền chi tiết cho thiết bị USB trong Feature 5 Whitelist:
//
typedef enum _DLP_F5_PERM {
  DlpF5PermReadOnly  = 0, // Mặc định: Chỉ đọc. F1 chặn ghi, F2 chặn thực thi
  DlpF5PermReadWrite = 1, // Làm việc văn phòng: Được đọc & ghi. Miễn trừ F1, NHƯNG VẪN CHẶN F2 (chống mã độc)
  DlpF5PermFull      = 2  // Quản trị viên IT: Toàn quyền. Miễn trừ cả F1 và F2
} DLP_F5_PERM;

typedef struct _DLP_F5_COMMAND {
  DLP_COMMAND_TYPE Command;
  ULONG Version;
  ULONG ExpectedGeneration; // 0 = không kiểm tra; nonzero = optimistic CAS
  ULONG Mode;
  WCHAR Identity[DLP_F5_ID_CHARS];
  WCHAR VolumeDeviceName[64];
} DLP_F5_COMMAND;

typedef struct _DLP_F5_REPLY {
  NTSTATUS Status;
  ULONG Version;
  ULONG Mode;
  ULONG Generation;
  ULONG ApprovalCount;
  ULONG Origin;
  ULONG IdentityState; // 0=unknown, 1=in-flight, 2=valid, 3=unavailable
  BOOLEAN Approved;
  UCHAR Permission;    // DLP_F5_PERM (0=ReadOnly, 1=ReadWrite, 2=Full)
  UCHAR Reserved[2];
  LONG AuditDecisions; // callback counts, not a durable audit trail
  LONG DeniedDecisions;
  WCHAR Identity[DLP_F5_ID_CHARS];
} DLP_F5_REPLY;

//
// Thông tin trạng thái và bộ đếm vi mô của Volume trong Kernel
//
typedef struct _DLP_VOLUME_STATUS_INFO {
  WCHAR VolumeDeviceName[64];
  ULONG BusType;             // STORAGE_BUS_TYPE (BusTypeUsb = 7, etc.)
  ULONG KernelVolumeType;    // DLP_VOLUME_TYPE (0=Unknown, 1=Internal, 2=Usb)
  BOOLEAN ProtectionEnabled; // TRUE = ON, FALSE = OFF
  LONG PolicyGeneration;     // Thế hệ chính sách hiện hành
  LONG PreCreateCalls;       // Số lần DlpPreCreate đã gọi
  LONG PreWriteCalls;        // Số lần DlpPreWrite đã gọi
  LONG DeniedWrites;         // Số lần thao tác ghi bị chặn (Write Protected)
  LONG PostCreateCalls;      // Legacy V2.x unused (luôn 0; giữ cho ABI)
  LONG DeniedOpens;          // Legacy V2.x unused (luôn 0; giữ cho ABI)
  LONG DeniedReads;          // Số lần đọc dữ liệu bị chặn trong PreRead (F5)
} DLP_VOLUME_STATUS_INFO, *PDLP_VOLUME_STATUS_INFO;

//
// Cấu trúc lệnh từ User-Mode gửi xuống Kernel
//
typedef struct _DLP_COMMAND_MSG {
  DLP_COMMAND_TYPE Command;
  ULONG TargetPid;           // Legacy unused (giữ nguyên layout ABI V3.3)
  BOOLEAN EnableDlpBlocking; // Bật/Tắt tính năng (Feature 1 hoặc Feature 2 tùy
                             // theo Command)
  BOOLEAN
      BlockFileOpen; // Feature 1: Luôn FALSE (Total Lockdown đã bỏ); Feature 2
                     // (DlpCmdSetExecutionPolicy): Strict Mode (chặn Unknown)
  WCHAR VolumeDeviceName[64]; // Tên Volume vật lý (vd: \Device\HarddiskVolume3)
} DLP_COMMAND_MSG, *PDLP_COMMAND_MSG;

//
// Cấu trúc phản hồi từ Driver về User-Mode
//
typedef struct _DLP_COMMAND_REPLY {
  NTSTATUS Status;
  ULONG ActiveUsbVolumesCount;
  BOOLEAN IsCurrentVolumeLocked; // Lệnh 8 sử dụng trường này để trả trạng thái
                                 // bật/tắt Read-Only toàn cục
  DLP_VOLUME_STATUS_INFO
      VolumeStatus; // Trả về thông tin chi tiết khi gọi DlpCmdQueryVolumeStatus
} DLP_COMMAND_REPLY, *PDLP_COMMAND_REPLY;

//
// Cấu trúc phản hồi chính sách thực thi cho Feature 2 (Unified Execution
// Protection)
//
//
// Cấu trúc phản hồi chính sách thực thi cho Feature 2 (Unified Execution Protection)
// Hỗ trợ tương thích ngược nhị phân hai phiên bản:
// - V1 (V3.1 Legacy): 12 bytes
// - V2 (V3.3 Unified): 16 bytes
//
#define DLP_EXECUTION_POLICY_REPLY_V1_SIZE   12
#define DLP_EXECUTION_POLICY_REPLY_V2_SIZE   16

typedef struct _DLP_EXECUTION_POLICY_REPLY_V1 {
    NTSTATUS Status;
    BOOLEAN Enabled;
    UCHAR Reserved[3];       // Reserved[0]: StrictModeActive (0/1), Reserved[1]: SystemVolumeVerified (0/1)
    LONG DeniedProcessCount; // Số lượt chặn PE Process (.exe, .com)
} DLP_EXECUTION_POLICY_REPLY_V1, *PDLP_EXECUTION_POLICY_REPLY_V1;

typedef struct _DLP_EXECUTION_POLICY_REPLY {
    NTSTATUS Status;
    BOOLEAN Enabled;
    UCHAR Reserved[3];       // Reserved[0]: StrictModeActive (0/1), Reserved[1]: SystemVolumeVerified (0/1), Reserved[2]: ScriptGuardActive (0/1)
    LONG DeniedProcessCount; // Số lượt chặn PE Process (.exe, .com)
    LONG DeniedScriptCount;  // V3.3: Số lượt chặn Script Host (.bat, .cmd, .ps1, .vbs...)
} DLP_EXECUTION_POLICY_REPLY, *PDLP_EXECUTION_POLICY_REPLY;

#ifndef FIELD_OFFSET
#define FIELD_OFFSET(type, field) ((LONG)(LONG_PTR) & (((type *)0)->field))
#endif

#ifndef C_ASSERT
#define C_ASSERT(e) typedef char __C_ASSERT__[(e) ? 1 : -1]
#endif

//
// Khóa chặt layout nhị phân (ABI) ngay tại thời điểm biên dịch
// Đảm bảo tuyệt đối không bị lệch trường hoặc sai căn lề giữa Kernel và User-mode
//
C_ASSERT(sizeof(DLP_NOTIFICATION_TYPE) == 4);
C_ASSERT(sizeof(DLP_COMMAND_TYPE) == 4);
C_ASSERT(sizeof(DLP_NOTIFICATION_MSG) == 1568);
C_ASSERT(FIELD_OFFSET(DLP_NOTIFICATION_MSG, Timestamp) == 1552);
C_ASSERT(FIELD_OFFSET(DLP_NOTIFICATION_MSG, FinalStatus) == 1560);
C_ASSERT(sizeof(DLP_COMMAND_MSG) == 140);
C_ASSERT(FIELD_OFFSET(DLP_COMMAND_MSG, VolumeDeviceName) == 10);
C_ASSERT(sizeof(DLP_COMMAND_REPLY) == 180);
C_ASSERT(FIELD_OFFSET(DLP_COMMAND_REPLY, VolumeStatus) == 12);
C_ASSERT(sizeof(DLP_VOLUME_STATUS_INFO) == 168);
C_ASSERT(sizeof(((PDLP_VOLUME_STATUS_INFO)0)->ProtectionEnabled) == 1);
C_ASSERT(FIELD_OFFSET(DLP_VOLUME_STATUS_INFO, ProtectionEnabled) == 136);
C_ASSERT(FIELD_OFFSET(DLP_VOLUME_STATUS_INFO, PolicyGeneration) == 140);
C_ASSERT(FIELD_OFFSET(DLP_VOLUME_STATUS_INFO, DeniedOpens) == 160);
C_ASSERT(FIELD_OFFSET(DLP_VOLUME_STATUS_INFO, DeniedReads) == 164);
C_ASSERT(sizeof(DLP_EXECUTION_POLICY_REPLY_V1) == DLP_EXECUTION_POLICY_REPLY_V1_SIZE);
C_ASSERT(sizeof(DLP_EXECUTION_POLICY_REPLY_V1) == 12);
C_ASSERT(sizeof(DLP_EXECUTION_POLICY_REPLY) == DLP_EXECUTION_POLICY_REPLY_V2_SIZE);
C_ASSERT(sizeof(DLP_EXECUTION_POLICY_REPLY) == 16);
C_ASSERT(FIELD_OFFSET(DLP_EXECUTION_POLICY_REPLY, DeniedProcessCount) == 8);
C_ASSERT(FIELD_OFFSET(DLP_EXECUTION_POLICY_REPLY, DeniedScriptCount) == 12);
C_ASSERT(sizeof(DLP_F5_COMMAND) == 400);
C_ASSERT(sizeof(DLP_F5_REPLY) == 296);
C_ASSERT(FIELD_OFFSET(DLP_F5_COMMAND, Identity) == 16);
C_ASSERT(FIELD_OFFSET(DLP_F5_COMMAND, VolumeDeviceName) == 272);
C_ASSERT(FIELD_OFFSET(DLP_F5_REPLY, Identity) == 40);

#endif // _DLP_COMMON_H_
