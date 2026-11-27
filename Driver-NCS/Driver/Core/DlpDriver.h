#pragma once

#ifndef _DLP_DRIVER_H_
#define _DLP_DRIVER_H_

// clang-format off
#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include <ntddk.h>
#include <ntddstor.h>
#include <ntstrsafe.h>
#include <ntifs.h>
#include "DlpCommon.h"
// clang-format on

//
// Pool Tag cho phân bổ bộ nhớ của Driver: 'pldD' -> DLP
//
#define DLP_POOL_TAG 'pldD'

//
// Cờ bỏ qua kiểm tra sharing violation trong FltCreateFileEx2
//
#ifndef IO_IGNORE_SHARE_ACCESS_CHECK
#define IO_IGNORE_SHARE_ACCESS_CHECK 0x0800
#endif

//
// Định nghĩa loại Volume trong Minifilter
//
typedef enum _DLP_VOLUME_TYPE {
  DlpVolumeUnknown = 0,
  DlpVolumeInternal = 1,
  DlpVolumeUsb = 2
} DLP_VOLUME_TYPE;

//
// Cờ trạng thái kết hợp (Combined State) để đảm bảo Snapshot nguyên tử tuyệt
// đối trong khuôn khổ snapshot F1 (không phải bảo đảm không có mọi race I/O)
//
#define DLP_VOL_TYPE_MASK 0x0000FFFF
#define DLP_VOL_PROT_ENABLED 0x00010000

#define DLP_MAKE_COMBINED_STATE(type, enabled)                                 \
  (((LONG)(type) & DLP_VOL_TYPE_MASK) | ((enabled) ? DLP_VOL_PROT_ENABLED : 0))

//
// Đóng gói trạng thái 64-bit nguyên tử: Generation (32 bit cao) + Protection &
// VolumeType (32 bit thấp) Đảm bảo cả thế hệ chính sách và cờ bảo vệ được kiểm
// tra và ghi nhận trong 1 chu kỳ CAS 64-bit duy nhất
//
#define DLP_PACK_POLICY_STATE(type, enabled, gen)                              \
  ((LONG64)(((ULONG64)(ULONG)(gen) << 32) |                                    \
            ((enabled) ? (ULONG64)DLP_VOL_PROT_ENABLED : 0ULL) |               \
            ((ULONG64)(type) & (ULONG64)DLP_VOL_TYPE_MASK)))

#define DLP_EXTRACT_GEN(state64) ((LONG)((state64) >> 32))
#define DLP_EXTRACT_TYPE(state64)                                              \
  ((DLP_VOLUME_TYPE)((state64) & DLP_VOL_TYPE_MASK))
#define DLP_EXTRACT_ENABLED(state64) (((state64) & DLP_VOL_PROT_ENABLED) != 0)

// Atomic 64-bit snapshot of global F1 policy: Generation (high 32) + Enable
// (bit 0)
#define DLP_PACK_GLOBAL_POLICY(enabled, gen)                                   \
  ((LONG64)(((ULONG64)(ULONG)(gen) << 32) | ((enabled) ? 1ULL : 0ULL)))
#define DLP_GLOBAL_EXTRACT_GEN(state64) ((LONG)((state64) >> 32))
#define DLP_GLOBAL_EXTRACT_ENABLED(state64) (((state64) & 1ULL) != 0)

//
// Cấu trúc Context gắn vào từng Volume (Volume Context)
// Single Source of Truth: CombinedPolicyState 64-bit là nguồn thẩm quyền duy
// nhất cho mọi quyết định chính sách.
//
typedef struct _USB_VOLUME_CONTEXT {
  DECLSPEC_ALIGN(8)
  volatile LONG64 CombinedPolicyState; // Trạng thái 64-bit nguyên tử chứa cả
                                       // PolicyGeneration (high 32) và
                                       // CombinedState (low 32)
  WCHAR VolumeName[64]; // Tên volume (e.g. \Device\HarddiskVolumeX)

  // Telemetry counters vi mô (nguyên tử) phục vụ chẩn đoán trực tiếp không phụ
  // thuộc DebugView
  volatile LONG PreCreateCalls;
  volatile LONG PreWriteCalls;
  volatile LONG DeniedWrites;
  volatile LONG PostCreateCalls;
  volatile LONG DeniedOpens;
  volatile LONG DeniedReads;

  volatile LONG ClassificationPending; // 1 = Đang có Generic Work Item phân
                                       // loại, 0 = Không
  volatile LONG ClassificationRetries; // Số lần thử IOCTL thất bại (giới hạn
                                       // tối đa 3 lần để tránh lặp vô hạn)
  volatile ULONG BusType;         // STORAGE_BUS_TYPE (BusTypeUsb = 7, etc.)
  volatile LONG IsRemovableMedia; // 1 = FILE_REMOVABLE_MEDIA detected
                                  // non-blockingly, 0 = otherwise
  // Feature 5: origin/identity gắn với incarnation (volume context) này.
  // Identity được ghi một lần trong worker, công bố bằng InterlockedExchange.
  volatile LONG F5Origin;
  volatile LONG F5IdentityState;
  WCHAR F5Identity[DLP_F5_ID_CHARS];
} USB_VOLUME_CONTEXT, *PUSB_VOLUME_CONTEXT;

#define USB_VOLUME_CONTEXT_SIZE sizeof(USB_VOLUME_CONTEXT)

#define DLP_MAX_PROTECTED_VOLUMES 16
#define DLP_MAX_CLIENT_PORTS 32

typedef struct _DLP_CLIENT_SLOT {
  PFLT_PORT Port;
  EX_RUNDOWN_REF Rundown;
  BOOLEAN Closing;
} DLP_CLIENT_SLOT, *PDLP_CLIENT_SLOT;

//
// Biến toàn cục của Driver
//
typedef struct _DLP_GLOBAL_DATA {
  PFLT_FILTER FilterHandle;
  PFLT_PORT ServerPort;
  DLP_CLIENT_SLOT ClientPorts[DLP_MAX_CLIENT_PORTS];
  KSPIN_LOCK ClientPortLock;

  // Feature 1: DLP Read-Only
  volatile LONG EnableDlpBlocking; // Đọc/ghi bằng Interlocked để đồng bộ giữa
                                   // callback và control port.
  volatile LONG BlockFileOpen; // 1 = Chặn mở file hoàn toàn; 0 = Chế độ chỉ đọc
                               // (Read-Only)

  // Feature 2: USB Execution Protection
  volatile LONG EnableUsbExecutionBlock;
  volatile LONG DeniedUsbExecutions;
  volatile LONG DeniedPeExecutions;
  volatile LONG DeniedScriptExecutions; // V3.3: Số lượt chặn Script Host (.bat,
                                        // .cmd, .ps1, .vbs...)
  volatile LONG ExecutionVolumeLookupFailures; // Số lần không lấy được volume
                                               // từ FileObject
  volatile LONG
      ExecutionUnknownVolumeCount; // Số lần volume chưa được xác định loại
  volatile LONG BlockUnknownVolumesOnExec; // 0 = Permissive (cho phép Unknown),
                                           // 1 = Strict (chặn Unknown)
  BOOLEAN ProcessNotifyRegistered;

  volatile LONG
      PolicyGeneration; // Bộ đếm thế hệ chính sách (Generation Counter) để phát
                        // hiện race condition khi hot-plug
  DECLSPEC_ALIGN(8)
  volatile LONG64 GlobalPolicyState; // Snapshot 64-bit nguyên tử: Gen (high 32)
                                     // | Enable (bit 0)
  KMUTEX PolicyMutex; // Kernel Mutex tuần tự hóa toàn bộ tiến trình cập nhật
                      // policy ở PASSIVE_LEVEL (không nâng IRQL lên APC_LEVEL)

  // Danh sách volume USB được đăng ký bởi UserMode hoặc tự động phát hiện
  WCHAR ProtectedVolumes[DLP_MAX_PROTECTED_VOLUMES][64];
  ULONG ProtectedVolumeCount;
  FAST_MUTEX VolumeListLock;

  // Thông tin xác minh System Root Volume (\SystemRoot, C:\) để bảo vệ tuyệt
  // đối ổ hệ thống
  WCHAR SystemVolumeName[64];
  BOOLEAN SystemVolumeVerified;

  // Snapshot F5 có kích thước cố định; không cấp phát/giải phóng khi PreOp đọc.
  // Mọi thao tác trên Approvals phải giữ F5PolicyLock.
  KSPIN_LOCK F5PolicyLock;
  volatile LONG F5Mode;
  volatile LONG F5AuditDecisions;
  volatile LONG F5DeniedDecisions;
  ULONG F5Generation;
  ULONG F5ApprovalCount;
  WCHAR F5Approvals[DLP_F5_MAX_APPROVALS][DLP_F5_ID_CHARS];
  ULONG F5Permissions[DLP_F5_MAX_APPROVALS]; // Phân quyền chi tiết: ReadOnly (0), ReadWrite (1), Full (2)
} DLP_GLOBAL_DATA, *PDLP_GLOBAL_DATA;

extern DLP_GLOBAL_DATA g_DlpData;

NTSTATUS
DlpInitSystemVolumeInfo(VOID);

//
// Callback prototypes cho Filter Manager
//
NTSTATUS
DlpFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);

NTSTATUS
DlpInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                 _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                 _In_ DEVICE_TYPE VolumeDeviceType,
                 _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);

NTSTATUS
DlpInstanceQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                         _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags);

VOID DlpInstanceTeardownStart(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                              _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags);

VOID DlpContextCleanup(_In_ PFLT_CONTEXT Context,
                       _In_ FLT_CONTEXT_TYPE ContextType);

//
// Callback prototype cho Process Creation Notification
// (Features/ExecutionControl)
//
VOID DlpProcessCreateNotifyEx(_Inout_ PEPROCESS Process, _In_ HANDLE ProcessId,
                              _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo);

//
// V3.3: Gửi cảnh báo thực thi bị chặn bất đồng bộ lên User-Mode
//
VOID DlpQueueAsyncExecNotification(_In_opt_ PEPROCESS Process,
                                   _In_ HANDLE ProcessId,
                                   _In_opt_ PCUNICODE_STRING ImageFileName);

//
// V3.3: Callback kiểm soát Script Host trong PreCreate
// (Features/ExecutionControl)
//
FLT_PREOP_CALLBACK_STATUS
DlpScriptHostGuardPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                            _In_ PCFLT_RELATED_OBJECTS FltObjects);

//
// Callback prototypes cho I/O Filtering (Features/DataLeak)
//
FLT_PREOP_CALLBACK_STATUS
DlpPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
             _In_ PCFLT_RELATED_OBJECTS FltObjects,
             _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

NTKERNELAPI
UCHAR *PsGetProcessImageFileName(_In_ PEPROCESS Process);

FLT_PREOP_CALLBACK_STATUS
DlpPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                     _In_ PCFLT_RELATED_OBJECTS FltObjects,
                     _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS
DlpPreWrite(_Inout_ PFLT_CALLBACK_DATA Data,
            _In_ PCFLT_RELATED_OBJECTS FltObjects,
            _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS
DlpPreRead(_Inout_ PFLT_CALLBACK_DATA Data,
           _In_ PCFLT_RELATED_OBJECTS FltObjects,
           _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS
DlpPreAcquireForSectionSynchronization(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

// F5: nhận diện và kiểm soát độc lập với trạng thái F1/F2.
VOID DlpF5Initialize(VOID);
VOID DlpF5LoadPersistentPolicy(_In_ PUNICODE_STRING ServicePath);
VOID DlpClassificationQueueInitialize(VOID);
VOID DlpClassificationQueueStop(VOID);
BOOLEAN DlpF5IsEnabled(VOID);
VOID DlpF5ClassifyInWorker(_Inout_ PUSB_VOLUME_CONTEXT Ctx,
                           _In_ PDEVICE_OBJECT DiskDeviceObject,
                           _In_ STORAGE_BUS_TYPE BusType,
                           _In_ DLP_VOLUME_TYPE ExistingType);
BOOLEAN DlpF5ShouldDeny(_In_ PFLT_CALLBACK_DATA Data,
                        _In_ PCFLT_RELATED_OBJECTS FltObjects);
BOOLEAN DlpF5ShouldVetoBypass(_In_ PCFLT_RELATED_OBJECTS FltObjects);
BOOLEAN DlpF5GetVolumeApprovalState(_In_opt_ PUSB_VOLUME_CONTEXT Ctx,
                                    _Out_opt_ PULONG OutPermission);
BOOLEAN DlpF5GetVolumeApprovalStateFlt(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                       _Out_opt_ PULONG OutPermission);
NTSTATUS DlpF5HandleCommand(_In_ const DLP_F5_COMMAND *Command,
                            _Out_ DLP_F5_REPLY *Reply);

FLT_PREOP_CALLBACK_STATUS
DlpPreMetadataMutation(_Inout_ PFLT_CALLBACK_DATA Data,
                       _In_ PCFLT_RELATED_OBJECTS FltObjects,
                       _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

FLT_PREOP_CALLBACK_STATUS
DlpPreFileSystemControl(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

//
// Callback prototypes cho Communication Port
//
NTSTATUS
DlpPortConnectNotify(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                     _In_reads_bytes_opt_(SizeOfContext)
                         PVOID ConnectionContext,
                     _In_ ULONG SizeOfContext,
                     _Outptr_result_maybenull_ PVOID *ConnectionCookie);

VOID DlpPortDisconnectNotify(_In_opt_ PVOID ConnectionCookie);

NTSTATUS
DlpPortMessageNotify(_In_opt_ PVOID PortCookie,
                     _In_reads_bytes_opt_(InputBufferSize) PVOID InputBuffer,
                     _In_ ULONG InputBufferSize,
                     _Out_writes_bytes_to_opt_(OutputBufferSize,
                                               *ReturnOutputBufferLength)
                         PVOID OutputBuffer,
                     _In_ ULONG OutputBufferSize,
                     _Out_ PULONG ReturnOutputBufferLength);

//
// Các hàm tiện ích (Helpers)
//
DLP_VOLUME_TYPE
DlpClassifyVolumeNonBlocking(_In_ PFLT_VOLUME Volume);

BOOLEAN
DlpCommitClassifiedTypeLocked(_Inout_ PUSB_VOLUME_CONTEXT Ctx,
                              _In_ DLP_VOLUME_TYPE NewType,
                              _In_ LONG PolicyGeneration,
                              _In_ BOOLEAN MasterEnabled);

DLP_VOLUME_TYPE
DlpClassifyVolume(_In_ PFLT_VOLUME Volume);

DLP_VOLUME_TYPE
DlpClassifyVolumeWithBus(_In_ PFLT_VOLUME Volume,
                         _Out_opt_ PSTORAGE_BUS_TYPE OutBusType);

NTSTATUS
DlpQueryStorageBusType(_In_ PDEVICE_OBJECT DiskDeviceObject,
                       _Out_ PSTORAGE_BUS_TYPE OutBusType);

BOOLEAN
DlpIsUsbStorageVolume(_In_ PFLT_VOLUME Volume);

NTSTATUS
DlpSyncAllVolumesProtection(_In_ BOOLEAN Enable,
                            _Out_opt_ PULONG SyncedUsbCount);

VOID DlpSetVolumeState(_Inout_ PUSB_VOLUME_CONTEXT Ctx,
                       _In_ DLP_VOLUME_TYPE NewType, _In_ BOOLEAN NewEnabled,
                       _In_ LONG Generation);

VOID DlpSetVolumeProtection(_Inout_ PUSB_VOLUME_CONTEXT Ctx,
                            _In_ BOOLEAN NewEnabled);

BOOLEAN
DlpApplyVolumePolicyWithGeneration(_Inout_ PUSB_VOLUME_CONTEXT Ctx,
                                   _In_ BOOLEAN Enable, _In_ LONG Generation);

VOID DlpQueueClassificationWorkerIfUnknown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ PUSB_VOLUME_CONTEXT VolCtx);

NTSTATUS
DlpFindVolumeByName(_In_ PCWSTR VolumeName, _Out_ PFLT_VOLUME *OutVolume);

VOID DlpRegisterUsbVolumeName(_In_ PCWSTR VolumeName);

BOOLEAN
DlpIsVolumeNameProtected(_In_ PCWSTR VolumeName);

ULONG
DlpGetProtectedVolumeCount(VOID);

VOID DlpCloseAllClientPorts(VOID);

VOID DlpSendNotificationWithImageNameToUserMode(
    _In_ DLP_NOTIFICATION_TYPE Type, _In_ ULONG ProcessId,
    _In_opt_ PCSTR ProcessImageNameAnsi, _In_opt_ PCUNICODE_STRING FilePath,
    _In_ NTSTATUS Status);

VOID DlpSendNotificationToUserMode(_In_ DLP_NOTIFICATION_TYPE Type,
                                   _In_ HANDLE ProcessId,
                                   _In_opt_ PCUNICODE_STRING FilePath,
                                   _In_ NTSTATUS Status);

#endif // _DLP_DRIVER_H_
