#include "DlpDriver.h"
#include "ScriptHostGuard.h"

//
// Kiểm tra tiền tố UNICODE_STRING không phân biệt hoa thường (Prefix check an
// toàn tuyệt đối)
//
static BOOLEAN
DlpUnicodeStringStartsWithIgnoreCase(_In_ PCUNICODE_STRING Source,
                                     _In_ PCWSTR Prefix) {
  if (Source == NULL || Source->Buffer == NULL || Prefix == NULL) {
    return FALSE;
  }

  // RtlPrefixUnicodeString xử lý độ dài UNICODE_STRING rõ ràng, không đọc quá
  // Buffer.
  UNICODE_STRING prefixString;
  RtlInitUnicodeString(&prefixString, Prefix);
  return RtlPrefixUnicodeString(&prefixString, Source, TRUE);
}

//
// Từ chối đường dẫn chứa thành phần duyệt ngược thư mục ("..")
//
static BOOLEAN
DlpContainsParentTraversal(_In_ PCUNICODE_STRING Path) {
  if (Path == NULL || Path->Buffer == NULL || Path->Length == 0 ||
      (Path->Length % sizeof(WCHAR)) != 0) {
    return FALSE;
  }

  USHORT chars = Path->Length / sizeof(WCHAR);
  USHORT segStart = 0;

  for (USHORT i = 0; i <= chars; ++i) {
    BOOLEAN isSep = (i == chars || Path->Buffer[i] == L'\\' ||
                     Path->Buffer[i] == L'/');
    if (isSep) {
      if ((i - segStart) == 2 &&
          Path->Buffer[segStart] == L'.' &&
          Path->Buffer[segStart + 1] == L'.') {
        return TRUE;
      }
      segStart = i + 1;
    }
  }

  return FALSE;
}

//
// Loại trừ các thư mục con người dùng có thể ghi trong \Windows\ (Temp, Tasks)
//
static BOOLEAN
DlpIsExcludedWindowsSubdir(_In_ PCUNICODE_STRING Path,
                             _In_ USHORT PrefixChars) {
  static const PCWSTR kExcludedSubdirs[] = { L"Temp", L"Tasks" };

  if (Path == NULL || Path->Buffer == NULL ||
      (Path->Length / sizeof(WCHAR)) <= PrefixChars) {
    return FALSE;
  }

  USHORT totalChars = Path->Length / sizeof(WCHAR);
  USHORT remChars = totalChars - PrefixChars;
  PCWSTR remBuf = &Path->Buffer[PrefixChars];

  for (ULONG idx = 0; idx < ARRAYSIZE(kExcludedSubdirs); ++idx) {
    UNICODE_STRING subStr;
    RtlInitUnicodeString(&subStr, kExcludedSubdirs[idx]);
    USHORT subChars = subStr.Length / sizeof(WCHAR);

    if (remChars >= subChars) {
      UNICODE_STRING candidate;
      candidate.Buffer = (PWCH)remBuf;
      candidate.Length = subStr.Length;
      candidate.MaximumLength = subStr.Length;

      if (RtlEqualUnicodeString(&candidate, &subStr, TRUE) &&
          (remChars == subChars ||
           remBuf[subChars] == L'\\' ||
           remBuf[subChars] == L'/')) {
        return TRUE;
      }
    }
  }

  return FALSE;
}

//
// Xác minh đường dẫn có nằm trong thư mục Windows của System Volume đã xác minh
// hay không (dùng chung cho ExecutionControl và ScriptHostGuard).
//
BOOLEAN
DlpIsTrustedWindowsPath(_In_opt_ PCUNICODE_STRING Path,
                          _In_ BOOLEAN AllowSystemRootPrefix) {
  if (Path == NULL || Path->Buffer == NULL || Path->Length == 0 ||
      (Path->Length % sizeof(WCHAR)) != 0) {
    return FALSE;
  }

  if (!g_DlpData.SystemVolumeVerified ||
      g_DlpData.SystemVolumeName[0] == L'\0') {
    return FALSE;
  }

  if (DlpContainsParentTraversal(Path)) {
    return FALSE;
  }

  if (AllowSystemRootPrefix &&
      DlpUnicodeStringStartsWithIgnoreCase(Path, L"\\SystemRoot\\")) {
    return !DlpIsExcludedWindowsSubdir(Path, (USHORT)(sizeof("\\SystemRoot\\") - 1));
  }

  WCHAR sysWinPrefix[80];
  if (NT_SUCCESS(RtlStringCchPrintfW(sysWinPrefix, ARRAYSIZE(sysWinPrefix),
                                     L"%ws\\Windows\\",
                                     g_DlpData.SystemVolumeName))) {
    if (DlpUnicodeStringStartsWithIgnoreCase(Path, sysWinPrefix)) {
      SIZE_T prefixChars = 0;
      if (NT_SUCCESS(RtlStringCchLengthW(sysWinPrefix, ARRAYSIZE(sysWinPrefix),
                                         &prefixChars))) {
        return !DlpIsExcludedWindowsSubdir(Path, (USHORT)prefixChars);
      }
    }
  }

  return FALSE;
}

//
// Xác minh PFLT_VOLUME của FileObject thực sự khớp SystemVolumeName
//
static BOOLEAN
DlpIsVolumeSystemRoot(_In_ PFLT_VOLUME Volume,
                      _In_opt_ PCWSTR CachedVolumeName) {
  if (!g_DlpData.SystemVolumeVerified ||
      g_DlpData.SystemVolumeName[0] == L'\0') {
    return FALSE;
  }

  if (CachedVolumeName != NULL && CachedVolumeName[0] != L'\0') {
    return (_wcsicmp(CachedVolumeName, g_DlpData.SystemVolumeName) == 0);
  }

  if (Volume == NULL || KeGetCurrentIrql() > APC_LEVEL) {
    return FALSE;
  }

  UCHAR stackBuf[sizeof(FLT_VOLUME_PROPERTIES) + 512];
  PFLT_VOLUME_PROPERTIES props = (PFLT_VOLUME_PROPERTIES)stackBuf;
  PVOID heapBuf = NULL;
  ULONG lenRet = 0;

  RtlZeroMemory(stackBuf, sizeof(stackBuf));
  NTSTATUS status = FltGetVolumeProperties(Volume, props, sizeof(stackBuf), &lenRet);
  if ((status == STATUS_BUFFER_TOO_SMALL || status == STATUS_BUFFER_OVERFLOW) &&
      lenRet > sizeof(stackBuf) && lenRet <= 4096) {
    heapBuf = ExAllocatePool2(POOL_FLAG_NON_PAGED, lenRet, DLP_POOL_TAG);
    if (heapBuf != NULL) {
      props = (PFLT_VOLUME_PROPERTIES)heapBuf;
      status = FltGetVolumeProperties(Volume, props, lenRet, &lenRet);
    }
  }

  BOOLEAN matched = FALSE;
  if (NT_SUCCESS(status) &&
      props->RealDeviceName.Buffer != NULL &&
      props->RealDeviceName.Length > 0) {
    UNICODE_STRING sysVolName;
    RtlInitUnicodeString(&sysVolName, g_DlpData.SystemVolumeName);
    matched = RtlEqualUnicodeString(&props->RealDeviceName, &sysVolName, TRUE);
  }

  if (heapBuf != NULL) {
    ExFreePoolWithTag(heapBuf, DLP_POOL_TAG);
  }
  return matched;
}

typedef struct _DLP_ASYNC_EXEC_NOTIFY_CONTEXT {
  ULONG ProcessId;
  CHAR ProcessImageName[32];
  WCHAR TargetPath[512];
} DLP_ASYNC_EXEC_NOTIFY_CONTEXT, *PDLP_ASYNC_EXEC_NOTIFY_CONTEXT;

#define DLP_MAX_PENDING_EXEC_NOTIFICATIONS 64
static volatile LONG g_PendingExecNotifications = 0;

static VOID DlpAsyncExecNotifyWorker(_In_ PFLT_GENERIC_WORKITEM FltWorkItem,
                                     _In_ PVOID FltObject,
                                     _In_opt_ PVOID Context) {
  UNREFERENCED_PARAMETER(FltObject);
  PDLP_ASYNC_EXEC_NOTIFY_CONTEXT notifyCtx =
      (PDLP_ASYNC_EXEC_NOTIFY_CONTEXT)Context;

  if (notifyCtx != NULL) {
    UNICODE_STRING targetStr;
    RtlInitUnicodeString(&targetStr, notifyCtx->TargetPath);

    DlpSendNotificationWithImageNameToUserMode(
        DlpNotifyExecBlocked, notifyCtx->ProcessId,
        (notifyCtx->ProcessImageName[0] != '\0') ? notifyCtx->ProcessImageName
                                                 : NULL,
        (targetStr.Length > 0) ? &targetStr : NULL, STATUS_ACCESS_DENIED);

    ExFreePoolWithTag(notifyCtx, DLP_POOL_TAG);
  }

  InterlockedDecrement(&g_PendingExecNotifications);
  FltFreeGenericWorkItem(FltWorkItem);
}

//
// Gửi sự kiện chặn thực thi lên GUI hoàn toàn bất đồng bộ (không chờ GUI trong
// process callback), giới hạn số work item đồng thời để chống cạn kiệt pool.
//
VOID DlpQueueAsyncExecNotification(_In_opt_ PEPROCESS Process,
                                   _In_ HANDLE ProcessId,
                                   _In_opt_ PCUNICODE_STRING ImageFileName) {
  if (g_DlpData.FilterHandle == NULL) {
    return;
  }

  if (InterlockedIncrement(&g_PendingExecNotifications) >
      DLP_MAX_PENDING_EXEC_NOTIFICATIONS) {
    InterlockedDecrement(&g_PendingExecNotifications);
    return;
  }

#pragma warning(suppress                                                       \
                : 6014) // Ownership transferred to DlpAsyncExecNotifyWorker via
                        // FltQueueGenericWorkItem
  PDLP_ASYNC_EXEC_NOTIFY_CONTEXT notifyCtx =
      (PDLP_ASYNC_EXEC_NOTIFY_CONTEXT)ExAllocatePool2(
          POOL_FLAG_NON_PAGED, sizeof(DLP_ASYNC_EXEC_NOTIFY_CONTEXT),
          DLP_POOL_TAG);
  if (notifyCtx == NULL) {
    InterlockedDecrement(&g_PendingExecNotifications);
    return;
  }

  PFLT_GENERIC_WORKITEM workItem = FltAllocateGenericWorkItem();
  if (workItem == NULL) {
    ExFreePoolWithTag(notifyCtx, DLP_POOL_TAG);
    InterlockedDecrement(&g_PendingExecNotifications);
    return;
  }

  RtlZeroMemory(notifyCtx, sizeof(DLP_ASYNC_EXEC_NOTIFY_CONTEXT));
  notifyCtx->ProcessId = HandleToULong(ProcessId);

  // Lấy tên image của tiến trình đang bị chặn (hoặc fallback sang tiến trình
  // cha gọi tạo)
  PEPROCESS targetProc = (Process != NULL) ? Process : PsGetCurrentProcess();
  if (targetProc != NULL) {
    PCHAR imgName = (PCHAR)PsGetProcessImageFileName(targetProc);
    if (imgName != NULL && imgName[0] != '\0') {
      RtlStringCchCopyA(notifyCtx->ProcessImageName,
                        sizeof(notifyCtx->ProcessImageName), imgName);
    }
  }

  if (ImageFileName != NULL && ImageFileName->Buffer != NULL &&
      ImageFileName->Length > 0) {
    USHORT copyBytes = ImageFileName->Length;
    if (copyBytes >= sizeof(notifyCtx->TargetPath)) {
      copyBytes = sizeof(notifyCtx->TargetPath) - sizeof(WCHAR);
    }
    copyBytes -= (copyBytes % sizeof(WCHAR));
    if (copyBytes > 0) {
      RtlCopyMemory(notifyCtx->TargetPath, ImageFileName->Buffer, copyBytes);
    }
    notifyCtx->TargetPath[copyBytes / sizeof(WCHAR)] = L'\0';
  }

  NTSTATUS status = FltQueueGenericWorkItem(workItem, g_DlpData.FilterHandle,
                                            DlpAsyncExecNotifyWorker,
                                            DelayedWorkQueue, notifyCtx);

  if (!NT_SUCCESS(status)) {
    FltFreeGenericWorkItem(workItem);
    ExFreePoolWithTag(notifyCtx, DLP_POOL_TAG);
    InterlockedDecrement(&g_PendingExecNotifications);
  }
}

//
// Feature 2: USB Binary Execution Protection
//
// Chặn tạo tiến trình có executable image nằm trên USB.
// - Không kiểm tra phần mở rộng file (.exe, .com, .scr...).
// - Không can thiệp IRP_MJ_READ (Notepad, VS Code, Hex Editor vẫn đọc được).
// - KHÔNG gọi IOCTL, KHÔNG duyệt device stack từ callback này để tránh deadlock
// và treo hệ thống.
// - Chỉ đọc trạng thái đã được phân loại trong cache của USB_VOLUME_CONTEXT
// (0ms, non-blocking).
//
VOID DlpProcessCreateNotifyEx(_Inout_ PEPROCESS Process, _In_ HANDLE ProcessId,
                              _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo) {
  PFLT_VOLUME volume = NULL;
  PUSB_VOLUME_CONTEXT volCtx = NULL;
  NTSTATUS status;
  DLP_VOLUME_TYPE type = DlpVolumeUnknown;
  BOOLEAN isRemovable = FALSE;
  BOOLEAN isSystemRootVolume = FALSE;
  BOOLEAN strictMode = FALSE;

  // 1. NULL là thông báo tiến trình kết thúc -> Bỏ qua.
  if (CreateInfo == NULL) {
    return;
  }

  // 2. Feature 2 OFF -> Không can thiệp.
  if (InterlockedCompareExchange(&g_DlpData.EnableUsbExecutionBlock, 0, 0) ==
      0) {
    return;
  }

  if (CreateInfo->FileObject == NULL ||
      !NT_SUCCESS(CreateInfo->CreationStatus) ||
      g_DlpData.FilterHandle == NULL) {
    return;
  }

  // 3. Lấy Volume của executable image từ FileObject.
  status = FltGetVolumeFromFileObject(g_DlpData.FilterHandle,
                                      CreateInfo->FileObject, &volume);

  if (!NT_SUCCESS(status) || volume == NULL) {
    // Không xác định được volume từ FileObject.
    // Ghi nhận telemetry chẩn đoán, cho phép tiếp tục để tránh chặn nhầm.
    InterlockedIncrement(&g_DlpData.ExecutionVolumeLookupFailures);
    return;
  }

  // 4. Lấy Volume Context đã được phân loại trong cache.
  // TUYỆT ĐỐI KHÔNG gọi IOCTL hoặc duyệt device stack từ process callback
  // để bảo đảm callback hoàn tất cực nhanh và không bao giờ gây deadlock.
  WCHAR cachedVolName[64];
  cachedVolName[0] = L'\0';

  status = FltGetVolumeContext(g_DlpData.FilterHandle, volume,
                               (PFLT_CONTEXT *)&volCtx);

  BOOLEAN isApprovedUsb = FALSE;
  ULONG f5Perm = DlpF5PermReadOnly;
  if (NT_SUCCESS(status) && volCtx != NULL) {
    LONG64 state =
        InterlockedCompareExchange64(&volCtx->CombinedPolicyState, 0, 0);

    type = DLP_EXTRACT_TYPE(state);
    isRemovable =
        (InterlockedCompareExchange(&volCtx->IsRemovableMedia, 0, 0) != 0);
    if (type == DlpVolumeUnknown && volCtx->VolumeName[0] != L'\0') {
      RtlCopyMemory(cachedVolName, volCtx->VolumeName, sizeof(cachedVolName));
      cachedVolName[ARRAYSIZE(cachedVolName) - 1] = L'\0';
    }

    if (DlpF5GetVolumeApprovalState(volCtx, &f5Perm)) {
      isApprovedUsb = TRUE;
    }

    FltReleaseContext(volCtx);
    volCtx = NULL;
  }

  strictMode =
      (InterlockedCompareExchange(&g_DlpData.BlockUnknownVolumesOnExec, 0, 0) !=
       0);
  if (type == DlpVolumeUnknown && !isRemovable && strictMode &&
      CreateInfo->FileOpenNameAvailable) {
    isSystemRootVolume = DlpIsVolumeSystemRoot(
        volume, (cachedVolName[0] != L'\0') ? cachedVolName : NULL);
  }

  // Giải phóng reference volume bắt buộc ngay lập tức.
  FltObjectDereference(volume);
  volume = NULL;

  //
  // 5. Thẩm định chính sách thực thi (Execution Policy Decision)
  //

  // TRƯỜNG HỢP A: Ổ nội bộ đã xác minh (DlpVolumeInternal)
  // -> CHO PHÉP (ALLOW). Tuyệt đối không can thiệp, ngăn chặn hoàn toàn chặn
  // nhầm C:\.
  if (type == DlpVolumeInternal) {
    return;
  }

  // TRƯỜNG HỢP B: Ổ USB đã xác minh (DlpVolumeUsb)
  // -> TỪ CHỐI (DENY). Chặn tạo tiến trình ngay tại kernel.
  // NGOẠI TRỪ: USB được cấp quyền Full-Access (IT) trong Feature 5 Whitelist.
  // Các quyền Read-Only (0) và Read-Write (1) VẪN BỊ CHẶN để ngăn mã độc/ransomware.
  if (type == DlpVolumeUsb) {
    if (isApprovedUsb && f5Perm == DlpF5PermFull) {
      DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                 "[DLP/EXEC] Allowed Full-Access approved USB process: PID=%p\n",
                 ProcessId);
      return;
    }

    CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    InterlockedIncrement(&g_DlpData.DeniedPeExecutions);
    InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

    DlpQueueAsyncExecNotification(Process, ProcessId,
                                  CreateInfo->ImageFileName);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "[DLP/EXEC] Blocked USB process: PID=%p Status=0x%08X\n",
               ProcessId, (ULONG)STATUS_ACCESS_DENIED);
    return;
  }

  // TRƯỜNG HỢP C: Volume chưa xác minh (DlpVolumeUnknown - Unverified)
  // Ghi nhận telemetry phục vụ kiểm thử và xử lý theo chế độ kiểm soát Unknown.
  InterlockedIncrement(&g_DlpData.ExecutionUnknownVolumeCount);

  if (isRemovable) {
    if (isApprovedUsb && f5Perm == DlpF5PermFull) {
      return;
    }

    // Thiết bị gắn cờ FILE_REMOVABLE_MEDIA khi worker chưa hoàn tất BusType:
    // luôn chặn ngay cả ở Permissive Mode để đóng cửa sổ race khi mới cắm USB.
    CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    InterlockedIncrement(&g_DlpData.DeniedPeExecutions);
    InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

    DlpQueueAsyncExecNotification(Process, ProcessId,
                                  CreateInfo->ImageFileName);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
               "[DLP/EXEC] Blocked UNKNOWN removable-media process: PID=%p "
               "Status=0x%08X\n",
               ProcessId, (ULONG)STATUS_ACCESS_DENIED);
    return;
  }

  if (strictMode) {
    if (isApprovedUsb && f5Perm == DlpF5PermFull) {
      return;
    }

    //
    // ĐIỀU KIỆN AN TOÀN KHI BẬT STRICT MODE (Strict Mode Safety Guardrails):
    // Chỉ miễn trừ nếu FileOpenNameAvailable, volume thật khớp SystemVolumeName
    // và đường dẫn nằm trong thư mục Windows hợp lệ (không traversal / Temp / Tasks).
    //
    if (CreateInfo->FileOpenNameAvailable && isSystemRootVolume &&
        DlpIsTrustedWindowsPath(CreateInfo->ImageFileName, TRUE)) {
      DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                 "[DLP/EXEC] Strict Mode Guardrail: Allowed critical system "
                 "process on unverified volume: PID=%p\n",
                 ProcessId);
      return;
    }

    // Chế độ nghiêm ngặt (Strict / Zero-Trust): Chặn volume chưa xác minh
    CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
    InterlockedIncrement(&g_DlpData.DeniedPeExecutions);
    InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

    DlpQueueAsyncExecNotification(Process, ProcessId,
                                  CreateInfo->ImageFileName);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
               "[DLP/EXEC] Blocked UNKNOWN volume process (Strict Mode): "
               "PID=%p Status=0x%08X\n",
               ProcessId, (ULONG)STATUS_ACCESS_DENIED);
  } else {
    // Chế độ mặc định (Permissive Mode): Cho phép để an toàn tránh chặn nhầm
    // tiến trình hệ thống, nhưng ghi log cảnh báo để theo dõi trong giai đoạn
    // kiểm thử VM.
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
        "[DLP/EXEC] Allowed UNKNOWN volume process (Permissive Mode): PID=%p\n",
        ProcessId);
  }
}
