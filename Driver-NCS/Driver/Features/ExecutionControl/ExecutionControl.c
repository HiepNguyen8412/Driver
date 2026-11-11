#include "DlpDriver.h"

//
// Kiểm tra tiền tố UNICODE_STRING không phân biệt hoa thường (Prefix check an toàn tuyệt đối)
//
static BOOLEAN
DlpUnicodeStringStartsWithIgnoreCase(
    _In_ PCUNICODE_STRING Source,
    _In_ PCWSTR Prefix
)
{
    if (Source == NULL || Source->Buffer == NULL || Prefix == NULL) {
        return FALSE;
    }

    SIZE_T prefixLen = wcslen(Prefix);
    SIZE_T srcLen = Source->Length / sizeof(WCHAR);

    if (srcLen < prefixLen) {
        return FALSE;
    }

    return (_wcsnicmp(Source->Buffer, Prefix, prefixLen) == 0);
}

//
// Xác minh đường dẫn executable có nằm trực tiếp trong thư mục Windows của System Volume hay không
// Tuyệt đối không dùng substring match để tránh kẻ tấn công tạo E:\Windows\malware.exe nhằm vượt Strict Mode.
//
static BOOLEAN
DlpIsSystemWindowsImagePath(
    _In_opt_ PCUNICODE_STRING ImageFileName
)
{
    if (ImageFileName == NULL || ImageFileName->Buffer == NULL || ImageFileName->Length == 0) {
        return FALSE;
    }

    if (DlpUnicodeStringStartsWithIgnoreCase(ImageFileName, L"\\SystemRoot\\")) {
        return TRUE;
    }

    if (g_DlpData.SystemVolumeVerified && g_DlpData.SystemVolumeName[0] != L'\0') {
        WCHAR sysWinPrefix[80];
        if (NT_SUCCESS(RtlStringCchPrintfW(
                sysWinPrefix,
                ARRAYSIZE(sysWinPrefix),
                L"%ws\\Windows\\",
                g_DlpData.SystemVolumeName)))
        {
            if (DlpUnicodeStringStartsWithIgnoreCase(ImageFileName, sysWinPrefix)) {
                return TRUE;
            }
        }
    }

    return FALSE;
}

typedef struct _DLP_ASYNC_EXEC_NOTIFY_CONTEXT {
    ULONG ProcessId;
    CHAR ProcessImageName[32];
    WCHAR TargetPath[512];
} DLP_ASYNC_EXEC_NOTIFY_CONTEXT, *PDLP_ASYNC_EXEC_NOTIFY_CONTEXT;

static VOID
DlpAsyncExecNotifyWorker(
    _In_ PFLT_GENERIC_WORKITEM FltWorkItem,
    _In_ PVOID FltObject,
    _In_opt_ PVOID Context
)
{
    UNREFERENCED_PARAMETER(FltObject);
    PDLP_ASYNC_EXEC_NOTIFY_CONTEXT notifyCtx = (PDLP_ASYNC_EXEC_NOTIFY_CONTEXT)Context;

    if (notifyCtx != NULL) {
        UNICODE_STRING targetStr;
        RtlInitUnicodeString(&targetStr, notifyCtx->TargetPath);

        DlpSendNotificationWithImageNameToUserMode(
            DlpNotifyExecBlocked,
            notifyCtx->ProcessId,
            (notifyCtx->ProcessImageName[0] != '\0') ? notifyCtx->ProcessImageName : NULL,
            (targetStr.Length > 0) ? &targetStr : NULL,
            STATUS_ACCESS_DENIED
        );

        ExFreePoolWithTag(notifyCtx, DLP_POOL_TAG);
    }

    FltFreeGenericWorkItem(FltWorkItem);
}

//
// Gửi sự kiện chặn thực thi lên GUI hoàn toàn bất đồng bộ (không chờ GUI trong process callback)
//
static VOID
DlpQueueAsyncExecNotification(
    _In_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PCUNICODE_STRING ImageFileName
)
{
    if (g_DlpData.FilterHandle == NULL) {
        return;
    }

#pragma warning(suppress: 6014) // Ownership transferred to DlpAsyncExecNotifyWorker via FltQueueGenericWorkItem
    PDLP_ASYNC_EXEC_NOTIFY_CONTEXT notifyCtx = (PDLP_ASYNC_EXEC_NOTIFY_CONTEXT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(DLP_ASYNC_EXEC_NOTIFY_CONTEXT),
        DLP_POOL_TAG
    );
    if (notifyCtx == NULL) {
        return;
    }

    PFLT_GENERIC_WORKITEM workItem = FltAllocateGenericWorkItem();
    if (workItem == NULL) {
        ExFreePoolWithTag(notifyCtx, DLP_POOL_TAG);
        return;
    }

    RtlZeroMemory(notifyCtx, sizeof(DLP_ASYNC_EXEC_NOTIFY_CONTEXT));
    notifyCtx->ProcessId = HandleToULong(ProcessId);

    // Lấy tên image của tiến trình đang bị chặn (hoặc fallback sang tiến trình cha gọi tạo)
    PEPROCESS targetProc = (Process != NULL) ? Process : PsGetCurrentProcess();
    if (targetProc != NULL) {
        PCHAR imgName = (PCHAR)PsGetProcessImageFileName(targetProc);
        if (imgName != NULL && imgName[0] != '\0') {
            RtlStringCchCopyA(notifyCtx->ProcessImageName, sizeof(notifyCtx->ProcessImageName), imgName);
        }
    }

    if (ImageFileName != NULL && ImageFileName->Buffer != NULL && ImageFileName->Length > 0) {
        USHORT copyBytes = ImageFileName->Length;
        if (copyBytes >= sizeof(notifyCtx->TargetPath)) {
            copyBytes = sizeof(notifyCtx->TargetPath) - sizeof(WCHAR);
        }
        RtlCopyMemory(notifyCtx->TargetPath, ImageFileName->Buffer, copyBytes);
        notifyCtx->TargetPath[copyBytes / sizeof(WCHAR)] = L'\0';
    }

    NTSTATUS status = FltQueueGenericWorkItem(
        workItem,
        g_DlpData.FilterHandle,
        DlpAsyncExecNotifyWorker,
        DelayedWorkQueue,
        notifyCtx
    );

    if (!NT_SUCCESS(status)) {
        FltFreeGenericWorkItem(workItem);
        ExFreePoolWithTag(notifyCtx, DLP_POOL_TAG);
    }
}

//
// Feature 2: USB Binary Execution Protection
//
// Chặn tạo tiến trình có executable image nằm trên USB.
// - Không kiểm tra phần mở rộng file (.exe, .com, .scr...).
// - Không can thiệp IRP_MJ_READ (Notepad, VS Code, Hex Editor vẫn đọc được).
// - KHÔNG gọi IOCTL, KHÔNG duyệt device stack từ callback này để tránh deadlock và treo hệ thống.
// - Chỉ đọc trạng thái đã được phân loại trong cache của USB_VOLUME_CONTEXT (0ms, non-blocking).
//
VOID
DlpProcessCreateNotifyEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
)
{
    PFLT_VOLUME volume = NULL;
    PUSB_VOLUME_CONTEXT volCtx = NULL;
    NTSTATUS status;
    DLP_VOLUME_TYPE type = DlpVolumeUnknown;

    // 1. NULL là thông báo tiến trình kết thúc -> Bỏ qua.
    if (CreateInfo == NULL) {
        return;
    }

    // 2. Feature 2 OFF -> Không can thiệp.
    if (InterlockedCompareExchange(
            &g_DlpData.EnableUsbExecutionBlock,
            0,
            0) == 0)
    {
        return;
    }

    if (CreateInfo->FileObject == NULL ||
        !NT_SUCCESS(CreateInfo->CreationStatus) ||
        g_DlpData.FilterHandle == NULL)
    {
        return;
    }

    // 3. Lấy Volume của executable image từ FileObject.
    status = FltGetVolumeFromFileObject(
        g_DlpData.FilterHandle,
        CreateInfo->FileObject,
        &volume
    );

    if (!NT_SUCCESS(status) || volume == NULL) {
        // Không xác định được volume từ FileObject.
        // Ghi nhận telemetry chẩn đoán, cho phép tiếp tục để tránh chặn nhầm.
        InterlockedIncrement(&g_DlpData.ExecutionVolumeLookupFailures);
        return;
    }

    // 4. Lấy Volume Context đã được phân loại trong cache.
    // TUYỆT ĐỐI KHÔNG gọi IOCTL hoặc duyệt device stack từ process callback
    // để bảo đảm callback hoàn tất cực nhanh và không bao giờ gây deadlock.
    status = FltGetVolumeContext(
        g_DlpData.FilterHandle,
        volume,
        (PFLT_CONTEXT*)&volCtx
    );

    if (NT_SUCCESS(status) && volCtx != NULL) {
        LONG64 state =
            InterlockedCompareExchange64(
                &volCtx->CombinedPolicyState,
                0,
                0
            );

        type = DLP_EXTRACT_TYPE(state);

        FltReleaseContext(volCtx);
        volCtx = NULL;
    }

    // Giải phóng reference volume bắt buộc ngay lập tức.
    FltObjectDereference(volume);
    volume = NULL;

    //
    // 5. Thẩm định chính sách thực thi (Execution Policy Decision)
    //

    // TRƯỜNG HỢP A: Ổ nội bộ đã xác minh (DlpVolumeInternal)
    // -> CHO PHÉP (ALLOW). Tuyệt đối không can thiệp, ngăn chặn hoàn toàn chặn nhầm C:\.
    if (type == DlpVolumeInternal) {
        return;
    }

    // TRƯỜNG HỢP B: Ổ USB đã xác minh (DlpVolumeUsb)
    // -> TỪ CHỐI (DENY). Chặn tạo tiến trình ngay tại kernel.
    if (type == DlpVolumeUsb) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

        DlpQueueAsyncExecNotification(Process, ProcessId, CreateInfo->ImageFileName);

        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "[DLP/EXEC] Blocked USB process: PID=%p Status=0x%08X\n",
            ProcessId,
            (ULONG)STATUS_ACCESS_DENIED
        );
        return;
    }

    // TRƯỜNG HỢP C: Volume chưa xác minh (DlpVolumeUnknown - Unverified)
    // Ghi nhận telemetry phục vụ kiểm thử và xử lý theo chế độ kiểm soát Unknown.
    InterlockedIncrement(&g_DlpData.ExecutionUnknownVolumeCount);

    if (InterlockedCompareExchange(&g_DlpData.BlockUnknownVolumesOnExec, 0, 0) != 0) {
        //
        // ĐIỀU KIỆN AN TOÀN KHI BẬT STRICT MODE (Strict Mode Safety Guardrails):
        // Chỉ miễn trừ nếu prefix thực sự nằm trong thư mục Windows của System Volume đã xác minh.
        //
        if (DlpIsSystemWindowsImagePath(CreateInfo->ImageFileName)) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_WARNING_LEVEL,
                "[DLP/EXEC] Strict Mode Guardrail: Allowed critical system process on unverified volume: PID=%p\n",
                ProcessId
            );
            return;
        }

        // Chế độ nghiêm ngặt (Strict / Zero-Trust): Chặn volume chưa xác minh
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

        DlpQueueAsyncExecNotification(Process, ProcessId, CreateInfo->ImageFileName);

        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "[DLP/EXEC] Blocked UNKNOWN volume process (Strict Mode): PID=%p Status=0x%08X\n",
            ProcessId,
            (ULONG)STATUS_ACCESS_DENIED
        );
    } else {
        // Chế độ mặc định (Permissive Mode): Cho phép để an toàn tránh chặn nhầm tiến trình hệ thống,
        // nhưng ghi log cảnh báo để theo dõi trong giai đoạn kiểm thử VM.
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "[DLP/EXEC] Allowed UNKNOWN volume process (Permissive Mode): PID=%p\n",
            ProcessId
        );
    }
}
