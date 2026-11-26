#include "DlpDriver.h"

// USB DLP - conservative read-only enforcement (review/test in a VM).
// In read-only mode: only FILE_OPEN without any modifying access is accepted.
// This intentionally sacrifices compatibility with apps that insist on writable
// handles to guarantee that their writable mappings are not granted.

static BOOLEAN
DlpPolicyApplies(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
)
{
    PUSB_VOLUME_CONTEXT ctx = NULL;

    NTSTATUS status = FltGetVolumeContext(
        FltObjects->Filter,
        FltObjects->Volume,
        (PFLT_CONTEXT*)&ctx
    );

    if (!NT_SUCCESS(status) || ctx == NULL) {
        return FALSE;
    }

    LONG64 state = InterlockedCompareExchange64(
        &ctx->CombinedPolicyState,
        0,
        0
    );

    DLP_VOLUME_TYPE type = DLP_EXTRACT_TYPE(state);
    BOOLEAN enabled = (((ULONG)state & DLP_VOL_PROT_ENABLED) != 0);
    BOOLEAN protect = (type == DlpVolumeUsb) && enabled;

    FltReleaseContext(ctx);
    return protect;
}

static FLT_PREOP_CALLBACK_STATUS
DlpDeny(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
)
{
    PUSB_VOLUME_CONTEXT ctx = NULL;
    if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        InterlockedIncrement(&ctx->DeniedWrites);
        FltReleaseContext(ctx);
    }

    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static VOID
DlpNotifyDeniedBestEffort(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ NTSTATUS DenyStatus
)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    HANDLE pid;

    // Gửi sự kiện theo cơ chế best-effort (Timeout = 0, non-blocking).
    // Quyết định chặn I/O của Kernel hoàn toàn độc lập với việc GUI có nhận được sự kiện hay không.
    // Tuyệt đối không thực thi trên paging path hoặc khi IRQL != PASSIVE_LEVEL.
    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        (Data->Iopb->IrpFlags & IRP_PAGING_IO) != 0) {
        return;
    }

    ULONG queryMethod = (IoGetTopLevelIrp() == NULL && !KeAreAllApcsDisabled())
        ? FLT_FILE_NAME_QUERY_DEFAULT
        : FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP;

    pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (NT_SUCCESS(FltGetFileNameInformation(
        Data, FLT_FILE_NAME_OPENED | queryMethod, &nameInfo))) {
        DlpSendNotificationToUserMode(DlpNotifyFileBlocked, pid,
                                      &nameInfo->Name, DenyStatus);
        FltReleaseFileNameInformation(nameInfo);
    } else {
        DlpSendNotificationToUserMode(DlpNotifyFileBlocked, pid,
                                      NULL, DenyStatus);
    }
}

static BOOLEAN
DlpRequestsWriteAccess(_In_ ACCESS_MASK DesiredAccess)
{
    const ACCESS_MASK writeMask =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
        FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE |
        WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL |
        MAXIMUM_ALLOWED;

    return (DesiredAccess & writeMask) != 0;
}

static FLT_PREOP_CALLBACK_STATUS
DlpF5CompleteDenied(_Inout_ PFLT_CALLBACK_DATA Data)
{
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        // Fast I/O phai quay ve IRP path truoc khi hoan tat ACCESS_DENIED.
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

FLT_PREOP_CALLBACK_STATUS
DlpPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG options, disposition;
    ACCESS_MASK desiredAccess;
    PIO_SECURITY_CONTEXT securityContext;

    *CompletionContext = NULL;

    //
    // Xử lý phân loại Volume nếu Volume còn ở trạng thái DlpVolumeUnknown:
    // 1. Phân loại tức thì Non-blocking (0ms, không IRP, không chờ I/O) qua Stack Inspection nếu có driver USBSTOR/UASPStor.
    // 2. Nếu chưa thể xác định trong 0ms, đưa toàn bộ việc truy vấn storage ra system worker thread ngoài đường I/O.
    // TUYỆT ĐỐI không gọi storage IOCTL đồng bộ chờ lâu trong PreCreate để tránh reentrancy và làm treo (stall) ứng dụng.
    //
    if (KeGetCurrentIrql() <= APC_LEVEL) {
        PUSB_VOLUME_CONTEXT volCtx = NULL;
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volCtx)) && volCtx != NULL) {
            LONG64 state = InterlockedCompareExchange64(&volCtx->CombinedPolicyState, 0, 0);
            if (DLP_EXTRACT_TYPE(state) == DlpVolumeUnknown) {
                DLP_VOLUME_TYPE fastType = DlpClassifyVolumeNonBlocking(FltObjects->Volume);
                if (fastType != DlpVolumeUnknown) {
                    if (fastType == DlpVolumeUsb) {
                        InterlockedCompareExchange((volatile LONG*)&volCtx->BusType, (LONG)BusTypeUsb, 0);
                    }

                    KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive, KernelMode, FALSE, NULL);
                    LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
                    BOOLEAN masterEnabled = (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0);
                    DlpCommitClassifiedTypeLocked(volCtx, fastType, currentGen, masterEnabled);
                    KeReleaseMutex(&g_DlpData.PolicyMutex, FALSE);
                }
            }
            // Tu dong phan loai F5 ngay lan I/O dau tien, ke ca F5 Disabled.
            // Work item chi truy van PnP/Storage o system thread; khong doi
            // IOCTL hay thay doi che do F5 trong PreCreate.
            DlpQueueClassificationWorkerIfUnknown(FltObjects, volCtx);
            FltReleaseContext(volCtx);
        }
    }

    if (DlpF5ShouldDeny(Data, FltObjects)) {
        return DlpF5CompleteDenied(Data);
    }

    //
    // Feature 2 (V3.3): Script Host Guard
    // Kiểm tra và ngăn chặn các Script Host (cmd.exe, powershell.exe, wscript.exe...)
    // mở file script trên USB để thực thi.
    //
    {
        FLT_PREOP_CALLBACK_STATUS scriptStatus = DlpScriptHostGuardPreCreate(Data, FltObjects);
        if (scriptStatus == FLT_PREOP_COMPLETE) {
            return FLT_PREOP_COMPLETE;
        }
    }

    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Ghi nhận telemetry counter cuộc gọi Create trên volume USB được bảo vệ
    {
        PUSB_VOLUME_CONTEXT ctx = NULL;
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
            InterlockedIncrement(&ctx->PreCreateCalls);
            FltReleaseContext(ctx);
        }
    }

    options = Data->Iopb->Parameters.Create.Options;
    disposition = (options >> 24) & 0xFF;
    securityContext = Data->Iopb->Parameters.Create.SecurityContext;
    desiredAccess = securityContext ? securityContext->DesiredAccess : MAXIMUM_ALLOWED;

    // Only FILE_OPEN guarantees this create won't create/truncate/supersede.
    // FILE_OPEN_IF is intentionally denied even when the file already exists.
    if (disposition != FILE_OPEN || (options & FILE_DELETE_ON_CLOSE) != 0 ||
        DlpRequestsWriteAccess(desiredAccess)) {
        DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
        return DlpDeny(Data, FltObjects);
    }

    //
    // Chế độ Chống ghi USB (Write-Protection / Read-Only):
    // Cho phép mọi thao tác mở chỉ đọc (FILE_OPEN và không yêu cầu quyền ghi) đối với cả file và thư mục.
    // Các ứng dụng (Word, VS Code, Notepad...) đọc dữ liệu bình thường từ USB.
    //
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
DlpPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    if (DlpF5ShouldDeny(Data, FltObjects)) {
        return DlpF5CompleteDenied(Data);
    }
    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Current file-pointer position does not modify persistent file contents.
    if (Data->Iopb->Parameters.SetFileInformation.FileInformationClass ==
        FilePositionInformation) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Conservative default: deny all other file information changes,
    // including basic attributes, rename, link, delete, EOF and allocation.
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
    return DlpDeny(Data, FltObjects);
}

FLT_PREOP_CALLBACK_STATUS
DlpPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    if (DlpF5ShouldDeny(Data, FltObjects)) {
        return DlpF5CompleteDenied(Data);
    }
    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Ghi nhận telemetry counter cuộc gọi Write trên volume USB được bảo vệ
    {
        PUSB_VOLUME_CONTEXT ctx = NULL;
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
            InterlockedIncrement(&ctx->PreWriteCalls);
            FltReleaseContext(ctx);
        }
    }

    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
    return DlpDeny(Data, FltObjects); // Includes cached/noncached/paging writes.
}

FLT_PREOP_CALLBACK_STATUS
DlpPreRead(_Inout_ PFLT_CALLBACK_DATA Data,
           _In_ PCFLT_RELATED_OBJECTS FltObjects,
           _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    if (DlpF5ShouldDeny(Data, FltObjects)) {
        return DlpF5CompleteDenied(Data);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
DlpPreMetadataMutation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    if (DlpF5ShouldDeny(Data, FltObjects)) {
        return DlpF5CompleteDenied(Data);
    }
    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
    return DlpDeny(Data, FltObjects);
}

FLT_PREOP_CALLBACK_STATUS
DlpPreFileSystemControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG fsctl;
    *CompletionContext = NULL;

    if (Data->Iopb->MinorFunction == IRP_MN_USER_FS_REQUEST ||
        Data->Iopb->MinorFunction == IRP_MN_KERNEL_CALL) {
        fsctl = Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
#ifdef FSCTL_MANAGE_BYPASS_IO
        if (fsctl == FSCTL_MANAGE_BYPASS_IO &&
            DlpF5ShouldVetoBypass(FltObjects)) {
            UNICODE_STRING reason = RTL_CONSTANT_STRING(
                L"Driver-NCS F5: volume may require USB allowlist checks");
            NTSTATUS veto = FltVetoBypassIo(Data, FltObjects,
                                            STATUS_NOT_SUPPORTED, &reason);
            if (veto != STATUS_NOT_SUPPORTED) {
                // As documented by WDK: successful veto completes FSCTL
                // with STATUS_SUCCESS; other errors are propagated.
                Data->IoStatus.Status = veto;
                return FLT_PREOP_COMPLETE;
            }
        }
#endif
    }

    if (DlpF5ShouldDeny(Data, FltObjects)) {
        return DlpF5CompleteDenied(Data);
    }

    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (Data->Iopb->MinorFunction != IRP_MN_USER_FS_REQUEST &&
        Data->Iopb->MinorFunction != IRP_MN_KERNEL_CALL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    fsctl = Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    switch (fsctl) {
    case FSCTL_SET_ZERO_DATA:
    case FSCTL_SET_SPARSE:
    case FSCTL_SET_COMPRESSION:
    case FSCTL_SET_REPARSE_POINT:
    case FSCTL_DELETE_REPARSE_POINT:
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE:
    case FSCTL_OFFLOAD_WRITE:
        DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
        return DlpDeny(Data, FltObjects);
    default:
        // Not a comprehensive FSCTL whitelist! Extend for your Windows/FS matrix.
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
}
