#include "DlpDriver.h"

// USB DLP - conservative read-only enforcement (review/test in a VM).
// In read-only mode: only FILE_OPEN without any modifying access is accepted.
// This intentionally sacrifices compatibility with apps that insist on writable
// handles to guarantee that their writable mappings are not granted.

static BOOLEAN
DlpPolicyAppliesFromContext(
    _In_ PUSB_VOLUME_CONTEXT Ctx
)
{
    LONG64 state = InterlockedCompareExchange64(
        &Ctx->CombinedPolicyState,
        0,
        0
    );

    DLP_VOLUME_TYPE type = DLP_EXTRACT_TYPE(state);
    BOOLEAN enabled = (((ULONG)state & DLP_VOL_PROT_ENABLED) != 0);
    if (type != DlpVolumeUsb || !enabled) {
        return FALSE;
    }

    // Kiểm tra phân quyền chi tiết của thiết bị USB trong Feature 5 Whitelist:
    // - DlpF5PermReadWrite (1) hoặc DlpF5PermFull (2): Cho phép ghi dữ liệu (miễn trừ F1 Write-Protection).
    // - DlpF5PermReadOnly (0): Vẫn duy trì chặn ghi (F1 Write-Protection).
    ULONG perm = DlpF5PermReadOnly;
    if (DlpF5GetVolumeApprovalState(Ctx, &perm)) {
        if (perm == DlpF5PermReadWrite || perm == DlpF5PermFull) {
            return FALSE;
        }
    }

    return TRUE;
}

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

    BOOLEAN protect = DlpPolicyAppliesFromContext(ctx);
    FltReleaseContext(ctx);
    return protect;
}

static FLT_PREOP_CALLBACK_STATUS
DlpDenyWithContext(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_opt_ PUSB_VOLUME_CONTEXT Ctx
)
{
    if (Ctx != NULL) {
        InterlockedIncrement(&Ctx->DeniedWrites);
    }

    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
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

static BOOLEAN
DlpIsMutatingFsctl(_In_ ULONG Fsctl)
{
    // Mọi FSCTL yêu cầu FILE_WRITE_ACCESS (bits 14..15) đều là thao tác ghi/sửa.
    if (((Fsctl >> 14) & FILE_WRITE_ACCESS) != 0) {
        return TRUE;
    }

    switch (Fsctl) {
    case FSCTL_SET_ZERO_DATA:
    case FSCTL_SET_SPARSE:
    case FSCTL_SET_COMPRESSION:
    case FSCTL_SET_REPARSE_POINT:
#ifdef FSCTL_SET_REPARSE_POINT_EX
    case FSCTL_SET_REPARSE_POINT_EX:
#endif
    case FSCTL_DELETE_REPARSE_POINT:
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE:
#ifdef FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX:
#endif
    case FSCTL_OFFLOAD_WRITE:
#ifdef FSCTL_FILE_LEVEL_TRIM
    case FSCTL_FILE_LEVEL_TRIM:
#endif
#ifdef FSCTL_SHUFFLE_FILE
    case FSCTL_SHUFFLE_FILE:
#endif
#ifdef FSCTL_REARRANGE_FILE
    case FSCTL_REARRANGE_FILE:
#endif
#ifdef FSCTL_GHOST_FILE_EXTENTS
    case FSCTL_GHOST_FILE_EXTENTS:
#endif
    case FSCTL_SET_OBJECT_ID:
    case FSCTL_SET_OBJECT_ID_EXTENDED:
    case FSCTL_CREATE_OR_GET_OBJECT_ID:
    case FSCTL_DELETE_OBJECT_ID:
    case FSCTL_SET_ENCRYPTION:
    case FSCTL_WRITE_RAW_ENCRYPTED:
    case FSCTL_MOVE_FILE:
#ifdef FSCTL_SET_EXTERNAL_BACKING
    case FSCTL_SET_EXTERNAL_BACKING:
#endif
#ifdef FSCTL_DELETE_EXTERNAL_BACKING
    case FSCTL_DELETE_EXTERNAL_BACKING:
#endif
#ifdef FSCTL_SPARSE_OVERALLOCATE
    case FSCTL_SPARSE_OVERALLOCATE:
#endif
    case FSCTL_LOCK_VOLUME:
    case FSCTL_DISMOUNT_VOLUME:
    case FSCTL_MARK_VOLUME_DIRTY:
    case FSCTL_EXTEND_VOLUME:
#ifdef FSCTL_SHRINK_VOLUME
    case FSCTL_SHRINK_VOLUME:
#endif
#ifdef FSCTL_SET_PERSISTENT_VOLUME_STATE
    case FSCTL_SET_PERSISTENT_VOLUME_STATE:
#endif
    case FSCTL_CREATE_USN_JOURNAL:
    case FSCTL_DELETE_USN_JOURNAL:
    case FSCTL_WRITE_USN_CLOSE_RECORD:
#ifdef FSCTL_WRITE_USN_REASON
    case FSCTL_WRITE_USN_REASON:
#endif
    case FSCTL_MARK_HANDLE:
#ifdef FSCTL_SET_SHORT_NAME_BEHAVIOR
    case FSCTL_SET_SHORT_NAME_BEHAVIOR:
#endif
#ifdef FSCTL_SET_DEFECT_MANAGEMENT
    case FSCTL_SET_DEFECT_MANAGEMENT:
#endif
#ifdef FSCTL_SET_INTEGRITY_INFORMATION
    case FSCTL_SET_INTEGRITY_INFORMATION:
#endif
#ifdef FSCTL_SET_INTEGRITY_INFORMATION_EX
    case FSCTL_SET_INTEGRITY_INFORMATION_EX:
#endif
#ifdef FSCTL_REPAIR_COPIES
    case FSCTL_REPAIR_COPIES:
#endif
#ifdef FSCTL_CLEAN_VOLUME_METADATA
    case FSCTL_CLEAN_VOLUME_METADATA:
#endif
#ifdef FSCTL_REFS_DEALLOCATE_RANGES
    case FSCTL_REFS_DEALLOCATE_RANGES:
#endif
#ifdef FSCTL_REFS_DEALLOCATE_RANGES_EX
    case FSCTL_REFS_DEALLOCATE_RANGES_EX:
#endif
        return TRUE;
    default:
        return FALSE;
    }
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
    PUSB_VOLUME_CONTEXT volCtx = NULL;

    *CompletionContext = NULL;

    //
    // Xử lý phân loại Volume nếu Volume còn ở trạng thái DlpVolumeUnknown:
    // 1. Phân loại tức thì Non-blocking (0ms, không IRP, không chờ I/O) qua Stack Inspection nếu có driver USBSTOR/UASPStor.
    // 2. Nếu chưa thể xác định trong 0ms, đưa toàn bộ việc truy vấn storage ra system worker thread ngoài đường I/O.
    // TUYỆT ĐỐI không gọi storage IOCTL đồng bộ chờ lâu trong PreCreate để tránh reentrancy và làm treo (stall) ứng dụng.
    //
    if (KeGetCurrentIrql() <= APC_LEVEL) {
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volCtx)) && volCtx != NULL) {
            LONG64 state = InterlockedCompareExchange64(&volCtx->CombinedPolicyState, 0, 0);
            if (DLP_EXTRACT_TYPE(state) == DlpVolumeUnknown) {
                DLP_VOLUME_TYPE fastType = DlpClassifyVolumeNonBlocking(FltObjects->Volume);
                if (fastType != DlpVolumeUnknown) {
                    if (fastType == DlpVolumeUsb) {
                        InterlockedCompareExchange((volatile LONG*)&volCtx->BusType, (LONG)BusTypeUsb, 0);
                    }

                    if (KeGetCurrentIrql() == PASSIVE_LEVEL && !KeAreAllApcsDisabled()) {
                        KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive, KernelMode, FALSE, NULL);
                        LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
                        BOOLEAN masterEnabled = (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0);
                        DlpCommitClassifiedTypeLocked(volCtx, fastType, currentGen, masterEnabled);
                        KeReleaseMutex(&g_DlpData.PolicyMutex, FALSE);
                    }
                }
            }
            // Tu dong phan loai F5 ngay lan I/O dau tien, ke ca F5 Disabled.
            // Work item chi truy van PnP/Storage o system thread; khong doi
            // IOCTL hay thay doi che do F5 trong PreCreate.
            DlpQueueClassificationWorkerIfUnknown(FltObjects, volCtx);
        }
    }

    // Cổng 1 (F5): Whitelist thiết bị USB ở cửa vào
    if (DlpF5ShouldDeny(Data, FltObjects)) {
        if (volCtx != NULL) {
            FltReleaseContext(volCtx);
        }
        return DlpF5CompleteDenied(Data);
    }

    // Cổng 2 (F1): Chống ghi USB phải chạy TRƯỚC ScriptHostGuard (F2) để thao tác
    // tạo/ghi/xóa file script (vd: echo > E:\a.bat, del E:\a.ps1) trả về đúng
    // STATUS_MEDIA_WRITE_PROTECTED và cập nhật đúng DeniedWrites/DlpNotifyFileBlocked.
    BOOLEAN policyApplies = (volCtx != NULL)
        ? DlpPolicyAppliesFromContext(volCtx)
        : DlpPolicyApplies(FltObjects);

    if (policyApplies) {
        if (volCtx != NULL) {
            InterlockedIncrement(&volCtx->PreCreateCalls);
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
            FLT_PREOP_CALLBACK_STATUS denyStatus = (volCtx != NULL)
                ? DlpDenyWithContext(Data, volCtx)
                : DlpDeny(Data, FltObjects);
            if (volCtx != NULL) {
                FltReleaseContext(volCtx);
            }
            return denyStatus;
        }
    }

    if (volCtx != NULL) {
        FltReleaseContext(volCtx);
        volCtx = NULL;
    }

    //
    // Cổng 3 (Feature 2 - V3.3): Script Host Guard
    // Kiểm tra và ngăn chặn các Script Host (cmd.exe, powershell.exe, wscript.exe...)
    // mở file script chỉ đọc/thực thi trên USB.
    //
    {
        FLT_PREOP_CALLBACK_STATUS scriptStatus = DlpScriptHostGuardPreCreate(Data, FltObjects);
        if (scriptStatus == FLT_PREOP_COMPLETE) {
            return FLT_PREOP_COMPLETE;
        }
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

    // Chặn Fast I/O trước khi ghi nhận telemetry để tránh đếm trùng với đường IRP
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    // Ghi nhận telemetry counter cuộc gọi Write trên volume USB được bảo vệ
    {
        PUSB_VOLUME_CONTEXT ctx = NULL;
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
            InterlockedIncrement(&ctx->PreWriteCalls);
            FltReleaseContext(ctx);
        }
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
            (DlpF5ShouldVetoBypass(FltObjects) || DlpPolicyApplies(FltObjects))) {
            if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
                Data->IoStatus.Status = STATUS_NOT_SUPPORTED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            }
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
    if (DlpIsMutatingFsctl(fsctl)) {
        if (FLT_IS_FASTIO_OPERATION(Data)) {
            return FLT_PREOP_DISALLOW_FASTIO;
        }
        DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
        return DlpDeny(Data, FltObjects);
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
DlpPreAcquireForSectionSynchronization(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;

    // Chỉ kiểm tra khi tạo mới section; không chặn SyncTypeOther (flush/teardown).
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType !=
        SyncTypeCreateSection) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Lưu ý WDK: Tuyệt đối KHÔNG trả về FLT_PREOP_DISALLOW_FASTIO cho
    // IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION vì đây là callback không có đường IRP.
    if (DlpF5ShouldDeny(Data, FltObjects)) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    ULONG protection =
        Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    if ((protection & (PAGE_READWRITE | PAGE_WRITECOPY |
                       PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    DlpNotifyDeniedBestEffort(Data, STATUS_MEDIA_WRITE_PROTECTED);
    return DlpDeny(Data, FltObjects);
}
