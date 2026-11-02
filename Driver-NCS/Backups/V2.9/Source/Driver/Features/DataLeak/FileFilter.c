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
DlpNotifyDeniedBestEffort(_In_ PFLT_CALLBACK_DATA Data)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    HANDLE pid;

    // Prototype only: the existing notification sender is synchronous (500 ms).
    // Never execute it on a paging path or at raised IRQL.
    if (KeGetCurrentIrql() != PASSIVE_LEVEL ||
        (Data->Iopb->IrpFlags & IRP_PAGING_IO) != 0) {
        return;
    }

    pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (NT_SUCCESS(FltGetFileNameInformation(
        Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        DlpSendNotificationToUserMode(DlpNotifyFileBlocked, pid,
                                      &nameInfo->Name, STATUS_MEDIA_WRITE_PROTECTED);
        FltReleaseFileNameInformation(nameInfo);
    } else {
        DlpSendNotificationToUserMode(DlpNotifyFileBlocked, pid,
                                      NULL, STATUS_MEDIA_WRITE_PROTECTED);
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

FLT_PREOP_CALLBACK_STATUS
DlpPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG options, disposition;
    ACCESS_MASK desiredAccess;
    PIO_SECURITY_CONTEXT securityContext;
    BOOLEAN blockFileOpen;

    *CompletionContext = NULL;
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
        DlpNotifyDeniedBestEffort(Data);
        return DlpDeny(Data, FltObjects);
    }

    blockFileOpen = (InterlockedCompareExchange(&g_DlpData.BlockFileOpen, 0, 0) != 0);
    if (!blockFileOpen) {
        // Read-only: read-only opens also work for files and directories.
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Optional legacy lockdown mode: don't block directory browsing.
    if ((options & FILE_DIRECTORY_FILE) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if ((options & FILE_NON_DIRECTORY_FILE) != 0) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    // Unspecified object type: determine in PostCreate, never delete/rollback.
    // Với IRP_MJ_CREATE, Filter Manager bảo đảm PostCreate luôn chạy ở PASSIVE_LEVEL,
    // do đó dùng FLT_PREOP_SUCCESS_WITH_CALLBACK theo chuẩn Microsoft Learn để tối ưu hiệu năng.
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS
DlpPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    BOOLEAN isDir = FALSE;
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE ||
        InterlockedCompareExchange(&g_DlpData.BlockFileOpen, 0, 0) == 0 ||
        !DlpPolicyApplies(FltObjects)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (NT_SUCCESS(FltIsDirectory(FltObjects->FileObject,
                                  FltObjects->Instance, &isDir)) && !isDir) {
        // Appropriate only in PostCreate before any handle has been made.
        FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS
DlpPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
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
    DlpNotifyDeniedBestEffort(Data);
    return DlpDeny(Data, FltObjects);
}

FLT_PREOP_CALLBACK_STATUS
DlpPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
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
    DlpNotifyDeniedBestEffort(Data);
    return DlpDeny(Data, FltObjects); // Includes cached/noncached/paging writes.
}

FLT_PREOP_CALLBACK_STATUS
DlpPreMetadataMutation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    DlpNotifyDeniedBestEffort(Data);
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
        DlpNotifyDeniedBestEffort(Data);
        return DlpDeny(Data, FltObjects);
    default:
        // Not a comprehensive FSCTL whitelist! Extend for your Windows/FS matrix.
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
}
