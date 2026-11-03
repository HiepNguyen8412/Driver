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

    pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (NT_SUCCESS(FltGetFileNameInformation(
        Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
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

    //
    // Xử lý phân loại Volume nếu Volume còn ở trạng thái DlpVolumeUnknown:
    // 1. Phân loại tức thì Non-blocking (0ms, không IRP, không chờ I/O) qua Stack Inspection nếu có driver USBSTOR/UASPStor.
    // 2. Nếu chưa thể xác định trong 0ms, đưa toàn bộ việc truy vấn storage ra system worker thread ngoài đường I/O.
    // TUYỆT ĐỐI không gọi storage IOCTL đồng bộ chờ lâu trong PreCreate để tránh reentrancy và làm treo (stall) ứng dụng.
    //
    {
        PUSB_VOLUME_CONTEXT volCtx = NULL;
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volCtx)) && volCtx != NULL) {
            LONG64 state = InterlockedCompareExchange64(&volCtx->CombinedPolicyState, 0, 0);
            if (DLP_EXTRACT_TYPE(state) == DlpVolumeUnknown) {
                DLP_VOLUME_TYPE fastType = DlpClassifyVolumeNonBlocking(FltObjects->Volume);
                if (fastType != DlpVolumeUnknown) {
                    BOOLEAN masterEnabled = (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0);
                    LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);

                    KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive, KernelMode, FALSE, NULL);
                    currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
                    masterEnabled = (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0);
                    DlpCommitClassifiedTypeLocked(volCtx, fastType, currentGen, masterEnabled);
                    KeReleaseMutex(&g_DlpData.PolicyMutex, FALSE);
                } else {
                    // Chuyển toàn bộ việc truy vấn storage ra worker bất đồng bộ ngoài đường I/O
                    DlpQueueClassificationWorkerIfUnknown(FltObjects, volCtx);
                }
            }
            FltReleaseContext(volCtx);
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
        DlpNotifyDeniedBestEffort(Data, STATUS_ACCESS_DENIED);
        PUSB_VOLUME_CONTEXT ctx = NULL;
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
            InterlockedIncrement(&ctx->DeniedOpens);
            FltReleaseContext(ctx);
        }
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
    _In_ FLT_POST_OPERATION_FLAGS Flags
)
{
    BOOLEAN isDir = FALSE;
    BOOLEAN shouldDeny = FALSE;
    NTSTATUS dirStatus;
    ULONG createOptions;
    PUSB_VOLUME_CONTEXT ctx = NULL;

    UNREFERENCED_PARAMETER(CompletionContext);

    // Teardown: chỉ cleanup, không xử lý policy.
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(Data->IoStatus.Status) ||
        Data->IoStatus.Status == STATUS_REPARSE ||
        FltObjects->FileObject == NULL)
    {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (InterlockedCompareExchange(&g_DlpData.BlockFileOpen, 0, 0) == 0 ||
        !DlpPolicyApplies(FltObjects))
    {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    // Telemetry: ghi nhận số lần PostCreate được gọi trên USB volume đang được bảo vệ
    if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT*)&ctx)) && ctx != NULL) {
        InterlockedIncrement(&ctx->PostCreateCalls);
        FltReleaseContext(ctx);
        ctx = NULL;
    }

    BOOLEAN knownType = FALSE;
    NTSTATUS queryStatus = STATUS_UNSUCCESSFUL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    UNICODE_STRING unknownName;
    PUNICODE_STRING pName;

    RtlInitUnicodeString(&unknownName, L"<unknown>");
    if (KeGetCurrentIrql() == PASSIVE_LEVEL &&
        NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        (VOID)FltParseFileNameInformation(nameInfo);
        pName = &nameInfo->Name;
    } else {
        pName = &unknownName;
    }

    createOptions = Data->Iopb->Parameters.Create.Options;

    dirStatus = FltIsDirectory(
        FltObjects->FileObject,
        FltObjects->Instance,
        &isDir
    );

    if (NT_SUCCESS(dirStatus)) {
        knownType = TRUE;
    }
    else if (IoGetTopLevelIrp() == NULL && !KeAreAllApcsDisabled()) {
        FILE_STANDARD_INFORMATION stdInfo = { 0 };

        queryStatus = FltQueryInformationFile(
            FltObjects->Instance,
            FltObjects->FileObject,
            &stdInfo,
            sizeof(stdInfo),
            FileStandardInformation,
            NULL
        );

        if (NT_SUCCESS(queryStatus)) {
            isDir = (stdInfo.Directory != FALSE);
            knownType = TRUE;
        }
    }

    // Dùng flags rõ ràng khi hai API chưa xác minh được (an toàn cho thư mục)
    if (!knownType) {
        if (FlagOn(createOptions, FILE_DIRECTORY_FILE)) {
            isDir = TRUE;
            knownType = TRUE;
        }
        else if (FlagOn(createOptions, FILE_NON_DIRECTORY_FILE)) {
            isDir = FALSE;
            knownType = TRUE;
        }
    }

    // P0: Ghi log cảnh báo riêng khi không xác định được loại đối tượng (nhánh fail-open)
    // Lưu ý WDK: %wZ chỉ an toàn tuyệt đối khi IRQL == PASSIVE_LEVEL
    if (!knownType) {
        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            DbgPrint("[DLP-FAIL-OPEN] PostCreate unknown object type (fail-open): file='%wZ', PID=%p, dirStatus=0x%08X, queryStatus=0x%08X, Opts=0x%08X\n",
                pName,
                (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data),
                dirStatus,
                queryStatus,
                createOptions);
        } else {
            DbgPrint("[DLP-FAIL-OPEN] PostCreate unknown object type (fail-open): IRQL=%lu, PID=%p, dirStatus=0x%08X, queryStatus=0x%08X, Opts=0x%08X\n",
                (ULONG)KeGetCurrentIrql(),
                (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data),
                dirStatus,
                queryStatus,
                createOptions);
        }
    }

    shouldDeny = knownType && !isDir;

    // Telemetry DbgPrint chi tiết để trace chính xác trong DebugView nếu cần chẩn đoán sâu (an toàn IRQL)
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        DbgPrint("[DLP] PostCreate: file='%wZ', dirStatus=0x%08X (isDir=%d), queryStatus=0x%08X, known=%d, Opts=0x%08X, FO_Flags=0x%08X (FO_HANDLE=%d), deny=%d\n",
            pName,
            dirStatus, isDir ? 1 : 0, queryStatus, knownType ? 1 : 0, createOptions,
            FltObjects->FileObject->Flags,
            FlagOn(FltObjects->FileObject->Flags, FO_HANDLE_CREATED) ? 1 : 0,
            shouldDeny ? 1 : 0);
    } else {
        DbgPrint("[DLP] PostCreate: IRQL=%lu, dirStatus=0x%08X (isDir=%d), queryStatus=0x%08X, known=%d, Opts=0x%08X, FO_Flags=0x%08X (FO_HANDLE=%d), deny=%d\n",
            (ULONG)KeGetCurrentIrql(),
            dirStatus, isDir ? 1 : 0, queryStatus, knownType ? 1 : 0, createOptions,
            FltObjects->FileObject->Flags,
            FlagOn(FltObjects->FileObject->Flags, FO_HANDLE_CREATED) ? 1 : 0,
            shouldDeny ? 1 : 0);
    }

    if (!shouldDeny) {
        if (nameInfo != NULL) {
            FltReleaseFileNameInformation(nameInfo);
        }
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    // P1: Kiểm tra và log rõ ràng nếu handle đã được tạo (chuẩn Microsoft WDK)
    if (FlagOn(FltObjects->FileObject->Flags, FO_HANDLE_CREATED))
    {
        if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
            DbgPrint("[DLP-HANDLE-CREATED] PostCreate cannot cancel (FO_HANDLE_CREATED is set): file='%wZ', PID=%p, FO_Flags=0x%08X\n",
                pName,
                (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data),
                FltObjects->FileObject->Flags);
        } else {
            DbgPrint("[DLP-HANDLE-CREATED] PostCreate cannot cancel (FO_HANDLE_CREATED is set): IRQL=%lu, PID=%p, FO_Flags=0x%08X\n",
                (ULONG)KeGetCurrentIrql(),
                (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data),
                FltObjects->FileObject->Flags);
        }
        if (nameInfo != NULL) {
            FltReleaseFileNameInformation(nameInfo);
        }
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    //
    // FltCancelFileOpen trả về VOID; log ghi nhận đã kích hoạt hàm hủy mở (invoked)
    //
    FltCancelFileOpen(
        FltObjects->Instance,
        FltObjects->FileObject
    );

    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;

    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        DbgPrint("[DLP-CANCEL-OPEN] PostCreate cancel open invoked: file='%wZ', PID=%p\n",
            pName,
            (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data));
    } else {
        DbgPrint("[DLP-CANCEL-OPEN] PostCreate cancel open invoked: IRQL=%lu, PID=%p\n",
            (ULONG)KeGetCurrentIrql(),
            (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data));
    }

    if (NT_SUCCESS(FltGetVolumeContext(
            FltObjects->Filter,
            FltObjects->Volume,
            (PFLT_CONTEXT*)&ctx)) &&
        ctx != NULL)
    {
        InterlockedIncrement(&ctx->DeniedOpens);
        FltReleaseContext(ctx);
    }

    DlpNotifyDeniedBestEffort(Data, STATUS_ACCESS_DENIED);

    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}

//
// Lớp 2 — Chặn đọc nội dung file khi chế độ Lockdown BẬT (IRP_MJ_READ)
//
// Ngăn chặn việc đọc dữ liệu file của người dùng/ứng dụng trên USB:
// 1. Nếu handle đã tồn tại trước khi Lockdown bật, hoặc lọt qua lớp create.
// 2. Chặn Fast I/O ngay từ đầu bằng cách trả về FLT_PREOP_DISALLOW_FASTIO.
// 3. Fail-closed: Chặn IRP Read của người dùng (Non-Paging Read) bằng STATUS_ACCESS_DENIED
//    trừ khi đối tượng được xác nhận chính xác là Thư mục.
// 4. Tuân thủ nghiêm ngặt chuẩn Microsoft WDK: TUYỆT ĐỐI KHÔNG chặn Paging I/O (IRP_PAGING_IO)
//    để bảo toàn tính toàn vẹn của Memory Manager và Cache Manager.
// 5. Bảo toàn cho phép đọc thư mục và paging file hệ thống.
//
FLT_PREOP_CALLBACK_STATUS
DlpPreRead(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    *CompletionContext = NULL;

    //
    // 1. Kiểm tra chính sách: Chỉ áp dụng trên volume USB được bảo vệ
    //
    if (!DlpPolicyApplies(FltObjects)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // 2. Kiểm tra chế độ Lockdown:
    // Nếu Lockdown TẮT (chế độ Read-Only hoặc Protection OFF): Cho phép đọc bình thường!
    //
    if (InterlockedCompareExchange(&g_DlpData.BlockFileOpen, 0, 0) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // 3. Bảo vệ tính toàn vẹn của Kernel & Memory Manager (WDK P0 Rule):
    // Tuyệt đối KHÔNG chặn paging I/O (IRP_PAGING_IO). Paging I/O phục vụ Cache Manager
    // và Memory Manager. Việc từ chối paging read có thể gây lỗi page-in, bugcheck
    // hoặc bất ổn định hệ thống.
    //
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // 4. Khi Lockdown BẬT: Lớp 2 - Chặn đọc nội dung file của người dùng
    //
    if (FltObjects->FileObject == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Không can thiệp tập tin hoán trang hệ thống
    if (FsRtlIsPagingFile(FltObjects->FileObject)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // 5. P1: Xử lý Fast I/O ĐẨY LÊN ĐẦU (trước mọi truy vấn loại đối tượng và IRQL):
    // Trả về FLT_PREOP_DISALLOW_FASTIO để từ chối Fast I/O một cách an toàn và hợp lệ
    // theo đúng giao thức WDK Cache Manager, buộc I/O Manager fallback về đường IRP chuẩn.
    // Việc này ngăn ngừa hoàn toàn nguy cơ Fast I/O bị lọt do lỗi truy vấn loại đối tượng.
    //
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        DbgPrint("[DLP-READ-FASTIO] Disallowing Fast I/O on USB read, PID=%p\n",
            (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data));
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    //
    // 6. Truy xuất tên file an toàn để log chẩn đoán
    //
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    UNICODE_STRING unknownName;
    PUNICODE_STRING pName;

    RtlInitUnicodeString(&unknownName, L"<unknown>");
    if (KeGetCurrentIrql() == PASSIVE_LEVEL &&
        NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        (VOID)FltParseFileNameInformation(nameInfo);
        pName = &nameInfo->Name;
    } else {
        pName = &unknownName;
    }

    //
    // 7. Kiểm tra loại đối tượng:
    // Tuyệt đối không can thiệp nếu là thư mục (để Explorer duyệt cấu trúc bình thường).
    // Tại IRQL <= APC_LEVEL trên non-paging IRP read path, gọi FltIsDirectory là an toàn.
    //
    BOOLEAN isDir = FALSE;
    NTSTATUS dirStatus = STATUS_UNSUCCESSFUL;

    if (KeGetCurrentIrql() <= APC_LEVEL) {
        dirStatus = FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDir);
    } else {
        DbgPrint("[DLP-READ-IRQL] DlpPreRead at IRQL > APC_LEVEL (IRQL=%d), PID=%p\n",
            KeGetCurrentIrql(), (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data));
    }

    if (NT_SUCCESS(dirStatus) && isDir) {
        // Đối tượng được xác nhận chắc chắn là thư mục -> Cho phép đọc cấu trúc thư mục
        if (nameInfo != NULL) {
            FltReleaseFileNameInformation(nameInfo);
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // 8. P1: Chặn các thao tác đọc dữ liệu file của người dùng / ứng dụng (Fail-closed Non-Paging User Read):
    // Trong chế độ Lockdown, nếu đối tượng không được xác nhận là thư mục (là file hoặc FltIsDirectory thất bại),
    // chặn triệt để bằng STATUS_ACCESS_DENIED để ngăn rò rỉ dữ liệu.
    //
    PUSB_VOLUME_CONTEXT ctx = NULL;
    if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
        InterlockedIncrement(&ctx->DeniedReads);
        FltReleaseContext(ctx);
    }

    // Lưu ý WDK: %wZ chỉ an toàn tuyệt đối khi IRQL == PASSIVE_LEVEL
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        DbgPrint("[DLP-READ-DENY] Non-paging read blocked: file='%wZ', PID=%p, dirStatus=0x%08X, isDir=%d\n",
            pName,
            (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data),
            dirStatus,
            isDir ? 1 : 0);
    } else {
        DbgPrint("[DLP-READ-DENY] Non-paging read blocked: IRQL=%lu, PID=%p, dirStatus=0x%08X, isDir=%d\n",
            (ULONG)KeGetCurrentIrql(),
            (PVOID)(ULONG_PTR)FltGetRequestorProcessId(Data),
            dirStatus,
            isDir ? 1 : 0);
    }

    DlpNotifyDeniedBestEffort(Data, STATUS_ACCESS_DENIED);

    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;

    return FLT_PREOP_COMPLETE;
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
