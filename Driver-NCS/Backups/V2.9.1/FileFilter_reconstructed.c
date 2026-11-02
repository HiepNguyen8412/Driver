#include "DlpDriver.h"

//
// ============================================================================
// MODULE TÍNH NĂNG 1: NGĂN CHẶN RÒ RỈ DỮ LIỆU QUA USB (DATA LEAK PREVENTION)
// ============================================================================
//

//
// Nhận diện các tệp tin tạm của Office (Atomic Save)
//
BOOLEAN
DlpIsOfficeTempFile(
    _In_ PCUNICODE_STRING FileName
)
{
    if (FileName == NULL || FileName->Buffer == NULL || FileName->Length < 2 * sizeof(WCHAR)) {
        return FALSE;
    }

    PWCHAR buf = FileName->Buffer;
    USHORT charCount = FileName->Length / sizeof(WCHAR);

    LONG i;
    LONG lastSlash = -1;
    for (i = charCount - 1; i >= 0; i--) {
        if (buf[i] == L'\\') {
            lastSlash = i;
            break;
        }
    }

    PWCHAR baseName = (lastSlash >= 0) ? &buf[lastSlash + 1] : buf;
    USHORT baseLen = charCount - (USHORT)(lastSlash + 1);

    if (baseLen >= 2 && baseName[0] == L'~' && baseName[1] == L'$') {
        return TRUE;
    }

    if (baseLen >= 4) {
        if (baseName[baseLen - 4] == L'.' &&
            (baseName[baseLen - 3] == L't' || baseName[baseLen - 3] == L'T') &&
            (baseName[baseLen - 2] == L'm' || baseName[baseLen - 2] == L'M') &&
            (baseName[baseLen - 1] == L'p' || baseName[baseLen - 1] == L'P')) {
            return TRUE;
        }
    }

    return FALSE;
}

//
// Động cơ Rollback: Hủy việc mở file và xóa sạch file mới vừa được tạo trên USB
//
NTSTATUS
DlpPerformFileRollback(
    _In_ PFLT_INSTANCE Instance,
    _In_ PFILE_OBJECT FileObject,
    _In_ PUNICODE_STRING FileName,
    _In_ ACCESS_MASK DesiredAccess,
    _Inout_ PUSB_VOLUME_CONTEXT VolContext
)
{
    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN deletedViaDirectHandle = FALSE;

    //
    // NHÁNH 1: Nếu handle của ứng dụng vốn đã có quyền DELETE
    //
    if (DesiredAccess & DELETE) {
        FILE_DISPOSITION_INFORMATION dispInfo;
        dispInfo.DeleteFile = TRUE;

        status = FltSetInformationFile(
            Instance,
            FileObject,
            &dispInfo,
            sizeof(FILE_DISPOSITION_INFORMATION),
            FileDispositionInformation
        );

        if (NT_SUCCESS(status)) {
            deletedViaDirectHandle = TRUE;
        }
    }

    //
    // Hủy handle mở file của ứng dụng gọi
    //
    FltCancelFileOpen(Instance, FileObject);

    //
    // NHÁNH 2: Mở lồng một kernel handle bằng FltCreateFileEx2 với IO_IGNORE_SHARE_ACCESS_CHECK
    //
    if (!deletedViaDirectHandle) {
        if (KeGetCurrentIrql() == PASSIVE_LEVEL && FileName != NULL && FileName->Buffer != NULL) {
            OBJECT_ATTRIBUTES objAttr;
            InitializeObjectAttributes(
                &objAttr,
                FileName,
                OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                NULL,
                NULL
            );

            IO_STATUS_BLOCK ioStatusBlock;
            HANDLE deleteHandle = NULL;
            PFILE_OBJECT deleteFileObject = NULL;

            status = FltCreateFileEx2(
                g_DlpData.FilterHandle,
                Instance,
                &deleteHandle,
                &deleteFileObject,
                DELETE | SYNCHRONIZE,
                &objAttr,
                &ioStatusBlock,
                NULL,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_DELETE_ON_CLOSE,
                NULL,
                0,
                IO_IGNORE_SHARE_ACCESS_CHECK,
                NULL
            );

            if (NT_SUCCESS(status)) {
                FltClose(deleteHandle);
                ObDereferenceObject(deleteFileObject);
            }
        }
    }

    //
    // BƯỚC XÁC MINH (Verification Probe)
    //
    BOOLEAN fileStillExists = TRUE;
    if (KeGetCurrentIrql() == PASSIVE_LEVEL && FileName != NULL) {
        OBJECT_ATTRIBUTES verifyAttr;
        InitializeObjectAttributes(
            &verifyAttr,
            FileName,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            NULL,
            NULL
        );

        HANDLE verifyHandle = NULL;
        IO_STATUS_BLOCK verifyIoStatus;
        NTSTATUS verifyStatus = FltCreateFile(
            g_DlpData.FilterHandle,
            Instance,
            &verifyHandle,
            FILE_READ_ATTRIBUTES,
            &verifyAttr,
            &verifyIoStatus,
            NULL,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
            NULL,
            0,
            0
        );

        if (NT_SUCCESS(verifyStatus)) {
            fileStillExists = TRUE;
            FltClose(verifyHandle);
        } else if (verifyStatus == STATUS_OBJECT_NAME_NOT_FOUND ||
                   verifyStatus == STATUS_OBJECT_PATH_NOT_FOUND ||
                   verifyStatus == STATUS_NO_SUCH_FILE) {
            fileStillExists = FALSE;
        }
    }

    //
    // CƠ CHẾ LEO THANG (Escalation Engine)
    //
    if (fileStillExists) {
        ExAcquireFastMutex(&VolContext->Lock);
        VolContext->RollbackFailureCount++;
        DbgPrint("[DLP] CANH BAO: Rollback that bai tren Volume %ws! So lan loi: %u\n",
            VolContext->VolumeName, VolContext->RollbackFailureCount);

        if (VolContext->RollbackFailureCount >= DLP_MAX_ROLLBACK_FAILURES) {
            VolContext->IsLockedReadOnly = TRUE;
            DbgPrint("[DLP] LEO THANG: Khoa toan bo USB Volume %ws thanh READ-ONLY de chong ro ri du lieu!\n",
                VolContext->VolumeName);
            
            DlpSendNotificationToUserMode(DlpNotifyVolumeLockedReadOnly, PsGetCurrentProcessId(), FileName, STATUS_MEDIA_WRITE_PROTECTED);
        } else {
            DlpSendNotificationToUserMode(DlpNotifyRollbackFailed, PsGetCurrentProcessId(), FileName, STATUS_UNSUCCESSFUL);
        }
        ExReleaseFastMutex(&VolContext->Lock);
        
        return STATUS_UNSUCCESSFUL;
    }

    return STATUS_SUCCESS;
}

//
// Pre-Create Callback: Lọc và chặn trước các ý định tạo mới, ghi sửa hoặc mở file trên USB
//
FLT_PREOP_CALLBACK_STATUS
DlpPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    PUSB_VOLUME_CONTEXT volContext = NULL;
    NTSTATUS status;

    status = FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volContext);
    if (!NT_SUCCESS(status) || volContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Kiểm tra xem volume có phải là USB hay không (kể cả volume được UserMode đăng ký muộn)
    if (!volContext->IsUsbVolume) {
        if (DlpIsVolumeNameProtected(volContext->VolumeName)) {
            volContext->IsUsbVolume = TRUE;
        } else {
            FltReleaseContext(volContext);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    ULONG createOptions = Data->Iopb->Parameters.Create.Options;
    ULONG disposition = (createOptions >> 24) & 0x000000FF;
    BOOLEAN createsOrModifies = (disposition == FILE_CREATE ||
        disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF ||
        disposition == FILE_SUPERSEDE);

    if (volContext->IsLockedReadOnly) {
        if (createsOrModifies || (createOptions & FILE_DELETE_ON_CLOSE) != 0) {
            FltReleaseContext(volContext);
            Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
    }

    HANDLE currentPid = PsGetProcessId(IoThreadToProcess(Data->Thread));

    // Kiểm tra công tắc GUI: Nếu tính năng bảo vệ đang TẮT -> Cho qua toàn bộ
    if (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) == 0) {
        FltReleaseContext(volContext);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 1. Chặn tuyệt đối tạo mới file/thư mục, ghi đè, hoặc đánh dấu xóa khi đóng (ÁP DỤNG CHO CẢ 2 CHẾ ĐỘ)
    if (createsOrModifies || (createOptions & FILE_DELETE_ON_CLOSE) != 0) {
        PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
        FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);

        FltReleaseContext(volContext);
        Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
        Data->IoStatus.Information = 0;

        DlpSendNotificationToUserMode(
            DlpNotifyFileBlocked,
            currentPid,
            (nameInfo != NULL) ? &nameInfo->Name : NULL,
            STATUS_MEDIA_WRITE_PROTECTED
        );

        if (nameInfo != NULL) {
            FltReleaseFileNameInformation(nameInfo);
        }

        return FLT_PREOP_COMPLETE;
    }

    // 2. Cho phép mở THƯ MỤC: Người dùng vào được bên trong USB và duyệt thư mục con
    BOOLEAN isExplicitDir = ((createOptions & FILE_DIRECTORY_FILE) != 0);
    BOOLEAN isRoot = FALSE;
    if (Data->Iopb->TargetFileObject != NULL) {
        UNICODE_STRING* pName = &Data->Iopb->TargetFileObject->FileName;
        if (pName->Length == 0 || (pName->Length == sizeof(WCHAR) && pName->Buffer != NULL && pName->Buffer[0] == L'\\')) {
            isRoot = TRUE;
        }
    }

    if (isExplicitDir || isRoot) {
        // Cho phép mở thư mục để duyệt bên trong USB
        FltReleaseContext(volContext);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 3. Phân biệt theo chế độ bảo vệ: Khóa mở file (Lockdown) vs Chỉ đọc (Read-Only)
    BOOLEAN blockFileOpen = (InterlockedCompareExchange(&g_DlpData.BlockFileOpen, 0, 0) != 0);

    if (blockFileOpen) {
        // =========================================================================
        // CHẾ ĐỘ 1: KHÓA MỞ FILE HOÀN TOÀN (TOTAL LOCKDOWN)
        // Không cho phép bất kỳ ứng dụng nào mở file trên USB
        // =========================================================================
        if ((createOptions & FILE_NON_DIRECTORY_FILE) != 0) {
            PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
            FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);

            FltReleaseContext(volContext);
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;

            DlpSendNotificationToUserMode(
                DlpNotifyFileBlocked,
                currentPid,
                (nameInfo != NULL) ? &nameInfo->Name : NULL,
                STATUS_ACCESS_DENIED
            );

            if (nameInfo != NULL) {
                FltReleaseFileNameInformation(nameInfo);
            }

            return FLT_PREOP_COMPLETE;
        }

        // Đối với các trường hợp chưa rõ là File hay Thư mục:
        // Đồng bộ xuống Post-Create để kiểm tra chính xác qua FltIsDirectory
        FltReleaseContext(volContext);
        return FLT_PREOP_SYNCHRONIZE;
    } else {
        // =========================================================================
        // CHẾ ĐỘ 2: CHỈ ĐỌC (READ-ONLY MODE)
        // Cho phép mở xem và đọc nội dung file thoải mái!
        // Nhưng nếu yêu cầu quyền GHI / SỬA / XÓA -> CHẶN NGAY LẬP TỨC!
        // =========================================================================
        ACCESS_MASK desiredAccess = 0;
        if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
            desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
        }

        BOOLEAN requestsWrite = ((desiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER)) != 0);
        if (requestsWrite) {
            PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
            FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);

            FltReleaseContext(volContext);
            Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
            Data->IoStatus.Information = 0;

            DlpSendNotificationToUserMode(
                DlpNotifyFileBlocked,
                currentPid,
                (nameInfo != NULL) ? &nameInfo->Name : NULL,
                STATUS_MEDIA_WRITE_PROTECTED
            );

            if (nameInfo != NULL) {
                FltReleaseFileNameInformation(nameInfo);
            }

            return FLT_PREOP_COMPLETE;
        }

        // Quyền đọc thông thường -> Đồng bộ xuống Post-Create để đảm bảo không tạo mới
        FltReleaseContext(volContext);
        return FLT_PREOP_SYNCHRONIZE;
    }
}

//
// Post-Create Callback: Bắt quả tang file mới (Rollback) và thực thi chính sách mở file
//
FLT_POSTOP_CALLBACK_STATUS
DlpPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    PUSB_VOLUME_CONTEXT volContext = NULL;
    NTSTATUS status = FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volContext);
    if (!NT_SUCCESS(status) || volContext == NULL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!volContext->IsUsbVolume) {
        if (DlpIsVolumeNameProtected(volContext->VolumeName)) {
            volContext->IsUsbVolume = TRUE;
        } else {
            FltReleaseContext(volContext);
            return FLT_POSTOP_FINISHED_PROCESSING;
        }
    }

    if (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) == 0) {
        FltReleaseContext(volContext);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    HANDLE currentPid = PsGetProcessId(IoThreadToProcess(Data->Thread));

    // BƯỚC 1: KIỂM TRA CHÍNH XÁC: Tệp tin này có vừa mới được tạo ra trên đĩa không?
    if (Data->IoStatus.Information == FILE_CREATED) {
        PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
        FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);

        ACCESS_MASK desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;

        status = DlpPerformFileRollback(
            FltObjects->Instance,
            FltObjects->FileObject,
            (nameInfo != NULL) ? &nameInfo->Name : NULL,
            desiredAccess,
            volContext
        );

        if (NT_SUCCESS(status)) {
            DlpSendNotificationToUserMode(
                DlpNotifyFileBlocked,
                currentPid,
                (nameInfo != NULL) ? &nameInfo->Name : NULL,
                STATUS_MEDIA_WRITE_PROTECTED
            );
        }

        if (nameInfo != NULL) {
            FltReleaseFileNameInformation(nameInfo);
        }

        FltReleaseContext(volContext);

        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;

        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    // BƯỚC 2: NẾU Ở CHẾ ĐỘ KHÓA MỞ FILE (BlockFileOpen == TRUE):
    // KIỂM TRA ĐỐI TƯỢNG VỪA MỞ CÓ PHẢI LÀ FILE (KHÔNG PHẢI THƯ MỤC):
    BOOLEAN blockFileOpen = (InterlockedCompareExchange(&g_DlpData.BlockFileOpen, 0, 0) != 0);
    if (blockFileOpen) {
        BOOLEAN isDir = FALSE;
        status = FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDir);
        if (NT_SUCCESS(status) && !isDir) {
            PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
            FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);

            // Hủy handle vừa mở của tiến trình
            FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);

            DlpSendNotificationToUserMode(
                DlpNotifyFileBlocked,
                currentPid,
                (nameInfo != NULL) ? &nameInfo->Name : NULL,
                STATUS_ACCESS_DENIED
            );

            if (nameInfo != NULL) {
                FltReleaseFileNameInformation(nameInfo);
            }

            FltReleaseContext(volContext);

            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;

            return FLT_POSTOP_FINISHED_PROCESSING;
        }
    }

    // Nếu ở chế độ Chỉ đọc, hoặc đối tượng là thư mục -> Cho phép mở bình thường
    FltReleaseContext(volContext);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

//
// Pre-SetInformation: Chặn đổi tên, xóa hoặc thay đổi kích thước file trên USB
//
FLT_PREOP_CALLBACK_STATUS
DlpPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    PUSB_VOLUME_CONTEXT volContext = NULL;
    NTSTATUS status;

    status = FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volContext);
    if (!NT_SUCCESS(status) || volContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!volContext->IsUsbVolume) {
        if (DlpIsVolumeNameProtected(volContext->VolumeName)) {
            volContext->IsUsbVolume = TRUE;
        } else {
            FltReleaseContext(volContext);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    HANDLE currentPid = PsGetProcessId(IoThreadToProcess(Data->Thread));

    // Nếu tính năng đang TẮT từ GUI -> Cho phép đổi tên/xóa bình thường
    if (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) == 0) {
        FltReleaseContext(volContext);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Chặn Fast I/O, ép I/O Manager dùng IRP
    if ((Data->Flags & FLTFL_CALLBACK_DATA_FAST_IO_OPERATION) != 0) {
        FltReleaseContext(volContext);
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);

    FltReleaseContext(volContext);
    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;

    DlpSendNotificationToUserMode(
        DlpNotifyFileBlocked,
        currentPid,
        (nameInfo != NULL) ? &nameInfo->Name : NULL,
        STATUS_MEDIA_WRITE_PROTECTED
    );

    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    return FLT_PREOP_COMPLETE;
}

//
// Pre-Write: Chặn ghi dữ liệu trực tiếp xuống USB khi tính năng bảo vệ đang BẬT
//
FLT_PREOP_CALLBACK_STATUS
DlpPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    PUSB_VOLUME_CONTEXT volContext = NULL;
    NTSTATUS status;

    status = FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volContext);
    if (!NT_SUCCESS(status) || volContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!volContext->IsUsbVolume) {
        if (DlpIsVolumeNameProtected(volContext->VolumeName)) {
            volContext->IsUsbVolume = TRUE;
        } else {
            FltReleaseContext(volContext);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    HANDLE currentPid = PsGetProcessId(IoThreadToProcess(Data->Thread));
    if (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) == 0) {
        FltReleaseContext(volContext);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if ((Data->Flags & FLTFL_CALLBACK_DATA_FAST_IO_OPERATION) != 0) {
        FltReleaseContext(volContext);
        return FLT_PREOP_DISALLOW_FASTIO;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);

    FltReleaseContext(volContext);
    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;

    DlpSendNotificationToUserMode(
        DlpNotifyFileBlocked,
        currentPid,
        (nameInfo != NULL) ? &nameInfo->Name : NULL,
        STATUS_MEDIA_WRITE_PROTECTED
    );

    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    return FLT_PREOP_COMPLETE;
}

//
// Chặn tạo Memory-Mapped Section ghi đè dữ liệu lên file
//
FLT_PREOP_CALLBACK_STATUS
DlpPreAcquireForSectionSynchronization(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType != SyncTypeCreateSection) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ULONG protection = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection;
    if ((protection & (PAGE_READWRITE | PAGE_WRITECOPY |
                       PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PUSB_VOLUME_CONTEXT volContext = NULL;
    NTSTATUS status = FltGetVolumeContext(
        FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volContext);
    if (!NT_SUCCESS(status) || volContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    BOOLEAN isProtected = volContext->IsUsbVolume || DlpIsVolumeNameProtected(volContext->VolumeName);
    BOOLEAN deny = isProtected &&
        InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0;
    FltReleaseContext(volContext);

    if (!deny) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

//
// Chặn chỉnh sửa Extended Attributes (EA) và Security Descriptors
//
FLT_PREOP_CALLBACK_STATUS
DlpPreMetadataMutation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    PUSB_VOLUME_CONTEXT volContext = NULL;
    NTSTATUS status = FltGetVolumeContext(
        FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT *)&volContext);
    if (!NT_SUCCESS(status) || volContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    BOOLEAN isProtected = volContext->IsUsbVolume || DlpIsVolumeNameProtected(volContext->VolumeName);
    BOOLEAN deny = isProtected &&
        InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0;
    FltReleaseContext(volContext);

    if (!deny) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    Data->IoStatus.Status = STATUS_MEDIA_WRITE_PROTECTED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}
