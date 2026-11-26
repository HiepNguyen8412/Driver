#include "DlpDriver.h"

//
// Khởi tạo biến toàn cục
//
DLP_GLOBAL_DATA g_DlpData;

//
// Bảng ánh xạ Callback cho các hoạt động I/O (Operation Callbacks)
//
CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    {
        IRP_MJ_CREATE,
        0,
        DlpPreCreate,
        NULL
    },
    {
        IRP_MJ_WRITE,
        0,
        DlpPreWrite,
        NULL
    },
    {
        IRP_MJ_READ,
        0,
        DlpPreRead,
        NULL
    },
    {
        IRP_MJ_SET_INFORMATION,
        0,
        DlpPreSetInformation,
        NULL
    },
    {
        IRP_MJ_SET_VOLUME_INFORMATION,
        0,
        DlpPreMetadataMutation,
        NULL
    },
    {
        IRP_MJ_SET_QUOTA,
        0,
        DlpPreMetadataMutation,
        NULL
    },
    {
        IRP_MJ_FILE_SYSTEM_CONTROL,
        0,
        DlpPreFileSystemControl,
        NULL
    },
    {
        IRP_MJ_SET_EA,
        0,
        DlpPreMetadataMutation,
        NULL
    },
    {
        IRP_MJ_SET_SECURITY,
        0,
        DlpPreMetadataMutation,
        NULL
    },
    {
        IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION,
        0,
        DlpPreAcquireForSectionSynchronization,
        NULL
    },
    {
        IRP_MJ_OPERATION_END
    }
};

//
// Định nghĩa các Context được sử dụng bởi Minifilter
//
CONST FLT_CONTEXT_REGISTRATION Contexts[] = {
    {
        FLT_VOLUME_CONTEXT,
        0,
        DlpContextCleanup,
        USB_VOLUME_CONTEXT_SIZE,
        DLP_POOL_TAG
    },
    {
        FLT_CONTEXT_END
    }
};

//
// Bảng đăng ký Minifilter với Filter Manager
//
CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),           // Size
    FLT_REGISTRATION_VERSION,           // Version
    FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP, // Flags - Chặn service-stop unload
    Contexts,                           // Contexts
    Callbacks,                          // Operation callbacks
    DlpFilterUnload,                    // FilterUnload
    DlpInstanceSetup,                   // InstanceSetup
    DlpInstanceQueryTeardown,           // InstanceQueryTeardown
    DlpInstanceTeardownStart,           // InstanceTeardownStart
    NULL,                               // InstanceTeardownComplete
    NULL,                               // GenerateFileName
    NULL,                               // NormalizeNameComponent
    NULL                                // NormalizeContextCleanup
};

//
// Xác định tên Volume hệ thống (\SystemRoot, thường là C:) bằng cách mở thư mục \SystemRoot
// để Kernel tự phân giải mọi lớp symlink (\SystemRoot -> \Device\BootDevice\WINDOWS -> \Device\HarddiskVolumeX)
// Loai tru volume chua SystemRoot khoi F5. Day KHONG phai chung cu bus SATA/NVMe.
//
NTSTATUS
DlpInitSystemVolumeInfo(VOID)
{
    UNICODE_STRING sysRootPath = RTL_CONSTANT_STRING(L"\\SystemRoot");
    OBJECT_ATTRIBUTES objAttr;
    IO_STATUS_BLOCK ioStatus = { 0 };
    HANDLE dirHandle = NULL;
    PFILE_OBJECT fileObj = NULL;
    PFLT_VOLUME sysVolume = NULL;
    NTSTATUS status;

    g_DlpData.SystemVolumeVerified = FALSE;
    g_DlpData.SystemVolumeName[0] = L'\0';

    InitializeObjectAttributes(
        &objAttr,
        &sysRootPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        NULL
    );

    status = ZwOpenFile(
        &dirHandle,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objAttr,
        &ioStatus,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT
    );

    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] DlpInitSystemVolumeInfo: ZwOpenFile(\\SystemRoot) that bai: 0x%08X\n", status);
        return status;
    }

    status = ObReferenceObjectByHandle(
        dirHandle,
        0,
        *IoFileObjectType,
        KernelMode,
        (PVOID*)&fileObj,
        NULL
    );
    ZwClose(dirHandle);

    if (!NT_SUCCESS(status) || fileObj == NULL) {
        DbgPrint("[DLP] DlpInitSystemVolumeInfo: ObReferenceObjectByHandle that bai: 0x%08X\n", status);
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }

    // Cách 1: Truy xuất trực tiếp PFLT_VOLUME và RealDeviceName qua Filter Manager
    if (g_DlpData.FilterHandle != NULL) {
        status = FltGetVolumeFromFileObject(g_DlpData.FilterHandle, fileObj, &sysVolume);
        if (NT_SUCCESS(status) && sysVolume != NULL) {
            ULONG lenRet = 0;
            status = FltGetVolumeProperties(sysVolume, NULL, 0, &lenRet);
            if ((status == STATUS_BUFFER_TOO_SMALL || status == STATUS_BUFFER_OVERFLOW) &&
                lenRet >= sizeof(FLT_VOLUME_PROPERTIES)) {
                PFLT_VOLUME_PROPERTIES props = (PFLT_VOLUME_PROPERTIES)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED, lenRet, DLP_POOL_TAG);
                if (props != NULL) {
                    status = FltGetVolumeProperties(sysVolume, props, lenRet, &lenRet);
                    if (NT_SUCCESS(status) &&
                        props->RealDeviceName.Buffer != NULL &&
                        props->RealDeviceName.Length > 0 &&
                        (props->RealDeviceName.Length % sizeof(WCHAR)) == 0) {
                        ULONG chars = props->RealDeviceName.Length / sizeof(WCHAR);
                        if (chars > 0 && chars < ARRAYSIZE(g_DlpData.SystemVolumeName)) {
                            RtlCopyMemory(g_DlpData.SystemVolumeName,
                                          props->RealDeviceName.Buffer,
                                          chars * sizeof(WCHAR));
                            g_DlpData.SystemVolumeName[chars] = L'\0';
                            g_DlpData.SystemVolumeVerified = TRUE;
                        }
                    }
                    ExFreePoolWithTag(props, DLP_POOL_TAG);
                } else {
                    status = STATUS_INSUFFICIENT_RESOURCES;
                }
            }
            FltObjectDereference(sysVolume);
            sysVolume = NULL;
        }
    }

    // Cách 2 (Fallback): Chỉ truy vấn Object Name từ Vpb->RealDevice; không tin
    // fileObj->DeviceObject (có thể là FS CDO như \FileSystem\Ntfs).
    if (!g_DlpData.SystemVolumeVerified) {
        PDEVICE_OBJECT targetDev = (fileObj->Vpb != NULL && fileObj->Vpb->RealDevice != NULL)
            ? fileObj->Vpb->RealDevice
            : NULL;

        if (targetDev != NULL) {
            ULONG lenRet = 0;
            status = ObQueryNameString(targetDev, NULL, 0, &lenRet);
            if ((status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL) &&
                lenRet > sizeof(OBJECT_NAME_INFORMATION)) {
                POBJECT_NAME_INFORMATION nameInfo = (POBJECT_NAME_INFORMATION)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED, lenRet, DLP_POOL_TAG);
                if (nameInfo != NULL) {
                    status = ObQueryNameString(targetDev, nameInfo, lenRet, &lenRet);
                    if (NT_SUCCESS(status) &&
                        nameInfo->Name.Buffer != NULL &&
                        nameInfo->Name.Length > 0 &&
                        (nameInfo->Name.Length % sizeof(WCHAR)) == 0) {
                        ULONG chars = nameInfo->Name.Length / sizeof(WCHAR);
                        if (chars > 0 && chars < ARRAYSIZE(g_DlpData.SystemVolumeName)) {
                            RtlCopyMemory(g_DlpData.SystemVolumeName,
                                          nameInfo->Name.Buffer,
                                          chars * sizeof(WCHAR));
                            g_DlpData.SystemVolumeName[chars] = L'\0';
                            g_DlpData.SystemVolumeVerified = TRUE;
                        }
                    }
                    ExFreePoolWithTag(nameInfo, DLP_POOL_TAG);
                } else {
                    status = STATUS_INSUFFICIENT_RESOURCES;
                }
            }
        }
    }

    ObDereferenceObject(fileObj);

    if (g_DlpData.SystemVolumeVerified) {
        DbgPrint("[DLP] Phat hien SystemRoot Volume: %ws (F5 out-of-scope; physical origin unverified)\n",
            g_DlpData.SystemVolumeName);
        return STATUS_SUCCESS;
    }

    DbgPrint("[DLP] CANH BAO: Khong xac minh duoc System Volume canonical! Status: 0x%08X\n", status);
    return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
}

//
// Điểm khởi đầu chính của Minifilter Driver (DriverEntry)
//
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR secDesc = NULL;
    OBJECT_ATTRIBUTES objAttr;
    UNICODE_STRING portName;

    DbgPrint("[DLP] Dang khoi dong USB DLP Minifilter Driver...\n");

    //
    // Khởi tạo dữ liệu toàn cục
    //
    RtlZeroMemory(&g_DlpData, sizeof(DLP_GLOBAL_DATA));
    InterlockedExchange(&g_DlpData.EnableDlpBlocking, TRUE);      // Mặc định bật bảo vệ.
    InterlockedExchange(&g_DlpData.BlockFileOpen, FALSE);         // Read-only by default; allow read opens
    InterlockedExchange(&g_DlpData.PolicyGeneration, 0);
    InterlockedExchange64(&g_DlpData.GlobalPolicyState,
                          DLP_PACK_GLOBAL_POLICY(TRUE, 0));
    InterlockedExchange(&g_DlpData.EnableUsbExecutionBlock, FALSE); // Feature 2: Mac dinh OFF trong giai doan kiem thu VM
    InterlockedExchange(&g_DlpData.DeniedUsbExecutions, 0);
    InterlockedExchange(&g_DlpData.DeniedPeExecutions, 0);
    InterlockedExchange(&g_DlpData.DeniedScriptExecutions, 0);
    InterlockedExchange(&g_DlpData.ExecutionVolumeLookupFailures, 0);
    InterlockedExchange(&g_DlpData.ExecutionUnknownVolumeCount, 0);
    InterlockedExchange(&g_DlpData.BlockUnknownVolumesOnExec, FALSE); // Mặc định Permissive để chống chặn nhầm
    g_DlpData.ProcessNotifyRegistered = FALSE;
    KeInitializeSpinLock(&g_DlpData.ClientPortLock);
    ExInitializeFastMutex(&g_DlpData.VolumeListLock);
    KeInitializeMutex(&g_DlpData.PolicyMutex, 0);
    DlpF5Initialize(); // OFF by default; F1/F2 retain V3.3 behavior.
    DlpClassificationQueueInitialize();

    //
    // 1. Đăng ký Minifilter với Filter Manager
    //
    status = FltRegisterFilter(
        DriverObject,
        &FilterRegistration,
        &g_DlpData.FilterHandle
    );

    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] FltRegisterFilter that bai! Status: 0x%08X\n", status);
        return status;
    }

    // Xác định chính xác tên Volume hệ thống (\SystemRoot -> \Device\HarddiskVolumeX)
    // Phải hoàn tất trước FltStartFiltering() để DlpInstanceSetup nhận diện ngay ổ C:
    DlpInitSystemVolumeInfo();

    // F5 v0.6: restore validated persistent whitelist BEFORE starting I/O.
    // If corrupt/missing, keep F5 Disabled; never block boot from registry.
    DlpF5LoadPersistentPolicy(RegistryPath);

    //
    // 2. Thiết lập Communication Port để giao tiếp User-Mode Service/GUI
    //
    status = FltBuildDefaultSecurityDescriptor(&secDesc, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] FltBuildDefaultSecurityDescriptor that bai! Status: 0x%08X\n", status);
        DlpClassificationQueueStop();
        FltUnregisterFilter(g_DlpData.FilterHandle);
        g_DlpData.FilterHandle = NULL;
        return status;
    }

    RtlInitUnicodeString(&portName, DLP_PORT_NAME);
    InitializeObjectAttributes(
        &objAttr,
        &portName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        secDesc
    );

    status = FltCreateCommunicationPort(
        g_DlpData.FilterHandle,
        &g_DlpData.ServerPort,
        &objAttr,
        NULL,
        DlpPortConnectNotify,
        DlpPortDisconnectNotify,
        DlpPortMessageNotify,
        DLP_MAX_CLIENT_PORTS // Cho phep toi da 32 ket noi dong thoi (khop mang ClientPorts)
    );

    FltFreeSecurityDescriptor(secDesc);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] FltCreateCommunicationPort that bai! Status: 0x%08X\n", status);
        DlpClassificationQueueStop();
        FltUnregisterFilter(g_DlpData.FilterHandle);
        g_DlpData.FilterHandle = NULL;
        return status;
    }

    //
    // 3. Bắt đầu lắng nghe và chặn lọc I/O
    //
    status = FltStartFiltering(g_DlpData.FilterHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] FltStartFiltering that bai! Status: 0x%08X\n", status);
        FltCloseCommunicationPort(g_DlpData.ServerPort);
        g_DlpData.ServerPort = NULL;
        DlpClassificationQueueStop();
        FltUnregisterFilter(g_DlpData.FilterHandle);
        g_DlpData.FilterHandle = NULL;
        return status;
    }

    //
    // 4. Dang ky Process Creation Callback sau khi Minifilter da khoi dong thanh cong.
    //
    status = PsSetCreateProcessNotifyRoutineEx(
        DlpProcessCreateNotifyEx,
        FALSE
    );

    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP/EXEC] Register callback failed: 0x%08X\n", (ULONG)status);

        // Don dep nhung resource da khoi tao theo dung thu tu teardown:
        // dong server port, dung queue cho phan loai, roi FltUnregisterFilter
        // (FltUnregisterFilter se goi DlpPortDisconnectNotify dong moi client port).
        if (g_DlpData.ServerPort != NULL) {
            FltCloseCommunicationPort(g_DlpData.ServerPort);
            g_DlpData.ServerPort = NULL;
        }
        DlpClassificationQueueStop();
        FltUnregisterFilter(g_DlpData.FilterHandle);
        g_DlpData.FilterHandle = NULL;

        return status;
    }

    g_DlpData.ProcessNotifyRegistered = TRUE;
    DbgPrint("[DLP/EXEC] Process callback registered.\n");

    DbgPrint("[DLP] USB DLP Minifilter Driver da san sang va dang loc I/O!\n");
    return STATUS_SUCCESS;
}

//
// Giải phóng và dọn dẹp khi Driver được dỡ bỏ (Unload)
//
NTSTATUS
DlpFilterUnload(
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
)
{
    // Đây là đường unload do Filter Manager yêu cầu; gỡ callback trước khi giải phóng code.
    UNREFERENCED_PARAMETER(Flags);

    DbgPrint("[DLP] Dang go bo USB DLP Minifilter Driver...\n");

    // 0. Huy Process Creation Callback truoc khi don dep cac tai nguyen khac
    if (g_DlpData.ProcessNotifyRegistered) {
        NTSTATUS removeStatus = PsSetCreateProcessNotifyRoutineEx(
            DlpProcessCreateNotifyEx,
            TRUE
        );

        if (!NT_SUCCESS(removeStatus)) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "[DLP/EXEC] Callback removal failed: 0x%08X\n",
                (ULONG)removeStatus
            );

            // Khong unregister filter va khong giai phong
            // tai nguyen ma callback co the van su dung.
            return STATUS_FLT_DO_NOT_DETACH;
        }

        g_DlpData.ProcessNotifyRegistered = FALSE;
    }

    // 1. Đóng Server Communication Port trước để ngăn kết nối mới phát sinh trong lúc unload
    if (g_DlpData.ServerPort != NULL) {
        FltCloseCommunicationPort(g_DlpData.ServerPort);
        g_DlpData.ServerPort = NULL;
    }

    // 2. Dừng hàng đợi phân loại trước khi FltUnregisterFilter tháo instance
    DlpClassificationQueueStop(); // Drop waiting references before unregister.

    // 3. Hủy đăng ký Filter khỏi Filter Manager (chờ mọi callback/work item hoàn tất
    // và gọi DlpPortDisconnectNotify đóng an toàn mọi ClientPort khi FilterHandle còn hợp lệ)
    if (g_DlpData.FilterHandle != NULL) {
        FltUnregisterFilter(g_DlpData.FilterHandle);
        g_DlpData.FilterHandle = NULL;
    }

    DbgPrint("[DLP] Driver da duoc go bo an toan.\n");
    return STATUS_SUCCESS;
}
