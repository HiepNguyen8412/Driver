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
        DlpPostCreate
    },
    {
        IRP_MJ_READ,
        0,
        DlpPreRead,
        NULL
    },
    {
        IRP_MJ_WRITE,
        0,
        DlpPreWrite,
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
    NULL,                               // InstanceTeardownStart
    NULL,                               // InstanceTeardownComplete
    NULL,                               // GenerateFileName
    NULL,                               // NormalizeNameComponent
    NULL                                // NormalizeContextCleanup
};

//
// Điểm khởi đầu chính của Minifilter Driver (DriverEntry)
//
NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
)
{
    UNREFERENCED_PARAMETER(RegistryPath);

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
    InterlockedExchange(&g_DlpData.EnableUsbExecutionBlock, FALSE); // Feature 2: Mac dinh OFF trong giai doan kiem thu VM
    InterlockedExchange(&g_DlpData.DeniedUsbExecutions, 0);
    InterlockedExchange(&g_DlpData.ExecutionVolumeLookupFailures, 0);
    InterlockedExchange(&g_DlpData.ExecutionUnknownVolumeCount, 0);
    InterlockedExchange(&g_DlpData.BlockUnknownVolumesOnExec, FALSE); // Mặc định Permissive để chống chặn nhầm
    g_DlpData.ProcessNotifyRegistered = FALSE;
    ExInitializeFastMutex(&g_DlpData.VolumeListLock);
    KeInitializeMutex(&g_DlpData.PolicyMutex, 0);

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

    //
    // 2. Thiết lập Communication Port để giao tiếp User-Mode Service/GUI
    //
    status = FltBuildDefaultSecurityDescriptor(&secDesc, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] FltBuildDefaultSecurityDescriptor that bai! Status: 0x%08X\n", status);
        FltUnregisterFilter(g_DlpData.FilterHandle);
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
        32 // Cho phep toi da 32 ket noi dong thoi (ho tro ket noi lai tuc thi khong lo bi ngat)
    );

    FltFreeSecurityDescriptor(secDesc);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] FltCreateCommunicationPort that bai! Status: 0x%08X\n", status);
        FltUnregisterFilter(g_DlpData.FilterHandle);
        return status;
    }

    //
    // 3. Bắt đầu lắng nghe và chặn lọc I/O
    //
    status = FltStartFiltering(g_DlpData.FilterHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrint("[DLP] FltStartFiltering that bai! Status: 0x%08X\n", status);
        FltCloseCommunicationPort(g_DlpData.ServerPort);
        FltUnregisterFilter(g_DlpData.FilterHandle);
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

        // Don dep nhung resource da khoi tao.
        if (g_DlpData.ServerPort != NULL) {
            FltCloseCommunicationPort(g_DlpData.ServerPort);
            g_DlpData.ServerPort = NULL;
        }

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

    // 1. Đóng kết nối ClientPort nếu còn mở (giải phóng ngay lập tức kết nối tới GUI/CLI)
    PFLT_PORT client = (PFLT_PORT)InterlockedExchangePointer((PVOID*)&g_DlpData.ClientPort, NULL);
    if (client != NULL) {
        FltCloseClientPort(g_DlpData.FilterHandle, &client);
    }

    // 2. Đóng Server Communication Port
    if (g_DlpData.ServerPort != NULL) {
        FltCloseCommunicationPort(g_DlpData.ServerPort);
        g_DlpData.ServerPort = NULL;
    }

    // 3. Hủy đăng ký Filter khỏi Filter Manager
    if (g_DlpData.FilterHandle != NULL) {
        FltUnregisterFilter(g_DlpData.FilterHandle);
        g_DlpData.FilterHandle = NULL;
    }

    DbgPrint("[DLP] Driver da duoc go bo an toan.\n");
    return STATUS_SUCCESS;
}
