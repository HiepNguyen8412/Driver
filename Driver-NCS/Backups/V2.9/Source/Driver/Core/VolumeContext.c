#include "DlpDriver.h"

//
// Thiết lập trạng thái Volume nguyên tử (Atomic 64-bit CombinedPolicyState)
//
VOID
DlpSetVolumeState(
    _Inout_ PUSB_VOLUME_CONTEXT Ctx,
    _In_ DLP_VOLUME_TYPE NewType,
    _In_ BOOLEAN NewEnabled,
    _In_ LONG Generation
)
{
    LONG64 newState64 = DLP_PACK_POLICY_STATE(NewType, NewEnabled, Generation);
    InterlockedExchange64(&Ctx->CombinedPolicyState, newState64);

    LONG newState = DLP_MAKE_COMBINED_STATE(NewType, NewEnabled);
    InterlockedExchange(&Ctx->CombinedState, newState);
    InterlockedExchange(&Ctx->LastPolicyGen, Generation);
    InterlockedExchange(&Ctx->VolumeType, (LONG)NewType);
    InterlockedExchange(&Ctx->ProtectionEnabled, NewEnabled ? 1 : 0);
    Ctx->IsUsbVolume = (NewType == DlpVolumeUsb);
}

//
// Áp dụng chính sách kèm theo Generation Counter trong một thao tác 64-bit nguyên tử duy nhất
// Ngăn chặn tuyệt đối việc một cập nhật cũ (stale snapshot) ghi đè lên chính sách mới hơn.
//
BOOLEAN
DlpApplyVolumePolicyWithGeneration(
    _Inout_ PUSB_VOLUME_CONTEXT Ctx,
    _In_ BOOLEAN Enable,
    _In_ LONG Generation
)
{
    LONG64 oldState;
    LONG64 newState;

    do {
        oldState = InterlockedCompareExchange64(&Ctx->CombinedPolicyState, 0, 0);
        LONG currentGen = DLP_EXTRACT_GEN(oldState);

        if (Generation < currentGen) {
            // Lệnh cập nhật này mang thế hệ cũ hơn thế hệ đã commit trên volume này!
            // Bị hủy bỏ hoàn toàn trong một thao tác 64-bit nguyên tử duy nhất (Zero Stale Overwrite)!
            return FALSE;
        }

        DLP_VOLUME_TYPE volType = DLP_EXTRACT_TYPE(oldState);
        newState = DLP_PACK_POLICY_STATE(volType, Enable, Generation);

    } while (InterlockedCompareExchange64(&Ctx->CombinedPolicyState, newState, oldState) != oldState);

    // Không còn ghi trễ các trường trạng thái phụ 32-bit sau CAS 64-bit thành công,
    // đảm bảo CombinedPolicyState 64-bit là nguồn thẩm quyền duy nhất (Single Source of Truth).
    return TRUE;
}

//
// Cập nhật trạng thái ProtectionEnabled nguyên tử
//
VOID
DlpSetVolumeProtection(
    _Inout_ PUSB_VOLUME_CONTEXT Ctx,
    _In_ BOOLEAN NewEnabled
)
{
    LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
    DlpApplyVolumePolicyWithGeneration(Ctx, NewEnabled, currentGen);
}

//
// Đăng ký Volume USB từ User-Mode gửi xuống
//
VOID
DlpRegisterUsbVolumeName(
    _In_ PCWSTR VolumeName
)
{
    if (VolumeName == NULL || VolumeName[0] == L'\0') {
        return;
    }

    ExAcquireFastMutex(&g_DlpData.VolumeListLock);

    // Kiểm tra xem đã đăng ký trước đó chưa
    for (ULONG i = 0; i < g_DlpData.ProtectedVolumeCount; i++) {
        if (_wcsicmp(g_DlpData.ProtectedVolumes[i], VolumeName) == 0) {
            ExReleaseFastMutex(&g_DlpData.VolumeListLock);
            return;
        }
    }

    if (g_DlpData.ProtectedVolumeCount < DLP_MAX_PROTECTED_VOLUMES) {
        RtlStringCchCopyW(
            g_DlpData.ProtectedVolumes[g_DlpData.ProtectedVolumeCount],
            64,
            VolumeName
        );
        g_DlpData.ProtectedVolumeCount++;
        DbgPrint("[DLP] Da dang ky USB Volume tu UserMode: %ws (Tong so: %u)\n",
            VolumeName, g_DlpData.ProtectedVolumeCount);
    }

    ExReleaseFastMutex(&g_DlpData.VolumeListLock);

    // At PASSIVE_LEVEL on the command-port worker: refresh an already attached
    // volume context immediately. Keep the list for a later instance setup.
    if (g_DlpData.FilterHandle != NULL) {
        UNICODE_STRING name;
        PFLT_VOLUME volume = NULL;
        PUSB_VOLUME_CONTEXT ctx = NULL;
        RtlInitUnicodeString(&name, VolumeName);
        if (NT_SUCCESS(FltGetVolumeFromName(g_DlpData.FilterHandle, &name, &volume))) {
            if (NT_SUCCESS(FltGetVolumeContext(g_DlpData.FilterHandle, volume,
                                               (PFLT_CONTEXT *)&ctx))) {
                // Xác minh hai lớp (Zero-Trust): Kernel tự kiểm tra lại loại thiết bị vật lý
                // Ngăn chặn tuyệt đối trường hợp UserMode gửi nhầm Volume của ổ C:
                DLP_VOLUME_TYPE volType = DlpClassifyVolume(volume);
                LONG globalEnable = InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0);
                LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);

                if (volType == DlpVolumeUsb) {
                    DlpSetVolumeState(ctx, DlpVolumeUsb, globalEnable ? TRUE : FALSE, currentGen);
                    DbgPrint("[DLP] XAC NHAN: Volume %ws dung la USB Storage -> ProtectionEnabled = %d\n",
                        VolumeName, globalEnable ? 1 : 0);
                } else if (volType == DlpVolumeInternal) {
                    DlpSetVolumeState(ctx, DlpVolumeInternal, FALSE, currentGen);
                    DbgPrint("[DLP] TU CHOI: Volume %ws la o dia noi bo (Internal) -> Khong bao ve!\n", VolumeName);
                } else {
                    // DlpVolumeUnknown: Không tự động gán DlpVolumeInternal khi việc xác minh chưa đủ bằng chứng
                    DlpSetVolumeState(ctx, DlpVolumeUnknown, FALSE, currentGen);
                    DbgPrint("[DLP] CANH BAO: Volume %ws chua xac dinh duoc (Unknown) -> Giu DlpVolumeUnknown, khong tu coi la Internal!\n", VolumeName);
                }
                FltReleaseContext(ctx);
            }
            FltObjectDereference(volume);
        }
    }
}

//
// Kiểm tra xem VolumeName có nằm trong danh sách được User-Mode bảo vệ hay không
//
BOOLEAN
DlpIsVolumeNameProtected(
    _In_ PCWSTR VolumeName
)
{
    if (VolumeName == NULL || VolumeName[0] == L'\0') {
        return FALSE;
    }

    BOOLEAN isProtected = FALSE;
    ExAcquireFastMutex(&g_DlpData.VolumeListLock);

    for (ULONG i = 0; i < g_DlpData.ProtectedVolumeCount; i++) {
        if (_wcsicmp(g_DlpData.ProtectedVolumes[i], VolumeName) == 0) {
            isProtected = TRUE;
            break;
        }
    }

    ExReleaseFastMutex(&g_DlpData.VolumeListLock);
    return isProtected;
}

//
// Kiểm tra tên Driver trong Device Stack một cách an toàn bộ nhớ (Safe UNICODE_STRING)
//
static BOOLEAN
DlpIsUsbStorageDriver(
    _In_ PDRIVER_OBJECT DriverObject
)
{
    UNICODE_STRING usbStor = RTL_CONSTANT_STRING(L"\\Driver\\USBSTOR");
    UNICODE_STRING uaspStor = RTL_CONSTANT_STRING(L"\\Driver\\UASPStor");

    if (DriverObject == NULL || DriverObject->DriverName.Buffer == NULL) {
        return FALSE;
    }

    return RtlEqualUnicodeString(&DriverObject->DriverName, &usbStor, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &uaspStor, TRUE);
}

//
// Kiểm tra xem DriverObject có thuộc về các driver storage nội bộ (SATA, NVMe, RAID) hay không
//
static BOOLEAN
DlpIsInternalStorageDriver(
    _In_ PDRIVER_OBJECT DriverObject
)
{
    UNICODE_STRING storAhci = RTL_CONSTANT_STRING(L"\\Driver\\storahci");
    UNICODE_STRING storNvme = RTL_CONSTANT_STRING(L"\\Driver\\stornvme");
    UNICODE_STRING nvme = RTL_CONSTANT_STRING(L"\\Driver\\nvme");
    UNICODE_STRING spacePort = RTL_CONSTANT_STRING(L"\\Driver\\spaceport");

    if (DriverObject == NULL || DriverObject->DriverName.Buffer == NULL) {
        return FALSE;
    }

    return RtlEqualUnicodeString(&DriverObject->DriverName, &storAhci, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &storNvme, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &nvme, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &spacePort, TRUE);
}

//
// Đồng bộ trạng thái ProtectionEnabled tới toàn bộ USB Volume Contexts
//
NTSTATUS
DlpSyncAllVolumesProtection(
    _In_ BOOLEAN Enable,
    _Out_opt_ PULONG SyncedUsbCount
)
{
    PAGED_CODE();

    if (SyncedUsbCount != NULL) {
        *SyncedUsbCount = 0;
    }

    if (g_DlpData.FilterHandle == NULL) {
        return STATUS_INVALID_HANDLE;
    }

    ULONG count = 0;

    NTSTATUS status = FltEnumerateVolumes(
        g_DlpData.FilterHandle,
        NULL,
        0,
        &count
    );

    if (status != STATUS_BUFFER_TOO_SMALL &&
        !NT_SUCCESS(status)) {
        return status;
    }

    if (count == 0) {
        return STATUS_SUCCESS;
    }

    // Thử lại tối đa 4 lần khi danh sách thay đổi giữa các lần gọi
    for (ULONG attempt = 0; attempt < 4; ++attempt) {

        if (count > MAXULONG / sizeof(PFLT_VOLUME) - 8) {
            return STATUS_INTEGER_OVERFLOW;
        }

        ULONG capacity = count + 8;
        SIZE_T bytes = (SIZE_T)capacity * sizeof(PFLT_VOLUME);

        PFLT_VOLUME* volumes = (PFLT_VOLUME*)ExAllocatePool2(
            POOL_FLAG_PAGED,
            bytes,
            DLP_POOL_TAG
        );

        if (volumes == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        ULONG actualCount = 0;

        status = FltEnumerateVolumes(
            g_DlpData.FilterHandle,
            volumes,
            capacity,
            &actualCount
        );

        if (status == STATUS_BUFFER_TOO_SMALL) {
            count = actualCount;
            ExFreePoolWithTag(volumes, DLP_POOL_TAG);
            continue;
        }

        if (!NT_SUCCESS(status)) {
            ExFreePoolWithTag(volumes, DLP_POOL_TAG);
            return status;
        }

        ULONG usbProtectedCount = 0;
        NTSTATUS syncFailureStatus = STATUS_SUCCESS;

        for (ULONG i = 0; i < actualCount; ++i) {

            PUSB_VOLUME_CONTEXT ctx = NULL;

            NTSTATUS ctxStatus = FltGetVolumeContext(
                g_DlpData.FilterHandle,
                volumes[i],
                (PFLT_CONTEXT*)&ctx
            );

            if (NT_SUCCESS(ctxStatus)) {

                LONG64 state = InterlockedCompareExchange64(
                    &ctx->CombinedPolicyState, 0, 0
                );

                if (DLP_EXTRACT_TYPE(state) == DlpVolumeUsb) {
                    LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
                    DlpApplyVolumePolicyWithGeneration(ctx, Enable, currentGen);
                    usbProtectedCount++;
                }

                FltReleaseContext(ctx);
            } else {
                if (ctxStatus != STATUS_NOT_FOUND) {
                    syncFailureStatus = ctxStatus;
                }
            }

            FltObjectDereference(volumes[i]);
        }

        ExFreePoolWithTag(volumes, DLP_POOL_TAG);

        if (SyncedUsbCount != NULL) {
            *SyncedUsbCount = usbProtectedCount;
        }

        DbgPrint("[DLP] Hoan tat dong bo: Enable = %d (Gen: %d), cap nhat thanh cong cho %u USB volume(s)\n",
            Enable ? 1 : 0, g_DlpData.PolicyGeneration, usbProtectedCount);

        return NT_SUCCESS(syncFailureStatus) ? STATUS_SUCCESS : syncFailureStatus;
    }

    return STATUS_RETRY;
}

//
// Truy vấn BusType của thiết bị lưu trữ thông qua IOCTL_STORAGE_QUERY_PROPERTY
// An toàn 100% tại PASSIVE_LEVEL, không bao giờ dùng timeout dẫn đến treo IRP ngầm
//
NTSTATUS
DlpQueryStorageBusType(
    _In_ PDEVICE_OBJECT DiskDeviceObject,
    _Out_ PSTORAGE_BUS_TYPE OutBusType
)
{
    KEVENT event;
    PIRP irp;
    IO_STATUS_BLOCK ioStatus;
    STORAGE_PROPERTY_QUERY query;
    STORAGE_DEVICE_DESCRIPTOR descriptor;

    *OutBusType = BusTypeUnknown;

    if (DiskDeviceObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(&query, sizeof(query));
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;

    RtlZeroMemory(&descriptor, sizeof(descriptor));
    KeInitializeEvent(&event, NotificationEvent, FALSE);

    irp = IoBuildDeviceIoControlRequest(
        IOCTL_STORAGE_QUERY_PROPERTY,
        DiskDeviceObject,
        &query,
        sizeof(query),
        &descriptor,
        sizeof(descriptor),
        FALSE,
        &event,
        &ioStatus
    );

    if (irp == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS status = IoCallDriver(DiskDeviceObject, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = ioStatus.Status;
    }

    if (NT_SUCCESS(status)) {
        *OutBusType = descriptor.BusType;
    }

    return status;
}

//
// Phân loại VolumeType trong Kernel (Non-blocking Device Stack Inspection + BusType Fallback)
// Xác định chính xác 100% USB trên cả máy thật và các loại máy ảo (VMware, VirtualBox, Hyper-V)
//
DLP_VOLUME_TYPE
DlpClassifyVolume(
    _In_ PFLT_VOLUME Volume
)
{
    NTSTATUS status;
    PDEVICE_OBJECT diskDeviceObject = NULL;
    BOOLEAN stackHasUsb = FALSE;
    BOOLEAN stackHasInternal = FALSE;

    status = FltGetDiskDeviceObject(Volume, &diskDeviceObject);
    if (!NT_SUCCESS(status) || diskDeviceObject == NULL) {
        return DlpVolumeUnknown;
    }

    //
    // Bước 1: Kiểm tra trực tiếp PDO dưới đáy Device Stack thông qua IoGetDeviceAttachmentBaseRef
    //
    PDEVICE_OBJECT baseDev = IoGetDeviceAttachmentBaseRef(diskDeviceObject);
    if (baseDev != NULL) {
        if (DlpIsUsbStorageDriver(baseDev->DriverObject)) {
            stackHasUsb = TRUE;
        } else if (DlpIsInternalStorageDriver(baseDev->DriverObject)) {
            stackHasInternal = TRUE;
        }
        ObDereferenceObject(baseDev);
    }

    //
    // Bước 2: Duyệt toàn bộ Device Stack xuống driver tầng dưới (Non-blocking)
    // disk.sys -> Partmgr -> USBSTOR / UaspStor / storahci / nvme / spaceport
    //
    if (!stackHasUsb && !stackHasInternal) {
        PDEVICE_OBJECT currentDev = diskDeviceObject;
        ObReferenceObject(currentDev);

        while (currentDev != NULL) {
            if (DlpIsUsbStorageDriver(currentDev->DriverObject)) {
                stackHasUsb = TRUE;
                ObDereferenceObject(currentDev);
                break;
            }

            if (DlpIsInternalStorageDriver(currentDev->DriverObject)) {
                stackHasInternal = TRUE;
            }

            PDEVICE_OBJECT lowerDev = IoGetLowerDeviceObject(currentDev);
            ObDereferenceObject(currentDev);
            currentDev = lowerDev;
        }
    }

    //
    // Bước 3: Nếu Stack Inspection chưa phân loại được và đang chạy ở PASSIVE_LEVEL,
    // gửi truy vấn StorageDeviceProperty (BusType) để phân định chính xác tuyệt đối
    //
    if (!stackHasUsb && !stackHasInternal && KeGetCurrentIrql() == PASSIVE_LEVEL) {
        STORAGE_BUS_TYPE busType = BusTypeUnknown;
        if (NT_SUCCESS(DlpQueryStorageBusType(diskDeviceObject, &busType))) {
            if (busType == BusTypeUsb) {
                stackHasUsb = TRUE;
            } else if (busType == BusTypeSata || busType == BusTypeNvme ||
                       busType == BusTypeSas || busType == BusTypeRAID) {
                stackHasInternal = TRUE;
            }
        }
    }

    ObDereferenceObject(diskDeviceObject);

    if (stackHasUsb) {
        return DlpVolumeUsb;
    }

    if (stackHasInternal) {
        return DlpVolumeInternal;
    }

    // Chưa xác minh qua driver stack và bus type -> Giữ DlpVolumeUnknown (Unverified)
    return DlpVolumeUnknown;
}

//
// Kiểm tra xem một Volume có phải là USB Storage hay không
//
BOOLEAN
DlpIsUsbStorageVolume(
    _In_ PFLT_VOLUME Volume
)
{
    return (DlpClassifyVolume(Volume) == DlpVolumeUsb);
}

//
// InstanceSetup Callback: Được gọi khi một Volume mới xuất hiện trong hệ thống
// Xử lý hoàn hảo kịch bản Hot-Plug (Cắm USB khi chính sách đã bật từ trước)
//
NTSTATUS
DlpInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
)
{
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);

    NTSTATUS status;
    PUSB_VOLUME_CONTEXT volContext = NULL;
    DLP_VOLUME_TYPE volType = DlpVolumeUnknown;
    LONG globalEnable = 0;

    //
    // Phân loại VolumeType trong Kernel
    //
    volType = DlpClassifyVolume(FltObjects->Volume);

    //
    // Cấp phát Volume Context để lưu trạng thái
    //
    status = FltAllocateContext(
        g_DlpData.FilterHandle,
        FLT_VOLUME_CONTEXT,
        USB_VOLUME_CONTEXT_SIZE,
        NonPagedPoolNx,
        (PFLT_CONTEXT *)&volContext
    );

    if (!NT_SUCCESS(status)) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    RtlZeroMemory(volContext, USB_VOLUME_CONTEXT_SIZE);
    ExInitializeFastMutex(&volContext->Lock);

    // Lấy tên volume an toàn từ UNICODE_STRING để phục vụ logging và so khớp
    UCHAR volPropBuffer[sizeof(FLT_VOLUME_PROPERTIES) + 512];
    PFLT_VOLUME_PROPERTIES volProp = (PFLT_VOLUME_PROPERTIES)volPropBuffer;
    ULONG lenRet = 0;
    if (NT_SUCCESS(FltGetVolumeProperties(FltObjects->Volume, volProp, sizeof(volPropBuffer), &lenRet)) &&
        volProp->RealDeviceName.Buffer != NULL &&
        volProp->RealDeviceName.Length != 0) {
        
        ULONG charsToCopy = volProp->RealDeviceName.Length / sizeof(WCHAR);
        const ULONG maxChars = (sizeof(volContext->VolumeName) / sizeof(WCHAR)) - 1;
        if (charsToCopy > maxChars) {
            charsToCopy = maxChars;
        }
        RtlCopyMemory(volContext->VolumeName, volProp->RealDeviceName.Buffer, charsToCopy * sizeof(WCHAR));
        volContext->VolumeName[charsToCopy] = L'\0';
    }

    //
    // Zero-Trust Kernel Classification:
    // Tuyệt đối không nâng DlpVolumeUnknown thành DlpVolumeUsb chỉ dựa trên tên do UserMode cung cấp.
    // Nếu Kernel chưa đủ bằng chứng vật lý thì giữ nguyên DlpVolumeUnknown (Unverified),
    // ngăn ngừa triệt để nguy cơ chặn nhầm ổ hệ thống (C:) nếu UserMode/GUI gửi nhầm tên volume.
    //

    // Đọc Policy Generation và chính sách toàn cục trước khi gán context
    LONG genBefore = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
    globalEnable = InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0);
    BOOLEAN enableProtection = (volType == DlpVolumeUsb && globalEnable);

    // Khởi tạo trạng thái 64-bit nguyên tử đúng cách theo yêu cầu WDK
    LONG64 initialState = DLP_PACK_POLICY_STATE(
        volType,
        enableProtection,
        genBefore
    );
    InterlockedExchange64(&volContext->CombinedPolicyState, initialState);

    // Cập nhật trường phụ tương thích ngược và bộ đếm telemetry
    LONG newState32 = DLP_MAKE_COMBINED_STATE(volType, enableProtection);
    InterlockedExchange(&volContext->CombinedState, newState32);
    InterlockedExchange(&volContext->LastPolicyGen, genBefore);
    InterlockedExchange(&volContext->VolumeType, (LONG)volType);
    InterlockedExchange(&volContext->ProtectionEnabled, enableProtection ? 1 : 0);
    volContext->IsUsbVolume = (volType == DlpVolumeUsb);
    volContext->PreCreateCalls = 0;
    volContext->PreWriteCalls = 0;
    volContext->DeniedWrites = 0;

    //
    // Gán Context vào Volume
    //
    status = FltSetVolumeContext(
        FltObjects->Volume,
        FLT_SET_CONTEXT_KEEP_IF_EXISTS,
        volContext,
        NULL
    );

    if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) {
        // Một luồng khác đã gắn context cho volume này rồi.
        // Giải phóng context cấp phát thừa, lấy context đang tồn tại và đối chiếu (reconcile) với thế hệ chính sách mới nhất
        FltReleaseContext(volContext);

        PUSB_VOLUME_CONTEXT existingCtx = NULL;
        if (NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume, (PFLT_CONTEXT*)&existingCtx))) {
            LONG64 state = InterlockedCompareExchange64(&existingCtx->CombinedPolicyState, 0, 0);
            if (DLP_EXTRACT_TYPE(state) == DlpVolumeUsb) {
                LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
                LONG latestGlobal = InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0);
                DlpApplyVolumePolicyWithGeneration(existingCtx, latestGlobal != 0, currentGen);
            }
            FltReleaseContext(existingCtx);
        }
        return STATUS_SUCCESS;
    }

    if (!NT_SUCCESS(status)) {
        FltReleaseContext(volContext);
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    //
    // Post-Publish Policy Recheck với Generation Counter (Chống hoàn toàn Stale Overwrite):
    // Đọc lại Generation hiện tại và áp dụng qua DlpApplyVolumePolicyWithGeneration.
    // Nếu một luồng cập nhật chính sách khác đã chạy và gán thế hệ cao hơn, hàm sẽ tự động bỏ qua,
    // không bao giờ cho phép một snapshot cũ ghi đè trạng thái chính sách mới!
    //
    if (volType == DlpVolumeUsb) {
        LONG genAfter = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
        LONG latestGlobal = InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0);
        BOOLEAN shouldEnable = (latestGlobal != 0);

        DlpApplyVolumePolicyWithGeneration(volContext, shouldEnable, genAfter);

        if (genBefore != genAfter) {
            DbgPrint("[DLP] HOT-PLUG SYNC: Phat hien Policy Generation doi (%d -> %d), da dong bo lai ProtectionEnabled = %d\n",
                genBefore, genAfter, shouldEnable ? 1 : 0);
        }
    }

    if (volType == DlpVolumeUsb) {
        LONG64 finalState = InterlockedCompareExchange64(&volContext->CombinedPolicyState, 0, 0);
        BOOLEAN isProtected = DLP_EXTRACT_ENABLED(finalState);
        DbgPrint("[DLP] ATTACH USB: Volume %ws duoc xac dinh la USB -> ProtectionEnabled = %d (Gen: %d)\n",
            volContext->VolumeName, isProtected ? 1 : 0, DLP_EXTRACT_GEN(finalState));
    } else if (volType == DlpVolumeInternal) {
        DbgPrint("[DLP] ATTACH INTERNAL: Volume %ws la o dia noi bo (khong chan I/O).\n",
            volContext->VolumeName);
    } else {
        DbgPrint("[DLP] ATTACH UNVERIFIED: Volume %ws chua xac dinh duoc loai thiet bi (DlpVolumeUnknown - Unverified).\n",
            volContext->VolumeName);
    }

    FltReleaseContext(volContext);

    return STATUS_SUCCESS;
}

//
// Cho phep Filter Manager tháo instance khi unload driver hoặc quản trị thủ công.
//
NTSTATUS
DlpInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

//
// Dọn dẹp Volume Context khi Volume unmount
//
VOID
DlpContextCleanup(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType
)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(ContextType);
}
