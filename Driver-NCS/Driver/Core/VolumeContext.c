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
// Tìm kiếm Volume bằng Tên mà KHÔNG mở file / volume (Tránh bị Lockdown chặn STATUS_ACCESS_DENIED)
// Sử dụng FltEnumerateVolumes() và so khớp qua VolumeContext (đã lưu tên \Device\HarddiskVolumeX)
// hoặc FltGetVolumeProperties(). An toàn 100% trong mọi chế độ bảo vệ.
//
NTSTATUS
DlpFindVolumeByName(
    _In_ PCWSTR VolumeName,
    _Out_ PFLT_VOLUME *OutVolume
)
{
    NTSTATUS status;
    ULONG numberVolumes = 0;
    PFLT_VOLUME *volumeList = NULL;
    PFLT_VOLUME matchedVolume = NULL;

    *OutVolume = NULL;

    if (VolumeName == NULL || VolumeName[0] == L'\0' || g_DlpData.FilterHandle == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    BOOLEAN enumerated = FALSE;

    //
    // Vòng lặp cấp phát và liệt kê volume có cơ chế retry tối đa 3 lần
    // Phòng ngừa trường hợp USB được cắm/tháo giữa 2 lần gọi khiến số lượng volume thay đổi.
    //
    for (ULONG retry = 0; retry < 3; retry++) {
        //
        // 1. Thăm dò số lượng volume hiện đang được Filter Manager quản lý
        // Theo chuẩn WDK, khi VolumeList = NULL và VolumeListSize = 0, hàm có thể trả STATUS_SUCCESS
        // hoặc STATUS_BUFFER_TOO_SMALL và điền số lượng volume vào numberVolumes.
        //
        status = FltEnumerateVolumes(g_DlpData.FilterHandle, NULL, 0, &numberVolumes);
        if (!NT_SUCCESS(status) && status != STATUS_BUFFER_TOO_SMALL) {
            return status;
        }

        if (numberVolumes == 0) {
            return STATUS_NOT_FOUND;
        }

        // Kiểm tra an toàn chống tràn số nguyên (integer overflow)
        if (numberVolumes > 1024) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // Cấp phát dư thêm phần tử để phòng ngừa volume mới mount tức thì
        ULONG allocatedCount = numberVolumes + 4;
        SIZE_T allocBytes = (SIZE_T)allocatedCount * sizeof(PFLT_VOLUME);

        volumeList = (PFLT_VOLUME *)ExAllocatePool2(
            POOL_FLAG_NON_PAGED,
            allocBytes,
            DLP_POOL_TAG
        );
        if (volumeList == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        //
        // 2. Liệt kê toàn bộ các volume
        // FltEnumerateVolumes sẽ tăng reference count cho từng volume trong danh sách.
        //
        status = FltEnumerateVolumes(g_DlpData.FilterHandle, volumeList, allocatedCount, &numberVolumes);
        if (status == STATUS_BUFFER_TOO_SMALL) {
            // Danh sách volume tăng lên giữa chừng -> Giải phóng và thử lại với số lượng mới
            ExFreePoolWithTag(volumeList, DLP_POOL_TAG);
            volumeList = NULL;
            continue;
        }

        if (!NT_SUCCESS(status)) {
            ExFreePoolWithTag(volumeList, DLP_POOL_TAG);
            volumeList = NULL;
            return status;
        }

        // Liệt kê thành công, thoát vòng lặp retry
        enumerated = TRUE;
        break;
    }

    if (!enumerated || volumeList == NULL) {
        // Cả 3 lần retry đều gặp STATUS_BUFFER_TOO_SMALL do volume thay đổi dồn dập giữa các lần gọi
        // Đây là lỗi truy vấn tạm thời thất bại (transient failure), không phải volume không tồn tại.
        DbgPrint("[DLP] DlpFindVolumeByName: Truy van tam thoi that bai sau 3 lan retry do danh sach volume thay doi (STATUS_BUFFER_TOO_SMALL)\n");
        return STATUS_BUFFER_TOO_SMALL;
    }

    //
    // 3. So khớp tên Volume mà KHÔNG cần mở volume bằng file I/O
    //
    for (ULONG i = 0; i < numberVolumes; i++) {
        if (matchedVolume == NULL) {
            BOOLEAN isMatch = FALSE;

            // Cách 1: So khớp qua VolumeContext đã gắn sẵn trên volume
            PUSB_VOLUME_CONTEXT ctx = NULL;
            if (NT_SUCCESS(FltGetVolumeContext(g_DlpData.FilterHandle, volumeList[i], (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
                if (_wcsicmp(ctx->VolumeName, VolumeName) == 0) {
                    isMatch = TRUE;
                }
                FltReleaseContext(ctx);
            }

            // Cách 2: Nếu chưa có context, lấy tên qua FltGetVolumeProperties (không sinh IRP_MJ_CREATE)
            if (!isMatch) {
                ULONG bytesNeeded = 0;
                FltGetVolumeProperties(volumeList[i], NULL, 0, &bytesNeeded);
                if (bytesNeeded > 0) {
                    PFLT_VOLUME_PROPERTIES props = (PFLT_VOLUME_PROPERTIES)ExAllocatePool2(
                        POOL_FLAG_NON_PAGED,
                        bytesNeeded,
                        DLP_POOL_TAG
                    );
                    if (props != NULL) {
                        if (NT_SUCCESS(FltGetVolumeProperties(volumeList[i], props, bytesNeeded, &bytesNeeded))) {
                            if (props->RealDeviceName.Buffer != NULL && props->RealDeviceName.Length > 0) {
                                WCHAR devName[64];
                                USHORT chars = props->RealDeviceName.Length / sizeof(WCHAR);
                                if (chars >= 64) chars = 63;
                                RtlCopyMemory(devName, props->RealDeviceName.Buffer, chars * sizeof(WCHAR));
                                devName[chars] = L'\0';

                                if (_wcsicmp(devName, VolumeName) == 0) {
                                    isMatch = TRUE;
                                }
                            }
                        }
                        ExFreePoolWithTag(props, DLP_POOL_TAG);
                    }
                }
            }

            if (isMatch) {
                matchedVolume = volumeList[i];
            }
        }

        //
        // Giải phóng reference của các volume không khớp.
        // Volume khớp được giữ reference và bàn giao cho caller giải phóng.
        //
        if (volumeList[i] != matchedVolume) {
            FltObjectDereference(volumeList[i]);
        }
    }

    ExFreePoolWithTag(volumeList, DLP_POOL_TAG);

    if (matchedVolume != NULL) {
        *OutVolume = matchedVolume;
        return STATUS_SUCCESS;
    }

    return STATUS_NOT_FOUND;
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

    size_t nameLen = 0;
    if (!NT_SUCCESS(RtlStringCchLengthW(VolumeName, 64, &nameLen)) || nameLen == 0) {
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

    BOOLEAN listFull = (g_DlpData.ProtectedVolumeCount >= DLP_MAX_PROTECTED_VOLUMES);
    if (!listFull) {
        if (NT_SUCCESS(RtlStringCchCopyW(
                g_DlpData.ProtectedVolumes[g_DlpData.ProtectedVolumeCount],
                64,
                VolumeName))) {
            g_DlpData.ProtectedVolumeCount++;
            DbgPrint("[DLP] Da dang ky USB Volume tu UserMode: %ws (Tong so: %u)\n",
                VolumeName, g_DlpData.ProtectedVolumeCount);
        }
    }

    ExReleaseFastMutex(&g_DlpData.VolumeListLock);

    // Neu danh sach da day 16 muc, don cac volume da thao khoi he thong (ngoai lock)
    // de tranh tran gioi han vinh vien qua thoi gian hoat dong dai.
    if (listFull && g_DlpData.FilterHandle != NULL) {
        WCHAR snapshot[DLP_MAX_PROTECTED_VOLUMES][64];
        ULONG snapCount = 0;
        BOOLEAN alive[DLP_MAX_PROTECTED_VOLUMES] = { 0 };

        ExAcquireFastMutex(&g_DlpData.VolumeListLock);
        snapCount = g_DlpData.ProtectedVolumeCount;
        if (snapCount > DLP_MAX_PROTECTED_VOLUMES) {
            snapCount = DLP_MAX_PROTECTED_VOLUMES;
        }
        for (ULONG i = 0; i < snapCount; i++) {
            RtlCopyMemory(snapshot[i], g_DlpData.ProtectedVolumes[i], sizeof(snapshot[i]));
        }
        ExReleaseFastMutex(&g_DlpData.VolumeListLock);

        for (ULONG i = 0; i < snapCount; i++) {
            PFLT_VOLUME probeVol = NULL;
            if (NT_SUCCESS(DlpFindVolumeByName(snapshot[i], &probeVol)) && probeVol != NULL) {
                alive[i] = TRUE;
                FltObjectDereference(probeVol);
            }
        }

        ExAcquireFastMutex(&g_DlpData.VolumeListLock);
        ULONG writeIdx = 0;
        for (ULONG i = 0; i < g_DlpData.ProtectedVolumeCount && i < DLP_MAX_PROTECTED_VOLUMES; i++) {
            BOOLEAN keep = TRUE;
            for (ULONG j = 0; j < snapCount; j++) {
                if (!alive[j] && _wcsicmp(g_DlpData.ProtectedVolumes[i], snapshot[j]) == 0) {
                    keep = FALSE;
                    break;
                }
            }
            if (keep) {
                if (writeIdx != i) {
                    RtlCopyMemory(g_DlpData.ProtectedVolumes[writeIdx],
                                  g_DlpData.ProtectedVolumes[i],
                                  sizeof(g_DlpData.ProtectedVolumes[writeIdx]));
                }
                writeIdx++;
            }
        }
        g_DlpData.ProtectedVolumeCount = writeIdx;

        BOOLEAN alreadyPresent = FALSE;
        for (ULONG i = 0; i < g_DlpData.ProtectedVolumeCount; i++) {
            if (_wcsicmp(g_DlpData.ProtectedVolumes[i], VolumeName) == 0) {
                alreadyPresent = TRUE;
                break;
            }
        }
        if (!alreadyPresent && g_DlpData.ProtectedVolumeCount < DLP_MAX_PROTECTED_VOLUMES) {
            if (NT_SUCCESS(RtlStringCchCopyW(
                    g_DlpData.ProtectedVolumes[g_DlpData.ProtectedVolumeCount],
                    64,
                    VolumeName))) {
                g_DlpData.ProtectedVolumeCount++;
            }
        }
        ExReleaseFastMutex(&g_DlpData.VolumeListLock);
    }

    // At PASSIVE_LEVEL on the command-port worker: refresh an already attached
    // volume context immediately mà không mở volume (dùng DlpFindVolumeByName).
    if (g_DlpData.FilterHandle != NULL) {
        PFLT_VOLUME volume = NULL;
        PUSB_VOLUME_CONTEXT ctx = NULL;
        if (NT_SUCCESS(DlpFindVolumeByName(VolumeName, &volume)) && volume != NULL) {
            __try {
                if (NT_SUCCESS(FltGetVolumeContext(g_DlpData.FilterHandle, volume,
                                                   (PFLT_CONTEXT *)&ctx)) && ctx != NULL) {
                    // Xác minh hai lớp (Zero-Trust): Kernel tự kiểm tra lại loại thiết bị vật lý ngoài PolicyMutex
                    // (tránh giữ mutex trong lúc IOCTL storage có thể mất tới 2s).
                    LONG64 currentState = InterlockedCompareExchange64(&ctx->CombinedPolicyState, 0, 0);
                    DLP_VOLUME_TYPE volType = DLP_EXTRACT_TYPE(currentState);
                    STORAGE_BUS_TYPE busType = (STORAGE_BUS_TYPE)InterlockedCompareExchange((volatile LONG*)&ctx->BusType, 0, 0);

                    if (volType == DlpVolumeUnknown || busType == BusTypeUnknown) {
                        DLP_VOLUME_TYPE detectedType = DlpClassifyVolumeWithBus(volume, &busType);
                        if (volType == DlpVolumeUnknown) {
                            volType = detectedType;
                        }
                    }

                    if (busType != BusTypeUnknown) {
                        InterlockedExchange((volatile LONG*)&ctx->BusType, (LONG)busType);
                    }

                    if (volType == DlpVolumeUsb || volType == DlpVolumeInternal) {
                        KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive, KernelMode, FALSE, NULL);
                        LONG currentGen = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
                        LONG globalEnable = InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0);
                        DlpCommitClassifiedTypeLocked(ctx, volType, currentGen, globalEnable != 0);
                        KeReleaseMutex(&g_DlpData.PolicyMutex, FALSE);

                        if (volType == DlpVolumeUsb) {
                            DbgPrint("[DLP] XAC NHAN: Volume %ws dung la USB Storage -> ProtectionEnabled = %d\n",
                                VolumeName, globalEnable ? 1 : 0);
                        } else {
                            DbgPrint("[DLP] TU CHOI: Volume %ws la o dia noi bo (Internal) -> Khong bao ve!\n", VolumeName);
                        }
                    } else {
                        // DlpVolumeUnknown: Không tự động gán khi việc xác minh chưa đủ bằng chứng
                        DbgPrint("[DLP] CANH BAO: Volume %ws chua xac dinh duoc (Unknown) -> Giu DlpVolumeUnknown!\n", VolumeName);
                    }
                    FltReleaseContext(ctx);
                    ctx = NULL;
                }
            }
            __finally {
                if (ctx != NULL) {
                    FltReleaseContext(ctx);
                    ctx = NULL;
                }
                FltObjectDereference(volume);
            }
        }
    }
}

//
// Đọc an toàn số lượng USB volume đã đăng ký dưới VolumeListLock
//
ULONG
DlpGetProtectedVolumeCount(VOID)
{
    ULONG count;
    ExAcquireFastMutex(&g_DlpData.VolumeListLock);
    count = g_DlpData.ProtectedVolumeCount;
    ExReleaseFastMutex(&g_DlpData.VolumeListLock);
    return count;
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
    UNICODE_STRING atapi = RTL_CONSTANT_STRING(L"\\Driver\\atapi");
    UNICODE_STRING intelide = RTL_CONSTANT_STRING(L"\\Driver\\intelide");
    UNICODE_STRING pciide = RTL_CONSTANT_STRING(L"\\Driver\\pciide");
    UNICODE_STRING vstor = RTL_CONSTANT_STRING(L"\\Driver\\vstor");       // VMware Storage
    UNICODE_STRING pvscsi = RTL_CONSTANT_STRING(L"\\Driver\\pvscsi");     // VMware PVSCSI
    UNICODE_STRING lsiSas = RTL_CONSTANT_STRING(L"\\Driver\\LSI_SAS");    // LSI SAS / VMware
    UNICODE_STRING storVsc = RTL_CONSTANT_STRING(L"\\Driver\\storvsc");   // Hyper-V Storage
    UNICODE_STRING iaStorA = RTL_CONSTANT_STRING(L"\\Driver\\iaStorA");   // Intel RST / RAID
    UNICODE_STRING iaStorAvc = RTL_CONSTANT_STRING(L"\\Driver\\iaStorAVC");
    UNICODE_STRING megasas = RTL_CONSTANT_STRING(L"\\Driver\\megasas");   // MegaRAID
    UNICODE_STRING amdSata = RTL_CONSTANT_STRING(L"\\Driver\\amdsata");   // AMD SATA

    if (DriverObject == NULL || DriverObject->DriverName.Buffer == NULL) {
        return FALSE;
    }

    return RtlEqualUnicodeString(&DriverObject->DriverName, &storAhci, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &storNvme, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &nvme, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &spacePort, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &atapi, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &intelide, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &pciide, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &vstor, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &pvscsi, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &lsiSas, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &storVsc, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &iaStorA, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &iaStorAvc, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &megasas, TRUE) ||
           RtlEqualUnicodeString(&DriverObject->DriverName, &amdSata, TRUE);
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
// Đồng bộ hóa trạng thái hủy IRP theo chuẩn Microsoft WDK ("Different Ways of Handling IRPs - Scenario 7")
//
typedef enum _IRPLOCK {
    IRPLOCK_CANCELABLE = 0,
    IRPLOCK_CANCEL_STARTED = 1,
    IRPLOCK_CANCEL_COMPLETE = 2,
    IRPLOCK_COMPLETED = 3
} IRPLOCK;

//
// Ngữ cảnh truy vấn IOCTL được cấp phát từ NonPagedPoolNx
// Tuyệt đối không để KEVENT, IO_STATUS_BLOCK hay buffers trên stack của worker,
// bảo đảm 100% không bị corrupt bộ nhớ nếu IRP hoàn tất sau timeout.
//
typedef struct _DLP_STORAGE_IOCTL_CONTEXT {
    KEVENT Event;
    IO_STATUS_BLOCK IoStatus;
    STORAGE_PROPERTY_QUERY Query;
    union {
        STORAGE_DEVICE_DESCRIPTOR Descriptor;
        UCHAR DescriptorBuffer[sizeof(STORAGE_DEVICE_DESCRIPTOR) + 256];
    } Output;
    volatile LONG Lock;
} DLP_STORAGE_IOCTL_CONTEXT, *PDLP_STORAGE_IOCTL_CONTEXT;

//
// Completion Routine của Storage IOCTL theo mẫu chuẩn WDK Scenario 7
//
static IO_COMPLETION_ROUTINE DlpStorageIoctlCompletion;

static NTSTATUS
DlpStorageIoctlCompletion(
    _In_ PDEVICE_OBJECT DeviceObject,
    _In_ PIRP Irp,
    _In_reads_opt_(_Inexpressible_("varies")) PVOID Context
)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);
    PDLP_STORAGE_IOCTL_CONTEXT ioctlCtx = (PDLP_STORAGE_IOCTL_CONTEXT)Context;

    if (ioctlCtx != NULL) {
        if (InterlockedExchange(&ioctlCtx->Lock, IRPLOCK_COMPLETED) == IRPLOCK_CANCEL_STARTED) {
            //
            // Luồng timeout đã bắt đầu hủy IRP và nhường quyền hoàn tất cho IRP completion.
            // Trả về STATUS_MORE_PROCESSING_REQUIRED để ngăn I/O Manager tự động giải phóng IRP.
            // Luồng chính sẽ nhận quyền và gọi IoCompleteRequest.
            //
            return STATUS_MORE_PROCESSING_REQUIRED;
        }
    }

    return STATUS_CONTINUE_COMPLETION;
}

//
// Truy vấn BusType của thiết bị lưu trữ thông qua IOCTL_STORAGE_QUERY_PROPERTY
// Timeout 3.0s la thoi diem REQUEST CANCEL; completion co the lau hon.
//
NTSTATUS
DlpQueryStorageBusType(
    _In_ PDEVICE_OBJECT DiskDeviceObject,
    _Out_ PSTORAGE_BUS_TYPE OutBusType
)
{
    *OutBusType = BusTypeUnknown;

    if (DiskDeviceObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    // IoBuildDeviceIoControlRequest dùng threaded IRP hoàn tất qua Special Kernel APC
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
        return STATUS_INVALID_LEVEL;
    }

    PDLP_STORAGE_IOCTL_CONTEXT ctx = (PDLP_STORAGE_IOCTL_CONTEXT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(DLP_STORAGE_IOCTL_CONTEXT),
        DLP_POOL_TAG
    );

    if (ctx == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(ctx, sizeof(DLP_STORAGE_IOCTL_CONTEXT));
    ctx->Lock = IRPLOCK_CANCELABLE;
    ctx->Query.PropertyId = StorageDeviceProperty;
    ctx->Query.QueryType = PropertyStandardQuery;
    KeInitializeEvent(&ctx->Event, NotificationEvent, FALSE);

    PIRP irp = IoBuildDeviceIoControlRequest(
        IOCTL_STORAGE_QUERY_PROPERTY,
        DiskDeviceObject,
        &ctx->Query,
        sizeof(ctx->Query),
        ctx->Output.DescriptorBuffer,
        sizeof(ctx->Output.DescriptorBuffer),
        FALSE,
        &ctx->Event,
        &ctx->IoStatus
    );

    if (irp == NULL) {
        ExFreePoolWithTag(ctx, DLP_POOL_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    IoSetCompletionRoutine(
        irp,
        DlpStorageIoctlCompletion,
        ctx,
        TRUE,
        TRUE,
        TRUE
    );

    NTSTATUS status = IoCallDriver(DiskDeviceObject, irp);

    if (status == STATUS_PENDING) {
        // Cho toi da 3.0 giay truoc khi REQUEST CANCEL.
        LARGE_INTEGER interval;
        interval.QuadPart = -30000000LL; // 3 seconds

        status = KeWaitForSingleObject(&ctx->Event, Executive, KernelMode, FALSE, &interval);

        if (status == STATUS_TIMEOUT) {
            //
            // Timeout xảy ra! Thực hiện quy trình hủy IRP chuẩn WDK Scenario 7:
            // 1. Chuyển trạng thái IRPLOCK_CANCELABLE -> IRPLOCK_CANCEL_STARTED
            //
            if (InterlockedExchange(&ctx->Lock, IRPLOCK_CANCEL_STARTED) == IRPLOCK_CANCELABLE) {
                // Chúng ta giành quyền hủy IRP trước khi completion routine chạy
                IoCancelIrp(irp);

                //
                // 2. Chuyển tiếp trạng thái IRPLOCK_CANCEL_STARTED -> IRPLOCK_CANCEL_COMPLETE
                // Nếu completion routine đã chạy giữa IoCancelIrp và lệnh này, nó sẽ trả về STATUS_MORE_PROCESSING_REQUIRED
                // và đặt lock = IRPLOCK_COMPLETED. Khi đó luồng chính chịu trách nhiệm gọi IoCompleteRequest!
                //
                if (InterlockedExchange(&ctx->Lock, IRPLOCK_CANCEL_COMPLETE) == IRPLOCK_COMPLETED) {
                    IoCompleteRequest(irp, IO_NO_INCREMENT);
                }
            }

            //
            // 3. Chờ IRP thực sự hoàn tất để bảo đảm an toàn tuyệt đối bộ nhớ ngữ cảnh trước khi giải phóng
            //
            KeWaitForSingleObject(&ctx->Event, Executive, KernelMode, FALSE, NULL);
            status = STATUS_IO_TIMEOUT;
        } else {
            status = ctx->IoStatus.Status;
        }
    }

    if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) {
        ULONG_PTR requiredBytes =
            FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, BusType) +
            sizeof(ctx->Output.Descriptor.BusType);

        if (ctx->IoStatus.Information >= requiredBytes) {
            *OutBusType = ctx->Output.Descriptor.BusType;
            status = STATUS_SUCCESS;
        } else {
            status = STATUS_INFO_LENGTH_MISMATCH;
        }
    }

    ExFreePoolWithTag(ctx, DLP_POOL_TAG);
    return status;
}

//
// Phân loại VolumeType hoàn toàn Non-blocking (0ms, không IRP, không chờ I/O)
// Tuyệt đối an toàn cho DlpInstanceSetup theo chuẩn Microsoft WDK
//
static DLP_VOLUME_TYPE
DlpClassifyVolumeNonBlockingEx(
    _In_ PFLT_VOLUME Volume,
    _Out_opt_ PBOOLEAN OutIsRemovableMedia
)
{
    NTSTATUS status;
    PDEVICE_OBJECT diskDeviceObject = NULL;
    BOOLEAN stackHasUsb = FALSE;
    BOOLEAN stackHasInternal = FALSE;

    if (OutIsRemovableMedia != NULL) {
        *OutIsRemovableMedia = FALSE;
    }

    status = FltGetDiskDeviceObject(Volume, &diskDeviceObject);
    if (!NT_SUCCESS(status) || diskDeviceObject == NULL) {
        return DlpVolumeUnknown;
    }

    BOOLEAN isRemovableMedia = BooleanFlagOn(diskDeviceObject->Characteristics, FILE_REMOVABLE_MEDIA);

    // 1. Kiểm tra trực tiếp PDO dưới đáy Device Stack thông qua IoGetDeviceAttachmentBaseRef
    PDEVICE_OBJECT baseDev = IoGetDeviceAttachmentBaseRef(diskDeviceObject);
    if (baseDev != NULL) {
        if (BooleanFlagOn(baseDev->Characteristics, FILE_REMOVABLE_MEDIA)) {
            isRemovableMedia = TRUE;
        }
        if (DlpIsUsbStorageDriver(baseDev->DriverObject)) {
            stackHasUsb = TRUE;
        } else if (!isRemovableMedia && DlpIsInternalStorageDriver(baseDev->DriverObject)) {
            stackHasInternal = TRUE;
        }
    }

    // 2. Duyệt Device Stack xuống driver tầng dưới (dừng trước baseDev đã kiểm tra)
    if (!stackHasUsb && !stackHasInternal) {
        PDEVICE_OBJECT currentDev = diskDeviceObject;
        ObReferenceObject(currentDev);

        while (currentDev != NULL) {
            if (currentDev == baseDev) {
                ObDereferenceObject(currentDev);
                break;
            }
            if (BooleanFlagOn(currentDev->Characteristics, FILE_REMOVABLE_MEDIA)) {
                isRemovableMedia = TRUE;
            }
            if (DlpIsUsbStorageDriver(currentDev->DriverObject)) {
                stackHasUsb = TRUE;
                ObDereferenceObject(currentDev);
                break;
            }

            if (!isRemovableMedia && DlpIsInternalStorageDriver(currentDev->DriverObject)) {
                stackHasInternal = TRUE;
            }

            PDEVICE_OBJECT lowerDev = IoGetLowerDeviceObject(currentDev);
            ObDereferenceObject(currentDev);
            currentDev = lowerDev;
        }
    }

    if (baseDev != NULL) {
        ObDereferenceObject(baseDev);
    }
    ObDereferenceObject(diskDeviceObject);

    if (OutIsRemovableMedia != NULL) {
        *OutIsRemovableMedia = isRemovableMedia;
    }

    if (stackHasUsb) {
        return DlpVolumeUsb;
    }

    if (stackHasInternal && !isRemovableMedia) {
        return DlpVolumeInternal;
    }

    return DlpVolumeUnknown;
}

DLP_VOLUME_TYPE
DlpClassifyVolumeNonBlocking(
    _In_ PFLT_VOLUME Volume
)
{
    return DlpClassifyVolumeNonBlockingEx(Volume, NULL);
}

//
// Phân loại VolumeType đầy đủ kèm trả về STORAGE_BUS_TYPE nếu truy vấn được
//
DLP_VOLUME_TYPE
DlpClassifyVolumeWithBus(
    _In_ PFLT_VOLUME Volume,
    _Out_opt_ PSTORAGE_BUS_TYPE OutBusType
)
{
    if (OutBusType != NULL) {
        *OutBusType = BusTypeUnknown;
    }

    DLP_VOLUME_TYPE volType = DlpClassifyVolumeNonBlocking(Volume);
    if (volType == DlpVolumeUsb) {
        if (OutBusType != NULL) {
            *OutBusType = BusTypeUsb;
        }
        return volType;
    }

    // Nếu ở PASSIVE_LEVEL, ưu tiên truy vấn BusType phần cứng thật để vừa xác định BusType
    // vừa không phụ thuộc hoàn toàn vào tên driver.
    if (KeGetCurrentIrql() == PASSIVE_LEVEL && !KeAreAllApcsDisabled()) {
        PDEVICE_OBJECT diskDeviceObject = NULL;
        if (NT_SUCCESS(FltGetDiskDeviceObject(Volume, &diskDeviceObject)) && diskDeviceObject != NULL) {
            STORAGE_BUS_TYPE busType = BusTypeUnknown;
            if (NT_SUCCESS(DlpQueryStorageBusType(diskDeviceObject, &busType)) && busType != BusTypeUnknown) {
                if (OutBusType != NULL) {
                    *OutBusType = busType;
                }
                if (busType == BusTypeUsb) {
                    volType = DlpVolumeUsb;
                } else {
                    volType = DlpVolumeInternal;
                }
            }
            ObDereferenceObject(diskDeviceObject);
        }
    }

    return volType;
}

//
// Phân loại VolumeType đầy đủ (Non-blocking Stack Inspection + BusType Fallback cho các luồng ngoài InstanceSetup)
//
DLP_VOLUME_TYPE
DlpClassifyVolume(
    _In_ PFLT_VOLUME Volume
)
{
    return DlpClassifyVolumeWithBus(Volume, NULL);
}

//
// Cấu trúc ngữ cảnh cho Generic Work Item phân loại bất đồng bộ
// Lưu DiskDeviceObject đã được tham chiếu từ I/O-related callback (như DlpPreCreate)
// TUYỆT ĐỐI không gọi FltGetDiskDeviceObject bên trong generic worker.
//
VOID DlpAsyncClassifyWorker(_In_ PFLT_GENERIC_WORKITEM FltWorkItem,
                             _In_ PVOID FltObject,
                             _In_opt_ PVOID Context);

typedef struct _DLP_ASYNC_CLASSIFY_CONTEXT {
    LIST_ENTRY QueueLink;
    PFLT_INSTANCE Instance;
    PFLT_GENERIC_WORKITEM WorkItem;
    PFLT_VOLUME Volume;
    PDEVICE_OBJECT DiskDeviceObject;
    PUSB_VOLUME_CONTEXT VolumeContext;
} DLP_ASYNC_CLASSIFY_CONTEXT, *PDLP_ASYNC_CLASSIFY_CONTEXT;

// Shared dispatcher: hard 4 active / 16 waiting, FIFO, one flight per
// incarnation (ClassificationPending). Spin lock protects list/counters only.
static KSPIN_LOCK g_DlpClassifyLock;
static LIST_ENTRY g_DlpClassifyWaiting;
static ULONG g_DlpClassifyActive;
static ULONG g_DlpClassifyQueued;
static BOOLEAN g_DlpClassifyStopping;

VOID DlpClassificationQueueInitialize(VOID)
{
    KeInitializeSpinLock(&g_DlpClassifyLock);
    InitializeListHead(&g_DlpClassifyWaiting);
    g_DlpClassifyActive = 0;
    g_DlpClassifyQueued = 0;
    g_DlpClassifyStopping = FALSE;
}

// Called only for jobs that are NOT running in a worker.
static VOID DlpClassifyDiscardJob(_In_ PDLP_ASYNC_CLASSIFY_CONTEXT Job)
{
    if (Job->VolumeContext != NULL) {
        InterlockedExchange(&Job->VolumeContext->ClassificationPending, 0);
        InterlockedCompareExchange(&Job->VolumeContext->F5IdentityState, 0, 1);
        FltReleaseContext(Job->VolumeContext);
    }
    if (Job->DiskDeviceObject != NULL) ObDereferenceObject(Job->DiskDeviceObject);
    if (Job->Volume != NULL) FltObjectDereference(Job->Volume);
    if (Job->Instance != NULL) FltObjectDereference(Job->Instance);
    if (Job->WorkItem != NULL) FltFreeGenericWorkItem(Job->WorkItem);
    ExFreePoolWithTag(Job, DLP_POOL_TAG);
}

// One active worker ended (or failed submission); hand its slot to FIFO.
static VOID DlpClassifyFinishSlot(VOID)
{
    for (;;) {
        PDLP_ASYNC_CLASSIFY_CONTEXT next = NULL;
        KIRQL oldIrql;
        NTSTATUS status;
        KeAcquireSpinLock(&g_DlpClassifyLock, &oldIrql);
        NT_ASSERT(g_DlpClassifyActive != 0);
        --g_DlpClassifyActive;
        if (!g_DlpClassifyStopping && !IsListEmpty(&g_DlpClassifyWaiting)) {
            next = CONTAINING_RECORD(RemoveHeadList(&g_DlpClassifyWaiting),
                                     DLP_ASYNC_CLASSIFY_CONTEXT, QueueLink);
            --g_DlpClassifyQueued;
            ++g_DlpClassifyActive;
        }
        KeReleaseSpinLock(&g_DlpClassifyLock, oldIrql);

        if (next == NULL) return;
        status = FltQueueGenericWorkItem(next->WorkItem, next->Instance,
                                         DlpAsyncClassifyWorker,
                                         DelayedWorkQueue, next);
        if (NT_SUCCESS(status)) return;
        DlpClassifyDiscardJob(next);
        // Submission failure consumed the replacement slot; try next FIFO.
    }
}

static NTSTATUS DlpClassifyAdmitJob(_In_ PDLP_ASYNC_CLASSIFY_CONTEXT Job)
{
    KIRQL oldIrql;
    BOOLEAN start = FALSE;
    NTSTATUS status;
    KeAcquireSpinLock(&g_DlpClassifyLock, &oldIrql);
    if (g_DlpClassifyStopping) {
        status = STATUS_DELETE_PENDING;
    } else if (g_DlpClassifyActive < 4) {
        ++g_DlpClassifyActive;
        start = TRUE;
        status = STATUS_SUCCESS;
    } else if (g_DlpClassifyQueued < 16) {
        InsertTailList(&g_DlpClassifyWaiting, &Job->QueueLink);
        ++g_DlpClassifyQueued;
        status = STATUS_PENDING; // Enqueued and owned by dispatcher.
    } else {
        status = STATUS_INSUFFICIENT_RESOURCES;
    }
    KeReleaseSpinLock(&g_DlpClassifyLock, oldIrql);

    if (!start) return status;
    status = FltQueueGenericWorkItem(Job->WorkItem, Job->Instance,
                                     DlpAsyncClassifyWorker,
                                     DelayedWorkQueue, Job);
    if (!NT_SUCCESS(status)) DlpClassifyFinishSlot();
    return status;
}

VOID DlpClassificationQueueStop(VOID)
{
    LIST_ENTRY abandoned;
    KIRQL oldIrql;
    InitializeListHead(&abandoned);
    KeAcquireSpinLock(&g_DlpClassifyLock, &oldIrql);
    g_DlpClassifyStopping = TRUE;
    while (!IsListEmpty(&g_DlpClassifyWaiting)) {
        PLIST_ENTRY entry = RemoveHeadList(&g_DlpClassifyWaiting);
        InsertTailList(&abandoned, entry);
        --g_DlpClassifyQueued;
    }
    KeReleaseSpinLock(&g_DlpClassifyLock, oldIrql);
    while (!IsListEmpty(&abandoned)) {
        PDLP_ASYNC_CLASSIFY_CONTEXT job = CONTAINING_RECORD(
            RemoveHeadList(&abandoned), DLP_ASYNC_CLASSIFY_CONTEXT, QueueLink);
        DlpClassifyDiscardJob(job);
    }
}

VOID DlpInstanceTeardownStart(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(Flags);

    LIST_ENTRY abandoned;
    KIRQL oldIrql;
    InitializeListHead(&abandoned);

    KeAcquireSpinLock(&g_DlpClassifyLock, &oldIrql);
    PLIST_ENTRY cur = g_DlpClassifyWaiting.Flink;
    while (cur != &g_DlpClassifyWaiting) {
        PLIST_ENTRY next = cur->Flink;
        PDLP_ASYNC_CLASSIFY_CONTEXT job = CONTAINING_RECORD(
            cur, DLP_ASYNC_CLASSIFY_CONTEXT, QueueLink);
        if (job->Instance == FltObjects->Instance) {
            RemoveEntryList(cur);
            InsertTailList(&abandoned, cur);
            --g_DlpClassifyQueued;
        }
        cur = next;
    }
    KeReleaseSpinLock(&g_DlpClassifyLock, oldIrql);

    while (!IsListEmpty(&abandoned)) {
        PDLP_ASYNC_CLASSIFY_CONTEXT job = CONTAINING_RECORD(
            RemoveHeadList(&abandoned), DLP_ASYNC_CLASSIFY_CONTEXT, QueueLink);
        DlpClassifyDiscardJob(job);
    }
}

//
// Cam kết phân loại loại Volume có kiểm soát Policy Generation (CAS Loop)
// Caller BẮT BUỘC phải giữ g_DlpData.PolicyMutex để đảm bảo toàn vẹn thế hệ chính sách.
// Single Source of Truth: Không còn ghi các trạng thái phụ 32-bit sau CAS thành công.
//
BOOLEAN
DlpCommitClassifiedTypeLocked(
    _Inout_ PUSB_VOLUME_CONTEXT Ctx,
    _In_ DLP_VOLUME_TYPE NewType,
    _In_ LONG PolicyGeneration,
    _In_ BOOLEAN MasterEnabled
)
{
    LONG64 oldState;
    LONG64 newState;
    BOOLEAN enableProtection;

    enableProtection = (NewType == DlpVolumeUsb) && MasterEnabled;

    for (;;) {
        oldState = InterlockedCompareExchange64(
            &Ctx->CombinedPolicyState,
            0,
            0
        );

        // Không cho snapshot cũ ghi đè generation mới hơn
        if (DLP_EXTRACT_GEN(oldState) > PolicyGeneration) {
            return FALSE;
        }

        newState = DLP_PACK_POLICY_STATE(
            NewType,
            enableProtection,
            PolicyGeneration
        );

        if (InterlockedCompareExchange64(
                &Ctx->CombinedPolicyState,
                newState,
                oldState) == oldState)
        {
            return TRUE;
        }
    }
}

//
// Worker Routine chạy ở PASSIVE_LEVEL trong System Thread Pool
// Sử dụng DiskDeviceObject đã được tham chiếu từ I/O callback, TUYỆT ĐỐI không gọi FltGetDiskDeviceObject ở đây.
//
VOID
DlpAsyncClassifyWorker(
    _In_ PFLT_GENERIC_WORKITEM FltWorkItem,
    _In_ PVOID FltObject,
    _In_opt_ PVOID Context
)
{
    UNREFERENCED_PARAMETER(FltObject);
    PDLP_ASYNC_CLASSIFY_CONTEXT asyncCtx = (PDLP_ASYNC_CLASSIFY_CONTEXT)Context;

    if (asyncCtx != NULL && asyncCtx->DiskDeviceObject != NULL && asyncCtx->VolumeContext != NULL && g_DlpData.FilterHandle != NULL) {
        PUSB_VOLUME_CONTEXT volCtx = asyncCtx->VolumeContext;
        STORAGE_BUS_TYPE busType = BusTypeUnknown;
        LONG64 cachedState = InterlockedCompareExchange64(
            &volCtx->CombinedPolicyState, 0, 0);
        DLP_VOLUME_TYPE cachedType = DLP_EXTRACT_TYPE(cachedState);
        NTSTATUS status;

        if (BooleanFlagOn(asyncCtx->DiskDeviceObject->Characteristics, FILE_REMOVABLE_MEDIA)) {
            InterlockedExchange(&volCtx->IsRemovableMedia, 1);
        }

        // When the USBSTOR/UASP stack fast-path has ALREADY identified USB,
        // do not delay a PnP identity query by a second storage IOCTL (up to
        // 3 seconds). The same USB evidence is used by the existing F1 path.
        // Unknown volumes still require the asynchronous BusType query.
        if (cachedType == DlpVolumeUsb) {
            busType = BusTypeUsb;
            status = STATUS_SUCCESS;
        } else {
            status = DlpQueryStorageBusType(asyncCtx->DiskDeviceObject, &busType);
        }

        // F5 discovery is independent of Mode. An F1 classification job may
        // already be active when the GUI probes a newly mounted drive; reuse
        // that worker so the identity cannot stay at 'unknown' indefinitely.
        // Never touch the registry/storage stack in InstanceSetup or PreCreate.
        BOOLEAN retryCounted = FALSE;
        LONG f5Origin = InterlockedCompareExchange(&volCtx->F5Origin, 0, 0);
        if ((f5Origin == DlpF5OriginUnknown ||
             f5Origin == DlpF5OriginUsb) &&
            InterlockedCompareExchange(&volCtx->F5IdentityState, 0, 0) <= 1) {
            LONG64 before = InterlockedCompareExchange64(
                &volCtx->CombinedPolicyState, 0, 0);
            DlpF5ClassifyInWorker(volCtx, asyncCtx->DiskDeviceObject,
                                  NT_SUCCESS(status) ? busType : BusTypeUnknown,
                                  DLP_EXTRACT_TYPE(before));
            if (InterlockedCompareExchange(&volCtx->F5Origin, 0, 0) ==
                    DlpF5OriginUsb &&
                InterlockedCompareExchange(&volCtx->F5IdentityState, 0, 0) == 0) {
                LONG attempts = InterlockedIncrement(&volCtx->ClassificationRetries);
                retryCounted = TRUE;
                if (attempts >= 3) {
                    InterlockedExchange(&volCtx->F5IdentityState, 3);
                }
            }
        } else {
            LONG fallbackState = (f5Origin == DlpF5OriginOutOfScope ||
                                  f5Origin == DlpF5OriginVerifiedInternal) ? 3 : 0;
            InterlockedCompareExchange(&volCtx->F5IdentityState, fallbackState, 1);
        }

        if (NT_SUCCESS(status) && busType != BusTypeUnknown) {

            InterlockedExchange((volatile LONG *)&volCtx->BusType, (LONG)busType);

            KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive, KernelMode, FALSE, NULL);

            LONG generation = InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
            BOOLEAN masterEnabled = (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0);

            // F1/F2 giu logic cu; F5 co OriginState rieng de khong tin VHD.
            DLP_VOLUME_TYPE newType = (busType == BusTypeUsb) ? DlpVolumeUsb : DlpVolumeInternal;

            DlpCommitClassifiedTypeLocked(volCtx, newType, generation, masterEnabled);

            KeReleaseMutex(&g_DlpData.PolicyMutex, FALSE);

            DbgPrint("[DLP] ASYNC WORKER: Volume %ws xac minh thanh cong loai %s (BusType=%u) -> Gen: %d, Protection=%d\n",
                volCtx->VolumeName,
                (newType == DlpVolumeUsb) ? "USB" : "Internal",
                (ULONG)busType,
                generation,
                (newType == DlpVolumeUsb && masterEnabled) ? 1 : 0);
        } else {
            // Tăng bộ đếm retry tối đa 1 lần mỗi lượt worker nếu không phân loại được (giới hạn 3 lần)
            LONG attempts = retryCounted
                ? InterlockedCompareExchange(&volCtx->ClassificationRetries, 0, 0)
                : InterlockedIncrement(&volCtx->ClassificationRetries);
            if (attempts >= 3 &&
                InterlockedCompareExchange(&volCtx->F5IdentityState, 0, 0) <= 1) {
                InterlockedExchange(&volCtx->F5IdentityState, 3);
            }
            DbgPrint("[DLP] ASYNC WORKER: Volume %ws khong xac minh duoc BusType (status=0x%08X, retries=%d)\n",
                volCtx->VolumeName, status, attempts);
        }

        // Luôn đặt lại cờ ClassificationPending ở mọi đường hoàn tất
        InterlockedExchange(&volCtx->ClassificationPending, 0);
    }

    if (asyncCtx != NULL) {
        if (asyncCtx->DiskDeviceObject != NULL) {
            ObDereferenceObject(asyncCtx->DiskDeviceObject);
            asyncCtx->DiskDeviceObject = NULL;
        }

        if (asyncCtx->VolumeContext != NULL) {
            FltReleaseContext(asyncCtx->VolumeContext);
            asyncCtx->VolumeContext = NULL;
        }

        if (asyncCtx->Volume != NULL) {
            FltObjectDereference(asyncCtx->Volume);
            asyncCtx->Volume = NULL;
        }

        if (asyncCtx->Instance != NULL) {
            FltObjectDereference(asyncCtx->Instance);
            asyncCtx->Instance = NULL;
        }

        ExFreePoolWithTag(asyncCtx, DLP_POOL_TAG);
    }

    FltFreeGenericWorkItem(FltWorkItem);
    DlpClassifyFinishSlot();
}

//
// Lên lịch Generic Work Item để phân loại Volume từ I/O-related callback (như DlpPreCreate)
// Đảm bảo tuân thủ 100% WDK: FltGetDiskDeviceObject chỉ được gọi từ I/O callback.
//
VOID
DlpQueueClassificationWorkerIfUnknown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PUSB_VOLUME_CONTEXT VolCtx
)
{
    LONG64 currentState = InterlockedCompareExchange64(&VolCtx->CombinedPolicyState, 0, 0);
    // Discovery is independent of enforcement: classify a new in-scope
    // volume even when F5 mode is Disabled. Never change the F5 mode here.
    BOOLEAN needsF5 =
        (InterlockedCompareExchange(&VolCtx->F5Origin, 0, 0) ==
             DlpF5OriginUnknown ||
         InterlockedCompareExchange(&VolCtx->F5Origin, 0, 0) ==
             DlpF5OriginUsb) &&
        InterlockedCompareExchange(&VolCtx->F5IdentityState, 0, 0) == 0;
    if (DLP_EXTRACT_TYPE(currentState) != DlpVolumeUnknown && !needsF5) {
        return;
    }

    // Giới hạn số lần thử phân loại tối đa 3 lần để tránh lặp vô hạn nếu storage IOCTL thất bại liên tục
    if (InterlockedCompareExchange(&VolCtx->ClassificationRetries, 0, 0) >= 3) {
        return;
    }

    // Chống queue trùng lặp (chỉ 1 worker duy nhất chạy tại một thời điểm cho mỗi volume)
    if (InterlockedCompareExchange(&VolCtx->ClassificationPending, 1, 0) != 0) {
        return;
    }
    if (needsF5 &&
        InterlockedCompareExchange(&VolCtx->F5IdentityState, 1, 0) != 0) {
        // F5 already resolved or another worker owns the identity; still proceed if F1 needs classification.
        needsF5 = FALSE;
        if (DLP_EXTRACT_TYPE(currentState) != DlpVolumeUnknown) {
            InterlockedExchange(&VolCtx->ClassificationPending, 0);
            return;
        }
    }

    PDEVICE_OBJECT diskDev = NULL;
    NTSTATUS status = FltGetDiskDeviceObject(FltObjects->Volume, &diskDev);
    if (!NT_SUCCESS(status) || diskDev == NULL) {
        LONG attempts = InterlockedIncrement(&VolCtx->ClassificationRetries);
        LONG nextF5State = (attempts >= 3) ? 3 : 0;
        if (needsF5) {
            InterlockedCompareExchange(&VolCtx->F5IdentityState, nextF5State, 1);
        } else if (attempts >= 3) {
            InterlockedCompareExchange(&VolCtx->F5IdentityState, 3, 0);
        }
        InterlockedExchange(&VolCtx->ClassificationPending, 0);
        return;
    }

    if (BooleanFlagOn(diskDev->Characteristics, FILE_REMOVABLE_MEDIA)) {
        InterlockedExchange(&VolCtx->IsRemovableMedia, 1);
    } else {
        PDEVICE_OBJECT baseDev = IoGetDeviceAttachmentBaseRef(diskDev);
        if (baseDev != NULL) {
            if (BooleanFlagOn(baseDev->Characteristics, FILE_REMOVABLE_MEDIA)) {
                InterlockedExchange(&VolCtx->IsRemovableMedia, 1);
            }
            ObDereferenceObject(baseDev);
        }
    }

#pragma warning(suppress: 6014) // Ownership transferred to DlpAsyncClassifyWorker via FltQueueGenericWorkItem
    PDLP_ASYNC_CLASSIFY_CONTEXT asyncCtx = (PDLP_ASYNC_CLASSIFY_CONTEXT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(DLP_ASYNC_CLASSIFY_CONTEXT),
        DLP_POOL_TAG
    );

    if (asyncCtx == NULL) {
        ObDereferenceObject(diskDev);
        InterlockedExchange(&VolCtx->ClassificationPending, 0);
        InterlockedCompareExchange(&VolCtx->F5IdentityState, 0, 1);
        return;
    }

    RtlZeroMemory(asyncCtx, sizeof(*asyncCtx));

    PFLT_GENERIC_WORKITEM workItem = FltAllocateGenericWorkItem();
    if (workItem == NULL) {
        ObDereferenceObject(diskDev);
        ExFreePoolWithTag(asyncCtx, DLP_POOL_TAG);
        InterlockedExchange(&VolCtx->ClassificationPending, 0);
        InterlockedCompareExchange(&VolCtx->F5IdentityState, 0, 1);
        return;
    }

    asyncCtx->Volume = FltObjects->Volume;
    asyncCtx->Instance = FltObjects->Instance;
    asyncCtx->WorkItem = workItem;
    asyncCtx->DiskDeviceObject = diskDev; // Giữ tham chiếu từ FltGetDiskDeviceObject
    asyncCtx->VolumeContext = VolCtx;

    status = FltObjectReference(asyncCtx->Volume);
    if (!NT_SUCCESS(status)) {
        ObDereferenceObject(asyncCtx->DiskDeviceObject);
        FltFreeGenericWorkItem(workItem);
        ExFreePoolWithTag(asyncCtx, DLP_POOL_TAG);
        InterlockedExchange(&VolCtx->ClassificationPending, 0);
        InterlockedCompareExchange(&VolCtx->F5IdentityState, 0, 1);
        return;
    }
    FltReferenceContext(VolCtx); // Giữ tham chiếu Context đảm bảo an toàn nếu unmount/teardown xảy ra

    status = FltObjectReference(asyncCtx->Instance);
    if (!NT_SUCCESS(status)) {
        // Instance was not referenced; do not dereference in discard.
        asyncCtx->Instance = NULL;
        DlpClassifyDiscardJob(asyncCtx);
        return;
    }

    status = DlpClassifyAdmitJob(asyncCtx);
    if (status == STATUS_PENDING) {
        return; // Dispatcher owns all references until dispatch or stop.
    }

    if (!NT_SUCCESS(status)) {
        DlpClassifyDiscardJob(asyncCtx);
    }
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
    UNREFERENCED_PARAMETER(VolumeFilesystemType);

    NTSTATUS status;
    PUSB_VOLUME_CONTEXT volContext = NULL;
    DLP_VOLUME_TYPE volType = DlpVolumeUnknown;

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

    // Lấy tên và thuộc tính volume động (không cố định 512B trên stack).
    PFLT_VOLUME_PROPERTIES volProp = NULL;
    ULONG propsNeeded = 0;
    BOOLEAN gotVolProps = FALSE;
    DEVICE_TYPE effDeviceType = VolumeDeviceType;
    ULONG devChars = 0;

    status = FltGetVolumeProperties(FltObjects->Volume, NULL, 0, &propsNeeded);
    if ((status == STATUS_BUFFER_TOO_SMALL || status == STATUS_BUFFER_OVERFLOW) &&
        propsNeeded >= sizeof(FLT_VOLUME_PROPERTIES)) {
        volProp = (PFLT_VOLUME_PROPERTIES)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, propsNeeded, DLP_POOL_TAG);
        if (volProp != NULL) {
            if (NT_SUCCESS(FltGetVolumeProperties(FltObjects->Volume, volProp, propsNeeded, &propsNeeded))) {
                gotVolProps = TRUE;
                effDeviceType = volProp->DeviceType;
                devChars = volProp->DeviceCharacteristics;
                if (volProp->RealDeviceName.Buffer != NULL &&
                    volProp->RealDeviceName.Length != 0 &&
                    (volProp->RealDeviceName.Length % sizeof(WCHAR)) == 0) {
                    ULONG charsToCopy = volProp->RealDeviceName.Length / sizeof(WCHAR);
                    const ULONG maxChars = (sizeof(volContext->VolumeName) / sizeof(WCHAR)) - 1;
                    if (charsToCopy <= maxChars) {
                        RtlCopyMemory(volContext->VolumeName, volProp->RealDeviceName.Buffer,
                                      charsToCopy * sizeof(WCHAR));
                        volContext->VolumeName[charsToCopy] = L'\0';
                    }
                }
            }
            ExFreePoolWithTag(volProp, DLP_POOL_TAG);
            volProp = NULL;
        }
    }

    //
    // Phân loại an toàn tuyệt đối trong InstanceSetupCallback:
    // TUYỆT ĐỐI KHÔNG gọi FltGetDiskDeviceObject() tại đây theo chuẩn WDK
    // (vì storage stack có thể chưa khởi tạo xong, dễ gây deadlock/BSOD).
    // Không tin tưởng mù quáng vào danh sách tên do UserMode gửi (Zero-Trust).
    //
    if (g_DlpData.SystemVolumeVerified &&
        volContext->VolumeName[0] != L'\0' &&
        _wcsicmp(volContext->VolumeName, g_DlpData.SystemVolumeName) == 0) {
        // 1. Khớp chính xác với System Volume (\SystemRoot -> \Device\HarddiskVolumeX) -> 100% Ổ nội bộ
        volType = DlpVolumeInternal;
    } else if (VolumeDeviceType == FILE_DEVICE_CD_ROM_FILE_SYSTEM ||
               VolumeDeviceType == FILE_DEVICE_CD_ROM ||
               VolumeDeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM ||
               effDeviceType == FILE_DEVICE_CD_ROM_FILE_SYSTEM ||
               effDeviceType == FILE_DEVICE_CD_ROM ||
               effDeviceType == FILE_DEVICE_NETWORK_FILE_SYSTEM) {
        // 2. Thiết bị CD-ROM/ISO hoặc Network File System -> Ổ nội bộ / mạng
        volType = DlpVolumeInternal;
    } else {
        // 3. Zero-Trust: Mọi ổ đĩa khác giữ nguyên DlpVolumeUnknown (Unverified) tại InstanceSetup.
        // Quá trình phân loại phần cứng (FltGetDiskDeviceObject / IOCTL) sẽ được thực hiện
        // hợp lệ tại I/O callback đầu tiên (DlpPreCreate).
        volType = DlpVolumeUnknown;
    }

    //
    // Zero-Trust Kernel Classification:
    // Tuyệt đối không nâng DlpVolumeUnknown thành DlpVolumeUsb chỉ dựa trên tên do UserMode cung cấp.
    // Nếu Kernel chưa đủ bằng chứng vật lý thì giữ nguyên DlpVolumeUnknown (Unverified),
    // ngăn ngừa triệt để nguy cơ chặn nhầm ổ hệ thống (C:) nếu UserMode/GUI gửi nhầm tên volume.
    //

    // Đọc atomic snapshot (Generation + Enable) trước khi gán context
    LONG64 gstateBefore = InterlockedCompareExchange64(&g_DlpData.GlobalPolicyState, 0, 0);
    LONG genBefore = DLP_GLOBAL_EXTRACT_GEN(gstateBefore);
    BOOLEAN globalEnable = DLP_GLOBAL_EXTRACT_ENABLED(gstateBefore);
    BOOLEAN enableProtection = (volType == DlpVolumeUsb && globalEnable);

    // Khởi tạo trạng thái 64-bit nguyên tử đúng cách theo yêu cầu WDK
    LONG64 initialState = DLP_PACK_POLICY_STATE(
        volType,
        enableProtection,
        genBefore
    );
    InterlockedExchange64(&volContext->CombinedPolicyState, initialState);

    // Khởi tạo các trường nguyên tử
    volContext->ClassificationPending = 0;
    volContext->ClassificationRetries = 0;
    volContext->BusType = 0;
    volContext->IsRemovableMedia =
        (gotVolProps && BooleanFlagOn(devChars, FILE_REMOVABLE_MEDIA)) ? 1 : 0;
    volContext->F5Origin = (volType == DlpVolumeInternal)
        ? DlpF5OriginOutOfScope : DlpF5OriginUnknown;
    volContext->F5IdentityState = 0;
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
                LONG64 gstateNow = InterlockedCompareExchange64(&g_DlpData.GlobalPolicyState, 0, 0);
                DlpApplyVolumePolicyWithGeneration(
                    existingCtx,
                    DLP_GLOBAL_EXTRACT_ENABLED(gstateNow),
                    DLP_GLOBAL_EXTRACT_GEN(gstateNow));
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
    // Đọc lại atomic snapshot GlobalPolicyState và áp dụng qua DlpApplyVolumePolicyWithGeneration.
    //
    if (volType == DlpVolumeUsb) {
        LONG64 gstateAfter = InterlockedCompareExchange64(&g_DlpData.GlobalPolicyState, 0, 0);
        LONG genAfter = DLP_GLOBAL_EXTRACT_GEN(gstateAfter);
        BOOLEAN shouldEnable = DLP_GLOBAL_EXTRACT_ENABLED(gstateAfter);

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

    //
    // Nếu chưa thể xác định được qua Stack Inspection (ví dụ lớp ảo hóa VM che stack),
    // giữ nguyên DlpVolumeUnknown (Unverified). Việc xác minh BusType sẽ được chuyển giao
    // an toàn sang DlpPreCreate thông qua DlpQueueClassificationWorkerIfUnknown,
    // tuân thủ 100% quy tắc WDK (FltGetDiskDeviceObject chỉ được gọi trong I/O callback).
    //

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
