#include "DlpDriver.h"

//
// Feature 2: USB Binary Execution Protection
//
// Chan tao tien trinh co executable image tren USB.
// Khong kiem tra phan mo rong file.
// Khong chan IRP_MJ_READ.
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

    UNREFERENCED_PARAMETER(Process);

    // 1. NULL la thong bao tien trinh ket thuc.
    if (CreateInfo == NULL) {
        return;
    }

    // 2. Feature 2 OFF -> khong chan.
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

    // 3. Lay volume cua executable image.
    status = FltGetVolumeFromFileObject(
        g_DlpData.FilterHandle,
        CreateInfo->FileObject,
        &volume
    );

    if (!NT_SUCCESS(status) || volume == NULL) {
        // Khong xac dinh duoc volume.
        // Ghi nhan telemetry de phuc vu kiem thu, cho phep tiep tuc de tranh chan nham.
        InterlockedIncrement(&g_DlpData.ExecutionVolumeLookupFailures);
        return;
    }

    // 4. Lay volume context da duoc driver phan loai.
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

    // 5. Thu nhan dien USB neu volume chua ro.
    // Chi dung helper khong cho I/O blocking.
    if (type == DlpVolumeUnknown) {
        type = DlpClassifyVolumeNonBlocking(volume);
    }

    if (type == DlpVolumeUnknown) {
        // Ghi nhan telemetry volume chua ro loai de theo doi kiem thu
        InterlockedIncrement(&g_DlpData.ExecutionUnknownVolumeCount);
    }

    // Giai phong reference volume bat buoc.
    FltObjectDereference(volume);
    volume = NULL;

    // 6. Neu file image nam tren USB -> DENY.
    if (type == DlpVolumeUsb &&
        InterlockedCompareExchange(
            &g_DlpData.EnableUsbExecutionBlock,
            0,
            0) != 0)
    {
        CreateInfo->CreationStatus =
            STATUS_ACCESS_DENIED;

        InterlockedIncrement(
            &g_DlpData.DeniedUsbExecutions
        );

        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "[DLP/EXEC] Blocked USB process: "
            "PID=%p Status=0x%08X\n",
            ProcessId,
            (ULONG)STATUS_ACCESS_DENIED
        );
    }
}

