#include "DlpDriver.h"

//
// Kiểm tra chuỗi UNICODE_STRING có chứa chuỗi con không phân biệt hoa thường
//
static BOOLEAN
DlpUnicodeStringContainsIgnoreCase(
    _In_ PCUNICODE_STRING Source,
    _In_ PCWSTR Substring
)
{
    if (Source == NULL || Source->Buffer == NULL || Substring == NULL) {
        return FALSE;
    }

    SIZE_T subLen = wcslen(Substring);
    SIZE_T srcLen = Source->Length / sizeof(WCHAR);

    if (srcLen < subLen) {
        return FALSE;
    }

    for (SIZE_T i = 0; i <= srcLen - subLen; i++) {
        if (_wcsnicmp(&Source->Buffer[i], Substring, subLen) == 0) {
            return TRUE;
        }
    }

    return FALSE;
}

//
// Feature 2: USB Binary Execution Protection
//
// Chặn tạo tiến trình có executable image nằm trên USB.
// - Không kiểm tra phần mở rộng file (.exe, .com, .scr...).
// - Không can thiệp IRP_MJ_READ (Notepad, VS Code, Hex Editor vẫn đọc được).
// - KHÔNG gọi IOCTL, KHÔNG duyệt device stack từ callback này để tránh deadlock và treo hệ thống.
// - Chỉ đọc trạng thái đã được phân loại trong cache của USB_VOLUME_CONTEXT (0ms, non-blocking).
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

    // 1. NULL là thông báo tiến trình kết thúc -> Bỏ qua.
    if (CreateInfo == NULL) {
        return;
    }

    // 2. Feature 2 OFF -> Không can thiệp.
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

    // 3. Lấy Volume của executable image từ FileObject.
    status = FltGetVolumeFromFileObject(
        g_DlpData.FilterHandle,
        CreateInfo->FileObject,
        &volume
    );

    if (!NT_SUCCESS(status) || volume == NULL) {
        // Không xác định được volume từ FileObject.
        // Ghi nhận telemetry chẩn đoán, cho phép tiếp tục để tránh chặn nhầm.
        InterlockedIncrement(&g_DlpData.ExecutionVolumeLookupFailures);
        return;
    }

    // 4. Lấy Volume Context đã được phân loại trong cache.
    // TUYỆT ĐỐI KHÔNG gọi IOCTL hoặc duyệt device stack từ process callback
    // để bảo đảm callback hoàn tất cực nhanh và không bao giờ gây deadlock.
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

    // Giải phóng reference volume bắt buộc ngay lập tức.
    FltObjectDereference(volume);
    volume = NULL;

    //
    // 5. Thẩm định chính sách thực thi (Execution Policy Decision)
    //

    // TRƯỜNG HỢP A: Ổ nội bộ đã xác minh (DlpVolumeInternal)
    // -> CHO PHÉP (ALLOW). Tuyệt đối không can thiệp, ngăn chặn hoàn toàn chặn nhầm C:\.
    if (type == DlpVolumeInternal) {
        return;
    }

    // TRƯỜNG HỢP B: Ổ USB đã xác minh (DlpVolumeUsb)
    // -> TỪ CHỐI (DENY). Chặn tạo tiến trình ngay tại kernel.
    if (type == DlpVolumeUsb) {
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "[DLP/EXEC] Blocked USB process: PID=%p Status=0x%08X\n",
            ProcessId,
            (ULONG)STATUS_ACCESS_DENIED
        );
        return;
    }

    // TRƯỜNG HỢP C: Volume chưa xác minh (DlpVolumeUnknown - Unverified)
    // Ghi nhận telemetry phục vụ kiểm thử và xử lý theo chế độ kiểm soát Unknown.
    InterlockedIncrement(&g_DlpData.ExecutionUnknownVolumeCount);

    if (InterlockedCompareExchange(&g_DlpData.BlockUnknownVolumesOnExec, 0, 0) != 0) {
        //
        // ĐIỀU KIỆN AN TOÀN KHI BẬT STRICT MODE (Strict Mode Safety Guardrails):
        // Tuyệt đối không cho phép Strict Mode chặn các tiến trình hoặc tệp hệ thống cốt lõi!
        //
        BOOLEAN isCriticalSystem = FALSE;

        // 1. Miễn trừ tiến trình hệ thống cốt lõi (PID 4 = System)
        if (ProcessId == (HANDLE)4) {
            isCriticalSystem = TRUE;
        }

        // 2. Miễn trừ các executable image nằm trong thư mục Windows (\Windows\... hoặc \SystemRoot\...)
        if (CreateInfo->ImageFileName != NULL && CreateInfo->ImageFileName->Buffer != NULL) {
            if (DlpUnicodeStringContainsIgnoreCase(CreateInfo->ImageFileName, L"\\Windows\\") ||
                DlpUnicodeStringContainsIgnoreCase(CreateInfo->ImageFileName, L"\\SystemRoot\\")) {
                isCriticalSystem = TRUE;
            }
        }

        if (isCriticalSystem) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_WARNING_LEVEL,
                "[DLP/EXEC] Strict Mode Guardrail: Allowed critical system process on unverified volume: PID=%p\n",
                ProcessId
            );
            return;
        }

        // Chế độ nghiêm ngặt (Strict / Zero-Trust): Chặn volume chưa xác minh
        CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
        InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "[DLP/EXEC] Blocked UNKNOWN volume process (Strict Mode): PID=%p Status=0x%08X\n",
            ProcessId,
            (ULONG)STATUS_ACCESS_DENIED
        );
    } else {
        // Chế độ mặc định (Permissive Mode): Cho phép để an toàn tránh chặn nhầm tiến trình hệ thống,
        // nhưng ghi log cảnh báo để theo dõi trong giai đoạn kiểm thử VM.
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "[DLP/EXEC] Allowed UNKNOWN volume process (Permissive Mode): PID=%p\n",
            ProcessId
        );
    }
}
