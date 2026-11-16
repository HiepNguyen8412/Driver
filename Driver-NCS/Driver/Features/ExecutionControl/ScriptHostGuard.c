#include "DlpDriver.h"
#include "ScriptHostGuard.h"

//
// Cấu trúc định nghĩa quy tắc Script Host và các phần mở rộng tương ứng
//
typedef struct _DLP_SCRIPT_HOST_RULE {
    PCSTR HostImageName;         // Tên file thực thi của Script Host (ASCII)
    PCWSTR Extensions[8];        // Danh sách phần mở rộng cần chặn (không chứa dấu chấm)
} DLP_SCRIPT_HOST_RULE, *PDLP_SCRIPT_HOST_RULE;

static CONST DLP_SCRIPT_HOST_RULE g_ScriptHostRules[] = {
    // 1. Windows Command Prompt
    {
        "cmd.exe",
        { L"bat", L"cmd", NULL }
    },
    // 2. Windows PowerShell (Desktop)
    {
        "powershell.exe",
        { L"ps1", L"psm1", L"psd1", NULL }
    },
    // 3. PowerShell Core (Cross-platform)
    {
        "pwsh.exe",
        { L"ps1", L"psm1", L"psd1", NULL }
    },
    // 4. Windows Script Host (GUI)
    {
        "wscript.exe",
        { L"vbs", L"vbe", L"js", L"jse", L"wsf", L"wsh", NULL }
    },
    // 5. Windows Script Host (Console)
    {
        "cscript.exe",
        { L"vbs", L"vbe", L"js", L"jse", L"wsf", L"wsh", NULL }
    },
    // 6. Microsoft HTML Application Host
    {
        "mshta.exe",
        { L"hta", NULL }
    }
};

//
// Xác minh đường dẫn thực tế của tiến trình Image (Điểm 1: Không tin cậy mù quáng vào PsGetProcessImageFileName)
// Kiểm tra xem tiến trình có thực sự bắt nguồn từ System Volume (\Windows\System32\ hoặc \SystemRoot\System32\) không.
//
static BOOLEAN
DlpVerifyScriptHostPath(
    _In_ PEPROCESS Process
)
{
    //
    // ĐIỀU KIỆN AN TOÀN IRQL TUYỆT ĐỐI:
    // SeLocateProcessImageName truy cập dữ liệu Paged trong EPROCESS.
    // CHỈ ĐƯỢC PHÉP GỌI TẠI IRQL == PASSIVE_LEVEL VÀ KHI APC KHÔNG BỊ TẮT.
    // Nếu KeGetCurrentIrql() != PASSIVE_LEVEL hoặc KeAreAllApcsDisabled(),
    // lập tức bỏ qua và trả về TRUE (fallback an toàn), không bao giờ mạo hiểm gây BSOD!
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
        return TRUE;
    }

    PUNICODE_STRING imagePath = NULL;
    NTSTATUS status;
    BOOLEAN isTrustedSystemHost = FALSE;

    status = SeLocateProcessImageName(Process, &imagePath);
    if (!NT_SUCCESS(status) || imagePath == NULL || imagePath->Buffer == NULL) {
        // Nếu không lấy được đường dẫn đầy đủ, tiếp tục với tên đã nhận diện
        return TRUE;
    }

    // So khop tien to voi \SystemRoot\ hoac SystemVolumeName\Windows
    UNICODE_STRING sysRootPrefix = RTL_CONSTANT_STRING(L"\\SystemRoot\\");
    if (RtlPrefixUnicodeString(&sysRootPrefix, imagePath, TRUE)) {
        isTrustedSystemHost = TRUE;
    } else if (g_DlpData.SystemVolumeVerified && g_DlpData.SystemVolumeName[0] != L'\0') {
        WCHAR sysWinPrefix[96];
        if (NT_SUCCESS(RtlStringCchPrintfW(
                sysWinPrefix,
                ARRAYSIZE(sysWinPrefix),
                L"%ws\\Windows\\",
                g_DlpData.SystemVolumeName)))
        {
            UNICODE_STRING sysWinUni;
            RtlInitUnicodeString(&sysWinUni, sysWinPrefix);
            if (RtlPrefixUnicodeString(&sysWinUni, imagePath, TRUE)) {
                isTrustedSystemHost = TRUE;
            }
        }
    }

    ExFreePool(imagePath);
    return isTrustedSystemHost;
}

//
// Kiểm tra xem tiến trình hiện tại có phải là một trong các Script Host được quản lý không
//
static CONST DLP_SCRIPT_HOST_RULE*
DlpFindScriptHostRule(
    _In_ PEPROCESS Process
)
{
    if (Process == NULL) {
        return NULL;
    }

    // Bước 1: Lọc nhanh bằng tên tiến trình (Fast-Triage, < 50 nanoseconds)
    PCHAR imgName = (PCHAR)PsGetProcessImageFileName(Process);
    if (imgName == NULL || imgName[0] == '\0') {
        return NULL;
    }

    for (ULONG i = 0; i < ARRAYSIZE(g_ScriptHostRules); i++) {
        if (_stricmp(imgName, g_ScriptHostRules[i].HostImageName) == 0) {
            // Bước 2 (Điểm 1): Xác minh đường dẫn Image thực tế của Host
            if (!DlpVerifyScriptHostPath(Process)) {
                DbgPrintEx(
                    DPFLTR_IHVDRIVER_ID,
                    DPFLTR_WARNING_LEVEL,
                    "[DLP/SCRIPT] Canh bao: Script Host '%s' khong chay tu thu muc Windows he thong!\n",
                    imgName
                );
            }
            return &g_ScriptHostRules[i];
        }
    }

    return NULL;
}

//
// Kiểm tra xem phần mở rộng của file có thuộc danh sách chặn của Script Host này không
//
static BOOLEAN
DlpIsTargetScriptExtension(
    _In_ CONST DLP_SCRIPT_HOST_RULE* Rule,
    _In_ PCUNICODE_STRING Extension
)
{
    if (Rule == NULL || Extension == NULL || Extension->Buffer == NULL || Extension->Length == 0) {
        return FALSE;
    }

    for (ULONG i = 0; Rule->Extensions[i] != NULL; i++) {
        UNICODE_STRING extUni;
        RtlInitUnicodeString(&extUni, Rule->Extensions[i]);
        if (RtlEqualUnicodeString(Extension, &extUni, TRUE)) {
            return TRUE;
        }
    }

    return FALSE;
}

//
// Callback kiểm soát Script Host trong PreCreate (Features/ExecutionControl)
//
// Trả về:
//   FLT_PREOP_COMPLETE: Đã chặn truy cập và gán STATUS_ACCESS_DENIED.
//   FLT_PREOP_SUCCESS_NO_CALLBACK: Không phải Script Host trên USB hoặc cho phép tiếp tục.
//
FLT_PREOP_CALLBACK_STATUS
DlpScriptHostGuardPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects
)
{
    // 1. Kiểm tra nhanh: Feature 2 có đang BẬT không? (Atomic read, 0ms)
    if (InterlockedCompareExchange(&g_DlpData.EnableUsbExecutionBlock, 0, 0) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 2. Bỏ qua các thao tác từ Kernel Mode hoặc Paging I/O
    if (Data->RequestorMode == KernelMode || (Data->Iopb->IrpFlags & IRP_PAGING_IO) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 3. Xác định ĐÚNG TIẾN TRÌNH YÊU CẦU I/O (Requestor Process):
    // Trong Filter Manager, thread hiện tại có thể là System Worker Thread hoặc Cache Manager.
    // BẮT BUỘC dùng FltGetRequestorProcess(Data) để lấy đúng tiến trình gốc yêu cầu I/O.
    PEPROCESS requestorProcess = FltGetRequestorProcess(Data);
    if (requestorProcess == NULL && Data->Thread != NULL) {
        requestorProcess = IoThreadToProcess(Data->Thread);
    }
    if (requestorProcess == NULL) {
        requestorProcess = PsGetCurrentProcess();
    }

    if (requestorProcess == NULL || requestorProcess == PsInitialSystemProcess) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    CONST DLP_SCRIPT_HOST_RULE* hostRule = DlpFindScriptHostRule(requestorProcess);
    if (hostRule == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 4. Lấy Volume Context để xác định loại Volume đích
    PUSB_VOLUME_CONTEXT volCtx = NULL;
    NTSTATUS status = FltGetVolumeContext(
        FltObjects->Filter,
        FltObjects->Volume,
        (PFLT_CONTEXT*)&volCtx
    );

    if (!NT_SUCCESS(status) || volCtx == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    LONG64 state = InterlockedCompareExchange64(&volCtx->CombinedPolicyState, 0, 0);
    DLP_VOLUME_TYPE volType = DLP_EXTRACT_TYPE(state);
    FltReleaseContext(volCtx);

    // Nếu là ổ đĩa nội bộ (C:\, SSD/NVMe) -> Cho phép script chạy bình thường
    if (volType == DlpVolumeInternal) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Nếu không phải USB (và không bật Strict Mode đối với Unknown) -> Bỏ qua
    if (volType != DlpVolumeUsb) {
        if (InterlockedCompareExchange(&g_DlpData.BlockUnknownVolumesOnExec, 0, 0) == 0) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    // 5. File nằm trên USB và tiến trình là Script Host:
    // Kiểm tra tên file và phần mở rộng
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    ULONG queryFlags = (IoGetTopLevelIrp() == NULL && !KeAreAllApcsDisabled())
        ? (FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT)
        : (FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP);

    status = FltGetFileNameInformation(Data, queryFlags, &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 6. So khớp phần mở rộng file với danh sách quy tắc của Host này
    if (DlpIsTargetScriptExtension(hostRule, &nameInfo->Extension)) {
        // PHÁT HIỆN HÀNH VI CHẠY SCRIPT TỪ USB:
        // Cập nhật bộ đếm thống kê nguyên tử
        InterlockedIncrement(&g_DlpData.DeniedScriptExecutions);
        InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

        // Gửi cảnh báo bất đồng bộ về User-Mode (CLI / GUI Toast)
        HANDLE pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
        DlpQueueAsyncExecNotification(requestorProcess, pid, &nameInfo->Name);

        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "[DLP/SCRIPT] Blocked Script Host %s (PID=%p) executing script: %wZ\n",
            hostRule->HostImageName,
            pid,
            &nameInfo->Name
        );

        FltReleaseFileNameInformation(nameInfo);

        // CHẶN MỞ FILE PHỤC VỤ THỰC THI SCRIPT:
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

