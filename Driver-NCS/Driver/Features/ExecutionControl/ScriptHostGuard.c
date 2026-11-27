#include "DlpDriver.h"
#include "ScriptHostGuard.h"

//
// Cấu trúc định nghĩa quy tắc Script Host và các phần mở rộng tương ứng
//
typedef struct _DLP_SCRIPT_HOST_RULE {
    PCSTR FastPrefix;            // Tiền tố tên file tối đa 14 ký tự (khớp PsGetProcessImageFileName)
    PCWSTR FullImageName;        // Tên đầy đủ để xác minh qua SeLocateProcessImageName
    BOOLEAN RequireFullName;     // TRUE nếu tên file dài hơn 14 ký tự bị PsGetProcessImageFileName cắt ngắn
    PCWSTR Extensions[8];        // Danh sách phần mở rộng cần chặn (không chứa dấu chấm)
} DLP_SCRIPT_HOST_RULE, *PDLP_SCRIPT_HOST_RULE;

static CONST DLP_SCRIPT_HOST_RULE g_ScriptHostRules[] = {
    // 1. Windows Command Prompt
    {
        "cmd.exe",
        L"cmd.exe",
        FALSE,
        { L"bat", L"cmd", NULL }
    },
    // 2. Windows PowerShell (Desktop)
    {
        "powershell.exe",
        L"powershell.exe",
        FALSE,
        { L"ps1", L"psm1", L"psd1", L"ps1xml", L"cdxml", L"psc1", NULL }
    },
    // 3. Windows PowerShell ISE (EPROCESS.ImageFileName cắt ngắn thành "powershell_ise")
    {
        "powershell_ise",
        L"powershell_ise.exe",
        TRUE,
        { L"ps1", L"psm1", L"psd1", L"ps1xml", L"cdxml", L"psc1", NULL }
    },
    // 4. PowerShell Core (Cross-platform)
    {
        "pwsh.exe",
        L"pwsh.exe",
        FALSE,
        { L"ps1", L"psm1", L"psd1", L"ps1xml", L"cdxml", L"psc1", NULL }
    },
    // 5. Windows Script Host (GUI)
    {
        "wscript.exe",
        L"wscript.exe",
        FALSE,
        { L"vbs", L"vbe", L"js", L"jse", L"wsf", L"wsh", NULL }
    },
    // 6. Windows Script Host (Console)
    {
        "cscript.exe",
        L"cscript.exe",
        FALSE,
        { L"vbs", L"vbe", L"js", L"jse", L"wsf", L"wsh", NULL }
    },
    // 7. Microsoft HTML Application Host
    {
        "mshta.exe",
        L"mshta.exe",
        FALSE,
        { L"hta", NULL }
    },
    // 8. WMI Command-line (XSL script execution)
    {
        "wmic.exe",
        L"wmic.exe",
        FALSE,
        { L"xsl", NULL }
    }
};

//
// Khớp tên file gốc (sau dấu '\' cuối cùng) của tiến trình với quy tắc Script Host
//
static BOOLEAN
DlpMatchFullImageBasename(
    _In_ PCUNICODE_STRING ImagePath,
    _In_ PCWSTR ExpectedName
)
{
    if (ImagePath == NULL || ImagePath->Buffer == NULL ||
        ImagePath->Length == 0 || (ImagePath->Length % sizeof(WCHAR)) != 0 ||
        ExpectedName == NULL) {
        return FALSE;
    }

    USHORT chars = ImagePath->Length / sizeof(WCHAR);
    USHORT startIdx = 0;
    for (USHORT i = chars; i > 0; --i) {
        if (ImagePath->Buffer[i - 1] == L'\\' || ImagePath->Buffer[i - 1] == L'/') {
            startIdx = i;
            break;
        }
    }

    UNICODE_STRING baseName;
    baseName.Buffer = &ImagePath->Buffer[startIdx];
    baseName.Length = (chars - startIdx) * sizeof(WCHAR);
    baseName.MaximumLength = baseName.Length;

    UNICODE_STRING expectedUni;
    RtlInitUnicodeString(&expectedUni, ExpectedName);
    return RtlEqualUnicodeString(&baseName, &expectedUni, TRUE);
}

//
// Xác minh đường dẫn thực tế và tên đầy đủ của tiến trình Script Host.
// Chỉ được gọi ở nhánh USB/Strict-Unknown sau khi fast-triage khớp.
//
static BOOLEAN
DlpVerifyScriptHostProcess(
    _In_ PEPROCESS Process,
    _In_ CONST DLP_SCRIPT_HOST_RULE* Rule
)
{
    //
    // ĐIỀU KIỆN AN TOÀN IRQL TUYỆT ĐỐI:
    // SeLocateProcessImageName truy cập dữ liệu Paged trong EPROCESS.
    // CHỈ ĐƯỢC PHÉP GỌI TẠI IRQL == PASSIVE_LEVEL VÀ KHI APC KHÔNG BỊ TẮT.
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
        return TRUE;
    }

    PUNICODE_STRING imagePath = NULL;
    NTSTATUS status = SeLocateProcessImageName(Process, &imagePath);
    if (!NT_SUCCESS(status) || imagePath == NULL || imagePath->Buffer == NULL || imagePath->Length == 0) {
        if (imagePath != NULL) {
            ExFreePool(imagePath);
        }
        // Nếu không lấy được đường dẫn đầy đủ, tiếp tục dùng kết quả fast-triage
        return TRUE;
    }

    if (Rule->RequireFullName && !DlpMatchFullImageBasename(imagePath, Rule->FullImageName)) {
        ExFreePool(imagePath);
        return FALSE;
    }

    if (!DlpIsTrustedWindowsPath(imagePath, TRUE)) {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "[DLP/SCRIPT] Canh bao: Script Host '%s' khong chay tu thu muc Windows he thong!\n",
            Rule->FastPrefix
        );
    }

    ExFreePool(imagePath);
    return TRUE;
}

//
// Lọc nhanh tiến trình bằng PsGetProcessImageFileName (0 allocations, < 50ns)
//
static CONST DLP_SCRIPT_HOST_RULE*
DlpFindScriptHostRuleFast(
    _In_ PEPROCESS Process
)
{
    if (Process == NULL) {
        return NULL;
    }

    PCHAR imgName = (PCHAR)PsGetProcessImageFileName(Process);
    if (imgName == NULL || imgName[0] == '\0') {
        return NULL;
    }

    for (ULONG i = 0; i < ARRAYSIZE(g_ScriptHostRules); i++) {
        if (_stricmp(imgName, g_ScriptHostRules[i].FastPrefix) == 0) {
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
// Phát hiện Alternate Data Stream (ADS) khác luồng mặc định "::$DATA"
// nhằm chặn bypass dạng safe.txt:evil.vbs hoặc safe.txt:hidden
//
static BOOLEAN
DlpIsNonDefaultAdsStream(
    _In_opt_ PCUNICODE_STRING Stream
)
{
    if (Stream == NULL || Stream->Buffer == NULL || Stream->Length == 0) {
        return FALSE;
    }

    UNICODE_STRING defaultDataStream = RTL_CONSTANT_STRING(L"::$DATA");
    return !RtlEqualUnicodeString(Stream, &defaultDataStream, TRUE);
}

//
// Hoàn tất từ chối truy cập Script Host, cập nhật telemetry và gửi cảnh báo bất đồng bộ
//
static FLT_PREOP_CALLBACK_STATUS
DlpScriptBlockRequest(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PEPROCESS RequestorProcess,
    _In_ CONST DLP_SCRIPT_HOST_RULE* HostRule,
    _In_opt_ PCUNICODE_STRING TargetName
)
{
    InterlockedIncrement(&g_DlpData.DeniedScriptExecutions);
    InterlockedIncrement(&g_DlpData.DeniedUsbExecutions);

    ULONG reqPid = FltGetRequestorProcessId(Data);
    HANDLE pid = (reqPid != 0)
        ? (HANDLE)(ULONG_PTR)reqPid
        : PsGetProcessId(RequestorProcess);

    DlpQueueAsyncExecNotification(RequestorProcess, pid, TargetName);

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "[DLP/SCRIPT] Blocked Script Host %s (PID=%p) executing script: %wZ\n",
        HostRule->FastPrefix,
        pid,
        TargetName
    );

    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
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

    // 3. Bỏ qua mở thư mục và các truy cập chỉ kiểm tra metadata/xóa (không đọc nội dung hay thực thi)
    ULONG options = Data->Iopb->Parameters.Create.Options;
    if ((options & FILE_DIRECTORY_FILE) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PIO_SECURITY_CONTEXT securityContext = Data->Iopb->Parameters.Create.SecurityContext;
    ACCESS_MASK desiredAccess = securityContext ? securityContext->DesiredAccess : MAXIMUM_ALLOWED;
    const ACCESS_MASK readOrExecMask =
        FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ |
        GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED;
    if ((desiredAccess & readOrExecMask) == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 4. Xác định ĐÚNG TIẾN TRÌNH YÊU CẦU I/O và lọc nhanh theo tên (không cấp phát pool)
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

    CONST DLP_SCRIPT_HOST_RULE* hostRule = DlpFindScriptHostRuleFast(requestorProcess);
    if (hostRule == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 5. Lấy Volume Context để xác định loại Volume đích trước khi gọi SeLocateProcessImageName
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
    BOOLEAN isRemovable =
        (InterlockedCompareExchange(&volCtx->IsRemovableMedia, 0, 0) != 0);
    ULONG f5Perm = DlpF5PermReadOnly;
    BOOLEAN isApproved = DlpF5GetVolumeApprovalState(volCtx, &f5Perm);
    FltReleaseContext(volCtx);

    // Nếu là ổ đĩa nội bộ (C:\, SSD/NVMe) -> Cho phép script chạy bình thường
    if (volType == DlpVolumeInternal) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Chỉ miễn trừ Script Host nếu USB được cấp quyền Full-Access (IT) trong Whitelist
    if (isApproved && f5Perm == DlpF5PermFull) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Nếu không phải USB và không phải thiết bị removable (và không bật Strict Mode đối với Unknown) -> Bỏ qua
    if (volType != DlpVolumeUsb && !isRemovable) {
        if (InterlockedCompareExchange(&g_DlpData.BlockUnknownVolumesOnExec, 0, 0) == 0) {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    // 6. Xác minh đường dẫn và tên đầy đủ của Script Host (chỉ chạy cho nhánh USB / Strict Unknown)
    if (!DlpVerifyScriptHostProcess(requestorProcess, hostRule)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Chặn fail-closed nếu Script Host mở file trên USB bằng File ID (không thể xác định extension ở PreCreate)
    if ((options & FILE_OPEN_BY_FILE_ID) != 0) {
        UNICODE_STRING fileIdMarker = RTL_CONSTANT_STRING(L"<FILE_OPEN_BY_FILE_ID>");
        return DlpScriptBlockRequest(Data, requestorProcess, hostRule, &fileIdMarker);
    }

    // 7. Truy vấn tên file chuẩn hóa (Normalized) để chống bypass bằng tên ngắn 8.3 (vd: MODULE~1.PSM)
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN canQueryFs = (KeGetCurrentIrql() == PASSIVE_LEVEL &&
                          IoGetTopLevelIrp() == NULL &&
                          !KeAreAllApcsDisabled());
    ULONG queryMethod = canQueryFs
        ? FLT_FILE_NAME_QUERY_DEFAULT
        : FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP;

    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | queryMethod, &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        status = FltGetFileNameInformation(Data, FLT_FILE_NAME_OPENED | queryMethod, &nameInfo);
    }
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Guardrail Strict Mode: miễn trừ đường dẫn Windows hệ thống trên System Volume
    if (volType != DlpVolumeUsb && !isRemovable &&
        DlpIsTrustedWindowsPath(&nameInfo->Name, FALSE)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // 8. So khớp phần mở rộng (sau chuẩn hóa) hoặc luồng ADS khác mặc định
    if (DlpIsTargetScriptExtension(hostRule, &nameInfo->Extension) ||
        DlpIsNonDefaultAdsStream(&nameInfo->Stream)) {
        FLT_PREOP_CALLBACK_STATUS blockResult =
            DlpScriptBlockRequest(Data, requestorProcess, hostRule, &nameInfo->Name);
        FltReleaseFileNameInformation(nameInfo);
        return blockResult;
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
