#include "DlpDriver.h"

//
// Gửi thông báo từ Driver lên User-Mode Service/GUI
//
VOID
DlpSendNotificationToUserMode(
    _In_ DLP_NOTIFICATION_TYPE Type,
    _In_ HANDLE ProcessId,
    _In_opt_ PCUNICODE_STRING FilePath,
    _In_ NTSTATUS Status
)
{
    // FltSendMessage và PsLookupProcessByProcessId chỉ được phép gọi ở IRQL < DISPATCH_LEVEL
    if (KeGetCurrentIrql() >= DISPATCH_LEVEL) {
        return;
    }

    // Nếu chưa có kết nối từ User-Mode thì bỏ qua
    PFLT_PORT clientPort = g_DlpData.ClientPort;
    if (clientPort == NULL) {
        return;
    }

    DLP_NOTIFICATION_MSG msg;
    RtlZeroMemory(&msg, sizeof(DLP_NOTIFICATION_MSG));

    msg.Type = Type;
    msg.ProcessId = HandleToULong(ProcessId);
    KeQuerySystemTime(&msg.Timestamp);
    msg.FinalStatus = Status;

    // Lấy tên file tiến trình (.exe) gửi lên GUI
    PEPROCESS proc = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &proc))) {
        PCHAR imgName = (PCHAR)PsGetProcessImageFileName(proc);
        if (imgName != NULL) {
            ANSI_STRING ansi;
            RtlInitAnsiString(&ansi, imgName);
            UNICODE_STRING ustr;
            ustr.Buffer = msg.ProcessImageName;
            ustr.MaximumLength = sizeof(msg.ProcessImageName);
            ustr.Length = 0;
            RtlAnsiStringToUnicodeString(&ustr, &ansi, FALSE);
        }
        ObDereferenceObject(proc);
    }

    if (FilePath != NULL && FilePath->Buffer != NULL) {
        USHORT copyLen = FilePath->Length;
        if (copyLen >= sizeof(msg.TargetFilePath)) {
            copyLen = sizeof(msg.TargetFilePath) - sizeof(WCHAR);
        }
        RtlCopyMemory(msg.TargetFilePath, FilePath->Buffer, copyLen);
        msg.TargetFilePath[copyLen / sizeof(WCHAR)] = L'\0';
    }

    //
    // Gửi thông báo một chiều với Timeout = 0 (Non-blocking):
    // Theo Microsoft Learn, khi *Timeout == 0, FltSendMessage không chờ ứng dụng UserMode nhận message.
    // Nếu UserMode chưa có FilterGetMessage sẵn sàng, hàm trả STATUS_TIMEOUT (được phân loại là Success trong NT).
    // Quyết định DENY trên đường I/O hoàn toàn độc lập với việc gửi thông báo này.
    //
    LARGE_INTEGER timeout;
    timeout.QuadPart = 0; // 0: Non-blocking, không stall luồng gọi I/O

    // Không cần UserMode reply
    NTSTATUS sendStatus = FltSendMessage(
        g_DlpData.FilterHandle,
        &clientPort,
        &msg,
        sizeof(DLP_NOTIFICATION_MSG),
        NULL,
        NULL,
        &timeout
    );

    if (sendStatus == STATUS_TIMEOUT) {
        // Message không được giao kịp thời do chưa có FilterGetMessage chờ sẵn.
        // Tuyệt đối không ảnh hưởng tới quyết định DENY trong kernel.
    } else if (!NT_SUCCESS(sendStatus)) {
        // Port đã ngắt kết nối hoặc lỗi giao tiếp khác.
    }
}

//
// Xử lý khi User-Mode Service/GUI kết nối vào Port
//
NTSTATUS
DlpPortConnectNotify(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID *ConnectionCookie
)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);

    PAGED_CODE();

    DbgPrint("[DLP] User-Mode da ket noi thanh cong voi Communication Port.\n");
    InterlockedExchangePointer((PVOID*)&g_DlpData.ClientPort, ClientPort);
    if (ConnectionCookie != NULL) {
        *ConnectionCookie = (PVOID)ClientPort;
    }
    return STATUS_SUCCESS;
}

//
// Xử lý khi User-Mode Service/GUI ngắt kết nối
//
VOID
DlpPortDisconnectNotify(
    _In_opt_ PVOID ConnectionCookie
)
{
    PAGED_CODE();

    DbgPrint("[DLP] User-Mode da ngat ket noi voi Communication Port.\n");
    PFLT_PORT client = (PFLT_PORT)ConnectionCookie;
    if (client != NULL) {
        InterlockedCompareExchangePointer((PVOID*)&g_DlpData.ClientPort, NULL, client);
        // Lưu ý: Tuyệt đối không gọi FltCloseClientPort ở đây.
        // Filter Manager sẽ tự động đóng ClientPort ngay sau khi hàm này hoàn tất.
    }
}

//
// Nhận và xử lý thông điệp/lệnh gửi từ User-Mode xuống Kernel
//
NTSTATUS
DlpPortMessageNotify(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferSize) PVOID InputBuffer,
    _In_ ULONG InputBufferSize,
    _Out_writes_bytes_to_opt_(OutputBufferSize, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferSize,
    _Out_ PULONG ReturnOutputBufferLength
)
{
    UNREFERENCED_PARAMETER(PortCookie);
    PAGED_CODE();

    if (ReturnOutputBufferLength == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferSize < sizeof(DLP_COMMAND_MSG)) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Sao chép an toàn InputBuffer vào local stack bên trong __try / __except.
    // Tránh nguy cơ truy cập bộ nhớ UserMode chưa được khóa gây kernel bugcheck.
    //
    DLP_COMMAND_MSG localCmd = { 0 };
    __try {
        RtlCopyMemory(&localCmd, InputBuffer, sizeof(localCmd));
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    // Bảo đảm ký tự kết thúc null trong giới hạn mảng VolumeDeviceName
    localCmd.VolumeDeviceName[(sizeof(localCmd.VolumeDeviceName) / sizeof(WCHAR)) - 1] = L'\0';

    //
    // Feature 2: USB Binary Execution Policy Command Handling
    // Xử lý độc lập với Feature 1 (DLP Read-Only).
    //
    if (localCmd.Command == DlpCmdSetExecutionPolicy ||
        localCmd.Command == DlpCmdQueryExecutionPolicy)
    {
        DLP_EXECUTION_POLICY_REPLY execReply = { 0 };

        if (OutputBuffer == NULL ||
            OutputBufferSize < sizeof(execReply))
        {
            return STATUS_BUFFER_TOO_SMALL;
        }

        if (localCmd.Command == DlpCmdSetExecutionPolicy)
        {
            InterlockedExchange(
                &g_DlpData.EnableUsbExecutionBlock,
                localCmd.EnableDlpBlocking ? TRUE : FALSE
            );

            // Điều kiện an toàn khi bật Strict: Chỉ cho phép bật Strict Mode khi
            // System Volume đã được xác minh để tránh nguy cơ làm tê liệt hệ điều hành
            BOOLEAN allowStrict = localCmd.BlockFileOpen && g_DlpData.SystemVolumeVerified;

            InterlockedExchange(
                &g_DlpData.BlockUnknownVolumesOnExec,
                allowStrict ? TRUE : FALSE
            );

            DbgPrint("[DLP/EXEC] Cap nhat policy: EnableUsbExecutionBlock = %d, BlockUnknown = %d (SystemVerified = %d)\n",
                g_DlpData.EnableUsbExecutionBlock, g_DlpData.BlockUnknownVolumesOnExec, g_DlpData.SystemVolumeVerified);
        }

        execReply.Status = STATUS_SUCCESS;

        execReply.Enabled =
            (InterlockedCompareExchange(
                &g_DlpData.EnableUsbExecutionBlock,
                0, 0) != 0);

        execReply.DeniedProcessCount =
            InterlockedCompareExchange(
                &g_DlpData.DeniedUsbExecutions,
                0, 0
            );

        __try {
            RtlCopyMemory(
                OutputBuffer,
                &execReply,
                sizeof(execReply)
            );
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }

        *ReturnOutputBufferLength = sizeof(execReply);

        return STATUS_SUCCESS;
    }

    DLP_COMMAND_REPLY localReply = { 0 };
    BOOLEAN hasReply = FALSE;

    if (OutputBuffer != NULL && OutputBufferSize >= sizeof(DLP_COMMAND_REPLY)) {
        hasReply = TRUE;
    }

    switch (localCmd.Command) {
        
        case DlpCmdSetPolicy:
            // Tuần tự hóa toàn bộ tiến trình cập nhật chính sách bằng KMUTEX (hoàn toàn tại PASSIVE_LEVEL, không nâng IRQL)
            KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive, KernelMode, FALSE, NULL);

            InterlockedIncrement(&g_DlpData.PolicyGeneration);
            InterlockedExchange(&g_DlpData.EnableDlpBlocking, localCmd.EnableDlpBlocking ? TRUE : FALSE);
            InterlockedExchange(&g_DlpData.BlockFileOpen, FALSE); // Total Lockdown da duoc loai bo; luon giu FALSE (Che do Chong ghi / Read-Only)

            DbgPrint("[DLP] Cap nhat policy (Serialized PASSIVE): EnableDlpBlocking = %d, WriteProtectOnly = 1 (Gen: %d)\n",
                localCmd.EnableDlpBlocking, g_DlpData.PolicyGeneration);

            // Đồng bộ trạng thái ProtectionEnabled tới toàn bộ USB Volume Contexts
            {
                ULONG syncedCount = 0;
                NTSTATUS syncStatus = DlpSyncAllVolumesProtection(
                    localCmd.EnableDlpBlocking ? TRUE : FALSE,
                    &syncedCount
                );
                if (hasReply) {
                    localReply.Status = syncStatus;
                    localReply.ActiveUsbVolumesCount = syncedCount;
                }
            }

            KeReleaseMutex(&g_DlpData.PolicyMutex, FALSE);
            break;

        case DlpCmdRegisterUsbVolume:
            if (localCmd.VolumeDeviceName[0] != L'\0') {
                DlpRegisterUsbVolumeName(localCmd.VolumeDeviceName);
                if (hasReply) {
                    localReply.Status = STATUS_SUCCESS;
                    localReply.ActiveUsbVolumesCount = g_DlpData.ProtectedVolumeCount;
                }
            } else {
                if (hasReply) localReply.Status = STATUS_INVALID_PARAMETER;
            }
            break;

        case DlpCmdQueryVolumeStatus:
            if (localCmd.VolumeDeviceName[0] != L'\0') {
                PFLT_VOLUME volume = NULL;
                PUSB_VOLUME_CONTEXT ctx = NULL;

                // Tìm volume an toàn bằng FltEnumerateVolumes + VolumeContext mà KHÔNG mở file/volume.
                // Tránh triệt để việc bị chính cơ chế Lockdown chặn trả về STATUS_ACCESS_DENIED (0xC0000022).
                NTSTATUS queryStatus = DlpFindVolumeByName(localCmd.VolumeDeviceName, &volume);
                if (NT_SUCCESS(queryStatus) && volume != NULL) {
                    __try {
                        queryStatus = FltGetVolumeContext(g_DlpData.FilterHandle, volume, (PFLT_CONTEXT *)&ctx);
                        if (NT_SUCCESS(queryStatus) && ctx != NULL) {
                            LONG64 state = InterlockedCompareExchange64(&ctx->CombinedPolicyState, 0, 0);
                            DLP_VOLUME_TYPE type = DLP_EXTRACT_TYPE(state);
                            BOOLEAN enabled = DLP_EXTRACT_ENABLED(state);
                            LONG gen = DLP_EXTRACT_GEN(state);

                            STORAGE_BUS_TYPE busType = (STORAGE_BUS_TYPE)ctx->BusType;
                            if (busType == BusTypeUnknown) {
                                PDEVICE_OBJECT diskDev = NULL;
                                if (NT_SUCCESS(FltGetDiskDeviceObject(volume, &diskDev)) && diskDev != NULL) {
                                    DlpQueryStorageBusType(diskDev, &busType);
                                    ObDereferenceObject(diskDev);
                                }
                            }

                            RtlStringCchCopyW(localReply.VolumeStatus.VolumeDeviceName, 64, localCmd.VolumeDeviceName);
                            localReply.VolumeStatus.BusType = (ULONG)busType;
                            localReply.VolumeStatus.KernelVolumeType = (ULONG)type;
                            localReply.VolumeStatus.ProtectionEnabled = enabled;
                            localReply.VolumeStatus.PolicyGeneration = gen;
                            localReply.VolumeStatus.PreCreateCalls = InterlockedCompareExchange(&ctx->PreCreateCalls, 0, 0);
                            localReply.VolumeStatus.PreWriteCalls = InterlockedCompareExchange(&ctx->PreWriteCalls, 0, 0);
                            localReply.VolumeStatus.DeniedWrites = InterlockedCompareExchange(&ctx->DeniedWrites, 0, 0);
                            localReply.VolumeStatus.PostCreateCalls = InterlockedCompareExchange(&ctx->PostCreateCalls, 0, 0);
                            localReply.VolumeStatus.DeniedOpens = InterlockedCompareExchange(&ctx->DeniedOpens, 0, 0);
                            localReply.VolumeStatus.DeniedReads = InterlockedCompareExchange(&ctx->DeniedReads, 0, 0);

                            localReply.Status = STATUS_SUCCESS;
                            FltReleaseContext(ctx);
                            ctx = NULL;
                        } else {
                            localReply.Status = queryStatus;
                        }
                    }
                    __finally {
                        // Bảo đảm reference của volume và context LUÔN được giải phóng ở mọi nhánh thoát
                        if (ctx != NULL) {
                            FltReleaseContext(ctx);
                            ctx = NULL;
                        }
                        FltObjectDereference(volume);
                    }
                } else {
                    localReply.Status = queryStatus;
                    if (queryStatus == STATUS_BUFFER_TOO_SMALL) {
                        DbgPrint("[DLP] QueryVolumeStatus: Truy van tam thoi that bai cho %ws (STATUS_BUFFER_TOO_SMALL, he thong dang thay doi volume)\n",
                            localCmd.VolumeDeviceName);
                    } else if (queryStatus == STATUS_NOT_FOUND) {
                        DbgPrint("[DLP] QueryVolumeStatus: Khong tim thay volume %ws duoc Filter Manager quan ly\n",
                            localCmd.VolumeDeviceName);
                    }
                }
            } else {
                localReply.Status = STATUS_INVALID_PARAMETER;
            }
            break;

        default:
            if (hasReply) localReply.Status = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }

    //
    // Sao chép an toàn dữ liệu trả về vào OutputBuffer bên trong __try / __except
    //
    if (hasReply) {
        __try {
            RtlCopyMemory(OutputBuffer, &localReply, sizeof(DLP_COMMAND_REPLY));
            *ReturnOutputBufferLength = sizeof(DLP_COMMAND_REPLY);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
    }

    return STATUS_SUCCESS;
}
