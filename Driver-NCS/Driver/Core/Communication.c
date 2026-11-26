#include "DlpDriver.h"

//
// Đóng toàn bộ các ClientPort đang mở một cách an toàn với EX_RUNDOWN_REF (dùng
// trong Unload/Error)
//
VOID DlpCloseAllClientPorts(VOID) {
  for (ULONG i = 0; i < DLP_MAX_CLIENT_PORTS; i++) {
    PDLP_CLIENT_SLOT slot = &g_DlpData.ClientPorts[i];
    PFLT_PORT portToClose = NULL;
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
    if (slot->Port != NULL && !slot->Closing) {
      slot->Closing = TRUE;
      portToClose = slot->Port;
      slot->Port = NULL;
    }
    KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);

    if (portToClose != NULL) {
      ExWaitForRundownProtectionRelease(&slot->Rundown);
      if (g_DlpData.FilterHandle != NULL) {
        FltCloseClientPort(g_DlpData.FilterHandle, &portToClose);
      }

      KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
      slot->Closing = FALSE;
      KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);
    }
  }
}

//
// Gửi thông báo từ Driver lên toàn bộ User-Mode client đang kết nối
// (Non-blocking, Rundown-protected)
//
VOID DlpSendNotificationWithImageNameToUserMode(
    _In_ DLP_NOTIFICATION_TYPE Type, _In_ ULONG ProcessId,
    _In_opt_ PCSTR ProcessImageNameAnsi, _In_opt_ PCUNICODE_STRING FilePath,
    _In_ NTSTATUS Status) {
  // RtlAnsiStringToUnicodeString su dung bang ma NLS trong Paged Pool (yeu cau PASSIVE_LEVEL).
  if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled() ||
      g_DlpData.FilterHandle == NULL) {
    return;
  }

  PDLP_NOTIFICATION_MSG msg = (PDLP_NOTIFICATION_MSG)ExAllocatePool2(
      POOL_FLAG_NON_PAGED, sizeof(DLP_NOTIFICATION_MSG), DLP_POOL_TAG);
  if (msg == NULL) {
    return;
  }
  RtlZeroMemory(msg, sizeof(DLP_NOTIFICATION_MSG));

  msg->Type = Type;
  msg->ProcessId = ProcessId;
  KeQuerySystemTime(&msg->Timestamp);
  msg->FinalStatus = Status;

  if (ProcessImageNameAnsi != NULL) {
    ANSI_STRING ansi;
    UNICODE_STRING ustr;
    RtlInitAnsiString(&ansi, ProcessImageNameAnsi);
    ustr.Buffer = msg->ProcessImageName;
    ustr.MaximumLength = sizeof(msg->ProcessImageName) - sizeof(WCHAR);
    ustr.Length = 0;
    if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&ustr, &ansi, FALSE))) {
      msg->ProcessImageName[0] = L'\0';
    } else {
      msg->ProcessImageName[ARRAYSIZE(msg->ProcessImageName) - 1] = L'\0';
    }
  } else if (ProcessId != 0) {
    PEPROCESS proc = NULL;
    if (NT_SUCCESS(
            PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)ProcessId, &proc))) {
      PCHAR imgName = (PCHAR)PsGetProcessImageFileName(proc);
      if (imgName != NULL) {
        ANSI_STRING ansi;
        UNICODE_STRING ustr;
        RtlInitAnsiString(&ansi, imgName);
        ustr.Buffer = msg->ProcessImageName;
        ustr.MaximumLength = sizeof(msg->ProcessImageName) - sizeof(WCHAR);
        ustr.Length = 0;
        if (!NT_SUCCESS(RtlAnsiStringToUnicodeString(&ustr, &ansi, FALSE))) {
          msg->ProcessImageName[0] = L'\0';
        } else {
          msg->ProcessImageName[ARRAYSIZE(msg->ProcessImageName) - 1] = L'\0';
        }
      }
      ObDereferenceObject(proc);
    }
  }

  if (FilePath != NULL && FilePath->Buffer != NULL && FilePath->Length > 0) {
    USHORT copyLen = FilePath->Length & ~(USHORT)(sizeof(WCHAR) - 1);
    if (copyLen >= sizeof(msg->TargetFilePath)) {
      copyLen = sizeof(msg->TargetFilePath) - sizeof(WCHAR);
    }
    if (copyLen > 0) {
      RtlCopyMemory(msg->TargetFilePath, FilePath->Buffer, copyLen);
    }
    msg->TargetFilePath[copyLen / sizeof(WCHAR)] = L'\0';
  }

  //
  // Gửi thông báo một chiều với Timeout = 0 (Non-blocking):
  // Rundown protection bảo đảm ClientPort không bao giờ bị đóng/giải phóng khi
  // FltSendMessage đang chạy.
  //
  LARGE_INTEGER timeout;
  timeout.QuadPart = 0;

  for (ULONG i = 0; i < DLP_MAX_CLIENT_PORTS; i++) {
    PDLP_CLIENT_SLOT slot = &g_DlpData.ClientPorts[i];
    PFLT_PORT port = NULL;
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
    if (slot->Port != NULL && !slot->Closing &&
        ExAcquireRundownProtection(&slot->Rundown)) {
      port = slot->Port;
    }
    KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);

    if (port != NULL) {
      (VOID) FltSendMessage(g_DlpData.FilterHandle, &port, msg,
                            sizeof(DLP_NOTIFICATION_MSG), NULL, NULL, &timeout);
      ExReleaseRundownProtection(&slot->Rundown);
    }
  }

  ExFreePoolWithTag(msg, DLP_POOL_TAG);
}

//
// Wrapper tiện lợi gửi thông báo theo ProcessId trên luồng I/O
//
VOID DlpSendNotificationToUserMode(_In_ DLP_NOTIFICATION_TYPE Type,
                                   _In_ HANDLE ProcessId,
                                   _In_opt_ PCUNICODE_STRING FilePath,
                                   _In_ NTSTATUS Status) {
  DlpSendNotificationWithImageNameToUserMode(Type, HandleToULong(ProcessId),
                                             NULL, FilePath, Status);
}

//
// Xử lý khi User-Mode Service/GUI/CLI kết nối vào Port
//
NTSTATUS
DlpPortConnectNotify(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                     _In_reads_bytes_opt_(SizeOfContext)
                         PVOID ConnectionContext,
                     _In_ ULONG SizeOfContext,
                     _Outptr_result_maybenull_ PVOID *ConnectionCookie) {
  UNREFERENCED_PARAMETER(ServerPortCookie);
  UNREFERENCED_PARAMETER(ConnectionContext);
  UNREFERENCED_PARAMETER(SizeOfContext);

  PAGED_CODE();

  if (ConnectionCookie != NULL) {
    *ConnectionCookie = NULL;
  }

  PDLP_CLIENT_SLOT assignedSlot = NULL;
  KIRQL oldIrql;

  KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
  for (ULONG i = 0; i < DLP_MAX_CLIENT_PORTS; i++) {
    PDLP_CLIENT_SLOT slot = &g_DlpData.ClientPorts[i];
    if (slot->Port == NULL && !slot->Closing) {
      slot->Port = ClientPort;
      slot->Closing = FALSE;
      ExInitializeRundownProtection(&slot->Rundown);
      assignedSlot = slot;
      break;
    }
  }
  KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);

  if (assignedSlot == NULL) {
    DbgPrint("[DLP] Khong con slot trong cho ClientPort moi.\n");
    return STATUS_INSUFFICIENT_RESOURCES;
  }

  if (ConnectionCookie != NULL) {
    *ConnectionCookie = (PVOID)assignedSlot;
  }

  DbgPrint("[DLP] User-Mode da ket noi thanh cong voi Communication Port.\n");
  return STATUS_SUCCESS;
}

//
// Xử lý khi User-Mode Service/GUI/CLI ngắt kết nối
//
VOID DlpPortDisconnectNotify(_In_opt_ PVOID ConnectionCookie) {
  PAGED_CODE();

  DbgPrint("[DLP] User-Mode da ngat ket noi voi Communication Port.\n");

  PDLP_CLIENT_SLOT slot = (PDLP_CLIENT_SLOT)ConnectionCookie;
  if (slot < &g_DlpData.ClientPorts[0] ||
      slot >= &g_DlpData.ClientPorts[DLP_MAX_CLIENT_PORTS]) {
    return;
  }

  PFLT_PORT portToClose = NULL;
  BOOLEAN needWait = FALSE;
  KIRQL oldIrql;

  KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
  if (slot->Port != NULL && !slot->Closing) {
    slot->Closing = TRUE;
    portToClose = slot->Port;
    slot->Port = NULL;
    needWait = TRUE;
  }
  KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);

  if (needWait) {
    // Chờ toàn bộ lời gọi FltSendMessage đang dùng slot này kết thúc trước khi
    // đóng ClientPort theo hợp đồng WDK DisconnectNotifyCallback.
    ExWaitForRundownProtectionRelease(&slot->Rundown);

    if (g_DlpData.FilterHandle != NULL && portToClose != NULL) {
      FltCloseClientPort(g_DlpData.FilterHandle, &portToClose);
    }

    KeAcquireSpinLock(&g_DlpData.ClientPortLock, &oldIrql);
    slot->Closing = FALSE;
    KeReleaseSpinLock(&g_DlpData.ClientPortLock, oldIrql);
  }
}

//
// Nhận và xử lý thông điệp/lệnh gửi từ User-Mode xuống Kernel
//
NTSTATUS
DlpPortMessageNotify(_In_opt_ PVOID PortCookie,
                     _In_reads_bytes_opt_(InputBufferSize) PVOID InputBuffer,
                     _In_ ULONG InputBufferSize,
                     _Out_writes_bytes_to_opt_(OutputBufferSize,
                                               *ReturnOutputBufferLength)
                         PVOID OutputBuffer,
                     _In_ ULONG OutputBufferSize,
                     _Out_ PULONG ReturnOutputBufferLength) {
  UNREFERENCED_PARAMETER(PortCookie);
  PAGED_CODE();

  if (ReturnOutputBufferLength == NULL) {
    return STATUS_INVALID_PARAMETER;
  }
  *ReturnOutputBufferLength = 0;

  if (InputBuffer == NULL || InputBufferSize < sizeof(DLP_COMMAND_TYPE)) {
    return STATUS_INVALID_PARAMETER;
  }
  if (OutputBuffer == NULL && OutputBufferSize > 0) {
    return STATUS_INVALID_PARAMETER;
  }

  // Doc InputBuffer MOT LAN duy nhat trong SEH de tranh TOCTOU double-fetch.
  union {
    DLP_COMMAND_TYPE Type;
    DLP_F5_COMMAND F5;
    DLP_COMMAND_MSG Cmd;
  } inBuf;
  RtlZeroMemory(&inBuf, sizeof(inBuf));

  ULONG copyBytes = (InputBufferSize > sizeof(inBuf))
      ? (ULONG)sizeof(inBuf)
      : InputBufferSize;
  __try {
    RtlCopyMemory(&inBuf, InputBuffer, copyBytes);
  } __except (FsRtlIsNtstatusExpected(GetExceptionCode())
                  ? EXCEPTION_EXECUTE_HANDLER
                  : EXCEPTION_CONTINUE_SEARCH) {
    return GetExceptionCode();
  }

  DLP_COMMAND_TYPE incomingType = inBuf.Type;
  if (incomingType >= DlpCmdF5Query &&
      incomingType <= DlpCmdF5RetryVolume) {
    DLP_F5_COMMAND f5Command;
    DLP_F5_REPLY f5Reply;
    RtlZeroMemory(&f5Command, sizeof(f5Command));
    RtlZeroMemory(&f5Reply, sizeof(f5Reply));
    if (InputBufferSize != sizeof(f5Command) || OutputBuffer == NULL ||
        OutputBufferSize < sizeof(f5Reply)) {
      return STATUS_INFO_LENGTH_MISMATCH;
    }
    f5Command = inBuf.F5;
    f5Command.VolumeDeviceName[63] = L'\0';
    (VOID)DlpF5HandleCommand(&f5Command, &f5Reply);
    __try {
      RtlCopyMemory(OutputBuffer, &f5Reply, sizeof(f5Reply));
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode())
                    ? EXCEPTION_EXECUTE_HANDLER
                    : EXCEPTION_CONTINUE_SEARCH) {
      return GetExceptionCode();
    }
    *ReturnOutputBufferLength = sizeof(f5Reply);
    return STATUS_SUCCESS; // NTSTATUS tinh nang nam trong Reply.Status.
  }

  if (InputBufferSize < sizeof(DLP_COMMAND_MSG)) {
    return STATUS_INVALID_PARAMETER;
  }

  DLP_COMMAND_MSG localCmd;
  RtlZeroMemory(&localCmd, sizeof(localCmd));
  localCmd = inBuf.Cmd;

  // Bảo đảm ký tự kết thúc null trong giới hạn mảng VolumeDeviceName
  localCmd
      .VolumeDeviceName[(sizeof(localCmd.VolumeDeviceName) / sizeof(WCHAR)) -
                        1] = L'\0';

  //
  // Feature 2: USB Binary Execution Policy Command Handling
  // Xử lý độc lập với Feature 1 (DLP Read-Only).
  //
  if (localCmd.Command == DlpCmdSetExecutionPolicy ||
      localCmd.Command == DlpCmdQueryExecutionPolicy) {
    DLP_EXECUTION_POLICY_REPLY execReply;
    RtlZeroMemory(&execReply, sizeof(execReply));

    // Hỗ trợ tương thích ngược ABI hai chiều:
    // Chấp nhận cả buffer 12-byte (V3.1 Legacy) và 16-byte (V3.3 Unified)
    if (OutputBuffer == NULL || OutputBufferSize < DLP_EXECUTION_POLICY_REPLY_V1_SIZE) {
      return STATUS_BUFFER_TOO_SMALL;
    }

    ULONG replyBytes = (OutputBufferSize >= DLP_EXECUTION_POLICY_REPLY_V2_SIZE)
        ? DLP_EXECUTION_POLICY_REPLY_V2_SIZE
        : DLP_EXECUTION_POLICY_REPLY_V1_SIZE;

    if (localCmd.Command == DlpCmdSetExecutionPolicy) {
      BOOLEAN execEnable = (localCmd.EnableDlpBlocking != FALSE);
      BOOLEAN strictRequested = (localCmd.BlockFileOpen != FALSE);
      // Điều kiện an toàn khi bật Strict: Chỉ cho phép bật Strict Mode khi
      // System Volume đã được xác minh để tránh nguy cơ làm tê liệt hệ điều
      // hành
      BOOLEAN allowStrict = strictRequested && g_DlpData.SystemVolumeVerified;

      InterlockedExchange(&g_DlpData.EnableUsbExecutionBlock,
                          execEnable ? TRUE : FALSE);

      InterlockedExchange(&g_DlpData.BlockUnknownVolumesOnExec,
                          allowStrict ? TRUE : FALSE);

      if (strictRequested && !g_DlpData.SystemVolumeVerified) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "[DLP/EXEC] Tu choi bat Strict Mode vi System Volume chua "
                   "duoc xac minh! Giu Permissive.\n");
      }

      DbgPrint("[DLP/EXEC] Cap nhat policy: EnableUsbExecutionBlock = %d, "
               "BlockUnknown = %d (SystemVerified = %d)\n",
               execEnable ? 1 : 0, allowStrict ? 1 : 0,
               g_DlpData.SystemVolumeVerified ? 1 : 0);
    }

    execReply.Status = STATUS_SUCCESS;

    execReply.Enabled = (InterlockedCompareExchange(
                             &g_DlpData.EnableUsbExecutionBlock, 0, 0) != 0);

    execReply.Reserved[0] =
        (InterlockedCompareExchange(&g_DlpData.BlockUnknownVolumesOnExec, 0,
                                    0) != 0)
            ? 1
            : 0;

    execReply.Reserved[1] = g_DlpData.SystemVolumeVerified ? 1 : 0;
    execReply.Reserved[2] = execReply.Enabled ? 1 : 0;

    // Đọc độc lập từng bộ đếm nguyên tử PE và Script Host (tránh race khi trừ)
    execReply.DeniedProcessCount =
        InterlockedCompareExchange(&g_DlpData.DeniedPeExecutions, 0, 0);
    execReply.DeniedScriptCount =
        InterlockedCompareExchange(&g_DlpData.DeniedScriptExecutions, 0, 0);

    __try {
      RtlCopyMemory(OutputBuffer, &execReply, replyBytes);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode())
                    ? EXCEPTION_EXECUTE_HANDLER
                    : EXCEPTION_CONTINUE_SEARCH) {
      return GetExceptionCode();
    }

    *ReturnOutputBufferLength = replyBytes;

    return STATUS_SUCCESS;
  }

  DLP_COMMAND_REPLY localReply;
  RtlZeroMemory(&localReply, sizeof(localReply));
  BOOLEAN hasReply = FALSE;

  if (OutputBuffer != NULL) {
    if (OutputBufferSize < sizeof(DLP_COMMAND_REPLY)) {
      return STATUS_BUFFER_TOO_SMALL;
    }
    hasReply = TRUE;
  }

  switch (localCmd.Command) {

  case DlpCmdQueryGlobalPolicy:
    // GUI chỉ đọc trạng thái policy thực tế của Kernel, không vô tình bật
    // Read-Only khi reconnect.
    if (!hasReply) {
      return STATUS_BUFFER_TOO_SMALL;
    }
    localReply.Status = STATUS_SUCCESS;
    localReply.IsCurrentVolumeLocked =
        (InterlockedCompareExchange(&g_DlpData.EnableDlpBlocking, 0, 0) != 0);
    break;

  case DlpCmdSetPolicy:
    // Tuần tự hóa toàn bộ tiến trình cập nhật chính sách bằng KMUTEX (hoàn toàn
    // tại PASSIVE_LEVEL, không nâng IRQL)
    KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive, KernelMode, FALSE,
                          NULL);

    if (InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0) >=
        MAXLONG - 1) {
      if (hasReply) {
        localReply.Status = STATUS_INTEGER_OVERFLOW;
      }
    } else {
      LONG newGen = InterlockedIncrement(&g_DlpData.PolicyGeneration);
      BOOLEAN enableBlocking = (localCmd.EnableDlpBlocking != FALSE);
      InterlockedExchange(&g_DlpData.EnableDlpBlocking,
                          enableBlocking ? TRUE : FALSE);
      InterlockedExchange(&g_DlpData.BlockFileOpen,
                          FALSE); // Total Lockdown da duoc loai bo; luon giu
                                  // FALSE (Che do Chong ghi / Read-Only)
      InterlockedExchange64(&g_DlpData.GlobalPolicyState,
                            DLP_PACK_GLOBAL_POLICY(enableBlocking, newGen));

      DbgPrint("[DLP] Cap nhat policy (Serialized PASSIVE): EnableDlpBlocking = "
               "%d, WriteProtectOnly = 1 (Gen: %d)\n",
               enableBlocking ? 1 : 0, newGen);

      // Đồng bộ trạng thái ProtectionEnabled tới toàn bộ USB Volume Contexts
      ULONG syncedCount = 0;
      NTSTATUS syncStatus =
          DlpSyncAllVolumesProtection(enableBlocking, &syncedCount);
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
        localReply.ActiveUsbVolumesCount = DlpGetProtectedVolumeCount();
      }
    } else {
      if (hasReply)
        localReply.Status = STATUS_INVALID_PARAMETER;
    }
    break;

  case DlpCmdQueryVolumeStatus:
    if (!hasReply) {
      return STATUS_BUFFER_TOO_SMALL;
    }
    if (localCmd.VolumeDeviceName[0] != L'\0') {
      PFLT_VOLUME volume = NULL;
      PUSB_VOLUME_CONTEXT ctx = NULL;

      // Tìm volume an toàn bằng FltEnumerateVolumes + VolumeContext mà KHÔNG mở
      // file/volume. Tránh triệt để việc bị chính cơ chế Lockdown chặn trả về
      // STATUS_ACCESS_DENIED (0xC0000022).
      NTSTATUS queryStatus =
          DlpFindVolumeByName(localCmd.VolumeDeviceName, &volume);
      if (NT_SUCCESS(queryStatus) && volume != NULL) {
        __try {
          queryStatus = FltGetVolumeContext(g_DlpData.FilterHandle, volume,
                                            (PFLT_CONTEXT *)&ctx);
          if (NT_SUCCESS(queryStatus) && ctx != NULL) {
            LONG64 state =
                InterlockedCompareExchange64(&ctx->CombinedPolicyState, 0, 0);
            DLP_VOLUME_TYPE type = DLP_EXTRACT_TYPE(state);
            BOOLEAN enabled = DLP_EXTRACT_ENABLED(state);
            LONG gen = DLP_EXTRACT_GEN(state);

            STORAGE_BUS_TYPE busType =
                (STORAGE_BUS_TYPE)InterlockedCompareExchange(
                    (volatile LONG *)&ctx->BusType, 0, 0);
            if (busType == BusTypeUnknown) {
              PDEVICE_OBJECT diskDev = NULL;
              if (NT_SUCCESS(FltGetDiskDeviceObject(volume, &diskDev)) &&
                  diskDev != NULL) {
                if (NT_SUCCESS(DlpQueryStorageBusType(diskDev, &busType)) &&
                    busType != BusTypeUnknown) {
                  InterlockedExchange((volatile LONG *)&ctx->BusType,
                                      (LONG)busType);
                }
                ObDereferenceObject(diskDev);
              }
            }

            // Nếu phát hiện được BusType phần cứng mà Context vẫn là Unknown ->
            // cam kết ngay vào cache
            if (type == DlpVolumeUnknown && busType != BusTypeUnknown) {
              DLP_VOLUME_TYPE verifiedType =
                  (busType == BusTypeUsb) ? DlpVolumeUsb : DlpVolumeInternal;
              KeWaitForSingleObject(&g_DlpData.PolicyMutex, Executive,
                                    KernelMode, FALSE, NULL);
              LONG curGen =
                  InterlockedCompareExchange(&g_DlpData.PolicyGeneration, 0, 0);
              BOOLEAN masterEn = (InterlockedCompareExchange(
                                      &g_DlpData.EnableDlpBlocking, 0, 0) != 0);
              DlpCommitClassifiedTypeLocked(ctx, verifiedType, curGen,
                                            masterEn);
              KeReleaseMutex(&g_DlpData.PolicyMutex, FALSE);

              state =
                  InterlockedCompareExchange64(&ctx->CombinedPolicyState, 0, 0);
              type = DLP_EXTRACT_TYPE(state);
              enabled = DLP_EXTRACT_ENABLED(state);
              gen = DLP_EXTRACT_GEN(state);
            }

            RtlStringCchCopyW(localReply.VolumeStatus.VolumeDeviceName, 64,
                              localCmd.VolumeDeviceName);
            localReply.VolumeStatus.BusType = (ULONG)busType;
            localReply.VolumeStatus.KernelVolumeType = (ULONG)type;
            localReply.VolumeStatus.ProtectionEnabled = enabled;
            localReply.VolumeStatus.PolicyGeneration = gen;
            localReply.VolumeStatus.PreCreateCalls =
                InterlockedCompareExchange(&ctx->PreCreateCalls, 0, 0);
            localReply.VolumeStatus.PreWriteCalls =
                InterlockedCompareExchange(&ctx->PreWriteCalls, 0, 0);
            localReply.VolumeStatus.DeniedWrites =
                InterlockedCompareExchange(&ctx->DeniedWrites, 0, 0);
            localReply.VolumeStatus.PostCreateCalls =
                InterlockedCompareExchange(&ctx->PostCreateCalls, 0, 0);
            localReply.VolumeStatus.DeniedOpens =
                InterlockedCompareExchange(&ctx->DeniedOpens, 0, 0);
            localReply.VolumeStatus.DeniedReads =
                InterlockedCompareExchange(&ctx->DeniedReads, 0, 0);

            localReply.Status = STATUS_SUCCESS;
            FltReleaseContext(ctx);
            ctx = NULL;
          } else {
            localReply.Status = queryStatus;
          }
        } __finally {
          // Bảo đảm reference của volume và context LUÔN được giải phóng ở mọi
          // nhánh thoát
          if (ctx != NULL) {
            FltReleaseContext(ctx);
            ctx = NULL;
          }
          FltObjectDereference(volume);
        }
      } else {
        localReply.Status = queryStatus;
        if (queryStatus == STATUS_BUFFER_TOO_SMALL) {
          DbgPrint(
              "[DLP] QueryVolumeStatus: Truy van tam thoi that bai cho %ws "
              "(STATUS_BUFFER_TOO_SMALL, he thong dang thay doi volume)\n",
              localCmd.VolumeDeviceName);
        } else if (queryStatus == STATUS_NOT_FOUND) {
          DbgPrint("[DLP] QueryVolumeStatus: Khong tim thay volume %ws duoc "
                   "Filter Manager quan ly\n",
                   localCmd.VolumeDeviceName);
        }
      }
    } else {
      localReply.Status = STATUS_INVALID_PARAMETER;
    }
    break;

  default:
    if (hasReply)
      localReply.Status = STATUS_INVALID_DEVICE_REQUEST;
    break;
  }

  //
  // Sao chép an toàn dữ liệu trả về vào OutputBuffer bên trong __try / __except
  //
  if (hasReply) {
    __try {
      RtlCopyMemory(OutputBuffer, &localReply, sizeof(DLP_COMMAND_REPLY));
      *ReturnOutputBufferLength = sizeof(DLP_COMMAND_REPLY);
    } __except (FsRtlIsNtstatusExpected(GetExceptionCode())
                    ? EXCEPTION_EXECUTE_HANDLER
                    : EXCEPTION_CONTINUE_SEARCH) {
      return GetExceptionCode();
    }
  }

  return STATUS_SUCCESS;
}
