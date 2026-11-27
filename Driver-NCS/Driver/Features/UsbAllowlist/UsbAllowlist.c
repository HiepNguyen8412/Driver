#include "DlpDriver.h"
#include <bcrypt.h>
#include <devpkey.h>
#include <initguid.h>
#include <ntddvol.h>
#pragma comment(lib, "Cng.lib")

// Windows device instance ID limit including the terminator
// (MAX_DEVICE_ID_LEN).
#define DLP_F5_PNP_CHARS 200

// Feature 5 v0.6: versioned Registry A/B snapshot, Kernel-owned persistence.
// Registry I/O chi o DriverEntry / admin IPC (PASSIVE_LEVEL), khong trong
// PreOp. Identity la PnP instance id cua storage PDO, khong phai khoa mat ma.

#define DLP_F5_STORE_MAGIC 0x35504C44UL // 'DLP5' (little endian)
#define DLP_F5_STORE_VERSION 2UL
#define DLP_F5_STORE_PATH_CHARS 512
#define DLP_F5_SLOT_UNSET MAXULONG

typedef struct _DLP_F5_STORED_POLICY {
  ULONG Magic;
  ULONG Version;
  ULONG Generation;
  ULONG Mode;
  ULONG ApprovalCount;
  WCHAR Approvals[DLP_F5_MAX_APPROVALS][DLP_F5_ID_CHARS];
  ULONG Permissions[DLP_F5_MAX_APPROVALS];
  ULONG Checksum;
} DLP_F5_STORED_POLICY, *PDLP_F5_STORED_POLICY;

C_ASSERT((FIELD_OFFSET(DLP_F5_STORED_POLICY, Checksum) % sizeof(ULONG)) == 0);

static KMUTEX g_DlpF5PersistenceMutex;
static WCHAR g_DlpF5RegistryPath[DLP_F5_STORE_PATH_CHARS];
static BOOLEAN g_DlpF5RegistryPathValid = FALSE;
static ULONG g_DlpF5ActiveSlot = DLP_F5_SLOT_UNSET;

static BOOLEAN DlpF5NormalizeIdentity(_In_reads_(DLP_F5_ID_CHARS)
                                          const WCHAR *Input,
                                      _Out_writes_(DLP_F5_ID_CHARS)
                                          WCHAR *Output);

static const WCHAR *DlpF5SlotName(_In_ ULONG Slot) {
  return (Slot == 0) ? L"SlotA" : L"SlotB";
}

// FNV-1a: accidental corruption detector only; NOT an authentication MAC.
static ULONG DlpF5Checksum(_In_ const DLP_F5_STORED_POLICY *Policy) {
  const UCHAR *bytes = (const UCHAR *)Policy;
  ULONG hash = 2166136261UL;
  ULONG i;
  for (i = 0; i < (ULONG)FIELD_OFFSET(DLP_F5_STORED_POLICY, Checksum); ++i) {
    hash = (hash ^ bytes[i]) * 16777619UL;
  }
  return hash;
}

static BOOLEAN
DlpF5ValidateStoredPolicy(_In_ const DLP_F5_STORED_POLICY *Policy) {
  ULONG i, j;
  WCHAR normalized[DLP_F5_ID_CHARS];
  if (Policy->Magic != DLP_F5_STORE_MAGIC ||
      Policy->Version != DLP_F5_STORE_VERSION || Policy->Generation == 0 ||
      Policy->Generation >= MAXULONG || Policy->Mode > DlpF5Enforce ||
      Policy->ApprovalCount > DLP_F5_MAX_APPROVALS ||
      Policy->Checksum != DlpF5Checksum(Policy)) {
    return FALSE;
  }
  for (i = 0; i < Policy->ApprovalCount; ++i) {
    if (Policy->Permissions[i] > DlpF5PermFull) {
      return FALSE;
    }
    if (!DlpF5NormalizeIdentity(Policy->Approvals[i], normalized) ||
        RtlCompareMemory(normalized, Policy->Approvals[i],
                         sizeof(normalized)) != sizeof(normalized)) {
      return FALSE;
    }
    for (j = 0; j < i; ++j) {
      if (RtlCompareMemory(Policy->Approvals[j], Policy->Approvals[i],
                           sizeof(normalized)) == sizeof(normalized)) {
        return FALSE;
      }
    }
  }
  return TRUE;
}

static NTSTATUS DlpF5OpenRegistryKey(_In_ ACCESS_MASK Access,
                                     _In_ BOOLEAN Create,
                                     _Out_ PHANDLE Handle) {
  OBJECT_ATTRIBUTES attrs;
  UNICODE_STRING path;
  ULONG disposition;
  if (!g_DlpF5RegistryPathValid) {
    return STATUS_INVALID_DEVICE_STATE;
  }
  *Handle = NULL;
  RtlInitUnicodeString(&path, g_DlpF5RegistryPath);
  InitializeObjectAttributes(
      &attrs, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
  if (Create) {
    // Some old VM installations have no Parameters key. Create its
    // parent explicitly (ZwCreateKey does not create intermediate keys).
    WCHAR parentPath[DLP_F5_STORE_PATH_CHARS];
    UNICODE_STRING parentName;
    OBJECT_ATTRIBUTES parentAttrs;
    HANDLE parent = NULL;
    ULONG parentDisposition;
    SIZE_T chars = 0;
    NTSTATUS parentStatus = RtlStringCchCopyW(
        parentPath, RTL_NUMBER_OF(parentPath), g_DlpF5RegistryPath);
    if (!NT_SUCCESS(parentStatus))
      return parentStatus;
    parentStatus =
        RtlStringCchLengthW(parentPath, RTL_NUMBER_OF(parentPath), &chars);
    if (!NT_SUCCESS(parentStatus) ||
        chars <= RTL_NUMBER_OF(L"\\Feature5") - 1) {
      return STATUS_INVALID_PARAMETER;
    }
    parentPath[chars - (RTL_NUMBER_OF(L"\\Feature5") - 1)] = L'\0';
    RtlInitUnicodeString(&parentName, parentPath);
    InitializeObjectAttributes(&parentAttrs, &parentName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL,
                               NULL);
    parentStatus =
        ZwCreateKey(&parent, KEY_CREATE_SUB_KEY, &parentAttrs, 0, NULL,
                    REG_OPTION_NON_VOLATILE, &parentDisposition);
    if (!NT_SUCCESS(parentStatus))
      return parentStatus;
    ZwClose(parent);
    return ZwCreateKey(Handle, Access, &attrs, 0, NULL, REG_OPTION_NON_VOLATILE,
                       &disposition);
  }
  return ZwOpenKey(Handle, Access, &attrs);
}

static NTSTATUS DlpF5ReadDword(_In_ HANDLE Key, _In_ PCWSTR Name,
                               _Out_ PULONG Value) {
  UCHAR buffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)] = {0};
  PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buffer;
  UNICODE_STRING valueName;
  ULONG length;
  NTSTATUS status;
  RtlInitUnicodeString(&valueName, Name);
  status = ZwQueryValueKey(Key, &valueName, KeyValuePartialInformation, info,
                           sizeof(buffer), &length);
  if (NT_SUCCESS(status)) {
    if (info->Type != REG_DWORD || info->DataLength != sizeof(ULONG)) {
      return STATUS_DATA_ERROR;
    }
    RtlCopyMemory(Value, info->Data, sizeof(ULONG));
  }
  return status;
}

static NTSTATUS DlpF5ReadSlot(_In_ HANDLE Key, _In_ ULONG Slot,
                              _Out_ PDLP_F5_STORED_POLICY Policy) {
  PKEY_VALUE_PARTIAL_INFORMATION info;
  UNICODE_STRING valueName;
  ULONG length;
  NTSTATUS status;
  info = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePool2(
      POOL_FLAG_NON_PAGED,
      sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(*Policy), DLP_POOL_TAG);
  if (info == NULL) {
    return STATUS_INSUFFICIENT_RESOURCES;
  }
  RtlInitUnicodeString(&valueName, DlpF5SlotName(Slot));
  status = ZwQueryValueKey(
      Key, &valueName, KeyValuePartialInformation, info,
      sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(*Policy), &length);
  if (NT_SUCCESS(status)) {
    if (info->Type != REG_BINARY || info->DataLength != sizeof(*Policy)) {
      status = STATUS_DATA_ERROR;
    } else {
      RtlCopyMemory(Policy, info->Data, sizeof(*Policy));
      if (!DlpF5ValidateStoredPolicy(Policy)) {
        status = STATUS_DATA_ERROR;
      }
    }
  }
  ExFreePoolWithTag(info, DLP_POOL_TAG);
  return status;
}

static NTSTATUS DlpF5WriteStoredPolicy(_In_ PDLP_F5_STORED_POLICY Policy) {
  HANDLE key = NULL;
  UNICODE_STRING slotName, activeName;
  PDLP_F5_STORED_POLICY verify = NULL;
  ULONG nextSlot = (g_DlpF5ActiveSlot == 0) ? 1 : 0;
  NTSTATUS status;

  Policy->Checksum = DlpF5Checksum(Policy);
  status = DlpF5OpenRegistryKey(KEY_QUERY_VALUE | KEY_SET_VALUE, TRUE, &key);
  if (!NT_SUCCESS(status))
    return status;

  RtlInitUnicodeString(&slotName, DlpF5SlotName(nextSlot));
  status =
      ZwSetValueKey(key, &slotName, 0, REG_BINARY, Policy, sizeof(*Policy));
  if (NT_SUCCESS(status))
    status = ZwFlushKey(key);
  if (NT_SUCCESS(status)) {
    verify = (PDLP_F5_STORED_POLICY)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(*verify), DLP_POOL_TAG);
    if (verify == NULL) {
      status = STATUS_INSUFFICIENT_RESOURCES;
    } else {
      status = DlpF5ReadSlot(key, nextSlot, verify);
      if (NT_SUCCESS(status) &&
          RtlCompareMemory(Policy, verify, sizeof(*Policy)) !=
              sizeof(*Policy)) {
        status = STATUS_DATA_ERROR;
      }
    }
  }
  if (NT_SUCCESS(status)) {
    RtlInitUnicodeString(&activeName, L"ActiveSlot");
    status = ZwSetValueKey(key, &activeName, 0, REG_DWORD, &nextSlot,
                           sizeof(nextSlot));
    if (NT_SUCCESS(status))
      status = ZwFlushKey(key);
    if (NT_SUCCESS(status))
      g_DlpF5ActiveSlot = nextSlot;
  }
  if (verify != NULL)
    ExFreePoolWithTag(verify, DLP_POOL_TAG);
  ZwClose(key);
  return status;
}

// Called exactly once from DriverEntry, BEFORE FltStartFiltering.
// A missing key is first-run; corruption never activates Enforce.
VOID DlpF5LoadPersistentPolicy(_In_ PUNICODE_STRING ServicePath) {
  ULONG chars, activeSlot;
  HANDLE key = NULL;
  PDLP_F5_STORED_POLICY policy;
  NTSTATUS status;
  BOOLEAN degraded = FALSE;

  if (KeGetCurrentIrql() != PASSIVE_LEVEL || ServicePath == NULL ||
      ServicePath->Buffer == NULL || ServicePath->Length % sizeof(WCHAR) != 0)
    return;
  chars = ServicePath->Length / sizeof(WCHAR);
  if (chars == 0 || chars >= DLP_F5_STORE_PATH_CHARS)
    return;
  RtlCopyMemory(g_DlpF5RegistryPath, ServicePath->Buffer, ServicePath->Length);
  while (chars > 0 && g_DlpF5RegistryPath[chars - 1] == L'\\') {
    --chars;
  }
  if (chars == 0)
    return;
  g_DlpF5RegistryPath[chars] = L'\0';
  status =
      RtlStringCchCatW(g_DlpF5RegistryPath, RTL_NUMBER_OF(g_DlpF5RegistryPath),
                       L"\\Parameters\\Feature5");
  if (!NT_SUCCESS(status))
    return;
  g_DlpF5RegistryPathValid = TRUE;

  status = DlpF5OpenRegistryKey(KEY_QUERY_VALUE, FALSE, &key);
  if (status == STATUS_OBJECT_NAME_NOT_FOUND ||
      status == STATUS_OBJECT_PATH_NOT_FOUND)
    return;
  if (!NT_SUCCESS(status)) {
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "[DLP][F5] Registry open error: 0x%08X; F5 Disabled\n", status);
    return;
  }

  policy = (PDLP_F5_STORED_POLICY)ExAllocatePool2(
      POOL_FLAG_NON_PAGED, sizeof(*policy), DLP_POOL_TAG);
  if (policy == NULL) {
    ZwClose(key);
    return;
  }
  status = DlpF5ReadDword(key, L"ActiveSlot", &activeSlot);
  if (NT_SUCCESS(status) && activeSlot <= 1) {
    status = DlpF5ReadSlot(key, activeSlot, policy);
    if (!NT_SUCCESS(status)) {
      ULONG alternate = activeSlot ^ 1;
      degraded = TRUE;
      status = DlpF5ReadSlot(key, alternate, policy);
      if (NT_SUCCESS(status))
        activeSlot = alternate;
    }
  } else {
    // ActiveSlot missing/corrupt: recover approvals & highest generation in
    // degraded Disabled mode so future mutations do not regress Generation.
    PDLP_F5_STORED_POLICY slotB = (PDLP_F5_STORED_POLICY)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(*slotB), DLP_POOL_TAG);
    NTSTATUS s0 = DlpF5ReadSlot(key, 0, policy);
    NTSTATUS s1 = (slotB != NULL) ? DlpF5ReadSlot(key, 1, slotB)
                                  : STATUS_INSUFFICIENT_RESOURCES;
    degraded = TRUE;
    if (NT_SUCCESS(s0) && NT_SUCCESS(s1)) {
      if (slotB->Generation > policy->Generation) {
        RtlCopyMemory(policy, slotB, sizeof(*policy));
        activeSlot = 1;
      } else {
        activeSlot = 0;
      }
      status = STATUS_SUCCESS;
    } else if (NT_SUCCESS(s0)) {
      activeSlot = 0;
      status = STATUS_SUCCESS;
    } else if (NT_SUCCESS(s1)) {
      RtlCopyMemory(policy, slotB, sizeof(*policy));
      activeSlot = 1;
      status = STATUS_SUCCESS;
    } else {
      status = STATUS_DATA_ERROR;
    }
    if (slotB != NULL)
      ExFreePoolWithTag(slotB, DLP_POOL_TAG);
  }
  ZwClose(key);

  if (NT_SUCCESS(status)) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_DlpData.F5PolicyLock, &oldIrql);
    g_DlpData.F5Generation = policy->Generation;
    g_DlpData.F5ApprovalCount = policy->ApprovalCount;
    RtlCopyMemory(g_DlpData.F5Approvals, policy->Approvals,
                  sizeof(policy->Approvals));
    RtlCopyMemory(g_DlpData.F5Permissions, policy->Permissions,
                  sizeof(policy->Permissions));
    // Never Enforce on corrupt/degraded policy or unknown SystemRoot.
    g_DlpData.F5Mode = DlpF5Disabled;
    if (!degraded &&
        (policy->Mode == DlpF5Audit ||
         (policy->Mode == DlpF5Enforce && g_DlpData.SystemVolumeVerified))) {
      g_DlpData.F5Mode = (LONG)policy->Mode;
    }
    KeReleaseSpinLock(&g_DlpData.F5PolicyLock, oldIrql);
    g_DlpF5ActiveSlot = activeSlot;
  }
  if (degraded || !NT_SUCCESS(status)) {
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "[DLP][F5] Registry policy degraded: 0x%08X; Enforce Disabled\n",
               status);
  }
  ExFreePoolWithTag(policy, DLP_POOL_TAG);
}

// Callers validate a length of at least nine characters before testing the
// prefix.
static BOOLEAN DlpF5HasStoragePrefix(_In_ const WCHAR *Id) {
  if (Id[0] == L'U' && Id[1] == L'S' && Id[2] == L'B') {
    if (Id[3] == L'\\') {
      return TRUE;
    }
    return Id[3] == L'S' && Id[4] == L'T' && Id[5] == L'O' && Id[6] == L'R' &&
           Id[7] == L'\\';
  }
  return Id[0] == L'S' && Id[1] == L'C' && Id[2] == L'S' && Id[3] == L'I' &&
         Id[4] == L'\\';
}

static BOOLEAN DlpF5NormalizeIdentity(_In_reads_(DLP_F5_ID_CHARS)
                                          const WCHAR *Input,
                                      _Out_writes_(DLP_F5_ID_CHARS)
                                          WCHAR *Output) {
  ULONG i;
  RtlZeroMemory(Output, DLP_F5_ID_CHARS * sizeof(WCHAR));
  for (i = 0; i < DLP_F5_ID_CHARS; ++i) {
    WCHAR ch = Input[i];
    if (ch == L'\0') {
      // Prefix phai the hien namespace PnP kem dau '\'; BusTypeUSB van la gate
      // rieng.
      if (i <= 8) {
        return FALSE;
      }
      return DlpF5HasStoragePrefix(Output);
    }
    if (ch < 0x20 || ch == 0x7F) {
      return FALSE;
    }
    Output[i] = RtlUpcaseUnicodeChar(ch);
  }
  return FALSE; // Khong co NUL trong buffer -> reject, khong truncate ID.
}

static BOOLEAN DlpF5MatchesLocked(_In_reads_(DLP_F5_ID_CHARS)
                                      const WCHAR *Identity) {
  ULONG i;
  for (i = 0; i < g_DlpData.F5ApprovalCount; ++i) {
    if (RtlCompareMemory(g_DlpData.F5Approvals[i], Identity,
                         DLP_F5_ID_CHARS * sizeof(WCHAR)) ==
        DLP_F5_ID_CHARS * sizeof(WCHAR)) {
      return TRUE;
    }
  }
  return FALSE;
}

VOID DlpF5Initialize(VOID) {
  KeInitializeMutex(&g_DlpF5PersistenceMutex, 0);
  KeInitializeSpinLock(&g_DlpData.F5PolicyLock);
  g_DlpF5RegistryPathValid = FALSE;
  g_DlpF5ActiveSlot = DLP_F5_SLOT_UNSET;
  RtlZeroMemory(g_DlpF5RegistryPath, sizeof(g_DlpF5RegistryPath));
  RtlZeroMemory(g_DlpData.F5Approvals, sizeof(g_DlpData.F5Approvals));
  RtlZeroMemory(g_DlpData.F5Permissions, sizeof(g_DlpData.F5Permissions));
  g_DlpData.F5Generation = 1;
  g_DlpData.F5ApprovalCount = 0;
  InterlockedExchange(&g_DlpData.F5AuditDecisions, 0);
  InterlockedExchange(&g_DlpData.F5DeniedDecisions, 0);
  InterlockedExchange(&g_DlpData.F5Mode, DlpF5Disabled);
}

BOOLEAN DlpF5IsEnabled(VOID) {
  return InterlockedCompareExchange(&g_DlpData.F5Mode, 0, 0) != DlpF5Disabled;
}

typedef enum _DLP_F5_IRPLOCK {
  DLP_F5_IRPLOCK_CANCELABLE = 0,
  DLP_F5_IRPLOCK_CANCEL_STARTED = 1,
  DLP_F5_IRPLOCK_CANCEL_COMPLETE = 2,
  DLP_F5_IRPLOCK_COMPLETED = 3
} DLP_F5_IRPLOCK;

typedef struct _DLP_F5_IOCTL_CONTEXT {
  KEVENT Event;
  IO_STATUS_BLOCK IoStatus;
  volatile LONG Lock;
  UCHAR Data[1];
} DLP_F5_IOCTL_CONTEXT, *PDLP_F5_IOCTL_CONTEXT;

static IO_COMPLETION_ROUTINE DlpF5IoctlCompletion;

static NTSTATUS DlpF5IoctlCompletion(_In_ PDEVICE_OBJECT DeviceObject,
                                     _In_ PIRP Irp,
                                     _In_reads_opt_(_Inexpressible_("varies"))
                                         PVOID Context) {
  PDLP_F5_IOCTL_CONTEXT ioctlCtx = (PDLP_F5_IOCTL_CONTEXT)Context;
  UNREFERENCED_PARAMETER(DeviceObject);
  UNREFERENCED_PARAMETER(Irp);

  if (ioctlCtx != NULL &&
      InterlockedExchange(&ioctlCtx->Lock, DLP_F5_IRPLOCK_COMPLETED) ==
          DLP_F5_IRPLOCK_CANCEL_STARTED) {
    return STATUS_MORE_PROCESSING_REQUIRED;
  }
  return STATUS_CONTINUE_COMPLETION;
}

static NTSTATUS DlpF5SendBoundedIoctl(
    _In_ PDEVICE_OBJECT DeviceObject, _In_ ULONG IoControlCode,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Inout_updates_bytes_(OutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength, _Out_opt_ PULONG_PTR BytesReturned) {
  PDLP_F5_IOCTL_CONTEXT ctx;
  SIZE_T payloadOffset;
  SIZE_T totalSize;
  PVOID payloadIn = NULL;
  PVOID payloadOut;
  PIRP irp;
  NTSTATUS status;

  if (BytesReturned != NULL) {
    *BytesReturned = 0;
  }
  if (OutputBuffer != NULL && OutputBufferLength > 0) {
    RtlZeroMemory(OutputBuffer, OutputBufferLength);
  }
  if (DeviceObject == NULL || OutputBuffer == NULL || OutputBufferLength == 0) {
    return STATUS_INVALID_PARAMETER;
  }
  if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
    return STATUS_INVALID_LEVEL;
  }

  payloadOffset = FIELD_OFFSET(DLP_F5_IOCTL_CONTEXT, Data);
  totalSize = payloadOffset + max(InputBufferLength, OutputBufferLength);
  ctx = (PDLP_F5_IOCTL_CONTEXT)ExAllocatePool2(POOL_FLAG_NON_PAGED, totalSize,
                                               DLP_POOL_TAG);
  if (ctx == NULL) {
    return STATUS_INSUFFICIENT_RESOURCES;
  }
  ctx->Lock = DLP_F5_IRPLOCK_CANCELABLE;
  KeInitializeEvent(&ctx->Event, NotificationEvent, FALSE);

  payloadOut = ctx->Data;
  if (InputBuffer != NULL && InputBufferLength > 0) {
    RtlCopyMemory(ctx->Data, InputBuffer, InputBufferLength);
    payloadIn = ctx->Data;
  }

  irp = IoBuildDeviceIoControlRequest(
      IoControlCode, DeviceObject, payloadIn, InputBufferLength, payloadOut,
      OutputBufferLength, FALSE, &ctx->Event, &ctx->IoStatus);
  if (irp == NULL) {
    ExFreePoolWithTag(ctx, DLP_POOL_TAG);
    return STATUS_INSUFFICIENT_RESOURCES;
  }

  IoSetCompletionRoutine(irp, DlpF5IoctlCompletion, ctx, TRUE, TRUE, TRUE);
  status = IoCallDriver(DeviceObject, irp);
  if (status == STATUS_PENDING) {
    LARGE_INTEGER interval;
    interval.QuadPart = -30000000LL;
    status = KeWaitForSingleObject(&ctx->Event, Executive, KernelMode, FALSE,
                                   &interval);
    if (status == STATUS_TIMEOUT) {
      if (InterlockedExchange(&ctx->Lock, DLP_F5_IRPLOCK_CANCEL_STARTED) ==
          DLP_F5_IRPLOCK_CANCELABLE) {
        IoCancelIrp(irp);
        if (InterlockedExchange(&ctx->Lock, DLP_F5_IRPLOCK_CANCEL_COMPLETE) ==
            DLP_F5_IRPLOCK_COMPLETED) {
          IoCompleteRequest(irp, IO_NO_INCREMENT);
        }
      }
      KeWaitForSingleObject(&ctx->Event, Executive, KernelMode, FALSE, NULL);
      ExFreePoolWithTag(ctx, DLP_POOL_TAG);
      return STATUS_IO_TIMEOUT;
    }
    status = ctx->IoStatus.Status;
  }

  if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) {
    ULONG_PTR info = ctx->IoStatus.Information;
    ULONG copyBytes =
        (info < OutputBufferLength) ? (ULONG)info : OutputBufferLength;
    if (copyBytes > 0) {
      RtlCopyMemory(OutputBuffer, payloadOut, copyBytes);
    }
    if (BytesReturned != NULL) {
      *BytesReturned = info;
    }
  }
  ExFreePoolWithTag(ctx, DLP_POOL_TAG);
  return status;
}

static NTSTATUS DlpF5QueryBusTypeLocal(_In_ PDEVICE_OBJECT DeviceObject,
                                       _Out_ PSTORAGE_BUS_TYPE OutBusType) {
  STORAGE_PROPERTY_QUERY query;
  UCHAR descBuf[sizeof(STORAGE_DEVICE_DESCRIPTOR) + 256];
  ULONG_PTR bytesReturned = 0;
  NTSTATUS status;

  *OutBusType = BusTypeUnknown;
  RtlZeroMemory(&query, sizeof(query));
  RtlZeroMemory(descBuf, sizeof(descBuf));
  query.PropertyId = StorageDeviceProperty;
  query.QueryType = PropertyStandardQuery;

  status = DlpF5SendBoundedIoctl(DeviceObject, IOCTL_STORAGE_QUERY_PROPERTY,
                                 &query, sizeof(query), descBuf,
                                 sizeof(descBuf), &bytesReturned);
  if (NT_SUCCESS(status) || status == STATUS_BUFFER_OVERFLOW) {
    ULONG_PTR required =
        (ULONG_PTR)FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, BusType) +
        sizeof(STORAGE_BUS_TYPE);
    if (bytesReturned >= required) {
      PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)descBuf;
      *OutBusType = desc->BusType;
      return STATUS_SUCCESS;
    }
    return STATUS_INFO_LENGTH_MISMATCH;
  }
  return status;
}

static NTSTATUS DlpF5ResolveDiskNumber(_In_ PDEVICE_OBJECT VolumeDeviceObject,
                                       _Out_ PULONG DiskNumber) {
  UCHAR extBuf[sizeof(VOLUME_DISK_EXTENTS) + sizeof(DISK_EXTENT)];
  STORAGE_DEVICE_NUMBER devNum;
  ULONG_PTR bytesReturned = 0;
  NTSTATUS status;

  *DiskNumber = MAXULONG;
  RtlZeroMemory(extBuf, sizeof(extBuf));
  status = DlpF5SendBoundedIoctl(VolumeDeviceObject,
                                 IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, NULL, 0,
                                 extBuf, sizeof(extBuf), &bytesReturned);
  if (status == STATUS_BUFFER_OVERFLOW || status == STATUS_BUFFER_TOO_SMALL) {
    // Multi-disk spanned volume: fail-closed rather than picking one extent.
    return STATUS_NOT_SUPPORTED;
  }
  if (NT_SUCCESS(status)) {
    PVOLUME_DISK_EXTENTS extents = (PVOLUME_DISK_EXTENTS)extBuf;
    ULONG_PTR minBytes = (ULONG_PTR)FIELD_OFFSET(VOLUME_DISK_EXTENTS, Extents) +
                         sizeof(DISK_EXTENT);
    if (bytesReturned >= minBytes && extents->NumberOfDiskExtents == 1) {
      *DiskNumber = extents->Extents[0].DiskNumber;
      return STATUS_SUCCESS;
    }
    return STATUS_NOT_SUPPORTED;
  }
  if (status == STATUS_IO_TIMEOUT) {
    return status;
  }

  RtlZeroMemory(&devNum, sizeof(devNum));
  bytesReturned = 0;
  status =
      DlpF5SendBoundedIoctl(VolumeDeviceObject, IOCTL_STORAGE_GET_DEVICE_NUMBER,
                            NULL, 0, &devNum, sizeof(devNum), &bytesReturned);
  if (NT_SUCCESS(status) && bytesReturned >= sizeof(devNum) &&
      devNum.DeviceType == FILE_DEVICE_DISK) {
    *DiskNumber = devNum.DeviceNumber;
    return STATUS_SUCCESS;
  }
  return NT_SUCCESS(status) ? STATUS_NOT_SUPPORTED : status;
}

static NTSTATUS
DlpF5GetDiskPdoByNumber(_In_ ULONG DiskNumber,
                        _Outptr_result_nullonfailure_ PDEVICE_OBJECT *OutPdo,
                        _Out_ PSTORAGE_BUS_TYPE PhysicalBus) {
  WCHAR pathBuf[64];
  UNICODE_STRING diskPath;
  OBJECT_ATTRIBUTES attrs;
  IO_STATUS_BLOCK ioStatus = {0};
  HANDLE diskHandle = NULL;
  PFILE_OBJECT fileObj = NULL;
  PDEVICE_OBJECT relatedDev;
  STORAGE_BUS_TYPE diskBus = BusTypeUnknown;
  NTSTATUS status;

  *OutPdo = NULL;
  *PhysicalBus = BusTypeUnknown;
  if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
    return STATUS_INVALID_LEVEL;
  }

  status =
      RtlStringCchPrintfW(pathBuf, RTL_NUMBER_OF(pathBuf),
                          L"\\Device\\Harddisk%lu\\Partition0", DiskNumber);
  if (!NT_SUCCESS(status)) {
    return status;
  }

  RtlInitUnicodeString(&diskPath, pathBuf);
  InitializeObjectAttributes(
      &attrs, &diskPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
  status = ZwOpenFile(&diskHandle, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attrs,
                      &ioStatus,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
  if (!NT_SUCCESS(status)) {
    return status;
  }

  status = ObReferenceObjectByHandle(diskHandle, 0, *IoFileObjectType,
                                     KernelMode, (PVOID *)&fileObj, NULL);
  ZwClose(diskHandle);
  if (!NT_SUCCESS(status) || fileObj == NULL) {
    return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
  }

  relatedDev = IoGetRelatedDeviceObject(fileObj);
  if (relatedDev == NULL) {
    ObDereferenceObject(fileObj);
    return STATUS_NO_SUCH_DEVICE;
  }

  // Re-verify BusTypeUsb on the resolved disk stack to guard against
  // surprise-removal DiskNumber reuse.
  status = DlpF5QueryBusTypeLocal(relatedDev, &diskBus);
  if (NT_SUCCESS(status))
    *PhysicalBus = diskBus;
  if (!NT_SUCCESS(status) || diskBus != BusTypeUsb) {
    ObDereferenceObject(fileObj);
    return NT_SUCCESS(status) ? STATUS_ACCESS_DENIED : status;
  }

  *OutPdo = IoGetDeviceAttachmentBaseRef(relatedDev);
  ObDereferenceObject(fileObj);
  return (*OutPdo != NULL) ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

// Preserve the exact legacy identity whenever one fits. If both PDO paths
// lack a short ID, use the first valid long ID seen. The compact key has no
// second backslash, so it cannot be a real Windows PnP instance path.
static NTSTATUS DlpF5ReadPnpKey(_In_ PDEVICE_OBJECT Pdo,
                                _In_ const DEVPROPKEY *Property,
                                _Out_writes_(DLP_F5_ID_CHARS) WCHAR *ShortId,
                                _Inout_updates_(DLP_F5_ID_CHARS)
                                    WCHAR *LongKey) {
  WCHAR value[DLP_F5_PNP_CHARS] = {0};
  ULONG required = 0, chars, i;
  DEVPROPTYPE type = 0;
  NTSTATUS status = IoGetDevicePropertyData(Pdo, Property, 0, 0, sizeof(value),
                                            value, &required, &type);
  if (!NT_SUCCESS(status))
    return status;
  if (type != DEVPROP_TYPE_STRING || required % sizeof(WCHAR) != 0 ||
      required < 10 * sizeof(WCHAR) || required > sizeof(value)) {
    return STATUS_DATA_ERROR;
  }
  chars = required / sizeof(WCHAR) - 1;
  if (value[chars] != 0)
    return STATUS_DATA_ERROR;
  for (i = 0; i < chars; ++i) {
    if (value[i] < 0x20 || value[i] == 0x7f)
      return STATUS_DATA_ERROR;
    value[i] = RtlUpcaseUnicodeChar(value[i]);
  }
  if (!DlpF5HasStoragePrefix(value))
    return STATUS_OBJECT_TYPE_MISMATCH;
  if (chars < DLP_F5_ID_CHARS) {
    if (DlpF5NormalizeIdentity(value, ShortId))
      return STATUS_SUCCESS;
    return STATUS_DATA_ERROR;
  }
  if (!LongKey[0]) {
    static const WCHAR prefix[] = L"USB\\#SHA256#";
    static const WCHAR hex[] = L"0123456789ABCDEF";
    UCHAR digest[32];
    ULONG offset = RTL_NUMBER_OF(prefix) - 1;
    status = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)value,
                        chars * (ULONG)sizeof(WCHAR), digest, sizeof(digest));
    if (!NT_SUCCESS(status))
      return status;
    RtlCopyMemory(LongKey, prefix, offset * sizeof(WCHAR));
    for (i = 0; i < sizeof(digest); ++i) {
      LongKey[offset++] = hex[digest[i] >> 4];
      LongKey[offset++] = hex[digest[i] & 15];
    }
    LongKey[offset] = 0;
  }
  return STATUS_NAME_TOO_LONG; // LongKey is available after both short-ID
                               // paths.
}

static BOOLEAN DlpF5QueryPdoIdentity(_In_ PDEVICE_OBJECT Pdo, _In_ PCSTR Stage,
                                     _Out_writes_(DLP_F5_ID_CHARS)
                                         WCHAR *ShortId,
                                     _Inout_updates_(DLP_F5_ID_CHARS)
                                         WCHAR *LongKey) {
  NTSTATUS direct =
      DlpF5ReadPnpKey(Pdo, &DEVPKEY_Device_InstanceId, ShortId, LongKey);
  NTSTATUS parent;
  if (NT_SUCCESS(direct))
    return TRUE;
  parent = DlpF5ReadPnpKey(Pdo, &DEVPKEY_Device_Parent, ShortId, LongKey);
  if (NT_SUCCESS(parent))
    return TRUE;
  DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
             "[DLP][F5] %s PDO: instance=0x%08X parent=0x%08X\n", Stage, direct,
             parent);
  return FALSE;
}

static BOOLEAN DlpF5InternalBus(_In_ STORAGE_BUS_TYPE Bus) {
  return Bus == BusTypeSata || Bus == BusTypeNvme || Bus == BusTypeAta ||
         Bus == BusTypeSas || Bus == BusTypeRAID || Bus == BusTypeSpaces ||
         Bus == BusTypeFibre;
}

VOID DlpF5ClassifyInWorker(_Inout_ PUSB_VOLUME_CONTEXT Ctx,
                           _In_ PDEVICE_OBJECT DiskDeviceObject,
                           _In_ STORAGE_BUS_TYPE BusType,
                           _In_ DLP_VOLUME_TYPE ExistingType) {
  PDEVICE_OBJECT pdo = NULL;
  WCHAR normalized[DLP_F5_ID_CHARS] = {0};
  WCHAR longKey[DLP_F5_ID_CHARS] = {0};
  BOOLEAN identityValid = FALSE;

  if (InterlockedCompareExchange(&Ctx->F5Origin, 0, 0) ==
      DlpF5OriginOutOfScope) {
    return;
  }

  BOOLEAN usb = BusType == BusTypeUsb || ExistingType == DlpVolumeUsb;
  if (!usb && DlpF5InternalBus(BusType)) {
    InterlockedExchange(&Ctx->F5Origin, DlpF5OriginVerifiedInternal);
    InterlockedExchange(&Ctx->F5IdentityState, 3);
    return;
  }
  if (!usb && BusType != BusTypeUnknown && BusType != BusTypeScsi) {
    InterlockedExchange(&Ctx->F5IdentityState, 3);
    return;
  }
  if (usb) {
    InterlockedExchange(&Ctx->F5Origin, DlpF5OriginUsb);
    pdo = IoGetDeviceAttachmentBaseRef(DiskDeviceObject);
    if (pdo != NULL) {
      identityValid = DlpF5QueryPdoIdentity(pdo, "volume", normalized, longKey);
      ObDereferenceObject(pdo);
    }
  }

  if (!identityValid) {
    ULONG diskNumber = MAXULONG;
    NTSTATUS status = DlpF5ResolveDiskNumber(DiskDeviceObject, &diskNumber);
    if (NT_SUCCESS(status)) {
      STORAGE_BUS_TYPE physicalBus = BusTypeUnknown;
      status = DlpF5GetDiskPdoByNumber(diskNumber, &pdo, &physicalBus);
      if (NT_SUCCESS(status) || DlpF5InternalBus(physicalBus) ||
          (BusType == BusTypeScsi && physicalBus == BusTypeScsi)) {
        ULONG currentNumber = MAXULONG;
        NTSTATUS mapStatus =
            DlpF5ResolveDiskNumber(DiskDeviceObject, &currentNumber);
        BOOLEAN sameDisk = NT_SUCCESS(mapStatus) && currentNumber == diskNumber;
        if (NT_SUCCESS(status)) {
          if (sameDisk) {
            InterlockedExchange(&Ctx->F5Origin, DlpF5OriginUsb);
            identityValid =
                DlpF5QueryPdoIdentity(pdo, "disk", normalized, longKey);
          }
          ObDereferenceObject(pdo);
        } else if (sameDisk && !usb) {
          InterlockedExchange(&Ctx->F5Origin, DlpF5OriginVerifiedInternal);
          InterlockedExchange(&Ctx->F5IdentityState, 3);
          return;
        }
      } else {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "[DLP][F5] Disk %lu: PDO/bus status=0x%08X bus=%u\n",
                   diskNumber, status, (ULONG)physicalBus);
      }
    } else {
      DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                 "[DLP][F5] Volume to disk mapping: 0x%08X\n", status);
    }
    if (!identityValid && longKey[0]) {
      RtlCopyMemory(normalized, longKey, sizeof(normalized));
      identityValid = TRUE;
    }
  }

  if (identityValid) {
    RtlCopyMemory(Ctx->F5Identity, normalized, sizeof(normalized));
    KeMemoryBarrier();
    InterlockedExchange(&Ctx->F5IdentityState, 2);
  } else {
    // Volume moi mount co the chua san sang PnP property. Chuyen ve
    // Unknown de PreCreate tiep theo cho phep retry co quota; worker
    // se chuyen sang terminal failure sau toi da 3 lan that bai.
    // Tuyet doi KHONG phe duyet identity khong hop le.
    InterlockedExchange(&Ctx->F5IdentityState, 0);
  }
}

BOOLEAN
DlpF5ShouldDeny(_In_ PFLT_CALLBACK_DATA Data,
                _In_ PCFLT_RELATED_OBJECTS FltObjects) {
  PUSB_VOLUME_CONTEXT ctx = NULL;
  BOOLEAN approved = FALSE;
  BOOLEAN denied;
  LONG origin, identityState;
  KIRQL oldIrql;
  ULONG mode;

  if (!DlpF5IsEnabled()) {
    return FALSE;
  }

  // Paging read/write cua Memory Manager khong duoc fail voi ACCESS_DENIED.
  // Cac writable mapped section da ton tai la residual risk, can VM test.
  if ((Data->Iopb->IrpFlags & IRP_PAGING_IO) != 0 &&
      (Data->Iopb->MajorFunction == IRP_MJ_READ ||
       Data->Iopb->MajorFunction == IRP_MJ_WRITE)) {
    return FALSE;
  }

  if (!NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume,
                                      (PFLT_CONTEXT *)&ctx)) ||
      ctx == NULL) {
    // Gap khong co context: khong duoc khoa he thong theo suy doan.
    return FALSE;
  }

  origin = InterlockedCompareExchange(&ctx->F5Origin, 0, 0);
  identityState = InterlockedCompareExchange(&ctx->F5IdentityState, 0, 0);
  if (origin == DlpF5OriginOutOfScope ||
      origin == DlpF5OriginVerifiedInternal) {
    FltReleaseContext(ctx);
    return FALSE;
  }

  KeAcquireSpinLock(&g_DlpData.F5PolicyLock, &oldIrql);
  mode = (ULONG)g_DlpData.F5Mode;
  if (identityState == 2 && origin == DlpF5OriginUsb) {
    approved = DlpF5MatchesLocked(ctx->F5Identity);
  }
  denied = (mode == DlpF5Enforce && !approved);
  KeReleaseSpinLock(&g_DlpData.F5PolicyLock, oldIrql);

  if (!approved && mode == DlpF5Audit) {
    InterlockedIncrement(&g_DlpData.F5AuditDecisions);
  }
  // FastIO denies return FLT_PREOP_DISALLOW_FASTIO and are retried via IRP;
  // count only the terminal IRP denial to avoid double-counting.
  if (denied && !FLT_IS_FASTIO_OPERATION(Data)) {
    InterlockedIncrement(&g_DlpData.F5DeniedDecisions);
    if (Data->Iopb->MajorFunction == IRP_MJ_READ) {
      InterlockedIncrement(&ctx->DeniedReads);
    }
  }
  FltReleaseContext(ctx);
  return denied;
}

BOOLEAN DlpF5ShouldVetoBypass(_In_ PCFLT_RELATED_OBJECTS FltObjects) {
  PUSB_VOLUME_CONTEXT ctx = NULL;
  LONG origin;
  if (!NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume,
                                      (PFLT_CONTEXT *)&ctx)) ||
      ctx == NULL) {
    return FALSE;
  }
  origin = InterlockedCompareExchange(&ctx->F5Origin, 0, 0);
  FltReleaseContext(ctx);
  // Luon veto khi origin chua duoc xac minh, ke ca F5 dang Disabled,
  // vi BypassIO da enable truoc Enforce co the tiep tuc doc qua minifilter.
  return origin != DlpF5OriginOutOfScope &&
         origin != DlpF5OriginVerifiedInternal;
}

BOOLEAN DlpF5GetVolumeApprovalState(_In_opt_ PUSB_VOLUME_CONTEXT Ctx,
                                    _Out_opt_ PULONG OutPermission) {
  if (Ctx == NULL) {
    return FALSE;
  }
  if (!DlpF5IsEnabled()) {
    return FALSE;
  }
  LONG origin = InterlockedCompareExchange(&Ctx->F5Origin, 0, 0);
  LONG identityState = InterlockedCompareExchange(&Ctx->F5IdentityState, 0, 0);
  if (origin != DlpF5OriginUsb || identityState != 2) {
    return FALSE;
  }
  KIRQL oldIrql;
  KeAcquireSpinLock(&g_DlpData.F5PolicyLock, &oldIrql);
  BOOLEAN approved = FALSE;
  ULONG perm = DlpF5PermReadOnly;
  ULONG i;
  for (i = 0; i < g_DlpData.F5ApprovalCount; ++i) {
    if (RtlCompareMemory(g_DlpData.F5Approvals[i], Ctx->F5Identity,
                         DLP_F5_ID_CHARS * sizeof(WCHAR)) ==
        DLP_F5_ID_CHARS * sizeof(WCHAR)) {
      approved = TRUE;
      perm = g_DlpData.F5Permissions[i];
      break;
    }
  }
  KeReleaseSpinLock(&g_DlpData.F5PolicyLock, oldIrql);
  if (approved && OutPermission != NULL) {
    *OutPermission = perm;
  }
  return approved;
}

BOOLEAN DlpF5GetVolumeApprovalStateFlt(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                       _Out_opt_ PULONG OutPermission) {
  PUSB_VOLUME_CONTEXT ctx = NULL;
  if (!NT_SUCCESS(FltGetVolumeContext(FltObjects->Filter, FltObjects->Volume,
                                      (PFLT_CONTEXT *)&ctx)) ||
      ctx == NULL) {
    return FALSE;
  }
  BOOLEAN approved = DlpF5GetVolumeApprovalState(ctx, OutPermission);
  FltReleaseContext(ctx);
  return approved;
}

BOOLEAN DlpF5IsVolumeApproved(_In_opt_ PUSB_VOLUME_CONTEXT Ctx) {
  return DlpF5GetVolumeApprovalState(Ctx, NULL);
}

BOOLEAN DlpF5IsVolumeApprovedFlt(_In_ PCFLT_RELATED_OBJECTS FltObjects) {
  return DlpF5GetVolumeApprovalStateFlt(FltObjects, NULL);
}

// Admin mutations run at PASSIVE_LEVEL from FilterPort. Serialize them with
// a kernel mutex, never hold the F5 spin lock while touching the Registry.
// The in-memory policy is committed only after the A/B snapshot is flushed.
static NTSTATUS DlpF5ApplyPersistentCommand(_In_ const DLP_F5_COMMAND *Command,
                                            _In_reads_(DLP_F5_ID_CHARS)
                                                const WCHAR *Identity) {
  PDLP_F5_STORED_POLICY next = NULL;
  NTSTATUS status;
  KIRQL oldIrql;
  ULONG i;
  BOOLEAN changed = FALSE;

  if (KeGetCurrentIrql() != PASSIVE_LEVEL || !g_DlpF5RegistryPathValid) {
    return STATUS_INVALID_DEVICE_STATE;
  }
  status = KeWaitForSingleObject(&g_DlpF5PersistenceMutex, Executive,
                                 KernelMode, FALSE, NULL);
  if (!NT_SUCCESS(status))
    return status;
  next = (PDLP_F5_STORED_POLICY)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                                sizeof(*next), DLP_POOL_TAG);
  if (next == NULL) {
    status = STATUS_INSUFFICIENT_RESOURCES;
    goto Exit;
  }
  RtlZeroMemory(next, sizeof(*next));
  next->Magic = DLP_F5_STORE_MAGIC;
  next->Version = DLP_F5_STORE_VERSION;

  KeAcquireSpinLock(&g_DlpData.F5PolicyLock, &oldIrql);
  next->Generation = g_DlpData.F5Generation;
  next->Mode = (ULONG)g_DlpData.F5Mode;
  next->ApprovalCount = g_DlpData.F5ApprovalCount;
  RtlCopyMemory(next->Approvals, g_DlpData.F5Approvals,
                sizeof(next->Approvals));
  RtlCopyMemory(next->Permissions, g_DlpData.F5Permissions,
                sizeof(next->Permissions));
  KeReleaseSpinLock(&g_DlpData.F5PolicyLock, oldIrql);

  if (Command->ExpectedGeneration != 0 &&
      Command->ExpectedGeneration != next->Generation) {
    status = STATUS_REVISION_MISMATCH;
    goto Exit;
  }

  switch (Command->Command) {
  case DlpCmdF5Approve: {
    ULONG perm = Command->Mode;
    if (perm > DlpF5PermFull) {
      perm = DlpF5PermReadWrite; // Mac dinh ReadWrite
    }
    for (i = 0; i < next->ApprovalCount; ++i) {
      if (RtlCompareMemory(next->Approvals[i], Identity,
                           DLP_F5_ID_CHARS * sizeof(WCHAR)) ==
          DLP_F5_ID_CHARS * sizeof(WCHAR))
        break;
    }
    if (i < next->ApprovalCount) {
      if (next->Permissions[i] != perm) {
        next->Permissions[i] = perm;
        changed = TRUE;
      }
    } else {
      if (next->ApprovalCount >= DLP_F5_MAX_APPROVALS) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Exit;
      }
      RtlCopyMemory(next->Approvals[next->ApprovalCount], Identity,
                    DLP_F5_ID_CHARS * sizeof(WCHAR));
      next->Permissions[next->ApprovalCount] = perm;
      ++next->ApprovalCount;
      changed = TRUE;
    }
    break;
  }
  case DlpCmdF5Revoke:
    for (i = 0; i < next->ApprovalCount; ++i) {
      if (RtlCompareMemory(next->Approvals[i], Identity,
                           DLP_F5_ID_CHARS * sizeof(WCHAR)) ==
          DLP_F5_ID_CHARS * sizeof(WCHAR)) {
        ULONG last = --next->ApprovalCount;
        RtlCopyMemory(next->Approvals[i], next->Approvals[last],
                      DLP_F5_ID_CHARS * sizeof(WCHAR));
        next->Permissions[i] = next->Permissions[last];
        RtlZeroMemory(next->Approvals[last], DLP_F5_ID_CHARS * sizeof(WCHAR));
        next->Permissions[last] = 0;
        changed = TRUE;
        break;
      }
    }
    break;
  case DlpCmdF5SetMode:
    if (Command->Mode > DlpF5Enforce ||
        (Command->Mode == DlpF5Enforce && !g_DlpData.SystemVolumeVerified)) {
      status = STATUS_INVALID_DEVICE_STATE;
      goto Exit;
    }
    if (next->Mode != Command->Mode) {
      next->Mode = Command->Mode;
      changed = TRUE;
    }
    break;
  default:
    status = STATUS_INVALID_DEVICE_REQUEST;
    goto Exit;
  }
  if (!changed) {
    status = STATUS_SUCCESS;
    goto Exit;
  }
  if (next->Generation >= MAXULONG - 1) {
    status = STATUS_INTEGER_OVERFLOW;
    goto Exit;
  }
  ++next->Generation;
  status = DlpF5WriteStoredPolicy(next);
  if (!NT_SUCCESS(status)) {
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "[DLP][F5] Persist failed: 0x%08X; old policy retained\n",
               status);
    goto Exit;
  }

  KeAcquireSpinLock(&g_DlpData.F5PolicyLock, &oldIrql);
  g_DlpData.F5Generation = next->Generation;
  g_DlpData.F5ApprovalCount = next->ApprovalCount;
  RtlCopyMemory(g_DlpData.F5Approvals, next->Approvals,
                sizeof(next->Approvals));
  RtlCopyMemory(g_DlpData.F5Permissions, next->Permissions,
                sizeof(next->Permissions));
  InterlockedExchange(&g_DlpData.F5Mode, (LONG)next->Mode);
  KeReleaseSpinLock(&g_DlpData.F5PolicyLock, oldIrql);

Exit:
  if (next != NULL)
    ExFreePoolWithTag(next, DLP_POOL_TAG);
  KeReleaseMutex(&g_DlpF5PersistenceMutex, FALSE);
  return status;
}

NTSTATUS
DlpF5HandleCommand(_In_ const DLP_F5_COMMAND *Command,
                   _Out_ DLP_F5_REPLY *Reply) {
  WCHAR identity[DLP_F5_ID_CHARS] = {0};
  KIRQL oldIrql;
  NTSTATUS status = STATUS_SUCCESS;

  RtlZeroMemory(Reply, sizeof(*Reply));
  Reply->Version = DLP_F5_PROTOCOL_VERSION;
  if (Command->Version != DLP_F5_PROTOCOL_VERSION) {
    Reply->Status = STATUS_REVISION_MISMATCH;
    return Reply->Status;
  }

  if (Command->Command == DlpCmdF5InspectVolume ||
      Command->Command == DlpCmdF5RetryVolume) {
    PFLT_VOLUME volume = NULL;
    PUSB_VOLUME_CONTEXT ctx = NULL;
    status = DlpFindVolumeByName(Command->VolumeDeviceName, &volume);
    if (NT_SUCCESS(status)) {
      status = FltGetVolumeContext(g_DlpData.FilterHandle, volume,
                                   (PFLT_CONTEXT *)&ctx);
      if (NT_SUCCESS(status) && ctx != NULL) {
        if (Command->Command == DlpCmdF5RetryVolume) {
          LONG origin = InterlockedCompareExchange(&ctx->F5Origin, 0, 0);
          LONG identityState =
              InterlockedCompareExchange(&ctx->F5IdentityState, 0, 0);
          // Retries are opt-in; do not reset an active worker, a
          // verified device, or an out-of-scope/internal volume.
          if ((origin != DlpF5OriginUnknown && origin != DlpF5OriginUsb) ||
              identityState != 3 ||
              InterlockedCompareExchange(&ctx->ClassificationPending, 0, 0) !=
                  0) {
            status = STATUS_INVALID_DEVICE_STATE;
          } else if (InterlockedCompareExchange(&ctx->F5IdentityState, 4, 3) !=
                     3) {
            status = STATUS_DEVICE_BUSY;
          } else {
            if (InterlockedCompareExchange(&ctx->ClassificationPending, 0, 0) !=
                0) {
              InterlockedExchange(&ctx->F5IdentityState, 3);
              status = STATUS_DEVICE_BUSY;
            } else {
              // Reset the budget BEFORE exposing Unknown to PreCreate.
              InterlockedExchange(&ctx->ClassificationRetries, 0);
              KeMemoryBarrier();
              InterlockedExchange(&ctx->F5IdentityState, 0);
            }
          }
        }
        Reply->Origin = (ULONG)InterlockedCompareExchange(&ctx->F5Origin, 0, 0);
        Reply->IdentityState =
            (ULONG)InterlockedCompareExchange(&ctx->F5IdentityState, 0, 0);
        if (Reply->IdentityState == 2) {
          RtlCopyMemory(Reply->Identity, ctx->F5Identity,
                        sizeof(Reply->Identity));
        }
        FltReleaseContext(ctx);
      }
      FltObjectDereference(volume);
    }
  } else if (Command->Command != DlpCmdF5Query &&
             Command->Command != DlpCmdF5Approve &&
             Command->Command != DlpCmdF5Revoke &&
             Command->Command != DlpCmdF5SetMode) {
    status = STATUS_INVALID_DEVICE_REQUEST;
  }

  if (NT_SUCCESS(status) &&
      (Command->Command == DlpCmdF5Approve ||
       Command->Command == DlpCmdF5Revoke) &&
      !DlpF5NormalizeIdentity(Command->Identity, identity)) {
    status = STATUS_INVALID_PARAMETER;
  }

  if (NT_SUCCESS(status) && (Command->Command == DlpCmdF5Approve ||
                             Command->Command == DlpCmdF5Revoke ||
                             Command->Command == DlpCmdF5SetMode)) {
    status = DlpF5ApplyPersistentCommand(Command, identity);
  }

  KeAcquireSpinLock(&g_DlpData.F5PolicyLock, &oldIrql);
  Reply->Status = status;
  Reply->Mode = (ULONG)g_DlpData.F5Mode;
  Reply->Generation = g_DlpData.F5Generation;
  Reply->ApprovalCount = g_DlpData.F5ApprovalCount;
  Reply->AuditDecisions =
      InterlockedCompareExchange(&g_DlpData.F5AuditDecisions, 0, 0);
  Reply->DeniedDecisions =
      InterlockedCompareExchange(&g_DlpData.F5DeniedDecisions, 0, 0);
  if (Reply->IdentityState == 2) {
    ULONG perm = DlpF5PermReadOnly;
    ULONG i;
    for (i = 0; i < g_DlpData.F5ApprovalCount; ++i) {
      if (RtlCompareMemory(g_DlpData.F5Approvals[i], Reply->Identity,
                           DLP_F5_ID_CHARS * sizeof(WCHAR)) ==
          DLP_F5_ID_CHARS * sizeof(WCHAR)) {
        Reply->Approved = TRUE;
        perm = g_DlpData.F5Permissions[i];
        break;
      }
    }
    Reply->Permission = (UCHAR)perm;
  }
  KeReleaseSpinLock(&g_DlpData.F5PolicyLock, oldIrql);
  return status;
}
