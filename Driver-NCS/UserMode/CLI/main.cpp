// clang-format off
#include <windows.h>
#include <fltUser.h>
#include <cctype>
#include <iostream>
#include <string>
#include <thread>
#include <ctime>
#include "DlpCommon.h"
// clang-format on

#pragma comment(lib, "fltlib.lib")

//
// Cấu trúc gói tin nhận từ Minifilter thông qua FilterGetMessage
//
typedef struct _DLP_MESSAGE_BUFFER {
  FILTER_MESSAGE_HEADER Header;
  DLP_NOTIFICATION_MSG Notification;
} DLP_MESSAGE_BUFFER, *PDLP_MESSAGE_BUFFER;

HANDLE g_hPort = INVALID_HANDLE_VALUE;
HANDLE g_hStopEvent = NULL;
volatile BOOL g_bRunning = TRUE;
CRITICAL_SECTION g_ConsoleLock;
BOOL g_ConsoleLockInit = FALSE;

struct ScopedConsoleLock {
  ScopedConsoleLock() {
    if (g_ConsoleLockInit)
      EnterCriticalSection(&g_ConsoleLock);
  }
  ~ScopedConsoleLock() {
    if (g_ConsoleLockInit)
      LeaveCriticalSection(&g_ConsoleLock);
  }
};

struct IosFmtGuard {
  std::ios &stream;
  std::ios::fmtflags flags;
  explicit IosFmtGuard(std::ios &s) : stream(s), flags(s.flags()) {}
  ~IosFmtGuard() { stream.flags(flags); }
};

static std::string WideToUtf8(const WCHAR *text) {
  if (text == NULL || text[0] == L'\0')
    return std::string();
  int length = WideCharToMultiByte(CP_UTF8, 0, text, -1, NULL, 0, NULL, NULL);
  if (length <= 1)
    return std::string();
  std::string result((size_t)length, '\0');
  if (WideCharToMultiByte(CP_UTF8, 0, text, -1, &result[0], length, NULL,
                          NULL) == 0) {
    return std::string();
  }
  result.resize((size_t)length - 1);
  return result;
}

static bool TryResolveDriveVolume(const std::string &driveInput,
                                  WCHAR (&driveLetter)[4],
                                  WCHAR (&ntDevName)[128]) {
  if (driveInput.empty())
    return false;
  if (!isalpha((unsigned char)driveInput[0]))
    return false;
  if (driveInput.size() == 2 && driveInput[1] != ':')
    return false;
  if (driveInput.size() == 3 &&
      (driveInput[1] != ':' || (driveInput[2] != '\\' && driveInput[2] != '/')))
    return false;
  if (driveInput.size() > 3)
    return false;

  driveLetter[0] = (WCHAR)toupper((unsigned char)driveInput[0]);
  driveLetter[1] = L':';
  driveLetter[2] = L'\0';
  driveLetter[3] = L'\0';
  RtlZeroMemory(ntDevName, sizeof(ntDevName));
  if (QueryDosDeviceW(driveLetter, ntDevName, _countof(ntDevName)) == 0)
    return false;
  return ntDevName[0] != L'\0';
}

//
// Luồng nền liên tục lắng nghe cảnh báo từ Minifilter Driver
//
DWORD WINAPI NotificationListenerThread(LPVOID lpParam) {
  UNREFERENCED_PARAMETER(lpParam);

  DLP_MESSAGE_BUFFER msgBuffer;
  OVERLAPPED ovlp = {};
  ovlp.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (ovlp.hEvent == NULL)
    return 1;

  {
    ScopedConsoleLock lock;
    std::cout << "[CLI] Luong lang nghe canh bao tu Kernel da khoi dong.\n";
  }

  while (g_bRunning) {
    RtlZeroMemory(&msgBuffer, sizeof(DLP_MESSAGE_BUFFER));
    ResetEvent(ovlp.hEvent);

    HRESULT hr = FilterGetMessage(g_hPort, &msgBuffer.Header,
                                  sizeof(DLP_MESSAGE_BUFFER), &ovlp);

    if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
      HANDLE waitHandles[2] = {g_hStopEvent, ovlp.hEvent};
      DWORD waitCount = (g_hStopEvent != NULL) ? 2 : 1;
      HANDLE *handlesPtr = (g_hStopEvent != NULL) ? waitHandles : &ovlp.hEvent;
      DWORD waitRes =
          WaitForMultipleObjects(waitCount, handlesPtr, FALSE, INFINITE);
      if (g_hStopEvent != NULL && waitRes == WAIT_OBJECT_0) {
        CancelIoEx(g_hPort, &ovlp);
        DWORD drained = 0;
        GetOverlappedResult(g_hPort, &ovlp, &drained, TRUE);
        break;
      } else if ((g_hStopEvent != NULL && waitRes == WAIT_OBJECT_0 + 1) ||
                 (g_hStopEvent == NULL && waitRes == WAIT_OBJECT_0)) {
        DWORD bytesTransferred = 0;
        if (GetOverlappedResult(g_hPort, &ovlp, &bytesTransferred, FALSE)) {
          hr = S_OK;
        } else {
          hr = HRESULT_FROM_WIN32(GetLastError());
        }
      } else {
        CancelIoEx(g_hPort, &ovlp);
        DWORD drained = 0;
        GetOverlappedResult(g_hPort, &ovlp, &drained, TRUE);
        break;
      }
    }

    if (hr == S_OK) {
      PDLP_NOTIFICATION_MSG notify = &msgBuffer.Notification;
      notify->ProcessImageName[_countof(notify->ProcessImageName) - 1] = L'\0';
      notify->TargetFilePath[_countof(notify->TargetFilePath) - 1] = L'\0';

      ScopedConsoleLock lock;
      IosFmtGuard fmtGuard(std::cout);
      std::cout << std::dec;

      switch (notify->Type) {

      case DlpNotifyFileBlocked: {
        const char *statusName = "STATUS_MEDIA_WRITE_PROTECTED (0xC00000A2)";
        const char *actionName = "Chan tao/sua/ghi/doi ten/xoa file USB";
        std::cout << "\n================ [CANH BAO DLP - CHẶN TRUY CẬP USB] "
                     "================\n"
                  << "-> Tien trinh:       "
                  << (notify->ProcessImageName[0]
                          ? WideToUtf8(notify->ProcessImageName)
                          : "Unknown")
                  << " (PID: " << notify->ProcessId << ")\n"
                  << "-> File muc tieu:    "
                  << (notify->TargetFilePath[0]
                          ? WideToUtf8(notify->TargetFilePath)
                          : "(Unknown)")
                  << "\n"
                  << "-> Trang thai:       CHAN THANH CONG (" << statusName
                  << ")\n"
                  << "-> Hanh vi:          " << actionName << "\n"
                  << "========================================================="
                     "========================\n\n";

        FILE *fp = NULL;
        if (_wfopen_s(&fp, L"DlpEvents.log", L"a+, ccs=UTF-8") == 0 &&
            fp != NULL) {
          time_t rawtime;
          time(&rawtime);
          struct tm timeinfo;
          localtime_s(&timeinfo, &rawtime);
          WCHAR timeBuf[64];
          wcsftime(timeBuf, 64, L"%Y-%m-%d %H:%M:%S", &timeinfo);
          fwprintf(
              fp,
              L"[%s] [BLOCKED] Tien trinh: %s (PID: %u) | File: %s | Hanh vi: "
              L"%hs | Trang thai: %hs\n",
              timeBuf,
              (notify->ProcessImageName[0] ? notify->ProcessImageName
                                           : L"Unknown"),
              notify->ProcessId,
              (notify->TargetFilePath[0] ? notify->TargetFilePath : L"Unknown"),
              actionName, statusName);
          fclose(fp);
        }
        break;
      }

      case DlpNotifyRollbackFailed:
        std::cout << "\n[!] CANH BAO DO: Rollback that bai tren file: "
                  << WideToUtf8(notify->TargetFilePath)
                  << " (PID: " << notify->ProcessId << ")\n\n";
        break;

      case DlpNotifyVolumeLockedReadOnly:
        std::cout << "\n[!!!] KHOA KHAN CAP: USB Volume da bi khoa cung thanh "
                     "READ-ONLY de chong ro ri du lieu!\n\n";
        break;

      case DlpNotifyExecBlocked: {
        const char *statusName = "STATUS_ACCESS_DENIED (0xC0000022)";
        const char *actionName = "Chan thuc thi chuong trinh tu USB";
        std::cout << "\n================ [CANH BAO DLP - CHAN THUC THI TU USB] "
                     "================\n"
                  << "-> Tien trinh:       "
                  << (notify->ProcessImageName[0]
                          ? WideToUtf8(notify->ProcessImageName)
                          : "Unknown")
                  << " (PID: " << notify->ProcessId << ")\n"
                  << "-> Image muc tieu:   "
                  << (notify->TargetFilePath[0]
                          ? WideToUtf8(notify->TargetFilePath)
                          : "(Unknown)")
                  << "\n"
                  << "-> Trang thai:       CHAN THANH CONG (" << statusName
                  << ")\n"
                  << "-> Hanh vi:          " << actionName << "\n"
                  << "========================================================="
                     "========================\n\n";

        FILE *fp = NULL;
        if (_wfopen_s(&fp, L"DlpEvents.log", L"a+, ccs=UTF-8") == 0 &&
            fp != NULL) {
          time_t rawtime;
          time(&rawtime);
          struct tm timeinfo;
          localtime_s(&timeinfo, &rawtime);
          WCHAR timeBuf[64];
          wcsftime(timeBuf, 64, L"%Y-%m-%d %H:%M:%S", &timeinfo);
          fwprintf(
              fp,
              L"[%s] [BLOCKED-EXEC] Tien trinh: %s (PID: %u) | Image: %s | "
              L"Hanh vi: %hs | Trang thai: %hs\n",
              timeBuf,
              (notify->ProcessImageName[0] ? notify->ProcessImageName
                                           : L"Unknown"),
              notify->ProcessId,
              (notify->TargetFilePath[0] ? notify->TargetFilePath : L"Unknown"),
              actionName, statusName);
          fclose(fp);
        }
        break;
      }

      default:
        std::cout << "[CLI] Nhan thong diep khong ro tu Driver. Type = "
                  << notify->Type << "\n";
        break;
      }
    } else if (hr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) ||
               hr == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) ||
               hr == HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED) ||
               hr == HRESULT_FROM_WIN32(ERROR_NO_DATA) ||
               hr == (HRESULT)0xD0000037 ||
               hr == (HRESULT)0xC0000037L) {
      break; // Port da dong hoac driver ngat ket noi
    } else {
      if (g_hStopEvent != NULL) {
        if (WaitForSingleObject(g_hStopEvent, 500) == WAIT_OBJECT_0)
          break;
      } else {
        Sleep(500);
      }
    }
  }

  CloseHandle(ovlp.hEvent);
  return 0;
}

bool PrintVolumeStatus(const std::string &driveInput) {
  WCHAR driveLetter[4] = {};
  WCHAR ntDevName[128] = {};
  if (!TryResolveDriveVolume(driveInput, driveLetter, ntDevName)) {
    ScopedConsoleLock lock;
    std::cout << "[-] Khong tim thay thiet bi hop le cho o dia: " << driveInput
              << "\n";
    return false;
  }

  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdQueryVolumeStatus;
  // Tên volume phải vừa hoàn toàn trong ABI 64 WCHAR; không được cắt ngắn rồi
  // truy vấn sai ổ đĩa.
  if (wcslen(ntDevName) >= _countof(cmd.VolumeDeviceName)) {
    ScopedConsoleLock lock;
    std::cerr << "[-] Ten thiet bi volume dai hon gioi han giao thuc.\n";
    return false;
  }
  if (wcscpy_s(cmd.VolumeDeviceName, _countof(cmd.VolumeDeviceName),
               ntDevName) != 0) {
    ScopedConsoleLock lock;
    std::cerr << "[-] Khong sao chep duoc ten volume.\n";
    return false;
  }

  DLP_COMMAND_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  ScopedConsoleLock lock;
  IosFmtGuard fmtGuard(std::cout);
  if (FAILED(hr) || bytesReturned < sizeof(reply)) {
    std::cout << "[-] Truy van trang thai volume that bai (IPC). HRESULT: 0x"
              << std::hex << (unsigned long)hr << " bytes=" << std::dec
              << bytesReturned << "\n\n";
    return false;
  }
  if (reply.Status == 0) {
    const char *busTypeName = "Unknown";
    if (reply.VolumeStatus.BusType == 7)
      busTypeName = "USB";
    else if (reply.VolumeStatus.BusType == 11)
      busTypeName = "SATA";
    else if (reply.VolumeStatus.BusType == 17)
      busTypeName = "NVMe";
    else if (reply.VolumeStatus.BusType == 8)
      busTypeName = "RAID";
    else if (reply.VolumeStatus.BusType == 14)
      busTypeName = "Virtual";

    const char *kernelTypeStr = "Unknown (Unverified)";
    if (reply.VolumeStatus.KernelVolumeType == 1)
      kernelTypeStr = "Internal";
    else if (reply.VolumeStatus.KernelVolumeType == 2)
      kernelTypeStr = "Usb";

    std::cout << "\nDriver-NCS Volume Status\n";
    std::cout << "------------------------\n";
    std::wcout << L"Volume          : " << driveLetter << L" (" << ntDevName
               << L")\n";
    std::cout << "BusType         : " << busTypeName
              << " (Code: " << reply.VolumeStatus.BusType << ")\n";
    std::cout << "KernelVolumeType: " << kernelTypeStr << "\n";
    std::cout << "Protection      : "
              << (reply.VolumeStatus.ProtectionEnabled ? "ON" : "OFF") << "\n";
    std::cout << "PolicyGeneration: " << reply.VolumeStatus.PolicyGeneration
              << "\n";
    std::cout << "PreCreateCalls  : " << reply.VolumeStatus.PreCreateCalls
              << "\n";
    std::cout << "PreWriteCalls   : " << reply.VolumeStatus.PreWriteCalls
              << "\n";
    std::cout << "DeniedWrites    : " << reply.VolumeStatus.DeniedWrites
              << "\n";
    std::cout << "PostCreateCalls : " << reply.VolumeStatus.PostCreateCalls
              << "\n";
    std::cout << "DeniedOpens     : " << reply.VolumeStatus.DeniedOpens
              << " (Lop 1 - Create Blocked)\n";
    std::cout << "DeniedReads     : " << reply.VolumeStatus.DeniedReads
              << " (Lop 2 - Read Blocked)\n";
    std::cout << "------------------------\n\n";
    return true;
  } else {
    if ((ULONG)reply.Status == 0xC0000023 /* STATUS_BUFFER_TOO_SMALL */) {
      std::cout
          << "[!] Truy van volume tam thoi that bai do danh sach volume he "
             "thong dang thay doi (STATUS_BUFFER_TOO_SMALL: 0xC0000023).\n"
          << "    Vui long thu lai sau vai giay (day la trang thai tam thoi "
             "khi mount/unmount, khong phai volume khong ton tai).\n\n";
    } else if ((ULONG)reply.Status == 0xC0000225 /* STATUS_NOT_FOUND */ ||
               (ULONG)reply.Status ==
                   0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */) {
      std::cout << "[-] Khong tim thay volume duoc Filter Manager quan ly cho: "
                << driveInput << " (STATUS_NOT_FOUND: 0x" << std::hex
                << (ULONG)reply.Status << ")\n\n";
    } else if ((ULONG)reply.Status == 0xC0000022 /* STATUS_ACCESS_DENIED */) {
      std::cout << "[-] Truy cap bi tu choi khi truy van volume "
                   "(STATUS_ACCESS_DENIED: 0xC0000022).\n\n";
    } else {
      std::cout << "[-] Truy van trang thai volume that bai. NTSTATUS: 0x"
                << std::hex << (ULONG)reply.Status << "\n\n";
    }
    return false;
  }
}

bool PrintExecutionPolicy() {
  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdQueryExecutionPolicy;

  DLP_EXECUTION_POLICY_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  ScopedConsoleLock lock;
  IosFmtGuard fmtGuard(std::cout);
  if (FAILED(hr) || bytesReturned < DLP_EXECUTION_POLICY_REPLY_V1_SIZE) {
    std::cout << "[-] Truy van Feature 2 that bai (IPC). HRESULT: 0x"
              << std::hex << (unsigned long)hr << " bytes=" << std::dec
              << bytesReturned << "\n\n";
    return false;
  }
  if (reply.Status == 0) {
    const bool hasV2 = (bytesReturned >= DLP_EXECUTION_POLICY_REPLY_V2_SIZE);
    const LONG deniedScript = hasV2 ? reply.DeniedScriptCount : 0;
    std::cout << "\n==========================================================="
                 "======\n";
    std::cout << " Driver-NCS V3.3 - UNIFIED USB EXECUTION PROTECTION\n";
    std::cout << "============================================================="
                 "====\n";
    std::cout << " Master Switch       : "
              << (reply.Enabled ? "[ ON ]" : "[ OFF ]") << "\n";
    std::cout << " PE Execution Guard  : "
              << (reply.Enabled ? "Active (.exe, .com, .scr)" : "Inactive")
              << "\n";
    std::cout << " Script Host Guard   : "
              << ((hasV2 && reply.Enabled && reply.Reserved[2])
                      ? "Active (.bat, .cmd, .ps1, .vbs, .js)"
                      : "Inactive")
              << "\n";
    std::cout << " Application Policy  : Ready / Active (%HOT% / %REMOVABLE% "
                 "AppLocker)\n";
    std::cout << " Unknown Volume Mode : "
              << (reply.Reserved[0] ? "Strict (Block Unknown)"
                                    : "Permissive (Allow Unknown)")
              << "\n";
    std::cout << " System Vol Verified : " << (reply.Reserved[1] ? "YES" : "NO")
              << "\n";
    std::cout << "-------------------------------------------------------------"
                 "----\n";
    std::cout << " So lan chan PE      : " << reply.DeniedProcessCount << "\n";
    std::cout << " So lan chan Script  : " << deniedScript << "\n";
    std::cout << " Tong so lan chan    : "
              << (reply.DeniedProcessCount + deniedScript) << "\n";
    std::cout << "============================================================="
                 "====\n\n";
    return true;
  } else {
    std::cout << "[-] Truy van Feature 2 that bai. NTSTATUS: 0x" << std::hex
              << (ULONG)reply.Status << "\n\n";
    return false;
  }
}

bool SetExecutionPolicy(BOOL enable, BOOL strictMode) {
  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdSetExecutionPolicy;
  cmd.EnableDlpBlocking = enable ? (BOOLEAN)TRUE : (BOOLEAN)FALSE;
  cmd.BlockFileOpen = strictMode ? (BOOLEAN)TRUE : (BOOLEAN)FALSE;

  DLP_EXECUTION_POLICY_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  ScopedConsoleLock lock;
  IosFmtGuard fmtGuard(std::cout);
  if (FAILED(hr) || bytesReturned < DLP_EXECUTION_POLICY_REPLY_V1_SIZE) {
    std::cout << "[-] Cap nhat Feature 2 that bai (IPC). Error: 0x"
              << std::hex << (unsigned long)hr << " bytes=" << std::dec
              << bytesReturned << "\n";
    return false;
  }
  if (reply.Status == 0) {
    const bool hasV2 = (bytesReturned >= DLP_EXECUTION_POLICY_REPLY_V2_SIZE);
    const LONG deniedScript = hasV2 ? reply.DeniedScriptCount : 0;
    std::cout << "[+] Unified Execution Protection: "
              << (reply.Enabled ? "ON" : "OFF")
              << " | PE Guard: " << (reply.Enabled ? "Active" : "Inactive")
              << " | Script Guard: "
              << ((hasV2 && reply.Enabled && reply.Reserved[2]) ? "Active"
                                                                : "Inactive")
              << " | Mode: " << (reply.Reserved[0] ? "Strict" : "Permissive")
              << " | Denied PE: " << reply.DeniedProcessCount
              << " | Denied Script: " << deniedScript << "\n";
    if (strictMode && !reply.Reserved[0]) {
      std::cout << "[!] Luu y: Strict Mode khong duoc kich hoat vi System "
                   "Volume chua xac minh!\n";
    }
    return true;
  } else {
    std::cout << "[-] Cap nhat Feature 2 that bai. NTSTATUS: 0x" << std::hex
              << (ULONG)reply.Status << "\n";
    return false;
  }
}

// F5: giao thuc rieng de giu binary compatibility voi GUI/CLI V3.3.
static bool SendF5Command(DLP_F5_COMMAND &cmd) {
  cmd.Version = DLP_F5_PROTOCOL_VERSION;
  DLP_F5_REPLY reply = {};
  DWORD returned = 0;
  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &returned);
  ScopedConsoleLock lock;
  IosFmtGuard fmtGuardErr(std::cerr);
  if (FAILED(hr) || returned != sizeof(reply)) {
    std::cerr << "[-] Feature 5 command failed (IPC): HRESULT=0x" << std::hex
              << static_cast<unsigned long>(hr) << " bytes=" << std::dec
              << returned << "\n";
    return false;
  }
  if (reply.Version != DLP_F5_PROTOCOL_VERSION) {
    std::cerr << "[-] Feature 5 protocol version mismatch: " << reply.Version
              << "\n";
    return false;
  }
  if (reply.Status != 0) {
    std::cerr << "[-] Feature 5 command failed: NTSTATUS=0x" << std::hex
              << static_cast<unsigned long>(reply.Status) << std::dec << "\n";
    return false;
  }
  const char *mode = (reply.Mode == DlpF5Enforce) ? "ENFORCE" :
                     (reply.Mode == DlpF5Audit) ? "AUDIT" : "DISABLED";
  std::cout << "F5 mode=" << mode << " generation=" << reply.Generation
            << " approved=" << reply.ApprovalCount << "\n";
  std::cout << "F5 audit decisions=" << reply.AuditDecisions
            << " denied decisions=" << reply.DeniedDecisions
            << " (callback counts, not durable event log)\n";
  if (cmd.Command == DlpCmdF5InspectVolume || cmd.Command == DlpCmdF5RetryVolume) {
    std::cout << "Volume origin=" << reply.Origin
              << " identity-state=" << reply.IdentityState
              << " approved=" << (reply.Approved ? "YES" : "NO");
    if (reply.Approved) {
      if (reply.Permission == DlpF5PermReadWrite)
        std::cout << " [Read-Write: Data allowed, virus execution blocked]";
      else if (reply.Permission == DlpF5PermReadOnly)
        std::cout << " [Read-Only: Write and execution blocked]";
      else if (reply.Permission == DlpF5PermFull)
        std::cout << " [Full-Access: IT full control]";
    }
    std::cout << "\n";
    if (reply.IdentityState == 2) {
      reply.Identity[_countof(reply.Identity) - 1] = L'\0';
      std::cout << "PnP identity: " << WideToUtf8(reply.Identity) << "\n";
    } else {
      std::cout << "Identity not available: access a file to start "
                   "asynchronous classification, then retry.\n";
    }
  }
  return true;
}

static bool RunF5Cli(int argc, char *argv[]) {
  DLP_F5_COMMAND cmd = {};
  if (argc == 3 && _stricmp(argv[2], "status") == 0) {
    cmd.Command = DlpCmdF5Query;
  } else if (argc == 4 && (_stricmp(argv[2], "inspect") == 0 ||
                           _stricmp(argv[2], "retry") == 0)) {
    WCHAR driveName[4] = {};
    WCHAR target[128] = {};
    if (!TryResolveDriveVolume(argv[3], driveName, target) ||
        wcslen(target) >= _countof(cmd.VolumeDeviceName)) {
      std::cerr << "[-] Invalid drive or unresolved volume.\n";
      return false;
    }
    wcscpy_s(cmd.VolumeDeviceName, _countof(cmd.VolumeDeviceName), target);
    cmd.Command = (_stricmp(argv[2], "retry") == 0) ? DlpCmdF5RetryVolume
                                                    : DlpCmdF5InspectVolume;
  } else if (argc == 4 &&
             (_stricmp(argv[2], "approve") == 0 ||
              _stricmp(argv[2], "revoke") == 0)) {
    if (argv[3][0] == '\0') {
      std::cerr << "[-] Empty identity.\n";
      return false;
    }
    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                             argv[3], -1, NULL, 0);
    if (required <= 1 || required > DLP_F5_ID_CHARS ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, argv[3], -1,
                            cmd.Identity, DLP_F5_ID_CHARS) == 0) {
      std::cerr << "[-] Identity too long or not valid UTF-8.\n";
      return false;
    }
    cmd.Command = (_stricmp(argv[2], "approve") == 0)
                      ? DlpCmdF5Approve : DlpCmdF5Revoke;
    if (cmd.Command == DlpCmdF5Approve) {
      cmd.Mode = DlpF5PermReadWrite; // Mac dinh: ReadWrite
      if (argc >= 5) {
        if (_stricmp(argv[4], "readonly") == 0)
          cmd.Mode = DlpF5PermReadOnly;
        else if (_stricmp(argv[4], "full") == 0)
          cmd.Mode = DlpF5PermFull;
        else if (_stricmp(argv[4], "readwrite") == 0)
          cmd.Mode = DlpF5PermReadWrite;
      }
    }
  } else if (argc >= 4 && _stricmp(argv[2], "mode") == 0) {
    cmd.Command = DlpCmdF5SetMode;
    if (argc == 4 && _stricmp(argv[3], "disabled") == 0)
      cmd.Mode = DlpF5Disabled;
    else if (argc == 4 && _stricmp(argv[3], "audit") == 0)
      cmd.Mode = DlpF5Audit;
    else if (argc == 5 && _stricmp(argv[3], "enforce") == 0 &&
             _stricmp(argv[4], "--vm") == 0)
      cmd.Mode = DlpF5Enforce;
    else {
      std::cerr << "[-] Usage: DlpCli.exe f5 mode disabled|audit|enforce --vm "
                   "(only use 'enforce --vm' inside an isolated VM).\n";
      return false;
    }
  } else {
    std::cout << "Usage: DlpCli.exe f5 [status | inspect E: | retry E: | "
                 "approve <PnP-ID> [readwrite|readonly|full] | revoke <PnP-ID> | "
                 "mode disabled|audit|enforce --vm]\n";
    return false;
  }
  return SendF5Command(cmd);
}

static void PrintCliUsage() {
  std::cerr << "Usage: DlpCli.exe [status [E:] | querystatus [E:] | "
               "set <1|2> | mode <1|2> | on | off | readonly | lockdown | "
               "exec <status | on [strict] | off> | f5 ...]\n";
}

int main(int argc, char *argv[]) {
  SetConsoleOutputCP(CP_UTF8);
  std::cout << "=======================================================\n";
  std::cout << "       DLP USB PROTECTION - CLI CONTROLLER & TEST      \n";
  std::cout << "=======================================================\n\n";

  std::cout << "[CLI] Dang ket noi toi Minifilter Port: " << "\\DlpFilterPort"
            << "...\n";

  HRESULT hr =
      FilterConnectCommunicationPort(DLP_PORT_NAME, 0, NULL, 0, NULL, &g_hPort);

  if (FAILED(hr)) {
    IosFmtGuard fmtGuardErr(std::cerr);
    std::cerr << "[-] Khong the ket noi toi Driver! Error code: 0x" << std::hex
              << (unsigned long)hr << "\n";
    std::cerr << "    Hay dam bao ban da cai dat va start driver: 'fltmc load "
                 "DlpMinifilter'\n";
    std::cerr << "    (Chay Command Prompt duoi quyen Administrator)\n";
    if (argc <= 1) {
      system("pause");
    }
    return 1;
  }

  std::cout << "[+] Ket noi toi Minifilter Driver thanh cong!\n\n";

  // Ho tro chay lenh truc tiep tu command-line:
  // DlpCli.exe status E:
  // DlpCli.exe set 1 (Read-Only ON)
  // DlpCli.exe set 2 (Protection OFF)
  // DlpCli.exe on / DlpCli.exe off
  if (argc >= 2) {
    if (_stricmp(argv[1], "f5") == 0) {
      const bool succeeded = RunF5Cli(argc, argv);
      CloseHandle(g_hPort);
      return succeeded ? 0 : 1;
    } else if (_stricmp(argv[1], "querystatus") == 0 ||
               _stricmp(argv[1], "status") == 0) {
      if (argc > 3) {
        std::cerr << "[-] Su dung: DlpCli.exe " << argv[1] << " [E:]\n";
        CloseHandle(g_hPort);
        return 1;
      }
      std::string targetDrive = (argc == 3) ? argv[2] : "E:";
      const bool ok = PrintVolumeStatus(targetDrive);
      CloseHandle(g_hPort);
      return ok ? 0 : 1;
    } else if (_stricmp(argv[1], "exec") == 0) {
      bool ok = false;
      if (argc == 3 && _stricmp(argv[2], "status") == 0) {
        ok = PrintExecutionPolicy();
      } else if (argc == 3 && _stricmp(argv[2], "on") == 0) {
        ok = SetExecutionPolicy(TRUE, FALSE);
      } else if (argc == 4 && _stricmp(argv[2], "on") == 0 &&
                 _stricmp(argv[3], "strict") == 0) {
        ok = SetExecutionPolicy(TRUE, TRUE);
      } else if (argc == 3 && _stricmp(argv[2], "off") == 0) {
        ok = SetExecutionPolicy(FALSE, FALSE);
      } else {
        std::cerr << "Su dung: DlpCli.exe exec [status | on [strict] | off]\n";
        ok = false;
      }
      CloseHandle(g_hPort);
      return ok ? 0 : 1;
    } else if (_stricmp(argv[1], "set") == 0 ||
               _stricmp(argv[1], "mode") == 0 ||
               _stricmp(argv[1], "lockdown") == 0 ||
               _stricmp(argv[1], "readonly") == 0 ||
               _stricmp(argv[1], "on") == 0 || _stricmp(argv[1], "off") == 0) {
      int mode = 0;
      if (_stricmp(argv[1], "lockdown") == 0 && argc == 2) {
        std::cout << "[i] Total Lockdown da duoc loai bo; he thong tu dong "
                     "chuyen sang Che do Chong ghi USB (Read-Only).\n";
        mode = 1;
      } else if ((_stricmp(argv[1], "readonly") == 0 ||
                  _stricmp(argv[1], "on") == 0) &&
                 argc == 2) {
        mode = 1;
      } else if (_stricmp(argv[1], "off") == 0 && argc == 2) {
        mode = 2;
      } else if ((_stricmp(argv[1], "set") == 0 ||
                  _stricmp(argv[1], "mode") == 0) &&
                 argc == 3) {
        if (strcmp(argv[2], "1") == 0)
          mode = 1;
        else if (strcmp(argv[2], "2") == 0)
          mode = 2;
      }

      if (mode != 1 && mode != 2) {
        std::cerr << "[-] Tham so khong hop le. Su dung: DlpCli.exe "
                     "[set <1|2> | mode <1|2> | on | off | readonly]\n";
        CloseHandle(g_hPort);
        return 1;
      }

      DLP_COMMAND_MSG cmd = {};
      cmd.Command = DlpCmdSetPolicy;
      cmd.EnableDlpBlocking = (mode == 1) ? (BOOLEAN)TRUE : (BOOLEAN)FALSE;
      cmd.BlockFileOpen = FALSE;

      DLP_COMMAND_REPLY reply = {0};
      DWORD bytesReturned = 0;
      hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply, sizeof(reply),
                             &bytesReturned);
      const bool ok =
          SUCCEEDED(hr) && bytesReturned >= sizeof(reply) && reply.Status == 0;
      if (ok) {
        if (mode == 1) {
          std::cout << "[+] Da BAT bao ve: CHE DO CHONG GHI USB (Read-Only - "
                       "Cho doc, chan sua/luu/xoa/file tam)!\n";
        } else {
          std::cout << "[+] Da TAT bao ve DLP!\n";
        }
      } else {
        IosFmtGuard fmtGuardErr(std::cerr);
        std::cerr << "[-] Gui chinh sach that bai. HRESULT: 0x" << std::hex
                  << (unsigned long)hr << " NTSTATUS: 0x"
                  << (unsigned long)reply.Status << "\n";
      }
      CloseHandle(g_hPort);
      return ok ? 0 : 1;
    } else {
      std::cerr << "[-] Lenh khong hop le: " << argv[1] << "\n";
      PrintCliUsage();
      CloseHandle(g_hPort);
      return 1;
    }
  }

  InitializeCriticalSection(&g_ConsoleLock);
  g_ConsoleLockInit = TRUE;
  g_hStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
  HANDLE hThread =
      CreateThread(NULL, 0, NotificationListenerThread, NULL, 0, NULL);

  int choice = 0;
  while (g_bRunning) {
    {
      ScopedConsoleLock lock;
      IosFmtGuard fmtGuard(std::cout);
      std::cout << std::dec
                << "\n================= MENU DIEU KHIEN DLP USB =================\n";
      std::cout
          << "1. Feature 1 ON : CHE DO CHONG GHI USB (Read-Only - 0xC00000A2)\n";
      std::cout << "2. Feature 1 OFF: Tat bao ve chong ghi DLP\n";
      std::cout << "3. Dang ky o dia USB thu cong (QueryDosDevice)\n";
      std::cout << "4. Truy van trang thai Volume trong Kernel "
                   "(DlpCmdQueryVolumeStatus)\n";
      std::cout << "5. Feature 2 ON : Chan thuc thi USB (Permissive Mode)\n";
      std::cout
          << "6. Feature 2 ON : Chan thuc thi USB (Strict Mode - chan Unknown)\n";
      std::cout << "7. Feature 2 OFF: Tat chan thuc thi USB\n";
      std::cout
          << "8. Truy van trang thai Feature 2 (DlpCmdQueryExecutionPolicy)\n";
      std::cout << "9. Thoat\n";
      std::cout << "Lua chon cua ban: ";
    }
    if (!(std::cin >> choice)) {
      if (std::cin.eof() || std::cin.bad()) {
        g_bRunning = FALSE;
        break;
      }
      std::cin.clear();
      std::cin.ignore(1000, '\n');
      continue;
    }

    if (choice == 1) {
      DLP_COMMAND_MSG cmd = {};
      cmd.Command = DlpCmdSetPolicy;
      cmd.EnableDlpBlocking = TRUE;
      cmd.BlockFileOpen = FALSE;

      DLP_COMMAND_REPLY reply = {0};
      DWORD bytesReturned = 0;

      hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply, sizeof(reply),
                             &bytesReturned);
      ScopedConsoleLock lock;
      IosFmtGuard fmtGuard(std::cout);
      if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) &&
          reply.Status == 0) {
        std::cout << "[+] Da BAT bao ve: CHE DO CHONG GHI USB (Read-Only)!\n";
      } else {
        std::cout << "[-] Gui chinh sach that bai. HRESULT: 0x" << std::hex
                  << (unsigned long)hr << " NTSTATUS: 0x"
                  << (unsigned long)reply.Status << "\n";
      }
    } else if (choice == 2) {
      DLP_COMMAND_MSG cmd = {};
      cmd.Command = DlpCmdSetPolicy;
      cmd.EnableDlpBlocking = FALSE;
      cmd.BlockFileOpen = FALSE;

      DLP_COMMAND_REPLY reply = {0};
      DWORD bytesReturned = 0;

      hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply, sizeof(reply),
                             &bytesReturned);
      ScopedConsoleLock lock;
      IosFmtGuard fmtGuard(std::cout);
      if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) &&
          reply.Status == 0) {
        std::cout << "[+] Da TAT bao ve DLP!\n";
      } else {
        std::cout << "[-] Gui chinh sach that bai. HRESULT: 0x" << std::hex
                  << (unsigned long)hr << " NTSTATUS: 0x"
                  << (unsigned long)reply.Status << "\n";
      }
    } else if (choice == 3) {
      std::string drive;
      {
        ScopedConsoleLock lock;
        std::cout << "Nhap chu cai o dia USB (vi du E:): ";
      }
      if (!(std::cin >> drive)) {
        if (std::cin.eof() || std::cin.bad()) {
          g_bRunning = FALSE;
          break;
        }
        std::cin.clear();
        std::cin.ignore(1000, '\n');
        continue;
      }
      WCHAR ntDevName[128] = {0};
      WCHAR driveLetter[4] = {0};
      if (TryResolveDriveVolume(drive, driveLetter, ntDevName)) {
        DLP_COMMAND_MSG cmd = {};
        cmd.Command = DlpCmdRegisterUsbVolume;
        // Kiểm tra chiều dài trước khi gửi tên volume xuống Kernel.
        if (wcslen(ntDevName) >= _countof(cmd.VolumeDeviceName) ||
            wcscpy_s(cmd.VolumeDeviceName, _countof(cmd.VolumeDeviceName),
                     ntDevName) != 0) {
          ScopedConsoleLock lock;
          std::cout << "[-] Ten volume qua dai hoac khong hop le.\n";
          continue;
        }

        DLP_COMMAND_REPLY reply = {0};
        DWORD bytesReturned = 0;

        hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                               sizeof(reply), &bytesReturned);
        ScopedConsoleLock lock;
        IosFmtGuard fmtGuard(std::cout);
        if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) &&
            reply.Status == 0) {
          std::wcout << L"[+] Da dang ky thanh cong volume: " << ntDevName
                     << L"\n";
        } else {
          std::cout << "[-] Dang ky that bai. HRESULT: 0x" << std::hex
                    << (unsigned long)hr << " NTSTATUS: 0x"
                    << (unsigned long)reply.Status << "\n";
        }
      } else {
        ScopedConsoleLock lock;
        std::cout << "[-] Khong tim thay thiet bi hop le cho o dia da nhap.\n";
      }
    } else if (choice == 4) {
      std::string drive;
      {
        ScopedConsoleLock lock;
        std::cout << "Nhap chu cai o dia can kiem tra trang thai (vi du E:): ";
      }
      if (!(std::cin >> drive)) {
        if (std::cin.eof() || std::cin.bad()) {
          g_bRunning = FALSE;
          break;
        }
        std::cin.clear();
        std::cin.ignore(1000, '\n');
        continue;
      }
      PrintVolumeStatus(drive);
    } else if (choice == 5) {
      SetExecutionPolicy(TRUE, FALSE);
    } else if (choice == 6) {
      SetExecutionPolicy(TRUE, TRUE);
    } else if (choice == 7) {
      SetExecutionPolicy(FALSE, FALSE);
    } else if (choice == 8) {
      PrintExecutionPolicy();
    } else if (choice == 9) {
      g_bRunning = FALSE;
      break;
    } else {
      ScopedConsoleLock lock;
      std::cout << "[-] Lua chon khong hop le (1-9).\n";
    }
  }

  g_bRunning = FALSE;
  if (g_hStopEvent != NULL)
    SetEvent(g_hStopEvent);
  if (g_hPort != INVALID_HANDLE_VALUE)
    CancelIoEx(g_hPort, NULL);

  if (hThread != NULL) {
    WaitForSingleObject(hThread, INFINITE);
    CloseHandle(hThread);
  }
  if (g_hStopEvent != NULL) {
    CloseHandle(g_hStopEvent);
    g_hStopEvent = NULL;
  }
  if (g_hPort != INVALID_HANDLE_VALUE) {
    CloseHandle(g_hPort);
    g_hPort = INVALID_HANDLE_VALUE;
  }
  if (g_ConsoleLockInit) {
    DeleteCriticalSection(&g_ConsoleLock);
    g_ConsoleLockInit = FALSE;
  }

  std::cout << "[CLI] Ket thuc chuong trinh.\n";
  return 0;
}
