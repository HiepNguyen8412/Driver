// clang-format off
#include <windows.h>
#include <fltUser.h>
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
BOOL g_bRunning = TRUE;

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

//
// Luồng nền liên tục lắng nghe cảnh báo từ Minifilter Driver
//
DWORD WINAPI NotificationListenerThread(LPVOID lpParam) {
  UNREFERENCED_PARAMETER(lpParam);

  DLP_MESSAGE_BUFFER msgBuffer;
  HRESULT hr;

  std::cout << "[CLI] Luong lang nghe canh bao tu Kernel da khoi dong.\n";

  while (g_bRunning) {
    RtlZeroMemory(&msgBuffer, sizeof(DLP_MESSAGE_BUFFER));

    hr = FilterGetMessage(g_hPort, &msgBuffer.Header,
                          sizeof(DLP_MESSAGE_BUFFER), NULL);

    if (hr == S_OK) {
      PDLP_NOTIFICATION_MSG notify = &msgBuffer.Notification;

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
    } else if (hr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED)) {
      break; // Port da dong
    } else {
      Sleep(500);
    }
  }

  return 0;
}

void PrintVolumeStatus(const std::string &driveInput) {
  if (driveInput.empty())
    return;
  WCHAR driveLetter[4] = {(WCHAR)toupper(driveInput[0]), L':', L'\0'};
  WCHAR ntDevName[128] = {0};
  if (QueryDosDeviceW(driveLetter, ntDevName, 128) == 0) {
    std::cout << "[-] Khong tim thay thiet bi cho o dia: " << driveInput
              << "\n";
    return;
  }

  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdQueryVolumeStatus;
  // Tên volume phải vừa hoàn toàn trong ABI 64 WCHAR; không được cắt ngắn rồi
  // truy vấn sai ổ đĩa.
  if (wcslen(ntDevName) >= _countof(cmd.VolumeDeviceName)) {
    std::cerr << "[-] Ten thiet bi volume dai hon gioi han giao thuc.\n";
    return;
  }
  if (wcscpy_s(cmd.VolumeDeviceName, _countof(cmd.VolumeDeviceName),
               ntDevName) != 0) {
    std::cerr << "[-] Khong sao chep duoc ten volume.\n";
    return;
  }

  DLP_COMMAND_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) && reply.Status == 0) {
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
                << std::hex << (ULONG)reply.Status << " (HRESULT: 0x" << hr
                << ")\n\n";
    }
  }
}

void PrintExecutionPolicy() {
  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdQueryExecutionPolicy;

  DLP_EXECUTION_POLICY_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) && reply.Status == 0) {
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
              << ((reply.Enabled && reply.Reserved[2])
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
    std::cout << " So lan chan Script  : " << reply.DeniedScriptCount << "\n";
    std::cout << " Tong so lan chan    : "
              << (reply.DeniedProcessCount + reply.DeniedScriptCount) << "\n";
    std::cout << "============================================================="
                 "====\n\n";
  } else {
    std::cout << "[-] Truy van Feature 2 that bai. HRESULT: 0x" << std::hex
              << hr << " Status: 0x" << (ULONG)reply.Status << "\n\n";
  }
}

void SetExecutionPolicy(BOOL enable, BOOL strictMode) {
  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdSetExecutionPolicy;
  cmd.EnableDlpBlocking = enable ? TRUE : FALSE;
  cmd.BlockFileOpen = strictMode ? TRUE : FALSE;

  DLP_EXECUTION_POLICY_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) && reply.Status == 0) {
    std::cout << "[+] Unified Execution Protection: "
              << (reply.Enabled ? "ON" : "OFF")
              << " | PE Guard: " << (reply.Enabled ? "Active" : "Inactive")
              << " | Script Guard: "
              << ((reply.Enabled && reply.Reserved[2]) ? "Active" : "Inactive")
              << " | Mode: " << (reply.Reserved[0] ? "Strict" : "Permissive")
              << " | Denied PE: " << reply.DeniedProcessCount
              << " | Denied Script: " << reply.DeniedScriptCount << "\n";
    if (strictMode && !reply.Reserved[0]) {
      std::cout << "[!] Luu y: Strict Mode khong duoc kich hoat vi System "
                   "Volume chua xac minh!\n";
    }
  } else {
    std::cout << "[-] Cap nhat Feature 2 that bai. Error: 0x" << std::hex << hr
              << "\n";
  }
}

// F5: giao thuc rieng de giu binary compatibility voi GUI/CLI V3.3.
// Ban prototype nay KHONG persist policy qua reboot.
static bool SendF5Command(DLP_F5_COMMAND &cmd) {
  cmd.Version = DLP_F5_PROTOCOL_VERSION;
  DLP_F5_REPLY reply = {};
  DWORD returned = 0;
  HRESULT hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &returned);
  if (FAILED(hr) || returned != sizeof(reply) || reply.Status != 0) {
    std::cerr << "[-] Feature 5 command failed: HRESULT=0x" << std::hex
              << static_cast<unsigned long>(hr) << " NTSTATUS=0x"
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
  if (cmd.Command == DlpCmdF5InspectVolume) {
    std::cout << "Volume origin=" << reply.Origin
              << " identity-state=" << reply.IdentityState
              << " approved=" << (reply.Approved ? "YES" : "NO") << "\n";
    if (reply.IdentityState == 2) {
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
  if (argc >= 3 && _stricmp(argv[2], "status") == 0) {
    cmd.Command = DlpCmdF5Query;
  } else if (argc >= 4 && _stricmp(argv[2], "inspect") == 0) {
    WCHAR driveName[3] = {static_cast<WCHAR>(toupper(argv[3][0])), L':', 0};
    WCHAR target[128] = {};
    if (argv[3][0] == '\0' || QueryDosDeviceW(driveName, target, 128) == 0 ||
        wcslen(target) >= _countof(cmd.VolumeDeviceName)) {
      std::cerr << "[-] Invalid drive or unresolved volume.\n";
      return false;
    }
    wcscpy_s(cmd.VolumeDeviceName, _countof(cmd.VolumeDeviceName), target);
    cmd.Command = DlpCmdF5InspectVolume;
  } else if (argc >= 4 &&
             (_stricmp(argv[2], "approve") == 0 ||
              _stricmp(argv[2], "revoke") == 0)) {
    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                            argv[3], -1, NULL, 0);
    if (required <= 0 || required > DLP_F5_ID_CHARS ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, argv[3], -1,
                            cmd.Identity, DLP_F5_ID_CHARS) == 0) {
      std::cerr << "[-] Identity too long or not valid UTF-8.\n";
      return false;
    }
    cmd.Command = (_stricmp(argv[2], "approve") == 0)
                      ? DlpCmdF5Approve : DlpCmdF5Revoke;
  } else if (argc >= 4 && _stricmp(argv[2], "mode") == 0) {
    cmd.Command = DlpCmdF5SetMode;
    if (_stricmp(argv[3], "disabled") == 0) cmd.Mode = DlpF5Disabled;
    else if (_stricmp(argv[3], "audit") == 0) cmd.Mode = DlpF5Audit;
    else if (_stricmp(argv[3], "enforce") == 0 && argc >= 5 &&
             _stricmp(argv[4], "--vm") == 0) cmd.Mode = DlpF5Enforce;
    else {
      std::cerr << "[-] Only use 'enforce --vm' inside an isolated VM.\n";
      return false;
    }
  } else {
    std::cout << "Usage: DlpCli.exe f5 [status | inspect E: | "
                 "approve <PnP-ID> | revoke <PnP-ID> | "
                 "mode disabled|audit|enforce --vm]\n";
    return false;
  }
  return SendF5Command(cmd);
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
    std::cerr << "[-] Khong the ket noi toi Driver! Error code: 0x" << std::hex
              << hr << "\n";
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
      std::string targetDrive = (argc >= 3) ? argv[2] : "E:";
      PrintVolumeStatus(targetDrive);
      CloseHandle(g_hPort);
      return 0;
    } else if (_stricmp(argv[1], "exec") == 0) {
      if (argc >= 3 && _stricmp(argv[2], "status") == 0) {
        PrintExecutionPolicy();
      } else if (argc >= 3 && _stricmp(argv[2], "on") == 0) {
        BOOL strict = (argc >= 4 && _stricmp(argv[3], "strict") == 0);
        SetExecutionPolicy(TRUE, strict);
      } else if (argc >= 3 && _stricmp(argv[2], "off") == 0) {
        SetExecutionPolicy(FALSE, FALSE);
      } else {
        std::cout << "Su dung: DlpCli.exe exec [status | on [strict] | off]\n";
      }
      CloseHandle(g_hPort);
      return 0;
    } else if (_stricmp(argv[1], "set") == 0 ||
               _stricmp(argv[1], "mode") == 0 ||
               _stricmp(argv[1], "lockdown") == 0 ||
               _stricmp(argv[1], "readonly") == 0 ||
               _stricmp(argv[1], "on") == 0 || _stricmp(argv[1], "off") == 0) {
      int mode = 1;
      if (_stricmp(argv[1], "lockdown") == 0) {
        std::cout << "[i] Total Lockdown da duoc loai bo; he thong tu dong "
                     "chuyen sang Che do Chong ghi USB (Read-Only).\n";
        mode = 1;
      } else if (_stricmp(argv[1], "readonly") == 0 ||
                 _stricmp(argv[1], "on") == 0) {
        mode = 1;
      } else if (_stricmp(argv[1], "off") == 0) {
        mode = 2;
      } else if (argc >= 3) {
        mode = atoi(argv[2]);
      }

      DLP_COMMAND_MSG cmd = {};
      cmd.Command = DlpCmdSetPolicy;
      if (mode == 1) {
        cmd.EnableDlpBlocking = TRUE;
        cmd.BlockFileOpen = FALSE;
      } else {
        cmd.EnableDlpBlocking = FALSE;
        cmd.BlockFileOpen = FALSE;
      }

      DLP_COMMAND_REPLY reply = {0};
      DWORD bytesReturned = 0;
      hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply, sizeof(reply),
                             &bytesReturned);
      if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) &&
          reply.Status == 0) {
        if (mode == 1) {
          std::cout << "[+] Da BAT bao ve: CHE DO CHONG GHI USB (Read-Only - "
                       "Cho doc, chan sua/luu/xoa/file tam)!\n";
        } else {
          std::cout << "[+] Da TAT bao ve DLP!\n";
        }
      } else {
        std::cout << "[-] Gui chinh sach that bai. Error: 0x" << std::hex << hr
                  << "\n";
      }
      CloseHandle(g_hPort);
      return 0;
    }
  }

  HANDLE hThread =
      CreateThread(NULL, 0, NotificationListenerThread, NULL, 0, NULL);

  int choice = 0;
  while (g_bRunning) {
    std::cout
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
    if (!(std::cin >> choice)) {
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
      if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) &&
          reply.Status == 0) {
        std::cout << "[+] Da BAT bao ve: CHE DO CHONG GHI USB (Read-Only)!\n";
      } else {
        std::cout << "[-] Gui chinh sach that bai. Error: 0x" << std::hex << hr
                  << "\n";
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
      if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) &&
          reply.Status == 0) {
        std::cout << "[+] Da TAT bao ve DLP!\n";
      } else {
        std::cout << "[-] Gui chinh sach that bai. Error: 0x" << std::hex << hr
                  << "\n";
      }
    } else if (choice == 3) {
      std::string drive;
      std::cout << "Nhap chu cai o dia USB (vi du E:): ";
      std::cin >> drive;
      if (drive.length() >= 1) {
        WCHAR ntDevName[128] = {0};
        WCHAR driveLetter[4] = {(WCHAR)toupper(drive[0]), L':', L'\0'};
        if (QueryDosDeviceW(driveLetter, ntDevName, 128) > 0) {
          DLP_COMMAND_MSG cmd = {};
          cmd.Command = DlpCmdRegisterUsbVolume;
          // Kiểm tra chiều dài trước khi gửi tên volume xuống Kernel.
          if (wcslen(ntDevName) >= _countof(cmd.VolumeDeviceName) ||
              wcscpy_s(cmd.VolumeDeviceName, _countof(cmd.VolumeDeviceName),
                       ntDevName) != 0) {
            std::cout << "[-] Ten volume qua dai hoac khong hop le.\n";
            continue;
          }

          DLP_COMMAND_REPLY reply = {0};
          DWORD bytesReturned = 0;

          hr = FilterSendMessage(g_hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
          if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) &&
              reply.Status == 0) {
            std::wcout << L"[+] Da dang ky thanh cong volume: " << ntDevName
                       << L"\n";
          } else {
            std::cout << "[-] Dang ky that bai. Error: 0x" << std::hex << hr
                      << "\n";
          }
        } else {
          std::cout << "[-] Khong tim thay thiet bi cho o dia da nhap.\n";
        }
      }
    } else if (choice == 4) {
      std::string drive;
      std::cout << "Nhap chu cai o dia can kiem tra trang thai (vi du E:): ";
      std::cin >> drive;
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
    }
  }

  if (g_hPort != INVALID_HANDLE_VALUE) {
    CloseHandle(g_hPort);
  }

  if (hThread != NULL) {
    WaitForSingleObject(hThread, 1000);
    CloseHandle(hThread);
  }

  std::cout << "[CLI] Ket thuc chuong trinh.\n";
  return 0;
}
