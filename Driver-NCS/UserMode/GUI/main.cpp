// clang-format off
#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <fltUser.h>
#include <commctrl.h>
#include <gdiplus.h>
#include <shellapi.h>
#include <dbt.h>
#include <winioctl.h>
#include <stdio.h>
#include <time.h>
#include <strsafe.h>
#include "DlpCommon.h"
// clang-format on

#pragma comment(lib, "fltlib.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "shell32.lib")

using namespace Gdiplus;

// Fluent-inspired UI palette: soft canvas, white surfaces, clear text contrast,
// and restrained semantic colors for status and actions.
namespace Palette {
const Color Canvas(255, 244, 247, 251);
const Color Surface(255, 255, 255, 255);
const Color SurfaceSubtle(255, 248, 250, 252);
const Color Border(255, 220, 227, 236);
const Color Text(255, 23, 43, 77);
const Color TextSecondary(255, 71, 84, 103);
const Color TextMuted(255, 102, 112, 133);
const Color Primary(255, 37, 95, 203);
const Color PrimarySoft(255, 234, 241, 255);
const Color Success(255, 22, 128, 93);
const Color SuccessSoft(255, 232, 246, 239);
const Color Warning(255, 181, 71, 8);
const Color WarningSoft(255, 255, 244, 229);
const Color Danger(255, 180, 35, 24);
const Color DangerSoft(255, 254, 236, 235);
const Color DangerText(255, 145, 32, 32);
const Color White(255, 255, 255, 255);
const Color Sidebar(255, 24, 36, 58);
const Color SidebarHover(255, 39, 55, 81);
const Color SidebarText(255, 229, 235, 243);
const Color SidebarMuted(255, 178, 190, 207);

const Color PermReadOnlyBg(255, 238, 242, 255);
const Color PermReadOnlyBorder(255, 99, 102, 241);
const Color PermReadOnlyText(255, 67, 56, 202);

const Color PermReadWriteBg(255, 236, 253, 245);
const Color PermReadWriteBorder(255, 16, 185, 129);
const Color PermReadWriteText(255, 5, 150, 105);

const Color PermFullBg(255, 254, 243, 199);
const Color PermFullBorder(255, 245, 158, 11);
const Color PermFullText(255, 180, 83, 9);
} // namespace Palette

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

#define WM_TRAYICON (WM_USER + 101)
#define IDM_TRAY_OPEN 2001
#define IDM_TRAY_EXIT 2002
#define IDM_TRAY_MINIMIZE 2003

#define IDC_COMBO_USB 3002
#define IDC_VIEWER_UP 4101
#define IDC_VIEWER_LIST 4102
#define IDC_VIEWER_TEXT 4103
#define IDC_VIEWER_STATUS 4104
#define IDC_VIEWER_USB 4105
#define MAX_VIEWER_ENTRIES 2048
#define MAX_USB_DEVICES 26
#define MAX_HISTORY_EVENTS 64
#define IDT_DLP_F5_POLL 5205

//
// Cấu trúc gói tin nhận từ Minifilter Driver
//
typedef struct _DLP_MESSAGE_BUFFER {
  FILTER_MESSAGE_HEADER Header;
  DLP_NOTIFICATION_MSG Notification;
} DLP_MESSAGE_BUFFER, *PDLP_MESSAGE_BUFFER;

//
// Thông tin thiết bị USB đang kết nối
//
struct UsbDeviceInfo {
  WCHAR DriveLetter;      // 'E'
  WCHAR VolumePath[8];    // "E:\\"
  WCHAR DisplayName[128]; // "USB Drive (E:) - 14.8 GB"
  WCHAR VolumeLabel[64];  // "KINGSTON"
  WCHAR FileSystem[32];   // "FAT32"
  ULONGLONG TotalBytes;
  ULONGLONG FreeBytes;
  BOOL IsBlocked;         // Trạng thái chặn riêng của USB này
  RECT ToggleRect;        // Vị trí nút gạt trên giao diện
  RECT OpenBtnRect;       // Vị trí nút "Mở ổ đĩa"
  RECT F5ApprovalBtnRect; // Feature 5: phê duyệt / thu hồi USB
  RECT CardRect;          // Vị trí toàn bộ thẻ USB
  BOOL F5Approved;
  ULONG F5Permission;     // DLP_F5_PERM (0=ReadOnly, 1=ReadWrite, 2=Full)
  BOOL F5InspectOk;
  ULONG F5Origin;
  ULONG F5IdentityState;
  WCHAR F5Identity[DLP_F5_ID_CHARS];
};

//
// Lưu thông tin sự kiện trong nhật ký
//
struct BlockEvent {
  WCHAR TimeStr[16];
  WCHAR DateStr[16];
  WCHAR FileName[128];
  WCHAR FullPath[260];
  ULONG ProcessId;
  WCHAR ProcessName[128];
  WCHAR ActionStr[64];
  WCHAR ResultStr[64];
  BOOL IsViolation;
};

//
// Trạng thái ứng dụng
//
struct AppState {
  HWND hWnd;
  HANDLE hPort;
  HANDLE hThread;
  volatile BOOL bRunning;
  volatile BOOL bConnected;

  // Chế độ bảo vệ tổng thể (Feature 1 - Độc lập với Feature 2)
  BOOL MasterDlpEnabled;
  BOOL F1PolicyKnown; // Chi hien Bat/Tat khi da doc/gioi hanh tu Kernel.
  BOOL BlockFileOpen; // Luôn FALSE (Read-Only)

  // Feature 2: Unified Execution Protection (Độc lập với Feature 1)
  BOOL ExecBlockEnabled;
  BOOL F2PolicyKnown;
  BOOL ExecStrictMode;
  BOOL ScriptGuardActive; // V3.3: Script Host Guard active
  LONG
      ExecDeniedProcessCount; // Số lần Kernel từ chối tạo tiến trình PE từ USB.
  LONG ExecDeniedScriptCount; // V3.3: Số lượt chặn script (.bat, .ps1,
                              // .vbs...) từ USB.
  RECT ExecToggleRect;

  // Feature 5: policy là sự thật từ Kernel, không tự suy diễn theo GUI.
  BOOL F5Supported;
  ULONG F5Mode;
  ULONG F5ApprovalCount;
  ULONG F5Generation;
  LONG F5AuditDecisions;
  LONG F5DeniedDecisions;
  int F5ScanPollsRemaining;
  UCHAR F5ProbeAttempts[26]; // A-Z: bounded retries after a delayed mount
  ULONGLONG F5ProbeLastTick[26];
  BOOL F5DiscoveryTimedOut;
  RECT F5ToggleRect;
  RECT F5ManageNavRect;    // Nut mo trang quan ly whitelist tu Tong quan.
  WCHAR F5ActionNote[192]; // Thong bao thao tac F5, khong hien chi tiet PnP.
  int F5ListPage; // Moi trang toi da 4 USB, ho tro tat ca USB dang cam.
  RECT F5PagePrevRect;
  RECT F5PageNextRect;

  // Danh sách các thiết bị USB đang cắm vào máy
  UsbDeviceInfo UsbList[MAX_USB_DEVICES];
  int UsbCount;
  int SelectedUsbIndex;

  // Tabs: 0=Tong quan, 1=USB Whitelist, 2=Pham vi, 3=Nhat ky.
  int CurrentTab;

  // Thống kê
  ULONG BlockedCount;

  // Lịch sử sự kiện
  BlockEvent EventHistory[MAX_HISTORY_EVENTS];
  int EventCount;

  // Sự kiện vi phạm mới nhất
  BOOL HasBlockedEvent;
  BlockEvent LastEvent;

  // File nhật ký kiểm toán (Audit Log)
  WCHAR LogFilePath[MAX_PATH];

  // Vùng bấm các phần tử điều hướng
  RECT TabRects[4];
  RECT MasterToggleRect;
  RECT BtnReconnect;
  RECT BtnRefresh;

  // Vùng bấm Tab 3 (Nhật ký)
  RECT BtnOpenLogFile;
  RECT BtnClearLogs;
};

static AppState g_App = {0};
static ULONG_PTR g_GdiplusToken = 0;
static UINT g_wmTaskbarCreated = 0;
static CRITICAL_SECTION g_PortLock;
static BOOL g_PortLockInit = FALSE;
static HANDLE g_hStopEvent = NULL;
static HANDLE g_hReconnectEvent = NULL;

struct ViewerEntry {
  WCHAR Name[MAX_PATH];
  BOOL IsDirectory;
};

struct ViewerState {
  HWND hWnd;
  HWND hPath;
  HWND hUsb;
  HWND hUp;
  HWND hList;
  HWND hText;
  HWND hStatus;
  WCHAR Root[MAX_PATH];
  WCHAR Current[MAX_PATH];
  ViewerEntry Entries[MAX_VIEWER_ENTRIES];
  UINT EntryCount;
};

static ViewerState g_Viewer = {0};
static const WCHAR USB_VIEWER_CLASS[] = L"DlpUsbReadOnlyViewerClass";
static BOOL g_ClientViewerMode = FALSE;

#define WM_DLP_NOTIFY_EVENT (WM_USER + 102)
#define WM_DLP_CONNECTION_CHANGED (WM_USER + 103)

// Khai báo hàm
void ConvertNtPathToDosPath(const WCHAR *ntPath, WCHAR *dosPath, size_t maxLen);
void ProcessDlpNotification(HWND hWnd, const DLP_NOTIFICATION_MSG *notify);
void AddEventToHistory(const WCHAR *procName, ULONG pid, const WCHAR *filePath,
                       const WCHAR *actionStr, const WCHAR *resultStr,
                       BOOL isViolation);
void AppendLogToFile(const WCHAR *dateStr, const WCHAR *timeStr,
                     const WCHAR *processName, ULONG pid, const WCHAR *filePath,
                     const WCHAR *statusStr, const WCHAR *actionStr);
BOOL SendDlpPolicyToDriver(BOOL bEnable, BOOL bBlockFileOpen);
BOOL QueryDlpPolicyFromDriver();
BOOL SendExecutionPolicyToDriver(BOOL bEnable, BOOL bStrictMode);
BOOL QueryExecutionPolicyFromDriver();
BOOL QueryF5PolicyFromDriver();
BOOL SendF5ModeToDriver(ULONG mode);
void RefreshF5UsbStates();
void BeginF5AutoDiscovery(HWND hWnd);
BOOL RegisterUsbVolumeToDriver(WCHAR driveLetter);
void RefreshUsbDevices();
LRESULT CALLBACK UsbViewerWndProc(HWND hWnd, UINT msg, WPARAM wParam,
                                  LPARAM lParam);

static BOOL IsSupportedViewerTextFile(const WCHAR *path) {
  const WCHAR *dot = wcsrchr(path, L'.');
  const WCHAR *slash = wcsrchr(path, L'\\');
  if (dot == NULL || (slash != NULL && dot < slash))
    return FALSE;
  static const WCHAR *extensions[] = {
      L".txt",  L".log", L".ini", L".csv", L".tsv",  L".json", L".xml", L".md",
      L".yaml", L".yml", L".c",   L".cpp", L".h",    L".hpp",  L".bat", L".cmd",
      L".ps1",  L".py",  L".js",  L".css", L".html", L".htm"};
  for (UINT i = 0; i < ARRAYSIZE(extensions); ++i) {
    if (_wcsicmp(dot, extensions[i]) == 0)
      return TRUE;
  }
  return FALSE;
}

static BOOL IsReadOnlyClientAccount(void) {
  DWORD sidBytes = 0;
  DWORD domainChars = 0;
  SID_NAME_USE sidType;
  LookupAccountNameW(NULL, L"DlpReadOnlyClients", NULL, &sidBytes, NULL,
                     &domainChars, &sidType);
  if (sidBytes == 0)
    return FALSE;
  PSID groupSid = (PSID)HeapAlloc(GetProcessHeap(), 0, sidBytes);
  WCHAR *domain = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                     ((SIZE_T)domainChars + 2) * sizeof(WCHAR));
  if (groupSid == NULL || domain == NULL) {
    if (groupSid)
      HeapFree(GetProcessHeap(), 0, groupSid);
    if (domain)
      HeapFree(GetProcessHeap(), 0, domain);
    return FALSE;
  }
  BOOL isMember = FALSE;
  if (LookupAccountNameW(NULL, L"DlpReadOnlyClients", groupSid, &sidBytes,
                         domain, &domainChars, &sidType)) {
    CheckTokenMembership(NULL, groupSid, &isMember);
  }
  HeapFree(GetProcessHeap(), 0, groupSid);
  HeapFree(GetProcessHeap(), 0, domain);
  return isMember;
}

static void SetViewerStatus(const WCHAR *text) {
  if (g_Viewer.hStatus != NULL)
    SetWindowTextW(g_Viewer.hStatus, text);
}

static BOOL BuildViewerPath(WCHAR *outPath, size_t cchOut, const WCHAR *leaf) {
  HRESULT hr = StringCchCopyW(outPath, cchOut, g_Viewer.Current);
  if (FAILED(hr))
    return FALSE;
  size_t len = wcslen(outPath);
  if (len == 0 || (outPath[len - 1] != L'\\' && outPath[len - 1] != L'/')) {
    hr = StringCchCatW(outPath, cchOut, L"\\");
    if (FAILED(hr))
      return FALSE;
  }
  return SUCCEEDED(StringCchCatW(outPath, cchOut, leaf));
}

static void PopulateViewerDirectory(void) {
  if (g_Viewer.hList == NULL)
    return;
  SendMessageW(g_Viewer.hList, LB_RESETCONTENT, 0, 0);
  g_Viewer.EntryCount = 0;
  if (g_Viewer.Current[0] == L'\0') {
    SetWindowTextW(g_Viewer.hPath, L"Chưa có USB");
    SetWindowTextW(g_Viewer.hText,
                   L"Cắm USB để duyệt thư mục và xem tệp văn bản được hỗ trợ.");
    SetViewerStatus(L"Chưa phát hiện USB.");
    EnableWindow(g_Viewer.hUp, FALSE);
    return;
  }
  SetWindowTextW(g_Viewer.hPath, g_Viewer.Current);
  SetWindowTextW(g_Viewer.hText, L"Chọn tệp văn bản được hỗ trợ để xem. Nội "
                                 L"dung tại đây không thể chỉnh sửa hoặc lưu.");

  WCHAR pattern[MAX_PATH];
  if (!BuildViewerPath(pattern, ARRAYSIZE(pattern), L"*")) {
    SetViewerStatus(L"Đường dẫn thư mục không hợp lệ.");
    return;
  }

  WIN32_FIND_DATAW findData;
  HANDLE findHandle = FindFirstFileW(pattern, &findData);
  if (findHandle == INVALID_HANDLE_VALUE) {
    WCHAR status[160];
    StringCchPrintfW(status, ARRAYSIZE(status),
                     L"Không đọc được thư mục (mã lỗi %lu).", GetLastError());
    SetViewerStatus(status);
    return;
  }

  while (g_Viewer.EntryCount < MAX_VIEWER_ENTRIES) {
    if (wcscmp(findData.cFileName, L".") != 0 &&
        wcscmp(findData.cFileName, L"..") != 0) {
      UINT index = g_Viewer.EntryCount;
      ViewerEntry *entry = &g_Viewer.Entries[index];
      StringCchCopyW(entry->Name, ARRAYSIZE(entry->Name), findData.cFileName);
      entry->IsDirectory =
          (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      WCHAR displayName[MAX_PATH + 24];
      StringCchPrintfW(displayName, ARRAYSIZE(displayName), L"%s %s",
                       entry->IsDirectory ? L"[Thư mục]" : L"[Tệp]",
                       entry->Name);
      LRESULT added =
          SendMessageW(g_Viewer.hList, LB_ADDSTRING, 0, (LPARAM)displayName);
      if (added != LB_ERR && added != LB_ERRSPACE)
        g_Viewer.EntryCount++;
    }
    if (!FindNextFileW(findHandle, &findData))
      break;
  }
  FindClose(findHandle);

  WCHAR status[160];
  StringCchPrintfW(status, ARRAYSIZE(status),
                   L"%u mục · Chỉ hỗ trợ xem văn bản trong ứng dụng.",
                   g_Viewer.EntryCount);
  SetViewerStatus(status);
  EnableWindow(g_Viewer.hUp, _wcsicmp(g_Viewer.Current, g_Viewer.Root) != 0);
}

static BOOL SyncViewerUsbChoices(void) {
  if (g_Viewer.hUsb == NULL)
    return FALSE;
  WCHAR previousDrive = g_Viewer.Root[0];
  RefreshUsbDevices();
  SendMessageW(g_Viewer.hUsb, CB_RESETCONTENT, 0, 0);
  int selected = CB_ERR;
  for (int i = 0; i < g_App.UsbCount; ++i) {
    WCHAR item[160];
    StringCchPrintfW(item, ARRAYSIZE(item), L"%c:  %s",
                     g_App.UsbList[i].DriveLetter,
                     g_App.UsbList[i].VolumeLabel);
    LRESULT added = SendMessageW(g_Viewer.hUsb, CB_ADDSTRING, 0, (LPARAM)item);
    if (added != CB_ERR && added != CB_ERRSPACE) {
      SendMessageW(g_Viewer.hUsb, CB_SETITEMDATA, added, (LPARAM)i);
      if (g_App.UsbList[i].DriveLetter == previousDrive)
        selected = (int)added;
    }
  }
  if (g_App.UsbCount == 0) {
    SendMessageW(g_Viewer.hUsb, CB_ADDSTRING, 0, (LPARAM)L"Chưa có USB");
    SendMessageW(g_Viewer.hUsb, CB_SETCURSEL, 0, 0);
    BOOL hadRoot = (g_Viewer.Root[0] != L'\0');
    g_Viewer.Root[0] = g_Viewer.Current[0] = L'\0';
    PopulateViewerDirectory();
    SetViewerStatus(L"Cắm USB để bắt đầu xem file.");
    return hadRoot;
  }
  if (selected == CB_ERR)
    selected = 0;
  SendMessageW(g_Viewer.hUsb, CB_SETCURSEL, selected, 0);
  int index = (int)SendMessageW(g_Viewer.hUsb, CB_GETITEMDATA, selected, 0);
  if (index >= 0 && index < g_App.UsbCount &&
      (previousDrive != g_App.UsbList[index].DriveLetter ||
       g_Viewer.Current[0] == L'\0')) {
    StringCchCopyW(g_Viewer.Root, ARRAYSIZE(g_Viewer.Root),
                   g_App.UsbList[index].VolumePath);
    StringCchCopyW(g_Viewer.Current, ARRAYSIZE(g_Viewer.Current),
                   g_Viewer.Root);
    PopulateViewerDirectory();
    return TRUE;
  }
  return FALSE;
}

static void ShowViewerFile(UINT index) {
  if (index >= g_Viewer.EntryCount)
    return;
  ViewerEntry *entry = &g_Viewer.Entries[index];
  if (entry->IsDirectory) {
    SetViewerStatus(L"Thư mục được chọn. Nhấp đúp để mở thư mục.");
    return;
  }

  WCHAR filePath[MAX_PATH];
  if (!BuildViewerPath(filePath, ARRAYSIZE(filePath), entry->Name)) {
    SetViewerStatus(L"Đường dẫn tệp quá dài.");
    return;
  }
  if (!IsSupportedViewerTextFile(filePath)) {
    SetWindowTextW(g_Viewer.hText, L"");
    SetViewerStatus(L"Định dạng này chưa có trình xem an toàn; DLP không mở "
                    L"bằng ứng dụng ngoài.");
    return;
  }

  HANDLE file =
      CreateFileW(filePath, GENERIC_READ,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                  OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    WCHAR status[160];
    StringCchPrintfW(status, ARRAYSIZE(status),
                     L"Không đọc được tệp (mã lỗi %lu).", GetLastError());
    SetViewerStatus(status);
    return;
  }

  LARGE_INTEGER size;
  if (!GetFileSizeEx(file, &size) || size.QuadPart > 4 * 1024 * 1024) {
    CloseHandle(file);
    SetWindowTextW(g_Viewer.hText, L"");
    SetViewerStatus(
        L"Tệp lớn hơn giới hạn xem 4 MB hoặc không đọc được kích thước.");
    return;
  }

  DWORD byteCount = (DWORD)size.QuadPart;
  BYTE *bytes = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                  (SIZE_T)byteCount + 2);
  if (bytes == NULL) {
    CloseHandle(file);
    SetViewerStatus(L"Không đủ bộ nhớ để xem tệp.");
    return;
  }

  DWORD totalRead = 0;
  BOOL readOk = TRUE;
  while (totalRead < byteCount) {
    DWORD got = 0;
    if (!ReadFile(file, bytes + totalRead, byteCount - totalRead, &got, NULL) ||
        got == 0) {
      readOk = FALSE;
      break;
    }
    totalRead += got;
  }
  CloseHandle(file);

  if (!readOk) {
    HeapFree(GetProcessHeap(), 0, bytes);
    SetViewerStatus(L"Không đọc hết được nội dung tệp.");
    return;
  }

  UINT offset = 0;
  UINT codePage = CP_UTF8;
  DWORD flags = MB_ERR_INVALID_CHARS;
  if (byteCount >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) {
    offset = 2;
    UINT chars = (byteCount - offset) / sizeof(WCHAR);
    WCHAR *wide = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                     ((SIZE_T)chars + 1) * sizeof(WCHAR));
    if (wide != NULL) {
      CopyMemory(wide, bytes + offset, chars * sizeof(WCHAR));
      wide[chars] = L'\0';
      SetWindowTextW(g_Viewer.hText, wide);
      HeapFree(GetProcessHeap(), 0, wide);
      WCHAR status[160];
      StringCchPrintfW(status, ARRAYSIZE(status), L"Đang xem chỉ đọc: %s",
                       entry->Name);
      SetViewerStatus(status);
    } else {
      SetViewerStatus(L"Không đủ bộ nhớ để giải mã tệp.");
    }
    HeapFree(GetProcessHeap(), 0, bytes);
    return;
  }
  if (byteCount >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB &&
      bytes[2] == 0xBF)
    offset = 3;
  for (DWORD i = offset; i < byteCount; ++i) {
    if (bytes[i] == 0) {
      HeapFree(GetProcessHeap(), 0, bytes);
      SetWindowTextW(g_Viewer.hText, L"");
      SetViewerStatus(
          L"Tệp có dữ liệu nhị phân; không mở trong trình xem văn bản.");
      return;
    }
  }
  int wideCount =
      (byteCount > offset)
          ? MultiByteToWideChar(codePage, flags, (LPCCH)(bytes + offset),
                                byteCount - offset, NULL, 0)
          : 0;
  if (wideCount == 0 && byteCount > offset) {
    codePage = CP_ACP;
    flags = 0;
    wideCount = MultiByteToWideChar(codePage, flags, (LPCCH)(bytes + offset),
                                    byteCount - offset, NULL, 0);
  }
  WCHAR *wide = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                   ((SIZE_T)wideCount + 1) * sizeof(WCHAR));
  if (wide == NULL ||
      (wideCount > 0 &&
       MultiByteToWideChar(codePage, flags, (LPCCH)(bytes + offset),
                           byteCount - offset, wide, wideCount) == 0)) {
    if (wide != NULL)
      HeapFree(GetProcessHeap(), 0, wide);
    HeapFree(GetProcessHeap(), 0, bytes);
    SetViewerStatus(L"Không giải mã được tệp văn bản.");
    return;
  }
  SetWindowTextW(g_Viewer.hText, wide);
  WCHAR status[160];
  StringCchPrintfW(status, ARRAYSIZE(status), L"Đang xem chỉ đọc: %s",
                   entry->Name);
  SetViewerStatus(status);
  HeapFree(GetProcessHeap(), 0, wide);
  HeapFree(GetProcessHeap(), 0, bytes);
}

static LRESULT CALLBACK ViewerTextSubclassProc(HWND hWnd, UINT msg,
                                               WPARAM wParam, LPARAM lParam,
                                               UINT_PTR subclassId,
                                               DWORD_PTR refData) {
  UNREFERENCED_PARAMETER(subclassId);
  UNREFERENCED_PARAMETER(refData);
  if (msg == WM_COPY || msg == WM_CUT || msg == WM_PASTE || msg == WM_CLEAR ||
      msg == WM_CONTEXTMENU)
    return 0;
  if (msg == WM_KEYDOWN &&
      ((GetKeyState(VK_CONTROL) < 0 &&
        (wParam == 'C' || wParam == 'X' || wParam == 'V')) ||
       (GetKeyState(VK_CONTROL) < 0 && wParam == VK_INSERT) ||
       (GetKeyState(VK_SHIFT) < 0 && wParam == VK_INSERT)))
    return 0;
  return DefSubclassProc(hWnd, msg, wParam, lParam);
}

LRESULT CALLBACK UsbViewerWndProc(HWND hWnd, UINT msg, WPARAM wParam,
                                  LPARAM lParam) {
  switch (msg) {
  case WM_CREATE: {
    HINSTANCE instance = (HINSTANCE)GetWindowLongPtrW(hWnd, GWLP_HINSTANCE);
    g_Viewer.hWnd = hWnd;
    if (g_ClientViewerMode)
      g_App.hWnd = hWnd;
    g_Viewer.hUsb = CreateWindowExW(
        0, WC_COMBOBOXW, L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | CBS_DROPDOWNLIST | CBS_HASSTRINGS |
            WS_TABSTOP,
        12, 10, 180, 240, hWnd, (HMENU)IDC_VIEWER_USB, instance, NULL);
    g_Viewer.hPath = CreateWindowExW(
        0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_PATHELLIPSIS, 204, 12,
        500, 24, hWnd, NULL, instance, NULL);
    g_Viewer.hUp = CreateWindowExW(
        0, L"BUTTON", L"Lên một cấp", WS_CHILD | WS_VISIBLE | WS_TABSTOP, 720,
        10, 100, 28, hWnd, (HMENU)IDC_VIEWER_UP, instance, NULL);
    g_Viewer.hList = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"LISTBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT |
            WS_TABSTOP,
        12, 48, 320, 500, hWnd, (HMENU)IDC_VIEWER_LIST, instance, NULL);
    g_Viewer.hText = CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL |
            ES_READONLY | ES_NOHIDESEL,
        344, 48, 476, 500, hWnd, (HMENU)IDC_VIEWER_TEXT, instance, NULL);
    g_Viewer.hStatus = CreateWindowExW(
        0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_PATHELLIPSIS, 12, 556,
        808, 24, hWnd, (HMENU)IDC_VIEWER_STATUS, instance, NULL);
    HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    SendMessageW(g_Viewer.hUsb, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(g_Viewer.hPath, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(g_Viewer.hUp, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(g_Viewer.hList, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(g_Viewer.hText, WM_SETFONT, (WPARAM)font, TRUE);
    SendMessageW(g_Viewer.hText, EM_SETLIMITTEXT, 0, 0);
    SendMessageW(g_Viewer.hStatus, WM_SETFONT, (WPARAM)font, TRUE);
    SetWindowSubclass(g_Viewer.hText, ViewerTextSubclassProc, 1, 0);
    if (!SyncViewerUsbChoices() && g_Viewer.Current[0] != L'\0') {
      PopulateViewerDirectory();
    }
    return 0;
  }
  case WM_SIZE: {
    int width = LOWORD(lParam), height = HIWORD(lParam);
    int contentHeight = max(120, height - 84);
    int listWidth = max(220, min(360, width / 3));
    MoveWindow(g_Viewer.hUsb, 12, 10, 180, 260, TRUE);
    MoveWindow(g_Viewer.hPath, 204, 12, max(100, width - 344), 24, TRUE);
    MoveWindow(g_Viewer.hUp, max(12, width - 112), 10, 100, 28, TRUE);
    MoveWindow(g_Viewer.hList, 12, 48, listWidth, contentHeight, TRUE);
    MoveWindow(g_Viewer.hText, listWidth + 24, 48,
               max(120, width - listWidth - 36), contentHeight, TRUE);
    MoveWindow(g_Viewer.hStatus, 12, height - 28, max(100, width - 24), 20,
               TRUE);
    return 0;
  }
  case WM_DEVICECHANGE:
    if (!SyncViewerUsbChoices() && g_Viewer.Current[0] != L'\0' &&
        GetFileAttributesW(g_Viewer.Current) == INVALID_FILE_ATTRIBUTES) {
      StringCchCopyW(g_Viewer.Current, ARRAYSIZE(g_Viewer.Current),
                     g_Viewer.Root);
      PopulateViewerDirectory();
    }
    return TRUE;
  case WM_COMMAND:
    if (LOWORD(wParam) == IDC_VIEWER_USB && HIWORD(wParam) == CBN_SELCHANGE) {
      LRESULT selected = SendMessageW(g_Viewer.hUsb, CB_GETCURSEL, 0, 0);
      if (selected != CB_ERR) {
        LRESULT index =
            SendMessageW(g_Viewer.hUsb, CB_GETITEMDATA, selected, 0);
        if (index >= 0 && index < g_App.UsbCount) {
          StringCchCopyW(g_Viewer.Root, ARRAYSIZE(g_Viewer.Root),
                         g_App.UsbList[index].VolumePath);
          StringCchCopyW(g_Viewer.Current, ARRAYSIZE(g_Viewer.Current),
                         g_Viewer.Root);
          PopulateViewerDirectory();
        }
      }
      return 0;
    }
    if (LOWORD(wParam) == IDC_VIEWER_UP &&
        _wcsicmp(g_Viewer.Current, g_Viewer.Root) != 0) {
      size_t length = wcslen(g_Viewer.Current);
      if (length > 3 && g_Viewer.Current[length - 1] == L'\\')
        g_Viewer.Current[length - 1] = L'\0';
      WCHAR *slash = wcsrchr(g_Viewer.Current, L'\\');
      if (slash != NULL) {
        if (slash == g_Viewer.Current + 2)
          g_Viewer.Current[3] = L'\0';
        else
          *slash = L'\0';
      }
      PopulateViewerDirectory();
      return 0;
    }
    if (LOWORD(wParam) == IDC_VIEWER_LIST) {
      LRESULT selected = SendMessageW(g_Viewer.hList, LB_GETCURSEL, 0, 0);
      if (selected != LB_ERR && (UINT)selected < g_Viewer.EntryCount) {
        if (HIWORD(wParam) == LBN_SELCHANGE)
          ShowViewerFile((UINT)selected);
        if (HIWORD(wParam) == LBN_DBLCLK) {
          ViewerEntry *entry = &g_Viewer.Entries[selected];
          if (entry->IsDirectory) {
            WCHAR child[MAX_PATH];
            if (BuildViewerPath(child, ARRAYSIZE(child), entry->Name)) {
              StringCchCopyW(g_Viewer.Current, ARRAYSIZE(g_Viewer.Current),
                             child);
              PopulateViewerDirectory();
            }
          } else {
            ShowViewerFile((UINT)selected);
          }
        }
      }
      return 0;
    }
    break;
  case WM_CLOSE:
    if (g_ClientViewerMode)
      return 0;
    DestroyWindow(hWnd);
    return 0;
  case WM_DESTROY:
    if (g_Viewer.hText != NULL)
      RemoveWindowSubclass(g_Viewer.hText, ViewerTextSubclassProc, 1);
    ZeroMemory(&g_Viewer, sizeof(g_Viewer));
    if (g_ClientViewerMode)
      PostQuitMessage(0);
    return 0;
  }
  return DefWindowProcW(hWnd, msg, wParam, lParam);
}

//
// Quản lý Khay hệ thống (System Tray Icon)
//
void InitTrayIcon(HWND hWnd) {
  NOTIFYICONDATAW nid = {sizeof(nid)};
  nid.hWnd = hWnd;
  nid.uID = 1;
  nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
  nid.uCallbackMessage = WM_TRAYICON;
  nid.hIcon = LoadIcon(NULL, IDI_SHIELD);
  if (!nid.hIcon) {
    nid.hIcon = LoadIcon(NULL, IDI_APPLICATION);
  }
  StringCchCopyW(nid.szTip, sizeof(nid.szTip) / sizeof(WCHAR),
                 L"USB Data Leak Prevention (Đang bảo vệ Kernel)");
  Shell_NotifyIconW(NIM_ADD, &nid);
}

void RemoveTrayIcon(HWND hWnd) {
  NOTIFYICONDATAW nid = {sizeof(nid)};
  nid.hWnd = hWnd;
  nid.uID = 1;
  Shell_NotifyIconW(NIM_DELETE, &nid);
}

void ShowTrayBalloon(HWND hWnd, const WCHAR *title, const WCHAR *msg) {
  NOTIFYICONDATAW nid = {sizeof(nid)};
  nid.hWnd = hWnd;
  nid.uID = 1;
  nid.uFlags = NIF_INFO;
  StringCchCopyW(nid.szInfoTitle, sizeof(nid.szInfoTitle) / sizeof(WCHAR),
                 title);
  StringCchCopyW(nid.szInfo, sizeof(nid.szInfo) / sizeof(WCHAR), msg);
  nid.dwInfoFlags = NIIF_WARNING;
  Shell_NotifyIconW(NIM_MODIFY, &nid);
}

static BOOL IsPortDisconnectHResult(HRESULT hr) {
  return hr == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) ||
         hr == HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED) ||
         hr == HRESULT_FROM_WIN32(ERROR_BROKEN_PIPE) ||
         hr == HRESULT_FROM_WIN32(ERROR_NO_DATA) ||
         hr == HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) ||
         hr == (HRESULT)0xD0000037L || hr == (HRESULT)0xC0000037L ||
         hr == (HRESULT)0xD0000008L || hr == (HRESULT)0xC0000008L;
}

static void MarkPortDisconnectedLocked(HANDLE expectedPort) {
  if (g_App.hPort == expectedPort && g_App.hPort != INVALID_HANDLE_VALUE) {
    g_App.bConnected = FALSE;
    CancelIoEx(g_App.hPort, NULL);
    if (g_App.hThread == NULL) {
      CloseHandle(g_App.hPort);
      g_App.hPort = INVALID_HANDLE_VALUE;
    }
  } else {
    g_App.bConnected = FALSE;
  }
}

//
// Gửi chính sách DLP xuống Driver qua FilterSendMessage
//
BOOL SendDlpPolicyToDriver(BOOL bEnable, BOOL bBlockFileOpen) {
  UNREFERENCED_PARAMETER(bBlockFileOpen);
  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort == INVALID_HANDLE_VALUE || !g_App.bConnected) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  HANDLE hPort = g_App.hPort;

  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdSetPolicy;
  cmd.EnableDlpBlocking = bEnable ? (BOOLEAN)TRUE : (BOOLEAN)FALSE;
  cmd.BlockFileOpen = FALSE; // Total Lockdown da duoc loai bo; luon giu FALSE
                             // (Che do Chong ghi / Read-Only)

  DLP_COMMAND_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (FAILED(hr) && IsPortDisconnectHResult(hr)) {
    MarkPortDisconnectedLocked(hPort);
  }
  LeaveCriticalSection(&g_PortLock);

  const BOOL accepted =
      SUCCEEDED(hr) && bytesReturned >= sizeof(reply) && reply.Status == 0;
  if (accepted) {
    g_App.F1PolicyKnown = TRUE;
    g_App.MasterDlpEnabled = bEnable ? TRUE : FALSE;
  } else {
    g_App.F1PolicyKnown = FALSE;
  }
  return accepted;
}

// Truy vấn Feature 1 hiện tại. Gửi lệnh đọc, không thay đổi trạng thái bảo vệ
// USB.
BOOL QueryDlpPolicyFromDriver() {
  g_App.F1PolicyKnown = FALSE;
  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort == INVALID_HANDLE_VALUE || !g_App.bConnected) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  HANDLE hPort = g_App.hPort;

  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdQueryGlobalPolicy;
  DLP_COMMAND_REPLY reply = {};
  DWORD bytesReturned = 0;
  HRESULT hr = FilterSendMessage(hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (FAILED(hr) && IsPortDisconnectHResult(hr)) {
    MarkPortDisconnectedLocked(hPort);
  }
  LeaveCriticalSection(&g_PortLock);

  if (FAILED(hr) || bytesReturned < sizeof(reply) || reply.Status != 0) {
    return FALSE;
  }
  g_App.MasterDlpEnabled = reply.IsCurrentVolumeLocked ? TRUE : FALSE;
  g_App.F1PolicyKnown = TRUE;
  g_App.BlockFileOpen = FALSE;
  return TRUE;
}

BOOL SendExecutionPolicyToDriver(BOOL bEnable, BOOL bStrictMode) {
  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort == INVALID_HANDLE_VALUE || !g_App.bConnected) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  HANDLE hPort = g_App.hPort;

  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdSetExecutionPolicy;
  cmd.EnableDlpBlocking = bEnable ? (BOOLEAN)TRUE : (BOOLEAN)FALSE;
  cmd.BlockFileOpen = bStrictMode ? (BOOLEAN)TRUE : (BOOLEAN)FALSE;

  DLP_EXECUTION_POLICY_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (FAILED(hr) && IsPortDisconnectHResult(hr)) {
    MarkPortDisconnectedLocked(hPort);
  }
  LeaveCriticalSection(&g_PortLock);

  if (SUCCEEDED(hr) && bytesReturned >= DLP_EXECUTION_POLICY_REPLY_V1_SIZE &&
      reply.Status == 0) {
    const BOOL hasV2 = (bytesReturned >= DLP_EXECUTION_POLICY_REPLY_V2_SIZE);
    g_App.F2PolicyKnown = TRUE;
    g_App.ExecBlockEnabled = reply.Enabled ? TRUE : FALSE;
    g_App.ExecStrictMode = (reply.Reserved[0] != 0) ? TRUE : FALSE;
    g_App.ScriptGuardActive = (hasV2 && reply.Reserved[2] != 0) ? TRUE : FALSE;
    g_App.ExecDeniedProcessCount = reply.DeniedProcessCount;
    g_App.ExecDeniedScriptCount = hasV2 ? reply.DeniedScriptCount : 0;
    return TRUE;
  }
  g_App.F2PolicyKnown = FALSE;
  return FALSE;
}

BOOL QueryExecutionPolicyFromDriver() {
  g_App.F2PolicyKnown = FALSE;
  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort == INVALID_HANDLE_VALUE || !g_App.bConnected) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  HANDLE hPort = g_App.hPort;

  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdQueryExecutionPolicy;

  DLP_EXECUTION_POLICY_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (FAILED(hr) && IsPortDisconnectHResult(hr)) {
    MarkPortDisconnectedLocked(hPort);
  }
  LeaveCriticalSection(&g_PortLock);

  if (SUCCEEDED(hr) && bytesReturned >= DLP_EXECUTION_POLICY_REPLY_V1_SIZE &&
      reply.Status == 0) {
    const BOOL hasV2 = (bytesReturned >= DLP_EXECUTION_POLICY_REPLY_V2_SIZE);
    g_App.F2PolicyKnown = TRUE;
    g_App.ExecBlockEnabled = reply.Enabled ? TRUE : FALSE;
    g_App.ExecStrictMode = (reply.Reserved[0] != 0) ? TRUE : FALSE;
    g_App.ScriptGuardActive = (hasV2 && reply.Reserved[2] != 0) ? TRUE : FALSE;
    g_App.ExecDeniedProcessCount = reply.DeniedProcessCount;
    g_App.ExecDeniedScriptCount = hasV2 ? reply.DeniedScriptCount : 0;
    return TRUE;
  }
  return FALSE;
}

// F5 có ABI riêng; tuyệt đối không tái sử dụng DLP_COMMAND_MSG của V3.3.
// Lệnh Kernel được xác nhận qua Status trong reply, không cập nhật UI lạc quan.
static BOOL SendF5Request(DLP_F5_COMMAND *command, DLP_F5_REPLY *reply,
                          WCHAR *error = nullptr, size_t errorChars = 0) {
  if (command == NULL || reply == NULL)
    return FALSE;
  if (error)
    StringCchCopyW(error, errorChars, L"Chưa kết nối với driver.");
  command->Version = DLP_F5_PROTOCOL_VERSION;
  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort == INVALID_HANDLE_VALUE || !g_App.bConnected) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  HANDLE hPort = g_App.hPort;
  DWORD returned = 0;
  HRESULT hr = FilterSendMessage(hPort, command, sizeof(*command), reply,
                                 sizeof(*reply), &returned);
  if (FAILED(hr) && IsPortDisconnectHResult(hr)) {
    MarkPortDisconnectedLocked(hPort);
  }
  LeaveCriticalSection(&g_PortLock);
  if (FAILED(hr)) {
    if (error)
      StringCchPrintfW(error, errorChars, L"Lỗi cổng 0x%08lX.", (ULONG)hr);
    return FALSE;
  }
  if (returned != sizeof(*reply) || reply->Version != DLP_F5_PROTOCOL_VERSION) {
    if (error)
      StringCchCopyW(error, errorChars,
                     L"Phản hồi sai kích thước hoặc phiên bản.");
    return FALSE;
  }
  if (reply->Status < 0) {
    if (error)
      StringCchPrintfW(error, errorChars, L"Driver trả NTSTATUS 0x%08lX.",
                       (ULONG)reply->Status);
    return FALSE;
  }
  return TRUE;
}

static void UpdateF5State(const DLP_F5_REPLY &reply) {
  g_App.F5Supported = TRUE;
  g_App.F5Mode = reply.Mode;
  g_App.F5ApprovalCount = reply.ApprovalCount;
  g_App.F5Generation = reply.Generation;
  g_App.F5AuditDecisions = reply.AuditDecisions;
  g_App.F5DeniedDecisions = reply.DeniedDecisions;
}

BOOL QueryF5PolicyFromDriver() {
  DLP_F5_COMMAND command = {};
  command.Command = DlpCmdF5Query;
  DLP_F5_REPLY reply = {};
  if (!SendF5Request(&command, &reply)) {
    // Ket noi/truy van loi khong dong nghia Kernel da tat F5.
    // Mark status unknown; preserve last-known mode/count until next ACK.
    g_App.F5Supported = FALSE;
    return FALSE;
  }
  UpdateF5State(reply);
  return TRUE;
}

BOOL SendF5ModeToDriver(ULONG mode) {
  DLP_F5_COMMAND command = {};
  DLP_F5_REPLY reply = {};
  command.Command = DlpCmdF5SetMode;
  command.Mode = mode;
  // CAS: GUI không được ghi đè thay đổi từ CLI/Admin khác.
  command.ExpectedGeneration = g_App.F5Generation;
  if (!SendF5Request(&command, &reply)) {
    QueryF5PolicyFromDriver();
    return FALSE;
  }
  UpdateF5State(reply);
  return TRUE;
}

static BOOL SendF5ApprovalToDriver(const WCHAR *identity, BOOL approve,
                                   ULONG permission,
                                   ULONG generation, WCHAR *error,
                                   size_t errorChars) {
  if (identity == NULL || identity[0] == L'\0')
    return FALSE;
  DLP_F5_COMMAND command = {};
  DLP_F5_REPLY reply = {};
  command.Command = approve ? DlpCmdF5Approve : DlpCmdF5Revoke;
  command.Mode = permission;
  command.ExpectedGeneration = generation;
  if (FAILED(StringCchCopyW(command.Identity, ARRAYSIZE(command.Identity),
                            identity)))
    return FALSE;
  if (!SendF5Request(&command, &reply, error, errorChars)) {
    QueryF5PolicyFromDriver();
    return FALSE;
  }
  UpdateF5State(reply);
  return TRUE;
}

static BOOL InspectF5UsbDevice(UsbDeviceInfo &dev) {
  dev.F5InspectOk = FALSE;
  dev.F5Approved = FALSE;
  dev.F5Origin = DlpF5OriginUnknown;
  dev.F5IdentityState = 0;
  dev.F5Identity[0] = 0;
  if (!g_App.bConnected || !g_App.F5Supported)
    return FALSE;

  WCHAR drive[3] = {dev.DriveLetter, L':', 0};
  WCHAR deviceName[128] = {};
  if (QueryDosDeviceW(drive, deviceName, ARRAYSIZE(deviceName)) == 0)
    return FALSE;

  DLP_F5_COMMAND command = {};
  DLP_F5_REPLY reply = {};
  command.Command = DlpCmdF5InspectVolume;
  if (FAILED(StringCchCopyW(command.VolumeDeviceName,
                            ARRAYSIZE(command.VolumeDeviceName), deviceName)) ||
      !SendF5Request(&command, &reply))
    return FALSE;

  UpdateF5State(reply);
  dev.F5InspectOk = TRUE;
  dev.F5Origin = reply.Origin;
  dev.F5IdentityState = reply.IdentityState;
  dev.F5Approved = reply.Approved ? TRUE : FALSE;
  dev.F5Permission = (ULONG)reply.Permission;
  if (reply.IdentityState == 2) {
    StringCchCopyW(dev.F5Identity, ARRAYSIZE(dev.F5Identity), reply.Identity);
  } else {
    dev.F5Identity[0] = L'\0';
  }
  return TRUE;
}

enum class UsbWhitelistAction { Wait, Retry, Approve, Revoke };

struct UsbWhitelistRow {
  UsbWhitelistAction action;
  const WCHAR *status;
  const WCHAR *button;
};

static UsbWhitelistRow GetUsbWhitelistRow(const UsbDeviceInfo &dev,
                                          BOOL connected,
                                          BOOL discoveryTimedOut) {
  using Action = UsbWhitelistAction;
  if (!connected || !dev.F5InspectOk)
    return {Action::Wait, L"Chưa đọc được trạng thái từ driver",
            L"Chưa sẵn sàng"};
  if (dev.F5Origin == DlpF5OriginOutOfScope ||
      dev.F5Origin == DlpF5OriginVerifiedInternal)
    return {Action::Wait, L"Volume ngoài phạm vi USB Whitelist",
            L"Ngoài phạm vi"};
  if (dev.F5Origin == DlpF5OriginUsb && dev.F5IdentityState == 2 &&
      dev.F5Identity[0]) {
    if (dev.F5Approved) {
      if (dev.F5Permission == DlpF5PermReadWrite)
        return {Action::Revoke, L"Đã duyệt: Đọc/Ghi (An toàn)", L"Quản lý quyền"};
      if (dev.F5Permission == DlpF5PermFull)
        return {Action::Revoke, L"Đã duyệt: Toàn quyền (IT)", L"Quản lý quyền"};
      return {Action::Revoke, L"Đã duyệt: Chỉ đọc", L"Quản lý quyền"};
    }
    return {Action::Approve, L"Sẵn sàng phê duyệt", L"Thêm whitelist"};
  }
  if (dev.F5IdentityState == 3 ||
      (dev.F5IdentityState == 0 && discoveryTimedOut))
    return {Action::Retry, L"Chưa lấy được định danh USB",
            L"Thử nhận diện lại"};
  if (discoveryTimedOut && dev.F5IdentityState == 1)
    return {Action::Retry, L"Driver đang xử lý định danh", L"Kiểm tra lại"};
  return {Action::Wait, L"Đang nhận diện USB", L"Đang nhận diện"};
}

static BOOL QueryVolumeIsUsbFromKernel(WCHAR driveLetter) {
  if (!g_App.bConnected)
    return FALSE;

  WCHAR drive[3] = {driveLetter, L':', 0};
  WCHAR deviceName[128] = {};
  if (QueryDosDeviceW(drive, deviceName, ARRAYSIZE(deviceName)) == 0)
    return FALSE;

  if (wcsncmp(deviceName, L"\\Device\\", 8) != 0)
    return FALSE;

  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort == INVALID_HANDLE_VALUE || !g_App.bConnected) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  HANDLE hPort = g_App.hPort;
  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdQueryVolumeStatus;
  if (FAILED(StringCchCopyW(cmd.VolumeDeviceName,
                            ARRAYSIZE(cmd.VolumeDeviceName), deviceName))) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  DLP_COMMAND_REPLY reply = {};
  DWORD bytesReturned = 0;
  HRESULT hr = FilterSendMessage(hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (FAILED(hr) && IsPortDisconnectHResult(hr)) {
    MarkPortDisconnectedLocked(hPort);
  }
  LeaveCriticalSection(&g_PortLock);

  if (SUCCEEDED(hr) && bytesReturned >= sizeof(reply) && reply.Status == 0) {
    if (reply.VolumeStatus.BusType == BusTypeUsb ||
        reply.VolumeStatus.KernelVolumeType == 2) {
      return TRUE;
    }
    if (reply.VolumeStatus.BusType != BusTypeUnknown &&
        reply.VolumeStatus.BusType != BusTypeScsi) {
      return FALSE;
    }
  }

  if (g_App.F5Supported) {
    DLP_F5_COMMAND f5Cmd = {};
    DLP_F5_REPLY f5Reply = {};
    f5Cmd.Command = DlpCmdF5InspectVolume;
    if (SUCCEEDED(StringCchCopyW(f5Cmd.VolumeDeviceName,
                                 ARRAYSIZE(f5Cmd.VolumeDeviceName),
                                 deviceName)) &&
        SendF5Request(&f5Cmd, &f5Reply)) {
      if (f5Reply.Origin == DlpF5OriginUsb)
        return TRUE;
    }
  }
  return FALSE;
}

// Retry only resets an unsuccessful classifier. Kernel re-checks the volume;
// this command does NOT add the drive letter or an unverified ID to whitelist.
static BOOL RetryF5UsbIdentity(const UsbDeviceInfo &dev) {
  WCHAR drive[3] = {dev.DriveLetter, L':', 0};
  WCHAR deviceName[128] = {};
  if (QueryDosDeviceW(drive, deviceName, ARRAYSIZE(deviceName)) == 0)
    return FALSE;
  DLP_F5_COMMAND command = {};
  DLP_F5_REPLY reply = {};
  command.Command = DlpCmdF5RetryVolume;
  if (FAILED(StringCchCopyW(command.VolumeDeviceName,
                            ARRAYSIZE(command.VolumeDeviceName), deviceName)))
    return FALSE;
  return SendF5Request(&command, &reply);
}

void RefreshF5UsbStates() {
  if (!g_App.bConnected || !g_App.F5Supported)
    return;
  for (int i = 0; i < g_App.UsbCount; ++i) {
    InspectF5UsbDevice(g_App.UsbList[i]);
  }
}

// User-mode only: opening the root for READ_ATTRIBUTES triggers PreCreate,
// which queues the Kernel's asynchronous PnP/Storage classifier. Never change
// F5 mode here; discovery is independent from enforcement.
struct F5ProbeRequest {
  WCHAR Root[8];
};

static DWORD WINAPI F5ProbeRootWorker(LPVOID parameter) {
  F5ProbeRequest *request = static_cast<F5ProbeRequest *>(parameter);
  if (request != NULL) {
    HANDLE handle =
        CreateFileW(request->Root, FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle != INVALID_HANDLE_VALUE)
      CloseHandle(handle);
    HeapFree(GetProcessHeap(), 0, request);
  }
  return 0;
}

static void QueueF5AutoProbes() {
  if (!g_App.bConnected || !g_App.F5Supported)
    return;
  for (int i = 0; i < g_App.UsbCount; ++i) {
    const UsbDeviceInfo &dev = g_App.UsbList[i];
    if (dev.DriveLetter < L'A' || dev.DriveLetter > L'Z' ||
        dev.F5IdentityState != 0)
      continue;
    int index = (int)(dev.DriveLetter - L'A');
    ULONGLONG now = GetTickCount64();
    if (g_App.F5ProbeAttempts[index] >= 3 ||
        (g_App.F5ProbeAttempts[index] != 0 &&
         now - g_App.F5ProbeLastTick[index] < 2500))
      continue;

    F5ProbeRequest *request = static_cast<F5ProbeRequest *>(
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(F5ProbeRequest)));
    if (request == NULL)
      continue;
    if (FAILED(StringCchCopyW(request->Root, ARRAYSIZE(request->Root),
                              dev.VolumePath)) ||
        !QueueUserWorkItem(F5ProbeRootWorker, request, WT_EXECUTEDEFAULT)) {
      HeapFree(GetProcessHeap(), 0, request);
      continue;
    }
    ++g_App.F5ProbeAttempts[index];
    g_App.F5ProbeLastTick[index] = now;
  }
}

void BeginF5AutoDiscovery(HWND hWnd) {
  if (!g_App.bConnected || !g_App.F5Supported)
    return;
  QueueF5AutoProbes();
  // Drive letters can appear after the first WM_DEVICECHANGE. Poll only for
  // a bounded window; no blocking wait and no mode change in the UI thread.
  g_App.F5ScanPollsRemaining = 16;
  g_App.F5DiscoveryTimedOut = FALSE;
  SetTimer(hWnd, IDT_DLP_F5_POLL, 1000, NULL);
}

//
// Đăng ký Volume Device Name của USB xuống Driver (ví dụ:
// \Device\HarddiskVolume3)
//
BOOL RegisterUsbVolumeToDriver(WCHAR driveLetter) {
  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort == INVALID_HANDLE_VALUE || !g_App.bConnected) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }
  HANDLE hPort = g_App.hPort;

  WCHAR driveRoot[4] = {driveLetter, L':', L'\0'};
  WCHAR ntDeviceName[128] = {0};
  DWORD res = QueryDosDeviceW(driveRoot, ntDeviceName, ARRAYSIZE(ntDeviceName));
  if (res == 0) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }

  DLP_COMMAND_MSG cmd = {};
  cmd.Command = DlpCmdRegisterUsbVolume;
  // Không chuyển tên volume bị cắt ngắn cho Kernel; tên bị cắt có thể trỏ sai
  // volume.
  if (FAILED(StringCchCopyW(cmd.VolumeDeviceName,
                            ARRAYSIZE(cmd.VolumeDeviceName), ntDeviceName))) {
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }

  DLP_COMMAND_REPLY reply = {0};
  DWORD bytesReturned = 0;

  HRESULT hr = FilterSendMessage(hPort, &cmd, sizeof(cmd), &reply,
                                 sizeof(reply), &bytesReturned);
  if (FAILED(hr) && IsPortDisconnectHResult(hr)) {
    MarkPortDisconnectedLocked(hPort);
  }
  LeaveCriticalSection(&g_PortLock);

  return SUCCEEDED(hr) && bytesReturned >= sizeof(reply) && reply.Status == 0;
}

static BOOL ConnectPortOnly() {
  EnterCriticalSection(&g_PortLock);
  if (g_App.bConnected && g_App.hPort != INVALID_HANDLE_VALUE) {
    LeaveCriticalSection(&g_PortLock);
    return TRUE;
  }
  if (g_App.hPort != INVALID_HANDLE_VALUE) {
    if (g_App.hThread != NULL &&
        GetCurrentThreadId() != GetThreadId(g_App.hThread)) {
      LeaveCriticalSection(&g_PortLock);
      if (g_hReconnectEvent != NULL)
        SetEvent(g_hReconnectEvent);
      return FALSE;
    }
    CloseHandle(g_App.hPort);
    g_App.hPort = INVALID_HANDLE_VALUE;
  }

  HANDLE hNewPort = INVALID_HANDLE_VALUE;
  HRESULT hr = FilterConnectCommunicationPort(DLP_PORT_NAME, 0, NULL, 0, NULL,
                                              &hNewPort);
  if (SUCCEEDED(hr) && hNewPort != INVALID_HANDLE_VALUE) {
    g_App.hPort = hNewPort;
    g_App.bConnected = TRUE;
    LeaveCriticalSection(&g_PortLock);
    return TRUE;
  }
  g_App.bConnected = FALSE;
  LeaveCriticalSection(&g_PortLock);
  return FALSE;
}

//
// Thử kết nối tới Communication Port của Minifilter Driver (UI thread)
//
BOOL TryConnectDriver() {
  if (!ConnectPortOnly())
    return FALSE;

  // Đồng bộ Feature 1 từ Kernel trước. Mở lại GUI không được tự kích hoạt
  // policy đã tắt qua CLI.
  BOOL policyRead = QueryDlpPolicyFromDriver();
  if (!policyRead) {
    EnterCriticalSection(&g_PortLock);
    MarkPortDisconnectedLocked(g_App.hPort);
    LeaveCriticalSection(&g_PortLock);
    return FALSE;
  }

  // Đồng bộ trạng thái Feature 2 từ kernel
  QueryExecutionPolicyFromDriver();
  // F5 không được tự bật khi GUI khởi động. Chỉ đọc state Kernel.
  QueryF5PolicyFromDriver();
  RtlZeroMemory(g_App.F5ProbeAttempts, sizeof(g_App.F5ProbeAttempts));
  RtlZeroMemory(g_App.F5ProbeLastTick, sizeof(g_App.F5ProbeLastTick));
  // Đăng ký toàn bộ thiết bị USB hiện có xuống Driver
  for (int i = 0; i < g_App.UsbCount; i++) {
    RegisterUsbVolumeToDriver(g_App.UsbList[i].DriveLetter);
  }
  return TRUE;
}

//
// Quét và cập nhật danh sách các thiết bị USB đang kết nối vào máy tính
//
void RefreshUsbDevices() {
  WCHAR selectedDrive = L'\0';
  if (g_App.SelectedUsbIndex >= 0 && g_App.SelectedUsbIndex < g_App.UsbCount) {
    selectedDrive = g_App.UsbList[g_App.SelectedUsbIndex].DriveLetter;
  }
  g_App.UsbCount = 0;
  RtlZeroMemory(g_App.UsbList, sizeof(g_App.UsbList));
  DWORD driveMask = GetLogicalDrives();

  for (char c = 'A'; c <= 'Z'; c++) {
    int bit = c - 'A';
    if (driveMask & (1u << bit)) {
      WCHAR root[8] = {(WCHAR)c, L':', L'\\', L'\0'};
      UINT driveType = GetDriveTypeW(root);

      BOOL isUsb = (driveType == DRIVE_REMOVABLE);

      // Kiểm tra phụ trợ qua StorageProperty nếu là ổ USB dạng Fixed hoặc UASP
      if (!isUsb && driveType == DRIVE_FIXED) {
        BOOL consultKernel = TRUE;
        WCHAR devPath[16] = {L'\\', L'\\', L'.', L'\\', (WCHAR)c, L':', L'\0'};
        HANDLE hDev = CreateFileW(
            devPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, 0, NULL);
        if (hDev != INVALID_HANDLE_VALUE) {
          STORAGE_PROPERTY_QUERY query;
          RtlZeroMemory(&query, sizeof(query));
          query.PropertyId = StorageDeviceProperty;
          query.QueryType = PropertyStandardQuery;

          BYTE buffer[512] = {0};
          DWORD bytesReturned = 0;
          if (DeviceIoControl(hDev, IOCTL_STORAGE_QUERY_PROPERTY, &query,
                              sizeof(query), buffer, sizeof(buffer),
                              &bytesReturned, NULL) &&
              bytesReturned >=
                  FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, BusType) +
                      sizeof(STORAGE_BUS_TYPE)) {
            PSTORAGE_DEVICE_DESCRIPTOR desc =
                (PSTORAGE_DEVICE_DESCRIPTOR)buffer;
            // 14 = BusTypeVirtual, KHONG PHAI UASP. UASP USB van can
            // chung minh bang BusTypeUsb / PnP ancestry o Kernel.
            if (desc->BusType == BusTypeUsb) {
              isUsb = TRUE;
            } else {
              consultKernel = desc->BusType == BusTypeScsi ||
                              desc->BusType == BusTypeUnknown;
            }
          }
          CloseHandle(hDev);
        }
        if (!isUsb && consultKernel && g_App.bConnected) {
          // A fixed USB disk can expose a SCSI volume or deny the metadata
          // query.
          isUsb = QueryVolumeIsUsbFromKernel((WCHAR)c);
        }
      }

      if (isUsb && g_App.UsbCount < MAX_USB_DEVICES) {
        UsbDeviceInfo &dev = g_App.UsbList[g_App.UsbCount];
        RtlZeroMemory(&dev, sizeof(dev));
        dev.DriveLetter = (WCHAR)c;
        StringCchCopyW(dev.VolumePath, 8, root);

        WCHAR volName[64] = {0};
        WCHAR fsName[32] = {0};
        DWORD serialNum = 0;
        GetVolumeInformationW(root, volName, 64, &serialNum, NULL, NULL, fsName,
                              32);

        if (volName[0] != L'\0') {
          StringCchCopyW(dev.VolumeLabel, 64, volName);
        } else {
          StringCchCopyW(dev.VolumeLabel, 64, L"USB Flash Drive");
        }

        if (fsName[0] != L'\0') {
          StringCchCopyW(dev.FileSystem, 32, fsName);
        } else {
          // Do not invent FAT32 when F5 currently denies metadata access.
          StringCchCopyW(dev.FileSystem, 32, L"Chưa xác định");
        }

        ULARGE_INTEGER freeBytes, totalBytes;
        if (GetDiskFreeSpaceExW(root, &freeBytes, &totalBytes, NULL)) {
          dev.TotalBytes = totalBytes.QuadPart;
          dev.FreeBytes = freeBytes.QuadPart;
          double totalGB = (double)dev.TotalBytes / (1024.0 * 1024.0 * 1024.0);
          StringCchPrintfW(dev.DisplayName, 128, L"%s (%c:) • %.1f GB",
                           dev.VolumeLabel, (WCHAR)c, totalGB);
        } else {
          dev.TotalBytes = 0;
          dev.FreeBytes = 0;
          StringCchPrintfW(dev.DisplayName, 128, L"%s (%c:)", dev.VolumeLabel,
                           (WCHAR)c);
        }

        dev.IsBlocked = g_App.MasterDlpEnabled;

        g_App.UsbCount++;

        // Tự động đăng ký Volume USB này xuống Kernel
        if (g_App.bConnected) {
          RegisterUsbVolumeToDriver(dev.DriveLetter);
        }
      }
    }
  }

  g_App.SelectedUsbIndex = 0;
  DWORD presentDriveMask = 0;
  for (int i = 0; i < g_App.UsbCount; i++) {
    if (g_App.UsbList[i].DriveLetter >= L'A' &&
        g_App.UsbList[i].DriveLetter <= L'Z') {
      presentDriveMask |= (DWORD)1 << (g_App.UsbList[i].DriveLetter - L'A');
    }
    if (g_App.UsbList[i].DriveLetter == selectedDrive) {
      g_App.SelectedUsbIndex = i;
    }
  }
  const int pageCount = (g_App.UsbCount > 0) ? ((g_App.UsbCount + 3) / 4) : 1;
  if (g_App.F5ListPage < 0 || g_App.F5ListPage >= pageCount) {
    g_App.F5ListPage = 0;
  }
  // Drop retry history on removal; a replacement can reuse E:/F:.
  for (int bit = 0; bit < 26; ++bit) {
    if ((presentDriveMask & ((DWORD)1 << bit)) == 0) {
      g_App.F5ProbeAttempts[bit] = 0;
      g_App.F5ProbeLastTick[bit] = 0;
    }
  }
  RefreshF5UsbStates();
}

//
// Thêm sự kiện vào lịch sử trên RAM
//
void AddEventToHistory(const WCHAR *procName, ULONG pid, const WCHAR *filePath,
                       const WCHAR *actionStr, const WCHAR *resultStr,
                       BOOL isViolation) {
  if (g_App.EventCount >= MAX_HISTORY_EVENTS) {
    for (int i = MAX_HISTORY_EVENTS - 1; i > 0; i--) {
      g_App.EventHistory[i] = g_App.EventHistory[i - 1];
    }
    g_App.EventCount = MAX_HISTORY_EVENTS;
  } else {
    for (int i = g_App.EventCount; i > 0; i--) {
      g_App.EventHistory[i] = g_App.EventHistory[i - 1];
    }
    g_App.EventCount++;
  }

  time_t rawtime;
  time(&rawtime);
  struct tm timeinfo;
  localtime_s(&timeinfo, &rawtime);

  BlockEvent &ev = g_App.EventHistory[0];
  wcsftime(ev.TimeStr, 16, L"%H:%M:%S", &timeinfo);
  wcsftime(ev.DateStr, 16, L"%Y-%m-%d", &timeinfo);
  ev.ProcessId = pid;
  ev.IsViolation = isViolation;
  StringCchCopyW(ev.ProcessName, ARRAYSIZE(ev.ProcessName), procName);
  StringCchCopyW(ev.FullPath, 260, filePath);
  StringCchCopyW(ev.ActionStr, 64, actionStr);
  StringCchCopyW(ev.ResultStr, 64, resultStr);

  const WCHAR *pSlash = wcsrchr(filePath, L'\\');
  if (pSlash) {
    StringCchCopyW(ev.FileName, 128, pSlash + 1);
  } else {
    StringCchCopyW(ev.FileName, 128, filePath);
  }

  if (isViolation) {
    g_App.BlockedCount++;
    g_App.HasBlockedEvent = TRUE;
    g_App.LastEvent = ev;
  }
}

//
// Ghi nhật ký kiểm toán vào file vật lý DlpEvents.log
//
void AppendLogToFile(const WCHAR *dateStr, const WCHAR *timeStr,
                     const WCHAR *processName, ULONG pid, const WCHAR *filePath,
                     const WCHAR *statusStr, const WCHAR *actionStr) {
  if (g_App.LogFilePath[0] == L'\0') {
    GetModuleFileNameW(NULL, g_App.LogFilePath, MAX_PATH);
    PWCHAR pSlash = wcsrchr(g_App.LogFilePath, L'\\');
    if (pSlash) {
      *(pSlash + 1) = L'\0';
      StringCchCatW(g_App.LogFilePath, MAX_PATH, L"DlpEvents.log");
    } else {
      StringCchCopyW(g_App.LogFilePath, MAX_PATH, L"DlpEvents.log");
    }
  }

  FILE *fp = NULL;
  if (_wfopen_s(&fp, g_App.LogFilePath, L"a+, ccs=UTF-8") == 0 && fp != NULL) {
    fwprintf(fp,
             L"[%s %s] [BLOCKED] Tien trinh: %s (PID: %u) | File muc tieu: %s "
             L"| Trang thai: %s | Hanh vi: %s\n",
             dateStr, timeStr, processName, pid, filePath, statusStr,
             actionStr);
    fclose(fp);
  }
}

//
// Chuyển đổi đường dẫn NT Device Path (\Device\HarddiskVolumeX\...) sang DOS
// Drive Path (E:\...)
//
void ConvertNtPathToDosPath(const WCHAR *ntPath, WCHAR *dosPath,
                            size_t maxLen) {
  if (ntPath == NULL || dosPath == NULL || maxLen == 0)
    return;

  // Nếu ntPath đã là DOS path (ví dụ "E:\...")
  if (iswalpha(ntPath[0]) && ntPath[1] == L':') {
    StringCchCopyW(dosPath, maxLen, ntPath);
    return;
  }

  // Quét các ký tự ổ đĩa từ A-Z để tìm device mapping tương ứng
  for (char c = 'A'; c <= 'Z'; c++) {
    WCHAR drive[3] = {(WCHAR)c, L':', L'\0'};
    WCHAR target[MAX_PATH] = {0};
    if (QueryDosDeviceW(drive, target, ARRAYSIZE(target)) != 0) {
      size_t targetLen = wcslen(target);
      if (targetLen > 0 && _wcsnicmp(ntPath, target, targetLen) == 0 &&
          (ntPath[targetLen] == L'\\' || ntPath[targetLen] == L'\0')) {
        StringCchPrintfW(dosPath, maxLen, L"%s%s", drive, ntPath + targetLen);
        return;
      }
    }
  }

  // Nếu không khớp volume nào, sao chép nguyên dạng
  StringCchCopyW(dosPath, maxLen, ntPath);
}

//
// Xử lý sự kiện chặn I/O nhận được từ Kernel trên luồng giao diện chính (UI
// Thread)
//
void ProcessDlpNotification(HWND hWnd, const DLP_NOTIFICATION_MSG *notify) {
  if (notify == NULL)
    return;

  time_t rawtime;
  time(&rawtime);
  struct tm timeinfo;
  localtime_s(&timeinfo, &rawtime);
  WCHAR timeStr[16];
  wcsftime(timeStr, 16, L"%H:%M:%S", &timeinfo);
  WCHAR dateStr[16];
  wcsftime(dateStr, 16, L"%Y-%m-%d", &timeinfo);

  WCHAR procRaw[ARRAYSIZE(notify->ProcessImageName)];
  CopyMemory(procRaw, notify->ProcessImageName, sizeof(procRaw));
  procRaw[ARRAYSIZE(procRaw) - 1] = L'\0';

  WCHAR targetRaw[ARRAYSIZE(notify->TargetFilePath)];
  CopyMemory(targetRaw, notify->TargetFilePath, sizeof(targetRaw));
  targetRaw[ARRAYSIZE(targetRaw) - 1] = L'\0';

  WCHAR procName[128];
  if (procRaw[0] != L'\0') {
    StringCchCopyW(procName, ARRAYSIZE(procName), procRaw);
  } else {
    StringCchCopyW(procName, ARRAYSIZE(procName), L"Tiến trình");
  }

  WCHAR dosPath[512] = {0};
  ConvertNtPathToDosPath(targetRaw, dosPath, ARRAYSIZE(dosPath));

  const BOOL isExecBlocked = (notify->Type == DlpNotifyExecBlocked);
  const BOOL isRollbackFailed = (notify->Type == DlpNotifyRollbackFailed);
  const BOOL isVolumeLocked = (notify->Type == DlpNotifyVolumeLockedReadOnly);
  // Feature 1 chỉ trả trạng thái chặn sửa đổi; Feature 2 trả trạng thái chặn
  // tạo process.
  const WCHAR *action =
      isExecBlocked
          ? L"Chặn thực thi chương trình từ USB"
          : (isRollbackFailed
                 ? L"Rollback thất bại trên USB"
                 : (isVolumeLocked ? L"Khóa khẩn cấp Read-Only toàn bộ USB"
                                   : L"Chặn tạo / ghi / sửa / xóa file"));
  const WCHAR *result =
      isExecBlocked
          ? L"EXEC BLOCKED (0xC0000022)"
          : (isRollbackFailed
                 ? L"ROLLBACK FAILED"
                 : (isVolumeLocked ? L"VOLUME LOCKED READ-ONLY"
                                   : L"WRITE PROTECTED (0xC00000A2)"));
  const WCHAR *status =
      isExecBlocked
          ? L"STATUS_ACCESS_DENIED (0xC0000022)"
          : (isRollbackFailed
                 ? L"ROLLBACK_FAILED"
                 : (isVolumeLocked
                        ? L"VOLUME_LOCKED_READ_ONLY"
                        : L"STATUS_MEDIA_WRITE_PROTECTED (0xC00000A2)"));

  // 1. Chỉ ghi sự kiện nhận được ở UserMode (best-effort), không bảo đảm lưu đủ
  // mọi I/O.
  AppendLogToFile(dateStr, timeStr, procName, notify->ProcessId, dosPath,
                  status, action);

  // 2. Chống spam / gộp sự kiện trùng lặp (Anti-spam / debounce trong 2 giây)
  static WCHAR s_LastPath[512] = {0};
  static ULONG s_LastPid = 0;
  static NTSTATUS s_LastStatus = 0;
  static ULONGLONG s_LastTick = 0;

  ULONGLONG currentTick = GetTickCount64();
  BOOL isSpam =
      (s_LastPid == notify->ProcessId && s_LastStatus == notify->FinalStatus &&
       _wcsicmp(s_LastPath, dosPath) == 0 && (currentTick - s_LastTick) < 2000);

  s_LastPid = notify->ProcessId;
  s_LastStatus = notify->FinalStatus;
  StringCchCopyW(s_LastPath, ARRAYSIZE(s_LastPath), dosPath);
  s_LastTick = currentTick;

  // 3. Cập nhật bảng sự kiện UI nếu không bị spam
  if (!isSpam) {
    AddEventToHistory(procName, notify->ProcessId, dosPath, action, result,
                      TRUE);
  }

  // 4. Bắn thông báo Toast Balloon chuyên dụng nếu không bị spam
  if (!isSpam) {
    if (isExecBlocked) {
      WCHAR balloonMsg[256];
      StringCchPrintfW(balloonMsg, 256,
                       L"Đã chặn chạy tệp thực thi trên USB: %s\n"
                       L"Tiến trình: %s (PID: %u) · STATUS_ACCESS_DENIED",
                       dosPath, procName, notify->ProcessId);
      ShowTrayBalloon(hWnd, L"DLP — Đã chặn thực thi từ USB", balloonMsg);
    } else {
      WCHAR balloonMsg[256];
      StringCchPrintfW(balloonMsg, 256,
                       L"Tiến trình %s (PID: %u): %s\n"
                       L"Mục tiêu: %s (đã lưu DlpEvents.log)",
                       procName, notify->ProcessId, action, dosPath);
      ShowTrayBalloon(hWnd, L"Cảnh báo DLP: USB được bảo vệ", balloonMsg);
    }
  }

  InvalidateRect(hWnd, NULL, FALSE);
}

// Luồng nền liên tục lắng nghe thông báo chặn file từ Minifilter Driver
//
DWORD WINAPI ListenerThread(LPVOID lpParam) {
  UNREFERENCED_PARAMETER(lpParam);

  DLP_MESSAGE_BUFFER msgBuffer;
  OVERLAPPED ovlp;
  RtlZeroMemory(&ovlp, sizeof(OVERLAPPED));
  ovlp.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
  if (ovlp.hEvent == NULL)
    return 1;

  while (g_App.bRunning) {
    HANDLE hPort = INVALID_HANDLE_VALUE;
    BOOL connected = FALSE;
    EnterCriticalSection(&g_PortLock);
    hPort = g_App.hPort;
    connected = g_App.bConnected;
    if (!connected && hPort != INVALID_HANDLE_VALUE) {
      CloseHandle(g_App.hPort);
      g_App.hPort = INVALID_HANDLE_VALUE;
      hPort = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&g_PortLock);

    if (!connected || hPort == INVALID_HANDLE_VALUE) {
      if (g_hStopEvent != NULL && g_hReconnectEvent != NULL) {
        HANDLE reconHandles[2] = {g_hStopEvent, g_hReconnectEvent};
        DWORD w = WaitForMultipleObjects(2, reconHandles, FALSE, 1500);
        if (w == WAIT_OBJECT_0)
          break;
        if (w == WAIT_OBJECT_0 + 1)
          ResetEvent(g_hReconnectEvent);
      } else if (g_hStopEvent != NULL) {
        if (WaitForSingleObject(g_hStopEvent, 1500) == WAIT_OBJECT_0)
          break;
      } else {
        Sleep(1500);
      }

      if (g_App.bRunning && ConnectPortOnly()) {
        if (g_App.hWnd != NULL)
          PostMessageW(g_App.hWnd, WM_DLP_CONNECTION_CHANGED, 1, 0);
      }
      continue;
    }

    RtlZeroMemory(&msgBuffer, sizeof(DLP_MESSAGE_BUFFER));
    ResetEvent(ovlp.hEvent);

    HRESULT hr = FilterGetMessage(hPort, &msgBuffer.Header,
                                  sizeof(DLP_MESSAGE_BUFFER), &ovlp);

    if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
      HANDLE waitHandles[2] = {g_hStopEvent, ovlp.hEvent};
      DWORD waitCount = (g_hStopEvent != NULL) ? 2 : 1;
      HANDLE *handlesPtr = (g_hStopEvent != NULL) ? waitHandles : &ovlp.hEvent;
      DWORD waitRes =
          WaitForMultipleObjects(waitCount, handlesPtr, FALSE, 1000);
      if (g_hStopEvent != NULL && waitRes == WAIT_OBJECT_0) {
        CancelIoEx(hPort, &ovlp);
        DWORD drainedBytes = 0;
        GetOverlappedResult(hPort, &ovlp, &drainedBytes, TRUE);
        break;
      } else if (waitRes == WAIT_TIMEOUT) {
        // Không được dùng lại OVERLAPPED khi I/O cũ chưa hoàn tất.
        // Sau yêu cầu hủy, chờ chính tác vụ này kết thúc rồi mới tái sử dụng bộ
        // nhớ.
        CancelIoEx(hPort, &ovlp);
        DWORD drainedBytes = 0;
        GetOverlappedResult(hPort, &ovlp, &drainedBytes, TRUE);

        BOOL needNotifyDisconnect = FALSE;
        EnterCriticalSection(&g_PortLock);
        if (!g_App.bConnected && g_App.hPort == hPort &&
            g_App.hPort != INVALID_HANDLE_VALUE) {
          CloseHandle(g_App.hPort);
          g_App.hPort = INVALID_HANDLE_VALUE;
          needNotifyDisconnect = TRUE;
        }
        LeaveCriticalSection(&g_PortLock);
        if (needNotifyDisconnect && g_App.hWnd != NULL)
          PostMessageW(g_App.hWnd, WM_DLP_CONNECTION_CHANGED, 0, 0);
        continue;
      } else if ((g_hStopEvent != NULL && waitRes == WAIT_OBJECT_0 + 1) ||
                 (g_hStopEvent == NULL && waitRes == WAIT_OBJECT_0)) {
        DWORD bytesTransferred = 0;
        if (GetOverlappedResult(hPort, &ovlp, &bytesTransferred, FALSE)) {
          hr = S_OK;
        } else {
          hr = HRESULT_FROM_WIN32(GetLastError());
        }
      } else {
        CancelIoEx(hPort, &ovlp);
        DWORD drainedBytes = 0;
        GetOverlappedResult(hPort, &ovlp, &drainedBytes, TRUE);
        hr = HRESULT_FROM_WIN32(GetLastError());
      }
    }

    if (hr == S_OK) {
      PDLP_NOTIFICATION_MSG notify = &msgBuffer.Notification;

      if (notify->Type == DlpNotifyFileBlocked ||
          notify->Type == DlpNotifyExecBlocked ||
          notify->Type == DlpNotifyRollbackFailed ||
          notify->Type == DlpNotifyVolumeLockedReadOnly) {
        // Chuyển sự kiện sang luồng giao diện chính để xử lý an toàn và tuần tự
        PDLP_NOTIFICATION_MSG pMsg =
            (PDLP_NOTIFICATION_MSG)malloc(sizeof(DLP_NOTIFICATION_MSG));
        if (pMsg != NULL) {
          *pMsg = *notify;
          if (g_App.hWnd == NULL ||
              !PostMessageW(g_App.hWnd, WM_DLP_NOTIFY_EVENT, 0, (LPARAM)pMsg)) {
            free(pMsg);
          }
        }
      }
    } else {
      if (!g_App.bRunning)
        break;

      EnterCriticalSection(&g_PortLock);
      if (g_App.hPort == hPort && g_App.hPort != INVALID_HANDLE_VALUE) {
        CloseHandle(g_App.hPort);
        g_App.hPort = INVALID_HANDLE_VALUE;
      }
      g_App.bConnected = FALSE;
      LeaveCriticalSection(&g_PortLock);

      if (g_App.hWnd != NULL)
        PostMessageW(g_App.hWnd, WM_DLP_CONNECTION_CHANGED, 0, 0);
      if (g_hStopEvent != NULL) {
        if (WaitForSingleObject(g_hStopEvent, 1500) == WAIT_OBJECT_0)
          break;
      } else {
        Sleep(1500);
      }
    }
  }

  EnterCriticalSection(&g_PortLock);
  if (g_App.hPort != INVALID_HANDLE_VALUE) {
    CloseHandle(g_App.hPort);
    g_App.hPort = INVALID_HANDLE_VALUE;
  }
  g_App.bConnected = FALSE;
  LeaveCriticalSection(&g_PortLock);

  CloseHandle(ovlp.hEvent);
  return 0;
}

//
// VẼ HÌNH CHỮ NHẬT BO TRÒN (ROUNDED RECTANGLE)
//
void DrawRoundedRect(Graphics &g, Brush *brush, Pen *pen, int x, int y, int w,
                     int h, int r) {
  if (w <= 0 || h <= 0)
    return;
  GraphicsPath path;
  path.AddArc(x, y, r, r, 180, 90);
  path.AddArc(x + w - r, y, r, r, 270, 90);
  path.AddArc(x + w - r, y + h - r, r, r, 0, 90);
  path.AddArc(x, y + h - r, r, r, 90, 90);
  path.CloseFigure();

  if (brush)
    g.FillPath(brush, &path);
  if (pen)
    g.DrawPath(pen, &path);
}

//
// VẼ TOGGLE SWITCH PHONG CÁCH FLUENT
//
void DrawToggleSwitch(Graphics &g, int x, int y, BOOL bChecked, RECT *outRect) {
  int width = 56;
  int height = 28;

  if (outRect) {
    outRect->left = x;
    outRect->top = y;
    outRect->right = x + width;
    outRect->bottom = y + height;
  }

  g.SetSmoothingMode(SmoothingModeAntiAlias);

  GraphicsPath path;
  path.AddArc(x, y, height, height, 90, 180);
  path.AddArc(x + width - height, y, height, height, 270, 180);
  path.CloseFigure();

  if (bChecked) {
    SolidBrush bgBrush(Palette::Success); // Emerald Green
    g.FillPath(&bgBrush, &path);

    Pen borderPen(Palette::Success, 1.5f);
    g.DrawPath(&borderPen, &path);

    SolidBrush knobBrush(Palette::White);
    g.FillEllipse(&knobBrush, x + width - height + 3, y + 3, height - 6,
                  height - 6);
  } else {
    SolidBrush bgBrush(Palette::Border); // Slate Gray
    g.FillPath(&bgBrush, &path);

    Pen borderPen(Palette::TextMuted, 1.5f);
    g.DrawPath(&borderPen, &path);

    SolidBrush knobBrush(Palette::TextMuted);
    g.FillEllipse(&knobBrush, x + 3, y + 3, height - 6, height - 6);
  }
}

//
// VẼ THANH DUNG LƯỢNG Ổ ĐĨA
//
void DrawStorageBar(Graphics &g, int x, int y, int w, int h, ULONGLONG total,
                    ULONGLONG free) {
  if (total == 0)
    return;

  ULONGLONG used = total - free;
  float ratio = (float)((double)used / (double)total);
  if (ratio < 0.0f)
    ratio = 0.0f;
  if (ratio > 1.0f)
    ratio = 1.0f;

  SolidBrush bgBrush(Palette::Border);
  DrawRoundedRect(g, &bgBrush, NULL, x, y, w, h, 4);

  int fillW = (int)(w * ratio);
  if (fillW > 4) {
    Color barColor = (ratio > 0.9f) ? Palette::Danger : Palette::Primary;
    SolidBrush fillBrush(barColor);
    DrawRoundedRect(g, &fillBrush, NULL, x, y, fillW, h, 4);
  }
}

//
// VẼ BIỂU TƯỢNG USB VECTOR
//
void DrawUsbIcon(Graphics &g, int x, int y, int size, BOOL isProtected) {
  g.SetSmoothingMode(SmoothingModeAntiAlias);

  Color bodyColor = isProtected ? Palette::Success : Palette::Border;
  SolidBrush bodyBrush(bodyColor);
  Pen borderPen(isProtected ? Palette::Success : Palette::TextMuted, 1.5f);
  DrawRoundedRect(g, &bodyBrush, &borderPen, x + 4, y + 12, size - 8, size - 16,
                  5);

  SolidBrush plugBrush(Palette::TextSecondary);
  DrawRoundedRect(g, &plugBrush, NULL, x + 9, y + 4, size - 18, 9, 2);

  SolidBrush holeBrush(Palette::SurfaceSubtle);
  g.FillRectangle(&holeBrush, x + 12, y + 6, 3, 3);
  g.FillRectangle(&holeBrush, x + size - 16, y + 6, 3, 3);

  SolidBrush ledBrush(isProtected ? Palette::White : Palette::TextMuted);
  g.FillEllipse(&ledBrush, x + (size / 2) - 3, y + 22, 6, 6);
}

//
// VẼ BIỂU TƯỢNG CHIẾC KHIÊN BẢO VỆ
//
void DrawShieldIcon(Graphics &g, int x, int y, int size, Color fillCol,
                    Color penCol) {
  g.SetSmoothingMode(SmoothingModeAntiAlias);

  REAL rx = (REAL)x;
  REAL ry = (REAL)y;
  REAL rw = (REAL)size;
  REAL rh = (REAL)size;

  GraphicsPath shieldPath;
  shieldPath.AddLine(rx, ry, rx + rw, ry);
  shieldPath.AddLine(rx + rw, ry, rx + rw, ry + (rh * 0.45f));
  shieldPath.AddBezier(PointF(rx + rw, ry + (rh * 0.45f)),
                       PointF(rx + rw - 2.0f, ry + rh - 2.0f),
                       PointF(rx + rw / 2.0f, ry + rh),
                       PointF(rx + rw / 2.0f, ry + rh));
  shieldPath.AddBezier(
      PointF(rx + rw / 2.0f, ry + rh), PointF(rx + 2.0f, ry + rh - 2.0f),
      PointF(rx, ry + (rh * 0.45f)), PointF(rx, ry + (rh * 0.45f)));
  shieldPath.CloseFigure();

  SolidBrush fill(fillCol);
  g.FillPath(&fill, &shieldPath);

  Pen border(penCol, 1.6f);
  g.DrawPath(&border, &shieldPath);

  // Dấu kiểm tra bên trong khiên
  Pen check(Palette::White, 2.0f);
  check.SetStartCap(LineCapRound);
  check.SetEndCap(LineCapRound);
  g.DrawLine(&check, rx + (rw * 0.28f), ry + (rh * 0.48f), rx + (rw * 0.45f),
             ry + (rh * 0.68f));
  g.DrawLine(&check, rx + (rw * 0.45f), ry + (rh * 0.68f), rx + (rw * 0.74f),
             ry + (rh * 0.32f));
}

//
// VẼ NÚT BẤM HIỆN ĐẠI (ACTION BUTTON)
//
void DrawModernButton(Graphics &g, int x, int y, int w, int h,
                      const WCHAR *text, Color bgCol, Color borderCol,
                      Color textCol, RECT *outRect) {
  if (outRect) {
    outRect->left = x;
    outRect->top = y;
    outRect->right = x + w;
    outRect->bottom = y + h;
  }

  SolidBrush bg(bgCol);
  Pen pen(borderCol, 1.2f);
  DrawRoundedRect(g, &bg, &pen, x, y, w, h, 6);

  Font btnFont(L"Segoe UI", 12, FontStyleBold, UnitPixel);
  SolidBrush tBrush(textCol);
  StringFormat sf;
  sf.SetAlignment(StringAlignmentCenter);
  sf.SetLineAlignment(StringAlignmentCenter);

  RectF rf((REAL)x, (REAL)y, (REAL)w, (REAL)h);
  g.DrawString(text, -1, &btnFont, rf, &sf, &tBrush);
}

//
// VẼ HUY HIỆU PHÂN QUYỀN USB WHITELIST (PERMISSION BADGE)
//
void DrawPermissionBadge(Graphics &g, int x, int y, ULONG perm, BOOL approved) {
  Font badgeFont(L"Segoe UI", 9, FontStyleBold, UnitPixel);
  StringFormat sf;
  sf.SetAlignment(StringAlignmentCenter);
  sf.SetLineAlignment(StringAlignmentCenter);

  if (!approved) {
    int w = 92;
    int h = 20;
    SolidBrush bg(Palette::SurfaceSubtle);
    Pen pen(Palette::Border, 1.0f);
    DrawRoundedRect(g, &bg, &pen, x, y, w, h, 4);
    SolidBrush txt(Palette::TextMuted);
    RectF rf((REAL)x, (REAL)y, (REAL)w, (REAL)h);
    g.DrawString(L"CHƯA DUYỆT", -1, &badgeFont, rf, &sf, &txt);
    return;
  }

  if (perm == DlpF5PermReadWrite) {
    int w = 158;
    int h = 20;
    SolidBrush bg(Palette::PermReadWriteBg);
    Pen pen(Palette::PermReadWriteBorder, 1.2f);
    DrawRoundedRect(g, &bg, &pen, x, y, w, h, 4);
    SolidBrush txt(Palette::PermReadWriteText);
    RectF rf((REAL)x, (REAL)y, (REAL)w, (REAL)h);
    g.DrawString(L"✓ ĐỌC & GHI (VĂN PHÒNG)", -1, &badgeFont, rf, &sf, &txt);
  } else if (perm == DlpF5PermFull) {
    int w = 158;
    int h = 20;
    SolidBrush bg(Palette::PermFullBg);
    Pen pen(Palette::PermFullBorder, 1.2f);
    DrawRoundedRect(g, &bg, &pen, x, y, w, h, 4);
    SolidBrush txt(Palette::PermFullText);
    RectF rf((REAL)x, (REAL)y, (REAL)w, (REAL)h);
    g.DrawString(L"★ TOÀN QUYỀN (IT ADMIN)", -1, &badgeFont, rf, &sf, &txt);
  } else {
    int w = 138;
    int h = 20;
    SolidBrush bg(Palette::PermReadOnlyBg);
    Pen pen(Palette::PermReadOnlyBorder, 1.2f);
    DrawRoundedRect(g, &bg, &pen, x, y, w, h, 4);
    SolidBrush txt(Palette::PermReadOnlyText);
    RectF rf((REAL)x, (REAL)y, (REAL)w, (REAL)h);
    g.DrawString(L"👁 CHỈ ĐỌC (READ-ONLY)", -1, &badgeFont, rf, &sf, &txt);
  }
}

//
// VẼ GIAO DIỆN CHÍNH (ONPAINT)
//
void OnPaint(HWND hWnd) {
  PAINTSTRUCT ps;
  HDC hdc = BeginPaint(hWnd, &ps);

  RECT clientRect;
  GetClientRect(hWnd, &clientRect);
  int width = clientRect.right - clientRect.left;
  int height = clientRect.bottom - clientRect.top;

  if (IsIconic(hWnd) || width <= 0 || height <= 0) {
    EndPaint(hWnd, &ps);
    return;
  }

  SetRectEmpty(&g_App.MasterToggleRect);
  SetRectEmpty(&g_App.ExecToggleRect);
  SetRectEmpty(&g_App.F5ToggleRect);
  SetRectEmpty(&g_App.F5ManageNavRect);
  SetRectEmpty(&g_App.F5PagePrevRect);
  SetRectEmpty(&g_App.F5PageNextRect);
  SetRectEmpty(&g_App.BtnOpenLogFile);
  SetRectEmpty(&g_App.BtnClearLogs);
  for (int i = 0; i < MAX_USB_DEVICES; ++i) {
    SetRectEmpty(&g_App.UsbList[i].CardRect);
    SetRectEmpty(&g_App.UsbList[i].OpenBtnRect);
    SetRectEmpty(&g_App.UsbList[i].F5ApprovalBtnRect);
  }

  HDC memDC = CreateCompatibleDC(hdc);
  HBITMAP memBitmap =
      (memDC != NULL) ? CreateCompatibleBitmap(hdc, width, height) : NULL;
  if (memDC == NULL || memBitmap == NULL) {
    if (memBitmap != NULL)
      DeleteObject(memBitmap);
    if (memDC != NULL)
      DeleteDC(memDC);
    EndPaint(hWnd, &ps);
    return;
  }
  HBITMAP oldBitmap = (HBITMAP)SelectObject(memDC, memBitmap);

  {
    Graphics g(memDC);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    // Main canvas and persistent navigation rail.
    SolidBrush bgBrush(Palette::Canvas);
    g.FillRectangle(&bgBrush, 0, 0, width, height);
    const int sidebarWidth = 214;
    SolidBrush sidebarBrush(Palette::Sidebar);
    g.FillRectangle(&sidebarBrush, 0, 0, sidebarWidth, height);

    Font titleFont(L"Segoe UI", 20, FontStyleBold, UnitPixel);
    Font subFont(L"Segoe UI", 12, FontStyleRegular, UnitPixel);
    Font sectionFont(L"Segoe UI", 14, FontStyleBold, UnitPixel);
    Font cardTitleFont(L"Segoe UI", 14, FontStyleBold, UnitPixel);
    Font bodyFont(L"Segoe UI", 12, FontStyleRegular, UnitPixel);
    Font boldFont(L"Segoe UI", 12, FontStyleBold, UnitPixel);
    Font badgeFont(L"Segoe UI", 10, FontStyleBold, UnitPixel);
    Font codeFont(L"Consolas", 10, FontStyleRegular, UnitPixel);

    int marginX = sidebarWidth + 28;
    int contentW = width - marginX - 28;
    int curY = 86;
    const int footY = height - 24;
    SolidBrush textWhite(Palette::Text);
    SolidBrush textMuted(Palette::TextMuted);

    StringFormat clipEllipsis;
    clipEllipsis.SetTrimming(StringTrimmingEllipsisCharacter);
    clipEllipsis.SetFormatFlags(StringFormatFlagsNoWrap);

    // Simple navigation heading; the product logo is intentionally omitted.
    SolidBrush sidebarText(Palette::SidebarText);
    SolidBrush sidebarMuted(Palette::SidebarMuted);
    Pen sideSeparator(Palette::SidebarHover, 1.0f);
    Font sideHeadingFont(L"Segoe UI", 9, FontStyleBold, UnitPixel);
    g.DrawString(L"ĐIỀU HƯỚNG", -1, &sideHeadingFont, PointF(22.0f, 20.0f),
                 &sidebarMuted);
    g.DrawLine(&sideSeparator, 16, 42, sidebarWidth - 16, 42);

    const WCHAR *tabNames[4] = {L"Tổng quan & USB", L"USB Whitelist",
                                L"Phạm vi bảo vệ", L"Nhật ký kiểm toán"};
    const int navX = 12;
    const int navW = sidebarWidth - 24;
    const int navH = 46;
    const int navGap = 8;
    const int navTop = 58;
    for (int i = 0; i < 4; i++) {
      int ny = navTop + i * (navH + navGap);
      SetRect(&g_App.TabRects[i], navX, ny, navX + navW, ny + navH);
      const BOOL active = (g_App.CurrentTab == i);
      if (active) {
        SolidBrush activeBrush(Palette::SidebarHover);
        DrawRoundedRect(g, &activeBrush, NULL, navX, ny, navW, navH, 10);
        SolidBrush activeLine(Palette::Primary);
        DrawRoundedRect(g, &activeLine, NULL, navX, ny + 8, 3, navH - 16, 2);
      }
      SolidBrush markBrush(active ? Palette::Primary : Palette::SidebarHover);
      DrawRoundedRect(g, &markBrush, NULL, navX + 12, ny + 15, 16, 16, 4);
      Font navFont(L"Segoe UI", 12, active ? FontStyleBold : FontStyleRegular,
                   UnitPixel);
      SolidBrush navBrush(active ? Palette::SidebarText
                                 : Palette::SidebarMuted);
      g.DrawString(tabNames[i], -1, &navFont,
                   PointF((REAL)(navX + 36), (REAL)(ny + 14)), &navBrush);
    }

    // Status sidebar: always show ALL THREE independent feature switches.
    // Never let F5 hide F1/F2, and never report an OFF state when IPC is lost.
    int sideStatusY = height - 142;
    Pen sideStatusBorder(Palette::SidebarHover, 1.0f);
    DrawRoundedRect(g, &sidebarBrush, &sideStatusBorder, 12, sideStatusY, navW,
                    120, 10);
    SolidBrush driverDot(g_App.bConnected ? Palette::Success : Palette::Danger);
    g.FillEllipse(&driverDot, 26.0f, (REAL)(sideStatusY + 16), 8.0f, 8.0f);
    Font sideStatusFont(L"Segoe UI", 10, FontStyleBold, UnitPixel);
    g.DrawString(
        g_App.bConnected ? L"Driver đã kết nối" : L"Driver mất kết nối", -1,
        &sideStatusFont, PointF(42.0f, (REAL)(sideStatusY + 12)), &sidebarText);
    const WCHAR *f1Status =
        !g_App.bConnected || !g_App.F1PolicyKnown
            ? L"F1 Chống ghi: Chưa rõ"
            : (g_App.MasterDlpEnabled ? L"F1 Chống ghi: BẬT"
                                      : L"F1 Chống ghi: TẮT");
    const WCHAR *f2Status =
        !g_App.bConnected || !g_App.F2PolicyKnown
            ? L"F2 Chặn thực thi: Chưa rõ"
            : (g_App.ExecBlockEnabled ? L"F2 Chặn thực thi: BẬT"
                                      : L"F2 Chặn thực thi: TẮT");
    const WCHAR *f5Status =
        !g_App.bConnected
            ? L"F5 Whitelist: Chưa rõ"
            : (!g_App.F5Supported ? L"F5 Whitelist: Chưa rõ"
                                  : (g_App.F5Mode == DlpF5Enforce
                                         ? L"F5 Whitelist: BẬT"
                                         : (g_App.F5Mode == DlpF5Audit
                                                ? L"F5 Whitelist: Audit"
                                                : L"F5 Whitelist: TẮT")));
    Font sidePolicyFont(L"Segoe UI", 11, FontStyleRegular, UnitPixel);
    g.DrawString(f1Status, -1, &sidePolicyFont,
                 PointF(26.0f, (REAL)(sideStatusY + 43)), &sidebarText);
    g.DrawString(f2Status, -1, &sidePolicyFont,
                 PointF(26.0f, (REAL)(sideStatusY + 65)), &sidebarText);
    g.DrawString(f5Status, -1, &sidePolicyFont,
                 PointF(26.0f, (REAL)(sideStatusY + 87)), &sidebarText);

    // Page heading and global actions.
    const WCHAR *pageTitles[4] = {
        L"Tổng quan & Thiết bị USB", L"USB Whitelist — Phê duyệt thiết bị",
        L"Phạm vi & Chính sách bảo vệ", L"Nhật ký kiểm toán (Audit Logs)"};
    const WCHAR *pageSubtitles[4] = {
        L"Giám sát thiết bị USB và kích hoạt chính sách bảo vệ tập trung",
        L"Danh sách USB đang cắm, thêm hoặc xóa thiết bị được phép sử dụng",
        L"Quy định chi tiết các quyền truy cập và hành vi bị chặn trên USB",
        L"Lịch sử các sự kiện vi phạm được ghi nhận thời gian thực từ Kernel"};
    g.DrawString(pageTitles[g_App.CurrentTab], -1, &titleFont,
                 PointF((REAL)marginX, 14.0f), &textWhite);
    g.DrawString(pageSubtitles[g_App.CurrentTab], -1, &subFont,
                 PointF((REAL)marginX, 46.0f), &textMuted);

    int headRight = width - 28;
    const int pillH = 32;
    const int refreshW = 104;
    headRight -= refreshW;
    DrawModernButton(g, headRight, 20, refreshW, pillH, L"Quét lại USB",
                     Palette::Surface, Palette::Border, Palette::TextSecondary,
                     &g_App.BtnRefresh);
    headRight -= 12;
    const int statusW = 170;
    headRight -= statusW;
    if (g_App.bConnected) {
      DrawModernButton(g, headRight, 20, statusW, pillH, L"Driver đã kết nối",
                       Palette::SuccessSoft, Palette::Success, Palette::Success,
                       NULL);
      SetRect(&g_App.BtnReconnect, 0, 0, 0, 0);
    } else {
      DrawModernButton(g, headRight, 20, statusW, pillH, L"Kết nối lại driver",
                       Palette::DangerSoft, Palette::Danger,
                       Palette::DangerText, &g_App.BtnReconnect);
    }
    Pen headerDivider(Palette::Border, 1.0f);
    g.DrawLine(&headerDivider, marginX, 74, width - 28, 74);

    //
    // 4. NỘI DUNG TỪNG TAB
    //
    if (g_App.CurrentTab == 0) {
      // ==========================================
      // TAB 0: TỔNG QUAN & QUẢN LÝ THIẾT BỊ USB
      // ==========================================
      const BOOL f1Known = g_App.bConnected && g_App.F1PolicyKnown;
      const BOOL f2Known = g_App.bConnected && g_App.F2PolicyKnown;
      const BOOL f5Known = g_App.bConnected && g_App.F5Supported;

      // A. One global policy is shared by all USB volumes.
      int masterH = 66;
      SolidBrush masterBg(Palette::Surface);
      Pen masterBorder((f1Known && g_App.MasterDlpEnabled) ? Palette::Success
                                                           : Palette::Border,
                       1.5f);
      DrawRoundedRect(g, &masterBg, &masterBorder, marginX, curY, contentW,
                      masterH, 10);

      g.DrawString(L"CHÍNH SÁCH BẢO VỆ USB TẦNG KERNEL", -1, &cardTitleFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 9)), &textWhite);

      SolidBrush mSub(Palette::TextMuted);
      g.DrawString(
          L"Chế độ hiện tại: CHỐNG GHI USB (READ-ONLY) (Cho phép mở và đọc "
          L"file; chặn lưu, ghi đè, tạo file tạm và xóa).\n"
          L"Được bảo vệ trực tiếp bởi Minifilter Driver (Altitude 370050).",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 28)), &mSub);

      // Nút gạt Master
      int swX = marginX + contentW - 74;
      int swY = curY + 14;
      DrawToggleSwitch(g, swX, swY, f1Known && g_App.MasterDlpEnabled,
                       &g_App.MasterToggleRect);

      // Nhãn BẬT/TẮT
      Font badgeF(L"Segoe UI", 9, FontStyleBold, UnitPixel);
      StringFormat sfC;
      sfC.SetAlignment(StringAlignmentCenter);
      RectF swLabelRect((REAL)(swX - 10), (REAL)(swY + 30), 76.0f, 16.0f);
      if (!g_App.bConnected) {
        SolidBrush offB(Palette::Warning);
        g.DrawString(L"CHƯA KẾT NỐI", -1, &badgeF, swLabelRect, &sfC, &offB);
      } else if (!g_App.F1PolicyKnown) {
        SolidBrush offB(Palette::Warning);
        g.DrawString(L"CHƯA RÕ", -1, &badgeF, swLabelRect, &sfC, &offB);
      } else if (g_App.MasterDlpEnabled) {
        SolidBrush onB(Palette::Success);
        g.DrawString(L"ĐANG BẬT", -1, &badgeF, swLabelRect, &sfC, &onB);
      } else {
        SolidBrush offB(Palette::TextMuted);
        g.DrawString(L"ĐÃ TẮT", -1, &badgeF, swLabelRect, &sfC, &offB);
      }

      curY += masterH + 8;

      // A2. Feature 2: Unified Execution Protection (Công tắc độc lập với
      // Read-Only)
      int modeCardH = 82;
      SolidBrush modeCardBg(Palette::Surface);
      Pen modeCardBorder((f2Known && g_App.ExecBlockEnabled) ? Palette::Success
                                                             : Palette::Border,
                         1.5f);
      DrawRoundedRect(g, &modeCardBg, &modeCardBorder, marginX, curY, contentW,
                      modeCardH, 10);

      SolidBrush modeTitle(Palette::Text);
      RectF f2TitleRect((REAL)(marginX + 18), (REAL)(curY + 8),
                        (REAL)(contentW - 340), 20.0f);
      g.DrawString(L"BẢO VỆ CHẶN THỰC THI USB (FEATURE 2)", -1, &cardTitleFont,
                   f2TitleRect, &clipEllipsis, &modeTitle);

      SolidBrush modeDesc(Palette::TextMuted);
      g.DrawString(
          L"• PE Guard: Chặn file thực thi nhị phân (.exe, .com, .scr) từ "
          L"USB.\n"
          L"• Script Guard: Chặn CMD/PowerShell/WSH chạy script (.bat, .cmd, "
          L".ps1, .vbs, .js) trên USB.\n"
          L"• Application Policy: AppLocker (%HOT%) kiểm soát installer "
          L"(.msi) và runtime packages.",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 28)),
          &modeDesc);

      int execSwX = marginX + contentW - 74;
      int execSwY = curY + 20;
      DrawToggleSwitch(g, execSwX, execSwY, f2Known && g_App.ExecBlockEnabled,
                       &g_App.ExecToggleRect);

      RectF execSwLabelRect((REAL)(execSwX - 10), (REAL)(execSwY + 30), 76.0f,
                            16.0f);
      if (!g_App.bConnected) {
        SolidBrush offB(Palette::Warning);
        g.DrawString(L"CHƯA KẾT NỐI", -1, &badgeF, execSwLabelRect, &sfC,
                     &offB);
      } else if (!g_App.F2PolicyKnown) {
        SolidBrush offB(Palette::Warning);
        g.DrawString(L"CHƯA RÕ", -1, &badgeF, execSwLabelRect, &sfC, &offB);
      } else if (g_App.ExecBlockEnabled) {
        SolidBrush onB(Palette::Success);
        g.DrawString(L"ĐANG BẬT", -1, &badgeF, execSwLabelRect, &sfC, &onB);
      } else {
        SolidBrush offB(Palette::TextMuted);
        g.DrawString(L"ĐÃ TẮT", -1, &badgeF, execSwLabelRect, &sfC, &offB);
      }

      // Hiển thị số lần chặn do Kernel báo về (phân tách PE và Script)
      WCHAR execCounterText[128];
      StringCchPrintfW(execCounterText, ARRAYSIZE(execCounterText),
                       L"Chặn PE: %ld | Chặn Script: %ld",
                       g_App.ExecDeniedProcessCount,
                       g_App.ExecDeniedScriptCount);
      RectF execCounterRect((REAL)(marginX + contentW - 310), (REAL)(curY + 8),
                            222.0f, 18.0f);
      g.DrawString(execCounterText, -1, &subFont, execCounterRect, &sfC,
                   &modeDesc);

      curY += modeCardH + 8;

      // F5 co cong tac rieng tren Tong quan (dong nhat voi F1/F2).
      // Danh sach phe duyet USB van duoc quan ly trong tab USB Whitelist.
      const int f5CardH = 68;
      SolidBrush f5Bg(Palette::Surface);
      Pen f5Border((f5Known && g_App.F5Mode == DlpF5Enforce) ? Palette::Success
                                                             : Palette::Border,
                   1.5f);
      DrawRoundedRect(g, &f5Bg, &f5Border, marginX, curY, contentW, f5CardH,
                      10);
      g.DrawString(L"FEATURE 5 — USB WHITELIST", -1, &cardTitleFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 10)), &modeTitle);
      WCHAR f5Count[176];
      if (f5Known) {
        StringCchPrintfW(
            f5Count, ARRAYSIZE(f5Count), L"%lu USB đã duyệt | F5: %s",
            g_App.F5ApprovalCount,
            g_App.F5Mode == DlpF5Enforce
                ? L"BẬT"
                : (g_App.F5Mode == DlpF5Audit ? L"AUDIT" : L"TẮT"));
      } else {
        StringCchCopyW(f5Count, ARRAYSIZE(f5Count),
                       L"Chưa đọc được trạng thái USB Whitelist từ Kernel");
      }
      g.DrawString(f5Count, -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 34)), &modeDesc);
      DrawModernButton(g, marginX + contentW - 308, curY + 19, 177, 30,
                       L"Quản lý whitelist", Palette::PrimarySoft,
                       Palette::Primary, Palette::Primary,
                       &g_App.F5ManageNavRect);
      const int f5SwX = marginX + contentW - 74;
      const int f5SwY = curY + 12;
      DrawToggleSwitch(g, f5SwX, f5SwY, f5Known && g_App.F5Mode == DlpF5Enforce,
                       &g_App.F5ToggleRect);
      Font f5BadgeFont(L"Segoe UI", 9, FontStyleBold, UnitPixel);
      SolidBrush f5SwitchText(
          (f5Known && g_App.F5Mode == DlpF5Enforce)
              ? Palette::Success
              : (!f5Known ? Palette::Warning : Palette::TextMuted));
      RectF f5SwLabelRect((REAL)(f5SwX - 10), (REAL)(f5SwY + 30), 76.0f, 16.0f);
      g.DrawString(!g_App.bConnected ? L"CHƯA KẾT NỐI"
                                     : (!g_App.F5Supported
                                            ? L"CHƯA RÕ"
                                            : (g_App.F5Mode == DlpF5Enforce
                                                   ? L"ĐANG BẬT"
                                                   : (g_App.F5Mode == DlpF5Audit
                                                          ? L"AUDIT"
                                                          : L"ĐÃ TẮT"))),
                   -1, &f5BadgeFont, f5SwLabelRect, &sfC, &f5SwitchText);

      curY += f5CardH + 10;

      // B. Danh sách thiết bị USB
      WCHAR secTitle[128];
      StringCchPrintfW(secTitle, 128, L"Thiết bị USB đang kết nối (%d)",
                       g_App.UsbCount);
      SolidBrush secColor(Palette::TextSecondary);
      g.DrawString(secTitle, -1, &sectionFont,
                   PointF((REAL)marginX, (REAL)curY), &secColor);

      curY += 22;

      const int alertH = 68;
      if (g_App.UsbCount == 0) {
        int emptyH = 82;
        SolidBrush emptyBg(Palette::SurfaceSubtle);
        Pen emptyPen(Palette::Border, 1.0f);
        DrawRoundedRect(g, &emptyBg, &emptyPen, marginX, curY, contentW, emptyH,
                        8);

        DrawUsbIcon(g, marginX + 20, curY + 19, 44, FALSE);

        SolidBrush eTitle(Palette::TextSecondary);
        g.DrawString(
            L"Chưa phát hiện thiết bị lưu trữ USB nào đang cắm vào máy tính",
            -1, &cardTitleFont, PointF((REAL)(marginX + 76), (REAL)(curY + 18)),
            &eTitle);

        SolidBrush eSub(Palette::TextMuted);
        g.DrawString(
            L"Hãy cắm ổ USB Flash Drive vào máy ảo. Ứng dụng sẽ tự động "
            L"nhận diện và bảo vệ ngay lập tức.",
            -1, &subFont, PointF((REAL)(marginX + 76), (REAL)(curY + 42)),
            &eSub);

        curY += emptyH + 10;
      } else {
        const int cardH = 74;
        const int cardStep = cardH + 8;
        const int availableForUsb =
            max(cardStep, (footY - 8 - alertH - 8) - curY);
        int maxVisibleCards = 4;
        if (g_App.UsbCount * cardStep > availableForUsb) {
          maxVisibleCards = max(1, (availableForUsb - 20) / cardStep);
          if (maxVisibleCards > 4)
            maxVisibleCards = 4;
        }
        int visibleUsbCount = min(g_App.UsbCount, maxVisibleCards);
        for (int i = 0; i < visibleUsbCount; i++) {
          UsbDeviceInfo &dev = g_App.UsbList[i];
          const BOOL isProtected = f1Known && g_App.MasterDlpEnabled;

          SetRect(&dev.CardRect, marginX, curY, marginX + contentW,
                  curY + cardH);

          SolidBrush cBg(Palette::Surface);
          Pen cPen(isProtected ? Palette::Success : Palette::Border, 1.2f);
          DrawRoundedRect(g, &cBg, &cPen, marginX, curY, contentW, cardH, 10);

          DrawUsbIcon(g, marginX + 16, curY + 14, 44, isProtected);

          // Tên USB & File System
          RectF nameRect((REAL)(marginX + 74), (REAL)(curY + 9),
                         (REAL)max(120, contentW - 380), 20.0f);
          g.DrawString(dev.DisplayName, -1, &cardTitleFont, nameRect,
                       &clipEllipsis, &textWhite);

          // Thông tin dung lượng và định dạng
          WCHAR capBuf[128];
          if (dev.TotalBytes != 0) {
            double usedGB = (double)(dev.TotalBytes - dev.FreeBytes) /
                            (1024.0 * 1024.0 * 1024.0);
            double totalGB =
                (double)dev.TotalBytes / (1024.0 * 1024.0 * 1024.0);
            StringCchPrintfW(capBuf, ARRAYSIZE(capBuf),
                             L"Định dạng: %s • Đã dùng %.1f / %.1f GB",
                             dev.FileSystem, usedGB, totalGB);
          } else {
            StringCchPrintfW(
                capBuf, ARRAYSIZE(capBuf),
                L"USB đã kết nối • Không đọc được thông tin dung lượng");
          }

          SolidBrush capTxt(Palette::TextMuted);
          RectF capRect((REAL)(marginX + 74), (REAL)(curY + 30),
                        (REAL)max(120, contentW - 380), 18.0f);
          g.DrawString(capBuf, -1, &subFont, capRect, &clipEllipsis, &capTxt);

          // Thanh tiến trình dung lượng
          if (dev.TotalBytes != 0) {
            DrawStorageBar(g, marginX + 74, curY + 52, 210, 6, dev.TotalBytes,
                           dev.FreeBytes);
          }

          const WCHAR *usbPolicy =
              !g_App.bConnected ? L"CHƯA XÁC NHẬN"
              : (f5Known && g_App.F5Mode == DlpF5Enforce)
                  ? (dev.F5Approved
                         ? (dev.F5Permission == DlpF5PermReadWrite
                                ? L"ĐÃ DUYỆT: ĐỌC/GHI"
                                : (dev.F5Permission == DlpF5PermFull
                                       ? L"ĐÃ DUYỆT: TOÀN QUYỀN"
                                       : L"ĐÃ DUYỆT: CHỈ ĐỌC"))
                         : L"CHƯA DUYỆT")
                  : (!g_App.F1PolicyKnown
                         ? L"CHƯA RÕ"
                         : (g_App.MasterDlpEnabled ? L"CHỐNG GHI: ON"
                                                   : L"CHỐNG GHI: OFF"));
          const Color policyBg =
              !g_App.bConnected
                  ? Palette::WarningSoft
                  : ((f5Known && g_App.F5Mode == DlpF5Enforce)
                         ? (dev.F5Approved
                                ? (dev.F5Permission == DlpF5PermFull
                                       ? Palette::PermFullBg
                                       : (dev.F5Permission == DlpF5PermReadWrite
                                              ? Palette::PermReadWriteBg
                                              : Palette::PermReadOnlyBg))
                                : Palette::DangerSoft)
                         : (!g_App.F1PolicyKnown
                                ? Palette::WarningSoft
                                : (g_App.MasterDlpEnabled
                                       ? Palette::SuccessSoft
                                       : Palette::SurfaceSubtle)));
          const Color policyFg =
              !g_App.bConnected
                  ? Palette::Warning
                  : ((f5Known && g_App.F5Mode == DlpF5Enforce)
                         ? (dev.F5Approved
                                ? (dev.F5Permission == DlpF5PermFull
                                       ? Palette::PermFullText
                                       : (dev.F5Permission == DlpF5PermReadWrite
                                              ? Palette::PermReadWriteText
                                              : Palette::PermReadOnlyText))
                                : Palette::Danger)
                         : (!g_App.F1PolicyKnown ? Palette::Warning
                                                 : (g_App.MasterDlpEnabled
                                                        ? Palette::Success
                                                        : Palette::TextMuted)));
          // Trang Tong quan chi xem thiet bi va mo Explorer.
          SetRectEmpty(&dev.F5ApprovalBtnRect);
          DrawModernButton(g, marginX + contentW - 165, curY + 23, 148, 28,
                           usbPolicy, policyBg, policyBg, policyFg, NULL);
          DrawModernButton(g, marginX + contentW - 315, curY + 23, 140, 28,
                           L"Mở USB (Explorer)", Palette::PrimarySoft,
                           Palette::Border, Palette::Primary,
                           &dev.OpenBtnRect);

          curY += cardStep;
        }
        if (g_App.UsbCount > visibleUsbCount) {
          WCHAR moreUsb[96];
          StringCchPrintfW(moreUsb, ARRAYSIZE(moreUsb),
                           L"Còn %d thiết bị USB khác đang kết nối.",
                           g_App.UsbCount - visibleUsbCount);
          SolidBrush moreText(Palette::TextMuted);
          g.DrawString(moreUsb, -1, &subFont, PointF((REAL)marginX, (REAL)curY),
                       &moreText);
          curY += 20;
        }
      }

      // C. Cảnh báo vi phạm gần nhất
      SolidBrush alBg(g_App.HasBlockedEvent ? Palette::DangerSoft
                                            : Palette::SurfaceSubtle);
      Pen alPen(g_App.HasBlockedEvent ? Palette::Danger : Palette::Border,
                1.0f);
      DrawRoundedRect(g, &alBg, &alPen, marginX, curY, contentW, alertH, 8);

      if (g_App.HasBlockedEvent) {
        SolidBrush rTitle(Palette::Danger);
        WCHAR alTitle[128];
        StringCchPrintfW(alTitle, 128, L"Mới nhất · %s · Đã chặn truy cập USB",
                         g_App.LastEvent.TimeStr);
        g.DrawString(alTitle, -1, &boldFont,
                     PointF((REAL)(marginX + 16), (REAL)(curY + 8)), &rTitle);

        WCHAR alDetail[256];
        StringCchPrintfW(alDetail, 256, L"%s (PID %u) · %s · %s",
                         g_App.LastEvent.ProcessName, g_App.LastEvent.ProcessId,
                         g_App.LastEvent.ActionStr, g_App.LastEvent.FileName);
        SolidBrush rBody(Palette::DangerText);
        RectF detailRect((REAL)(marginX + 16), (REAL)(curY + 27),
                         (REAL)(contentW - 32), 18.0f);
        g.DrawString(alDetail, -1, &subFont, detailRect, &clipEllipsis, &rBody);

        SolidBrush rNote(Palette::TextMuted);
        g.DrawString(L"→ Đã tự động lưu vào DlpEvents.log. Chuyển sang tab "
                     L"'Nhật ký kiểm toán' để xem chi tiết.",
                     -1, &subFont,
                     PointF((REAL)(marginX + 16), (REAL)(curY + 46)), &rNote);
      } else {
        const WCHAR *currentPolicy =
            (!g_App.bConnected || !g_App.F1PolicyKnown)
                ? L"Chưa xác nhận trạng thái bảo vệ"
                : (g_App.MasterDlpEnabled
                       ? L"Bảo vệ USB đang bật (Chặn ghi/sửa/xóa)"
                       : L"Bảo vệ USB đang tắt");
        const Color currentColor =
            (!g_App.bConnected || !g_App.F1PolicyKnown)
                ? Palette::Warning
                : (g_App.MasterDlpEnabled ? Palette::Success
                                          : Palette::Warning);
        SolidBrush sTitle(currentColor);
        g.DrawString(currentPolicy, -1, &boldFont,
                     PointF((REAL)(marginX + 16), (REAL)(curY + 12)), &sTitle);

        SolidBrush sSub(Palette::TextMuted);
        g.DrawString(
            g_App.bConnected
                ? L"Chưa có sự kiện bị chặn trong phiên này. Chi tiết sẽ xuất "
                  L"hiện tại đây và trong Nhật ký."
                : L"Kết nối driver để xác nhận và áp dụng chính sách bảo vệ "
                  L"USB.",
            -1, &subFont, PointF((REAL)(marginX + 16), (REAL)(curY + 34)),
            &sSub);
      }

    } else if (g_App.CurrentTab == 1) {
      // TAB 1: QUAN LY USB WHITELIST RIENG, KHONG TRON VOI F1/F2.
      const BOOL f5Known = g_App.bConnected && g_App.F5Supported;
      const int f5PolicyH = 112;
      SolidBrush f5Bg(Palette::Surface);
      Pen f5Border((f5Known && g_App.F5Mode == DlpF5Enforce) ? Palette::Success
                                                             : Palette::Border,
                   1.5f);
      DrawRoundedRect(g, &f5Bg, &f5Border, marginX, curY, contentW, f5PolicyH,
                      10);
      g.DrawString(L"BẢO VỆ USB WHITELIST — FEATURE 5", -1, &cardTitleFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 10)), &textWhite);
      SolidBrush f5Text(Palette::TextMuted);
      WCHAR f5Summary[144];
      StringCchPrintfW(f5Summary, ARRAYSIZE(f5Summary),
                       L"Đã phê duyệt: %lu thiết bị  |  USB đang cắm: %d",
                       g_App.F5ApprovalCount, g_App.UsbCount);
      g.DrawString(f5Summary, -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 34)), &f5Text);
      g.DrawString(
          L"Chọn USB bên dưới để thêm hoặc xóa khỏi danh sách được phép.", -1,
          &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 57)), &f5Text);
      RectF noteRect((REAL)(marginX + 18), (REAL)(curY + 80),
                     (REAL)(contentW - 36), 20.0f);
      g.DrawString(g_App.F5ActionNote[0] != L'\0' ? g_App.F5ActionNote
                   : (f5Known && g_App.F5Mode == DlpF5Enforce &&
                      g_App.F5ApprovalCount == 0)
                       ? L"Whitelist trống: các USB chưa được duyệt sẽ "
                         L"bị chặn truy cập."
                       : L"Công tắc USB Whitelist nằm ở trang Tổng quan.",
                   -1, &subFont, noteRect, &clipEllipsis, &f5Text);
      Font f5BadgeFont(L"Segoe UI", 9, FontStyleBold, UnitPixel);
      SolidBrush f5SwitchText(
          (f5Known && g_App.F5Mode == DlpF5Enforce)
              ? Palette::Success
              : (!f5Known ? Palette::Warning : Palette::TextMuted));
      g.DrawString(!f5Known
                       ? L"F5: CHƯA RÕ"
                       : (g_App.F5Mode == DlpF5Enforce
                              ? L"F5: ĐANG BẬT"
                              : (g_App.F5Mode == DlpF5Audit ? L"F5: AUDIT"
                                                            : L"F5: ĐÃ TẮT")),
                   -1, &f5BadgeFont,
                   PointF((REAL)(marginX + contentW - 120), (REAL)(curY + 14)),
                   &f5SwitchText);
      curY += f5PolicyH + 12;

      WCHAR connectedTitle[128];
      StringCchPrintfW(connectedTitle, ARRAYSIZE(connectedTitle),
                       L"USB đang kết nối (%d)", g_App.UsbCount);
      g.DrawString(connectedTitle, -1, &sectionFont,
                   PointF((REAL)marginX, (REAL)curY), &textWhite);
      curY += 24;

      if (g_App.UsbCount == 0) {
        SetRectEmpty(&g_App.F5PagePrevRect);
        SetRectEmpty(&g_App.F5PageNextRect);
        SolidBrush emptyBg(Palette::SurfaceSubtle);
        Pen emptyBorder(Palette::Border, 1.0f);
        DrawRoundedRect(g, &emptyBg, &emptyBorder, marginX, curY, contentW, 96,
                        10);
        DrawUsbIcon(g, marginX + 18, curY + 24, 46, FALSE);
        g.DrawString(L"Chưa có USB nào đang cắm", -1, &cardTitleFont,
                     PointF((REAL)(marginX + 82), (REAL)(curY + 21)),
                     &textWhite);
        g.DrawString(L"Cắm USB vào máy, danh sách sẽ tự xuất hiện tại đây.", -1,
                     &subFont, PointF((REAL)(marginX + 82), (REAL)(curY + 49)),
                     &f5Text);
      } else {
        const int pageCount = (g_App.UsbCount + 3) / 4;
        if (g_App.F5ListPage < 0 || g_App.F5ListPage >= pageCount)
          g_App.F5ListPage = 0;
        const int startIndex = g_App.F5ListPage * 4;
        const int endIndex = min(startIndex + 4, g_App.UsbCount);
        for (int i = startIndex; i < endIndex; ++i) {
          UsbDeviceInfo &dev = g_App.UsbList[i];
          const int rowH = 82;
          SolidBrush rowBg(Palette::Surface);
          Pen rowBorder(dev.F5Approved ? Palette::Success : Palette::Border,
                        1.2f);
          DrawRoundedRect(g, &rowBg, &rowBorder, marginX, curY, contentW, rowH,
                          10);
          DrawUsbIcon(g, marginX + 16, curY + 18, 46, dev.F5Approved);
          RectF nameRect((REAL)(marginX + 76), (REAL)(curY + 10),
                         (REAL)max(120, contentW - 404), 20.0f);
          g.DrawString(dev.DisplayName, -1, &cardTitleFont, nameRect,
                       &clipEllipsis, &textWhite);
          const auto row =
              GetUsbWhitelistRow(dev, f5Known, g_App.F5DiscoveryTimedOut);

          // Huy hiệu phân quyền và trạng thái
          DrawPermissionBadge(g, marginX + 76, curY + 32, dev.F5Permission, dev.F5Approved);
          const int badgeW = dev.F5Approved
                                 ? (dev.F5Permission == DlpF5PermReadOnly ? 144 : 164)
                                 : 98;
          g.DrawString(row.status, -1, &subFont,
                       PointF((REAL)(marginX + 76 + badgeW), (REAL)(curY + 34)),
                       &f5Text);

          // Thông tin dung lượng và định dạng
          if (dev.TotalBytes != 0) {
            DrawStorageBar(g, marginX + 76, curY + 58, 140, 5, dev.TotalBytes,
                           dev.FreeBytes);
            double usedGB = (double)(dev.TotalBytes - dev.FreeBytes) /
                            (1024.0 * 1024.0 * 1024.0);
            double totalGB =
                (double)dev.TotalBytes / (1024.0 * 1024.0 * 1024.0);
            WCHAR capBuf[96];
            StringCchPrintfW(capBuf, ARRAYSIZE(capBuf),
                             L"Dùng %.1f / %.1f GB • %s", usedGB, totalGB,
                             dev.FileSystem);
            Font capFont(L"Segoe UI", 9, FontStyleRegular, UnitPixel);
            g.DrawString(capBuf, -1, &capFont,
                         PointF((REAL)(marginX + 224), (REAL)(curY + 54)),
                         &f5Text);
          } else {
            Font capFont(L"Segoe UI", 9, FontStyleRegular, UnitPixel);
            g.DrawString(L"Chưa xác định dung lượng", -1, &capFont,
                         PointF((REAL)(marginX + 76), (REAL)(curY + 54)),
                         &f5Text);
          }

          const bool active = row.action != UsbWhitelistAction::Wait;
          const Color btnBg = active
                                  ? (dev.F5Approved ? Palette::PrimarySoft
                                                    : Palette::SuccessSoft)
                                  : Palette::SurfaceSubtle;
          const Color btnBorder = active ? (dev.F5Approved ? Palette::Primary
                                                           : Palette::Success)
                                         : Palette::Border;
          const Color btnFg = active ? (dev.F5Approved ? Palette::Primary
                                                       : Palette::Success)
                                     : Palette::TextMuted;
          DrawModernButton(
              g, marginX + contentW - 316, curY + 26, 145, 30, row.button,
              btnBg, btnBorder, btnFg,
              active ? &dev.F5ApprovalBtnRect : nullptr);
          DrawModernButton(g, marginX + contentW - 157, curY + 26, 140, 30,
                           L"Mở USB", Palette::PrimarySoft, Palette::Border,
                           Palette::Primary, &dev.OpenBtnRect);
          curY += rowH + 8;
        }
        if (pageCount > 1) {
          WCHAR pageText[72];
          StringCchPrintfW(pageText, ARRAYSIZE(pageText), L"Trang %d/%d",
                           g_App.F5ListPage + 1, pageCount);
          g.DrawString(pageText, -1, &subFont,
                       PointF((REAL)marginX, (REAL)(curY + 6)), &f5Text);
          DrawModernButton(g, marginX + contentW - 240, curY, 104, 28,
                           L"Trang trước", Palette::Surface, Palette::Primary,
                           Palette::Primary, &g_App.F5PagePrevRect);
          DrawModernButton(g, marginX + contentW - 126, curY, 110, 28,
                           L"Trang sau", Palette::Surface, Palette::Primary,
                           Palette::Primary, &g_App.F5PageNextRect);
        } else {
          SetRectEmpty(&g_App.F5PagePrevRect);
          SetRectEmpty(&g_App.F5PageNextRect);
        }
      }

    } else if (g_App.CurrentTab == 2) {
      // ==========================================
      // TAB 2: PHẠM VI & CHÍNH SÁCH BẢO VỆ (SECURITY SCOPE)
      // ==========================================

      // Card 1: Các thao tác ĐƯỢC PHÉP
      int allowedCardH = 124;
      SolidBrush allowBg(Palette::Surface);
      Pen allowPen(Palette::Success, 1.2f);
      DrawRoundedRect(g, &allowBg, &allowPen, marginX, curY, contentW,
                      allowedCardH, 8);

      SolidBrush allowTitle(Palette::Success);
      g.DrawString(L"THAO TÁC ĐƯỢC PHÉP (ALLOWED)", -1, &cardTitleFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 10)),
                   &allowTitle);

      SolidBrush allowBody(Palette::TextSecondary);
      g.DrawString(L"• Cho phép mở ổ đĩa USB trong Windows File Explorer "
                   L"(E:\\, F:\\...) và duyệt cây thư mục.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 34)), &allowBody);
      g.DrawString(L"• Cho phép mở và đọc file trên USB bằng Word, Excel, VS "
                   L"Code, Notepad và mọi ứng dụng khác.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 54)), &allowBody);
      g.DrawString(L"• Cho phép chỉnh sửa nội dung trong bộ nhớ RAM của ứng "
                   L"dụng khi đang làm việc.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 74)), &allowBody);
      g.DrawString(L"• Cho phép 'Save As' (Lưu tệp bản sao) từ USB sang các ổ "
                   L"đĩa cục bộ trên máy tính (C:\\, D:\\...).",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 94)), &allowBody);

      curY += allowedCardH + 10;

      // Card 2: Các thao tác BỊ CHẶN TUYỆT ĐỐI (BLOCKED)
      int blockCardH = 166;
      SolidBrush blockBg(Palette::Surface);
      Pen blockPen(Palette::Danger, 1.2f);
      DrawRoundedRect(g, &blockBg, &blockPen, marginX, curY, contentW,
                      blockCardH, 8);

      SolidBrush blockTitle(Palette::Danger);
      g.DrawString(L"THAO TÁC BỊ CHẶN TUYỆT ĐỐI TẦNG KERNEL "
                   L"(STATUS_MEDIA_WRITE_PROTECTED)",
                   -1, &cardTitleFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 10)),
                   &blockTitle);

      SolidBrush blockBody(Palette::TextSecondary);
      g.DrawString(L"• CHẶN LƯU VÀO USB (Ctrl + S): Chặn hoàn toàn thao tác "
                   L"ghi lại dữ liệu đã sửa vào file trên USB.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 34)), &blockBody);
      g.DrawString(L"• CHẶN TỰ ĐỘNG LƯU (AutoSave): Chặn mọi tiến trình ứng "
                   L"dụng ngầm cố gắng lưu tự động lên USB.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 54)), &blockBody);
      g.DrawString(L"• CHẶN SAVE AS SANG USB: Chặn lưu file mới hoặc tạo bản "
                   L"sao vào bất kỳ thư mục nào trên USB.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 74)), &blockBody);
      g.DrawString(L"• CHẶN GHI ĐÈ FILE CŨ: Chặn mở với cờ FILE_OVERWRITE / "
                   L"FILE_SUPERSEDE và chặn thu hẹp kích thước file.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 94)), &blockBody);
      g.DrawString(L"• CHẶN TẠO FILE TẠM TRÊN USB: Chặn ứng dụng tạo các tệp "
                   L"tin tạm (.tmp, ~$xxx) trên phân vùng USB.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 114)),
                   &blockBody);
      g.DrawString(L"• CHẶN ĐỔI TÊN & XÓA: Chặn đổi tên (SetRenameInfo) hoặc "
                   L"xóa file/thư mục (SetDispositionInfo).",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 134)),
                   &blockBody);

      curY += blockCardH + 10;

      // Card 2b (V3.3): Cơ chế Chặn thực thi USB (Unified USB Execution
      // Protection)
      int execCardH = 102;
      SolidBrush execBg(Palette::Surface);
      Pen execPen(Palette::Primary, 1.2f);
      DrawRoundedRect(g, &execBg, &execPen, marginX, curY, contentW, execCardH,
                      8);

      SolidBrush execTitle(Palette::Primary);
      g.DrawString(L"CHÍNH SÁCH CHẶN THỰC THI USB (FEATURE 2 — UNIFIED "
                   L"EXECUTION PROTECTION)",
                   -1, &cardTitleFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 10)), &execTitle);

      SolidBrush execBody(Palette::TextSecondary);
      g.DrawString(
          L"• PE Execution Guard (Kernel): Chặn khởi tạo tiến trình nhị phân "
          L"(.exe, .com, .scr) từ USB qua PsSetCreateProcessNotifyRoutineEx.",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 34)),
          &execBody);
      g.DrawString(
          L"• Script Host Guard (Minifilter): Nhận diện và chặn CMD / "
          L"PowerShell / WSH mở file script (.bat, .cmd, .ps1, .vbs, .js) "
          L"trên USB.",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 54)),
          &execBody);
      g.DrawString(L"• Application Policy (AppLocker): Hạn chế installer "
                   L"(.msi, .msp) và module theo biến đường dẫn %HOT% và "
                   L"%REMOVABLE%.",
                   -1, &subFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 74)), &execBody);

      curY += execCardH + 10;

      // Card 2c: Phân quyền chi tiết USB Whitelist (Feature 5)
      int permCardH = 104;
      SolidBrush permBg(Palette::Surface);
      Pen permPen(Palette::PermReadWriteBorder, 1.2f);
      DrawRoundedRect(g, &permBg, &permPen, marginX, curY, contentW, permCardH, 8);

      SolidBrush permTitle(Palette::Success);
      g.DrawString(L"CHÍNH SÁCH PHÂN QUYỀN USB WHITELIST (FEATURE 5 GRANULAR PERMISSIONS)",
                   -1, &cardTitleFont,
                   PointF((REAL)(marginX + 18), (REAL)(curY + 10)), &permTitle);

      SolidBrush permBody(Palette::TextSecondary);
      g.DrawString(
          L"• Quyền Chỉ đọc (Read-Only): Cho phép mount ổ đĩa USB; F1 Chống ghi và F2 Chặn thực thi vẫn bảo vệ tối đa.",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 34)), &permBody);
      g.DrawString(
          L"• Quyền Đọc & Ghi (Read-Write) [Khuyên dùng]: Cho phép lưu và sửa file văn phòng; F2 VẪN CHẶN file thực thi và script chống mã độc.",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 54)), &permBody);
      g.DrawString(
          L"• Quyền Toàn quyền (Full Access): Dành riêng cho IT / Quản trị viên, miễn trừ kiểm soát F1 & F2 để cài đặt và chạy phần mềm.",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 74)), &permBody);

      curY += permCardH + 10;

      // Card 3: Cơ chế kỹ thuật Minifilter
      int techCardH = 68;
      SolidBrush techBg(Palette::SurfaceSubtle);
      Pen techPen(Palette::Border, 1.0f);
      DrawRoundedRect(g, &techBg, &techPen, marginX, curY, contentW, techCardH,
                      8);

      SolidBrush techTitle(Palette::Text);
      g.DrawString(L"Cơ chế bảo vệ Minifilter Driver (Altitude 370050)", -1,
                   &boldFont, PointF((REAL)(marginX + 18), (REAL)(curY + 10)),
                   &techTitle);
      SolidBrush techBody(Palette::TextMuted);
      g.DrawString(
          L"Driver chặn lọc tại Pre-Create / Pre-Write / Pre-SetInfo / "
          L"Pre-Read / Pre-FSCTL.\nMọi hành vi vi phạm sẽ bị chặn ngay lập tức "
          L"và ghi nhận vào Nhật ký kiểm toán thời gian thực.",
          -1, &subFont, PointF((REAL)(marginX + 18), (REAL)(curY + 30)),
          &techBody);

    } else if (g_App.CurrentTab == 3) {
      // ==========================================
      // TAB 3: NHẬT KÝ KIỂM TOÁN (AUDIT LOGS)
      // ==========================================

      SolidBrush secColor(Palette::TextMuted);
      WCHAR logSecTitle[128];
      StringCchPrintfW(logSecTitle, 128, L"Sự kiện gần đây (%d)",
                       g_App.EventCount);
      g.DrawString(logSecTitle, -1, &sectionFont,
                   PointF((REAL)marginX, (REAL)curY), &secColor);

      // Nút Mở File Log vật lý & Xóa log
      int logBtnW = 160;
      int logBtnH = 26;
      int logBtnX = marginX + contentW - logBtnW;
      DrawModernButton(g, logBtnX, curY - 4, logBtnW, logBtnH,
                       L"↗ Mở File DlpEvents.log", Palette::Border,
                       Palette::Primary, Palette::Primary,
                       &g_App.BtnOpenLogFile);

      logBtnX -= 110;
      DrawModernButton(g, logBtnX, curY - 4, 100, logBtnH, L"✕ Xóa hiển thị",
                       Palette::Border, Palette::TextMuted,
                       Palette::TextSecondary, &g_App.BtnClearLogs);

      curY += 28;

      // BẢNG DANH SÁCH SỰ KIỆN
      int tableH = 340;
      SolidBrush tableBg(Palette::SurfaceSubtle);
      Pen tablePen(Palette::Border, 1.0f);
      DrawRoundedRect(g, &tableBg, &tablePen, marginX, curY, contentW, tableH,
                      8);

      // Header bảng
      SolidBrush thBg(Palette::SurfaceSubtle);
      g.FillRectangle(&thBg, marginX, curY, contentW, 28);
      g.DrawLine(&tablePen, marginX, curY + 28, marginX + contentW, curY + 28);

      SolidBrush thText(Palette::TextMuted);
      const int procX = marginX + 88;
      const int procW = (contentW * 24) / 100;
      const int fileX = procX + procW + 12;
      const int fileW = (contentW * 29) / 100;
      const int actionX = fileX + fileW + 12;
      const int actionW = marginX + contentW - 12 - actionX;
      g.DrawString(L"GIỜ", -1, &badgeFont,
                   PointF((REAL)(marginX + 12), (REAL)(curY + 8)), &thText);
      g.DrawString(L"TIẾN TRÌNH", -1, &badgeFont,
                   PointF((REAL)procX, (REAL)(curY + 8)), &thText);
      g.DrawString(L"FILE", -1, &badgeFont,
                   PointF((REAL)fileX, (REAL)(curY + 8)), &thText);
      g.DrawString(L"HÀNH VI · KẾT QUẢ", -1, &badgeFont,
                   PointF((REAL)actionX, (REAL)(curY + 8)), &thText);
      StringFormat rowFormat;
      rowFormat.SetTrimming(StringTrimmingEllipsisCharacter);
      rowFormat.SetFormatFlags(StringFormatFlagsNoWrap);

      int rowY = curY + 30;

      if (g_App.EventCount == 0) {
        SolidBrush noEv(Palette::TextMuted);
        g.DrawString(
            L"Chưa có sự kiện nào được ghi nhận. Khi driver chặn tạo, ghi, "
            L"sửa, đổi tên hoặc xóa file trên USB, thông tin sẽ hiển thị tại "
            L"đây.",
            -1, &subFont, PointF((REAL)(marginX + 16), (REAL)(curY + 60)),
            &noEv);
      } else {
        int displayCount = (g_App.EventCount > 9) ? 9 : g_App.EventCount;
        for (int i = 0; i < displayCount; i++) {
          BlockEvent &ev = g_App.EventHistory[i];

          if (i % 2 == 1) {
            SolidBrush altBg(Palette::SurfaceSubtle);
            g.FillRectangle(&altBg, marginX + 1, rowY, contentW - 2, 32);
          }

          // Giờ
          SolidBrush timeTxt(Palette::TextMuted);
          g.DrawString(ev.TimeStr, -1, &codeFont,
                       PointF((REAL)(marginX + 12), (REAL)(rowY + 8)),
                       &timeTxt);

          // Tiến trình
          WCHAR procBuf[160];
          StringCchPrintfW(procBuf, ARRAYSIZE(procBuf), L"%s (%u)",
                           ev.ProcessName, ev.ProcessId);
          SolidBrush procTxt(Palette::Text);
          RectF procRect((REAL)procX, (REAL)(rowY + 6), (REAL)procW, 22.0f);
          g.DrawString(procBuf, -1, &boldFont, procRect, &rowFormat, &procTxt);

          // File
          SolidBrush fileTxt(Palette::TextSecondary);
          RectF fileRect((REAL)fileX, (REAL)(rowY + 6), (REAL)fileW, 22.0f);
          g.DrawString(ev.FileName, -1, &subFont, fileRect, &rowFormat,
                       &fileTxt);

          // Kết quả: Huy hiệu phân loại sự kiện (F1, F2-PE, F2-Script, F5-Whitelist)
          const BOOL isF2Script = (wcsstr(ev.ActionStr, L"Script") != NULL);
          const BOOL isF2Pe = (wcsstr(ev.ActionStr, L"PE") != NULL || wcsstr(ev.ActionStr, L"thực thi") != NULL);
          const BOOL isF5 = (wcsstr(ev.ActionStr, L"Whitelist") != NULL || wcsstr(ev.ActionStr, L"whitelist") != NULL);

          Color tagBg = Palette::DangerSoft;
          Color tagFg = Palette::Danger;
          const WCHAR *tagText = L"F1 CHỐNG GHI";
          if (isF2Pe) {
            tagBg = Palette::DangerSoft;
            tagFg = Palette::Danger;
            tagText = L"F2 CHẶN PE";
          } else if (isF2Script) {
            tagBg = Palette::WarningSoft;
            tagFg = Palette::Warning;
            tagText = L"F2 SCRIPT";
          } else if (isF5) {
            tagBg = Palette::PrimarySoft;
            tagFg = Palette::Primary;
            tagText = L"F5 WHITELIST";
          } else if (!ev.IsViolation) {
            tagBg = Palette::SuccessSoft;
            tagFg = Palette::Success;
            tagText = L"HỢP LỆ";
          }

          int tagW = 94;
          SolidBrush tBg(tagBg);
          Pen tBorder(tagFg, 1.0f);
          DrawRoundedRect(g, &tBg, &tBorder, actionX, rowY + 5, tagW, 20, 4);

          Font tagFont(L"Segoe UI", 9, FontStyleBold, UnitPixel);
          SolidBrush tFg(tagFg);
          StringFormat sfC;
          sfC.SetAlignment(StringAlignmentCenter);
          sfC.SetLineAlignment(StringAlignmentCenter);
          RectF tagRect((REAL)actionX, (REAL)(rowY + 5), (REAL)tagW, 20.0f);
          g.DrawString(tagText, -1, &tagFont, tagRect, &sfC, &tFg);

          // Chi tiết hành vi và kết quả
          SolidBrush resTxt(ev.IsViolation ? Palette::TextSecondary : Palette::Success);
          WCHAR actionResult[160];
          StringCchPrintfW(actionResult, ARRAYSIZE(actionResult), L"%s · %s",
                           ev.ActionStr, ev.ResultStr);
          RectF actionRect((REAL)(actionX + tagW + 8), (REAL)(rowY + 6),
                           (REAL)(actionW - tagW - 8), 22.0f);
          g.DrawString(actionResult, -1, &subFont, actionRect, &rowFormat,
                       &resTxt);

          rowY += 34;
        }
      }
    }

    //
    // 5. FOOTER STATUS BAR
    //
    SolidBrush footColor(Palette::TextMuted);
    g.DrawString(
        L"Bảo vệ USB • Log được lưu trong thư mục ứng dụng: DlpEvents.log", -1,
        &subFont, PointF((REAL)marginX, (REAL)footY), &footColor);
  }

  BitBlt(hdc, 0, 0, width, height, memDC, 0, 0, SRCCOPY);

  SelectObject(memDC, oldBitmap);
  DeleteObject(memBitmap);
  DeleteDC(memDC);

  EndPaint(hWnd, &ps);
}

//
// XỬ LÝ NHẤP CHUỘT (ONLBUTTONDOWN)
//
static void ToggleF5FromOverview(HWND hWnd) {
  if (!g_App.bConnected || !g_App.F5Supported) {
    MessageBoxW(hWnd,
                L"Driver chưa hỗ trợ USB Whitelist. Hãy cài lại bản "
                L"Kernel và GUI cùng phiên bản.",
                L"Không thể bật USB Whitelist", MB_ICONWARNING);
    return;
  }
  ULONG nextMode = g_App.F5Mode == DlpF5Enforce ? DlpF5Disabled : DlpF5Enforce;
  // Allow an empty whitelist: Enforce must deny every in-scope USB until
  // an administrator approves one. Kernel still validates SystemRoot and
  // persists the mode atomically; never silently enable on GUI startup.
  if (!SendF5ModeToDriver(nextMode)) {
    MessageBoxW(hWnd,
                L"Không thể cập nhật công tắc USB Whitelist. Kiểm tra "
                L"driver và thử lại.",
                L"Không cập nhật được", MB_ICONERROR);
    return;
  }
  RefreshF5UsbStates();
  InvalidateRect(hWnd, NULL, FALSE);
}

// A confirmation dialog can dispatch timers and device changes. Keep a copy
// of the selected identity and re-inspect the same target before mutation.
static void HandleUsbWhitelistClick(HWND hWnd, UsbDeviceInfo selected) {
  using Action = UsbWhitelistAction;
  const auto displayed =
      GetUsbWhitelistRow(selected, TRUE, g_App.F5DiscoveryTimedOut).action;
  if (displayed == Action::Wait)
    return;

  WCHAR identity[DLP_F5_ID_CHARS] = {};
  StringCchCopyW(identity, ARRAYSIZE(identity), selected.F5Identity);

  WCHAR *note = g_App.F5ActionNote;
  const size_t cap = ARRAYSIZE(g_App.F5ActionNote);
  if (!InspectF5UsbDevice(selected)) {
    StringCchPrintfW(note, cap,
                     L"%c: Chưa truy vấn được volume. Hãy quét lại USB.",
                     selected.DriveLetter);
  } else if (displayed !=
                 GetUsbWhitelistRow(selected, TRUE, g_App.F5DiscoveryTimedOut)
                     .action ||
             wcscmp(identity, selected.F5Identity) != 0) {
    StringCchPrintfW(note, cap,
                     L"%c: Thiết bị hoặc trạng thái vừa thay đổi. Hãy kiểm tra "
                     L"lại dòng USB.",
                     selected.DriveLetter);
  } else if (displayed == Action::Retry) {
    if (selected.F5IdentityState != 3 || RetryF5UsbIdentity(selected)) {
      int index = selected.DriveLetter - L'A';
      if (index >= 0 && index < 26) {
        g_App.F5ProbeAttempts[index] = 0;
        g_App.F5ProbeLastTick[index] = 0;
      }
      StringCchPrintfW(note, cap, L"%c: Đã yêu cầu kiểm tra lại định danh.",
                       selected.DriveLetter);
      RefreshUsbDevices();
      BeginF5AutoDiscovery(hWnd);
      return;
    }
    StringCchPrintfW(note, cap,
                     L"%c: Driver chưa chấp nhận yêu cầu nhận diện lại.",
                     selected.DriveLetter);
  } else if (displayed == Action::Revoke) {
    POINT cursorPt = {};
    GetCursorPos(&cursorPt);

    HMENU hMenu = CreatePopupMenu();
    AppendMenuW(hMenu, MF_STRING, 10, L"❌ Xóa whitelist (Thu hồi phê duyệt)");
    AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hMenu, MF_STRING, 1, L"✏️ Đổi quyền: Đọc & Ghi (Làm việc văn phòng - Chặn virus)");
    AppendMenuW(hMenu, MF_STRING, 2, L"✏️ Đổi quyền: Chỉ đọc (Read-Only)");
    AppendMenuW(hMenu, MF_STRING, 3, L"✏️ Đổi quyền: Toàn quyền (IT Full Access)");
    SetForegroundWindow(hWnd);
    int cmd = TrackPopupMenu(hMenu, TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD, cursorPt.x, cursorPt.y, 0, hWnd, NULL);
    DestroyMenu(hMenu);
    if (cmd == 0) return;

    if (cmd == 10) {
      WCHAR error[96] = L"Định danh không hợp lệ.";
      const BOOL approve = FALSE;
      if (!SendF5ApprovalToDriver(identity, approve, 0, g_App.F5Generation, error, ARRAYSIZE(error))) {
        StringCchPrintfW(note, cap, L"%c: %s", selected.DriveLetter, error);
      } else if (!InspectF5UsbDevice(selected) ||
                 selected.F5Origin != DlpF5OriginUsb ||
                 selected.F5IdentityState != 2 ||
                 wcscmp(identity, selected.F5Identity) != 0 ||
                 selected.F5Approved) {
        StringCchPrintfW(note, cap,
                         L"%c: Driver đã nhận lệnh. Chưa xác nhận được kết quả "
                         L"trên USB đã chọn.",
                         selected.DriveLetter);
      } else {
        StringCchPrintfW(note, cap, L"%c: Đã thu hồi phê duyệt USB.", selected.DriveLetter);
      }
    } else {
      ULONG perm = DlpF5PermReadWrite;
      if (cmd == 2) perm = DlpF5PermReadOnly;
      else if (cmd == 3) perm = DlpF5PermFull;

      WCHAR error[96] = L"Lỗi cập nhật.";
      const BOOL approve = TRUE;
      if (!SendF5ApprovalToDriver(identity, approve, perm, g_App.F5Generation, error, ARRAYSIZE(error))) {
        StringCchPrintfW(note, cap, L"%c: %s", selected.DriveLetter, error);
      } else if (!InspectF5UsbDevice(selected) ||
                 selected.F5Origin != DlpF5OriginUsb ||
                 selected.F5IdentityState != 2 ||
                 wcscmp(identity, selected.F5Identity) != 0 ||
                 !selected.F5Approved) {
        StringCchPrintfW(note, cap,
                         L"%c: Driver đã nhận lệnh. Chưa xác nhận được kết quả "
                         L"trên USB đã chọn.",
                         selected.DriveLetter);
      } else {
        StringCchPrintfW(note, cap, L"%c: Đã cập nhật quyền USB thành công.", selected.DriveLetter);
      }
    }
  } else {
    POINT cursorPt = {};
    GetCursorPos(&cursorPt);

    HMENU hMenu = CreatePopupMenu();
    AppendMenuW(hMenu, MF_STRING, 1, L"1. Cho phép Đọc & Ghi (Làm việc văn phòng - Chặn virus) [Khuyên dùng]");
    AppendMenuW(hMenu, MF_STRING, 2, L"2. Chỉ đọc (Read-Only - Chặn ghi & Chặn thực thi)");
    AppendMenuW(hMenu, MF_STRING, 3, L"3. Toàn quyền (IT Full Access - Cho phép cả chạy phần mềm)");
    SetForegroundWindow(hWnd);
    int cmd = TrackPopupMenu(hMenu, TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD, cursorPt.x, cursorPt.y, 0, hWnd, NULL);
    DestroyMenu(hMenu);
    if (cmd == 0) return;

    ULONG perm = DlpF5PermReadWrite;
    if (cmd == 2) perm = DlpF5PermReadOnly;
    else if (cmd == 3) perm = DlpF5PermFull;

    WCHAR error[96] = L"Định danh không hợp lệ.";
    const BOOL approve = TRUE;
    if (!SendF5ApprovalToDriver(identity, approve, perm, g_App.F5Generation, error, ARRAYSIZE(error))) {
      StringCchPrintfW(note, cap, L"%c: %s", selected.DriveLetter, error);
    } else if (!InspectF5UsbDevice(selected) ||
               selected.F5Origin != DlpF5OriginUsb ||
               selected.F5IdentityState != 2 ||
               wcscmp(identity, selected.F5Identity) != 0 ||
               !selected.F5Approved) {
      StringCchPrintfW(note, cap,
                       L"%c: Driver đã nhận lệnh. Chưa xác nhận được kết quả "
                       L"trên USB đã chọn.",
                       selected.DriveLetter);
    } else {
      StringCchPrintfW(note, cap, L"%c: Đã thêm USB vào whitelist thành công.", selected.DriveLetter);
    }
  }
  RefreshUsbDevices(); // Includes PnP state and filesystem metadata after the
                       // change.
}

void OnLButtonDown(HWND hWnd, int x, int y) {
  POINT pt = {x, y};

  // 1. Chuyển Tab điều hướng
  for (int i = 0; i < 4; i++) {
    if (PtInRect(&g_App.TabRects[i], pt)) {
      g_App.CurrentTab = i;
      InvalidateRect(hWnd, NULL, FALSE);
      return;
    }
  }

  // 2. Nút Quét lại USB
  if (PtInRect(&g_App.BtnRefresh, pt)) {
    // Đọc trạng thái hiện tại từ Kernel trước (CLI có thể đã đổi policy),
    // sau đó mới quét USB và khởi động F5 auto-discovery.
    if (g_App.bConnected) {
      QueryDlpPolicyFromDriver();
      QueryExecutionPolicyFromDriver();
      QueryF5PolicyFromDriver();
    }
    RefreshUsbDevices();
    BeginF5AutoDiscovery(hWnd);
    InvalidateRect(hWnd, NULL, FALSE);
    return;
  }

  // 3. Nút Thử lại / Kết nối Driver
  if (PtInRect(&g_App.BtnReconnect, pt)) {
    if (!TryConnectDriver() && g_App.bConnected) {
      QueryDlpPolicyFromDriver();
      QueryExecutionPolicyFromDriver();
      QueryF5PolicyFromDriver();
    }
    RefreshUsbDevices();
    BeginF5AutoDiscovery(hWnd);
    InvalidateRect(hWnd, NULL, FALSE);
    return;
  }

  // ==========================================
  // THAO TÁC TRÊN TAB 0: TỔNG QUAN & USB
  // ==========================================
  if (g_App.CurrentTab == 0) {
    if (PtInRect(&g_App.F5ToggleRect, pt)) {
      ToggleF5FromOverview(hWnd);
      return;
    }
    if (PtInRect(&g_App.F5ManageNavRect, pt)) {
      g_App.CurrentTab = 1;
      RefreshF5UsbStates();
      InvalidateRect(hWnd, NULL, FALSE);
      return;
    }
    for (int i = 0; i < g_App.UsbCount; i++) {
      if (PtInRect(&g_App.UsbList[i].OpenBtnRect, pt)) {
        ShellExecuteW(NULL, L"explore", g_App.UsbList[i].VolumePath, NULL, NULL,
                      SW_SHOWNORMAL);
        return;
      }
    }

    // Master Toggle
    if (PtInRect(&g_App.MasterToggleRect, pt)) {
      if (!g_App.bConnected) {
        MessageBoxW(hWnd,
                    L"Driver chưa kết nối nên chưa thể áp dụng chính sách. Hãy "
                    L"kết nối driver trước.",
                    L"Driver chưa sẵn sàng", MB_ICONWARNING);
        return;
      }
      if (!g_App.F1PolicyKnown && !QueryDlpPolicyFromDriver()) {
        MessageBoxW(hWnd,
                    L"Chưa đọc được trạng thái Feature 1 hiện tại từ Kernel. "
                    L"Hãy thử Quét lại USB.",
                    L"Trạng thái chưa xác định", MB_ICONWARNING);
        InvalidateRect(hWnd, NULL, FALSE);
        return;
      }
      BOOL enable = !g_App.MasterDlpEnabled;
      g_App.BlockFileOpen = FALSE;
      if (!SendDlpPolicyToDriver(enable, FALSE)) {
        MessageBoxW(hWnd,
                    L"Không gửi được chính sách tới driver. Kiểm tra kết nối "
                    L"rồi thử lại.",
                    L"Không cập nhật được", MB_ICONERROR);
        InvalidateRect(hWnd, NULL, FALSE);
        return;
      }
      g_App.MasterDlpEnabled = enable;

      for (int i = 0; i < g_App.UsbCount; i++) {
        g_App.UsbList[i].IsBlocked = g_App.MasterDlpEnabled;
      }

      InvalidateRect(hWnd, NULL, FALSE);
      return;
    }

    // Feature 2 Toggle (USB Execution Protection - Independent Switch)
    if (PtInRect(&g_App.ExecToggleRect, pt)) {
      if (!g_App.bConnected) {
        MessageBoxW(hWnd,
                    L"Driver chưa kết nối nên chưa thể áp dụng chính sách. Hãy "
                    L"kết nối driver trước.",
                    L"Driver chưa sẵn sàng", MB_ICONWARNING);
        return;
      }
      if (!g_App.F2PolicyKnown && !QueryExecutionPolicyFromDriver()) {
        MessageBoxW(hWnd,
                    L"Chưa đọc được trạng thái Feature 2 hiện tại từ Kernel. "
                    L"Hãy thử Quét lại USB.",
                    L"Trạng thái chưa xác định", MB_ICONWARNING);
        InvalidateRect(hWnd, NULL, FALSE);
        return;
      }
      BOOL enable = !g_App.ExecBlockEnabled;
      if (!SendExecutionPolicyToDriver(enable, FALSE)) {
        MessageBoxW(hWnd,
                    L"Không gửi được chính sách Feature 2 tới driver. Kiểm tra "
                    L"kết nối rồi thử lại.",
                    L"Không cập nhật được", MB_ICONERROR);
        InvalidateRect(hWnd, NULL, FALSE);
        return;
      }
      InvalidateRect(hWnd, NULL, FALSE);
      return;
    }
  }

  // TAB 1: Quan ly USB Whitelist rieng; F1/F2 khong doi mode tai day.
  if (g_App.CurrentTab == 1) {
    const int f5PageCount = (g_App.UsbCount + 3) / 4;
    if (f5PageCount > 1 && PtInRect(&g_App.F5PagePrevRect, pt)) {
      if (g_App.F5ListPage > 0)
        --g_App.F5ListPage;
      InvalidateRect(hWnd, NULL, FALSE);
      return;
    }
    if (f5PageCount > 1 && PtInRect(&g_App.F5PageNextRect, pt)) {
      if (g_App.F5ListPage + 1 < f5PageCount)
        ++g_App.F5ListPage;
      InvalidateRect(hWnd, NULL, FALSE);
      return;
    }
    const int firstDevice = g_App.F5ListPage * 4;
    for (int i = firstDevice; i < min(firstDevice + 4, g_App.UsbCount); i++) {
      if (PtInRect(&g_App.UsbList[i].F5ApprovalBtnRect, pt)) {
        if (!g_App.bConnected || !g_App.F5Supported) {
          MessageBoxW(hWnd,
                      L"Kernel đang chạy chưa hỗ trợ F5. Hãy build và nạp "
                      L"Minifilter có Feature 5, sau đó kết nối lại GUI.",
                      L"Chưa có Feature 5", MB_ICONWARNING);
          return;
        }
        HandleUsbWhitelistClick(hWnd, g_App.UsbList[i]);
        InvalidateRect(hWnd, NULL, FALSE);
        return;
      }
      if (PtInRect(&g_App.UsbList[i].OpenBtnRect, pt)) {
        // Mở trực tiếp thư mục gốc USB trong Windows File Explorer
        ShellExecuteW(NULL, L"explore", g_App.UsbList[i].VolumePath, NULL, NULL,
                      SW_SHOWNORMAL);
        return;
      }
    }
  }

  // ==========================================
  // THAO TÁC TRÊN TAB 3: NHẬT KÝ KIỂM TOÁN
  // ==========================================
  if (g_App.CurrentTab == 3) {
    if (PtInRect(&g_App.BtnOpenLogFile, pt)) {
      DWORD attr = GetFileAttributesW(g_App.LogFilePath);
      if (attr == INVALID_FILE_ATTRIBUTES) {
        FILE *fp = NULL;
        if (_wfopen_s(&fp, g_App.LogFilePath, L"w, ccs=UTF-8") == 0 &&
            fp != NULL) {
          fwprintf(fp, L"======================================================"
                       L"==================================\n");
          fwprintf(fp, L"              NHAT KY KIEM TOAN AN TOAN DU LIEU USB - "
                       L"DLP AUDIT LOG                    \n");
          fwprintf(fp, L"======================================================"
                       L"==================================\n");
          fwprintf(fp, L"Che do: CHONG GHI USB (Read-Only - Cho phep doc, "
                       L"chan ghi/sua/doi ten/xoa)\n");
          fwprintf(fp, L"Cac su kien chan ghi (F1), chan thuc thi (F2) va "
                       L"quyen USB (F5) duoc ghi tai day.\n\n");
          fclose(fp);
        }
      }
      ShellExecuteW(hWnd, L"open", L"notepad.exe", g_App.LogFilePath, NULL,
                    SW_SHOWNORMAL);
      return;
    }

    if (PtInRect(&g_App.BtnClearLogs, pt)) {
      g_App.EventCount = 0;
      g_App.HasBlockedEvent = FALSE;
      InvalidateRect(hWnd, NULL, FALSE);
      return;
    }
  }
}

//
// WINDOW PROCEDURE
//
LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
  if (g_wmTaskbarCreated != 0 && msg == g_wmTaskbarCreated) {
    InitTrayIcon(hWnd);
    return 0;
  }

  switch (msg) {
  case WM_GETMINMAXINFO: {
    LPMINMAXINFO limits = (LPMINMAXINFO)lParam;
    limits->ptMinTrackSize.x = 1024;
    limits->ptMinTrackSize.y = 700;
    return 0;
  }

  case WM_SIZE:
    InvalidateRect(hWnd, NULL, TRUE);
    return 0;

  case WM_CREATE: {
    BOOL bDarkMode = FALSE;
    DwmSetWindowAttribute(hWnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &bDarkMode,
                          sizeof(bDarkMode));
    InitTrayIcon(hWnd);
    RefreshUsbDevices();
    return 0;
  }

  case WM_DLP_CONNECTION_CHANGED: {
    if (wParam == 1 && g_App.bConnected) {
      if (!QueryDlpPolicyFromDriver()) {
        EnterCriticalSection(&g_PortLock);
        MarkPortDisconnectedLocked(g_App.hPort);
        LeaveCriticalSection(&g_PortLock);
      } else {
        QueryExecutionPolicyFromDriver();
        QueryF5PolicyFromDriver();
        RtlZeroMemory(g_App.F5ProbeAttempts, sizeof(g_App.F5ProbeAttempts));
        RtlZeroMemory(g_App.F5ProbeLastTick, sizeof(g_App.F5ProbeLastTick));
        RefreshUsbDevices();
        BeginF5AutoDiscovery(hWnd);
      }
    }
    InvalidateRect(hWnd, NULL, FALSE);
    return 0;
  }

  // Tự động nhận diện khi người dùng cắm hoặc rút USB
  case WM_DEVICECHANGE: {
    g_App.F5ActionNote[0] = 0;
    RefreshUsbDevices();
    if (g_App.hWnd == hWnd) {
      if (wParam == DBT_DEVICEREMOVECOMPLETE && g_App.UsbCount == 0) {
        KillTimer(hWnd, IDT_DLP_F5_POLL);
        g_App.F5ScanPollsRemaining = 0;
        g_App.F5DiscoveryTimedOut = FALSE;
      } else {
        BeginF5AutoDiscovery(hWnd);
      }
    }
    InvalidateRect(hWnd, NULL, FALSE);
    return TRUE;
  }

  case WM_TIMER: {
    if (wParam == IDT_DLP_F5_POLL) {
      BOOL stillWaiting = FALSE;
      // A drive letter/volume may become visible later than WM_DEVICECHANGE.
      RefreshUsbDevices();
      if (g_App.bConnected && QueryF5PolicyFromDriver()) {
        RefreshF5UsbStates();
        QueueF5AutoProbes();
        if (g_App.UsbCount == 0)
          stillWaiting = TRUE;
        for (int i = 0; i < g_App.UsbCount; ++i) {
          if (g_App.UsbList[i].F5IdentityState <= 1)
            stillWaiting = TRUE;
        }
      } else {
        // Temporary IPC loss must not silently stop the deadline timer with
        // the misleading permanent 'pending' status.
        stillWaiting = TRUE;
      }
      if (--g_App.F5ScanPollsRemaining <= 0 ||
          (!stillWaiting && g_App.UsbCount > 0)) {
        g_App.F5DiscoveryTimedOut = (stillWaiting && g_App.UsbCount > 0);
        KillTimer(hWnd, IDT_DLP_F5_POLL);
        g_App.F5ScanPollsRemaining = 0;
      }
      InvalidateRect(hWnd, NULL, FALSE);
      return 0;
    }
    break;
  }

  case WM_PAINT:
    OnPaint(hWnd);
    return 0;

  case WM_DLP_NOTIFY_EVENT: {
    PDLP_NOTIFICATION_MSG notify = (PDLP_NOTIFICATION_MSG)lParam;
    if (notify != NULL) {
      ProcessDlpNotification(hWnd, notify);
      free(notify);
    }
    return 0;
  }

  case WM_LBUTTONDOWN:
    OnLButtonDown(hWnd, GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
    return 0;

  case WM_SETCURSOR: {
    POINT pt;
    GetCursorPos(&pt);
    ScreenToClient(hWnd, &pt);

    BOOL bHand = FALSE;
    for (int i = 0; i < 4; i++) {
      if (PtInRect(&g_App.TabRects[i], pt))
        bHand = TRUE;
    }
    if (PtInRect(&g_App.BtnRefresh, pt) || PtInRect(&g_App.BtnReconnect, pt))
      bHand = TRUE;

    if (g_App.CurrentTab == 0) {
      if (PtInRect(&g_App.MasterToggleRect, pt) ||
          PtInRect(&g_App.ExecToggleRect, pt) ||
          PtInRect(&g_App.F5ToggleRect, pt) ||
          PtInRect(&g_App.F5ManageNavRect, pt))
        bHand = TRUE;
      for (int i = 0; i < g_App.UsbCount; i++) {
        if (PtInRect(&g_App.UsbList[i].OpenBtnRect, pt))
          bHand = TRUE;
      }
    } else if (g_App.CurrentTab == 1) {
      if (PtInRect(&g_App.F5PagePrevRect, pt) ||
          PtInRect(&g_App.F5PageNextRect, pt))
        bHand = TRUE;
      const int firstDevice = g_App.F5ListPage * 4;
      for (int i = firstDevice; i < min(firstDevice + 4, g_App.UsbCount); i++) {
        if (PtInRect(&g_App.UsbList[i].OpenBtnRect, pt) ||
            PtInRect(&g_App.UsbList[i].F5ApprovalBtnRect, pt))
          bHand = TRUE;
      }
    } else if (g_App.CurrentTab == 3) {
      if (PtInRect(&g_App.BtnOpenLogFile, pt) ||
          PtInRect(&g_App.BtnClearLogs, pt))
        bHand = TRUE;
    }

    if (bHand) {
      SetCursor(LoadCursor(NULL, IDC_HAND));
      return TRUE;
    }
    break;
  }

  case WM_ERASEBKGND:
    return 1;

  case WM_SYSCOMMAND: {
    if ((wParam & 0xFFF0) == SC_MINIMIZE) {
      ShowWindow(hWnd, SW_MINIMIZE);
      return 0;
    }
    break;
  }

  case WM_CLOSE: {
    DestroyWindow(hWnd);
    return 0;
  }

  case WM_TRAYICON: {
    if (lParam == WM_LBUTTONDBLCLK || lParam == WM_LBUTTONUP) {
      ShowWindow(hWnd, SW_RESTORE);
      SetForegroundWindow(hWnd);
    } else if (lParam == WM_RBUTTONUP) {
      POINT pt;
      GetCursorPos(&pt);
      HMENU hMenu = CreatePopupMenu();
      AppendMenuW(hMenu, MF_STRING, IDM_TRAY_OPEN,
                  L"Mở giao diện điều khiển DLP");
      AppendMenuW(hMenu, MF_STRING, IDM_TRAY_MINIMIZE,
                  L"Thu nhỏ xuống thanh tác vụ");
      AppendMenuW(hMenu, MF_SEPARATOR, 0, NULL);
      AppendMenuW(hMenu, MF_STRING, IDM_TRAY_EXIT,
                  L"Thoát giao diện (Driver vẫn bảo vệ 24/7)");
      SetForegroundWindow(hWnd);
      TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hWnd, NULL);
      DestroyMenu(hMenu);
    }
    return 0;
  }

  case WM_COMMAND: {
    int wmId = LOWORD(wParam);
    if (wmId == IDM_TRAY_OPEN) {
      ShowWindow(hWnd, SW_RESTORE);
      SetForegroundWindow(hWnd);
    } else if (wmId == IDM_TRAY_MINIMIZE) {
      ShowWindow(hWnd, SW_MINIMIZE);
    } else if (wmId == IDM_TRAY_EXIT) {
      DestroyWindow(hWnd);
    }
    return 0;
  }

  case WM_DESTROY:
    KillTimer(hWnd, IDT_DLP_F5_POLL);
    RemoveTrayIcon(hWnd);
    g_App.bRunning = FALSE;
    if (g_hStopEvent != NULL)
      SetEvent(g_hStopEvent);
    if (g_PortLockInit) {
      EnterCriticalSection(&g_PortLock);
      if (g_App.hPort != INVALID_HANDLE_VALUE)
        CancelIoEx(g_App.hPort, NULL);
      LeaveCriticalSection(&g_PortLock);
    }
    if (g_App.hThread != NULL) {
      WaitForSingleObject(g_App.hThread, INFINITE);
      CloseHandle(g_App.hThread);
      g_App.hThread = NULL;
    }
    {
      MSG queued;
      while (PeekMessageW(&queued, hWnd, WM_DLP_NOTIFY_EVENT,
                          WM_DLP_NOTIFY_EVENT, PM_REMOVE)) {
        if (queued.lParam != 0)
          free((void *)queued.lParam);
      }
    }
    g_App.hWnd = NULL;
    PostQuitMessage(0);
    return 0;
  }

  return DefWindowProc(hWnd, msg, wParam, lParam);
}

static HANDLE CreateSingleInstanceMutex(BOOL clientMode, BOOL *alreadyExists) {
  if (alreadyExists != NULL)
    *alreadyExists = FALSE;
  const WCHAR *primaryName = clientMode ? L"Local\\DlpGui_ClientViewer_Mutex"
                                        : L"Global\\DlpGui_Admin_Mutex";
  HANDLE hMutex = CreateMutexW(NULL, TRUE, primaryName);
  DWORD err = GetLastError();
  if (hMutex == NULL && err == ERROR_ACCESS_DENIED && !clientMode) {
    hMutex = CreateMutexW(NULL, TRUE, L"Local\\DlpGui_Admin_Mutex");
    err = GetLastError();
  }
  if (alreadyExists != NULL && err == ERROR_ALREADY_EXISTS)
    *alreadyExists = TRUE;
  return hMutex;
}

//
// WINMAIN ENTRY POINT
//
int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                   LPSTR lpCmdLine, int nCmdShow) {
  UNREFERENCED_PARAMETER(hPrevInstance);
  UNREFERENCED_PARAMETER(lpCmdLine);

  const WCHAR CLASS_NAME[] = L"DlpUsbProtectionClass";

  int argumentCount = 0;
  LPWSTR *arguments = CommandLineToArgvW(GetCommandLineW(), &argumentCount);
  BOOL explicitClientMode = FALSE;
  if (arguments != NULL) {
    for (int i = 1; i < argumentCount; ++i) {
      if (_wcsicmp(arguments[i], L"--client-viewer") == 0)
        explicitClientMode = TRUE;
    }
    LocalFree(arguments);
  }
  g_ClientViewerMode = explicitClientMode || IsReadOnlyClientAccount();

  //
  // SINGLE INSTANCE MUTEX (Tránh trùng lặp khay hệ thống)
  //
  BOOL alreadyExists = FALSE;
  HANDLE hMutex = CreateSingleInstanceMutex(g_ClientViewerMode, &alreadyExists);
  if (alreadyExists) {
    HWND hExisting =
        FindWindowW(g_ClientViewerMode ? USB_VIEWER_CLASS : CLASS_NAME, NULL);
    if (hExisting) {
      ShowWindow(hExisting, SW_RESTORE);
      SetForegroundWindow(hExisting);
    }
    if (hMutex)
      CloseHandle(hMutex);
    return 0;
  }

  GdiplusStartupInput gdiplusStartupInput;
  GdiplusStartup(&g_GdiplusToken, &gdiplusStartupInput, NULL);

  g_wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

  InitializeCriticalSection(&g_PortLock);
  g_PortLockInit = TRUE;

  g_App.hPort = INVALID_HANDLE_VALUE;
  g_App.bRunning = TRUE;
  g_App.bConnected = FALSE;
  g_App.MasterDlpEnabled = TRUE;
  g_App.BlockFileOpen = FALSE;
  g_App.HasBlockedEvent = FALSE;
  g_App.CurrentTab = 0;
  g_App.EventCount = 0;
  g_App.BlockedCount = 0;
  g_App.SelectedUsbIndex = 0;

  GetModuleFileNameW(NULL, g_App.LogFilePath, MAX_PATH);
  PWCHAR pSlash = wcsrchr(g_App.LogFilePath, L'\\');
  if (pSlash) {
    *(pSlash + 1) = L'\0';
    StringCchCatW(g_App.LogFilePath, MAX_PATH, L"DlpEvents.log");
  } else {
    StringCchCopyW(g_App.LogFilePath, MAX_PATH, L"DlpEvents.log");
  }

  WNDCLASSEX wc = {0};
  wc.cbSize = sizeof(WNDCLASSEX);
  wc.lpfnWndProc = WndProc;
  wc.hInstance = hInstance;
  wc.lpszClassName = CLASS_NAME;
  wc.hIcon = LoadIcon(NULL, IDI_SHIELD);
  if (!wc.hIcon)
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
  wc.hIconSm = LoadIcon(NULL, IDI_SHIELD);
  if (!wc.hIconSm)
    wc.hIconSm = LoadIcon(NULL, IDI_APPLICATION);
  wc.hCursor = LoadCursor(NULL, IDC_ARROW);
  wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);

  RegisterClassEx(&wc);

  WNDCLASSEXW viewerClass = {0};
  viewerClass.cbSize = sizeof(viewerClass);
  viewerClass.lpfnWndProc = UsbViewerWndProc;
  viewerClass.hInstance = hInstance;
  viewerClass.lpszClassName = USB_VIEWER_CLASS;
  viewerClass.hCursor = LoadCursor(NULL, IDC_ARROW);
  viewerClass.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
  RegisterClassExW(&viewerClass);

  if (g_ClientViewerMode) {
    RefreshUsbDevices();
    if (g_App.UsbCount > 0) {
      StringCchCopyW(g_Viewer.Root, ARRAYSIZE(g_Viewer.Root),
                     g_App.UsbList[0].VolumePath);
      StringCchCopyW(g_Viewer.Current, ARRAYSIZE(g_Viewer.Current),
                     g_Viewer.Root);
    }
    int screenWClient = GetSystemMetrics(SM_CXSCREEN);
    int screenHClient = GetSystemMetrics(SM_CYSCREEN);
    int clientW = min(1180, max(900, screenWClient - 64));
    int clientH = min(820, max(640, screenHClient - 80));
    HWND clientWnd = CreateWindowExW(
        WS_EX_APPWINDOW, USB_VIEWER_CLASS, L"DLP · Chế độ xem USB chỉ đọc",
        WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX, (screenWClient - clientW) / 2,
        (screenHClient - clientH) / 2, clientW, clientH, NULL, NULL, hInstance,
        NULL);
    if (clientWnd == NULL) {
      if (g_PortLockInit) {
        DeleteCriticalSection(&g_PortLock);
        g_PortLockInit = FALSE;
      }
      if (hMutex) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
      }
      GdiplusShutdown(g_GdiplusToken);
      return 1;
    }
    ShowWindow(clientWnd, SW_SHOW);
    UpdateWindow(clientWnd);
    MSG clientMsg;
    while (GetMessageW(&clientMsg, NULL, 0, 0) > 0) {
      TranslateMessage(&clientMsg);
      DispatchMessageW(&clientMsg);
    }
    if (g_PortLockInit) {
      DeleteCriticalSection(&g_PortLock);
      g_PortLockInit = FALSE;
    }
    if (hMutex) {
      ReleaseMutex(hMutex);
      CloseHandle(hMutex);
    }
    GdiplusShutdown(g_GdiplusToken);
    return (int)clientMsg.wParam;
  }

  // Spacious, resizable desktop layout for the navigation rail and dashboard.
  int screenW = GetSystemMetrics(SM_CXSCREEN);
  int screenH = GetSystemMetrics(SM_CYSCREEN);
  int winW = (screenW >= 1240) ? 1180 : max(1024, screenW - 48);
  int winH = (screenH >= 860) ? 800 : max(700, screenH - 68);
  int posX = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
  int posY = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

  HWND hWnd = CreateWindowEx(
      WS_EX_APPWINDOW, CLASS_NAME,
      L"USB Data Leak Prevention (DLP) - Quản Trị Bảo Vệ USB Kernel",
      WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME |
          WS_MAXIMIZEBOX,
      posX, posY, winW, winH, NULL, NULL, hInstance, NULL);

  if (hWnd == NULL) {
    if (g_PortLockInit) {
      DeleteCriticalSection(&g_PortLock);
      g_PortLockInit = FALSE;
    }
    if (hMutex) {
      ReleaseMutex(hMutex);
      CloseHandle(hMutex);
    }
    GdiplusShutdown(g_GdiplusToken);
    return 0;
  }

  SendMessage(hWnd, WM_SETICON, ICON_BIG, (LPARAM)wc.hIcon);
  SendMessage(hWnd, WM_SETICON, ICON_SMALL, (LPARAM)wc.hIconSm);

  g_App.hWnd = hWnd;
  g_hStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
  g_hReconnectEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

  TryConnectDriver();
  RefreshUsbDevices();
  BeginF5AutoDiscovery(
      hWnd); // Probe USBs already plugged in before GUI starts.

  g_App.hThread = CreateThread(NULL, 0, ListenerThread, NULL, 0, NULL);

  ShowWindow(hWnd, nCmdShow);
  UpdateWindow(hWnd);

  MSG msg;
  while (GetMessage(&msg, NULL, 0, 0) > 0) {
    TranslateMessage(&msg);
    DispatchMessage(&msg);
  }

  g_App.bRunning = FALSE;
  if (g_hStopEvent != NULL)
    SetEvent(g_hStopEvent);

  if (g_PortLockInit) {
    EnterCriticalSection(&g_PortLock);
    if (g_App.hPort != INVALID_HANDLE_VALUE)
      CancelIoEx(g_App.hPort, NULL);
    LeaveCriticalSection(&g_PortLock);
  }

  if (g_App.hThread != NULL) {
    WaitForSingleObject(g_App.hThread, INFINITE);
    CloseHandle(g_App.hThread);
    g_App.hThread = NULL;
  }

  if (g_PortLockInit) {
    EnterCriticalSection(&g_PortLock);
    if (g_App.hPort != INVALID_HANDLE_VALUE) {
      CloseHandle(g_App.hPort);
      g_App.hPort = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&g_PortLock);
    DeleteCriticalSection(&g_PortLock);
    g_PortLockInit = FALSE;
  }

  if (g_hStopEvent != NULL) {
    CloseHandle(g_hStopEvent);
    g_hStopEvent = NULL;
  }
  if (g_hReconnectEvent != NULL) {
    CloseHandle(g_hReconnectEvent);
    g_hReconnectEvent = NULL;
  }

  if (hMutex) {
    ReleaseMutex(hMutex);
    CloseHandle(hMutex);
  }

  GdiplusShutdown(g_GdiplusToken);
  return (int)msg.wParam;
}