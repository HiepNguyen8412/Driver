"""Kiểm tra cấu trúc source V3.3 + F5 prototype; KHÔNG thay WDK/VM tests."""
from pathlib import Path
import hashlib
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]

def read(name):
    return (root / name).read_text(encoding='utf-8-sig')

def chk(expr, msg):
    if not expr:
        raise AssertionError(msg)
    print('[PASS]', msg)

for name in ('Driver/DlpMinifilter.vcxproj', 'UserMode/GUI/DlpGui.vcxproj',
             'UserMode/CLI/DlpCli.vcxproj', 'Driver/DlpMinifilter.vcxproj.filters'):
    ET.parse(root / name)
    print('[PASS] XML hợp lệ:', name)

kern = read('Driver/DlpMinifilter.vcxproj')
gui = read('UserMode/GUI/DlpGui.vcxproj')
cli = read('UserMode/CLI/DlpCli.vcxproj')
common = read('Common/DlpCommon.h')
comm = read('Driver/Core/Communication.c')
guisrc = read('UserMode/GUI/main.cpp')
clisrc = read('UserMode/CLI/main.cpp')
flt = read('Driver/Features/DataLeak/FileFilter.c')
execsrc = read('Driver/Features/ExecutionControl/ExecutionControl.c')
scriptguard = read('Driver/Features/ExecutionControl/ScriptHostGuard.c')
f5 = read('Driver/Features/UsbAllowlist/UsbAllowlist.c')
volume = read('Driver/Core/VolumeContext.c')
driver = read('Driver/Core/DlpDriver.c')

chk('10.0.26100.0' in kern, 'Target WDK 10.0.26100.0 trong Kernel project')
chk(all('10.0.28000.0' in x for x in (gui, cli)), 'Target SDK 28000 trong UserMode projects')
chk(all('<PlatformToolset>v145</PlatformToolset>' in x for x in (gui, cli)), 'Toolset VS2026 v145 cho GUI & CLI')
chk(all('$(WindowsSDK_IncludePath)' in x for x in (gui, cli)), 'Kế thừa include SDK')

# Verify the actual XML configuration, not just a path assumed by PowerShell.
ns = {'m': 'http://schemas.microsoft.com/developer/msbuild/2003'}
cli_xml = ET.parse(root / 'UserMode/CLI/DlpCli.vcxproj').getroot()
for configuration in ('Debug', 'Release'):
    cfg = f"'$(Configuration)|$(Platform)'=='{configuration}|x64'"
    output_paths = [group.findtext('m:OutDir', namespaces=ns)
                    for group in cli_xml.findall('m:PropertyGroup', ns)
                    if group.get('Condition') == cfg]
    chk('$(SolutionDir)$(Platform)\\$(Configuration)\\' in output_paths,
        f'DlpCli {configuration}|x64 khóa OutDir đúng preflight')
chk('/INTEGRITYCHECK' in kern, 'Cờ /INTEGRITYCHECK trong Kernel project')
chk('ExecutionControl.c' in kern and 'ScriptHostGuard.c' in kern, 'Feature 2 PE Guard & Script Guard trong kernel project')
chk('DlpCmdQueryGlobalPolicy = 8' in common and 'case DlpCmdQueryGlobalPolicy:' in comm and
    'QueryDlpPolicyFromDriver' in guisrc, 'GUI query trạng thái Read-Only')
chk('wcsncpy_s(cmd.VolumeDeviceName' not in clisrc, 'CLI không còn copy volume thiếu kiểm tra')
chk('RtlPrefixUnicodeString' in execsrc, 'Feature 2 PE Guard so sánh prefix với RtlPrefixUnicodeString')
chk('DlpScriptHostGuardPreCreate' in flt, 'Hook ScriptHostGuard được kết nối vào FileFilter.c')
chk('DlpPreCreate' in flt and 'DlpPreWrite' in flt and 'DlpPreSetInformation' in flt,
    'Callback Feature 1 vẫn hiện diện đầy đủ')
chk('DlpPostCreate' not in flt and 'DlpF5ShouldDeny' in flt,
    'Không khôi phục Total Lockdown V3.3; F5 có gate riêng')
chk('DLP_MAX_CLIENT_PORTS' in comm and 'ExAcquireRundownProtection' in comm,
    'Multi-client port protection có trong source')
chk('DLP_EXECUTION_POLICY_REPLY_V1_SIZE' in common and 'sizeof(DLP_EXECUTION_POLICY_REPLY) == 16' in common,
    'C_ASSERT ABI mở rộng V3.3 hỗ trợ cả V1 (12 bytes) và V2 (16 bytes)')
chk('cmd.exe' in scriptguard and 'powershell.exe' in scriptguard and 'SeLocateProcessImageName' in scriptguard,
    'ScriptHostGuard xác minh process path với SeLocateProcessImageName')
chk((root / 'UserMode/ScriptPolicyManager.ps1').is_file(),
    'UserMode/ScriptPolicyManager.ps1 hiện diện')

chk('UsbAllowlist.c' in kern and 'IRP_MJ_READ' in driver and
    'DlpPreRead' in flt, 'F5 PreRead registered and linked')
chk('DlpF5Disabled' in f5 and 'DlpF5Initialize();' in driver,
    'F5 mặc định Disabled, không thay đổi F1/F2 khi boot')
chk('DlpF5ClassifyInWorker' in volume and
    'IoGetDevicePropertyData' in f5 and
    'DEVPKEY_Device_InstanceId' in f5,
    'PnP identity truy xuất trong worker; không đọc từ tên volume')
chk('g_DlpClassifyActive < 4' in volume and
    'g_DlpClassifyQueued < 16' in volume and
    'InsertTailList' in volume and 'RemoveHeadList' in volume,
    'Dispatcher có quota 4/16 và FIFO')
chk('DlpClassificationQueueStop();' in driver and
    'DlpClassifyDiscardJob' in volume,
    'Đường unload giải phóng waiting jobs')
chk('FltVetoBypassIo' in flt and
    'FSCTL_MANAGE_BYPASS_IO' in flt,
    'BypassIO có nhánh veto độc lập khi volume chưa an toàn')
chk('DlpCmdF5SetMode' in common and
    'DlpF5HandleCommand' in comm and 'RunF5Cli' in clisrc,
    'F5 IPC v1 và CLI có wiring')
chk('SendF5Request' in guisrc and 'QueryF5PolicyFromDriver' in guisrc and
    'F5ToggleRect' in guisrc and 'SendF5ModeToDriver' in guisrc and
    'DlpF5Enforce' in guisrc,
    'F5 GUI có công tắc độc lập và đồng bộ trạng thái từ Kernel')
chk('F5ApprovalBtnRect' in guisrc and 'Thêm whitelist' in guisrc and
    'Xóa whitelist' in guisrc and 'SendF5ApprovalToDriver' in guisrc and
    'RefreshF5UsbStates' in guisrc,
    'F5 GUI có danh sách USB và nút thêm/xóa whitelist trực tiếp')
chk('execCounterRect, &sfC,\n                 &modeDesc' in guisrc and
    'execSwLabelRect, &sfC, &onB' in guisrc and
    'swLabelRect, &sfC, &onB' in guisrc,
    'GDI+ DrawString(RectF) cung cấp đủ StringFormat và Brush (sửa C2665)')
chk('RECT TabRects[4]' in guisrc and
    'L"USB Whitelist"' in guisrc and
    'L"USB Whitelist — Phê duyệt thiết bị"' in guisrc and
    'g_App.CurrentTab = 1;' in guisrc and
    'F5ManageNavRect' in guisrc and
    'if (g_App.CurrentTab == 1)' in guisrc and
    'if (g_App.CurrentTab == 3)' in guisrc and
    'SendF5ApprovalToDriver' in guisrc,
    'F5 có tab USB Whitelist độc lập; F1/F2 và Nhật ký vẫn ở tab riêng')
chk('F5ListPage' in guisrc and 'F5PagePrevRect' in guisrc and
    'F5PageNextRect' in guisrc and
    'const int startIndex = g_App.F5ListPage * 4;' in guisrc and
    'const int firstDevice = g_App.F5ListPage * 4;' in guisrc,
    'Danh sach USB Whitelist co phan trang, tat ca 8 USB co the duoc quan ly')
chk('BusType == 14 /* BusTypeUas */' not in guisrc,
    'GUI không nhận nhầm BusTypeVirtual (14) thành USB/UASP')
chk('BOOLEAN needsF5 =' in volume and
    'DlpF5IsEnabled() &&' not in volume and
    'DlpQueueClassificationWorkerIfUnknown(FltObjects, volCtx);' in flt,
    'Phân loại F5 tự kích hoạt từ PreCreate ngay cả khi Mode Disabled')
chk('cachedType == DlpVolumeUsb' in volume and
    'DlpF5ClassifyInWorker' in volume,
    'Worker không buộc USB đã xác minh phải chờ thêm Storage IOCTL')
chk('WM_DEVICECHANGE' in guisrc and 'BeginF5AutoDiscovery(hWnd)' in guisrc and
    'QueueUserWorkItem(F5ProbeRootWorker' in guisrc,
    'GUI tự nhận diện khi cắm USB bằng root probe trên thread pool')
chk('F5ProbeAttempts[index] >= 3' in guisrc and
    'F5ScanPollsRemaining = 16' in guisrc and
    'F5DiscoveryTimedOut' in guisrc and 'F5IdentityState != 2' in guisrc,
    'Tự nhận diện có retry quota/deadline; không chặn danh sách USB')
chk('GetLogicalDrives()' in guisrc and 'GetDriveTypeW(root)' in guisrc and
    'g.DrawString(dev.DisplayName' in guisrc and
    'Palette::Primary, &dev.F5ApprovalBtnRect' in guisrc and
    'Xem lỗi nhận diện' not in guisrc and
    'Kernel đã thử nhận diện' not in guisrc and
    'if (device.F5Approved &&' in guisrc,
    'GUI luôn hiện USB theo ổ và cung cấp nút thêm whitelist cho mọi USB')

# V1.7 regression gates: the F5 switch belongs to Overview; the dedicated
# management tab always renders a real approval button, never a grey status.
overview_paint = guisrc.split('if (g_App.CurrentTab == 0) {', 1)[1].split(
    '} else if (g_App.CurrentTab == 1) {', 1)[0]
whitelist_paint = guisrc.split('} else if (g_App.CurrentTab == 1) {', 1)[1].split(
    '} else if (g_App.CurrentTab == 2) {', 1)[0]
chk('DrawToggleSwitch(g, f5SwX, f5SwY,' in overview_paint and
    '&g_App.F5ToggleRect' in overview_paint and
    'DrawToggleSwitch' not in whitelist_paint,
    'F5 toggle nằm tại Tổng quan, trang USB Whitelist dùng để quản lý thiết bị')
chk('L"Thêm whitelist"' in whitelist_paint and
    '&dev.F5ApprovalBtnRect' in whitelist_paint and
    'L"Chưa xác minh"' not in whitelist_paint and
    'SetRectEmpty(&dev.F5ApprovalBtnRect)' not in whitelist_paint,
    'Không có nút Chưa xác minh bị khóa; luôn có hành động Thêm whitelist')
chk('DlpCmdF5RetryVolume = 14' in common and
    'incomingType <= DlpCmdF5RetryVolume' in comm and
    'Command->Command == DlpCmdF5RetryVolume' in f5 and
    'RetryF5UsbIdentity(device)' in guisrc and
    'identityState != 3' in f5 and
    'ClassificationPending' in f5 and
    'SendF5ApprovalToDriver(device.F5Identity, approve)' in guisrc,
    'Nút thêm whitelist chỉ lưu ID Kernel hợp lệ, retry PnP không tự phê duyệt')
auto_part = guisrc.split('void BeginF5AutoDiscovery(HWND hWnd) {', 1)[1].split(
    'BOOL RegisterUsbVolumeToDriver(WCHAR driveLetter) {', 1)[0]
chk('SendF5ModeToDriver' not in auto_part and
    'DlpF5Mode' not in auto_part,
    'Hotplug discovery không tự bật Enforce hoặc hạ chế độ F5')
chk('F5ScanRect' not in guisrc and 'StartF5IdentityScan' not in guisrc and
    'Quét ID (Audit)' not in guisrc and
    'if (nextMode == DlpF5Enforce && g_App.F5ApprovalCount == 0)' not in guisrc and
    'Whitelist trống: các USB chưa được duyệt' in guisrc and
    'denied = (mode == DlpF5Enforce && !approved)' in f5 and
    '(Command->Mode == DlpF5Enforce &&' in f5 and
    '!g_DlpData.SystemVolumeVerified' in f5,
    'Whitelist trống vẫn bật F5: Kernel deny USB chưa duyệt và giữ gate SystemRoot')
chk('BusType == BusTypeUnknown ? 0 : 3' in f5 and
    'InterlockedExchange(&Ctx->F5IdentityState, 0);' in f5 and
    'InterlockedIncrement(&volCtx->ClassificationRetries)' in volume and
    'DlpF5OriginUsb' in volume,
    'PnP identity lỗi tạm thời được retry có quota và kết thúc an toàn')

# F5 v0.6 persistence: static wiring only, NOT a registry crash test.
chk('DlpF5LoadPersistentPolicy(RegistryPath);' in driver and
    driver.index('DlpF5LoadPersistentPolicy(RegistryPath);') <
    driver.index('FltStartFiltering(g_DlpData.FilterHandle)'),
    'Nạp whitelist trước FltStartFiltering (không đọc Registry trong I/O path)')
chk('\\\\Parameters\\\\Feature5' in f5 and 'SlotA' in f5 and
    'SlotB' in f5 and 'ActiveSlot' in f5,
    'F5 có khóa Registry riêng và bản snapshot A/B')
chk('DlpF5Checksum(' in f5 and 'DlpF5ValidateStoredPolicy(' in f5 and
    'Policy->ApprovalCount > DLP_F5_MAX_APPROVALS' in f5 and
    'Policy->Mode > DlpF5Enforce' in f5,
    'Snapshot F5 có version/checksum và validation count/mode')
persist_part = f5.split('static NTSTATUS DlpF5WriteStoredPolicy(', 1)[1].split(
    '// Called exactly once from DriverEntry', 1)[0]
chk('ZwSetValueKey(key, &slotName' in persist_part and
    'DlpF5ReadSlot(key, nextSlot' in persist_part and
    'ZwSetValueKey(key, &activeName' in persist_part and
    persist_part.count('ZwFlushKey(key)') == 2 and
    persist_part.index('ZwSetValueKey(key, &slotName') <
    persist_part.index('DlpF5ReadSlot(key, nextSlot') <
    persist_part.index('ZwSetValueKey(key, &activeName'),
    'Commit A/B: ghi slot, flush, kiểm tra, chuyển ActiveSlot, flush')
mutation_part = f5.split('DlpF5ApplyPersistentCommand(', 1)[1].split(
    '\nNTSTATUS\nDlpF5HandleCommand', 1)[0]
chk('KeWaitForSingleObject(&g_DlpF5PersistenceMutex' in mutation_part and
    'DlpF5WriteStoredPolicy(next);' in mutation_part and
    'g_DlpData.F5ApprovalCount = next->ApprovalCount;' in mutation_part and
    mutation_part.index('DlpF5WriteStoredPolicy(next);') <
    mutation_part.index('g_DlpData.F5ApprovalCount = next->ApprovalCount;'),
    'Mutation chỉ cập nhật RAM sau Registry commit, không giữ spinlock khi I/O')
chk('!degraded && g_DlpData.SystemVolumeVerified' in f5 and
    'policy->Mode == DlpF5Enforce' in f5 and
    'DlpF5Disabled' in f5,
    'Boot chỉ tự bật Enforce khi policy và SystemRoot hợp lệ')
chk('g_DlpData.F5Generation = next->Generation;' in mutation_part and
    'STATUS_REVISION_MISMATCH' in mutation_part and
    'DlpCmdF5Approve' in mutation_part and
    'DlpCmdF5Revoke' in mutation_part and
    'DlpCmdF5SetMode' in mutation_part,
    'Approve/Revoke/Mode cùng ghi generation nhất quán qua persistence')
chk('F5_REGISTRY_PERSISTENCE_V0.6.md' in read('START_HERE_FEATURE5.md'),
    'Có hướng dẫn triển khai/test restart F5 v0.6')
chk('DEVPKEY_Device_Parent' in f5 and
    'DEVPKEY_Device_InstanceId' in f5 and
    f5.index('DEVPKEY_Device_InstanceId') <
    f5.index('DEVPKEY_Device_Parent') and
    'if (!identityValid)' in f5 and
    'BusType != BusTypeUsb' in f5,
    'PnP identity: thử direct ID rồi parent ID với USB BusType gate')
chk('L"Chưa xác định"' in guisrc and
    'L"FAT32"' not in guisrc and
    'if (dev.TotalBytes != 0)' in guisrc and
    'USB đã kết nối' in guisrc,
    'GUI không bịa filesystem/dung lượng khi F5 chặn đọc metadata')

# F5 VM v1.0: selected signer must match the packaged SYS, with complete errors.
root_installer = read('InstallDriver.bat')
release_installer = read('InstallDriver-Release.bat')
release_output_installer = read('tools/ReleaseOutputInstallDriver.bat')
driver_installer = read('Driver/InstallDriver.bat')
debug_installer = read('Driver/InstallDriver-Debug.bat')
vm_verifier = read('tools/Verify-F5Vm.ps1')
test_mode_checker = read('tools/Test-F5TestMode.ps1')
vm_launcher = read('RunF5Gui-VM.bat')
release_launcher = read('RunF5Gui-Release-VM.bat')
chk('InstallDriver-Debug.bat' in root_installer and
    'InstallDriver-Debug.bat' in driver_installer,
    'Cả 2 entry point dùng một installer VM có lựa chọn cấu hình')
chk('..\\x64\\%BUILD_CONFIG%\\DlpMinifilter\\' in debug_installer and
    'Release' in debug_installer and 'Debug' in debug_installer and
    'set "DRV_DIR=%~dp0"' not in debug_installer,
    'Installer Driver-NCS chỉ chọn SYS từ cấu hình yêu cầu, không fallback V3.3')
chk('Preflight' in debug_installer and 'PostInstall' in debug_installer and
    '-Configuration "%BUILD_CONFIG%"' in debug_installer and
    'f5 status' in vm_verifier and 'exec status' in vm_verifier and
    "-notmatch 'Master Switch'" in vm_verifier and
    'Get-FileHash' in vm_verifier,
    'Cài đặt có preflight và kiểm chứng SYS + F2/F5 IPC sau khi load')
chk('InstallDriver.bat" Release' in release_installer and
    'InstallDriver-Release.bat' in release_output_installer and
    'ReleaseOutputInstallDriver.bat' in gui and
    '<PostBuildEvent>' in gui,
    'Release GUI rebuild tự thay launcher output cũ và gọi về source gốc')
chk('[ValidateSet(\'Debug\', \'Release\')]' in vm_verifier and
    "if ($Configuration -eq 'Release')" in vm_verifier and
    "Join-Path $driverOutput 'DlpGui.exe'" in vm_verifier and
    "Join-Path $buildRoot 'DlpCli.exe'" in vm_verifier,
    'Preflight so đúng đường dẫn Release GUI / Release CLI / SYS')
chk('sc.exe query DlpMinifilter' in vm_verifier and
    'Get-Service -Name' not in vm_verifier and
    "-notmatch '(?im)^\\s*STATE\\s*:\\s*4\\b'" in vm_verifier,
    'PostInstall kiểm tra driver dạng filesys bằng sc.exe thay Get-Service')
chk('source UTC=' in vm_verifier and 'output UTC=' in vm_verifier and
    'type "%PREFLIGHT_DUMP%" >>"%LOGFILE%"' in debug_installer and
    'PREFLIGHT_STATUS' in debug_installer and
    'Timestamp changed' in vm_verifier,
    'Preflight lưu toàn bộ lỗi/timestamp trong log và không fail chỉ do mtime')
chk('Get-AuthenticodeSignature -LiteralPath $driverPath' in vm_verifier and
    'SIGNER_MISMATCH' in vm_verifier and
    'SignerCertificate.Thumbprint' in vm_verifier and
    vm_verifier.index("$certPath = Join-Path $driverOutput 'DlpMinifilter.cer'") <
    vm_verifier.index("$certPath = Join-Path $buildRoot 'DlpMinifilter.cer'") and
    'set "CERT_FILE=%DRV_DIR%DlpMinifilter.cer"' in debug_installer,
    'Preflight và Installer ưu tiên CER cạnh SYS và chặn sai signer')
chk('NtQuerySystemInformation' in test_mode_checker and
    'CodeIntegrityOptions' in test_mode_checker and
    '0x02' in test_mode_checker and
    'bcdedit /enum {current}' in test_mode_checker.lower() and
    'Test-F5TestMode.ps1' in debug_installer and
    'type "%TESTMODE_DUMP%" >>"%LOGFILE%"' in debug_installer and
    'testsigning *Yes' not in debug_installer,
    'Test Mode đọc runtime Code Integrity, BCDEdit chỉ dùng chẩn đoán và ghi log')
step_positions = [debug_installer.index(f'echo [{step}/6]') for step in range(1, 7)]
chk(step_positions == sorted(step_positions) and
    debug_installer.count('echo [1/6]') == 1 and
    'set /p "VM_CONFIRM=' not in debug_installer and
    'Nhap VM de tiep tuc' not in debug_installer and
    'DRIVER-NCS (F1 + F2 + F5)' in debug_installer and
    'Nap driver va kiem tra service, F2/F5 IPC' in debug_installer and
    '[CHUA TEST] F1/F2/F5' not in debug_installer and
    'echo [OK] Service/SYS va ket noi F2, F5' not in debug_installer and
    'F5 kernel ACK thanh cong' not in debug_installer and
    'echo [THANH CONG]' in debug_installer and
    'echo [THAT BAI]' in debug_installer and
    'type "%PREFLIGHT_DUMP%"\n' not in debug_installer and
    'type "%TESTMODE_DUMP%"\n' not in debug_installer,
    'Installer chung F1/F2/F5 chi 6 buoc, khong nham F5 ACK voi functional PASS')
chk('tasklist' in vm_launcher and 'DlpGui.exe' in vm_launcher and
    '-Configuration "%BUILD_CONFIG%"' in vm_launcher and
    'RunF5Gui-VM.bat" Release' in release_launcher,
    'Gói VM v1.0 cấu hình launcher chuẩn hóa')

overview = guisrc.split('if (g_App.CurrentTab == 0) {', 1)[1].split(
    '} else if (g_App.CurrentTab == 1) {', 1)[0]
sidebar = guisrc.split('// Status sidebar: always show ALL THREE', 1)[1].split(
    '// Page heading and global actions.', 1)[0]
chk(all(s in sidebar for s in (
    'F1 Chống ghi: BẬT', 'F1 Chống ghi: TẮT',
    'F2 Chặn thực thi: BẬT', 'F2 Chặn thực thi: TẮT',
    'F5 Whitelist: BẬT', 'F5 Whitelist: TẮT',
    'F5 Whitelist: Audit')) and
    '!g_App.F1PolicyKnown' in sidebar and
    '!g_App.F2PolicyKnown' in sidebar and
    'F5 USB Allowlist đang bật' not in sidebar and
    'DrawToggleSwitch(g, f5SwX, f5SwY,' in overview,
    'Góc trái hiện độc lập F1/F2/F5, không ưu tiên F5 che F1/F2')
f5_query = guisrc.split('BOOL QueryF5PolicyFromDriver() {', 1)[1].split(
    'BOOL SendF5ModeToDriver(', 1)[0]
chk('g_App.F5Supported = FALSE;' in f5_query and
    'g_App.F5Mode = DlpF5Disabled;' not in f5_query and
    'Chưa đọc được trạng thái USB Whitelist từ Kernel' in overview and
    'F5: CHƯA RÕ' in guisrc,
    'Lỗi query F5 không báo nhầm Đã tắt và không xóa bộ đếm cũ')

print('[INFO] SHA256 Feature1 FileFilter.c:', hashlib.sha256((root / 'Driver/Features/DataLeak/FileFilter.c').read_bytes()).hexdigest())
print('[INFO] SHA256 Feature2 ScriptHostGuard.c:', hashlib.sha256((root / 'Driver/Features/ExecutionControl/ScriptHostGuard.c').read_bytes()).hexdigest())
print('Kiểm tra tĩnh cấu trúc V3.3/F5 hoàn tất; WDK/VM chưa kiểm chứng!')

