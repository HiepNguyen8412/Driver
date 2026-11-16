"""Kiểm tra tĩnh cấu trúc source Driver-NCS V3.3; không phải WDK build hay thử nghiệm Kernel."""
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

chk('10.0.26100.0' in kern, 'Target WDK 10.0.26100.0 trong Kernel project')
chk(all('10.0.28000.0' in x for x in (gui, cli)), 'Target SDK 28000 trong UserMode projects')
chk(all('<PlatformToolset>v145</PlatformToolset>' in x for x in (gui, cli)), 'Toolset VS2026 v145 cho GUI & CLI')
chk(all('$(WindowsSDK_IncludePath)' in x for x in (gui, cli)), 'Kế thừa include SDK')
chk('/INTEGRITYCHECK' in kern, 'Cờ /INTEGRITYCHECK trong Kernel project')
chk('ExecutionControl.c' in kern and 'ScriptHostGuard.c' in kern, 'Feature 2 PE Guard & Script Guard trong kernel project')
chk('DlpCmdQueryGlobalPolicy = 8' in common and 'case DlpCmdQueryGlobalPolicy:' in comm and
    'QueryDlpPolicyFromDriver' in guisrc, 'GUI query trạng thái Read-Only')
chk('wcsncpy_s(cmd.VolumeDeviceName' not in clisrc, 'CLI không còn copy volume thiếu kiểm tra')
chk('RtlPrefixUnicodeString' in execsrc, 'Feature 2 PE Guard so sánh prefix với RtlPrefixUnicodeString')
chk('DlpScriptHostGuardPreCreate' in flt, 'Hook ScriptHostGuard được kết nối vào FileFilter.c')
chk('DlpPreCreate' in flt and 'DlpPreWrite' in flt and 'DlpPreSetInformation' in flt,
    'Callback Feature 1 vẫn hiện diện đầy đủ')
chk('DlpPostCreate' not in flt and 'DlpPreRead' not in flt,
    'Không khôi phục Total Lockdown')
chk('DLP_MAX_CLIENT_PORTS' in comm and 'ExAcquireRundownProtection' in comm,
    'Multi-client port protection có trong source')
chk('DLP_EXECUTION_POLICY_REPLY_V1_SIZE' in common and 'sizeof(DLP_EXECUTION_POLICY_REPLY) == 16' in common,
    'C_ASSERT ABI mở rộng V3.3 hỗ trợ cả V1 (12 bytes) và V2 (16 bytes)')
chk('cmd.exe' in scriptguard and 'powershell.exe' in scriptguard and 'SeLocateProcessImageName' in scriptguard,
    'ScriptHostGuard xác minh process path với SeLocateProcessImageName')
chk((root / 'UserMode/ScriptPolicyManager.ps1').is_file(),
    'UserMode/ScriptPolicyManager.ps1 hiện diện')

print('[INFO] SHA256 Feature1 FileFilter.c:', hashlib.sha256((root / 'Driver/Features/DataLeak/FileFilter.c').read_bytes()).hexdigest())
print('[INFO] SHA256 Feature2 ScriptHostGuard.c:', hashlib.sha256((root / 'Driver/Features/ExecutionControl/ScriptHostGuard.c').read_bytes()).hexdigest())
print('Kiểm tra tĩnh V3.3 hoàn tất thành công!')

