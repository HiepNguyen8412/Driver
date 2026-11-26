# Read-only VM preflight. This file does not enable Test Mode or change BCD.
# Windows 11+ runtime Code Integrity flags are the authority; BCDEdit is logged
# for diagnostics only because its displayed values are language-dependent.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

try {
    Write-Host '[INFO] BCDEdit /enum {current} (diagnostic only):'
    try {
        $bcd = & "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>&1
        $bcdExit = $LASTEXITCODE
        $bcd | ForEach-Object { Write-Host "       $_" }
        Write-Host "[INFO] BCDEdit exit code: $bcdExit"
    } catch {
        Write-Host ('[WARN] BCDEdit diagnostic unavailable: ' + $_.Exception.Message)
    }

    # Microsoft: SystemCodeIntegrityInformation returns two ULONG fields.
    # CODEINTEGRITY_OPTION_TESTSIGN (0x02) means runtime CI allows test-signed code.
    # Class 103 is an internal NT API; if unavailable, fail safely and log details.
    $typeSource = @'
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
public struct DlpCodeIntegrityInfo
{
    public uint Length;
    public uint CodeIntegrityOptions;
}

public static class DlpNativeCodeIntegrity
{
    [DllImport("ntdll.dll", ExactSpelling = true)]
    public static extern int NtQuerySystemInformation(
        int infoClass,
        ref DlpCodeIntegrityInfo info,
        uint infoLength,
        out uint returnLength);
}
'@
    Add-Type -TypeDefinition $typeSource -Language CSharp -ErrorAction Stop
    $info = New-Object DlpCodeIntegrityInfo
    $info.Length = [uint32]8
    [uint32]$returnedLength = 0
    $status = [DlpNativeCodeIntegrity]::NtQuerySystemInformation(
        103, [ref]$info, [uint32]8, [ref]$returnedLength)
    if ($status -ne 0) {
        throw ('NtQuerySystemInformation(SystemCodeIntegrityInformation) failed, NTSTATUS={0}' -f $status)
    }

    Write-Host ('[INFO] Runtime CodeIntegrityOptions=0x{0:X8}' -f $info.CodeIntegrityOptions)
    if (($info.CodeIntegrityOptions -band [uint32]0x02) -eq 0) {
        throw 'Runtime Code Integrity does NOT allow test-signed kernel code. Reboot or review VM boot policy.'
    }

    Write-Host '[OK] Test Mode active in running Code Integrity policy.'
    exit 0
} catch {
    [Console]::Error.WriteLine('[FAIL] Runtime Test Mode check: ' + $_.Exception.Message)
    exit 1
}
