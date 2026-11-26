[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9_.-]+$')]
    [string]$ClientAccount,

    [switch]$ReplaceExistingAssignedAccess,

    [switch]$Remove,

    [Parameter(DontShow = $true)]
    [switch]$ApplyAsSystem,

    [Parameter(DontShow = $true)]
    [switch]$RemoveAsSystem
)

$ErrorActionPreference = 'Stop'
$dataRoot = Join-Path $env:ProgramData 'DlpMinifilter'
$configPath = Join-Path $dataRoot 'AssignedAccess.xml'
$backupPath = Join-Path $dataRoot 'AssignedAccess.previous.xml'
$statusPath = Join-Path $dataRoot 'AssignedAccess.status'
$workerPath = Join-Path $dataRoot 'DlpAssignedAccessWorker.ps1'
$replaceFlag = Join-Path $dataRoot 'ReplaceExisting.flag'

if ($ApplyAsSystem -or $RemoveAsSystem) {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        if ($identity.User.Value -ne 'S-1-5-18') { throw 'Assigned Access worker must run as LocalSystem.' }
        $namespace = 'root\cimv2\mdm\dmmap'
        $access = Get-CimInstance -Namespace $namespace -ClassName 'MDM_AssignedAccess' | Select-Object -First 1
        if ($null -eq $access) { throw 'MDM_AssignedAccess provider returned no instance.' }

        if ($RemoveAsSystem) {
            if (-not (Test-Path -LiteralPath $backupPath)) { throw 'No previous Assigned Access backup was found.' }
            $previous = Get-Content -LiteralPath $backupPath -Raw -Encoding UTF8
            if ($previous.Trim() -eq '# DLP_NO_PREVIOUS_CONFIGURATION') {
                $access.Configuration = ''
            } else {
                $access.Configuration = [Net.WebUtility]::HtmlEncode($previous)
            }
            Set-CimInstance -CimInstance $access | Out-Null
            Set-Content -LiteralPath $statusPath -Value 'RESTORED' -Encoding ASCII
            exit 0
        }

        $existing = [Net.WebUtility]::HtmlDecode([string]$access.Configuration)
        if (-not [string]::IsNullOrWhiteSpace($existing)) {
            if (-not (Test-Path -LiteralPath $backupPath)) {
                Set-Content -LiteralPath $backupPath -Value $existing -Encoding UTF8
            }
            if (-not (Test-Path -LiteralPath $replaceFlag)) {
                Set-Content -LiteralPath $statusPath -Value 'EXISTING_CONFIGURATION' -Encoding ASCII
                exit 0
            }
        } elseif (-not (Test-Path -LiteralPath $backupPath)) {
            Set-Content -LiteralPath $backupPath -Value '# DLP_NO_PREVIOUS_CONFIGURATION' -Encoding UTF8
        }

        $configuration = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8
        [xml]$null = $configuration
        $access.Configuration = [Net.WebUtility]::HtmlEncode($configuration)
        Set-CimInstance -CimInstance $access | Out-Null
        Set-Content -LiteralPath $statusPath -Value 'APPLIED' -Encoding ASCII
        exit 0
    } catch {
        Set-Content -LiteralPath $statusPath -Value ('ERROR: ' + $_.Exception.Message) -Encoding UTF8
        exit 1
    }
}

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell window.'
}

if ($Remove) {
    if (-not (Test-Path -LiteralPath $backupPath)) {
        throw "No policy backup exists at $backupPath; nothing was changed."
    }
} else {
    $edition = (Get-WindowsEdition -Online).Edition
    $supportedEditions = @(
        'Professional', 'ProfessionalN', 'ProfessionalWorkstation', 'ProfessionalWorkstationN',
        'ProfessionalEducation', 'ProfessionalEducationN',
        'Enterprise', 'EnterpriseN', 'EnterpriseS', 'EnterpriseSN',
        'Education', 'EducationN'
    )
    if ($edition -notin $supportedEditions) {
        throw "Assigned Access restricted user mode needs Windows Pro, Enterprise, or Education. Detected edition: $edition"
    }
    $client = Get-LocalUser -Name $ClientAccount -ErrorAction Stop
    $administrators = Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value }
    if ($client.SID.Value -in $administrators) {
        throw 'The client account must be a standard user, not a local administrator.'
    }
    $sourceExe = Join-Path $PSScriptRoot 'DlpGui.exe'
    if (-not (Test-Path -LiteralPath $sourceExe)) {
        $sourceExe = Join-Path $PSScriptRoot 'x64\Release\DlpMinifilter\DlpGui.exe'
    }
    if (-not (Test-Path -LiteralPath $sourceExe)) {
        throw 'DlpGui.exe was not found beside this script or in the Release package.'
    }

    New-Item -ItemType Directory -Path $dataRoot -Force | Out-Null
    $installDir = Join-Path $env:ProgramFiles 'DlpMinifilter'
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item -LiteralPath $sourceExe -Destination (Join-Path $installDir 'DlpGui.exe') -Force

    $clientGroup = Get-LocalGroup -Name 'DlpReadOnlyClients' -ErrorAction SilentlyContinue
    if ($null -eq $clientGroup) {
        New-LocalGroup -Name 'DlpReadOnlyClients' -Description 'Users restricted to the DLP read-only USB viewer' | Out-Null
    }
    $groupMembers = @(Get-LocalGroupMember -Group 'DlpReadOnlyClients' -ErrorAction SilentlyContinue | ForEach-Object { $_.SID.Value })
    if ($client.SID.Value -notin $groupMembers) {
        Add-LocalGroupMember -Group 'DlpReadOnlyClients' -Member $client
    }

    $startMenu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
    New-Item -ItemType Directory -Path $startMenu -Force | Out-Null
    $shortcut = Join-Path $startMenu 'DLP USB Read Only Viewer.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($shortcut)
    $link.TargetPath = Join-Path $installDir 'DlpGui.exe'
    $link.Arguments = '--client-viewer'
    $link.WorkingDirectory = $installDir
    $link.Description = 'Browse USB files in the read-only DLP viewer'
    $link.Save()

    $profileId = '{E5C3F560-CA62-4F2A-A2E4-0B7C9E8D7A41}'
    $accountName = "$env:COMPUTERNAME\$ClientAccount"
    $escapedInstallDir = [System.Security.SecurityElement]::Escape($installDir)
    $escapedAccountName = [System.Security.SecurityElement]::Escape($accountName)
    $configuration = @"
<?xml version=""1.0"" encoding=""utf-8""?>
<AssignedAccessConfiguration xmlns=""http://schemas.microsoft.com/AssignedAccess/2017/config"" xmlns:rs5=""http://schemas.microsoft.com/AssignedAccess/201810/config"">
  <Profiles>
    <Profile Id=""$profileId"" Name=""DLP read-only USB viewer"">
      <AllAppsList>
        <AllowedApps>
          <App DesktopAppPath=""$escapedInstallDir\DlpGui.exe"" rs5:AutoLaunch=""true"" rs5:AutoLaunchArguments=""--client-viewer"" />
        </AllowedApps>
      </AllAppsList>
      <rs5:FileExplorerNamespaceRestrictions />
      <StartLayout><![CDATA[
        <LayoutModificationTemplate xmlns:defaultlayout=""http://schemas.microsoft.com/Start/2014/FullDefaultLayout"" xmlns:start=""http://schemas.microsoft.com/Start/2014/StartLayout"" xmlns=""http://schemas.microsoft.com/Start/2014/LayoutModification"" Version=""1""><LayoutOptions StartTileGroupCellWidth=""6""/><DefaultLayoutOverride><StartLayoutCollection><defaultlayout:StartLayout GroupCellWidth=""6""><start:Group Name=""DLP""><start:DesktopApplicationTile Size=""2x2"" Column=""0"" Row=""0"" DesktopApplicationLinkPath=""%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\DLP USB Read Only Viewer.lnk"" /></start:Group></defaultlayout:StartLayout></StartLayoutCollection></DefaultLayoutOverride></LayoutModificationTemplate>
      ]]></StartLayout>
      <Taskbar ShowTaskbar=""true"" />
    </Profile>
  </Profiles>
  <Configs>
    <Config>
      <Account>$escapedAccountName</Account>
      <DefaultProfile Id=""$profileId"" />
    </Config>
  </Configs>
</AssignedAccessConfiguration>
"@
    $configuration = $configuration.Replace('""', '"')
    [xml]$null = $configuration
    Set-Content -LiteralPath $configPath -Value $configuration -Encoding UTF8
    if ($ReplaceExistingAssignedAccess) {
        Set-Content -LiteralPath $replaceFlag -Value 'replace' -Encoding ASCII
    } else {
        Remove-Item -LiteralPath $replaceFlag -Force -ErrorAction SilentlyContinue
    }
}

Copy-Item -LiteralPath $PSCommandPath -Destination $workerPath -Force
Remove-Item -LiteralPath $statusPath -Force -ErrorAction SilentlyContinue
$taskName = 'DlpApplyAssignedAccess-' + [Guid]::NewGuid().ToString('N')
$workerSwitch = if ($Remove) { '-RemoveAsSystem' } else { '-ApplyAsSystem' }
$powerShellExe = Join-Path $PSHOME 'powershell.exe'
$action = New-ScheduledTaskAction -Execute $powerShellExe -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$workerPath`" $workerSwitch -ClientAccount `"$ClientAccount`""
$systemPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $taskName -Action $action -Principal $systemPrincipal -Force | Out-Null
try {
    Start-ScheduledTask -TaskName $taskName
    $deadline = (Get-Date).AddSeconds(45)
    while (-not (Test-Path -LiteralPath $statusPath) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-Path -LiteralPath $statusPath)) { throw 'SYSTEM policy task timed out.' }
    $status = (Get-Content -LiteralPath $statusPath -Raw -Encoding UTF8).Trim()
    if ($status -eq 'EXISTING_CONFIGURATION') {
        throw 'An Assigned Access profile already exists. Backup was saved. Re-run with -ReplaceExistingAssignedAccess to replace it.'
    }
    if ($status -notin @('APPLIED', 'RESTORED')) { throw $status }
} finally {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath $replaceFlag -Force -ErrorAction SilentlyContinue

if ($Remove) {
    $localGroup = Get-LocalGroup -Name 'DlpReadOnlyClients' -ErrorAction SilentlyContinue
    if ($null -ne $localGroup) {
        Remove-LocalGroupMember -Group 'DlpReadOnlyClients' -Member $ClientAccount -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\DLP USB Read Only Viewer.lnk') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $workerPath -Force -ErrorAction SilentlyContinue
    Write-Host 'Assigned Access was restored from backup. Sign out the client account to leave restricted mode.'
} else {
    Write-Host "Applied read-only Assigned Access for $ClientAccount. Sign out, then sign in to that account to activate it."
    Write-Host "Backup: $backupPath"
}
