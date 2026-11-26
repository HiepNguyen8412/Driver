<#
.SYNOPSIS
    Driver-NCS V3.3 - User-Mode Script & Application Policy Manager
    Quan ly chinh sach AppLocker / Windows Application Control cho USB (%HOT%, %REMOVABLE%)

.DESCRIPTION
    Module quan ly lop bao ve Application Policy (Layer 3) trong kien truc V3.3:
    - Kiem tra tinh trang dich vu AppIDSvc (Application Identity).
    - Thiet lap chinh sach AppLocker cho Script (.bat, .cmd, .ps1, .vbs, .js) va Windows Installer (.msi, .msp).
    - Su dung cac bien duong dan chuan %HOT% (USB storage) va %REMOVABLE% (CD/DVD).
    - Ho tro ca 2 che do: AuditOnly (kiem thu khong gay gian doan) va Enforce (chan thuc thi).

.PARAMETER Action
    status        : Hien thi tinh trang dich vu va chinh sach hien tai
    enable        : Tao va ap dung chinh sach AppLocker (%HOT% / %REMOVABLE%)
    disable       : Go bo chinh sach AppLocker USB
    export-status : Xuat thong tin trang thai dang JSON

.PARAMETER Mode
    AuditOnly     : Che do ghi log kiem toan (Event ID 8006), khong chan truc tiep
    Enforce       : Che do chan thuc thi thuc te (Event ID 8007)
#>

[CmdletBinding()]
param(
    [ValidateSet("status", "enable", "disable", "export-status")]
    [string]$Action = "status",

    [ValidateSet("AuditOnly", "Enforce")]
    [string]$Mode = "AuditOnly"
)

$ErrorActionPreference = "Stop"

function Test-Administrator {
    $currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-AppLockerServiceStatus {
    $svc = Get-Service -Name "AppIDSvc" -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return @{
            Installed = $false
            Status    = "NotInstalled"
            StartType = "Unknown"
        }
    }
    return @{
        Installed = $true
        Status    = $svc.Status.ToString()
        StartType = $svc.StartType.ToString()
    }
}

function Ensure-AppLockerServiceRunning {
    $svc = Get-Service -Name "AppIDSvc" -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Write-Warning "Dich vu Application Identity (AppIDSvc) khong tim thay tren he thong!"
        return $false
    }

    if ($svc.Status -ne "Running") {
        Write-Host "[i] Dang khoi dong dich vu AppIDSvc (Application Identity)..." -ForegroundColor Cyan
        Set-Service -Name "AppIDSvc" -StartupType Automatic
        Start-Service -Name "AppIDSvc"
        Start-Sleep -Seconds 1
    }

    $svc.Refresh()
    return ($svc.Status -eq "Running")
}

function New-UsbAppLockerPolicyXml {
    param(
        [string]$EnforcementMode = "AuditOnly"
    )

    $enforceAttr = if ($EnforcementMode -eq "Enforce") { "Enabled" } else { "AuditOnly" }

    # XML Policy AppLocker chuan hoa:
    # 1. RuleCollection Type="Script": Cho phep he thong Windows & Program Files, Chan %HOT%\* va %REMOVABLE%\*
    # 2. RuleCollection Type="Msi": Cho phep he thong Windows, Chan %HOT%\* va %REMOVABLE%\*
    return @"
<AppLockerPolicy Version="1">
  <RuleCollection Type="Script" EnforcementMode="$enforceAttr">
    <!-- Rule Mac Dinh: Cho phep chay script trong Windows va Program Files -->
    <FilePathRule Id="ed97d0cb-150e-4ba3-a55b-437190013824" Name="(Default Rule) All scripts in Windows" Description="Allows scripts in %WINDIR%" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="%WINDIR%\*" />
      </Conditions>
    </FilePathRule>
    <FilePathRule Id="a61c8b27-0121-4cd9-bc78-838038fe09b0" Name="(Default Rule) All scripts in Program Files" Description="Allows scripts in %PROGRAMFILES%" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="%PROGRAMFILES%\*" />
      </Conditions>
    </FilePathRule>
    <FilePathRule Id="921cc481-6e17-4653-8f75-050b80acca20" Name="(Default Rule) All scripts for Administrators" Description="Allows scripts for local administrators" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions>
        <FilePathCondition Path="*" />
      </Conditions>
    </FilePathRule>
    <!-- Rule Chan USB: Tu choi script tren moi thiet bi luu tru di dong (%HOT%) -->
    <FilePathRule Id="c10d3e4f-2026-4444-a001-000000000001" Name="Driver-NCS Deny USB Scripts (%HOT%)" Description="Block all scripts on removable flash drives" UserOrGroupSid="S-1-1-0" Action="Deny">
      <Conditions>
        <FilePathCondition Path="%HOT%\*" />
      </Conditions>
    </FilePathRule>
    <FilePathRule Id="c10d3e4f-2026-4444-a001-000000000002" Name="Driver-NCS Deny Removable Media Scripts (%REMOVABLE%)" Description="Block all scripts on removable optical media" UserOrGroupSid="S-1-1-0" Action="Deny">
      <Conditions>
        <FilePathCondition Path="%REMOVABLE%\*" />
      </Conditions>
    </FilePathRule>
  </RuleCollection>

  <RuleCollection Type="Msi" EnforcementMode="$enforceAttr">
    <!-- Rule Mac Dinh: Cho phep chay installer trong Windows va Program Files -->
    <FilePathRule Id="5b290184-345a-4453-b184-45305f6d9a54" Name="(Default Rule) All Windows Installer in Windows" Description="Allows installers in %WINDIR%" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions>
        <FilePathCondition Path="%WINDIR%\*" />
      </Conditions>
    </FilePathRule>
    <FilePathRule Id="b79d2ab2-5d82-4f5f-847b-41c667a0b16a" Name="(Default Rule) All Windows Installer for Administrators" Description="Allows installers for administrators" UserOrGroupSid="S-1-5-32-544" Action="Allow">
      <Conditions>
        <FilePathCondition Path="*" />
      </Conditions>
    </FilePathRule>
    <!-- Rule Chan USB Installer: Tu choi MSI/MSP tren %HOT% -->
    <FilePathRule Id="c10d3e4f-2026-4444-a002-000000000001" Name="Driver-NCS Deny USB Installers (%HOT%)" Description="Block all MSI/MSP on removable flash drives" UserOrGroupSid="S-1-1-0" Action="Deny">
      <Conditions>
        <FilePathCondition Path="%HOT%\*" />
      </Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
"@
}

#
# Xu ly lenh theo tham so Action
#
switch ($Action) {
    "status" {
        Write-Host "=================================================================" -ForegroundColor Green
        Write-Host " Driver-NCS V3.3 - Application Policy Manager (Status Query)" -ForegroundColor Green
        Write-Host "================================================================="
        
        $isAdmin = Test-Administrator
        Write-Host ("Quyen quan tri (Administrator) : " + $(if ($isAdmin) { "CO" } else { "KHONG (Can chay duoi quyen Admin)" })) -ForegroundColor $(if ($isAdmin) { "Green" } else { "Yellow" })

        $svc = Get-AppLockerServiceStatus
        Write-Host ("Dich vu AppIDSvc (Identity)    : " + $svc.Status + " (" + $svc.StartType + ")") -ForegroundColor $(if ($svc.Status -eq "Running") { "Green" } else { "Yellow" })

        try {
            $effectivePolicy = Get-AppLockerPolicy -Effective -ErrorAction Stop
            $scriptRules = $effectivePolicy.RuleCollections | Where-Object { $_.RuleCollectionType -eq 'Script' } | Select-Object -First 1
            $msiRules = $effectivePolicy.RuleCollections | Where-Object { $_.RuleCollectionType -eq 'Msi' } | Select-Object -First 1

            $hotScriptRule = @($scriptRules | Where-Object { $_.PathConditions | Where-Object { $_.Path.ToString() -eq '%HOT%\*' } })
            $hotMsiRule = @($msiRules | Where-Object { $_.PathConditions | Where-Object { $_.Path.ToString() -eq '%HOT%\*' } })

            Write-Host ("Chinh sach Script Enforcement  : " + $(if ($scriptRules) { $scriptRules.EnforcementMode } else { "NotConfigured" }))
            Write-Host ("Quy tac chan Script %HOT%      : " + $(if ($hotScriptRule.Count -gt 0) { "DA CAU HINH (" + (($hotScriptRule | ForEach-Object { $_.Action }) -join ', ') + ")" } else { "Chua co" }))
            Write-Host ("Quy tac chan MSI %HOT%         : " + $(if ($hotMsiRule.Count -gt 0) { "DA CAU HINH (" + (($hotMsiRule | ForEach-Object { $_.Action }) -join ', ') + ")" } else { "Chua co" }))
        }
        catch {
            Write-Host "Chinh sach AppLocker hien tai  : Chua khoi tao hoac khong co quyen truy van." -ForegroundColor Yellow
        }

        # Kiem tra nhat ky su kien AppLocker gan nhat
        try {
            $events = Get-WinEvent -LogName "Microsoft-Windows-AppLocker/MSI and Script" -MaxEvents 5 -ErrorAction SilentlyContinue
            Write-Host "-----------------------------------------------------------------"
            Write-Host "Nhat ky su kien AppLocker gan day:" -ForegroundColor Cyan
            if ($events) {
                foreach ($ev in $events) {
                    $evType = switch ($ev.Id) {
                        8006 { "AUDIT_BLOCK (8006)" }
                        8007 { "ENFORCE_BLOCK (8007)" }
                        default { "EVENT ($($ev.Id))" }
                    }
                    Write-Host ("[$($ev.TimeCreated.ToString('HH:mm:ss'))] $evType - $($ev.Message.Split([Environment]::NewLine)[0])")
                }
            } else {
                Write-Host "Chua co su kien vi pham nao duoc ghi nhan trong nhat ky AppLocker."
            }
        }
        catch {}
        Write-Host "=================================================================`n"
    }

    "enable" {
        if (-not (Test-Administrator)) {
            Write-Error "Yeu cau quyen Administrator de thiet lap chinh sach AppLocker he thong!"
            exit 1
        }

        # 1. Tu dong sao luu chinh sach AppLocker hien tai (Dam bao an toan tuyet doi cho doanh nghiep)
        $backupDir = [System.IO.Path]::Combine($PSScriptRoot, "Backups")
        if (-not (Test-Path $backupDir)) {
            New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
        }
        $backupPath = [System.IO.Path]::Combine($backupDir, "AppLocker_Backup_$((Get-Date).ToString('yyyyMMdd_HHmmss')).xml")
        try {
            $existingXml = Get-AppLockerPolicy -Local -Xml -ErrorAction SilentlyContinue
            if (-not [string]::IsNullOrWhiteSpace($existingXml)) {
                $existingXml | Set-Content -Path $backupPath -Encoding UTF8
                Write-Host "[i] Da sao luu chinh sach AppLocker hien tai vao: $backupPath" -ForegroundColor Cyan
            }
        } catch {}

        Write-Host "[+] Dang kich hoat Application Policy (Che do: $Mode)..." -ForegroundColor Cyan
        $running = Ensure-AppLockerServiceRunning
        if (-not $running) {
            Write-Warning "Khong the khoi dong AppIDSvc. Chinh sach co the o trang thai Degraded."
        }

        $xmlPolicy = New-UsbAppLockerPolicyXml -EnforcementMode $Mode
        $tempXmlPath = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "DlpAppLockerPolicy.xml")
        $xmlPolicy | Set-Content -Path $tempXmlPath -Encoding UTF8

        try {
            Set-AppLockerPolicy -XmlPolicy $tempXmlPath -Merge -ErrorAction Stop
            Write-Host "[+] Da thiet lap va Merge thanh cong chinh sach AppLocker cho %HOT% va %REMOVABLE%!" -ForegroundColor Green
            Write-Host "    - Che do: $Mode" -ForegroundColor Green
            Write-Host "    - Script Rules: .bat, .cmd, .ps1, .vbs, .js tren USB" -ForegroundColor Green
            Write-Host "    - Installer Rules: .msi, .msp tren USB" -ForegroundColor Green
        }
        finally {
            if (Test-Path $tempXmlPath) {
                Remove-Item $tempXmlPath -Force -ErrorAction SilentlyContinue
            }
        }
    }

    "disable" {
        if (-not (Test-Administrator)) {
            Write-Error "Yeu cau quyen Administrator de go bo chinh sach AppLocker!"
            exit 1
        }

        Write-Host "[-] Dang go bo cac quy tac USB (Driver-NCS) khoi AppLocker..." -ForegroundColor Yellow
        
        # 1. Lay policy Local hien tai dang XML de phau thuat go bo chinh xac tung rule
        # TUYET DOI KHONG dung file XML trong de de de len toan bo he thong lam mat policy goc!
        $currentXml = $null
        try {
            $currentXml = Get-AppLockerPolicy -Local -Xml -ErrorAction Stop
        } catch {
            Write-Host "[i] Khong tim thay chinh sach AppLocker Local tren may." -ForegroundColor Cyan
            return
        }

        if ([string]::IsNullOrWhiteSpace($currentXml)) {
            Write-Host "[i] Khong co chinh sach AppLocker nao can go bo." -ForegroundColor Cyan
            return
        }

        [xml]$xmlDoc = $currentXml
        $ourRuleIds = @(
            "c10d3e4f-2026-4444-a001-000000000001",
            "c10d3e4f-2026-4444-a001-000000000002",
            "c10d3e4f-2026-4444-a002-000000000001"
        )

        $removedCount = 0
        foreach ($ruleNode in @($xmlDoc.SelectNodes("//*[local-name()='FilePathRule']"))) {
            if ($ourRuleIds -contains $ruleNode.Id -or ($ruleNode.Name -and $ruleNode.Name.StartsWith("Driver-NCS"))) {
                $parentNode = $ruleNode.ParentNode
                [void]$parentNode.RemoveChild($ruleNode)
                $removedCount++
            }
        }

        if ($removedCount -eq 0) {
            Write-Host "[i] Khong tim thay quy tac Driver-NCS nao trong AppLocker. Toan bo chinh sach giu nguyen." -ForegroundColor Cyan
            return
        }

        # 2. Luu va apply lai XML sau khi da go bo rieng cac rule Driver-NCS
        # Cac quy tac khac cua he thong va to chuc van ton tai nguyen ven!
        $tempXmlPath = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "DlpCleanedPolicy.xml")
        $xmlDoc.Save($tempXmlPath)
        try {
            Set-AppLockerPolicy -XmlPolicy $tempXmlPath -ErrorAction Stop
            Write-Host "[+] Da go bo $removedCount quy tac Driver-NCS thanh cong!" -ForegroundColor Green
            Write-Host "    Toan bo quy tac khac cua may/to chuc duoc bao toan 100%." -ForegroundColor Green
        }
        finally {
            if (Test-Path $tempXmlPath) {
                Remove-Item $tempXmlPath -Force -ErrorAction SilentlyContinue
            }
        }
    }

    "export-status" {
        $svc = Get-AppLockerServiceStatus
        $statusObj = [PSCustomObject]@{
            AppIDSvcInstalled  = $svc.Installed
            AppIDSvcStatus     = $svc.Status
            IsAdministrator    = (Test-Administrator)
            HotRuleConfigured  = $false
            EnforcementMode    = "NotConfigured"
            Timestamp          = (Get-Date).ToString("o")
        }

        try {
            $effectivePolicy = Get-AppLockerPolicy -Effective -ErrorAction Stop
            $scriptRules = $effectivePolicy.RuleCollections | Where-Object { $_.RuleCollectionType -eq 'Script' } | Select-Object -First 1
            if ($scriptRules) {
                $statusObj.EnforcementMode = $scriptRules.EnforcementMode.ToString()
                $hot = @($scriptRules | Where-Object { $_.PathConditions | Where-Object { $_.Path.ToString() -eq '%HOT%\*' } })
                $statusObj.HotRuleConfigured = ($hot.Count -gt 0)
            }
        }
        catch {}

        $statusObj | ConvertTo-Json -Compress
    }
}

