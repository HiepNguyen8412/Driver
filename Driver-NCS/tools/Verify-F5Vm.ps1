# Read-only preflight / post-install checks for the isolated F5 VM prototype.
# No file writes, service changes, or policy mutations in this script.
[CmdletBinding()]
param(
    [ValidateSet('Preflight', 'PostInstall')]
    [string]$Phase = 'Preflight',
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug'
)

$ErrorActionPreference = 'Stop'

try {
    $projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    $buildRoot = Join-Path $projectRoot ("x64\$Configuration")
    $driverOutput = Join-Path $buildRoot 'DlpMinifilter'
    $driverPath = Join-Path $driverOutput 'DlpMinifilter.sys'
    if ($Configuration -eq 'Release') {
        # GUI .vcxproj intentionally emits Release to the driver package folder.
        $guiPath = Join-Path $driverOutput 'DlpGui.exe'
    } else {
        $guiPath = Join-Path $buildRoot 'DlpGui.exe'
    }
    # CLI .vcxproj explicitly emits to x64/<Configuration> for both builds.
    $cliPath = Join-Path $buildRoot 'DlpCli.exe'
    # The certificate shipped beside the freshly signed SYS is authoritative.
    # In the uploaded Release ZIP, the certificate one directory ABOVE the SYS
    # was from October and belonged to a DIFFERENT signing key.
    $certPath = Join-Path $driverOutput 'DlpMinifilter.cer'
    if (-not (Test-Path -LiteralPath $certPath -PathType Leaf)) {
        $certPath = Join-Path $buildRoot 'DlpMinifilter.cer'
    }

    Write-Host "[INFO] F5 VM Preflight configuration: $Configuration"
    Write-Host "[INFO] Kernel target: $driverPath"
    Write-Host "[INFO] GUI target:    $guiPath"
    Write-Host "[INFO] CLI target:    $cliPath"
    Write-Host "[INFO] Certificate:   $certPath"

    foreach ($path in @($driverPath, $guiPath, $cliPath, $certPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Thiếu binary/certificate $Configuration bắt buộc: $path. Hãy Rebuild Solution x64 $Configuration."
        }
    }

    $sourceOutputPairs = @(
        @{ Source = 'Driver\Features\UsbAllowlist\UsbAllowlist.c'; Output = $driverPath; Name = 'Kernel F5' },
        @{ Source = 'UserMode\GUI\main.cpp'; Output = $guiPath; Name = 'GUI F5' },
        @{ Source = 'UserMode\CLI\main.cpp'; Output = $cliPath; Name = 'CLI F5' }
    )

    foreach ($pair in $sourceOutputPairs) {
        $sourcePath = Join-Path $projectRoot $pair.Source
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            throw "Thiếu source cần đối chiếu: $sourcePath"
        }
        $sourceInfo = Get-Item -LiteralPath $sourcePath
        $outputInfo = Get-Item -LiteralPath $pair.Output
        Write-Host ("[INFO] " + $pair.Name + ": source UTC=" +
            $sourceInfo.LastWriteTimeUtc.ToString('o') + ", output UTC=" +
            $outputInfo.LastWriteTimeUtc.ToString('o'))
        if ($outputInfo.LastWriteTimeUtc -lt $sourceInfo.LastWriteTimeUtc) {
            # File copy/unzip on the VM can change LastWriteTimeUtc without
            # changing the bytes. Timestamps are diagnostic only, not proof.
            Write-Host ("[WARN] Timestamp changed: " + $pair.Name +
                ". If this was rebuilt, verify the output path and signature.")
        }
    }

    # Validate the actual embedded Authenticode signer, NOT the filename alone.
    # This check does not require trusting the self-signed certificate yet.
    $signature = Get-AuthenticodeSignature -LiteralPath $driverPath
    if ($null -eq $signature.SignerCertificate) {
        throw "SYS_UNSIGNED: driver has no embedded Authenticode signer: $driverPath"
    }
    $candidateCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certPath)
    try {
        $embeddedThumbprint = $signature.SignerCertificate.Thumbprint
        $candidateThumbprint = $candidateCertificate.Thumbprint
        Write-Host ("[INFO] SYS signer thumbprint: " + $embeddedThumbprint)
        Write-Host ("[INFO] CER thumbprint:        " + $candidateThumbprint)
        Write-Host ("[INFO] Signature status before cert import: " + $signature.Status)
        if ($embeddedThumbprint -ne $candidateThumbprint) {
            throw ("SIGNER_MISMATCH: SYS is signed by " + $embeddedThumbprint +
                ", but certificate at " + $certPath + " is " + $candidateThumbprint)
        }
    } finally {
        $candidateCertificate.Dispose()
    }

    $expectedHash = (Get-FileHash -LiteralPath $driverPath -Algorithm SHA256).Hash
    Write-Host "[OK] $Configuration SYS: $driverPath"
    Write-Host "[OK] SHA256 : $expectedHash"
    Write-Host "[OK] $Configuration GUI: $guiPath"
    Write-Host "[OK] $Configuration CLI: $cliPath"

    if ($Phase -eq 'PostInstall') {
        $installedPath = Join-Path $env:WINDIR 'System32\drivers\DlpMinifilter.sys'
        if (-not (Test-Path -LiteralPath $installedPath -PathType Leaf)) {
            throw "Driver chưa được copy vào $installedPath"
        }
        $installedHash = (Get-FileHash -LiteralPath $installedPath -Algorithm SHA256).Hash
        if ($installedHash -ne $expectedHash) {
            throw "SYS đã cài không trùng SYS $Configuration mới! Installed=$installedHash; Expected=$expectedHash"
        }

        function Invoke-NativeQuiet {
            param([Parameter(Mandatory = $true)][scriptblock]$Command)
            $prevAction = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $Command
                $code = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevAction
            }
            $lines = @($output | ForEach-Object { $_.ToString() })
            return [PSCustomObject]@{
                ExitCode = $code
                Text     = ($lines -join "`n")
            }
        }

        # Get-Service does not enumerate device-driver services (Microsoft docs).
        # sc.exe query <name> does query FILE_SYSTEM_DRIVER and reports numeric state 4.
        $driverStateRes = Invoke-NativeQuiet { & sc.exe query DlpMinifilter 2>&1 }
        if ($driverStateRes.ExitCode -ne 0) {
            throw ("sc.exe query DlpMinifilter failed: " + ($driverStateRes.Text -replace "\r?\n", ' | '))
        }
        if ($driverStateRes.Text -notmatch '(?im)^\s*STATE\s*:\s*4\b') {
            throw "DlpMinifilter chưa RUNNING theo sc.exe query: $($driverStateRes.Text)"
        }
        $filtersRes = Invoke-NativeQuiet { & fltmc.exe filters 2>&1 }
        if ($filtersRes.ExitCode -ne 0 -or ($filtersRes.Text -notmatch '(?im)^DlpMinifilter\b')) {
            throw 'Filter chưa hiện trong fltmc filters.'
        }

        # One driver hosts all three features. Verify the F2 query IPC as
        # well as F5; neither query is a USB enforcement/functional test.
        Write-Host "[*] Xác nhận Feature 2 policy query bằng CLI $Configuration..."
        $executionRes = Invoke-NativeQuiet { & $cliPath exec status 2>&1 }
        Write-Host $executionRes.Text
        if ($executionRes.ExitCode -ne 0 -or $executionRes.Text -notmatch 'Master Switch') {
            throw 'F2 policy query chưa được Kernel trả lời hợp lệ.'
        }

        Write-Host "[*] Xác nhận Feature 5 policy query bằng CLI $Configuration..."
        $f5Res = Invoke-NativeQuiet { & $cliPath f5 status 2>&1 }
        Write-Host $f5Res.Text
        if ($f5Res.ExitCode -ne 0 -or $f5Res.Text -notmatch 'F5 mode=') {
            throw 'F5 IPC không được Kernel ACK. Không thể xác nhận driver đang chạy hỗ trợ Feature 5.'
        }
        Write-Host '[OK] Service/SYS, F2 query, F5 query checked. F1/F2/F5 enforcement still requires separate VM tests.'
    } else {
        Write-Host '[OK] Preflight PASS: selected binary/certificate match; no system changes.'
    }

    exit 0
} catch {
    [Console]::Error.WriteLine("[FAIL] $($_.Exception.Message)")
    exit 1
}
