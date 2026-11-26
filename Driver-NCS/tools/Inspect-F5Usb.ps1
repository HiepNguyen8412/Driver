# Read-only VM diagnostic when F5 shows a USB but cannot approve it.
# Run inside the guest: powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\Inspect-F5Usb.ps1 -DriveLetter E
param(
    [ValidatePattern('^[A-Za-z]$')]
    [string]$DriveLetter = 'E'
)

$ErrorActionPreference = 'Stop'
$drive = $DriveLetter.ToUpperInvariant()
Write-Output "F5 read-only USB diagnosis for ${drive}: (no policy changes)"

function Get-DiskNumberForDrive {
    param([Parameter(Mandatory = $true)][string]$Letter)

    try {
        $partition = Get-Partition -DriveLetter $Letter -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $partition) {
            return [uint32]$partition.DiskNumber
        }
    } catch {
        # Superfloppy / unpartitioned USB or Storage module limitations: fall back to WMI/CIM.
    }

    $logical = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='${Letter}:'" -ErrorAction SilentlyContinue
    if ($null -ne $logical) {
        $diskPartitions = Get-CimAssociatedInstance -InputObject $logical -ResultClassName Win32_DiskPartition -ErrorAction SilentlyContinue
        foreach ($part in @($diskPartitions)) {
            $drives = Get-CimAssociatedInstance -InputObject $part -ResultClassName Win32_DiskDrive -ErrorAction SilentlyContinue
            foreach ($d in @($drives)) {
                return [uint32]$d.Index
            }
        }
    }
    return $null
}

try {
    try {
        $vol = Get-CimInstance -ClassName Win32_Volume -Filter "DriveLetter='${drive}:'" -ErrorAction SilentlyContinue
        if ($null -ne $vol -and -not [string]::IsNullOrWhiteSpace($vol.DeviceID)) {
            Write-Output ('VolumeDeviceID={0}' -f $vol.DeviceID)
        }
    } catch {}

    $diskNumber = Get-DiskNumberForDrive -Letter $drive
    if ($null -eq $diskNumber) {
        Write-Output "DiskNumber: not resolved for ${drive}:"
        exit 2
    }

    $disk = Get-Disk -Number $diskNumber -ErrorAction SilentlyContinue
    if ($null -ne $disk) {
        Write-Output ('DiskNumber={0}; BusType={1}; FriendlyName={2}' -f `
            $disk.Number, $disk.BusType, $disk.FriendlyName)
        Write-Output ('IsBoot={0}; IsSystem={1}' -f $disk.IsBoot, $disk.IsSystem)
    } else {
        Write-Output ('DiskNumber={0}' -f $diskNumber)
    }

    $cimDisk = Get-CimInstance -ClassName Win32_DiskDrive -Filter "Index=$diskNumber"
    if ($null -eq $cimDisk) {
        Write-Output 'PNPDeviceID: not found through Win32_DiskDrive'
        exit 2
    }
    Write-Output ('Model={0}; InterfaceType={1}' -f $cimDisk.Model, $cimDisk.InterfaceType)
    Write-Output ('PNPDeviceID={0}' -f $cimDisk.PNPDeviceID)
    try {
        $instProp = Get-PnpDeviceProperty -InstanceId $cimDisk.PNPDeviceID `
            -KeyName 'DEVPKEY_Device_InstanceId' -ErrorAction Stop
        Write-Output ('InstanceID={0}' -f $instProp.Data)
    } catch {
        Write-Output ('InstanceID query unavailable: {0}' -f $_.Exception.Message)
    }
    try {
        $parent = Get-PnpDeviceProperty -InstanceId $cimDisk.PNPDeviceID `
            -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop
        Write-Output ('ParentID={0}' -f $parent.Data)
    } catch {
        Write-Output ('ParentID query unavailable: {0}' -f $_.Exception.Message)
    }
} catch {
    Write-Output ('Diagnosis failed: {0}' -f $_.Exception.Message)
    exit 1
}

Write-Output 'This output is for diagnosis only; a drive letter or an arbitrary PnP ID is not an approval.'
