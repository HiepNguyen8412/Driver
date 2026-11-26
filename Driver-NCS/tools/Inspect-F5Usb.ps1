# Read-only VM diagnostic when F5 shows a USB but cannot approve it.
# Run inside the guest: powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\Inspect-F5Usb.ps1 -DriveLetter E
param(
    [ValidatePattern('^[A-Za-z]$')]
    [string]$DriveLetter = 'E'
)

$ErrorActionPreference = 'Stop'
$drive = $DriveLetter.ToUpperInvariant()
Write-Output "F5 read-only USB diagnosis for ${drive}: (no policy changes)"

try {
    $partition = Get-Partition -DriveLetter $drive
    $disk = Get-Disk -Number $partition.DiskNumber
    Write-Output ('DiskNumber={0}; BusType={1}; FriendlyName={2}' -f `
        $disk.Number, $disk.BusType, $disk.FriendlyName)
    Write-Output ('IsBoot={0}; IsSystem={1}' -f $disk.IsBoot, $disk.IsSystem)

    $cimDisk = Get-CimInstance -ClassName Win32_DiskDrive -Filter "Index=$($disk.Number)"
    if ($null -eq $cimDisk) {
        Write-Output 'PNPDeviceID: not found through Win32_DiskDrive'
        exit 2
    }
    Write-Output ('Model={0}; InterfaceType={1}' -f $cimDisk.Model, $cimDisk.InterfaceType)
    Write-Output ('PNPDeviceID={0}' -f $cimDisk.PNPDeviceID)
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
