# Re-register ShredWin from the package directory (sparse style) + refresh shell.
$ErrorActionPreference = "Continue"
$log = "C:\Users\holdy\Desktop\ShredWin\pkg\install.log"
Start-Transcript -Path $log -Force | Out-Null
try {
    $pkg = Get-AppxPackage ShredWin
    if ($pkg) {
        Remove-AppxPackage -Package $pkg.PackageFullName
        Write-Host "[1/3] removed old registration"
    }
    Add-AppxPackage -Register "C:\Users\holdy\Desktop\ShredWin\pkg\AppxManifest.xml" -ForceApplicationShutdown -ForceUpdateFromAnyVersion
    Write-Host "[2/3] re-registered from directory"
    $p2 = Get-AppxPackage ShredWin
    if ($p2) { Write-Host "status: $($p2.Status)  $($p2.PackageFullName)" } else { Write-Host "NOT FOUND after register" }
} catch {
    Write-Host "FAILED: $_"
} finally {
    Stop-Transcript | Out-Null
}