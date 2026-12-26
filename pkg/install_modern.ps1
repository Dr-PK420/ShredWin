# ShredWin - install the Windows 11 modern context-menu package.
# Run ELEVATED (requireAdministrator via UAC). Log: pkg\install.log
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$pkg  = $PSScriptRoot
$log  = Join-Path $pkg "install.log"
Start-Transcript -Path $log -Force | Out-Null

try {
    # 1. Stage the current exe into the package dir. The COM surrogate DLL
    # (shredwin_command.dll) is NOT a cargo artifact - the copy living in pkg
    # is the only surviving one, so it is used as-is.
    Copy-Item (Join-Path $root "target\release\shredwin.exe") $pkg -Force
    if (-not (Test-Path (Join-Path $pkg "shredwin_command.dll"))) {
        throw "shredwin_command.dll missing from pkg (sole copy - no rebuild source)"
    }
    Write-Host "[1/5] binaries staged"

    # 2. Signing cert (self-signed, code-signing EKU) - reuse if present
    $pfxPath = Join-Path $pkg "shredwin.pfx"
    $pwd = ConvertTo-SecureString "shredwin-signing" -AsPlainText -Force
    $cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq "CN=ShredWin" } |
        Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -Type Custom -Subject "CN=ShredWin" `
            -KeyUsage DigitalSignature -FriendlyName "ShredWin Signing" `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3")
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $pwd -Force | Out-Null
    } else {
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $pwd -Force | Out-Null
    }
    Write-Host "[2/6] cert: $($cert.Thumbprint)"

    # 3. Pack .msix via mapping file (manifest + exe + command DLL only)
    $kit = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64"
    $msix = Join-Path $pkg "ShredWin.msix"
    $map  = Join-Path $pkg "pack_mapping.txt"
    @"
[Files]
"$pkg\AppxManifest.xml"            "AppxManifest.xml"
"$pkg\shredwin.exe"                "shredwin.exe"
"$pkg\shredwin_command.dll"        "shredwin_command.dll"
"$pkg\Assets\StoreLogo.png"          "Assets\StoreLogo.png"
"$pkg\Assets\Square150x150Logo.png"  "Assets\Square150x150Logo.png"
"$pkg\Assets\Square71x71Logo.png"    "Assets\Square71x71Logo.png"
"$pkg\Assets\Square44x44Logo.png"    "Assets\Square44x44Logo.png"
"@ | Set-Content -Path $map -Encoding Unicode
    if (Test-Path $msix) { Remove-Item $msix -Force }
    & "$kit\MakeAppx.exe" pack /o /f $map /p $msix
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $msix)) { throw "MakeAppx failed ($LASTEXITCODE)" }
    Write-Host "[3/6] packed: $((Get-Item $msix).Length) bytes"

    # 4. Sign the package
    & "$kit\signtool.exe" sign /fd SHA256 /f $pfxPath /p "shredwin-signing" $msix
    if ($LASTEXITCODE -ne 0) { throw "signtool failed ($LASTEXITCODE)" }
    Write-Host "[4/6] signed"

    # 5. Trust the cert (root + people stores)
    Import-PfxCertificate -FilePath $pfxPath -CertStoreLocation "Cert:\LocalMachine\Root"         -Password $pwd | Out-Null
    Import-PfxCertificate -FilePath $pfxPath -CertStoreLocation "Cert:\LocalMachine\TrustedPeople" -Password $pwd | Out-Null
    Write-Host "[5/6] cert trusted"

    # 6. Remove any existing package (needed for a version downgrade), then register per-user
    Get-AppxPackage ShredWin -ErrorAction SilentlyContinue |
        ForEach-Object { Remove-AppxPackage -Package $_.PackageFullName -ErrorAction SilentlyContinue }
    Add-AppxPackage -Path $msix -ForceApplicationShutdown
    $pkgs = Get-AppxPackage ShredWin
    if ($pkgs) { Write-Host "[6/6] registered: $($pkgs.PackageFullName)" }
    else        { throw "Add-AppxPackage returned but package not found" }

    Write-Host "OK"
} catch {
    Write-Host "FAILED: $_"
} finally {
    Stop-Transcript | Out-Null
}