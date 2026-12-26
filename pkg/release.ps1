# ShredWin - cut a release in one command.
# Usage:  .\pkg\release.ps1 -Version 2.1.2
# Does:   bump Cargo.toml + AppxManifest, static nightly build, repackage +
#         sign + register the MSIX (self-elevates via UAC), commit, tag,
#         push, and create the GitHub release with exe + msix assets.
# Requires: gh auth logged in, remote origin set, nightly toolchain.
param(
    [Parameter(Mandatory = $true)]
    [string]$Version
)
$ErrorActionPreference = "Stop"
$pkg  = $PSScriptRoot
$root = Split-Path $pkg -Parent
$env:Path = "C:\Program Files\Git\cmd;C:\Program Files\GitHub CLI;$env:Path"
$git = "C:\Program Files\Git\cmd\git.exe"
$gh  = "C:\Program Files\GitHub CLI\gh.exe"

function Invoke-ElevatedScript([string]$Script) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($admin) { & $Script; return }
    $log = Join-Path (Split-Path $Script -Parent) "install.log"
    Remove-Item $log -Force -ErrorAction SilentlyContinue
    Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $Script)
    for ($i = 0; $i -lt 100; $i++) {
        Start-Sleep -Seconds 3
        if ((Test-Path $log) -and ((Get-Content $log -Raw) -match "Transcript end")) { break }
    }
    $out = Get-Content $log -Raw
    if ($out -notmatch "(?m)^OK\s*$" -or $out -match "(?m)^FAILED") {
        throw "install_modern.ps1 did not report OK. Log:`n$out"
    }
    Write-Host "  install_modern: OK (elevated)"
}

# 1. Bump versions -----------------------------------------------------------
$ver4 = "$Version.0"
$cargoToml = Join-Path $root "Cargo.toml"
$manifest  = Join-Path $pkg  "AppxManifest.xml"
$cargo = [IO.File]::ReadAllText($cargoToml)
if ($cargo -notmatch '(?m)^version = "') { throw "version line not found in Cargo.toml" }
$cargo = [regex]::Replace($cargo, '(?m)^version = "[^"]+"', "version = `"$Version`"")
[IO.File]::WriteAllText($cargoToml, $cargo, [Text.UTF8Encoding]::new($false))
$man = [IO.File]::ReadAllText($manifest)
$man = [regex]::Replace($man, '(?<=Version=")\d+\.\d+\.\d+\.\d+(?=")', $ver4)
[IO.File]::WriteAllText($manifest, $man, [Text.UTF8Encoding]::new($false))
Write-Host "[1/7] versions bumped: cargo $Version, manifest $ver4"

# 2. Static nightly build ------------------------------------------------------
# Env RUSTFLAGS wins over config.toml rustflags; output lands in target\release
# (the old target\<triple>\release copy was a stale artifact from --target runs).
$env:RUSTFLAGS = "-C target-feature=+crt-static"
Push-Location $root
# Cargo prints all progress (including "Finished") on stderr; PowerShell
# turns redirected stderr lines into error records, which Stop preference
# would abort on. Run the build with Continue so the noise stays harmless.
$eap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try { cargo +nightly build --release 2>&1 | Select-Object -Last 1 | Write-Host }
finally { $ErrorActionPreference = $eap; Pop-Location }
$exe = Join-Path $root "target\release\shredwin.exe"
if (-not (Test-Path $exe)) { throw "build output missing: $exe" }
Write-Host "[2/7] built: $((Get-Item $exe).Length) bytes"

# 3. Deploy the running app: Program Files copy -------------------------------
$pfDir = "C:\Program Files\ShredWin"
$pfExe = Join-Path $pfDir "shredwin.exe"
if (Test-Path $pfDir) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($admin) {
        Copy-Item $exe $pfExe -Force
    } else {
        Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList @(
            "-NoProfile", "-Command", "Copy-Item '$exe' '$pfExe' -Force")
        Start-Sleep -Seconds 4
    }
    if ((Get-FileHash $pfExe).Hash -ne (Get-FileHash $exe).Hash) {
        throw "PF deploy failed: $pfExe hash mismatch"
    }
    Write-Host "[3/7] deployed to $pfDir (hash-verified)"
} else {
    Write-Host "[3/7] PF deploy skipped ($pfDir not present)"
}

# 4. MSIX: stage, pack, sign, register (elevates via UAC when needed) --------
Invoke-ElevatedScript (Join-Path $pkg "install_modern.ps1")
Write-Host "[4/7] msix packed, signed, registered"

# 4. Commit + tag + push ------------------------------------------------------
Push-Location $root
try {
    & $git add -A
    & $git -c user.name="Dr-PK420" -c user.email="356763982+Dr-PK420@users.noreply.github.com" `
        commit -m "release v$Version" | Select-Object -First 1 | Write-Host
    & $git tag -a "v$Version" -m "ShredWin v$Version"
    & $git push origin "master" --tags | Select-Object -Last 1 | Write-Host
} finally { Pop-Location }
Write-Host "[5/7] committed, tagged v$Version, pushed"

# 5. GitHub release -----------------------------------------------------------
$sha = (Get-FileHash $exe -Algorithm SHA256).Hash
$notesFile = Join-Path $env:TEMP "shredwin-notes.md"
@"
**ShredWin v$Version** - permanent file, folder and free-space destruction for Windows NTFS.

- Single static exe, no runtime dependencies (no VC++ redist needed)
- Methods: Zero / DoD 5220.22-M / Schneier / Gutmann
- ADS shredding, MFT churn, Restart Manager, reboot-delete, free-space wiper, SSD TRIM
- Right-click context menu self-registers on first launch
- SHA-256: ``$sha``

No installer - just run the exe. Windows may show one SmartScreen prompt
(unsigned build): *More info -> Run anyway*.
"@ | Set-Content $notesFile -Encoding UTF8
& $gh release create "v$Version" $exe (Join-Path $pkg "ShredWin.msix") `
    --title "ShredWin v$Version" --notes-file $notesFile |
    Select-Object -Last 1 | Write-Host
Remove-Item $notesFile -Force
Write-Host "[6/7] release created"

# 7. Verify -------------------------------------------------------------------
$size = (Get-Item $exe).Length
$ver = (Get-Item $exe).VersionInfo.FileVersion
Write-Host "[7/7] DONE - v$Version ($size bytes, FileVersion $ver, sha256 $sha)"
Write-Host "      https://github.com/Dr-PK420/ShredWin/releases/tag/v$Version"