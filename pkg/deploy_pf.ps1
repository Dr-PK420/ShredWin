# ShredWin — deploy the production install to C:\Program Files\ShredWin
# and re-register the classic context-menu verbs against it. Run ELEVATED.
$ErrorActionPreference = "Stop"
$root = "C:\Users\holdy\Desktop\ShredWin"
$dst  = "C:\Program Files\ShredWin"
Start-Transcript -Path "$root\pkg\deploy.log" -Force | Out-Null

try {
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    # Static-CRT build (no vcruntime140 dependency), icon embedded via winres.
    Copy-Item "$root\target\x86_64-pc-windows-msvc\release\shredwin.exe" $dst -Force
    "staged: $((Get-ChildItem $dst | ForEach-Object Name) -join ', ')"

    # Full re-register: uninstall removes stale Background verb + legacy
    # nested keys; install writes file+folder verbs with the Icon value.
    & "$dst\shredwin.exe" uninstall-context-menu
    & "$dst\shredwin.exe" install-context-menu

    "--- HKCR verification ---"
    # Probe with Test-Path first: reg.exe exits non-zero on a missing key and,
    # under ErrorActionPreference=Stop with 2>&1 redirection, that native error
    # record would abort the whole script (the Background verb is EXPECTED gone).
    function Show-Key($path) {
        "[$path]"
        if (Test-Path -LiteralPath "Registry::$path") { reg query $path } else { "(absent)" }
    }
    Show-Key 'HKCR\*\shell\ShredWin'
    Show-Key 'HKCR\*\shell\ShredWin\command'
    Show-Key 'HKCR\Directory\shell\ShredWin\command'
    "--- background verb (expect absent) ---"
    Show-Key 'HKCR\Directory\Background\shell\ShredWin\command'

    "--- explorer restart ---"
    Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
    Start-Sleep 2
    if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe; Start-Sleep 2 }
    "explorer: $((Get-Process explorer | Select-Object -First 1).Id)"
    "OK"
} catch {
    "FAILED: $_"
} finally {
    Stop-Transcript | Out-Null
}