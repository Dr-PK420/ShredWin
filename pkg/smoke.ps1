# ShredWin smoke test — run elevated: GUI launch, CLI shred, verb check.
$exe = 'C:\Program Files\ShredWin\shredwin.exe'
Start-Transcript -Path (Join-Path $PSScriptRoot 'smoke.log') -Force

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class W {
    [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h, System.Text.StringBuilder s, int n);
}
"@

# 1. GUI launch
$p = Start-Process $exe -PassThru
Start-Sleep -Seconds 5
$alive = Get-Process -Id $p.Id -ErrorAction SilentlyContinue
if ($alive) {
    "GUI-ALIVE=True title=[$($alive.MainWindowTitle)]"
    $sb = New-Object System.Text.StringBuilder 256
    [void][W]::GetClassName($alive.MainWindowHandle, $sb, 256)
    "GUI-CLASS=$($sb.ToString())"
} else {
    "GUI-ALIVE=False"
}

# 2. Close it
if ($alive) {
    $alive.CloseMainWindow() | Out-Null
    Start-Sleep -Seconds 3
    if (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { Stop-Process -Id $p.Id -Force }
    Start-Sleep -Seconds 1
    "GUI-STOPPED=$((-not [bool](Get-Process -Id $p.Id -ErrorAction SilentlyContinue)))"
}

# 3. CLI shred of a dummy file
$f = Join-Path $env:TEMP 'shredwin-smoke.txt'
[IO.File]::WriteAllText($f, 'secret payload 1234567890')
& $exe --cli shred $f -f
"CLI-EXIT=$LASTEXITCODE"
"FILE-GONE=$(-not (Test-Path $f))"

# 4. Context menu verbs
foreach ($k in @('HKCR\*\shell\ShredWin\command','HKCR\Directory\shell\ShredWin\command','HKCR\Directory\Background\shell\ShredWin\command')) {
    $out = (reg query $k 2>$null | Out-String)
    if ($out -match 'shredwin\.exe') { "VERB-OK=$k" } else { "VERB-MISSING=$k" }
}
Stop-Transcript