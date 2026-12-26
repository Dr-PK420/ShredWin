# ShredWin 2.1.0

Permanent file, folder and free-space destruction for Windows NTFS — a
hand-rolled Win32 dark-mode GUI with a fully featured headless CLI behind it,
now with **hardware-aware SSD safety**: every target drive is probed for
SSD/TRIM capability and the engine adapts (1-pass on SSDs, volume-level DSM
retrim instead of temp files).

Everything ships in **one standalone exe**: **255 KB** (nightly static build)
or **389 KB** (stable build). No MSVC redistributable, no .NET, no DLL
companion files. The binary embeds a `requireAdministrator` manifest, an app
icon and a manifest resource, so it always launches elevated and can reach
locked files, NTFS alternate data streams and raw volume free space.

## Features

- **Methods**: Zero Fill (1-pass), DoD 5220.22-M (3-pass), Schneier
  (7-pass), Gutmann (35-pass) — random data from `BCryptGenRandom`.
- **Write-through, uncached fills** (`FILE_FLAG_WRITE_THROUGH |
  FILE_FLAG_NO_BUFFERING`, sector-aligned chunks with a cached tail handle
  for the final partial sector).
- **Truncate-then-refill** so overwrites hit live clusters even on
  compressed/sparse volumes.
- **Alternate data streams** enumerated and shredded stream-by-stream.
- **Defensive attributes** (read-only/system/hidden) stripped and restored.
- **MFT rename churn** — the record is renamed through random varying-length
  names so stale directory entries are overwritten.
- **Locked files**: Restart Manager lock detection, owner PIDs reported, and
  `MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)` scheduling when needed.
- **Free-space wiper** per volume (random passes over unallocated space).
- **Recycle Bin**: secure-empty (`$Recycle.Bin` / `shred-bin`).
- **Verification**: final pass read-back through the tail handle.
- **Context menu**: HKCR verbs *Shred Permanently* for files and folders,
  with embedded icon; auto-installed on first GUI launch unless removed.
- **GUI**: pure Win32 (`CreateWindowExW` + comctl32) — owner-drawn list,
  dark titlebar via DWM, drag-and-drop (`DragAcceptFiles`), multi-threaded
  progress, cancel, and a live working-set readout next to the drive badge
  (`RAM 16.0 MB`, `GetProcessMemoryInfo` on a 500 ms `SetTimer`, integer
  tenths-of-a-MB formatting — flat to ±1 MB even while shredding 20 GiB).
- **Console duality**: launches from a terminal print normally (stdout is
  rebound to `CONOUT$` only when no usable stdout handle exists);
  double-click or context-menu launch opens the GUI.

## SSD safety & TRIM

`src/storage_info.rs` probes the target volume through
`\\.\X:` (`IOCTL_STORAGE_QUERY_PROPERTY` → `StorageDeviceSeekPenaltyProperty`
+ `StorageDeviceTrimProperty`), cached per drive letter. The GUI shows a
badge — `Target Drive C: [SSD - TRIM Active | 1-Pass Safe Mode]` vs
`[HDD - Full Multi-Pass]` — and the CLI prints the same verdict before a
shred:

- **SSD pass reduction**: multi-pass overwrites collapse to a single random
  pass unless `--force-multipass` is given — wear-levelling can remap
  physical pages, so extra passes only burn write endurance. The reduction
  is logged with the reason.
- **File-level TRIM**: after overwrite + `FlushFileBuffers`, each shredded
  file gets `FSCTL_FILE_LEVEL_TRIM` before truncation/delete (tolerated when
  the stack answers `ERROR_FILE_LEVEL_TRIM_NOT_SUPPORTED`).
- **Free-space retrim**: on SSD + TRIM volumes `wipe-free` issues a
  volume-level `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` (DeviceDsmAction_Trim,
  classic ntddstor.h code, chunked DSM blocks with 64 MiB ranges) instead of
  writing gigabytes of temp files — a 1.8 TiB NVMe volume retrim completes
  in ~21 s. Zero-fill temp files remain the fallback (and the SSD-without-
  TRIM path); `--force-zerofill` demands temp files unconditionally.
- Transient `ERROR_ACCESS_DENIED` / `ERROR_INVALID_HANDLE` from the volume
  manager right after another trim are retried briefly before the fallback
  kicks in.

## Source layout

| File | Role |
| --- | --- |
| `src/main.rs` | Mode selection (CLI vs GUI), console attach/detach |
| `src/cli.rs` | Hand-rolled arg parsing, progress bar, prompts, exit codes |
| `src/gui.rs` | Pure Win32 GUI: windows, controls, drag-drop, dark mode |
| `src/shred.rs` | Shred engine: passes, ADS, MFT churn, workers, free-space wipe |
| `src/storage_info.rs` | Drive SSD/TRIM probe, per-letter cache, volume DSM retrim |
| `src/win32fs.rs` | Raw Win32 file/stream/registry plumbing, `ShredWriter` |
| `src/menu.rs` | HKCR context-menu verb install/uninstall |
| `build.rs` | winres: manifest + icon embedding |
| `app.manifest` | requireAdministrator, PerMonitorV2, comctl32 v6 |

GUI RAM readout: `Win32_System_ProcessStatus` (`GetProcessMemoryInfo` →
`PROCESS_MEMORY_COUNTERS.WorkingSetSize` against `GetCurrentProcess()`),
stack-allocated counters, no allocations per tick.

Dependencies: `windows-sys` 0.61 (feature-gated raw bindings) and `winres`
at build time. No `rand`, `clap`, `indicatif`, `zeroize`, `crossbeam` —
randomness is BCryptGenRandom, args are parsed by hand, progress rides a
`std::sync::mpsc` channel with atomics, and buffers are zeroed with
volatile writes + `compiler_fence`.

## Building

Stable Rust (MSVC) with the repo's `.cargo/config.toml` (static CRT):

```powershell
cd ShredWin
cargo build --release
# -> target\release\shredwin.exe            (~389 KB, dynamic CRT imports)
```

Smallest binary — nightly build-std with `panic=immediate-abort` and a
fully static CRT (no `VCRUNTIME140.dll` / `api-ms-win-crt-*` imports):

```powershell
rustup toolchain install nightly --component rust-src
cd ShredWin
$env:RUSTFLAGS = '-Cpanic=immediate-abort -Zunstable-options -Ctarget-feature=+crt-static'
cargo +nightly build -Z build-std=std,panic_abort -Zunstable-options `
    --release --target x86_64-pc-windows-msvc
Remove-Item Env:RUSTFLAGS
# -> target\x86_64-pc-windows-msvc\release\shredwin.exe   (~255 KB)
```

| Build | Size | CRT |
| --- | --- | --- |
| stable, `opt-level="z"`, LTO fat, 1 CGU, symbols stripped | 389 KB | dynamic |
| nightly `panic=immediate-abort` + static CRT | **255 KB** | static |

Optionally `/MERGE:.rdata=.text` via `-C link-arg` trims a few more KB.

Release profile (`Cargo.toml`): `opt-level="z"`, `lto="fat"`,
`codegen-units=1`, `panic="abort"`, `strip="symbols"`.

## Production install

```powershell
# Elevated — copies the exe to C:\Program Files\ShredWin and registers the
# context-menu verbs against that location (restarts Explorer):
pkg\deploy_pf.ps1
```

Portable: share `shredwin.exe` alone; the recipient drops it anywhere stable
and double-clicks it once — the GUI self-registers the context-menu verbs
against its own path on launch (and re-registers if the exe is later moved or
copied). Removal is remembered: an explicit `uninstall-context-menu` suppresses
the auto-install. (SmartScreen warns on unsigned downloads; UAC prompts on
every use by design.)

## CLI

```text
shredwin --shred <path...> [--method 1|3|7|35] [-f|--force] [--reboot]
         [--no-verify] [-t <threads>] [--force-multipass]
shredwin wipe-free <drive> [--method ...] [-f] [--force-zerofill]
shredwin shred-bin [...]            # secure-empty the Recycle Bin
shredwin install-context-menu       # HKCR verbs on/off
shredwin uninstall-context-menu
shredwin --help | -V
shredwin [--cli] [paths...]         # GUI-style paths forced headless
```

Confirmation only prompts when stdin is a real console; piped, redirected or
absent stdin (context menu, scripts, automation) proceeds without prompting —
or pass `-f`.

## Verified

- File / folder / ADS shred, all four methods, elevated — target files and
  shredded directory trees removed.
- `--version` / `--help` / full report through redirected stdout (file, pipe
  and Start-Process capture).
- Context-menu verb install/uninstall round-trip (HKCR, Icon value points at
  the deployed exe).
- GUI launch (dark window, list, drag-drop), killable; free-space wiper
  path exercised on the engine level.
- SSD path (2 TB NVMe, TRIM-capable): drive probe → 1-pass override with
  reason logged, `--force-multipass` keeps 3 passes, per-file
  `FSCTL_FILE_LEVEL_TRIM` attempted (NVMe stack answers 326 — tolerated),
  and volume DSM retrim of the full 1.82 TiB in 21 s, both before and after
  a shred run, exit 0.