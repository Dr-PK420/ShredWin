# ShredWin 1.0.0

Permanent file, folder and free-space destruction for Windows NTFS — now with
passphrase encryption, encrypted bundles and guarded NVMe sanitize. A
hand-rolled Win32 dark-mode GUI with a fully featured headless CLI behind it,
and hardware-aware SSD safety: every target drive is probed for SSD/TRIM
capability and the engine adapts (1-pass on SSDs, volume-level DSM retrim
instead of temp files).

Everything ships in **one standalone exe** (~550 KB, static CRT): no MSVC
redistributable, no .NET, no DLL companion files. The binary embeds a
`requireAdministrator` manifest and an app icon, so it always launches elevated
and can reach locked files, NTFS alternate data streams and raw volume free
space.

## Features

### Destruction
- **Methods**: Zero Fill (1-pass), DoD 5220.22-M (3-pass), Schneier (7-pass),
  Gutmann (35-pass) — random data from `BCryptGenRandom`.
- **Write-through, uncached fills** (`FILE_FLAG_WRITE_THROUGH |
  FILE_FLAG_NO_BUFFERING`, sector-aligned chunks with a cached tail handle for
  the final partial sector).
- **Truncate-then-refill** so overwrites hit live clusters even on
  compressed/sparse volumes.
- **Alternate data streams** enumerated and shredded stream-by-stream.
- **Defensive attributes** (read-only/system/hidden) stripped and restored.
- **MFT rename churn** — the record is renamed through random varying-length
  names so stale directory entries are overwritten.
- **Locked files**: Restart Manager lock detection, owner PIDs reported, and
  `MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)` scheduling when needed.
- **Free-space wiper** per volume; **Recycle Bin** secure-empty
  (`$Recycle.Bin` / `shred-bin`).
- **Verification**: final-pass read-back through the tail handle.

### Encryption & bundles
- **`.swenc` containers** — passphrase-encrypted files/folders (`encrypt`,
  `decrypt`); the original is kept until you shred it. `crypto-erase` overwrites
  and deletes the containers (irreversible).
- **`.swarc` bundles** — many files/folders packed into one encrypted archive
  (`bundle`, `unbundle`). Folder structure is preserved, path traversal is
  rejected, and overwriting is refused. The whole bundle is held in memory, so
  it must fit in RAM.

### NVMe sanitize
- **Guarded Drive Sanitize** (`sanitize`) lists physical drives and their NVMe
  sanitize capabilities; `sanitize --drive <n> --action <block|crypto>` issues
  an irreversible NVMe Sanitize via media reinitialize. Not-supported media
  rejections are explained rather than silently ignored.

### Efficiency & scheduling
- **Eco low-CPU mode** (`--low-cpu` / `--eco`) — background scheduling + chunk
  pacing keeps CPU near 1–2% while shredding.
- **Scheduled shred** (`--schedule HH:MM`) registers a daily elevated task;
  `--schedule off` removes it.
- **`--selftest`** verifies the crypto, shred and wipe-temp-sweep primitives
  (bundle round-trip, wrong-passphrase rejection, traversal refusal).

### Interface
- **Context menus** — classic HKCR *Shred Permanently* verbs for files and
  folders (embedded icon), plus a **Windows 11 modern (Fluent) menu** shipped as
  an MSIX package. Auto-installed on first GUI launch unless removed.
- **GUI**: pure Win32 (`CreateWindowExW` + comctl32) — owner-drawn list, dark
  titlebar via DWM, drag-and-drop (`DragAcceptFiles`), multi-threaded progress,
  cancel, Bundle / Unbundle buttons, and a live working-set readout next to the
  drive badge (`GetProcessMemoryInfo` on a 500 ms `SetTimer`).
- **Console duality**: launches from a terminal print normally; double-click or
  context-menu launch opens the GUI.

## SSD safety & TRIM

`src/storage_info.rs` probes the target volume through `\\.\X:`
(`IOCTL_STORAGE_QUERY_PROPERTY` → `StorageDeviceSeekPenaltyProperty` +
`StorageDeviceTrimProperty`), cached per drive letter. The GUI shows a badge —
`Target Drive C: [SSD - TRIM Active | 1-Pass Safe Mode]` vs
`[HDD - Full Multi-Pass]` — and the CLI prints the same verdict before a shred:

- **SSD pass reduction**: multi-pass overwrites collapse to a single random pass
  unless `--force-multipass` is given — wear-levelling can remap physical pages,
  so extra passes only burn write endurance. The reduction is logged with the
  reason.
- **File-level TRIM**: after overwrite + `FlushFileBuffers`, each shredded file
  gets `FSCTL_FILE_LEVEL_TRIM` before truncation/delete (tolerated when the
  stack answers `ERROR_FILE_LEVEL_TRIM_NOT_SUPPORTED`).
- **Free-space retrim**: on SSD + TRIM volumes `wipe-free` issues a volume-level
  `IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES` (DeviceDsmAction_Trim, chunked DSM
  blocks with 64 MiB ranges) instead of writing gigabytes of temp files — a
  1.8 TiB NVMe volume retrim completes in ~21 s. Zero-fill temp files remain the
  fallback (and the SSD-without-TRIM path); `--force-zerofill` demands temp files
  unconditionally.
- Transient `ERROR_ACCESS_DENIED` / `ERROR_INVALID_HANDLE` from the volume
  manager right after another trim are retried briefly before the fallback kicks
  in.

## Source layout

| File | Role |
| --- | --- |
| `src/main.rs` | Mode selection (CLI vs GUI), console attach/detach |
| `src/cli.rs` | Hand-rolled arg parsing, help, progress bar, prompts, exit codes |
| `src/gui.rs` | Pure Win32 GUI: windows, controls, drag-drop, dark mode, bundle/unbundle |
| `src/crypto.rs` | `.swenc` encrypt/decrypt + `.swarc` bundle/unbundle (passphrase, versioned header) |
| `src/shred.rs` | Shred engine: passes, ADS, MFT churn, workers, free-space wipe |
| `src/sanitize.rs` | Guarded NVMe Drive Sanitize (block/crypto via media reinitialize) |
| `src/storage_info.rs` | Drive SSD/TRIM probe, per-letter cache, volume DSM retrim |
| `src/win32fs.rs` | Raw Win32 file/stream/registry plumbing, `ShredWriter` |
| `src/menu.rs` | HKCR context-menu verb install/uninstall |
| `build.rs` | winres: manifest + icon embedding |
| `app.manifest` | requireAdministrator, PerMonitorV2, comctl32 v6 |

Dependencies: `windows-sys` 0.61 (feature-gated raw bindings) and `winres` 0.1.12
at build time. No `rand`, `clap`, `indicatif`, `zeroize`, `crossbeam` — randomness
is `BCryptGenRandom`, args are parsed by hand, progress rides a
`std::sync::mpsc` channel with atomics, and buffers are zeroed with volatile
writes + `compiler_fence`.

## Building

Stable Rust (MSVC). The repo's `.cargo/config.toml` links the CRT statically
(`/MT`), so the release exe is fully standalone — it runs on any stock Windows
10/11 with no Visual C++ redistributable:

```powershell
cargo build --release
# -> target\release\shredwin.exe   (~550 KB, static CRT)
```

Release profile (`Cargo.toml`) is tuned for size: `opt-level="z"`, `lto="fat"`,
`codegen-units=1`, `panic="abort"`, `strip="symbols"`.

## Install

All routes are elevated (UAC by design).

**Classic context menu (any Windows 10/11)** — copy the exe to Program Files and
register the HKCR verbs against that stable location (restarts Explorer):

```powershell
pkg\deploy_pf.ps1
```

**Modern Windows 11 menu (Fluent)** — packs and installs an MSIX package that
adds the modern context-menu entry through a COM surrogate
(`shredwin_command.dll`):

```powershell
pkg\install_modern.ps1
```

**Portable** — share `shredwin.exe` alone; the recipient drops it anywhere stable
and double-clicks it once. The GUI self-registers the classic context menu
against its own path on launch (and re-registers if the exe is later moved or
copied). An explicit `uninstall-context-menu` suppresses the auto-install.

SmartScreen warns on unsigned downloads; the MSIX route signs with a self-signed
certificate.

## CLI

```text
shredwin.exe                          open the GUI (registers the context menu on first run)
shredwin.exe shred <paths...>         shred files and folders
shredwin.exe shred-bin                secure-empty every Recycle Bin
shredwin.exe wipe-free <path>         wipe free space on a volume
shredwin.exe sanitize                 list physical drives + NVMe sanitize capabilities
shredwin.exe sanitize --drive <n>     NVMe Sanitize on drive n (IRREVERSIBLE)
shredwin.exe encrypt <paths...>       encrypt files/folders into .swenc containers
shredwin.exe decrypt <paths...>       decrypt .swenc containers (passphrase needed)
shredwin.exe crypto-erase <paths...>  overwrite + delete .swenc files (IRREVERSIBLE)
shredwin.exe bundle <paths...>        pack files/folders into one encrypted .swarc
shredwin.exe unbundle <bundle> [dest] extract .swarc bundles into a folder
shredwin.exe install-context-menu     register "Shred Permanently" (elevated)
shredwin.exe uninstall-context-menu   remove the registration
shredwin.exe --selftest               verify crypto, shred and sweep primitives
shredwin.exe --schedule 02:30 <paths> shred targets daily at 02:30 (task)
shredwin.exe --schedule off           remove the scheduled task
shredwin.exe --cli shred <paths...>   headless shred of bare paths
shredwin.exe --shred <paths...>       flag-style shred
shredwin.exe --wipe-free <path>       flag-style free-space wipe

Options:
  --method <zero|dod|schneier|gutmann>  sanitization method (aliases: 1/3/7/35)
  -f, --force                           skip the confirmation prompt
  --reboot                              schedule locked files for reboot-delete
  -t, --threads <n>                     worker thread count
  --no-verify                           disable read-back verification
  --force-multipass                     keep multi-pass patterns on SSDs
  --force-zerofill                      force the zero-fill free-space wipe
  --low-cpu, --eco                      keep CPU near 1-2% while shredding
  --drive <n>                           physical drive number (sanitize)
  --action <block|crypto>               sanitize operation (NVMe only)
  --passphrase <pw>                     encryption passphrase (prompted if omitted)
  --schedule HH:MM                      register a daily shred task; --schedule off removes it
  --selftest                            built-in verification of crypto/shred/sweep primitives
  -h, --help                            this help
  -V, --version                         version
```

Confirmation only prompts when stdin is a real console; piped, redirected or
absent stdin (context menu, scripts, automation) proceeds without prompting — or
pass `-f`. Targets named `$Recycle.Bin` route to a secure empty of every bin;
protected shells (Desktop, Start Menu, bare drive roots) are skipped.

## Verified

- File / folder / ADS shred, all four methods, elevated — targets removed.
- Crypto: `.swenc` encrypt → decrypt round-trip; wrong passphrase rejected;
  `crypto-erase` overwrites + deletes. Bundle: `.swarc` pack → unpack restores
  structure; wrong passphrase rejected; path traversal refused. (Both exercised
  by `--selftest`.)
- `--version` / `--help` / full report through redirected stdout.
- Context-menu verb install/uninstall round-trip (HKCR, Icon points at the
  deployed exe); MSIX modern-menu package installs and registers.
- GUI launch (dark window, list, drag-drop, bundle/unbundle), killable.
- SSD path (NVMe, TRIM-capable): drive probe → 1-pass override with reason
  logged, `--force-multipass` keeps 3 passes, per-file `FSCTL_FILE_LEVEL_TRIM`
  attempted, volume DSM retrim of the full ~1.8 TiB in ~21 s, exit 0.