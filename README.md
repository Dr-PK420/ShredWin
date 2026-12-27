# ShredWin 1.0.0

Permanent file, folder and free-space destruction for Windows NTFS — plus
passphrase encryption, encrypted bundles and guarded NVMe sanitize. Everything
ships in one standalone **~550 KB exe** (static CRT, zero runtime dependencies):
a hand-rolled Win32 dark-mode GUI, a full CLI, and hardware-aware SSD safety.
The binary embeds `requireAdministrator`, so it always launches elevated and can
reach locked files, NTFS alternate data streams and raw volume free space.

## Features

**Shred**
- Zero Fill / DoD 5220.22-M / Schneier / Gutmann; random data from `BCryptGenRandom`
- Write-through uncached fills (`FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING`);
  truncate-then-refill so compressed/sparse volumes are hit
- ADS shredded stream-by-stream; defensive attributes stripped and restored
- MFT rename churn overwrites stale directory entries
- Locked files: Restart Manager detection, owner PIDs, `MOVEFILE_DELAY_UNTIL_REBOOT`
- Recycle Bin secure-empty, per-volume free-space wipe, read-back verification

**Encrypt & bundle**
- `.swenc` passphrase containers — `encrypt` / `decrypt`; originals kept until you
  shred them; `crypto-erase` overwrites + deletes
- `.swarc` bundles — many files/folders into one encrypted archive; structure
  preserved, path traversal rejected, overwrites refused (bundle held in memory)

**NVMe sanitize**
- Guarded Drive Sanitize: lists drives + capabilities; `--action <block|crypto>`
  issues an irreversible NVMe Sanitize; unsupported media is explained, not ignored

**Efficiency**
- Eco mode (`--low-cpu`) keeps CPU near 1–2% while shredding
- `--schedule HH:MM` registers a daily elevated task; `--schedule off` removes it
- `--selftest` verifies crypto, shred and wipe-sweep primitives

**Menus & GUI**
- Classic HKCR *Shred Permanently* verbs (files + folders, embedded icon) and a
  Windows 11 modern Fluent menu via MSIX; auto-installed on first GUI launch
- GUI: pure Win32 (`CreateWindowExW` + comctl32) — owner-drawn list, DWM dark
  titlebar, drag-and-drop, threaded progress, Bundle/Unbundle buttons, live
  working-set readout

## SSD safety

The target volume is probed through `\\.\X:` (`IOCTL_STORAGE_QUERY_PROPERTY`) for
SSD + TRIM, cached per drive letter; the GUI shows the verdict as a badge.

- **SSDs collapse to 1 pass** unless `--force-multipass` — wear-levelling remaps
  pages, so extra passes only burn endurance
- Each shredded file gets `FSCTL_FILE_LEVEL_TRIM` before delete
- `wipe-free` on SSD+TRIM issues a volume-level DSM retrim
  (`IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES`, 64 MiB chunks) instead of temp
  files — ~1.8 TiB in ~21 s; zero-fill temp files remain the fallback
  (`--force-zerofill` forces them)

## Build & install

```powershell
cargo build --release    # -> target\release\shredwin.exe (~550 KB)
```

Static CRT via `.cargo/config.toml` — no VC++ redistributable. Size-tuned
profile: `opt-level="z"`, fat LTO, 1 CGU, `panic="abort"`, stripped. Only
dependencies: `windows-sys` (bindings) and `winres` (build-time icon/manifest) —
no rand, clap, or friends.

Install (all elevated):
- **Classic menu, any Win 10/11** — `pkg\deploy_pf.ps1` (Program Files copy + HKCR verbs)
- **Modern menu, Win 11** — `pkg\install_modern.ps1` (signed MSIX package)
- **Portable** — run the exe once from any stable location; it self-registers the
  menu against its own path

**Source** — `main.rs` mode selection · `cli.rs` args/help/progress · `gui.rs`
Win32 UI · `crypto.rs` `.swenc`/`.swarc` · `shred.rs` engine · `sanitize.rs`
NVMe · `storage_info.rs` SSD/TRIM probe · `win32fs.rs` raw plumbing · `menu.rs`
HKCR · `build.rs` + `app.manifest` icon/elevation.

## CLI

```text
shredwin.exe                          open the GUI
shredwin.exe shred <paths...>         shred files and folders
shredwin.exe shred-bin                secure-empty every Recycle Bin
shredwin.exe wipe-free <path>         wipe free space on a volume
shredwin.exe sanitize                 list physical drives + NVMe sanitize capabilities
shredwin.exe sanitize --drive <n>     NVMe Sanitize on drive n (IRREVERSIBLE)
shredwin.exe encrypt <paths...>       encrypt files/folders into .swenc containers
shredwin.exe decrypt <paths...>       decrypt .swenc containers
shredwin.exe crypto-erase <paths...>  overwrite + delete .swenc files (IRREVERSIBLE)
shredwin.exe bundle <paths...>        pack files/folders into one encrypted .swarc
shredwin.exe unbundle <bundle> [dest] extract .swarc bundles
shredwin.exe install-context-menu     register "Shred Permanently" (elevated)
shredwin.exe uninstall-context-menu   remove the registration
shredwin.exe --selftest               verify crypto, shred and sweep primitives
shredwin.exe --schedule 02:30 <paths> shred targets daily at 02:30
shredwin.exe --schedule off           remove the scheduled task

Options:
  --method <zero|dod|schneier|gutmann>  method (aliases 1/3/7/35)
  -f, --force                           skip confirmation
  --reboot                              schedule locked files for reboot-delete
  -t, --threads <n>                     worker threads
  --no-verify                           disable read-back verification
  --force-multipass / --force-zerofill  override SSD adaptations
  --low-cpu, --eco                      ~1-2% CPU while shredding
  --drive <n> --action <block|crypto>   sanitize target + operation
  --passphrase <pw>                     encryption passphrase (prompted if omitted)
  -h, --help / -V, --version
```

Confirmation only prompts on a real console — piped or redirected stdin (context
menu, scripts) proceeds without prompting. Protected shells (Desktop, Start Menu,
drive roots) are skipped; `$Recycle.Bin` targets route to a secure empty.