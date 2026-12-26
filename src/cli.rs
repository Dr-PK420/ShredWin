//! Headless CLI mode: hand-rolled argument parsing (no clap), a simple
//! console progress bar (no indicatif), confirmation prompts and exit codes.
//! Never touches the GUI when a subcommand or --cli is present.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use crate::crypto;
use crate::menu;
use crate::sanitize::{self, SanitizeAction};
use crate::shred::{
    self, collect_files, is_recycle_bin_target, recycle_bin_targets, start_free_space_job,
    start_shred_job, Event, Method, Report, ShredConfig,
};
use crate::storage_info::{self, DriveKind};

const VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// Mode detection
// ---------------------------------------------------------------------------

/// True when the command line requests headless mode: a known subcommand,
/// any flag-style invocation (--cli/--help/-V/--shred/--wipe-free/...), or
/// `--cli` with bare target paths.
pub fn detect_cli(args: &[OsString]) -> bool {
    if args.is_empty() {
        return false;
    }
    let first = |a: &OsString| a.to_string_lossy().to_lowercase();
    for (i, a) in args.iter().enumerate() {
        let s = first(a);
        // Explicit headless switches.
        if s == "--cli" || s == "-h" || s == "--help" || s == "-v" || s == "-V" || s == "--version"
        {
            return true;
        }
        // Subcommand-style words.
        if matches!(
            s.as_str(),
            "shred"
                | "shred-bin"
                | "wipe-free"
                | "sanitize"
                | "encrypt"
                | "decrypt"
                | "crypto-erase"
                | "bundle"
                | "unbundle"
                | "install-context-menu"
                | "install"
                | "uninstall-context-menu"
                | "uninstall"
                | "help"
                | "selftest"
        ) {
            return true;
        }
        // Flag-style invocation: --shred, --wipe-free, --install-menu,
        // --uninstall-menu, or any option token outside the first position.
        if s.starts_with("--") && s != "--" {
            return true;
        }
        // `--cli <paths>`: first non-dash arg after the switch.
        if i > 0 && args[i - 1].to_string_lossy() == "--cli" && !s.starts_with('-') {
            return true;
        }
        // First bare token anywhere with --cli present.
        if !s.starts_with('-')
            && args.iter().any(|x| x.to_string_lossy() == "--cli")
            && i == args
                .iter()
                .position(|x| !x.to_string_lossy().starts_with('-'))
                .unwrap_or(usize::MAX)
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Cmd {
    Shred,
    ShredBin,
    WipeFree,
    Sanitize,
    Encrypt,
    Decrypt,
    CryptoErase,
    /// Pack files/folders into one encrypted .swarc bundle.
    Bundle,
    /// Extract .swarc bundles into a folder.
    Unbundle,
    InstallMenu,
    UninstallMenu,
    Help,
    /// GUI-style launch forced headless via --cli (shred bare paths).
    Paths,
    /// `--selftest`: crypto round-trip + erase + zero-pass shred + temp sweep.
    SelfTest,
    /// `--schedule HH:MM`: register a daily scheduled shred task.
    Schedule,
}

struct Parsed {
    cmd: Cmd,
    paths: Vec<PathBuf>,
    method: Method,
    force: bool,
    reboot: bool,
    threads: Option<usize>,
    verify: bool,
    force_multipass: bool,
    force_zerofill: bool,
    low_cpu: bool,
    drive: Option<u32>,
    action: Option<SanitizeAction>,
    passphrase: Option<String>,
    /// `--schedule` time value ("HH:MM" or "off" to remove the task).
    schedule_time: Option<String>,
}

enum Tok {
    Flag(String),
    Path(PathBuf),
}

fn parse_method(s: &str) -> Option<Method> {
    Method::parse(s)
}

fn parse(args: &[OsString]) -> Parsed {
    let mut p = Parsed {
        cmd: Cmd::Paths,
        paths: Vec::new(),
        method: Method::Dod,
        force: false,
        reboot: false,
        threads: None,
        verify: true,
        force_multipass: false,
        force_zerofill: false,
        low_cpu: false,
        drive: None,
        action: None,
        passphrase: None,
        schedule_time: None,
    };

    let mut toks: Vec<Tok> = Vec::new();
    for a in args {
        let s = a.to_string_lossy().to_string();
        if s.starts_with('-') && s != "-" {
            toks.push(Tok::Flag(s.to_lowercase()));
        } else {
            toks.push(Tok::Path(PathBuf::from(a)));
        }
    }

    let mut i = 0usize;
    let value = |i: &usize, toks: &[Tok]| -> Option<String> {
        if *i + 1 < toks.len() {
            if let Tok::Path(v) = &toks[*i + 1] {
                return Some(v.to_string_lossy().to_string());
            }
        }
        None
    };

    while i < toks.len() {
        let t = &toks[i];
        if let Tok::Flag(f) = t {
            let f = f.as_str();
            match f {
                "--cli" | "--headless" => {}
                "--help" | "-h" => p.cmd = Cmd::Help,
                "shred" | "--shred" => p.cmd = Cmd::Shred,
                "shred-bin" | "shredbin" => p.cmd = Cmd::ShredBin,
                "wipe-free" | "--wipe-free" => p.cmd = Cmd::WipeFree,
                "sanitize" | "--sanitize" => p.cmd = Cmd::Sanitize,
                "encrypt" | "--encrypt" => p.cmd = Cmd::Encrypt,
                "decrypt" | "--decrypt" => p.cmd = Cmd::Decrypt,
                "crypto-erase" | "--crypto-erase" => p.cmd = Cmd::CryptoErase,
                "bundle" | "--bundle" => p.cmd = Cmd::Bundle,
                "unbundle" | "--unbundle" => p.cmd = Cmd::Unbundle,
                "install-context-menu" | "install" | "--install-menu" => p.cmd = Cmd::InstallMenu,
                "uninstall-context-menu" | "uninstall" | "--uninstall-menu" => {
                    p.cmd = Cmd::UninstallMenu
                }
                "help" => p.cmd = Cmd::Help,
                "--selftest" | "selftest" => p.cmd = Cmd::SelfTest,
                "--schedule" | "--sched" => {
                    p.cmd = Cmd::Schedule;
                    if let Some(v) = value(&i, &toks) {
                        p.schedule_time = Some(v);
                        i += 1;
                    }
                }
                "-f" | "--force" | "-y" | "--yes" => p.force = true,
                "--reboot" | "--schedule-reboot" => p.reboot = true,
                "--no-verify" => p.verify = false,
                "--force-multipass" => p.force_multipass = true,
                "--force-zerofill" => p.force_zerofill = true,
                "--low-cpu" | "--eco" => p.low_cpu = true,
                "--passphrase" | "-p" => {
                    if let Some(v) = value(&i, &toks) {
                        p.passphrase = Some(v);
                        i += 1;
                    }
                }
                "--drive" | "-d" => {
                    if let Some(v) = value(&i, &toks) {
                        p.drive = v.trim().parse::<u32>().ok();
                        i += 1;
                    }
                }
                "--action" | "-a" => {
                    if let Some(v) = value(&i, &toks) {
                        match SanitizeAction::parse(&v) {
                            Some(a) => p.action = Some(a),
                            None => eprintln!("unknown sanitize action: {v} (block|crypto)"),
                        }
                        i += 1;
                    }
                }
                "--method" | "-m" => {
                    if let Some(v) = value(&i, &toks) {
                        match parse_method(&v) {
                            Some(m) => p.method = m,
                            None => eprintln!("unknown method: {v}"),
                        }
                        i += 1;
                    }
                }
                "-t" | "--threads" => {
                    if let Some(v) = value(&i, &toks) {
                        p.threads = v.parse::<usize>().ok();
                        i += 1;
                    }
                }
                _ => {}
            }
        } else if let Tok::Path(pb) = t {
            // Bare command word (shred / wipe-free / install / ...) in the
            // subcommand position; a path with separators is never a command.
            let s = pb.to_string_lossy().to_lowercase();
            let is_cmd = pb.components().count() == 1
                && matches!(
                    s.as_str(),
                    "shred"
                        | "shred-bin"
                        | "wipe-free"
                        | "sanitize"
                        | "encrypt"
                        | "decrypt"
                        | "crypto-erase"
                        | "bundle"
                        | "unbundle"
                        | "install-context-menu"
                        | "install"
                        | "uninstall-context-menu"
                        | "uninstall"
                        | "help"
                        | "selftest"
                );
            if is_cmd && p.cmd == Cmd::Paths {
                p.cmd = match s.as_str() {
                    "shred" => Cmd::Shred,
                    "shred-bin" => Cmd::ShredBin,
                    "wipe-free" => Cmd::WipeFree,
                    "sanitize" => Cmd::Sanitize,
                    "encrypt" => Cmd::Encrypt,
                    "decrypt" => Cmd::Decrypt,
                    "crypto-erase" => Cmd::CryptoErase,
                    "bundle" => Cmd::Bundle,
                    "unbundle" => Cmd::Unbundle,
                    "install-context-menu" | "install" => Cmd::InstallMenu,
                    "uninstall-context-menu" | "uninstall" => Cmd::UninstallMenu,
                    "help" => Cmd::Help,
                    "selftest" => Cmd::SelfTest,
                    _ => Cmd::Paths,
                };
            } else {
                p.paths.push(pb.clone());
            }
        }
        i += 1;
    }

    // Version was requested via early return only for the flag form; keep it.
    p
}

// ---------------------------------------------------------------------------
// Help
// ---------------------------------------------------------------------------

fn print_help() {
    println!(
        r#"shredwin {VERSION} — permanent file, folder and free-space destruction

Usage:
  shredwin.exe                          open the GUI (registers the context
                                        menu automatically on first run)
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
                                        (default: 1-pass random + TRIM)
  --force-zerofill                      force the zero-fill free-space wipe
                                        (default: DSM retrim on TRIM volumes)
  --low-cpu, --eco                      background scheduling + chunk pacing;
                                        keeps CPU near 1-2% during shredding
  --drive <n>                           physical drive number (sanitize)
  --action <block|crypto>               sanitize operation (NVMe only)
  --passphrase <pw>                     encryption passphrase (prompted if omitted;
                                        a passphrase starting with '-' cannot be
                                        passed this way — enter it at the prompt)
  --schedule HH:MM                      register a daily shred task (elevated);
                                        --schedule off removes it
  --selftest                            built-in verification of the crypto,
                                        shred and wipe-temp-sweep primitives
  -h, --help                            this help
  -V, --version                         version

Targets named $Recycle.Bin route to a secure empty of every bin.
Protected shells (Desktop, Start Menu, bare drive roots) are skipped.

Examples:
  shredwin.exe shred C:\temp\junk -f
  shredwin.exe shred-bin -f
  shredwin.exe wipe-free D:\ --method schneier
  shredwin.exe encrypt D:\private\report.docx    (original kept; shred it after)
  shredwin.exe decrypt D:\private\report.docx.swenc
  shredwin.exe crypto-erase D:\private --force
  shredwin.exe bundle D:\private\report.docx
  shredwin.exe unbundle D:\private\bundle.swarc D:\restore
  shredwin.exe install"#
    );
}

/// One-line drive profile printout before a job starts.
fn print_drive_line(d: &storage_info::DriveInfo) {
    let l = d.letter as char;
    let note = match d.kind {
        DriveKind::Ssd if d.trim => {
            "SSD + TRIM → 1-pass random overwrite is safe (wear-leveling may remap \
         physical pages; --force-multipass keeps full passes)"
                .to_string()
        }
        DriveKind::Ssd => "SSD without TRIM → 1-pass random overwrite (no page deallocation hint; \
         --force-multipass keeps full passes)"
            .to_string(),
        DriveKind::Hdd => "HDD → full multi-pass".to_string(),
        DriveKind::Unknown => {
            println!("Target drive {l}: type not reported");
            return;
        }
    };
    println!("Target drive {l}: {note}");
}

fn print_ssd_disclaimer() {
    println!(
        r#"┌─────────────────────────────────────────────────────────────────────────────┐
│  SSD / NVMe NOTE                                                            │
├─────────────────────────────────────────────────────────────────────────────┤
│  Wear-leveling may remap the physical pages behind a file you shred:        │
│  • Over-provisioning reserves areas the OS never addresses.                 │
│  • TRIM/GC may already have invalidated the underlying pages.               │
│  For SSDs, combine with BitLocker (crypto-erase via key destruction), or    │
│  use the sanitize command (NVMe) for full assurance. Free-space wipes       │
│  depend on the filesystem not reporting compressed/sparse regions.          │
└─────────────────────────────────────────────────────────────────────────────┘"#
    );
}

// ---------------------------------------------------------------------------
// Confirmation
// ---------------------------------------------------------------------------

fn confirm(question: &str) -> bool {
    // Only prompt when stdin is a real console. Piped/redirected/absent
    // stdin means an automation context (context-menu verb, script, pipe)
    // where EOF would otherwise abort the job — proceed instead.
    if !crate::win32fs::stdin_is_console() {
        return true;
    }
    print!("{question} [y/N] ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

// ---------------------------------------------------------------------------
// Console progress bar (hand-rolled)
// ---------------------------------------------------------------------------

struct Bar {
    width: usize,
    last_bytes: u64,
    last_tick: Instant,
    drawn: String,
}

impl Bar {
    fn new() -> Self {
        Self {
            width: 36,
            last_bytes: 0,
            last_tick: Instant::now(),
            drawn: String::new(),
        }
    }

    fn speed(&mut self, written: u64) -> String {
        let now = Instant::now();
        let dt = now.duration_since(self.last_tick).as_secs_f64();
        let mut rate = 0f64;
        if dt >= 0.5 {
            rate = (written - self.last_bytes) as f64 / dt;
            self.last_bytes = written;
            self.last_tick = now;
        }
        if rate >= 1.0 {
            format!("{}/s", shred::fmt_bytes(rate as u64))
        } else {
            String::new()
        }
    }

    fn draw(&mut self, done: usize, total: usize, label: &str, written: u64) {
        let filled = (done * self.width).checked_div(total).unwrap_or(0);
        let mut bar = String::with_capacity(self.width + 24);
        bar.push('[');
        for i in 0..self.width {
            bar.push(if i < filled { '█' } else { '░' });
        }
        bar.push(']');
        let pct = (done * 100).checked_div(total).unwrap_or(0);
        let rate = self.speed(written);
        let line = format!(
            "\r{bar} {pct:>3}% {done}/{total} {}  {}{}        ",
            shred::fmt_bytes(written),
            label,
            if rate.is_empty() {
                String::new()
            } else {
                format!(" {rate}")
            }
        );
        let mut out = io::stdout();
        let _ = out.write_all(line.as_bytes());
        let _ = out.flush();
        self.drawn = line;
    }
}

fn clear_line() {
    let mut out = io::stdout();
    let _ = out.write_all(b"\r\x1b[K");
    let _ = out.flush();
}

// ---------------------------------------------------------------------------
// Job draining
// ---------------------------------------------------------------------------

fn drain_shred(mut job: shred::Job, _label: &str) -> i32 {
    let mut bar = Bar::new();
    let mut done = 0usize;
    let mut written = 0u64;
    let mut current = String::from("-");
    let mut last_log: Option<String> = None;
    let mut failures = 0usize;

    loop {
        // Batch the queue so the bar only redraws at ~20 Hz.
        match job.rx.recv_timeout(Duration::from_millis(50)) {
            Ok(ev) => match ev {
                Event::FileStart { path, .. } => {
                    current = truncate_path(&path, 42);
                    bar.draw(done, job.total, &current, written);
                }
                Event::FileDone { result, .. } => {
                    done += 1;
                    written += result.written;
                    if !result.ok() {
                        failures += 1;
                    }
                }
                Event::Log(msg) => {
                    last_log = Some(msg);
                }
                Event::Finished { report, cancelled } => {
                    clear_line();
                    match report {
                        Report::Shred(r) => {
                            println!(
                                "done: {} ok, {} failed — {} written in {:.1}s{}",
                                r.ok_count(),
                                r.fail_count(),
                                shred::fmt_bytes(r.bytes_written),
                                r.elapsed.as_secs_f64(),
                                if cancelled { " (cancelled)" } else { "" }
                            );
                            for res in &r.results {
                                if !res.ok() {
                                    println!(
                                        "  FAIL {} — {}",
                                        res.path.display(),
                                        res.error.as_deref().unwrap_or("?")
                                    );
                                } else if res.locked || res.reboot_scheduled {
                                    println!(
                                        "  reboot-delete: {} (locked{})",
                                        res.path.display(),
                                        if res.reboot_scheduled { "" } else { "?" }
                                    );
                                }
                            }
                        }
                        Report::Free(r) => {
                            if r.retrim {
                                println!(
                                    "done: volume DSM retrim over {} in {:.1}s{}",
                                    shred::fmt_bytes(r.bytes_written),
                                    r.elapsed.as_secs_f64(),
                                    if cancelled { " (cancelled)" } else { "" }
                                );
                            } else {
                                println!(
                                    "done: {} written across {} temp files in {:.1}s{}",
                                    shred::fmt_bytes(r.bytes_written),
                                    r.temp_files,
                                    r.elapsed.as_secs_f64(),
                                    if cancelled { " (cancelled)" } else { "" }
                                );
                            }
                        }
                    }
                    if job.join.take().map(|h| h.join().is_err()).unwrap_or(false) {
                        println!("  worker panicked");
                        return 1;
                    }
                    return if cancelled || failures > 0 { 1 } else { 0 };
                }
            },
            Err(_) => {
                bar.draw(done, job.total, &current, written);
            }
        }
        if let Some(msg) = last_log.take() {
            clear_line();
            println!("  [log] {msg}");
            bar.draw(done, job.total, &current, written);
        }
    }
}

fn truncate_path(p: &Path, max: usize) -> String {
    let s = p.display().to_string();
    if s.chars().count() <= max {
        return s;
    }
    let tail: String = s
        .chars()
        .rev()
        .take(max.saturating_sub(3))
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("...{tail}")
}

// ---------------------------------------------------------------------------
// Command implementations
// ---------------------------------------------------------------------------

fn run_shred_paths(_args: &[OsString], p: &Parsed) -> i32 {
    let cfg = ShredConfig {
        method: p.method,
        schedule_reboot: p.reboot,
        verify: p.verify,
        force_multipass: p.force_multipass,
        force_zerofill: p.force_zerofill,
        low_cpu: p.low_cpu,
    };
    if p.paths.is_empty() {
        eprintln!("no target paths given");
        return 2;
    }
    run_shred_core(&p.paths, &cfg, p.force, p.threads)
}

fn run_shred_bin(p: &Parsed) -> i32 {
    let cfg = ShredConfig {
        method: p.method,
        schedule_reboot: p.reboot,
        verify: p.verify,
        force_multipass: p.force_multipass,
        force_zerofill: p.force_zerofill,
        low_cpu: p.low_cpu,
    };
    let bins = recycle_bin_targets();
    if bins.is_empty() {
        println!("No recycle-bin stores found.");
        return 0;
    }
    println!(
        "Secure empty: shredding {} recycle-bin store(s) (all users)",
        bins.len()
    );
    if !p.force && !confirm("Proceed?") {
        println!("Aborted.");
        return 0;
    }
    run_shred_core(&bins, &cfg, true, p.threads)
}

fn run_shred_core(
    targets: &[PathBuf],
    cfg: &ShredConfig,
    force: bool,
    threads: Option<usize>,
) -> i32 {
    // Route $Recycle.Bin targets through a full bin sweep.
    let mut routed: Option<Vec<PathBuf>> = None;
    let mut plain: Vec<PathBuf> = Vec::new();
    for t in targets {
        if is_recycle_bin_target(t) {
            println!(
                "recycle-bin target: {} — routing to a secure empty of every bin",
                t.display()
            );
            routed = Some(recycle_bin_targets());
        } else if is_protected_shell_target(t) {
            println!("  skip (protected shell target): {}", t.display());
        } else {
            plain.push(t.clone());
        }
    }
    let dir_targets: Vec<PathBuf> = plain.iter().filter(|t| t.is_dir()).cloned().collect();
    let mut all: Vec<PathBuf> = plain;
    if let Some(b) = routed {
        for x in b {
            if !all.contains(&x) {
                all.push(x);
            }
        }
    }

    let files = collect_files(&all);
    if files.is_empty() {
        println!("No files found.");
        return 0;
    }

    // Drive-aware plan: detect the target volume once (cached per letter).
    let drive = storage_info::for_path(&files[0]);
    let eff_passes = if drive.kind == DriveKind::Ssd && !cfg.force_multipass {
        1
    } else {
        cfg.method.passes().len()
    };
    let logical = shred::logical_total(&files, eff_passes);
    println!(
        "{} file(s), {} logical ({} pass × {}), method: {}",
        files.len(),
        shred::fmt_bytes(logical),
        cfg.method.label(),
        eff_passes,
        cfg.method.label(),
    );
    print_drive_line(&drive);
    print_ssd_disclaimer();

    if !force && !confirm("\nShred all of the above permanently?") {
        println!("Aborted.");
        return 0;
    }

    let job = start_shred_job(files, dir_targets, cfg.clone(), threads);
    drain_shred(job, cfg.method.label())
}

/// Protected shells: empty args, bare drive roots, the user's Desktop, the
/// Start Menu Programs folder, and `shell:` namespaces.
fn is_protected_shell_target(p: &Path) -> bool {
    let s = p.to_string_lossy().to_lowercase();
    if p.as_os_str().is_empty() || s.contains("$recycle.bin") || s.starts_with("shell:") {
        return true;
    }
    let comps: Vec<&str> = s.split(['/', '\\']).filter(|c| !c.is_empty()).collect();
    if comps.len() <= 1 {
        return true; // bare drive root like C:\
    }
    // Desktop and Start Menu Programs.
    let desktop = std::env::var("USERPROFILE")
        .map(|u| u.to_lowercase())
        .unwrap_or_default();
    let public = std::env::var("PUBLIC")
        .map(|u| u.to_lowercase())
        .unwrap_or_default();
    if !desktop.is_empty() && s == format!("{desktop}\\desktop") {
        return true;
    }
    if !public.is_empty() && s == format!("{public}\\desktop") {
        return true;
    }
    if s.ends_with("\\microsoft\\windows\\start menu\\programs") {
        return true;
    }
    false
}

fn run_wipe_free(p: &Parsed) -> i32 {
    let root = match p.paths.first() {
        Some(r) => r.clone(),
        None => {
            eprintln!("wipe-free: no path given");
            return 2;
        }
    };
    let cfg = ShredConfig {
        method: p.method,
        schedule_reboot: p.reboot,
        verify: p.verify,
        force_multipass: p.force_multipass,
        force_zerofill: p.force_zerofill,
        low_cpu: p.low_cpu,
    };
    println!(
        "Free-space wipe: {} — method {}",
        root.display(),
        cfg.method.label()
    );
    let drive = storage_info::for_path(&root);
    match (drive.kind, drive.trim) {
        (DriveKind::Ssd, true) if !p.force_zerofill => println!(
            "  drive {}: SSD + TRIM → volume DSM retrim (DeviceDsmAction_Trim), no temp files",
            drive.letter as char
        ),
        (DriveKind::Ssd, false) | (DriveKind::Ssd, true) => println!(
            "  drive {}: SSD{} → zero-fill temp files",
            drive.letter as char,
            if drive.trim {
                " (TRIM bypassed by --force-zerofill)"
            } else {
                " without TRIM"
            }
        ),
        _ => {}
    }
    print_ssd_disclaimer();
    if !p.force && !confirm("\nWipe free space on this volume?") {
        println!("Aborted.");
        return 0;
    }
    let job = start_free_space_job(root, cfg);
    drain_shred(job, "free space")
}

// ---------------------------------------------------------------------------
// Sanitize (NVMe whole-drive erase — guarded, never automated by accident)
// ---------------------------------------------------------------------------

fn run_sanitize(p: &Parsed) -> i32 {
    let drives = sanitize::list();
    if drives.is_empty() {
        eprintln!(
            "No physical drives could be opened — ShredWin needs administrator rights for this."
        );
        return 1;
    }
    println!("Physical drives:");
    for d in &drives {
        println!("  {}", sanitize::format_drive(d));
    }

    let number = match p.drive {
        Some(n) => n,
        None => {
            println!();
            println!("Listing only. To erase:  shredwin.exe sanitize --drive <n> [--action block|crypto]");
            return 0;
        }
    };

    let drv = match drives.iter().find(|d| d.number == number) {
        Some(d) => d,
        None => {
            eprintln!("PhysicalDrive{number} not found among accessible drives.");
            return 2;
        }
    };
    if drv.protocol != sanitize::Protocol::Nvme {
        eprintln!(
            "PhysicalDrive{number} is not NVMe — NVMe Sanitize does not apply. For a SATA drive use the vendor's ATA Secure Erase tooling."
        );
        return 2;
    }

    // Choose the operation: explicit --action, or the single supported one.
    let action = match p.action {
        Some(a) => a,
        None => {
            let supported: Vec<SanitizeAction> = [
                (drv.caps.crypto, SanitizeAction::CryptoScramble),
                (drv.caps.block, SanitizeAction::BlockErase),
            ]
            .iter()
            .filter(|(ok, _)| *ok)
            .map(|(_, a)| *a)
            .collect();
            match supported.len() {
                0 => {
                    eprintln!("This drive reports no sanitize capability.");
                    return 2;
                }
                1 => supported[0],
                _ => {
                    eprintln!(
                        "This drive supports several sanitize operations — pick one: --action <block|crypto> (capabilities: {}).",
                        drv.caps.describe()
                    );
                    return 2;
                }
            }
        }
    };
    let supported = match action {
        SanitizeAction::CryptoScramble => drv.caps.crypto,
        SanitizeAction::BlockErase => drv.caps.block,
    };
    if !supported {
        eprintln!(
            "This drive does not support {} (capabilities: {}).",
            action.name(),
            drv.caps.describe()
        );
        return 2;
    }

    let model = if drv.model.is_empty() {
        "(unknown model)".to_string()
    } else {
        drv.model.clone()
    };
    let kind_note = match action {
        SanitizeAction::CryptoScramble => {
            "Crypto Scramble destroys the media encryption key — near-instant and unrecoverable."
        }
        SanitizeAction::BlockErase => {
            "Block Erase instructs the drive to erase all user data blocks internally."
        }
    };
    println!();
    println!("================================================================");
    println!("  WARNING — IRREVERSIBLE WHOLE-DRIVE ERASURE");
    println!("================================================================");
    println!("  Target:     PhysicalDrive{number} · {model}");
    println!("  Operation:  {}", action.name());
    println!("  {kind_note}");
    println!();
    println!("  The drive's own firmware will destroy every partition and every");
    println!("  file on the whole physical disk. If this drive holds your");
    println!("  operating system, the machine will not boot afterwards.");
    println!("  Sanitize runs asynchronously inside the drive and continues");
    println!("  after this tool exits. There is no recovery.");
    println!("================================================================");

    if !p.force && !confirm_typed("SANITIZE") {
        println!("Aborted — nothing was sent to the drive.");
        return 0;
    }

    match sanitize::sanitize(number, action) {
        Ok(msg) => {
            println!();
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!();
            eprintln!("sanitize failed: {e}");
            1
        }
    }
}

/// Typed confirmation for the most destructive operation: the user must type
/// the word exactly. Unlike confirm(), a non-console stdin REFUSES (this must
/// never fire from a script, pipe or context-menu verb without --force).
fn confirm_typed(expected: &str) -> bool {
    if !crate::win32fs::stdin_is_console() {
        eprintln!("Refusing: stdin is not a console. Pass --force to run unattended.");
        return false;
    }
    print!("Type {expected} (exact, case-sensitive) to confirm: ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    line.trim_end_matches(['\r', '\n']) == expected
}

// ---------------------------------------------------------------------------
// Encrypted write (.swenc): encrypt / decrypt / crypto-erase
// ---------------------------------------------------------------------------

/// Read a console line with echo disabled (passphrases are never shown).
/// Refuses non-console stdin — scripted runs use --passphrase instead, same
/// philosophy as confirm_typed: never silently consume piped input.
fn read_passphrase_hidden(prompt: &str) -> Option<String> {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, STD_INPUT_HANDLE,
    };
    const ENABLE_LINE_INPUT: u32 = 0x0002;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    let h = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if h.is_null() || h as isize == -1 || !crate::win32fs::stdin_is_console() {
        eprintln!("Refusing: stdin is not a console. Pass --passphrase <pw> for scripted use.");
        return None;
    }
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut mode = 0u32;
    let had_mode = unsafe { GetConsoleMode(h, &mut mode) } != 0;
    if had_mode {
        let _ = unsafe { SetConsoleMode(h, (mode & !ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT) };
    }
    let mut line = String::new();
    let ok = io::stdin().read_line(&mut line).is_ok();
    if had_mode {
        let _ = unsafe { SetConsoleMode(h, mode) }; // restore echo
    }
    println!(); // nothing was echoed; end the line cleanly
    if !ok {
        return None;
    }
    Some(line.trim_end_matches(['\r', '\n']).to_string())
}

/// --passphrase flag or interactive prompt. `confirm` asks twice (encrypt).
fn resolve_passphrase(p: &Parsed, confirm: bool) -> Option<String> {
    if let Some(pw) = &p.passphrase {
        if pw.is_empty() {
            eprintln!("--passphrase must not be empty.");
            return None;
        }
        return Some(pw.clone());
    }
    let first = read_passphrase_hidden("Passphrase: ")?;
    if first.is_empty() {
        eprintln!("Passphrase must not be empty.");
        return None;
    }
    if confirm {
        let second = read_passphrase_hidden("Repeat passphrase: ")?;
        if second != first {
            eprintln!("Passphrases do not match.");
            return None;
        }
    }
    Some(first)
}

/// Where decrypt_file writes the plaintext by default (mirrors crypto's
/// naming so the CLI can warn about overwrites before starting).
fn expected_plain(container: &Path) -> PathBuf {
    if container.extension().is_some_and(|e| e == crypto::EXT) {
        container.with_extension("")
    } else {
        let mut s = container.as_os_str().to_os_string();
        s.push(".dec");
        PathBuf::from(s)
    }
}

fn run_encrypt(p: &Parsed) -> i32 {
    if p.paths.is_empty() {
        eprintln!("usage: shredwin encrypt <files or folders...>");
        return 2;
    }
    let files = shred::collect_files(&p.paths);
    if files.is_empty() {
        eprintln!("No files found for the given paths.");
        return 2;
    }
    let todo: Vec<PathBuf> = files
        .into_iter()
        .filter(|f| !crypto::is_container(f))
        .collect();
    if todo.is_empty() {
        println!("Everything given is already a .swenc container — nothing to encrypt.");
        return 0;
    }
    let passphrase = match resolve_passphrase(p, true) {
        Some(s) => s,
        None => return 1,
    };
    println!(
        "Encrypting {} file(s) into .swenc containers — originals are kept; \
         shred them once you have verified the containers.",
        todo.len()
    );
    let mut ok = 0usize;
    let mut failed = 0usize;
    for f in &todo {
        match crypto::encrypt_file(f, &passphrase) {
            Ok(out) => {
                ok += 1;
                println!("  encrypted -> {}", out.display());
            }
            Err(e) => {
                failed += 1;
                eprintln!("  failed {}: {e}", f.display());
            }
        }
    }
    println!("{ok} encrypted, {failed} failed.");
    if failed > 0 {
        1
    } else {
        0
    }
}

fn run_decrypt(p: &Parsed) -> i32 {
    if p.paths.is_empty() {
        eprintln!("usage: shredwin decrypt <files or folders...>");
        return 2;
    }
    let files = shred::collect_files(&p.paths);
    let todo: Vec<PathBuf> = files
        .into_iter()
        .filter(|f| crypto::is_container(f))
        .collect();
    if todo.is_empty() {
        println!("No .swenc containers found for the given paths.");
        return 0;
    }
    let passphrase = match resolve_passphrase(p, false) {
        Some(s) => s,
        None => return 1,
    };
    println!(
        "Decrypting {} container(s) — containers are kept; crypto-erase them \
         when you no longer need the ciphertext.",
        todo.len()
    );
    let mut ok = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;
    for f in &todo {
        let out = expected_plain(f);
        if out.exists() {
            skipped += 1;
            eprintln!(
                "  skipped {}: output already exists ({})",
                f.display(),
                out.display()
            );
            continue;
        }
        match crypto::decrypt_file(f, &passphrase, None) {
            Ok(out) => {
                ok += 1;
                println!("  decrypted -> {}", out.display());
            }
            Err(e) => {
                failed += 1;
                eprintln!("  failed {}: {e}", f.display());
            }
        }
    }
    println!("{ok} decrypted, {failed} failed, {skipped} skipped.");
    if failed > 0 {
        1
    } else {
        0
    }
}

fn run_crypto_erase(p: &Parsed) -> i32 {
    if p.paths.is_empty() {
        eprintln!("usage: shredwin crypto-erase <files or folders...>");
        return 2;
    }
    let files = shred::collect_files(&p.paths);
    if files.is_empty() {
        println!("Nothing to erase.");
        return 0;
    }
    println!("================================================================");
    println!("  WARNING — IRREVERSIBLE CRYPTO-ERASE");
    println!("================================================================");
    println!(
        "  {} file(s) will be overwritten with random data and deleted.",
        files.len()
    );
    println!("  For .swenc containers this removes the ciphertext for good;");
    println!("  for plain files it is total, unrecoverable destruction.");
    println!("================================================================");
    if !p.force && !confirm_typed("ERASE") {
        println!("Aborted — nothing was erased.");
        return 0;
    }
    let mut ok = 0usize;
    let mut failed = 0usize;
    for f in &files {
        match crypto::crypto_erase(f) {
            Ok(()) => {
                ok += 1;
                println!("  erased {}", f.display());
            }
            Err(e) => {
                failed += 1;
                eprintln!("  failed {}: {e}", f.display());
            }
        }
    }
    println!("{ok} erased, {failed} failed.");
    if failed > 0 {
        1
    } else {
        0
    }
}

/// Pack the given files/folders into one encrypted .swarc bundle. Folder
/// structure is preserved (raw targets are passed, not collect_files).
fn run_bundle(p: &Parsed) -> i32 {
    if p.paths.is_empty() {
        eprintln!("usage: shredwin bundle <files or folders...>");
        return 2;
    }
    let out = crypto::bundle_output_path(&p.paths[0]);
    let pw = match resolve_passphrase(p, true) {
        Some(pw) => pw,
        None => return 2,
    };
    println!("================================================================");
    println!("  BUNDLE — pack into one encrypted .swarc");
    println!("================================================================");
    println!("  {} target(s) -> {}", p.paths.len(), out.display());
    println!("  Originals are kept. There is NO recovery if the passphrase");
    println!("  is lost.");
    println!("================================================================");
    match crypto::bundle_encrypt(&p.paths, &out, &pw) {
        Ok(()) => {
            println!("Bundled into {}", out.display());
            0
        }
        Err(e) => {
            eprintln!("bundle failed: {e}");
            1
        }
    }
}

/// Extract one or more .swarc bundles into a destination folder. With a single
/// path argument the destination defaults to the bundle's own parent folder.
fn run_unbundle(p: &Parsed) -> i32 {
    if p.paths.is_empty() {
        eprintln!("usage: shredwin unbundle <bundle.swarc> [dest-folder]");
        return 2;
    }
    let container = &p.paths[0];
    if !crypto::is_bundle(container) {
        eprintln!("not a .swarc bundle: {}", container.display());
        return 2;
    }
    let dest = if p.paths.len() > 1 {
        p.paths[1].clone()
    } else {
        match container.parent() {
            Some(par) if !par.as_os_str().is_empty() => par.to_path_buf(),
            _ => PathBuf::from("."),
        }
    };
    let pw = match resolve_passphrase(p, false) {
        Some(pw) => pw,
        None => return 2,
    };
    match crypto::bundle_decrypt(container, &pw, &dest) {
        Ok(n) => {
            println!("Extracted {n} file(s) into {}", dest.display());
            0
        }
        Err(e) => {
            eprintln!("unbundle failed: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// --selftest: end-to-end verification of the destructive primitives
// ---------------------------------------------------------------------------

fn run_selftest() -> i32 {
    println!("ShredWin self-test {VERSION}");
    println!();
    let dir = std::env::temp_dir().join(format!("shredwin-selftest-{}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("FAIL  setup: cannot create {} ({e})", dir.display());
        return 1;
    }
    let mut passed = 0usize;
    let mut failed = 0usize;
    let pw = "shredwin-selftest-passphrase";

    // 1. Crypto round-trip: encrypt -> decrypt -> bytes match.
    let src = dir.join("selftest-secret.txt");
    let restored = dir.join("selftest-restored.txt");
    let rt = std::fs::write(&src, b"ShredWin self-test payload 0123456789")
        .and_then(|_| crypto::encrypt_file(&src, pw))
        .and_then(|enc| crypto::decrypt_file(&enc, pw, Some(&restored)))
        .and_then(|out| match (std::fs::read(&src), std::fs::read(&out)) {
            (Ok(a), Ok(b)) if a == b => Ok(()),
            (Ok(_), Ok(_)) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "round-trip bytes differ",
            )),
            (Err(e), _) | (_, Err(e)) => Err(e),
        });
    match rt {
        Ok(_) => {
            passed += 1;
            println!("PASS  crypto round-trip (encrypt -> decrypt -> bytes match)");
        }
        Err(e) => {
            failed += 1;
            println!("FAIL  crypto round-trip: {e}");
        }
    }

    // 2. A wrong passphrase must fail authentication.
    let bad = crypto::encrypt_file(&src, pw).and_then(|enc| {
        match crypto::decrypt_file(&enc, "wrong-passphrase", None) {
            Err(_) => Ok(()),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "wrong passphrase was accepted",
            )),
        }
    });
    match bad {
        Ok(_) => {
            passed += 1;
            println!("PASS  wrong passphrase rejected");
        }
        Err(e) => {
            failed += 1;
            println!("FAIL  wrong passphrase rejected: {e}");
        }
    }

    // 3. Crypto-erase overwrites + deletes the container.
    let enc = crypto::encrypt_file(&src, pw);
    let erased = match &enc {
        Ok(p) => crypto::crypto_erase(p).is_ok() && !p.exists(),
        Err(_) => false,
    };
    if erased {
        passed += 1;
        println!("PASS  crypto-erase (container overwritten + deleted)");
    } else {
        failed += 1;
        println!("FAIL  crypto-erase");
    }

    // 4. Zero-pass shred deletes the file.
    let victim = dir.join("selftest-shred.txt");
    let _ = std::fs::write(&victim, b"shred me");
    let cfg = ShredConfig {
        method: Method::Zero,
        schedule_reboot: false,
        verify: true,
        force_multipass: true,
        force_zerofill: false,
        low_cpu: false,
    };
    let cancel = AtomicBool::new(false);
    let res = shred::shred_one(&victim, &cfg, &cancel, &|_| {});
    if res.deleted && res.error.is_none() {
        passed += 1;
        println!("PASS  zero-pass shred (file overwritten + deleted)");
    } else {
        failed += 1;
        println!(
            "FAIL  zero-pass shred: deleted={} error={:?}",
            res.deleted, res.error
        );
    }

    // 5. Bundle round-trip: pack a folder + a loose file, unpack, verify.
    let bsrc = dir.join("selftest-bundle-src");
    let _ = std::fs::create_dir_all(bsrc.join("sub"));
    let _ = std::fs::write(bsrc.join("a.txt"), b"bundle A");
    let _ = std::fs::write(bsrc.join("sub").join("b.txt"), b"bundle B");
    let loose = dir.join("selftest-loose.txt");
    let _ = std::fs::write(&loose, b"bundle loose");
    let bundle_path = dir.join("selftest-bundle.swarc");
    let dest = dir.join("selftest-bundle-out");
    let targets = vec![bsrc.clone(), loose.clone()];
    let rt = crypto::bundle_encrypt(&targets, &bundle_path, pw)
        .and_then(|_| crypto::bundle_decrypt(&bundle_path, pw, &dest))
        .and_then(|n| {
            if n != 3 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected 3 files, got {n}"),
                ));
            }
            let fa = dest.join("selftest-bundle-src").join("a.txt");
            let fb = dest.join("selftest-bundle-src").join("sub").join("b.txt");
            let fc = dest.join("selftest-loose.txt");
            let a_ok = std::fs::read(&fa)
                .map(|g| g == b"bundle A".to_vec())
                .unwrap_or(false);
            let b_ok = std::fs::read(&fb)
                .map(|g| g == b"bundle B".to_vec())
                .unwrap_or(false);
            let c_ok = std::fs::read(&fc)
                .map(|g| g == b"bundle loose".to_vec())
                .unwrap_or(false);
            if a_ok && b_ok && c_ok {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "restored file content mismatch",
                ))
            }
        });
    match rt {
        Ok(_) => {
            passed += 1;
            println!("PASS  bundle round-trip (pack folder + file -> unpack -> restored)");
        }
        Err(e) => {
            failed += 1;
            println!("FAIL  bundle round-trip: {e}");
        }
    }

    // 6. A wrong passphrase must fail bundle authentication.
    let bundle2 = dir.join("selftest-bundle2.swarc");
    let bad_bundle =
        crypto::bundle_encrypt(std::slice::from_ref(&loose), &bundle2, pw).and_then(|_| {
            match crypto::bundle_decrypt(
                &bundle2,
                "wrong-passphrase",
                &dir.join("selftest-bundle-out2"),
            ) {
                Err(_) => Ok(()),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "wrong passphrase was accepted",
                )),
            }
        });
    match bad_bundle {
        Ok(_) => {
            passed += 1;
            println!("PASS  bundle wrong passphrase rejected");
        }
        Err(e) => {
            failed += 1;
            println!("FAIL  bundle wrong passphrase rejected: {e}");
        }
    }

    // 7. Stale wipe-temp sweep: plant a fake leftover at the C:\ root and
    //    confirm the sweep removes it. Skipped when the root is not writable
    //    (self-test run without elevation).
    let planted = Path::new("C:\\.shredwin_0000000000000000.tmp");
    if std::fs::write(planted, b"x").is_ok() {
        crate::win32fs::sweep_wipe_temps();
        if !planted.exists() {
            passed += 1;
            println!("PASS  wipe-temp sweep (planted leftover removed)");
        } else {
            failed += 1;
            println!("FAIL  wipe-temp sweep (planted leftover survived)");
            let _ = std::fs::remove_file(planted);
        }
    } else {
        println!("SKIP  wipe-temp sweep (C:\\ root not writable — run elevated to test)");
    }

    let _ = std::fs::remove_dir_all(&dir);
    println!();
    if failed == 0 {
        println!("{passed} passed, 0 failed.");
        0
    } else {
        println!("{passed} passed, {failed} failed.");
        1
    }
}

// ---------------------------------------------------------------------------
// --schedule HH:MM: daily scheduled shred via Task Scheduler
// ---------------------------------------------------------------------------

fn run_schedule(p: &Parsed) -> i32 {
    const TASK: &str = "ShredWin Scheduled";
    let Some(t) = p.schedule_time.clone() else {
        eprintln!("--schedule needs a time: --schedule 02:30");
        return 2;
    };
    let lower = t.to_ascii_lowercase();
    if lower == "off" || lower == "delete" || lower == "remove" {
        let out = std::process::Command::new("schtasks")
            .args(["/Delete", "/F", "/TN", TASK])
            .output();
        return match out {
            Ok(o) if o.status.success() => {
                println!("Removed scheduled task \"{TASK}\".");
                0
            }
            Ok(o) => {
                eprintln!(
                    "schtasks failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
                1
            }
            Err(e) => {
                eprintln!("could not run schtasks: {e}");
                1
            }
        };
    }
    // Validate HH:MM (24-hour).
    let (hh, mm) = match t.split_once(':') {
        Some((a, b)) => (a.trim().parse::<u32>().ok(), b.trim().parse::<u32>().ok()),
        None => (None, None),
    };
    if !(hh.is_some_and(|h| h <= 23) && mm.is_some_and(|m| m <= 59)) {
        eprintln!("invalid time '{t}' — expected HH:MM (24-hour), e.g. 02:30");
        return 2;
    }
    if p.paths.is_empty() {
        eprintln!("--schedule needs at least one target path to shred daily");
        return 2;
    }
    for path in &p.paths {
        if !path.exists() {
            eprintln!("target does not exist: {}", path.display());
            return 2;
        }
    }
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("could not resolve the executable path");
        return 1;
    };
    let mut tr = format!("\"{}\" --cli --yes", exe.display());
    for path in &p.paths {
        tr.push_str(&format!(" \"{}\"", path.display()));
    }
    let out = std::process::Command::new("schtasks")
        .args([
            "/Create", "/F", "/TN", TASK, "/SC", "DAILY", "/ST", &t, "/RL", "HIGHEST", "/TR", &tr,
        ])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            println!("Scheduled: \"{TASK}\" shreds your targets daily at {t}.");
            for path in &p.paths {
                println!("  target: {}", path.display());
            }
            println!("Remove with:  shredwin --schedule off");
            0
        }
        Ok(o) => {
            eprintln!(
                "schtasks failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            eprintln!("(creating the task needs elevation — run ShredWin as administrator)");
            1
        }
        Err(e) => {
            eprintln!("could not run schtasks: {e}");
            1
        }
    }
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

pub fn run(args: &[OsString]) -> i32 {
    // Version short-circuits everything else.
    if args.iter().any(|a| {
        matches!(
            a.to_string_lossy().to_lowercase().as_ref(),
            "-v" | "-V" | "--version"
        )
    }) {
        println!("shredwin {VERSION}");
        return 0;
    }
    let p = parse(args);
    match p.cmd {
        Cmd::Help => {
            print_help();
            0
        }
        Cmd::Paths | Cmd::Shred => run_shred_paths(args, &p),
        Cmd::ShredBin => run_shred_bin(&p),
        Cmd::WipeFree => run_wipe_free(&p),
        Cmd::Sanitize => run_sanitize(&p),
        Cmd::Encrypt => run_encrypt(&p),
        Cmd::Decrypt => run_decrypt(&p),
        Cmd::CryptoErase => run_crypto_erase(&p),
        Cmd::Bundle => run_bundle(&p),
        Cmd::Unbundle => run_unbundle(&p),
        Cmd::SelfTest => run_selftest(),
        Cmd::Schedule => run_schedule(&p),
        Cmd::InstallMenu => match menu::install_context_menu() {
            Ok(()) => {
                menu::set_menu_pref_installed(true);
                println!("Installed: right-click any file or folder -> \"Shred Permanently\"");
                0
            }
            Err(e) => {
                eprintln!("install failed: {e}");
                1
            }
        },
        Cmd::UninstallMenu => match menu::uninstall_context_menu() {
            Ok(()) => {
                menu::set_menu_pref_installed(false);
                println!("Removed ShredWin context-menu entries.");
                0
            }
            Err(e) => {
                eprintln!("uninstall failed: {e}");
                1
            }
        },
    }
}
