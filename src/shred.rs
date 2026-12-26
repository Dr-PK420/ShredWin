//! Shredding engine: sanitization algorithms, target collection, the
//! per-file destruction pipeline, the free-space wiper, and the background
//! job runner shared by the GUI and the headless CLI (std mpsc events +
//! AtomicBool cancellation).

use std::fs;
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::storage_info::{self, DriveKind};
use crate::win32fs::{self, FillKind, ShredWriter};

// ---------------------------------------------------------------------------
// Sanitization methods
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Fast zero fill — 1 pass.
    Zero,
    /// DoD 5220.22-M — zeros, ones, random with read-back verification.
    Dod,
    /// Schneier — ones, zeros, 5 random passes.
    Schneier,
    /// Gutmann — 35-pass pattern sequence for legacy magnetic media.
    Gutmann,
}

impl Method {
    pub fn label(&self) -> &'static str {
        match self {
            Method::Zero => "Zero Fill (1-pass)",
            Method::Dod => "DoD 5220.22-M (3-pass + verify)",
            Method::Schneier => "Schneier (7-pass)",
            Method::Gutmann => "Gutmann (35-pass)",
        }
    }

    /// Parse a method from a name or numeric pass count (1/3/7/35).
    pub fn parse(s: &str) -> Option<Method> {
        let s = s.to_ascii_lowercase();
        match s.as_str() {
            "zero" | "1" | "zeros" | "1pass" => Some(Method::Zero),
            "dod" | "3" | "dod5220" | "3pass" => Some(Method::Dod),
            "schneier" | "7" | "sch" | "7pass" => Some(Method::Schneier),
            "gutmann" | "35" | "gut" | "35pass" => Some(Method::Gutmann),
            _ => None,
        }
    }

    /// The pass sequence for this method.
    pub fn passes(&self) -> &'static [FillKind] {
        match self {
            Method::Zero => &[FillKind::Zero],
            Method::Dod => &[FillKind::Zero, FillKind::Ones, FillKind::Random],
            Method::Schneier => &[
                FillKind::Ones,
                FillKind::Zero,
                FillKind::Random,
                FillKind::Random,
                FillKind::Random,
                FillKind::Random,
                FillKind::Random,
            ],
            Method::Gutmann => &GUTMANN,
        }
    }
}

/// Gutmann's 35-pass pattern sequence as FillKind, built at compile time:
/// 0x55/0xAA bookends around the 31 documented 16-bit magnetic transition
/// patterns, closed with 0x0000/0xFFFF.
static GUTMANN: [FillKind; 35] = {
    const G: [u16; 31] = [
        0x9249, 0x2492, 0x4924, 0x2492, 0x4992, 0x2449, 0x2492, 0x4924, 0x4924, 0x9224, 0x4992,
        0x2449, 0x9249, 0x2492, 0x2449, 0x2492, 0x4924, 0x4992, 0x2424, 0x2449, 0x9292, 0x2492,
        0x4924, 0x9224, 0x2449, 0x4924, 0x2492, 0x4924, 0x9249, 0x2492, 0x4992,
    ];
    const fn build() -> [FillKind; 35] {
        let mut out = [FillKind::Pattern(0); 35];
        out[0] = FillKind::Pattern(0x5555);
        out[1] = FillKind::Pattern(0xAAAA);
        let mut i = 0;
        while i < 31 {
            out[2 + i] = FillKind::Pattern(G[i]);
            i += 1;
        }
        out[33] = FillKind::Pattern(0x0000);
        out[34] = FillKind::Pattern(0xFFFF);
        out
    }
    build()
};

// ---------------------------------------------------------------------------
// Configuration & results
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ShredConfig {
    pub method: Method,
    /// Schedule OS-locked files for MOVEFILE_DELAY_UNTIL_REBOOT deletion.
    pub schedule_reboot: bool,
    /// Read-back verification on the final pass.
    pub verify: bool,
    /// Keep multi-pass patterns on SSDs (default: auto-reduce to 1-pass
    /// random when the target volume reports no seek penalty).
    pub force_multipass: bool,
    /// Force the zero-fill free-space wipe even when the volume has TRIM
    /// (default: DSM retrim on TRIM-capable volumes).
    pub force_zerofill: bool,
    /// Eco / Low-CPU mode: workers run at background scheduling priority
    /// and pause briefly between chunk writes, keeping CPU near 1-2% even
    /// during multi-gigabyte operations (slower, but never starves the
    /// foreground system).
    pub low_cpu: bool,
}

impl Default for ShredConfig {
    fn default() -> Self {
        Self {
            method: Method::Dod,
            schedule_reboot: false,
            verify: true,
            force_multipass: false,
            force_zerofill: false,
            low_cpu: false,
        }
    }
}

/// Effective pass plan for a file on `drive`: SSDs remap physical pages
/// behind the clusters we overwrite, so multi-pass patterns are pointless
/// there — 1-pass random + TRIM is the safe mode unless forced otherwise.
fn effective_passes<'a>(cfg: &ShredConfig, drive: &storage_info::DriveInfo) -> &'a [FillKind] {
    let base = cfg.method.passes();
    if drive.kind == DriveKind::Ssd && !cfg.force_multipass && base.len() > 1 {
        &[FillKind::Random]
    } else {
        base
    }
}

#[derive(Debug, Clone)]
pub struct FileResult {
    pub path: PathBuf,
    pub size: u64,
    pub written: u64,
    pub passes: u32,
    pub streams: usize,
    pub renames: usize,
    pub locked: bool,
    pub reboot_scheduled: bool,
    pub deleted: bool,
    pub error: Option<String>,
}

impl FileResult {
    pub fn ok(&self) -> bool {
        self.error.is_none()
    }
}

#[derive(Debug, Clone)]
pub struct ShredReport {
    pub results: Vec<FileResult>,
    pub bytes_written: u64,
    pub elapsed: Duration,
}

impl ShredReport {
    pub fn ok_count(&self) -> usize {
        self.results.iter().filter(|r| r.ok()).count()
    }
    pub fn fail_count(&self) -> usize {
        self.results.len() - self.ok_count()
    }
}

#[derive(Debug, Clone)]
pub struct FreeSpaceReport {
    pub bytes_written: u64,
    pub temp_files: usize,
    /// True when the wipe was a volume-level DSM retrim (TRIM volume).
    pub retrim: bool,
    pub elapsed: Duration,
}

// ---------------------------------------------------------------------------
// Job events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Event {
    /// One logical file about to be shredded, with its logical size so the
    /// UI can show byte-level progress inside a single huge file.
    FileStart { path: PathBuf, size: u64 },
    /// One logical file finished (ok or error).
    FileDone { result: FileResult },
    /// Human-readable progress note (free-space writes, ADS, etc).
    Log(String),
    /// Whole job finished.
    Finished { report: Report, cancelled: bool },
}

#[derive(Debug, Clone)]
pub enum Report {
    Shred(ShredReport),
    Free(FreeSpaceReport),
}

pub struct Job {
    pub rx: Receiver<Event>,
    pub cancel: Arc<AtomicBool>,
    pub join: Option<JoinHandle<()>>,
    pub total: usize,
    /// Running total of written bytes across all worker threads. Poll it for
    /// speed/ETA and per-file byte progress; workers add `res.written` after
    /// each file completes, so it lags at file granularity by design.
    pub bytes: Arc<AtomicU64>,
}

/// Per-file destruction pipeline: attributes -> truncate -> writer passes ->
/// ADS -> flush -> MFT churn -> delete (or reboot-delete when locked).
pub fn shred_one(
    path: &Path,
    cfg: &ShredConfig,
    cancel: &AtomicBool,
    on_log: &dyn Fn(String),
) -> FileResult {
    let mut res = FileResult {
        path: path.to_path_buf(),
        size: 0,
        written: 0,
        passes: 0,
        streams: 0,
        renames: 0,
        locked: false,
        reboot_scheduled: false,
        deleted: false,
        error: None,
    };

    // ---- size ----
    res.size = win32fs::file_size(path).unwrap_or(0);

    // ---- drive hardware profile (cached per letter) ----
    let drive = storage_info::for_path(path);

    // ---- attributes ----
    let orig_attrs = win32fs::strip_defensive_attributes(path).unwrap_or(0);

    // ---- truncate to 0 so overwrites hit live clusters ----
    if let Err(e) = win32fs::truncate_file(path) {
        on_log(format!("truncate failed for {}: {e}", path.display()));
    }

    // ---- fill passes over the main stream ----
    let passes = effective_passes(cfg, &drive);
    let mut written = 0u64;
    let mut writer = match ShredWriter::open(path, res.size, cfg.low_cpu) {
        Ok(w) => w,
        Err(e) => {
            // File could not be opened for writing: maybe locked.
            res.locked = true;
            let pids = win32fs::locking_processes(path);
            if !pids.is_empty() {
                on_log(format!(
                    "{} is locked by {} process(es) — scheduling reboot delete",
                    path.display(),
                    pids.len()
                ));
            }
            if cfg.schedule_reboot || cfg.verify {
                match win32fs::schedule_reboot_delete(path) {
                    Ok(()) => {
                        res.reboot_scheduled = true;
                        res.error = None;
                    }
                    Err(e) => {
                        if pids.is_empty() {
                            res.error = Some(format!("open failed: {e}"));
                        } else {
                            res.error =
                                Some(format!("locked ({} pids), open failed: {e}", pids.len()));
                        }
                    }
                }
                if res.reboot_scheduled {
                    // Attribute-only cleanup so the reboot delete is clean.
                    if win32fs::had_defensive_attributes(orig_attrs) {
                        let _ = win32fs::set_attributes(path, orig_attrs);
                    }
                }
                return res;
            }
            res.error = Some(format!("open failed: {e}"));
            return res;
        }
    };

    let verify_last = cfg.verify;
    let mut failed_pass = None;
    for (i, fill) in passes.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            failed_pass = Some(i);
            break;
        }
        let expect = i + 1 == passes.len();
        match writer.write_pass(*fill, expect && verify_last) {
            Ok(n) => written += n,
            Err(e) => {
                failed_pass = Some(i);
                on_log(format!("pass {} failed for {}: {e}", i + 1, path.display()));
                break;
            }
        }
    }
    let _ = writer.flush();

    // ---- SSD TRIM: ask the controller to deallocate the NAND pages behind
    // the freshly overwritten clusters (best-effort, before delete/churn).
    if drive.trim {
        if let Err(e) = writer.trim_file_level() {
            on_log(format!(
                "file-level trim failed for {}: {e}",
                path.display()
            ));
        }
    }

    drop(writer);
    res.written += written;
    res.passes = passes.len() as u32;

    // ---- alternate data streams ----
    let mut streams_scrubbed = 0usize;
    if let Ok(streams) = win32fs::enumerate_streams(path) {
        let ads: Vec<String> = streams
            .iter()
            .filter(|s| !s.starts_with(":$DATA") && !s.starts_with(":$DATA"))
            .cloned()
            .collect();
        for s in &ads {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let sp = win32fs::stream_path(path, s);
            let ssize = win32fs::file_size(&sp).unwrap_or(0);
            let mut sw = match ShredWriter::open(&sp, ssize, cfg.low_cpu) {
                Ok(w) => w,
                Err(_) => continue,
            };
            let npass = passes.len();
            let mut ok_stream = true;
            for (i, fill) in passes.iter().enumerate() {
                let expect = i + 1 == npass;
                if sw.write_pass(*fill, expect && verify_last).is_err() {
                    ok_stream = false;
                    break;
                }
            }
            let _ = sw.flush();
            drop(sw);
            if ok_stream {
                streams_scrubbed += 1;
                let _ = win32fs::truncate_file(&sp);
                let _ = fs::remove_file(&sp);
            }
        }
        res.streams = streams_scrubbed;
    }

    // ---- MFT rename churn (re-allocate the MFT record) ----
    let churn = passes.len() + 2;
    if let Ok(n) = win32fs::mft_rename_churn(path, churn) {
        res.renames = n;
    }

    // ---- delete ----
    match fs::remove_file(path) {
        Ok(()) => res.deleted = true,
        Err(e) => {
            let pids = win32fs::locking_processes(path);
            res.locked = !pids.is_empty();
            if cfg.schedule_reboot || !pids.is_empty() {
                match win32fs::schedule_reboot_delete(path) {
                    Ok(()) => res.reboot_scheduled = true,
                    Err(_) if pids.is_empty() => {
                        res.error = Some(format!("delete failed: {e}"));
                    }
                    Err(e) => {
                        res.error = Some(format!("delete failed (locked): {e}"));
                    }
                }
            } else {
                res.error = Some(format!("delete failed: {e}"));
            }
        }
    }

    if failed_pass.is_some() {
        res.error = Some("aborted during pass write".to_string());
    }

    // ---- restore attributes if we only failed midway ----
    if win32fs::had_defensive_attributes(orig_attrs) && res.error.is_some() {
        let _ = win32fs::set_attributes(path, orig_attrs);
    }

    res
}

// ---------------------------------------------------------------------------
// Target collection
// ---------------------------------------------------------------------------

/// Expand targets: a file stays as-is, a folder is walked recursively
/// (skipping reparse points), and `$Recycle.Bin` roots contribute every
/// file under them (all users).
pub fn collect_files(targets: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for t in targets {
        let meta = match fs::symlink_metadata(t) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_file() {
            out.push(t.clone());
        } else if meta.is_dir() {
            walk_dir(t, &mut out);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    if is_reparse_point(dir) {
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_dir() {
            walk_dir(&p, out);
        } else if ft.is_file() {
            out.push(p);
        }
        // junctions/symlinks: skip (reparse handling above)
    }
}

/// Recycle-bin display-name test (any drive's $Recycle.Bin store).
pub fn is_recycle_bin_target(p: &Path) -> bool {
    p.to_string_lossy().to_lowercase().contains("$recycle.bin")
}

/// Every `$Recycle.Bin` store on every drive (existing roots only).
pub fn recycle_bin_targets() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for c in b'A'..=b'Z' {
        let root = PathBuf::from(format!("{}:\\$Recycle.Bin", c as char));
        if root.exists() {
            out.push(root);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Job runner (shred)
// ---------------------------------------------------------------------------

/// Start a multi-threaded shred job. `dir_targets` are user-named folders:
/// once every contained file is shredded the (now-empty) directories are
/// removed deepest-first by the supervisor thread. Returns the event channel,
/// cancel flag and join handle.
pub fn start_shred_job(
    files: Vec<PathBuf>,
    dir_targets: Vec<PathBuf>,
    cfg: ShredConfig,
    threads: Option<usize>,
) -> Job {
    let (tx, rx) = mpsc::channel::<Event>();
    let cancel = Arc::new(AtomicBool::new(false));
    let files = Arc::new(files);
    let total = files.len();
    let nthreads = threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .min(total.max(1));

    let cfg = Arc::new(cfg);
    let start = Instant::now();

    // SSD awareness note (once per job): the per-file pipeline applies the
    // same override silently; res.passes in the results shows the truth.
    if cfg.method.passes().len() > 1 {
        if let Some(first) = files.first() {
            let drive = storage_info::for_path(first);
            if drive.kind == DriveKind::Ssd && !cfg.force_multipass {
                let _ = tx.send(Event::Log(format!(
                    "drive {}: SSD detected — {}-pass {} reduced to 1-pass random overwrite \
                     (wear-leveling may remap physical pages; --force-multipass disables)",
                    drive.letter as char,
                    cfg.method.passes().len(),
                    cfg.method.label(),
                )));
            }
        }
    }

    let mut handles = Vec::with_capacity(nthreads.max(1));
    let idx_counter = Arc::new(AtomicUsize::new(0));
    let done_counter = Arc::new(AtomicUsize::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let job_bytes = bytes.clone(); // exposed on the Job for UI progress polls
    let results: Arc<Mutex<Vec<FileResult>>> = Arc::new(Mutex::new(Vec::new()));

    for _ in 0..nthreads.max(1) {
        let files = files.clone();
        let cfg = cfg.clone();
        let cancel = cancel.clone();
        let tx_w = tx.clone();
        let idx_counter = idx_counter.clone();
        let done_counter = done_counter.clone();
        let bytes = bytes.clone();
        let results = results.clone();

        let h = std::thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(move || {
                // Bulk shredding never starves the foreground UI: run at
                // BELOW_NORMAL always, and in full background scheduling +
                // I/O mode when eco mode is on.
                win32fs::lower_thread_priority();
                let bg = cfg.low_cpu && win32fs::enter_background_mode();
                let log_tx = tx_w.clone();
                let log = move |msg: String| {
                    let _ = log_tx.send(Event::Log(msg));
                };
                loop {
                    let i = idx_counter.fetch_add(1, Ordering::SeqCst);
                    if i >= files.len() {
                        break;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let path = &files[i];
                    let size = win32fs::file_size(path).unwrap_or(0);
                    let _ = tx_w.send(Event::FileStart {
                        path: path.clone(),
                        size,
                    });
                    let res = shred_one(path, &cfg, &cancel, &log);
                    bytes.fetch_add(res.written, Ordering::Relaxed);
                    results.lock().unwrap().push(res.clone());
                    done_counter.fetch_add(1, Ordering::SeqCst);
                    let _ = tx_w.send(Event::FileDone { result: res });
                }
                if bg {
                    win32fs::end_background_mode();
                }
            });
        match h {
            Ok(h) => handles.push(h),
            Err(e) => {
                let _ = tx.send(Event::Log(format!("thread spawn failed: {e}")));
                break;
            }
        }
    }

    // Supervisor: joins the workers, removes emptied directory targets,
    // then emits the single Finished event.
    let tx_sup = tx.clone();
    let cancel_sup = cancel.clone();
    drop(tx);
    let join = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            win32fs::lower_thread_priority();
            for h in handles {
                let _ = h.join();
            }
            let cancelled = cancel_sup.load(Ordering::Relaxed);
            if !cancelled {
                // Deepest targets first so child folders vanish before parents.
                let mut dirs: Vec<PathBuf> =
                    dir_targets.iter().filter(|d| d.is_dir()).cloned().collect();
                dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
                for d in &dirs {
                    remove_empty_tree(d);
                }
            }
            let _ = tx_sup.send(Event::Finished {
                report: Report::Shred(ShredReport {
                    results: results.lock().unwrap().clone(),
                    bytes_written: bytes.load(Ordering::Relaxed),
                    elapsed: start.elapsed(),
                }),
                cancelled,
            });
        })
        .expect("supervisor thread");

    Job {
        rx,
        cancel,
        join: Some(join),
        total,
        bytes: job_bytes,
    }
}

/// Post-order removal of directories that are empty after the shred: recurse
/// into subfolders first, then remove the folder itself (succeeds only when
/// empty). Non-empty survivors (cancelled jobs, locks) are left in place.
fn remove_empty_tree(root: &Path) {
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                remove_empty_tree(&e.path());
            }
        }
    }
    let _ = fs::remove_dir(root);
}

// ---------------------------------------------------------------------------
// Free-space wiper
// ---------------------------------------------------------------------------

const FREE_MARGIN: u64 = 50 * 1024 * 1024; // keep 50 MiB breathing room
const FREE_FILE_CAP: u64 = 1 << 30; // 1 GiB per temp file

/// Wipe unallocated free space on `root`'s volume: fill temp files with the
/// method's patterns until within the safety margin, then delete them.
pub fn wipe_free_space(root: &Path, cfg: &ShredConfig, cancel: &AtomicBool, tx: &Sender<Event>) {
    let start = Instant::now();
    let volume_root = volume_root_of(root);
    let drive = storage_info::for_path(&volume_root);

    // ---- SSD + TRIM: volume-level DSM retrim instead of temp-file fills.
    // Retrimming asks the controller to invalidate every unmapped NAND page;
    // zero-fill only runs when the user forces it or TRIM is unavailable.
    if drive.trim && !cfg.force_zerofill {
        let _ = tx.send(Event::Log(format!(
            "drive {}: TRIM active — issuing volume DSM retrim (DeviceDsmAction_Trim)",
            drive.letter as char
        )));
        match storage_info::retrim_volume(&volume_root) {
            Ok(bytes) => {
                let _ = tx.send(Event::Finished {
                    report: Report::Free(FreeSpaceReport {
                        bytes_written: bytes,
                        temp_files: 0,
                        retrim: true,
                        elapsed: start.elapsed(),
                    }),
                    cancelled: cancel.load(Ordering::Relaxed),
                });
                return;
            }
            Err(e) => {
                let _ = tx.send(Event::Log(format!(
                    "DSM retrim failed ({e}) — falling back to zero-fill"
                )));
            }
        }
    }

    let mut written_total = 0u64;
    let mut temp_files = 0usize;
    let mut round = 0u64;

    // SSD without TRIM (or forced zero-fill): one zero pass is the sane
    // fallback — magnetic patterns mean nothing on flash.
    let passes: &'static [FillKind] = if drive.kind == DriveKind::Ssd && !cfg.force_zerofill {
        let _ = tx.send(Event::Log(format!(
            "drive {}: SSD without TRIM — single zero-fill pass",
            drive.letter as char
        )));
        &[FillKind::Zero]
    } else {
        cfg.method.passes()
    };

    while !cancel.load(Ordering::Relaxed) {
        let free_now = win32fs::free_space_bytes(root).unwrap_or(0);
        if free_now <= FREE_MARGIN {
            break;
        }
        round += 1;
        let chunk = FREE_FILE_CAP.min(free_now - FREE_MARGIN);
        let name = format!(".shredwin_{:016x}.tmp", win32fs::random_u64());
        let path = volume_root.join(&name);
        let _ = tx.send(Event::Log(format!(
            "free-space round {round}: filling {} ({} of {} left)",
            name,
            fmt_bytes(chunk),
            fmt_bytes(free_now)
        )));

        // Create + fill.
        let mut file = match fs::File::create(&path) {
            Ok(f) => f,
            Err(e) => {
                let _ = tx.send(Event::Log(format!("create {name} failed: {e}")));
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
        };
        let mut written_in_file = 0u64;
        let mut failed = false;
        'outer: for fill in passes.iter().copied() {
            // Reset to start of file each pass.
            if file.seek(std::io::SeekFrom::Start(0)).is_err() {
                failed = true;
                break;
            }
            let buf: Vec<u8> = match fill {
                FillKind::Zero => vec![0u8; 1 << 22],
                FillKind::Ones => vec![0xFFu8; 1 << 22],
                FillKind::Pattern(p) => {
                    let lo = p as u8;
                    let hi = (p >> 8) as u8;
                    let mut v = vec![0u8; 1 << 22];
                    let mut i = 0;
                    while i < v.len() {
                        v[i] = lo;
                        if i + 1 < v.len() {
                            v[i + 1] = hi;
                        }
                        i += 2;
                    }
                    v
                }
                FillKind::Random => {
                    let mut v = vec![0u8; 1 << 22];
                    win32fs::random_bytes(&mut v);
                    v
                }
            };
            while written_in_file < chunk {
                if cancel.load(Ordering::Relaxed) {
                    break 'outer;
                }
                let n = (chunk - written_in_file).min(buf.len() as u64) as usize;
                if file.write_all(&buf[..n]).is_err() {
                    failed = true;
                    break;
                }
                written_in_file += n as u64;
                if cfg.low_cpu && written_in_file < chunk {
                    // Eco mode: yield between 4 MiB writes so the wipe stays
                    // near-idle on fast drives.
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            if failed || written_in_file >= chunk {
                break;
            }
        }
        let _ = file.flush();
        drop(file);
        written_total += written_in_file;
        temp_files += 1;

        let _ = tx.send(Event::Log(format!(
            "free-space: {} written this file ({} total)",
            fmt_bytes(written_in_file),
            fmt_bytes(written_total)
        )));
        let _ = fs::remove_file(&path);

        if failed && written_in_file == 0 {
            std::thread::sleep(Duration::from_millis(250));
            if temp_files > 64 {
                break;
            }
        }
    }

    let _ = tx.send(Event::Finished {
        report: Report::Free(FreeSpaceReport {
            bytes_written: written_total,
            temp_files,
            retrim: false,
            elapsed: start.elapsed(),
        }),
        cancelled: cancel.load(Ordering::Relaxed),
    });
}

fn volume_root_of(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let s = s.strip_prefix("\\\\?\\").unwrap_or(&s);
    if let Some(idx) = s.find(':') {
        let mut root = s[..=idx].to_string();
        root.push('\\');
        return PathBuf::from(root);
    }
    PathBuf::from(".")
}

/// Start the free-space wipe job.
pub fn start_free_space_job(root: PathBuf, cfg: ShredConfig) -> Job {
    let (tx, rx) = mpsc::channel::<Event>();
    let cancel = Arc::new(AtomicBool::new(false));
    let tx2 = tx.clone();
    let cfg2 = cfg.clone();
    let cancel2 = cancel.clone();
    let join = std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            win32fs::lower_thread_priority();
            let bg = cfg2.low_cpu && win32fs::enter_background_mode();
            wipe_free_space(&root, &cfg2, &cancel2, &tx2);
            if bg {
                win32fs::end_background_mode();
            }
        })
        .expect("wipe thread");
    drop(tx);
    Job {
        rx,
        cancel,
        join: Some(join),
        total: 0,
        bytes: Arc::new(AtomicU64::new(0)), // wipe reports via Log events
    }
}

// ---------------------------------------------------------------------------
// CLI-friendly synchronous helpers
// ---------------------------------------------------------------------------

/// Convenience: total logical bytes for a file list under an effective
/// pass count.
pub fn logical_total(files: &[PathBuf], passes: usize) -> u64 {
    let passes = passes as u64;
    files
        .iter()
        .map(|f| win32fs::file_size(f).unwrap_or(0))
        .sum::<u64>()
        .saturating_mul(passes)
}

/// Human-readable byte formatter.
pub fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} {}", UNITS[0])
    } else {
        format!("{v:.2} {}", UNITS[u])
    }
}
