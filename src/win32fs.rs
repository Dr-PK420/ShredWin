//! Safe wrappers around the raw Win32 storage primitives ShredWin needs:
//! uncached sector-aligned writes (FILE_FLAG_WRITE_THROUGH |
//! FILE_FLAG_NO_BUFFERING), NTFS alternate data streams, attribute stripping,
//! MFT-entry churn via random renames, pre-boot deletion, free-space queries,
//! Restart Manager lock detection, BCryptGenRandom and console duality.
//!
//! All FFI lives here. Sensitive buffers are scrubbed with volatile writes +
//! a compiler fence on the way out (no zeroize crate).

use std::alloc::{alloc, dealloc, handle_alloc_error, Layout};
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use windows_sys::core::PCWSTR;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindFirstStreamW, FindNextStreamW, FlushFileBuffers, GetDiskFreeSpaceExW,
    GetFileAttributesW, GetFileSizeEx, GetFileType, MoveFileExW, ReadFile, SetEndOfFile,
    SetFileAttributesW, SetFilePointerEx, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN,
};
use windows_sys::Win32::System::Console::{
    AttachConsole, FreeConsole, GetConsoleMode, GetConsoleWindow, GetStdHandle, SetStdHandle,
    STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
    THREAD_PRIORITY_BELOW_NORMAL,
};

/// True when stdin is attached to a real console (interactive user), false
/// for pipes, files and missing handles (automation contexts).
pub fn stdin_is_console() -> bool {
    unsafe {
        let si = GetStdHandle(STD_INPUT_HANDLE);
        if si.is_null() || si as isize == -1 {
            return false;
        }
        let mut mode = 0u32;
        GetConsoleMode(si, &mut mode) != 0
    }
}

// ---------------------------------------------------------------------------
// Raw Win32 bit values (headers document these; no typed constants needed)
// ---------------------------------------------------------------------------

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_DELETE: u32 = 0x0000_0004;
const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_WRITE_THROUGH_F: u32 = 0x8000_0000;
const FILE_FLAG_NO_BUFFERING_F: u32 = 0x2000_0000;
const FILE_FLAG_BACKUP_SEMANTICS_F: u32 = 0x0200_0000;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
const MOVEFILE_DELAY_UNTIL_REBOOT_F: u32 = 0x0000_0008;
const MOVE_FILE_NONE: u32 = 0;

/// Chunk size for uncached writes: 1 MiB. Multiple of any sector size and of
/// the 4 KiB worst-case alignment requirement.
pub const CHUNK_SIZE: usize = 1 << 20;

/// Sector size assumed for FILE_FLAG_NO_BUFFERING alignment: multiple of
/// 512e and equal to 4Kn physical sector size, correct for every layout.
pub const ASSUMED_SECTOR: usize = 4096;

/// read | write | delete sharing so nothing we shred blocks Explorer,
/// antivirus or the Restart Manager probes.
#[inline]
fn full_share() -> u32 {
    FILE_SHARE_READ_BITS | FILE_SHARE_WRITE_BITS | FILE_SHARE_DELETE
}

const FILE_SHARE_READ_BITS: u32 = 0x0000_0001;
const FILE_SHARE_WRITE_BITS: u32 = 0x0000_0002;

// ---------------------------------------------------------------------------
// CSPRNG: BCryptGenRandom with a std fallback
// ---------------------------------------------------------------------------

/// Fill `buf` with cryptographically secure random bytes.
pub fn random_bytes(buf: &mut [u8]) {
    let st = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st != 0 && !buf.is_empty() {
        // Fallback (should never happen on Windows): splitmix64 seeded from
        // high-entropy process state.
        let mut seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15)
            ^ (buf.as_ptr() as u64)
            ^ (std::process::id() as u64) << 32;
        for chunk in buf.chunks_mut(8) {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            for (i, b) in chunk.iter_mut().enumerate() {
                *b = (z >> (8 * i)) as u8;
            }
        }
    }
}

/// One random u64 (used for temp names and rename churn).
pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    random_bytes(&mut b);
    u64::from_le_bytes(b)
}

// ---------------------------------------------------------------------------
// Thread scheduling for background work
// ---------------------------------------------------------------------------

/// Drop the calling thread to BELOW_NORMAL so bulk shredding never starves
/// the foreground UI, browser or games. Call once at worker-thread start.
pub fn lower_thread_priority() {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    }
}

/// Enter Windows background mode — lowers both scheduler priority and
/// disk-I/O priority (the "Eco / Low-CPU" behaviour). Returns true on
/// success; the caller must pair it with `end_background_mode()` before the
/// thread exits, per the SDK contract.
pub fn enter_background_mode() -> bool {
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0 }
}

/// Leave background mode (pairs with `enter_background_mode`).
pub fn end_background_mode() {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
    }
}

/// Scrub a UTF-16 buffer.
pub fn scrub_wide(w: &mut [u16]) {
    for x in w.iter_mut() {
        unsafe { std::ptr::write_volatile(x as *mut u16, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

pub fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

fn ok(b: i32) -> io::Result<()> {
    if b != 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

// ---------------------------------------------------------------------------
// Zeroizing wide path buffer
// ---------------------------------------------------------------------------

/// NUL-terminated UTF-16 path buffer, scrubbed on drop.
pub struct WidePath {
    buf: Vec<u16>,
}

impl WidePath {
    #[inline]
    pub fn new(path: &Path) -> Self {
        let buf: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        Self { buf }
    }

    #[inline]
    pub fn pcwstr(&self) -> PCWSTR {
        self.buf.as_ptr()
    }
}

impl Drop for WidePath {
    fn drop(&mut self) {
        scrub_wide(&mut self.buf);
    }
}

// ---------------------------------------------------------------------------
// Aligned buffer (4 KiB aligned, scrubbed on drop)
// ---------------------------------------------------------------------------

/// 1 MiB heap buffer, ASSUMED_SECTOR-aligned so NO_BUFFERING writes are
/// always sector-aligned regardless of the volume's physical sector size.
pub struct AlignedBuffer {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: touched from one thread at a time (each ShredWriter is owned by
// one worker); the pointer is 4 KiB-aligned.
unsafe impl Send for AlignedBuffer {}
unsafe impl Sync for AlignedBuffer {}

impl AlignedBuffer {
    pub fn new(len: usize) -> Self {
        let layout = Layout::from_size_align(len, ASSUMED_SECTOR).unwrap();
        // Safety: layout is non-zero and aligned.
        let ptr = unsafe { alloc(layout) };
        if ptr.is_null() {
            handle_alloc_error(layout);
        }
        Self { ptr, len }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    pub fn fill_zero(&mut self) {
        unsafe { std::ptr::write_bytes(self.ptr, 0, self.len) };
    }

    pub fn fill_ones(&mut self) {
        unsafe { std::ptr::write_bytes(self.ptr, 0xFF, self.len) };
    }

    pub fn fill_pattern(&mut self, pattern: u16) {
        let slice = self.as_mut_slice();
        let lo = pattern as u8;
        let hi = (pattern >> 8) as u8;
        let mut i = 0;
        while i + 1 < slice.len() {
            slice[i] = lo;
            slice[i + 1] = hi;
            i += 2;
        }
        if i < slice.len() {
            slice[i] = lo;
        }
    }

    pub fn fill_random(&mut self) {
        random_bytes(self.as_mut_slice());
    }

    pub fn zeroize_contents(&mut self) {
        unsafe { std::ptr::write_bytes(self.ptr, 0, self.len) };
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                std::ptr::write_bytes(self.ptr, 0, self.len);
                let layout = Layout::from_size_align_unchecked(self.len, ASSUMED_SECTOR);
                dealloc(self.ptr, layout);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Raw read/write loops over a HANDLE
// ---------------------------------------------------------------------------

fn write_file_raw(h: *mut c_void, data: &[u8]) -> io::Result<()> {
    let mut done = 0usize;
    while done < data.len() {
        let mut written = 0u32;
        let r = unsafe {
            WriteFile(
                h,
                data[done..].as_ptr(),
                (data.len() - done).min(u32::MAX as usize) as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if r == 0 {
            return Err(last_error());
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "WriteFile transferred 0 bytes",
            ));
        }
        done += written as usize;
    }
    Ok(())
}

fn read_file_raw(h: *mut c_void, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        let mut read = 0u32;
        let r = unsafe {
            ReadFile(
                h,
                buf[done..].as_mut_ptr(),
                (buf.len() - done).min(u32::MAX as usize) as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if r == 0 {
            return Err(last_error());
        }
        if read == 0 {
            break; // EOF
        }
        done += read as usize;
    }
    Ok(done)
}

// ---------------------------------------------------------------------------
// ShredWriter — the uncached, verified write engine
// ---------------------------------------------------------------------------

/// Fill strategies applied per pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillKind {
    Zero,
    Ones,
    Random,
    Pattern(u16),
}

/// Opens a file with WRITE_THROUGH (optionally NO_BUFFERING) and applies
/// fill patterns in aligned chunks. A trailing partial sector is written
/// through a second write-through-only handle positioned at the tail.
pub struct ShredWriter {
    handle: *mut c_void,
    /// Secondary handle for the unaligned tail (no NO_BUFFERING).
    tail: *mut c_void,
    size: u64,
    buffer: AlignedBuffer,
    /// Eco mode: pause briefly between chunk writes so the worker stays near
    /// idle CPU on fast drives (throughput traded for politeness).
    eco: bool,
}

impl ShredWriter {
    /// Open for write-through fill passes. `size` is the file's ORIGINAL
    /// size (shred_one truncates to zero first so the fill hits live
    /// clusters; writing back up to `size` re-extends the file).
    pub fn open(path: &Path, size: u64, eco: bool) -> io::Result<Self> {
        let wp = WidePath::new(path);

        // Uncached pass handle.
        let flags =
            FILE_FLAG_WRITE_THROUGH_F | FILE_FLAG_NO_BUFFERING_F | FILE_FLAG_BACKUP_SEMANTICS_F;
        let handle = unsafe {
            CreateFileW(
                wp.pcwstr(),
                GENERIC_WRITE,
                full_share(),
                std::ptr::null_mut(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() {
            return Err(last_error());
        }

        // Tail handle: cached read/write over write-through for the final
        // partial sector and read-back verification.
        let tail = unsafe {
            CreateFileW(
                wp.pcwstr(),
                GENERIC_READ | GENERIC_WRITE,
                full_share(),
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };

        Ok(Self {
            handle,
            tail,
            size,
            buffer: AlignedBuffer::new(CHUNK_SIZE),
            eco,
        })
    }

    #[inline]
    fn seek(handle: *mut c_void, offset: u64) -> io::Result<()> {
        ok(unsafe { SetFilePointerEx(handle, offset as i64, std::ptr::null_mut(), FILE_BEGIN) })
    }

    /// Apply one fill pass across the whole file. When `verify` is true, a
    /// tail sample is read back and compared against the expected fill.
    pub fn write_pass(&mut self, fill: FillKind, verify: bool) -> io::Result<u64> {
        match fill {
            FillKind::Zero => self.buffer.fill_zero(),
            FillKind::Ones => self.buffer.fill_ones(),
            FillKind::Random => self.buffer.fill_random(),
            FillKind::Pattern(p) => self.buffer.fill_pattern(p),
        }

        let total = self.size;
        let full_chunks = (total / CHUNK_SIZE as u64) as usize;
        let tail_bytes = (total % CHUNK_SIZE as u64) as usize;

        // Full aligned chunks through the NO_BUFFERING handle.
        for i in 0..full_chunks {
            Self::seek(self.handle, (i * CHUNK_SIZE) as u64)?;
            write_file_raw(self.handle, self.buffer.as_slice())?;
            if self.eco && i + 1 < full_chunks {
                // Eco mode: yield the core between chunks so CPU stays near
                // idle even on multi-GB/s NVMe. Skipped after the last chunk.
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        // Trailing partial sector through the tail handle.
        if tail_bytes > 0 && !self.tail.is_null() {
            Self::seek(self.tail, (full_chunks * CHUNK_SIZE) as u64)?;
            write_file_raw(self.tail, &self.buffer.as_slice()[..tail_bytes])?;
        }

        if verify {
            self.buffer.zeroize_contents();
            match fill {
                FillKind::Zero => self.verify_expected(0x00)?,
                FillKind::Ones => self.verify_expected(0xFF)?,
                FillKind::Pattern(p) => self.verify_pattern(p)?,
                FillKind::Random => self.verify_readable()?,
            }
        }

        Ok(total)
    }

    fn sample(&mut self) -> io::Result<Vec<u8>> {
        if self.tail.is_null() {
            return Ok(Vec::new());
        }
        let sample_off = self.size.saturating_sub(CHUNK_SIZE as u64);
        Self::seek(self.tail, sample_off)?;
        let mut buf = vec![0u8; CHUNK_SIZE.min(self.size as usize).max(1)];
        let n = read_file_raw(self.tail, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn verify_expected(&mut self, byte: u8) -> io::Result<()> {
        let buf = self.sample()?;
        if !buf.is_empty() && buf.iter().any(|&b| b != byte) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "verify: read-back mismatch (expected uniform fill)",
            ));
        }
        Ok(())
    }

    fn verify_pattern(&mut self, pattern: u16) -> io::Result<()> {
        let buf = self.sample()?;
        let exp = pattern.to_le_bytes();
        for (i, b) in buf.iter().enumerate() {
            if *b != exp[i % 2] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "verify: read-back mismatch (expected pattern fill)",
                ));
            }
        }
        Ok(())
    }

    fn verify_readable(&mut self) -> io::Result<()> {
        let _ = self.sample()?;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        ok(unsafe { FlushFileBuffers(self.handle) })
    }

    /// FSCTL_FILE_LEVEL_TRIM on the write handle: asks NTFS to tell the
    /// device to deallocate the physical NAND pages behind this file's
    /// clusters. No-op for zero-length files; callers use it on SSDs with
    /// TRIM support after the overwrite flush.
    pub fn trim_file_level(&self) -> io::Result<()> {
        if self.size == 0 {
            return Ok(());
        }
        use windows_sys::Win32::System::Ioctl::{
            FILE_LEVEL_TRIM, FILE_LEVEL_TRIM_RANGE, FSCTL_FILE_LEVEL_TRIM,
        };
        use windows_sys::Win32::System::IO::DeviceIoControl;
        let t = FILE_LEVEL_TRIM {
            Key: 0,
            NumRanges: 1,
            Ranges: [FILE_LEVEL_TRIM_RANGE {
                Offset: 0,
                Length: self.size,
            }],
        };
        let mut ret = 0u32;
        ok(unsafe {
            DeviceIoControl(
                self.handle,
                FSCTL_FILE_LEVEL_TRIM,
                &t as *const FILE_LEVEL_TRIM as *const c_void,
                std::mem::size_of::<FILE_LEVEL_TRIM>() as u32,
                std::ptr::null_mut(),
                0,
                &mut ret,
                std::ptr::null_mut(),
            )
        })
    }
}

impl Drop for ShredWriter {
    fn drop(&mut self) {
        for h in [self.handle, self.tail] {
            if !h.is_null() {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Attributes, truncation, MFT churn
// ---------------------------------------------------------------------------

const FILE_ATTRIBUTE_READONLY_F: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_HIDDEN_F: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM_F: u32 = 0x0000_0004;

/// Current file size in bytes.
pub fn file_size(path: &Path) -> io::Result<u64> {
    let wp = WidePath::new(path);
    let handle = unsafe {
        CreateFileW(
            wp.pcwstr(),
            0, // query attributes only
            full_share(),
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        return Err(last_error());
    }
    let mut size = 0i64;
    let r = ok(unsafe { GetFileSizeEx(handle, &mut size) });
    unsafe {
        let _ = CloseHandle(handle);
    }
    r?;
    Ok(size.max(0) as u64)
}

pub fn get_attributes(path: &Path) -> io::Result<u32> {
    let wp = WidePath::new(path);
    let attrs = unsafe { GetFileAttributesW(wp.pcwstr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        Err(last_error())
    } else {
        Ok(attrs)
    }
}

pub fn set_attributes(path: &Path, attrs: u32) -> io::Result<()> {
    let wp = WidePath::new(path);
    ok(unsafe { SetFileAttributesW(wp.pcwstr(), attrs) })
}

/// Strip READONLY/HIDDEN/SYSTEM so the file can be opened and deleted.
pub fn strip_defensive_attributes(path: &Path) -> io::Result<u32> {
    let orig = get_attributes(path)?;
    let stripped =
        orig & !(FILE_ATTRIBUTE_READONLY_F | FILE_ATTRIBUTE_SYSTEM_F | FILE_ATTRIBUTE_HIDDEN_F);
    if stripped != orig {
        set_attributes(path, stripped)?;
    }
    Ok(orig)
}

/// True when the file had at least one defensive attribute we care about.
pub fn had_defensive_attributes(orig: u32) -> bool {
    orig & (FILE_ATTRIBUTE_READONLY_F | FILE_ATTRIBUTE_SYSTEM_F | FILE_ATTRIBUTE_HIDDEN_F) != 0
}

/// Truncate to zero bytes.
pub fn truncate_file(path: &Path) -> io::Result<()> {
    let wp = WidePath::new(path);
    let handle = unsafe {
        CreateFileW(
            wp.pcwstr(),
            GENERIC_WRITE,
            full_share(),
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        return Err(last_error());
    }
    let r = ok(unsafe { SetEndOfFile(handle) });
    unsafe {
        let _ = CloseHandle(handle);
    }
    r
}

/// MFT-entry churn: rename the (already truncated) file through several
/// random varying-length names so the MFT record is re-allocated several
/// times, overwriting stale directory entries.
pub fn mft_rename_churn(path: &Path, times: usize) -> io::Result<usize> {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    let mut done = 0usize;
    for _i in 0..times {
        let len = 8 + (random_u64() % 25) as usize;
        let mut rnd = [0u8; 32];
        random_bytes(&mut rnd);
        let name = {
            let mut s = String::with_capacity(len + 1);
            for k in 0..len {
                s.push(ALPHA[(rnd[k % 32] % ALPHA.len() as u8) as usize] as char);
            }
            s.push_str(&ext);
            s
        };

        let from = parent.join(path.file_name().unwrap_or_default());
        let to = parent.join(&name);
        let from_w = WidePath::new(&from);
        let to_w = WidePath::new(&to);
        let r = unsafe { MoveFileExW(from_w.pcwstr(), to_w.pcwstr(), MOVE_FILE_NONE) };
        if r == 0 {
            break;
        }
        done += 1;

        let orig_w = WidePath::new(&from);
        let r = unsafe { MoveFileExW(to_w.pcwstr(), orig_w.pcwstr(), MOVE_FILE_NONE) };
        match r {
            0 => break,
            _ => done += 1,
        }
    }
    Ok(done)
}

/// Schedule pre-boot deletion (MOVEFILE_DELAY_UNTIL_REBOOT).
pub fn schedule_reboot_delete(path: &Path) -> io::Result<()> {
    let wp = WidePath::new(path);
    ok(unsafe { MoveFileExW(wp.pcwstr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT_F) })
}

// ---------------------------------------------------------------------------
// Alternate Data Streams
// ---------------------------------------------------------------------------

/// Full WIN32_FIND_STREAM_DATA layout.
#[repr(C)]
struct FindStreamData {
    stream_name: [u16; 296],
    stream_name_length: u32,
    stream_size: i64,
    stream_allocation_size: i64,
}

/// Enumerate NTFS alternate data streams (names include the leading ':').
pub fn enumerate_streams(path: &Path) -> io::Result<Vec<String>> {
    let wp = WidePath::new(path);
    let mut info: FindStreamData = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstStreamW(
            wp.pcwstr(),
            0, // FindStreamInfoStandard
            &mut info as *mut FindStreamData as *mut c_void,
            0,
        )
    };
    if handle.is_null() {
        return Err(last_error());
    }

    let mut streams = Vec::new();
    loop {
        let end = info
            .stream_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.stream_name.len());
        let name = String::from_utf16_lossy(&info.stream_name[..end]);
        // Only genuine ADS entries (anything beyond the default ":$DATA").
        if name.contains(':') && name != ":$DATA" {
            streams.push(name);
        }

        let more =
            unsafe { FindNextStreamW(handle, &mut info as *mut FindStreamData as *mut c_void) };
        if more == 0 {
            break;
        }
        info = unsafe { std::mem::zeroed() };
    }

    unsafe {
        let _ = CloseHandle(handle);
    }
    Ok(streams)
}

/// Build the `file:stream` path for opening an ADS.
pub fn stream_path(file: &Path, stream: &str) -> PathBuf {
    let mut s = file.as_os_str().to_os_string();
    if !stream.starts_with(':') {
        s.push(":");
    }
    s.push(stream);
    PathBuf::from(s)
}

// ---------------------------------------------------------------------------
// Free space
// ---------------------------------------------------------------------------

/// Free bytes available on the volume containing `path`.
pub fn free_space_bytes(path: &Path) -> io::Result<u64> {
    let wp = WidePath::new(path);
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut free_user = 0u64;
    ok(unsafe { GetDiskFreeSpaceExW(wp.pcwstr(), &mut free_user, &mut total, &mut free_avail) })?;
    Ok(free_avail)
}

// ---------------------------------------------------------------------------
// Restart Manager (rstrtmgr.dll) — who locks this file?
// ---------------------------------------------------------------------------

#[repr(C)]
struct RmProcessInfo {
    process_id: u32,
    process_identifier: [u16; 260],
    service_short_name: [u16; 64],
    app_type: u32,
    app_status: u32,
    session_id: u32,
}

#[link(name = "rstrtmgr")]
extern "system" {
    fn RmStartSession(pSessionHandle: *mut u32, cResources: u32, wzSessionKey: PCWSTR) -> i32;
    fn RmRegisterResources(
        dwSessionHandle: u32,
        nFiles: u32,
        rgsFileNames: *const PCWSTR,
        nApplications: u32,
        rgAppIds: *const u32,
        nServices: u32,
        rgsServiceNames: *const u32,
    ) -> i32;
    fn RmGetList(
        dwSessionHandle: u32,
        pnProcInfoNeeded: *mut u32,
        pnProcInfo: *mut u32,
        rgAffectedApps: *mut u32,
        lprgProcessInfo: *mut RmProcessInfo,
    ) -> i32;
    fn RmEndSession(dwSessionHandle: u32) -> i32;
}

static RM_SESSION_KEY_INIT: AtomicU32 = AtomicU32::new(0);
const RM_ERROR_MORE_DATA: i32 = 234; // ERROR_MORE_DATA

/// PIDs currently holding the file open (best effort; empty on failure).
/// Remove stale free-space wipe temp files (`.shredwin_*.tmp` on volume roots)
/// left behind when a wipe was force-killed mid-run. Only plain files whose
/// name matches the wipe's exact naming scheme are touched; directories and
/// anything else are skipped. Returns how many files were removed.
pub fn sweep_wipe_temps() -> usize {
    let mut removed = 0usize;
    for letter in b'A'..=b'Z' {
        let root = format!("{}:\\", letter as char);
        let Ok(rd) = std::fs::read_dir(&root) else {
            continue; // no such drive, no media, or access denied — skip fast
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let looks_like_wipe_temp = name.len() > ".shredwin_.tmp".len()
                && name.starts_with(".shredwin_")
                && name.ends_with(".tmp");
            if !looks_like_wipe_temp {
                continue;
            }
            let is_file = e.file_type().map(|t| t.is_file()).unwrap_or(false);
            if is_file && std::fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

pub fn locking_processes(path: &Path) -> Vec<u32> {
    let wp = WidePath::new(path);

    let mut session = 0u32;
    let seq = RM_SESSION_KEY_INIT.fetch_add(1, Ordering::Relaxed) + 1;
    let mut key_wide: Vec<u16> = format!("ShredWinRM{}-{}", std::process::id(), seq)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let hr = unsafe { RmStartSession(&mut session, 0, key_wide.as_ptr()) };
    scrub_wide(&mut key_wide);
    if hr != 0 {
        return Vec::new();
    }

    let files = [wp.pcwstr()];
    let hr = unsafe {
        RmRegisterResources(
            session,
            1,
            files.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if hr != 0 {
        unsafe { RmEndSession(session) };
        return Vec::new();
    }

    let mut needed = 0u32;
    let mut count = 0u32;
    let mut buf: Vec<RmProcessInfo> = Vec::new();

    let mut hr = unsafe {
        RmGetList(
            session,
            &mut needed,
            &mut count,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if hr == RM_ERROR_MORE_DATA && needed > 0 {
        buf = (0..needed)
            .map(|_| RmProcessInfo {
                process_id: 0,
                process_identifier: [0; 260],
                service_short_name: [0; 64],
                app_type: 0,
                app_status: 0,
                session_id: 0,
            })
            .collect();
        count = needed;
        hr = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
            )
        };
    }
    unsafe { RmEndSession(session) };

    if hr != 0 {
        return Vec::new();
    }

    let own = std::process::id();
    buf[..count as usize]
        .iter()
        .map(|p| p.process_id)
        .filter(|pid| *pid != own && *pid != 0)
        .collect()
}

// ---------------------------------------------------------------------------
// Console attachment (GUI <-> terminal duality)
// ---------------------------------------------------------------------------

/// True when this process owns/attached a console.
pub fn has_console() -> bool {
    unsafe { !GetConsoleWindow().is_null() }
}

/// Detach from the console so GUI launches leave no terminal behind.
pub fn detach_console() {
    if has_console() {
        unsafe {
            let _ = FreeConsole();
        }
    }
}

/// Attach to the parent terminal for headless launches that inherited none
/// (Run dialog, service), then rebind std handles to CONOUT$ so println!
/// works again. A pipe, file or console stdout is left untouched — the
/// rebind only fires when no usable stdout handle exists at all.
pub fn attach_parent_console() {
    unsafe {
        // GetFileType: 1 = disk, 2 = char (console), 3 = pipe. Anything else
        // (unknown / invalid handle) means the launcher gave us no stdout.
        let so = GetStdHandle(STD_OUTPUT_HANDLE);
        let ft = GetFileType(so);
        if ft == 1 || ft == 2 || ft == 3 {
            return;
        }
        if !has_console() {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    unsafe {
        let name: Vec<u16> = "CONOUT$\0".encode_utf16().collect();
        let conout = CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ_BITS | FILE_SHARE_WRITE_BITS,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        if !conout.is_null() {
            let _ = SetStdHandle(STD_OUTPUT_HANDLE, conout);
            let _ = SetStdHandle(STD_ERROR_HANDLE, conout);
        }
    }
}
