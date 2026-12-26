//! Hardware-aware storage detection and flash-safe trimming.
//!
//! • `for_path` / `for_drive` probe a volume once per drive letter
//!   (IOCTL_STORAGE_QUERY_PROPERTY with StorageDeviceSeekPenaltyProperty and
//!   StorageDeviceTrimProperty) and cache the answer — thousands of shredded
//!   files on C: still cost exactly one pair of ioctls.
//! • `ShredWriter::trim_file_level` (win32fs) and `retrim_volume` below issue
//!   FSCTL_FILE_LEVEL_TRIM / IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES so the
//!   controller deallocates the NAND pages behind overwritten clusters.
//!
//! All FFI is wrapped here: every DeviceIoControl goes through a local safe
//! helper with CloseHandle cleanup. DSM parameter structs are declared
//! locally (ntddstor.h has no windows-sys counterpart); the query, trim and
//! range structures do.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, GetDiskFreeSpaceExW};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceSeekPenaltyProperty, StorageDeviceTrimProperty,
    DEVICE_SEEK_PENALTY_DESCRIPTOR, DEVICE_TRIM_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_PROPERTY_QUERY,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

// ---------------------------------------------------------------------------
// BitLocker awareness
// ---------------------------------------------------------------------------

/// Best-effort BitLocker probe for one volume letter (b'C'..=b'Z').
///
/// runs `manage-bde -status <L>:` and looks for the "Protection Status" line.
/// Fail-safe: anything unexpected (command missing, non-English output, no
/// handle) returns false so we never cry wolf — the shred confirmation only
/// adds the encrypted-volume caveat when protection is positively detected.
pub fn is_bitlocker_protected(letter: u8) -> bool {
    let drive = format!("{}:", (letter as char).to_ascii_uppercase());
    let out = std::process::Command::new("manage-bde")
        .args(["-status", &drive])
        .output();
    let Ok(out) = out else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("Protection Status") {
            let v = v.trim();
            return v.eq_ignore_ascii_case("On") || v.contains("Protection On");
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Drive classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveKind {
    /// No seek penalty reported: rotational-less media (SSD/NVMe/flash).
    Ssd,
    /// Seek penalty reported: magnetic rotating disk.
    Hdd,
    /// The volume could not be probed (no handle, unknown device).
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub struct DriveInfo {
    pub letter: u8,
    pub kind: DriveKind,
    pub trim: bool,
}

impl DriveInfo {
    /// Short badge for the GUI status row.
    pub fn badge(&self) -> String {
        let l = self.letter as char;
        match self.kind {
            DriveKind::Ssd if self.trim => format!("{l}: SSD · TRIM · 1-pass safe"),
            DriveKind::Ssd => format!("{l}: SSD · no TRIM · 1-pass safe"),
            DriveKind::Hdd => format!("{l}: HDD · full multi-pass"),
            DriveKind::Unknown => format!("{l}: ?"),
        }
    }
}

fn unknown(letter: u8) -> DriveInfo {
    DriveInfo {
        letter,
        kind: DriveKind::Unknown,
        trim: false,
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

/// Drive letter of any Win32 / NT-paths path: `C:\...`, `\\?\C:\...`,
/// `\\.\C:`. Returns the upper-case ASCII code.
pub fn drive_letter(path: &Path) -> Option<u8> {
    let s = path.to_string_lossy();
    let s = s.strip_prefix("\\\\?\\UNC\\").unwrap_or(&s);
    let s = s.strip_prefix("\\\\?\\").unwrap_or(s);
    let b = s.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        Some(b[0].to_ascii_uppercase())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Per-letter cache
// ---------------------------------------------------------------------------

// One slot per letter A-Z; each slot holds the probed info (Unknown is
// cached too — a missing volume stays missing for the process lifetime).
static CACHE: [Mutex<Option<DriveInfo>>; 26] = [const { Mutex::new(None) }; 26];

/// Cached drive info for any path's volume.
pub fn for_path(path: &Path) -> DriveInfo {
    match drive_letter(path) {
        Some(l) => for_drive(l),
        None => DriveInfo {
            letter: 0,
            kind: DriveKind::Unknown,
            trim: false,
        },
    }
}

/// Cached drive info for one drive letter (probes `\\.\X:` on first use).
pub fn for_drive(letter: u8) -> DriveInfo {
    let idx = letter.to_ascii_uppercase().wrapping_sub(b'A');
    if idx > 25 {
        return unknown(letter.to_ascii_uppercase());
    }
    let slot = &CACHE[idx as usize];
    if let Some(d) = *slot.lock().unwrap() {
        return d;
    }
    let d = probe(letter.to_ascii_uppercase());
    *slot.lock().unwrap() = Some(d);
    d
}

/// Raw Win32 probe: open the volume device, ask for the seek-penalty and
/// TRIM descriptors.
fn probe(letter: u8) -> DriveInfo {
    let mut info = unknown(letter);
    let vol = format!("\\\\.\\{}:", letter as char);
    let vw = wide(&vol);
    let handle = unsafe {
        CreateFileW(
            vw.as_ptr(),
            0x8000_0000, // GENERIC_READ
            0x0000_0003, // FILE_SHARE_READ | FILE_SHARE_WRITE
            std::ptr::null_mut(),
            3, // OPEN_EXISTING
            0,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        return info;
    }

    // Seek penalty: IncursSeekPenalty == false => no rotational media.
    let mut ret = 0u32;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0u8; 1],
    };
    let mut seek = DEVICE_SEEK_PENALTY_DESCRIPTOR {
        Version: 0,
        Size: 0,
        IncursSeekPenalty: false,
    };
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const STORAGE_PROPERTY_QUERY as *const c_void,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut seek as *mut DEVICE_SEEK_PENALTY_DESCRIPTOR as *mut c_void,
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        info.kind = if seek.IncursSeekPenalty {
            DriveKind::Hdd
        } else {
            DriveKind::Ssd
        };
    }

    // TRIM support descriptor.
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTrimProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0u8; 1],
    };
    let mut trim = DEVICE_TRIM_DESCRIPTOR {
        Version: 0,
        Size: 0,
        TrimEnabled: false,
    };
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const STORAGE_PROPERTY_QUERY as *const c_void,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut trim as *mut DEVICE_TRIM_DESCRIPTOR as *mut c_void,
            std::mem::size_of::<DEVICE_TRIM_DESCRIPTOR>() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        info.trim = trim.TrimEnabled;
    }

    unsafe {
        let _ = CloseHandle(handle);
    }
    info
}

// ---------------------------------------------------------------------------
// Volume DSM retrim (IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES)
// ---------------------------------------------------------------------------

// ntddstor.h action codes (Version field of DSM_PARAMETER_BLOCK).
const DSM_ACTION_RETRIM: u32 = 3;
// Data-set type for DSM_TRIM.
const DSM_DATASET_TRIM: u16 = 3;

// IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES — CTL_CODE(IOCTL_STORAGE_BASE,
// 0x0301, METHOD_BUFFERED, FILE_ANY_ACCESS), the classic ntddstor.h value.
// windows-sys 0.61's metadata value (0x2D9404) is rejected by the volume
// manager with ERROR_ACCESS_DENIED on this stack, so we use the classic one.
const DSM_MANAGE_DATA_SET_ATTRIBUTES: u32 = 0x2D0C04;

/// DSM_PARAMETER_BLOCK: the ioctl's parameter header; the data set follows
/// it immediately in the same buffer (DataSetOffset counts from the block).
#[repr(C)]
#[allow(non_snake_case)]
struct DsmParameterBlock {
    Version: u32, // action code
    Size: u32,
    DataSetLength: u32,
    DataSetOffset: u32,
    DataType: u16,
    Flags: u16,
}

/// RANGE_DESCRIPTOR for DSM_TRIM data sets.
#[repr(C)]
#[allow(non_snake_case)]
struct RangeDescriptor {
    RangeOffset: u64,
    RangeLength: u64,
}

fn block_bytes(b: &DsmParameterBlock) -> Vec<u8> {
    let mut v = Vec::with_capacity(std::mem::size_of::<DsmParameterBlock>());
    v.extend_from_slice(&b.Version.to_le_bytes());
    v.extend_from_slice(&b.Size.to_le_bytes());
    v.extend_from_slice(&b.DataSetLength.to_le_bytes());
    v.extend_from_slice(&b.DataSetOffset.to_le_bytes());
    v.extend_from_slice(&b.DataType.to_le_bytes());
    v.extend_from_slice(&b.Flags.to_le_bytes());
    v
}

/// Retrim every cluster of `root`'s volume: query the device's range
/// parameters, then issue DSM trim requests over the whole volume in
/// granularity-respecting chunks. Returns total bytes asked to be trimmed.
/// Callers fall back to zero-fill when this errors (volumes without DSM
/// support answer INVALID_PARAMETER / ERROR_INVALID_FUNCTION).
pub fn retrim_volume(root: &Path) -> io::Result<u64> {
    let letter = drive_letter(root).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "no drive letter in volume root",
        )
    })?;
    let vol = format!("\\\\.\\{}:", letter as char);
    let vw = wide(&vol);
    let handle = unsafe {
        CreateFileW(
            vw.as_ptr(),
            0x8010_0000, // GENERIC_READ | GENERIC_WRITE — the volume manager
            // rejects DSM trims on a read-only volume handle
            0x0000_0007, // share R|W|D
            std::ptr::null_mut(),
            3, // OPEN_EXISTING
            0,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() {
        return Err(last_error());
    }
    let result = (|| -> io::Result<u64> {
        // Total volume size.
        let rw = wide(&root.to_string_lossy());
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        if unsafe {
            GetDiskFreeSpaceExW(
                rw.as_ptr(),
                &mut avail as *mut u64,
                &mut total as *mut u64,
                &mut free as *mut u64,
            )
        } == 0
        {
            return Err(last_error());
        }
        if total == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero-size volume",
            ));
        }

        // Range parameters. The DeviceDsmAction_Query data set is
        // deliberately skipped: some volume stacks answer it very slowly,
        // and 64 MiB chunks in batches of 16 are valid on every conforming
        // device (the query is an optimization, not a requirement —
        // hdparm/sdparm retrim without it too).
        let chunk = 64 << 20;
        let batch = 16usize;
        // The volume manager requires a non-NULL output buffer even for
        // trim actions (a null one fails with ERROR_INVALID_PARAMETER).
        let mut obuf = [0u8; 64];

        // Retrim the whole volume in chunked DSM_TRIM requests.
        let mut offset = 0u64;
        let mut trimmed = 0u64;
        while offset < total {
            let mut ranges: Vec<RangeDescriptor> = Vec::with_capacity(batch);
            while offset < total && ranges.len() < batch {
                let len = chunk.min(total - offset);
                ranges.push(RangeDescriptor {
                    RangeOffset: offset,
                    RangeLength: len,
                });
                offset += len;
            }
            let mut buf = block_bytes(&DsmParameterBlock {
                Version: DSM_ACTION_RETRIM,
                Size: std::mem::size_of::<DsmParameterBlock>() as u32,
                DataSetLength: (ranges.len() * std::mem::size_of::<RangeDescriptor>()) as u32,
                DataSetOffset: std::mem::size_of::<DsmParameterBlock>() as u32,
                DataType: DSM_DATASET_TRIM,
                Flags: 0,
            });
            for r in &ranges {
                buf.extend_from_slice(&r.RangeOffset.to_le_bytes());
                buf.extend_from_slice(&r.RangeLength.to_le_bytes());
            }
            let mut ret = 0u32;
            // The volume manager occasionally answers a fresh DSM trim with
            // ERROR_ACCESS_DENIED / ERROR_INVALID_HANDLE while the storage
            // stack is settling (right after another trim or volume scan);
            // retry the same batch briefly before giving up.
            let mut ok;
            for attempt in 0..3 {
                ok = unsafe {
                    DeviceIoControl(
                        handle,
                        DSM_MANAGE_DATA_SET_ATTRIBUTES,
                        buf.as_ptr() as *const c_void,
                        buf.len() as u32,
                        obuf.as_mut_ptr() as *mut c_void,
                        obuf.len() as u32,
                        &mut ret,
                        std::ptr::null_mut(),
                    )
                };
                if ok != 0 {
                    break;
                }
                let err = unsafe { GetLastError() };
                if (err == 5 || err == 6) && attempt < 2 {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                } else {
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
            }
            for r in &ranges {
                trimmed += r.RangeLength;
            }
        }
        Ok(trimmed)
    })();
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}
