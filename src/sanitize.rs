//! Drive Sanitize — whole-physical-drive erasure using the drive's own
//! firmware commands, independent of the file system or partition layout.
//!
//! What this module does:
//!   * Enumerates physical drives (`\\.\PhysicalDriveN`).
//!   * Classifies each drive as NVMe or not by reading the Identify-Controller
//!     data through the documented IOCTL_STORAGE_QUERY_PROPERTY path (raw NVMe
//!     admin passthrough is rejected by the in-box stornvme driver).
//!   * Reports NVMe sanitize capabilities from the Identify-Controller
//!     `SANICAP` field (byte 328): Crypto Erase / Block Erase / Overwrite.
//!   * Issues a guarded whole-media sanitize via
//!     IOCTL_STORAGE_REINITIALIZE_MEDIA, carrying a STORAGE_SANITIZE_METHOD of
//!     block erase or crypto erase. The caller is responsible for a heavy,
//!     explicit confirmation before calling [`sanitize`].
//!
//! Notes:
//!   * The Windows media-reinitialize interface exposes only Block Erase and
//!     Crypto Erase for NVMe; an Overwrite sanitize is therefore not offered.
//!   * ATA/SATA Secure Erase is not sent. The ATA security opcodes and the
//!     security-frozen state cannot be verified safely from here, and a wrong
//!     opcode against a live drive is unacceptable. Non-NVMe drives are
//!     reported with guidance instead of being erased.
//!
//! Detection is read-only and safe; only [`sanitize`] touches the drive
//! destructively. Every IOCTL value is computed with the standard `CTL_CODE`
//! macro so no hand-typed hex can drift.

use std::ffi::c_void;
use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::CreateFileW;
use windows_sys::Win32::System::IO::DeviceIoControl;

// ---------------------------------------------------------------------------
// IOCTL plumbing (all values computed, never hand-typed)
// ---------------------------------------------------------------------------

/// Standard CTL_CODE (devioctl.h).
const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

const FILE_DEVICE_MASS_STORAGE: u32 = 0x2d; // IOCTL_STORAGE_BASE
const METHOD_BUFFERED: u32 = 0;
const FILE_WRITE_ACCESS: u32 = 2;
const FILE_ANY_ACCESS: u32 = 0;

/// IOCTL_STORAGE_QUERY_PROPERTY — the documented property-query entry point
/// used for NVMe detection. CTL_CODE(IOCTL_STORAGE_BASE, 0x0500, BUFFERED, ANY).
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = ctl_code(
    FILE_DEVICE_MASS_STORAGE,
    0x0500,
    METHOD_BUFFERED,
    FILE_ANY_ACCESS,
);

/// IOCTL_STORAGE_REINITIALIZE_MEDIA — Windows-native whole-media erase entry
/// point (ntddstor.h / winioctl.h). Input buffer is an optional
/// STORAGE_REINITIALIZE_MEDIA (16 bytes: Version, Size, TimeoutInSeconds,
/// SanitizeOption bitfield); output buffer is none. The SanitizeOption field is
/// NVMe-only and carries STORAGE_SANITIZE_METHOD (Default/BlockErase/CryptoErase).
const IOCTL_STORAGE_REINITIALIZE_MEDIA: u32 = ctl_code(
    FILE_DEVICE_MASS_STORAGE,
    0x0590,
    METHOD_BUFFERED,
    FILE_WRITE_ACCESS,
);

/// STORAGE_REINITIALIZE_MEDIA is four ULONGs. "Sizeof() serves as the version"
/// is the convention used by the sibling SCM reinitialize structure, so both
/// Version and Size are the struct size.
const STORAGE_REINIT_MEDIA_SIZE: usize = 16;

// STORAGE_SANITIZE_METHOD (ntddstor.h). There is no Overwrite member, so the
// media-reinitialize interface cannot express an overwrite sanitize.
const STORAGE_SANITIZE_METHOD_BLOCK_ERASE: u32 = 1;
const STORAGE_SANITIZE_METHOD_CRYPTO_ERASE: u32 = 2;

// NVMe Identify-Controller constants.
const PROTOCOL_TYPE_NVME: u32 = 3; // STORAGE_PROTOCOL_TYPE_NVME
const NVME_CNS_CONTROLLER: u32 = 0x1; // Identify CNS 1 = controller
const IDENTIFY_CTRL_LEN: usize = 4096;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Identify-Controller query succeeded → NVMe.
    Nvme,
    /// The drive opened but is not NVMe (SATA/ATA). NVMe sanitize does not apply.
    NotNvme,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SanitizeCaps {
    pub crypto: bool,
    pub block: bool,
    pub overwrite: bool,
}

impl SanitizeCaps {
    /// Human-readable list of the operations the drive reports support.
    pub fn describe(&self) -> String {
        let mut v: Vec<&str> = Vec::new();
        if self.crypto {
            v.push("crypto-erase");
        }
        if self.block {
            v.push("block-erase");
        }
        if self.overwrite {
            v.push("overwrite");
        }
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join(", ")
        }
    }
}

#[derive(Debug, Clone)]
pub struct PhysicalDrive {
    pub number: u32,
    pub protocol: Protocol,
    pub model: String,
    pub caps: SanitizeCaps,
}

/// The sanitize operations this module can issue over the media-reinitialize
/// interface. Overwrite is intentionally absent: STORAGE_SANITIZE_METHOD has no
/// Overwrite member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanitizeAction {
    BlockErase,
    CryptoScramble,
}

impl SanitizeAction {
    /// The STORAGE_SANITIZE_METHOD value carried in SanitizeOption.SanitizeMethod.
    pub fn method(&self) -> u32 {
        match self {
            SanitizeAction::BlockErase => STORAGE_SANITIZE_METHOD_BLOCK_ERASE,
            SanitizeAction::CryptoScramble => STORAGE_SANITIZE_METHOD_CRYPTO_ERASE,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            SanitizeAction::BlockErase => "Block Erase",
            SanitizeAction::CryptoScramble => "Crypto Erase",
        }
    }
    pub fn parse(s: &str) -> Option<SanitizeAction> {
        match s.to_ascii_lowercase().as_str() {
            "block" | "block-erase" | "erase" => Some(SanitizeAction::BlockErase),
            "crypto" | "crypto-erase" | "crypto-scramble" | "scramble" => {
                Some(SanitizeAction::CryptoScramble)
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

/// CreateFileW wrapper that rejects both NULL and INVALID_HANDLE_VALUE —
/// CreateFileW returns INVALID_HANDLE_VALUE (-1), not NULL, on failure.
fn try_create_file(w: &[u16], access: u32) -> Option<HANDLE> {
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            0x3, // FILE_SHARE_READ | FILE_SHARE_WRITE
            std::ptr::null(),
            3,    // OPEN_EXISTING
            0x80, // FILE_ATTRIBUTE_NORMAL
            std::ptr::null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        None
    } else {
        Some(h)
    }
}

/// Open a physical drive. Tries read+write first (the sanitize IOCTL's
/// CTL_CODE access mask is FILE_WRITE_ACCESS); `allow_read_only` adds a
/// read-only fallback for detection. Returns None when the drive does not exist
/// or is inaccessible.
fn open_physical_drive(number: u32, allow_read_only: bool) -> Option<HANDLE> {
    let path = format!("\\\\.\\PhysicalDrive{}", number);
    let w = wide(&path);
    if let Some(h) = try_create_file(&w, 0xc000_0000) {
        // GENERIC_READ | GENERIC_WRITE
        return Some(h);
    }
    if allow_read_only {
        try_create_file(&w, 0x8000_0000) // GENERIC_READ
    } else {
        None
    }
}

/// METHOD_BUFFERED DeviceIoControl over the whole buffer (in == out).
fn io_control_code(handle: HANDLE, code: u32, buf: &mut [u8]) -> Result<(), io::Error> {
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            code,
            buf.as_ptr() as *const c_void,
            buf.len() as u32,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// NVMe Identify-Controller (detection — read-only, safe)
// ---------------------------------------------------------------------------

fn parse_model(data: &[u8]) -> String {
    // Model Number (MN) is bytes 24..63, ASCII, space padded.
    let raw = &data[24..64];
    let s: String = raw
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b))
        .map(|&b| b as char)
        .collect();
    s.trim().to_string()
}

fn parse_caps(data: &[u8]) -> SanitizeCaps {
    // SANICAP is the ULONG at byte 328.
    let v = get_u32(data, 328);
    SanitizeCaps {
        crypto: v & 0x01 != 0,
        block: (v >> 1) & 0x01 != 0,
        overwrite: (v >> 2) & 0x01 != 0,
    }
}

/// Identify-Controller via the documented, supported read path:
/// IOCTL_STORAGE_QUERY_PROPERTY with StorageDeviceProtocolSpecificProperty +
/// NVMeDataTypeIdentify. This is the reliable path on this machine — raw NVMe
/// admin passthrough (IOCTL_STORAGE_PROTOCOL_COMMAND) is rejected by the
/// in-box stornvme driver. Returns None when the drive is not NVMe or the
/// query fails.
fn nvme_identify(handle: HANDLE) -> Option<(String, SanitizeCaps)> {
    // STORAGE_PROPERTY_QUERY { PropertyId=50, QueryType=0 } at offset 0,
    // STORAGE_PROTOCOL_SPECIFIC_DATA (40 bytes) at offset 8, identify data at 48.
    let mut buf = vec![0u8; 48 + IDENTIFY_CTRL_LEN];
    put_u32(&mut buf, 0, 50); // StorageDeviceProtocolSpecificProperty
    put_u32(&mut buf, 4, 0); // PropertyStandardQuery
    put_u32(&mut buf, 8, PROTOCOL_TYPE_NVME); // ProtocolType = Nvme
    put_u32(&mut buf, 12, 1); // DataType = NVMeDataTypeIdentify
    put_u32(&mut buf, 16, NVME_CNS_CONTROLLER); // ProtocolDataRequestValue = CNS 1
    put_u32(&mut buf, 20, 0); // ProtocolDataRequestSubValue = NSID 0
    put_u32(&mut buf, 24, 40); // ProtocolDataOffset
    put_u32(&mut buf, 28, IDENTIFY_CTRL_LEN as u32); // ProtocolDataLength
    if io_control_code(handle, IOCTL_STORAGE_QUERY_PROPERTY, &mut buf).is_err() {
        return None;
    }
    let model = parse_model(&buf[48..48 + 64]);
    if model.is_empty() {
        return None; // not a real Identify-Controller result
    }
    Some((model, parse_caps(&buf[48..48 + IDENTIFY_CTRL_LEN])))
}

// ---------------------------------------------------------------------------
// Enumeration
// ---------------------------------------------------------------------------

/// Probe PhysicalDrive0..max-1 and describe every drive that opens.
pub fn enumerate(max: u32) -> Vec<PhysicalDrive> {
    let mut out = Vec::new();
    for n in 0..max {
        let handle = match open_physical_drive(n, true) {
            Some(h) => h,
            None => continue, // does not exist / inaccessible
        };
        let mut drv = PhysicalDrive {
            number: n,
            protocol: Protocol::NotNvme,
            model: String::new(),
            caps: SanitizeCaps::default(),
        };
        if let Some((model, caps)) = nvme_identify(handle) {
            drv.protocol = Protocol::Nvme;
            drv.model = model;
            drv.caps = caps;
        }
        unsafe {
            let _ = CloseHandle(handle);
        }
        out.push(drv);
    }
    out
}

/// Convenience: probe a reasonable range (0..32).
pub fn list() -> Vec<PhysicalDrive> {
    enumerate(32)
}

/// One-line summary for the CLI / GUI list.
pub fn format_drive(d: &PhysicalDrive) -> String {
    match d.protocol {
        Protocol::Nvme => {
            let model = if d.model.is_empty() {
                "(unknown model)".into()
            } else {
                d.model.clone()
            };
            format!(
                "Drive {}: NVMe · {} · sanitize: {}",
                d.number,
                model,
                d.caps.describe()
            )
        }
        Protocol::NotNvme => format!(
            "Drive {}: not NVMe (SATA/ATA){}",
            d.number,
            if d.model.is_empty() {
                String::new()
            } else {
                format!(" · {}", d.model)
            }
        ),
    }
}

// ---------------------------------------------------------------------------
// Sanitize (DESTRUCTIVE — caller must confirm first)
// ---------------------------------------------------------------------------

/// Result of a sanitize request. `Ok(msg)` means the request was accepted; the
/// drive performs the erase in the background (NVMe sanitize is asynchronous).
/// `Err(msg)` carries a human-readable failure reason.
pub fn sanitize(number: u32, action: SanitizeAction) -> Result<String, String> {
    let handle = match open_physical_drive(number, false) {
        Some(h) => h,
        None => {
            return Err(format!(
                "PhysicalDrive{} could not be opened (does not exist, or administrator access is required).",
                number
            ));
        }
    };

    // Confirm it is NVMe and that the requested action is actually supported,
    // so we never fire a method the drive will reject.
    let caps = match nvme_identify(handle) {
        Some((_, caps)) => caps,
        None => {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(format!(
                "PhysicalDrive{} is not an NVMe drive — NVMe Sanitize does not apply. For a SATA drive use the vendor's ATA Secure Erase tooling instead.",
                number
            ));
        }
    };
    let supported = match action {
        SanitizeAction::CryptoScramble => caps.crypto,
        SanitizeAction::BlockErase => caps.block,
    };
    if !supported {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err(format!(
            "This drive does not support {} sanitize (capabilities: {}).",
            action.name(),
            caps.describe()
        ));
    }

    // STORAGE_REINITIALIZE_MEDIA input: Version and Size are both the struct
    // size (16), TimeoutInSeconds is 0 (driver default), and SanitizeOption
    // carries the method in its low 4 bits. Unrestricted-sanitize-exit stays at
    // its default (allowed); reserved bits are zero.
    let mut buf = [0u8; STORAGE_REINIT_MEDIA_SIZE];
    put_u32(&mut buf, 0, STORAGE_REINIT_MEDIA_SIZE as u32); // Version
    put_u32(&mut buf, 4, STORAGE_REINIT_MEDIA_SIZE as u32); // Size
    put_u32(&mut buf, 8, 0); // TimeoutInSeconds
    put_u32(&mut buf, 12, action.method()); // SanitizeOption.SanitizeMethod

    let result = io_control_code(handle, IOCTL_STORAGE_REINITIALIZE_MEDIA, &mut buf);
    unsafe {
        let _ = CloseHandle(handle);
    }

    match result {
        Ok(()) => Ok(format!(
            "{} sanitize accepted on PhysicalDrive{}. The drive performs the erase in the background; data on the whole drive is being irreversibly destroyed.",
            action.name(),
            number
        )),
        Err(e) => {
            if e.raw_os_error() == Some(50) {
                // ERROR_NOT_SUPPORTED — the storage stack refuses media
                // reinitialize for this drive. Common causes: the drive's
                // controller does not implement the Windows sanitize interface,
                // or the target is the system/boot drive. Say so plainly
                // instead of reporting a generic rejection.
                Err(format!(
                    "PhysicalDrive{} rejected the sanitize request: this drive or controller does not expose the Windows sanitize interface (media reinitialize). This commonly happens when the target is the system/boot drive, or when the drive's controller does not implement it. ShredWin cannot firmware-erase this drive through Windows; for a full wipe of it, use file-level shred with free-space wipe instead.",
                    number
                ))
            } else {
                Err(format!(
                    "The sanitize request was rejected by the storage stack: {}",
                    e
                ))
            }
        }
    }
}
