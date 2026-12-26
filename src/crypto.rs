//! Single-file encryption ("crypto-erase") via Windows CNG.
//!
//! The idea: instead of fighting flash wear-levelling to overwrite every copy
//! of a plaintext file, encrypt the file at rest and then make the KEY gone.
//! Residual bytes anywhere on the media are ciphertext, which is harmless once
//! the passphrase is discarded — a plain delete of the container is then
//! sufficient, and even incomplete deletes leave nothing recoverable.
//!
//! Construction (all primitives from bcrypt.h, no third-party crypto):
//!
//!   • Key derivation: PBKDF2-HMAC-SHA256 (BCryptDeriveKeyPBKDF2), 200k
//!     iterations, 32-byte random salt stored in the container. The passphrase
//!     is the only secret; it is never written to disk.
//!   • Cipher: AES-256-CBC with a fresh random 16-byte IV per file. Padding is
//!     PKCS#7 applied manually (CNG's own padding path is not used).
//!   • Authentication: HMAC-SHA256 over header‖ciphertext, computed with the
//!     second half of the derived material (encrypt-then-MAC). Decryption
//!     verifies the MAC before touching the ciphertext, so a wrong passphrase
//!     or a tampered file fails cleanly instead of yielding garbage.
//!
//! Derived material is 64 bytes: [0..32] = AES key, [32..64] = HMAC key.
//! All key material and plaintext buffers are scrubbed before returning.
//!
//! Container layout (.swenc):
//!
//!   offset  size  field
//!   0       8     magic  b"SWENC001"
//!   8       1     format version (1)
//!   9       32    PBKDF2 salt
//!   41      16    CBC IV
//!   57      N     ciphertext (PKCS#7-padded plaintext)
//!   N+57    32    HMAC-SHA256 tag over bytes 0..N+57

use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDecrypt, BCryptDeriveKeyPBKDF2,
    BCryptDestroyHash, BCryptDestroyKey, BCryptEncrypt, BCryptFinishHash,
    BCryptGenerateSymmetricKey, BCryptHashData, BCryptOpenAlgorithmProvider, BCryptSetProperty,
};

use crate::win32fs;

pub const EXT: &str = "swenc";
const MAGIC: &[u8; 8] = b"SWENC001";
const FORMAT_VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const IV_LEN: usize = 16;
const TAG_LEN: usize = 32;
const KEY_LEN: usize = 32; // AES-256
const DERIVED_LEN: usize = 2 * KEY_LEN; // AES key ‖ HMAC key
const PBKDF2_ITERATIONS: u64 = 200_000;
const BLOCK_LEN: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + 1 + SALT_LEN + IV_LEN;

// Bundle (.swarc): one encrypted archive holding many files/folders. Same
// AES-256-CBC + HMAC envelope as .swenc, but a distinct magic so the two
// container kinds are never confused. The inner "store" payload (no
// compression) carries a manifest of UTF-16 relative paths + file bytes.
pub const ARC_EXT: &str = "swarc";
const ARC_MAGIC: &[u8; 8] = b"SWARC001";
const PAK_MAGIC: &[u8; 8] = b"SWPAK001"; // inner packed-archive magic
const PAK_VERSION: u8 = 1;

// ---------------------------------------------------------------------------
// CNG plumbing
// ---------------------------------------------------------------------------

/// NTSTATUS is 0 for success; anything else is an error code in the high half
/// of a u32. io::Error wants a Win32 code, so NTSTATUS is reported as a custom
/// message with the hex status — that is what a user can act on.
fn nt(status: i32, what: &str) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{what} failed (NTSTATUS 0x{:08X})",
            status as u32
        )))
    }
}

/// NUL-terminated UTF-16 for CNG's wide-string parameters.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Volatile zeroize so the optimizer cannot keep a copy of key material.
fn scrub(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b as *mut u8, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// PBKDF2-HMAC-SHA256 → `out` (DERIVED_LEN bytes).
fn derive_key(passphrase: &[u8], salt: &[u8], out: &mut [u8]) -> io::Result<()> {
    let alg = wide("SHA256");
    unsafe {
        let mut hprf: *mut c_void = std::ptr::null_mut();
        // HMAC flag turns the SHA-256 provider into an HMAC PRF, which is
        // exactly what PBKDF2 needs.
        nt(
            BCryptOpenAlgorithmProvider(
                &mut hprf,
                alg.as_ptr(),
                std::ptr::null(),
                0x0000_0008, // BCRYPT_ALG_HANDLE_HMAC_FLAG
            ),
            "open SHA-256 HMAC provider",
        )?;
        let st = BCryptDeriveKeyPBKDF2(
            hprf,
            passphrase.as_ptr(),
            passphrase.len() as u32,
            salt.as_ptr(),
            salt.len() as u32,
            PBKDF2_ITERATIONS,
            out.as_mut_ptr(),
            out.len() as u32,
            0,
        );
        BCryptCloseAlgorithmProvider(hprf, 0);
        nt(st, "PBKDF2 key derivation")
    }
}

/// AES-256-CBC. `data` must be a multiple of the 16-byte block size.
fn aes_cbc(key: &[u8], iv: &[u8], data: &[u8], encrypt: bool) -> io::Result<Vec<u8>> {
    let alg = wide("AES");
    let mode = wide("ChainingModeCBC");
    unsafe {
        let mut halg: *mut c_void = std::ptr::null_mut();
        nt(
            BCryptOpenAlgorithmProvider(&mut halg, alg.as_ptr(), std::ptr::null(), 0),
            "open AES provider",
        )?;
        nt(
            BCryptSetProperty(
                halg,
                wide("ChainingMode").as_ptr(),
                mode.as_ptr() as *mut u8,
                (mode.len() * 2) as u32,
                0,
            ),
            "set CBC chaining mode",
        )?;

        let mut hkey: *mut c_void = std::ptr::null_mut();
        nt(
            BCryptGenerateSymmetricKey(
                halg,
                &mut hkey,
                std::ptr::null_mut(),
                0,
                key.as_ptr() as *mut u8,
                key.len() as u32,
                0,
            ),
            "generate AES key",
        )?;

        let mut out = vec![0u8; data.len()];
        let mut out_len = 0u32;
        // CNG annotates pbIV as in-out (it may write the buffer back), so the
        // call gets a private copy — the caller's IV must stay pristine.
        let mut iv_buf: Vec<u8> = iv.to_vec();
        let fn_ptr = if encrypt {
            BCryptEncrypt
        } else {
            BCryptDecrypt
        };
        let st = fn_ptr(
            hkey,
            data.as_ptr() as *mut u8,
            data.len() as u32,
            std::ptr::null_mut(), // no padding info: PKCS#7 applied manually
            iv_buf.as_mut_ptr(),
            iv_buf.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut out_len,
            0,
        );
        BCryptDestroyKey(hkey);
        BCryptCloseAlgorithmProvider(halg, 0);
        nt(
            st,
            if encrypt {
                "AES-CBC encrypt"
            } else {
                "AES-CBC decrypt"
            },
        )?;
        out.truncate(out_len as usize);
        Ok(out)
    }
}

/// HMAC-SHA256 via CNG's hash path (HMAC-flagged provider + keyed hash object).
fn hmac_sha256(key: &[u8], data: &[u8]) -> io::Result<[u8; TAG_LEN]> {
    let alg = wide("SHA256");
    unsafe {
        let mut halg: *mut c_void = std::ptr::null_mut();
        nt(
            BCryptOpenAlgorithmProvider(
                &mut halg,
                alg.as_ptr(),
                std::ptr::null(),
                0x0000_0008, // BCRYPT_ALG_HANDLE_HMAC_FLAG
            ),
            "open HMAC provider",
        )?;
        let mut hhash: *mut c_void = std::ptr::null_mut();
        // Keyed hash object = HMAC. (BCryptGenerateSymmetricKey on an
        // HMAC provider is rejected with STATUS_NOT_SUPPORTED on current
        // Windows; the hash-object path is the supported one — verified
        // against the standard HMAC-SHA256 test vector in tests.)
        nt(
            BCryptCreateHash(
                halg,
                &mut hhash,
                std::ptr::null_mut(),
                0,
                key.as_ptr() as *mut u8,
                key.len() as u32,
                0,
            ),
            "create HMAC hash",
        )?;
        nt(
            BCryptHashData(hhash, data.as_ptr() as *mut u8, data.len() as u32, 0),
            "HMAC feed",
        )?;
        let mut tag = [0u8; TAG_LEN];
        let st = BCryptFinishHash(hhash, tag.as_mut_ptr(), tag.len() as u32, 0);
        BCryptDestroyHash(hhash);
        BCryptCloseAlgorithmProvider(halg, 0);
        nt(st, "HMAC finalize")?;
        Ok(tag)
    }
}

// ---------------------------------------------------------------------------
// PKCS#7 (manual — CNG padding path deliberately avoided)
// ---------------------------------------------------------------------------

fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
    let pad = BLOCK_LEN - (data.len() % BLOCK_LEN); // always 1..=16
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(out.len() + pad, pad as u8);
    out
}

fn pkcs7_unpad(data: &[u8]) -> io::Result<&[u8]> {
    if data.is_empty() || !data.len().is_multiple_of(BLOCK_LEN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "container is corrupt (bad ciphertext length)",
        ));
    }
    let pad = *data.last().unwrap() as usize;
    if pad == 0 || pad > BLOCK_LEN || pad > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "container is corrupt (bad padding)",
        ));
    }
    if !data[data.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "container is corrupt (bad padding)",
        ));
    }
    Ok(&data[..data.len() - pad])
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Encrypt `input` into `<input>.swenc`. The original file is left untouched;
/// shred it separately once the container is verified.
pub fn encrypt_file(input: &Path, passphrase: &str) -> io::Result<PathBuf> {
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrase must not be empty",
        ));
    }
    if !input.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("not a file: {}", input.display()),
        ));
    }

    let mut plaintext = std::fs::read(input)?;
    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; IV_LEN];
    win32fs::random_bytes(&mut salt);
    win32fs::random_bytes(&mut iv);

    let mut derived = [0u8; DERIVED_LEN];
    derive_key(passphrase.as_bytes(), &salt, &mut derived)?;

    let mut padded = pkcs7_pad(&plaintext);
    scrub(&mut plaintext);
    let ciphertext = aes_cbc(&derived[..KEY_LEN], &iv, &padded, true)?;
    scrub(&mut padded);

    let mut container = Vec::with_capacity(HEADER_LEN + ciphertext.len() + TAG_LEN);
    container.extend_from_slice(MAGIC);
    container.push(FORMAT_VERSION);
    container.extend_from_slice(&salt);
    container.extend_from_slice(&iv);
    container.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(&derived[KEY_LEN..], &container)?;
    container.extend_from_slice(&tag);
    scrub(&mut derived);

    let out = container_path(input);
    std::fs::write(&out, &container)?;
    scrub(&mut container);
    Ok(out)
}

/// Decrypt a `.swenc` container. Output defaults to the container name with
/// the extension removed; `output` overrides it. The container is left in place.
pub fn decrypt_file(input: &Path, passphrase: &str, output: Option<&Path>) -> io::Result<PathBuf> {
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrase must not be empty",
        ));
    }
    let data = std::fs::read(input)?;
    if data.len() < HEADER_LEN + TAG_LEN || &data[..MAGIC.len()] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a ShredWin encrypted file (.swenc)",
        ));
    }
    if data[MAGIC.len()] != FORMAT_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported container version {}", data[MAGIC.len()]),
        ));
    }

    let salt = &data[MAGIC.len() + 1..MAGIC.len() + 1 + SALT_LEN];
    let iv = &data[MAGIC.len() + 1 + SALT_LEN..HEADER_LEN];
    let body_end = data.len() - TAG_LEN;
    let ciphertext = &data[HEADER_LEN..body_end];
    let tag = &data[body_end..];

    let mut derived = [0u8; DERIVED_LEN];
    derive_key(passphrase.as_bytes(), salt, &mut derived)?;

    let expected = hmac_sha256(&derived[KEY_LEN..], &data[..body_end])?;
    if !constant_time_eq(&expected, tag) {
        scrub(&mut derived);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "authentication failed — wrong passphrase or corrupted file",
        ));
    }

    let mut padded = aes_cbc(&derived[..KEY_LEN], iv, ciphertext, false)?;
    scrub(&mut derived);
    let plaintext = pkcs7_unpad(&padded)?;

    let out = output
        .map(PathBuf::from)
        .unwrap_or_else(|| plain_path(input));
    std::fs::write(&out, plaintext)?;
    scrub(&mut padded);
    Ok(out)
}

/// Crypto-erase a `.swenc` container: overwrite it with random data (one pass
/// is enough — the bytes are ciphertext) and delete it. After this, and once
/// the passphrase is forgotten, nothing recoverable remains anywhere.
pub fn crypto_erase(path: &Path) -> io::Result<()> {
    let len = std::fs::metadata(path)?.len();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        // One 1 MiB buffer filled by a single BCryptGenRandom call, then
        // reused for every chunk — one syscall per MiB, not per 64 KiB.
        // (Repeating the same random block within the erase pass is fine:
        // the goal is that ciphertext is unrecoverable, not entropy novelty.)
        const CHUNK: usize = 1 << 20;
        let mut chunk = vec![0u8; CHUNK.min(len as usize).max(1)];
        win32fs::random_bytes(&mut chunk);
        let mut written = 0u64;
        while written < len {
            let n = ((len - written) as usize).min(chunk.len());
            f.write_all(&chunk[..n])?;
            written += n as u64;
        }
        f.flush()?;
    }
    std::fs::remove_file(path)?;
    Ok(())
}

/// True if the file carries the `.swenc` magic (cheap content check for the GUI).
pub fn is_container(path: &Path) -> bool {
    std::fs::File::open(path)
        .and_then(|mut f| {
            use std::io::Read;
            let mut head = [0u8; 8];
            f.read_exact(&mut head)?;
            Ok(&head == MAGIC)
        })
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Naming helpers
// ---------------------------------------------------------------------------

pub fn container_path(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_os_string();
    s.push(".");
    s.push(EXT);
    PathBuf::from(s)
}

/// Where decrypt_file writes by default: strip `.swenc`, else append `.dec`.
/// Used by callers (CLI/GUI) to warn about overwriting an existing file.
pub fn plain_path(container: &Path) -> PathBuf {
    if container.extension().is_some_and(|e| e == EXT) {
        container.with_extension("")
    } else {
        let mut s = container.as_os_str().to_os_string();
        s.push(".dec");
        PathBuf::from(s)
    }
}

// ---------------------------------------------------------------------------
// Bundles (.swarc) — many files/folders packed into one encrypted archive
// ---------------------------------------------------------------------------
//
// A bundle packs the given targets into a single store payload (no
// compression): a manifest of UTF-16 relative paths followed by each file's
// bytes. The payload is then sealed with the same AES-256-CBC + HMAC envelope
// as .swenc under a distinct magic (SWARC001). Extraction validates every
// stored path and refuses traversal (".."), absolute paths and drive letters,
// so a crafted bundle cannot write outside the chosen destination. The whole
// bundle is held in memory, so it must fit in RAM.

/// Where a bundle is written by default: `<first target's parent>/<stem>.swarc`.
pub fn bundle_output_path(first: &Path) -> PathBuf {
    let stem = first
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle".to_string());
    let parent = first
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    parent.join(format!("{stem}.{ARC_EXT}"))
}

/// True if `path` carries the `.swarc` magic (cheap content check for the GUI).
pub fn is_bundle(path: &Path) -> bool {
    use std::io::Read;
    std::fs::File::open(path)
        .and_then(|mut f| {
            let mut head = [0u8; 8];
            f.read_exact(&mut head)?;
            Ok(head == *ARC_MAGIC)
        })
        .unwrap_or(false)
}

/// Pack `targets` (files and/or folders) into one store blob, then seal it into
/// `output`. Folder structure is preserved: bundling `photos` yields entries
/// `photos/...`. Refuses to overwrite an existing `output`.
pub fn bundle_encrypt(targets: &[PathBuf], output: &Path, passphrase: &str) -> io::Result<()> {
    if targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no targets to bundle",
        ));
    }
    if output.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("output already exists: {}", output.display()),
        ));
    }
    let mut plan: Vec<(String, PathBuf)> = Vec::new(); // (rel path, source file)
    for t in targets {
        add_to_plan(t, &mut plan)?;
    }
    if plan.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the targets contain no files",
        ));
    }
    let blob = pack_archive(&plan)?;
    let mut container = seal_container(&blob, passphrase, ARC_MAGIC)?;
    std::fs::write(output, &container)?;
    scrub(&mut container);
    Ok(())
}

/// Decrypt a `.swarc` bundle into `dest`, recreating the stored folder
/// structure. Existing same-named files are overwritten. Returns the number of
/// files extracted.
pub fn bundle_decrypt(container: &Path, passphrase: &str, dest: &Path) -> io::Result<usize> {
    let data = std::fs::read(container)?;
    let blob = open_container(&data, passphrase, ARC_MAGIC)?;

    if blob.len() < 8 + 1 + 4 || &blob[..8] != PAK_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bundle payload is not a ShredWin archive",
        ));
    }
    let mut pos = 8;
    if blob[pos] != PAK_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported bundle version",
        ));
    }
    pos += 1;
    let count = read_u32(&blob, &mut pos)? as usize;

    std::fs::create_dir_all(dest)?;
    let mut extracted = 0usize;
    for _ in 0..count {
        let rel = read_u16_path(&blob, &mut pos)?;
        let size = read_u64(&blob, &mut pos)? as usize;
        if pos + size > blob.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated bundle payload",
            ));
        }
        let out = safe_dest(dest, &rel)?;
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out, &blob[pos..pos + size])?;
        pos += size;
        extracted += 1;
    }
    Ok(extracted)
}

/// Walk one target and append (rel path, source) entries to `plan`. Files are
/// added by name; folders are walked recursively with the folder name as the
/// first path component. Symlinks and reparse points are skipped.
fn add_to_plan(target: &Path, plan: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    let ft = std::fs::symlink_metadata(target)?.file_type();
    if ft.is_file() {
        if let Some(name) = target.file_name() {
            plan.push((name.to_string_lossy().into_owned(), target.to_path_buf()));
        }
        return Ok(());
    }
    if ft.is_dir() {
        let dir_name = target
            .file_name()
            .ok_or_else(|| io::Error::other("cannot bundle a path with no name"))?
            .to_string_lossy()
            .into_owned();
        walk_for_plan(target, &dir_name, plan)?;
        return Ok(());
    }
    Ok(()) // symlinks / reparse points / other types are skipped
}

fn walk_for_plan(dir: &Path, prefix: &str, plan: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = std::fs::symlink_metadata(&path)?.file_type();
        if ft.is_dir() {
            // symlink_metadata reports the link itself, so a symlinked dir is
            // is_symlink, not is_dir, and is skipped here naturally.
            let sub = format!("{}/{}", prefix, entry.file_name().to_string_lossy());
            walk_for_plan(&path, &sub, plan)?;
        } else if ft.is_file() {
            let rel = format!("{}/{}", prefix, entry.file_name().to_string_lossy());
            plan.push((rel, path));
        }
    }
    Ok(())
}

/// Serialize `plan` into the store blob: magic, version, entry count, then per
/// entry a UTF-16 path length + path and the file bytes. Store-only (no
/// compression), so the blob is roughly the sum of the file sizes.
fn pack_archive(plan: &[(String, PathBuf)]) -> io::Result<Vec<u8>> {
    let mut blob = Vec::new();
    blob.extend_from_slice(PAK_MAGIC);
    blob.push(PAK_VERSION);
    blob.extend_from_slice(&(plan.len() as u32).to_le_bytes());
    for (rel, src) in plan {
        let utf16: Vec<u16> = rel.encode_utf16().collect();
        blob.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
        for u in &utf16 {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        let data = std::fs::read(src)?;
        blob.extend_from_slice(&(data.len() as u64).to_le_bytes());
        blob.extend_from_slice(&data);
    }
    Ok(blob)
}

/// Resolve a stored entry path under `dest`, rejecting anything that could
/// escape the destination (zip-slip): "..", absolute paths, drive letters and
/// embedded colons/NULs. Returns the full output path.
fn safe_dest(dest: &Path, rel: &str) -> io::Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid entry path",
        ));
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "absolute entry path rejected",
        ));
    }
    let b = rel.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "drive-letter entry path rejected",
        ));
    }
    let mut out = dest.to_path_buf();
    let mut any = false;
    for comp in rel.split(['/', '\\']) {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "path traversal ('..') rejected",
            ));
        }
        if comp.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "illegal character in entry path",
            ));
        }
        out.push(comp);
        any = true;
    }
    if !any {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty entry path",
        ));
    }
    Ok(out)
}

fn read_u32(buf: &[u8], pos: &mut usize) -> io::Result<u32> {
    if *pos + 4 > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated bundle header",
        ));
    }
    let v = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

fn read_u64(buf: &[u8], pos: &mut usize) -> io::Result<u64> {
    if *pos + 8 > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated bundle header",
        ));
    }
    let mut a = [0u8; 8];
    a.copy_from_slice(&buf[*pos..*pos + 8]);
    *pos += 8;
    Ok(u64::from_le_bytes(a))
}

fn read_u16_path(buf: &[u8], pos: &mut usize) -> io::Result<String> {
    let units = read_u32(buf, pos)? as usize;
    if *pos + units * 2 > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated entry path",
        ));
    }
    let mut chars = vec![0u16; units];
    for c in chars.iter_mut() {
        *c = u16::from_le_bytes([buf[*pos], buf[*pos + 1]]);
        *pos += 2;
    }
    String::from_utf16(&chars)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid entry path"))
}

/// Seal `plaintext` into a container carrying `magic`, using the same envelope
/// as .swenc (PBKDF2 salt + random IV + AES-256-CBC + encrypt-then-MAC).
fn seal_container(plaintext: &[u8], passphrase: &str, magic: &[u8; 8]) -> io::Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrase must not be empty",
        ));
    }
    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; IV_LEN];
    win32fs::random_bytes(&mut salt);
    win32fs::random_bytes(&mut iv);

    let mut derived = [0u8; DERIVED_LEN];
    derive_key(passphrase.as_bytes(), &salt, &mut derived)?;

    let mut padded = pkcs7_pad(plaintext);
    let ciphertext = aes_cbc(&derived[..KEY_LEN], &iv, &padded, true)?;
    scrub(&mut padded);

    let mut container = Vec::with_capacity(HEADER_LEN + ciphertext.len() + TAG_LEN);
    container.extend_from_slice(magic);
    container.push(FORMAT_VERSION);
    container.extend_from_slice(&salt);
    container.extend_from_slice(&iv);
    container.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(&derived[KEY_LEN..], &container)?;
    container.extend_from_slice(&tag);
    scrub(&mut derived);
    Ok(container)
}

/// Open a container sealed by `seal_container`: verify magic + version + HMAC,
/// then decrypt. Returns the plaintext payload. A wrong passphrase or tampered
/// data fails cleanly at the MAC check.
fn open_container(data: &[u8], passphrase: &str, magic: &[u8; 8]) -> io::Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrase must not be empty",
        ));
    }
    if data.len() < HEADER_LEN + TAG_LEN || &data[..magic.len()] != magic {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a ShredWin bundle (.swarc)",
        ));
    }
    if data[magic.len()] != FORMAT_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported container version {}", data[magic.len()]),
        ));
    }

    let salt = &data[magic.len() + 1..magic.len() + 1 + SALT_LEN];
    let iv = &data[magic.len() + 1 + SALT_LEN..HEADER_LEN];
    let body_end = data.len() - TAG_LEN;
    let ciphertext = &data[HEADER_LEN..body_end];
    let tag = &data[body_end..];

    let mut derived = [0u8; DERIVED_LEN];
    derive_key(passphrase.as_bytes(), salt, &mut derived)?;

    let expected = hmac_sha256(&derived[KEY_LEN..], &data[..body_end])?;
    if !constant_time_eq(&expected, tag) {
        scrub(&mut derived);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "authentication failed — wrong passphrase or corrupted file",
        ));
    }

    let mut padded = aes_cbc(&derived[..KEY_LEN], iv, ciphertext, false)?;
    let plaintext = pkcs7_unpad(&padded)?.to_vec();
    scrub(&mut padded);
    scrub(&mut derived);
    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Fresh unique directory under the system temp folder.
    fn scratch_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("shredwin-crypto-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_temp(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }

    const PW: &str = "correct horse battery staple";

    #[test]
    fn hmac_matches_standard_vector() {
        // HMAC-SHA256("key", "The quick brown fox jumps over the lazy dog")
        let tag = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog").unwrap();
        let expected: [u8; 32] = [
            0xf7, 0xbc, 0x83, 0xf4, 0x30, 0x53, 0x84, 0x24, 0xb1, 0x32, 0x98, 0xe6, 0xaa, 0x6f,
            0xb1, 0x43, 0xef, 0x4d, 0x59, 0xa1, 0x49, 0x46, 0x17, 0x59, 0x97, 0x47, 0x9d, 0xbc,
            0x2d, 0x1a, 0x3c, 0xd8,
        ];
        assert_eq!(
            tag, expected,
            "HMAC-SHA256 must match the standard test vector"
        );
    }

    #[test]
    fn round_trip_various_sizes() {
        for (tag, size) in [
            ("empty", 0usize),
            ("one", 1),
            ("block", 16),
            ("odd", 17),
            ("large", 100_000),
        ] {
            let dir = scratch_dir(tag);
            let data: Vec<u8> = (0..size).map(|i| i.wrapping_mul(31) as u8).collect();
            let src = write_temp(&dir, "plain.bin", &data);

            let container = encrypt_file(&src, PW).unwrap();
            assert!(container.exists());
            assert!(is_container(&container));
            // Original must be untouched.
            assert_eq!(std::fs::read(&src).unwrap(), data);

            let out = dir.join("recovered.bin");
            let dec = decrypt_file(&container, PW, Some(&out)).unwrap();
            assert_eq!(
                std::fs::read(&dec).unwrap(),
                data,
                "round-trip mismatch for {tag}"
            );

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn default_output_name_strips_extension() {
        let dir = scratch_dir("naming");
        let src = write_temp(&dir, "report.txt", b"hello");
        let container = encrypt_file(&src, PW).unwrap();
        assert_eq!(container, dir.join("report.txt.swenc"));

        let dec = decrypt_file(&container, PW, None).unwrap();
        assert_eq!(dec, dir.join("report.txt"));
        assert_eq!(std::fs::read(&dec).unwrap(), b"hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_passphrase_fails_authentication() {
        let dir = scratch_dir("wrongpw");
        let src = write_temp(&dir, "a.bin", b"secret payload");
        let container = encrypt_file(&src, PW).unwrap();

        let err = decrypt_file(&container, "wrong passphrase", None).unwrap_err();
        assert!(
            err.to_string().contains("authentication failed"),
            "got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let dir = scratch_dir("tamper");
        let src = write_temp(&dir, "a.bin", b"secret payload");
        let container = encrypt_file(&src, PW).unwrap();

        let mut bytes = std::fs::read(&container).unwrap();
        let mid = HEADER_LEN + 2; // inside the ciphertext
        bytes[mid] ^= 0x01;
        let bad = dir.join("tampered.swenc");
        std::fs::write(&bad, &bytes).unwrap();

        let err = decrypt_file(&bad, PW, None).unwrap_err();
        assert!(
            err.to_string().contains("authentication failed"),
            "got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_header_fails_authentication() {
        let dir = scratch_dir("headtamper");
        let src = write_temp(&dir, "a.bin", b"secret payload");
        let container = encrypt_file(&src, PW).unwrap();

        let mut bytes = std::fs::read(&container).unwrap();
        bytes[10] ^= 0x80; // inside the salt
        let bad = dir.join("badheader.swenc");
        std::fs::write(&bad, &bytes).unwrap();

        let err = decrypt_file(&bad, PW, None).unwrap_err();
        assert!(
            err.to_string().contains("authentication failed"),
            "got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn garbage_and_truncated_rejected() {
        let dir = scratch_dir("garbage");
        let junk = write_temp(&dir, "junk.swenc", b"this is not a container at all");
        assert!(decrypt_file(&junk, PW, None).is_err());

        let src = write_temp(&dir, "a.bin", b"data");
        let container = encrypt_file(&src, PW).unwrap();
        let short = std::fs::read(&container).unwrap();
        let trunc = write_temp(&dir, "trunc.swenc", &short[..short.len() / 2]);
        assert!(decrypt_file(&trunc, PW, None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_passphrase_rejected() {
        let dir = scratch_dir("emptypw");
        let src = write_temp(&dir, "a.bin", b"data");
        assert!(encrypt_file(&src, "").is_err());
        let container = encrypt_file(&src, PW).unwrap();
        assert!(decrypt_file(&container, "", None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crypto_erase_removes_file() {
        let dir = scratch_dir("erase");
        let src = write_temp(&dir, "a.bin", vec![7u8; 5000].as_slice());
        let container = encrypt_file(&src, PW).unwrap();

        crypto_erase(&container).unwrap();
        assert!(
            !container.exists(),
            "container must be gone after crypto-erase"
        );
        // The plaintext original is deliberately untouched by crypto_erase.
        assert!(src.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_round_trip_preserves_structure() {
        let dir = scratch_dir("bundle");
        let folder = dir.join("myfolder");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("a.txt"), b"alpha").unwrap();
        std::fs::write(folder.join("sub").join("b.txt"), b"beta").unwrap();
        let loose = write_temp(&dir, "loose.txt", b"gamma");

        let output = bundle_output_path(&folder);
        assert_eq!(output, dir.join("myfolder.swarc"));
        bundle_encrypt(&[folder.clone(), loose.clone()], &output, PW).unwrap();
        assert!(output.exists());
        assert!(is_bundle(&output));
        assert!(!is_container(&output));

        let dest = dir.join("restored");
        let n = bundle_decrypt(&output, PW, &dest).unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            std::fs::read(dest.join("myfolder").join("a.txt")).unwrap(),
            b"alpha"
        );
        assert_eq!(
            std::fs::read(dest.join("myfolder").join("sub").join("b.txt")).unwrap(),
            b"beta"
        );
        assert_eq!(std::fs::read(dest.join("loose.txt")).unwrap(), b"gamma");
        // Originals must be untouched by bundling.
        assert!(folder.join("a.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_wrong_passphrase_rejected() {
        let dir = scratch_dir("bundlepw");
        let src = write_temp(&dir, "a.txt", b"payload");
        let output = bundle_output_path(&src);
        bundle_encrypt(&[src], &output, PW).unwrap();

        let dest = dir.join("out");
        let err = bundle_decrypt(&output, "wrong passphrase", &dest).unwrap_err();
        assert!(
            err.to_string().contains("authentication failed"),
            "got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_refuses_to_overwrite() {
        let dir = scratch_dir("bundleow");
        let src = write_temp(&dir, "a.txt", b"payload");
        let output = bundle_output_path(&src);
        bundle_encrypt(&[src], &output, PW).unwrap();
        // Bundling again to the same path must fail rather than clobber it.
        let err = bundle_encrypt(std::slice::from_ref(&output), &output, PW).unwrap_err();
        assert!(err.to_string().contains("already exists"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_rejects_traversal_paths() {
        let dir = scratch_dir("bundletrav");
        // Craft a sealed blob whose single entry escapes the destination.
        let mut blob = Vec::new();
        blob.extend_from_slice(PAK_MAGIC);
        blob.push(PAK_VERSION);
        blob.extend_from_slice(&1u32.to_le_bytes());
        let rel: Vec<u16> = "../evil.txt".encode_utf16().collect();
        blob.extend_from_slice(&(rel.len() as u32).to_le_bytes());
        for u in &rel {
            blob.extend_from_slice(&u.to_le_bytes());
        }
        blob.extend_from_slice(&(b"pwned".len() as u64).to_le_bytes());
        blob.extend_from_slice(b"pwned");
        let container = seal_container(&blob, PW, ARC_MAGIC).unwrap();
        let path = write_temp(&dir, "evil.swarc", &container);

        let dest = dir.join("out");
        let err = bundle_decrypt(&path, PW, &dest).unwrap_err();
        assert!(err.to_string().contains("traversal"), "got: {err}");
        assert!(!dest.join("evil.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_dest_rejects_unsafe_paths() {
        let dest = Path::new("out");
        let good = safe_dest(dest, "a/b.txt").unwrap();
        assert_eq!(good.components().count(), 3);
        assert_eq!(good.file_name().unwrap(), "b.txt");
        assert!(safe_dest(dest, "sub/./b.txt").is_ok());
        assert!(safe_dest(dest, "../evil").is_err());
        assert!(safe_dest(dest, "a/../../evil").is_err());
        assert!(safe_dest(dest, "/etc/passwd").is_err());
        assert!(safe_dest(dest, "").is_err());
        assert!(safe_dest(dest, "a:b").is_err());
    }
}
