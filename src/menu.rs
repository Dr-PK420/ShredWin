//! Windows Explorer integration: writes/removes the "Shred Permanently"
//! right-click verbs under HKCR\*\shell and HKCR\Directory\shell so any file
//! or folder can be shredded straight from the context menu, plus the
//! first-run auto-install preference under HKCU\Software\ShredWin.

use std::io;

use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD,
    REG_OPTION_RESERVED, REG_SZ, REG_VALUE_TYPE,
};

const MENU_NAME: &str = "Shred Permanently";
// Verbs live at the ROOT of HKCR (HKCR\*\shell\...), which merges down to
// HKCU\Software\Classes\* — NOT "HKCR\Software\Classes\*\shell", which is a
// dead nested location Explorer never reads.
const SUBKEY_FILE: &str = "*\\shell\\ShredWin";
const SUBKEY_DIR: &str = "Directory\\shell\\ShredWin";
const SUBKEY_BACKGROUND: &str = "Directory\\Background\\shell\\ShredWin";
// Legacy form used by the first (buggy) build, removed on uninstall.
const LEGACY_SUBKEYS: [&str; 3] = [
    "Software\\Classes\\*\\shell\\ShredWin",
    "Software\\Classes\\Directory\\shell\\ShredWin",
    "Software\\Classes\\Directory\\Background\\shell\\ShredWin",
];
// First-run gate: HKCU\Software\ShredWin\MenuInstalled (DWORD). Absent =
// "never touched" and the GUI auto-installs the verbs on launch; 0 = the
// user explicitly removed them, so auto-install stays away.
const PREF_SUBKEY: &str = "Software\\ShredWin";
const PREF_VALUE: &str = "MenuInstalled";

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Open (creating as needed) a subkey with read or read/write access.
fn open_key(root: HKEY, sub: &str, write: bool) -> io::Result<HKEY> {
    let sub_w = to_wide(sub);
    let mut key: HKEY = std::ptr::null_mut();
    let desired = if write { KEY_WRITE } else { KEY_READ };
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            sub_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_RESERVED,
            desired,
            std::ptr::null_mut(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        Err(io::Error::from_raw_os_error(rc as i32))
    } else {
        Ok(key)
    }
}

/// Write a named REG_SZ value.
fn set_value(key: HKEY, name: &str, value: &str) -> io::Result<()> {
    let data_w = to_wide(value);
    let bytes: Vec<u8> = data_w.iter().flat_map(|u| u.to_le_bytes()).collect();
    let name_w = to_wide(name);
    let rc = unsafe {
        RegSetValueExW(
            key,
            name_w.as_ptr(),
            0,
            REG_SZ,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if rc != 0 {
        Err(io::Error::from_raw_os_error(rc as i32))
    } else {
        Ok(())
    }
}

fn delete_tree(sub: &str) -> io::Result<()> {
    let sub_w = to_wide(sub);
    let rc = unsafe { RegDeleteTreeW(HKEY_CLASSES_ROOT, sub_w.as_ptr()) };
    // ERROR_FILE_NOT_FOUND just means it was never installed.
    if rc != 0 && rc != 2 {
        Err(io::Error::from_raw_os_error(rc as i32))
    } else {
        Ok(())
    }
}

/// Installs the "Shred Permanently" context-menu entries for files and
/// folders. The command line runs headless —
/// `"C:\...\shredwin.exe" --cli shred "%1" -f` — so the verb destroys the
/// target and exits with no window. The `Icon` value points at the exe's own
/// embedded icon resource (`"<exe path>,0`"), so a single file is all that
/// needs to be shared.
///
/// The `Directory\Background` verb is deliberately NOT installed: its `%1`
/// is the CONTAINING folder. (The protected-target guard in cli.rs is the
/// safety net for stale registrations.)
pub fn install_context_menu() -> io::Result<()> {
    let exe = std::env::current_exe()
        .map_err(|e| io::Error::new(e.kind(), format!("current_exe: {e}")))?;
    let command = format!("\"{}\" --cli shred \"%1\" -f", exe.display());
    let icon_s = format!("{},0", exe.display());

    for sub in [SUBKEY_FILE, SUBKEY_DIR] {
        let verb = open_key(HKEY_CLASSES_ROOT, sub, true)?;
        set_value(verb, "", MENU_NAME)?;
        set_value(verb, "Icon", &icon_s)?;
        unsafe {
            let _ = RegCloseKey(verb);
        }

        let cmd = open_key(HKEY_CLASSES_ROOT, &format!("{sub}\\command"), true)?;
        set_value(cmd, "", &command)?;
        unsafe {
            let _ = RegCloseKey(cmd);
        }
    }
    Ok(())
}

/// Removes all three context-menu registrations (plus the legacy nested
/// form left behind by the first buggy build).
pub fn uninstall_context_menu() -> io::Result<()> {
    for sub in [SUBKEY_FILE, SUBKEY_DIR, SUBKEY_BACKGROUND] {
        delete_tree(sub)?;
    }
    for sub in LEGACY_SUBKEYS {
        let _ = delete_tree(sub); // tolerate never-installed
    }
    Ok(())
}

/// Read a REG_SZ value from `root\sub\name` ("" = default value).
fn get_string(root: HKEY, sub: &str, name: &str) -> Option<String> {
    let sub_w = to_wide(sub);
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut key) };
    if rc != 0 {
        return None;
    }
    let name_w = to_wide(name);
    // Probe the buffer size, then read.
    let mut size = 0u32;
    let mut vtype: REG_VALUE_TYPE = 0;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut vtype,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    let mut out = None;
    if rc == 0 && vtype == REG_SZ && size > 0 {
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            RegQueryValueExW(
                key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut vtype,
                buf.as_mut_ptr(),
                &mut size,
            )
        };
        if rc == 0 {
            let units: Vec<u16> = buf
                .as_chunks::<2>()
                .0
                .iter()
                .filter_map(|c| {
                    let u = u16::from_le_bytes([c[0], c[1]]);
                    (u != 0).then_some(u)
                })
                .collect();
            out = Some(String::from_utf16_lossy(&units));
        }
    }
    let _ = unsafe { RegCloseKey(key) };
    out
}

/// True when the context-menu verb is registered AND points at the running
/// exe (both the command line and the icon). A copied/moved exe launches the
/// GUI with a stale registration and must re-register itself, so the GUI's
/// first-run hook checks this rather than mere key existence.
pub fn registration_current() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let command = format!("\"{}\" --cli shred \"%1\" -f", exe.display());
    let icon_s = format!("{},0", exe.display());
    let cmd_sub = format!("{SUBKEY_FILE}\\command");
    get_string(HKEY_CLASSES_ROOT, &cmd_sub, "").as_deref() == Some(command.as_str())
        && get_string(HKEY_CLASSES_ROOT, SUBKEY_FILE, "Icon").as_deref() == Some(icon_s.as_str())
}

/// First-run gate for the GUI's silent auto-install. True unless the user
/// explicitly removed the context menu (MenuInstalled = 0).
pub fn menu_pref_installed() -> bool {
    let sub_w = to_wide(PREF_SUBKEY);
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut key) };
    if rc != 0 {
        return true; // never touched -> auto-install allowed
    }
    let name_w = to_wide(PREF_VALUE);
    let mut data = [0u8; 4];
    let mut size = std::mem::size_of::<u32>() as u32;
    let mut vtype: REG_VALUE_TYPE = 0;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut vtype,
            data.as_mut_ptr(),
            &mut size,
        )
    };
    let _ = unsafe { RegCloseKey(key) };
    rc == 0 && vtype == REG_DWORD && u32::from_le_bytes(data) != 0
}

/// Record the context-menu state so the GUI's auto-install knows whether the
/// user wants the verbs (installed) or removed them on purpose.
pub fn set_menu_pref_installed(installed: bool) {
    if let Ok(key) = open_key(HKEY_CURRENT_USER, PREF_SUBKEY, true) {
        let name_w = to_wide(PREF_VALUE);
        let bytes = (installed as u32).to_le_bytes();
        let _ = unsafe {
            RegSetValueExW(
                key,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        let _ = unsafe { RegCloseKey(key) };
    }
}
