//! Pure Win32 GUI: one overlapped window, an owner-drawn dark file list, a
//! method combobox, a themed progress bar, owner-drawn dark buttons, drag &
//! drop, dark titlebar. No UI framework — just CreateWindowExW, comctl32 v6
//! via the manifest, and a 150 ms timer that drains job events.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    COLORREF, FALSE, HANDLE, HWND, LPARAM, LRESULT, POINT, RECT, TRUE, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateSolidBrush,
    DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, FrameRect, GetStockObject,
    InvalidateRect, SelectObject, SetBkColor, SetBkMode, SetTextColor, UpdateWindow,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, HDC, HGDIOBJ,
    OUT_DEFAULT_PRECIS, PAINTSTRUCT,
};
use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, GetFullPathNameW};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_READ, KEY_WRITE, REG_DWORD, REG_OPTION_RESERVED,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODS_SELECTED};
use windows_sys::Win32::UI::Shell::{
    DefSubclassProc, DragAcceptFiles, DragFinish, DragQueryFileW, SHBrowseForFolderW,
    SHGetPathFromIDListW, SetWindowSubclass, Shell_NotifyIconW, BROWSEINFOW, NIF_ICON, NIF_MESSAGE,
    NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DestroyWindow, DispatchMessageW, GetClientRect, GetCursorPos, GetDlgItem, GetWindow,
    GetWindowLongPtrW, GetWindowRect, KillTimer, LoadCursorW, LoadIconW, MessageBoxW, PeekMessageW,
    PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow, SetTimer,
    SetWindowLongPtrW, SetWindowTextW, ShowWindow, TrackPopupMenu, TranslateMessage, CB_ADDSTRING,
    CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT,
    GWLP_USERDATA, GWL_STYLE, LB_ADDSTRING, LB_GETCURSEL, LB_GETTEXT, LB_GETTEXTLEN,
    LB_RESETCONTENT, LB_SETCURSEL, LB_SETITEMHEIGHT, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK,
    MB_YESNO, MF_STRING, MSG, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWDEFAULT, TPM_RIGHTBUTTON,
    WM_CLOSE, WM_COMMAND, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM,
    WM_DROPFILES, WM_ERASEBKGND, WM_MEASUREITEM, WM_PAINT, WM_RBUTTONUP, WM_TIMER, WM_USER,
    WNDCLASSEXW, WS_CAPTION, WS_CHILD, WS_DISABLED, WS_EX_DLGMODALFRAME, WS_EX_WINDOWEDGE,
    WS_MAXIMIZEBOX, WS_OVERLAPPEDWINDOW, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

/// MAKEINTRESOURCEW (not exported by windows-sys 0.61): a resource id
/// reinterpreted as a wide-string pointer.
const fn mi_resource(i: i32) -> windows_sys::core::PCWSTR {
    i as usize as *const u16
}

/// SetBkMode mode constant (not exported from the Gdi module).
/// TRANSPARENT = 1; OPAQUE = 2.
const BK_MODE_TRANSPARENT: i32 = 1;

/// BitBlt raster operation (not exported from the Gdi module): copy source.
const SRCCOPY: u32 = 0x00CC_0020;

// ---------------------------------------------------------------------------
// Constants not exported without the Win32_UI_Controls feature
// ---------------------------------------------------------------------------

const PBM_SETRANGE32: u32 = WM_USER + 6;
const PBM_SETPOS: u32 = WM_USER + 2;
const PBM_GETRANGE: u32 = WM_USER + 7;
const PBM_GETPOS: u32 = WM_USER + 3;
const WM_SETFONT: u32 = WM_USER + 30;
const LBS_OWNERDRAWFIXED: u32 = 0x10;
const LBS_NOINTEGRALHEIGHT: u32 = 0x100;
const LBS_DISABLENOSCROLL: u32 = 0x800;
const LBS_HASSTRINGS: u32 = 0x40;
const CBS_DROPDOWNLIST: u32 = 0x3;
const BS_OWNERDRAW: u32 = 0x0000_000B;
const BIF_RETURNONLYFSDIRS: u32 = 0x1;
const BIF_STATUSTEXT: u32 = 0x4;
const OFN_EXPLORER: u32 = 0x0008_0000;
const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
const OFN_ALLOWMULTISELECT: u32 = 0x0000_0200;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const IDC_ARROW: u32 = 32512;
const IDYES: i32 = 6;
const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
const BM_CHECK: u32 = 0x00F1;

// Control / timer IDs
const IDC_LIST: i32 = 101;
const IDC_COMBO: i32 = 102;
const IDC_PROGRESS: i32 = 103;
const IDC_STATUS: i32 = 104;
const IDC_ADD_FILES: i32 = 105;
const IDC_ADD_FOLDER: i32 = 106;
const IDC_REMOVE: i32 = 107;
const IDC_CLEAR: i32 = 108;
const IDC_SHRED: i32 = 109;
const IDC_WIPE: i32 = 110;
const IDC_CANCEL: i32 = 111;
const IDC_DRIVE_BADGE: i32 = 112;
const IDC_RAM: i32 = 113;
const IDC_HELP: i32 = 114;
const IDC_SANITIZE: i32 = 115;
const IDC_ENCRYPT: i32 = 116;
const IDC_DECRYPT: i32 = 117;
const IDC_CRYPTO_ERASE: i32 = 118;
const IDC_ECO: i32 = 119;
const IDC_SAVE_REPORT: i32 = 120;
const IDC_BUNDLE: i32 = 121;
const IDC_UNBUNDLE: i32 = 122;
const IDT_TIMER: usize = 1;
const IDT_RAM_TIMER: usize = 2;
const IDI_ICON: i32 = 101; // winres IDI_ICON1

// Tray icon plumbing
const WM_TRAY: u32 = WM_USER + 10;
const IDM_TRAY_SHOW: i32 = 1;
const IDM_TRAY_EXIT: i32 = 2;
const TRAY_UID: u32 = 1;

// Sanitize dialog control ids / style bits
const IDC_SND_LIST: i32 = 201;
const IDC_SND_COMBO: i32 = 202;
const IDC_SND_EDIT: i32 = 203;
const IDC_SND_STATUS: i32 = 204;
const IDC_SND_GO: i32 = 205;
const IDC_SND_CANCEL: i32 = 206;
const ES_AUTOHSCROLL: u32 = 0x0080;
const ES_PASSWORD: u32 = 0x0020;

// Passphrase dialog control ids
const IDC_PW_EDIT1: i32 = 211;
const IDC_PW_EDIT2: i32 = 212;
const IDC_PW_STATUS: i32 = 213;
const IDC_PW_OK: i32 = 214;
const IDC_PW_CANCEL: i32 = 215;

// PeekMessage flag + edit-control color message (kept local: not needed as
// imports elsewhere, and the names are stable Win32 constants).
const PM_REMOVE: u32 = 1;
const WM_CTLCOLOREDIT: u32 = 0x0133;
const WM_CTLCOLORBTN: u32 = 0x013D;
const BS_AUTOCHECKBOX: u32 = 0x0003;
const BM_GETCHECK: u32 = 0x00F0;

// Dark palette
const C_BG: COLORREF = gdi_rgb(32, 32, 32);
const C_LIST_BG: COLORREF = gdi_rgb(25, 25, 25);
const C_LIST_ALT: COLORREF = gdi_rgb(30, 30, 30);
const C_TEXT: COLORREF = gdi_rgb(230, 230, 230);
const C_BTN: COLORREF = gdi_rgb(45, 45, 48);
const C_BTN_PRESSED: COLORREF = gdi_rgb(72, 72, 78);
const C_BTN_BORDER: COLORREF = gdi_rgb(95, 95, 100);
const C_SHRED: COLORREF = gdi_rgb(148, 40, 40);
const C_SHRED_FILL: COLORREF = gdi_rgb(176, 58, 58);
const C_SHRED_PRESSED: COLORREF = gdi_rgb(190, 52, 52);
const C_SHRED_BORDER: COLORREF = gdi_rgb(200, 90, 90);

const fn gdi_rgb(r: u8, g: u8, b: u8) -> COLORREF {
    ((r as u32) | ((g as u32) << 8) | ((b as u32) << 16)) as COLORREF
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct State {
    hwnd: HWND,
    list: HWND,
    combo: HWND,
    progress: HWND,
    status: HWND,
    badge: HWND,
    ram: HWND,
    eco: HWND,
    font: HGDIOBJ,
    bg_brush: HGDIOBJ,
    list_bg_brush: HGDIOBJ,
    files: Vec<PathBuf>,
    job: Option<crate::shred::Job>,
    cancel: Option<Arc<AtomicBool>>,
    done: usize,
    total: usize,
    /// Last text pushed to the RAM / status labels — SetWindowTextW is only
    /// called when the string actually changes (no repaint churn while idle).
    last_ram: String,
    last_status: String,
    /// Byte-level tracking of the file currently in flight (progress inside a
    /// single huge file + speed/ETA in the status line).
    cur_name: String,
    cur_target: u64,
    bytes_at_start: u64,
    started: Option<Instant>,
    /// Last completed job's report, for the "Save Report…" button.
    last_report: Option<crate::shred::Report>,
    /// Per-drive-letter BitLocker probe cache (letter -> protected).
    bitlocker: HashMap<u32, bool>,
}

unsafe impl Send for State {}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Full explanation of what SHRED and WIPE do, shown by the "?" button.
unsafe fn show_help(hwnd: HWND) {
    let text = "SHRED — permanently destroys the selected files and folders:\n\
• every file is overwritten using the chosen method\n\
• alternate data streams and the MFT record are scrubbed\n\
• files locked by other programs are released via Restart Manager\n\
• anything still in use is deleted on the next reboot\n\n\
WIPE FREE SPACE — makes files you already deleted unrecoverable:\n\
• overwrites all free space on the drive, filling it until nearly full\n\
• on SSDs with TRIM support it sends trim commands instead of writing zeros\n\n\
SANITIZE — erases a whole physical drive via its own firmware (NVMe only):\n\
• destroys every partition and every file on the drive — unrecoverable\n\
• type SANITIZE to confirm; it continues inside the drive after the dialog closes\n\n\
ENCRYPT / DECRYPT / CRYPTO-ERASE — passphrase-protected files (.swenc):\n\
• AES-256-CBC + HMAC-SHA256, key derived from your passphrase (PBKDF2)\n\
• Encrypt writes <name>.swenc and keeps the original; Decrypt restores it\n\
• Crypto-erase overwrites files with random data, then deletes them\n\n\
ECO / LOW-CPU MODE (checkbox) — keeps shredding polite:\n\
• workers run at background priority and pace their writes\n\
• CPU stays near 1-2% even on fast NVMe; shredding takes longer\n\n\
METHOD — the overwrite pattern used when shredding:\n\
• Zero is the fastest; DoD, Schneier and Gutmann use progressively more passes\n\
\n\
REPORT & HISTORY — audit trail of every run:\n\
• Save Report… exports the last job's per-file report to a text file\n\
• a one-line summary of every finished job is appended to\n\
  %APPDATA%\\ShredWin\\history.log\n\n\
TRAY — right-click the tray icon for Show / Exit.\n\n\
Your method, Eco setting and window position are remembered between runs.";
    let t = to_wide(text);
    let title = to_wide("ShredWin Help");
    MessageBoxW(hwnd, t.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION);
}

fn os_to_wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

// Owner-draw message structs come from Win32::UI::Controls proper
// (DRAWITEMSTRUCT / MEASUREITEMSTRUCT) — the hand-rolled copies were missing
// the CtlID field and read every later member off by one, which silently
// blanked all owner-drawn buttons.
//
// Runtime quirks verified empirically (see WM_DRAWITEM below):
//  - owner-draw BUTTONS send rcItem in button-local coordinates, itemID 0,
//    and CtlType 4; owner-draw LISTBOX items send parent-client rects and
//    CtlType 2 — both the inverse of the SDK defines and of intuition, so
//    buttons vs. list is discriminated by hwndItem, never by CtlType.

// ---------------------------------------------------------------------------
// Helpers used by the window proc
// ---------------------------------------------------------------------------

fn state_of(hwnd: HWND) -> Option<&'static mut State> {
    unsafe {
        let p = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State;
        if p.is_null() {
            None
        } else {
            Some(&mut *p)
        }
    }
}

fn window_text(hwnd: HWND) -> Vec<u16> {
    unsafe {
        let len = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW(hwnd);
        let mut buf = vec![0u16; len as usize + 2];
        let n = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW(
            hwnd,
            buf.as_mut_ptr(),
            buf.len() as i32,
        );
        buf.truncate(n.max(0) as usize);
        buf
    }
}

fn list_item_text(hwnd: HWND, index: i32) -> Vec<u16> {
    unsafe {
        let len = SendMessageW(hwnd, LB_GETTEXTLEN, index as usize, 0).max(0) as usize;
        let mut buf = vec![0u16; len + 2];
        SendMessageW(hwnd, LB_GETTEXT, index as usize, buf.as_mut_ptr() as isize);
        buf.truncate(len);
        buf
    }
}

// ---------------------------------------------------------------------------
// Themed progress bar: msctls_progress32 paints a white track, which clashes
// with the dark palette. Subclass it and paint the track + fill ourselves.
// ---------------------------------------------------------------------------

unsafe extern "system" fn progress_subproc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    _uid: usize,
    _ref_data: usize,
) -> LRESULT {
    if msg == WM_ERASEBKGND {
        // The default progress proc erases with the parent brush before our
        // track fill lands — a visible flash on every PBM_SETPOS repaint
        // during a shred run. We paint every pixel in WM_PAINT, so skip it.
        return 1;
    }
    if msg == WM_PAINT {
        let mut ps = PAINTSTRUCT {
            hdc: std::ptr::null_mut(),
            ..Default::default()
        };
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        GetClientRect(hwnd, &mut rc);
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        // Double-buffer: compose the whole bar off-screen, then blit it in one
        // operation. Painting straight to the window DC lets the erase and the
        // track/fill land in separate frames — that is the visible flash on
        // every PBM_SETPOS repaint during a shred run.
        let mdc = CreateCompatibleDC(hdc);
        let bmp = CreateCompatibleBitmap(hdc, w.max(1), h.max(1));
        let old = SelectObject(mdc, bmp as HGDIOBJ);
        // dark track
        let track = CreateSolidBrush(C_LIST_BG);
        FillRect(mdc, &rc, track);
        DeleteObject(track as HGDIOBJ);
        // fill portion, 2px inset
        let min = SendMessageW(hwnd, PBM_GETRANGE, 0, 0) as i32;
        let max = SendMessageW(hwnd, PBM_GETRANGE, 1, 0) as i32;
        let pos = SendMessageW(hwnd, PBM_GETPOS, 0, 0) as i32;
        let span = (max - min).max(1);
        let frac = ((pos - min).clamp(0, span) as f64) / (span as f64);
        let fill_w = (w as f64 * frac) as i32;
        if fill_w > 2 {
            let fill = CreateSolidBrush(C_SHRED_FILL);
            FillRect(
                mdc,
                &RECT {
                    left: 1,
                    top: 1,
                    right: 1 + fill_w,
                    bottom: h - 1,
                },
                fill,
            );
            DeleteObject(fill as HGDIOBJ);
        }
        // 1px border
        let border = CreateSolidBrush(C_BTN_BORDER);
        FrameRect(mdc, &rc, border);
        DeleteObject(border as HGDIOBJ);
        SelectObject(mdc, old);
        BitBlt(hdc, 0, 0, w, h, mdc, 0, 0, SRCCOPY);
        DeleteObject(bmp as HGDIOBJ);
        DeleteDC(mdc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    DefSubclassProc(hwnd, msg, wp, lp)
}

fn add_path(st: &mut State, path: PathBuf) {
    if st.files.iter().any(|f| f == &path) {
        return;
    }
    st.files.push(path);
    refresh_list(st);
}

fn refresh_list(st: &mut State) {
    unsafe {
        SendMessageW(st.list, LB_RESETCONTENT, 0, 0);
        for f in &st.files {
            let w = os_to_wide(f.as_os_str());
            SendMessageW(st.list, LB_ADDSTRING, 0, w.as_ptr() as isize);
        }
        InvalidateRect(st.list, std::ptr::null(), 1);
    }
    let n = st.files.len();
    set_status(
        st,
        &format!("{} file{} queued", n, if n == 1 { "" } else { "s" }),
    );
    update_badge(st);
}

/// Refresh the target-drive badge from the first queued path's volume
/// (cached per drive letter — the probe runs at most once per letter).
fn update_badge(st: &mut State) {
    let text = match st.files.first() {
        Some(p) => {
            let d = crate::storage_info::for_path(p);
            d.badge()
        }
        None => String::from("—"),
    };
    let w = to_wide(&text);
    unsafe {
        SetWindowTextW(st.badge, w.as_ptr());
    }
}

/// Live physical memory (working set) of this process, in bytes.
/// Zero-allocation: the counters struct is stack-resident and the call is
/// a plain psapi query against our own pseudo-handle.
fn working_set_bytes() -> u64 {
    let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    if ok != 0 {
        pmc.WorkingSetSize as u64
    } else {
        0
    }
}

/// Refresh the RAM readout next to the drive badge. Integer arithmetic
/// only — tenths of a megabyte, no float formatting machinery. The text is
/// compared against the previous value so an unchanged readout costs zero
/// SetWindowTextW / repaint calls on the 500 ms tick.
fn update_ram(st: &mut State) {
    let tenths = (working_set_bytes() * 10) / (1024 * 1024);
    let text = format!("RAM {}.{} MB", tenths / 10, tenths % 10);
    if text == st.last_ram {
        return;
    }
    st.last_ram = text.clone();
    let w = to_wide(&text);
    unsafe {
        SetWindowTextW(st.ram, w.as_ptr());
    }
}

fn set_status(st: &mut State, text: &str) {
    if text == st.last_status {
        return;
    }
    st.last_status = text.to_string();
    let w = to_wide(text);
    unsafe {
        SetWindowTextW(st.status, w.as_ptr());
    }
}

fn set_progress(st: &mut State, pos: i32, max: i32) {
    unsafe {
        // Only reset the range when it changes; SETRANGE32 forces a full
        // repaint even when the scale is identical.
        if SendMessageW(st.progress, PBM_GETRANGE, 1, 0) as i32 != max {
            SendMessageW(st.progress, PBM_SETRANGE32, 0, max as isize);
        }
        SendMessageW(st.progress, PBM_SETPOS, pos.max(0) as usize, 0);
    }
}

fn selected_method(st: &State) -> crate::shred::Method {
    let sel = unsafe { SendMessageW(st.combo, CB_GETCURSEL, 0, 0) };
    match sel {
        0 => crate::shred::Method::Zero,
        1 => crate::shred::Method::Dod,
        2 => crate::shred::Method::Schneier,
        3 => crate::shred::Method::Gutmann,
        _ => crate::shred::Method::Dod,
    }
}

/// Eco / Low-CPU checkbox state (BST_CHECKED = 1).
fn eco_mode(st: &State) -> bool {
    unsafe { SendMessageW(st.eco, BM_GETCHECK, 0, 0) == 1 }
}

// ---------------------------------------------------------------------------
// Job plumbing
// ---------------------------------------------------------------------------

fn drain_events(st: &mut State) {
    if st.job.is_none() {
        return;
    }
    let mut finished = None;
    // Batch: workers can emit thousands of events between 150 ms ticks
    // (per-file FileStart/FileDone plus log lines). Collapse them so each
    // tick performs at most ONE progress update and ONE status update,
    // no matter how deep the queue is.
    let mut pending_status: Option<String> = None;
    let mut saw_file_done = false;
    // `while let Some(j) = st.job.as_mut()` would hold the mutable borrow of
    // `st` across the whole body, but the match arms below mutate other
    // fields of `st` — so the borrow must stay scoped to the receive step.
    #[allow(clippy::while_let_loop)]
    loop {
        // Scope the borrow of st.job so event handling can mutate st.
        let ev = match st.job.as_mut() {
            Some(j) => match j.rx.try_recv() {
                Ok(e) => e,
                Err(_) => break,
            },
            None => break,
        };
        use crate::shred::Event::*;
        match ev {
            FileStart { path, size } => {
                let name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.display().to_string());
                st.cur_name = name.clone();
                st.cur_target = size;
                st.bytes_at_start = st
                    .job
                    .as_ref()
                    .map(|j| j.bytes.load(Ordering::Relaxed))
                    .unwrap_or(0);
                // With a known size the byte-progress line replaces the bare
                // name; only stat failures fall back to showing just the name.
                if size == 0 {
                    pending_status = Some(name);
                }
            }
            FileDone { .. } => {
                st.done += 1;
                saw_file_done = true;
                st.cur_target = 0;
                pending_status = None; // the counter wins over the file name
            }
            Log(msg) => pending_status = Some(msg),
            Finished { report, cancelled } => {
                finished = Some((report, cancelled));
                break;
            }
        }
    }
    if saw_file_done {
        set_progress(st, st.done as i32, st.total.max(1) as i32);
    }
    // Byte-level progress inside the file in flight: the 150 ms tick paces it
    // to ~7 updates/sec. Single-file jobs get a byte-weighted bar (MiB units,
    // i32-safe); multi-file jobs keep the file-count bar and gain a status line.
    let mut byte_status: Option<String> = None;
    if st.job.is_some() && !saw_file_done && st.cur_target > 0 {
        let bytes_now = st
            .job
            .as_ref()
            .map(|j| j.bytes.load(Ordering::Relaxed))
            .unwrap_or(0);
        let delta = bytes_now.saturating_sub(st.bytes_at_start);
        let pct = ((delta * 100) / st.cur_target).min(100);
        let mut text = format!(
            "{} — {} / {} ({}%)",
            st.cur_name,
            crate::shred::fmt_bytes(delta),
            crate::shred::fmt_bytes(st.cur_target),
            pct
        );
        if let Some(start) = st.started {
            let secs = start.elapsed().as_secs_f64();
            if secs >= 1.0 && bytes_now > 0 {
                let rate = bytes_now as f64 / secs;
                text.push_str(&format!(" · {}/s", crate::shred::fmt_bytes(rate as u64)));
                if st.total == 1 {
                    let remain = st.cur_target.saturating_sub(delta);
                    text.push_str(&format!(" · ~{}", fmt_eta(remain as f64 / rate)));
                }
            }
        }
        if st.total == 1 {
            set_progress(
                st,
                (delta >> 20) as i32,
                (st.cur_target >> 20).max(1) as i32,
            );
        }
        byte_status = Some(text);
    }
    let status = match pending_status {
        Some(t) => Some(t),
        None if saw_file_done && st.total > 0 => {
            Some(format!("{} / {} files done", st.done, st.total))
        }
        None => byte_status,
    };
    if let Some(text) = status {
        set_status(st, &text);
    }
    if let Some((report, cancelled)) = finished {
        // Job over: stop the 150 ms timer entirely — nothing left to drain.
        // (The 500 ms RAM timer keeps running; its update is a no-op unless
        // the readout text actually changes.)
        unsafe {
            KillTimer(st.hwnd, IDT_TIMER);
        }
        if let Some(j) = st.job.take() {
            let _ = j.join.map(|h| h.join());
        }
        st.cancel = None;
        st.cur_target = 0;
        st.started = None;
        st.last_report = Some(report.clone());
        let (ok, fail, bytes) = match &report {
            crate::shred::Report::Shred(r) => (r.ok_count(), r.fail_count(), r.bytes_written),
            crate::shred::Report::Free(r) => (r.temp_files, 0, r.bytes_written),
        };
        st.total = 0;
        st.done = 0;
        set_progress(st, 0, 1);
        let summary = if cancelled {
            format!(
                "Cancelled — {} ok, {fail} failed, {} written",
                ok,
                crate::shred::fmt_bytes(bytes)
            )
        } else {
            match report {
                crate::shred::Report::Shred(_) => format!(
                    "Done — {ok} ok, {fail} failed, {} written",
                    crate::shred::fmt_bytes(bytes)
                ),
                crate::shred::Report::Free(r) if r.retrim => format!(
                    "Done — volume DSM retrim over {} (TRIM)",
                    crate::shred::fmt_bytes(bytes)
                ),
                crate::shred::Report::Free(_) => format!(
                    "Done — {} written in {ok} temp file(s)",
                    crate::shred::fmt_bytes(bytes)
                ),
            }
        };
        set_status(st, &summary);
        append_history(&summary);
    }
}

fn start_shred(st: &mut State) {
    if st.files.is_empty() {
        set_status(st, "Add files or folders first.");
        return;
    }
    if st.job.is_some() {
        return;
    }
    let n = st.files.len();
    let method = selected_method(st);
    let mut question = format!(
        "Shred {n} file{} permanently?\n\nMethod: {}\n\nSSD/NVMe wear-leveling may remap the \
         physical pages behind a shredded file. For flash, combine with BitLocker, or use the \
         Sanitize button to firmware-erase the whole drive (NVMe only) for full assurance.",
        if n == 1 { "" } else { "s" },
        method.label(),
    );
    // Encrypted-volume caveat: overwriting files on a BitLocker volume destroys
    // the plaintext, but the underlying ciphertext blocks can survive controller
    // remapping. Probe once per letter (cached) and warn only on a positive hit.
    if let Some(letter) = st.files.iter().find_map(|p| drive_letter(p.as_path())) {
        if bitlocker_protected(st, letter) {
            question.push_str(&format!(
                "\n\nWARNING: {} is BitLocker-protected. Overwriting files here may not \
                 guarantee destruction of the physical blocks. Consider firmware-erasing \
                 the whole volume (Sanitize) instead for full assurance.",
                char::from_u32(letter).unwrap_or('?')
            ));
        }
    }
    if !confirm(st, &question) {
        return;
    }
    let cfg = crate::shred::ShredConfig {
        method,
        schedule_reboot: true,
        verify: true,
        force_multipass: false,
        force_zerofill: false,
        low_cpu: eco_mode(st),
    };
    let files = crate::shred::collect_files(&st.files);
    let dir_targets: Vec<std::path::PathBuf> =
        st.files.iter().filter(|p| p.is_dir()).cloned().collect();
    let job = crate::shred::start_shred_job(files, dir_targets, cfg, None);
    st.cancel = Some(job.cancel.clone());
    st.total = job.total;
    st.done = 0;
    st.cur_target = 0;
    st.cur_name.clear();
    st.started = Some(Instant::now());
    set_progress(st, 0, job.total.max(1) as i32);
    st.job = Some(job);
    unsafe {
        SetTimer(st.hwnd, IDT_TIMER, 150, None);
    }
}

fn start_wipe(st: &mut State) {
    if st.job.is_some() {
        return;
    }
    let root = st
        .files
        .first()
        .map(|f| volume_root(f))
        .unwrap_or_else(|| PathBuf::from("C:\\"));
    let question = format!(
        "Wipe all free space on {}?\n\nMethod: {}\n\nEvery unallocated cluster on the volume \
         gets overwritten until it is within 50 MiB of full.",
        root.display(),
        selected_method(st).label(),
    );
    if !confirm(st, &question) {
        return;
    }
    let cfg = crate::shred::ShredConfig {
        method: selected_method(st),
        schedule_reboot: true,
        verify: true,
        force_multipass: false,
        force_zerofill: false,
        low_cpu: eco_mode(st),
    };
    let job = crate::shred::start_free_space_job(root, cfg);
    st.cancel = Some(job.cancel.clone());
    st.total = 0;
    st.done = 0;
    st.cur_target = 0;
    st.cur_name.clear();
    st.started = Some(Instant::now());
    set_progress(st, 0, 1);
    st.job = Some(job);
    unsafe {
        SetTimer(st.hwnd, IDT_TIMER, 150, None);
    }
}

fn confirm(st: &mut State, text: &str) -> bool {
    let t = to_wide(text);
    let c = to_wide("ShredWin");
    unsafe { MessageBoxW(st.hwnd, t.as_ptr(), c.as_ptr(), MB_YESNO | MB_ICONWARNING) == IDYES }
}

fn volume_root(p: &std::path::Path) -> PathBuf {
    unsafe {
        let w = os_to_wide(p.as_os_str());
        let mut buf = [0u16; 600];
        let len = GetFullPathNameW(
            w.as_ptr(),
            buf.len() as u32,
            buf.as_mut_ptr(),
            std::ptr::null_mut(),
        );
        if len > 0 {
            let s = String::from_utf16_lossy(&buf[..len as usize]);
            if s.len() >= 3 && s.as_bytes()[1] == b':' {
                return PathBuf::from(format!("{}\\", &s[..2]));
            }
        }
        PathBuf::from("C:\\")
    }
}

// ---------------------------------------------------------------------------
// Progress formatting, reports, history
// ---------------------------------------------------------------------------

fn fmt_eta(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "?".to_string();
    }
    if secs < 60.0 {
        format!("{secs:.0}s")
    } else if secs < 3600.0 {
        format!("{:.0}m", secs / 60.0)
    } else {
        format!("{:.1}h", secs / 3600.0)
    }
}

/// Drive letter of a path (b'C' in "C:\...") — used for the BitLocker probe.
fn drive_letter(p: &std::path::Path) -> Option<u32> {
    let s = p.to_string_lossy();
    let b = s.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        Some(b[0].to_ascii_uppercase() as u32)
    } else {
        None
    }
}

/// Cached BitLocker probe (manage-bde runs at most once per letter per session).
fn bitlocker_protected(st: &mut State, letter: u32) -> bool {
    if let Some(&v) = st.bitlocker.get(&letter) {
        return v;
    }
    let v = crate::storage_info::is_bitlocker_protected(letter as u8);
    st.bitlocker.insert(letter, v);
    v
}

/// UTC timestamp "YYYY-MM-DD HH:MM:SS UTC" from epoch seconds (civil-from-days
/// algorithm; no date crates — the zero-dependency rule holds).
fn utc_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86400) as i64;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y0 + 1 } else { y0 };
    let h = (secs % 86400) / 3600;
    let mi = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

/// One-line audit trail: every finished job appends to
/// %APPDATA%\ShredWin\history.log. Best-effort — failures are silent.
fn append_history(line: &str) {
    let Ok(appdata) = std::env::var("APPDATA") else {
        return;
    };
    let dir = std::path::Path::new(&appdata).join("ShredWin");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("history.log"))
    {
        let _ = writeln!(f, "[{}] {}", utc_stamp(), line);
    }
}

/// Full text of the last job's report for the Save Report dialog.
fn format_report(report: &crate::shred::Report) -> String {
    let mut out = String::new();
    out.push_str("ShredWin report\n");
    out.push_str(&format!("Generated: {}\n\n", utc_stamp()));
    match report {
        crate::shred::Report::Shred(r) => {
            out.push_str(&format!(
                "{} file(s) processed, {} written, {:.1}s elapsed\n\n",
                r.results.len(),
                crate::shred::fmt_bytes(r.bytes_written),
                r.elapsed.as_secs_f64()
            ));
            for res in &r.results {
                let status = if res.deleted {
                    "deleted".to_string()
                } else if res.reboot_scheduled {
                    "locked — reboot-delete scheduled".to_string()
                } else if res.error.is_some() {
                    format!("FAILED: {}", res.error.as_deref().unwrap_or("unknown"))
                } else {
                    "not deleted".to_string()
                };
                out.push_str(&format!(
                    "{} | {} logical, {} written, {} passes, {} streams | {}\n",
                    res.path.display(),
                    crate::shred::fmt_bytes(res.size),
                    crate::shred::fmt_bytes(res.written),
                    res.passes,
                    res.streams,
                    status
                ));
            }
        }
        crate::shred::Report::Free(r) => {
            out.push_str(&format!(
                "Free-space wipe\n{} written across {} temp file(s), {:.1}s elapsed{}\n",
                crate::shred::fmt_bytes(r.bytes_written),
                r.temp_files,
                r.elapsed.as_secs_f64(),
                if r.retrim {
                    " — volume DSM retrim (TRIM) used"
                } else {
                    ""
                }
            ));
        }
    }
    out
}

/// "Save Report…" — persist the last job's report to a user-chosen file.
unsafe fn save_report_dialog(st: &mut State) {
    let Some(report) = st.last_report.clone() else {
        set_status(st, "No report yet — run a shred or wipe first.");
        return;
    };
    let mut buf = [0u16; 1024];
    let title = to_wide("Save shred report");
    let def_ext = to_wide("txt");
    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = st.hwnd;
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT;
    if GetSaveFileNameW(&mut ofn) == FALSE {
        return;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
    if end == 0 {
        return;
    }
    let path = String::from_utf16_lossy(&buf[..end]);
    match std::fs::write(&path, format_report(&report)) {
        Ok(()) => set_status(st, &format!("Report saved to {path}")),
        Err(e) => set_status(st, &format!("Save failed: {e}")),
    }
}

// ---------------------------------------------------------------------------
// Settings persistence (HKCU\Software\ShredWin)
// ---------------------------------------------------------------------------

fn open_settings_key(write: bool) -> Option<HKEY> {
    let sub = to_wide("Software\\ShredWin");
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_RESERVED,
            if write { KEY_WRITE } else { KEY_READ },
            std::ptr::null_mut(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if rc == 0 {
        Some(key)
    } else {
        None
    }
}

fn settings_set_dword(key: HKEY, name: &str, value: u32) {
    let name_w = to_wide(name);
    let bytes = value.to_le_bytes();
    unsafe {
        RegSetValueExW(
            key,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        );
    }
}

fn settings_get_dword(key: HKEY, name: &str) -> Option<u32> {
    let name_w = to_wide(name);
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let mut vtype: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut vtype,
            &mut value as *mut u32 as *mut u8,
            &mut size,
        )
    };
    if rc == 0 && vtype == REG_DWORD {
        Some(value)
    } else {
        None
    }
}

/// (method index, eco flag, window x/y) — all optional, registry-free startup.
fn load_settings() -> (Option<u32>, Option<bool>, Option<(i32, i32)>) {
    let Some(key) = open_settings_key(false) else {
        return (None, None, None);
    };
    let method = settings_get_dword(key, "Method");
    let eco = settings_get_dword(key, "Eco").map(|v| v != 0);
    let x = settings_get_dword(key, "WinX").map(|v| v as i32);
    let y = settings_get_dword(key, "WinY").map(|v| v as i32);
    unsafe {
        RegCloseKey(key);
    }
    let pos = match (x, y) {
        (Some(x), Some(y)) => Some((x, y)),
        _ => None,
    };
    (method.filter(|m| *m <= 3), eco, pos)
}

fn save_settings(st: &State) {
    let method = unsafe { SendMessageW(st.combo, CB_GETCURSEL, 0, 0) }.max(0) as u32;
    let eco = eco_mode(st) as u32;
    let mut r = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    unsafe {
        GetWindowRect(st.hwnd, &mut r);
    }
    if let Some(key) = open_settings_key(true) {
        settings_set_dword(key, "Method", method);
        settings_set_dword(key, "Eco", eco);
        settings_set_dword(key, "WinX", r.left as u32);
        settings_set_dword(key, "WinY", r.top as u32);
        unsafe {
            RegCloseKey(key);
        }
    }
}

// ---------------------------------------------------------------------------
// Tray icon (right-click menu: Show / Exit)
// ---------------------------------------------------------------------------

unsafe fn add_tray_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = LoadIconW(std::ptr::null_mut(), mi_resource(IDI_ICON));
    let tip = to_wide("ShredWin");
    let n = tip.len().min(127);
    nid.szTip[..n].copy_from_slice(&tip[..n]);
    Shell_NotifyIconW(NIM_ADD, &nid);
}

unsafe fn remove_tray_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_UID;
    Shell_NotifyIconW(NIM_DELETE, &nid);
}

// ---------------------------------------------------------------------------
// File / folder pickers
// ---------------------------------------------------------------------------

unsafe fn pick_files(st: &mut State) {
    let mut buf = vec![0u16; 65536];
    let filter = to_wide("All Files\0*.*\0");
    let title = to_wide("Select files to shred");
    let mut ofn: OPENFILENAMEW = std::mem::zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = st.hwnd;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_ALLOWMULTISELECT;

    if GetOpenFileNameW(&mut ofn) == FALSE {
        return;
    }

    let first_end = buf.iter().position(|&c| c == 0).unwrap_or(0);
    if first_end == 0 {
        return;
    }
    let single = buf[first_end] == 0;
    if single {
        let path = String::from_utf16_lossy(&buf[..first_end]);
        add_path(st, PathBuf::from(path));
    } else {
        // OFN_EXPLORER multi-select layout: "dir\0name1\0name2\0"
        let dir = String::from_utf16_lossy(&buf[..first_end]);
        let dtest: Vec<u16> = dir.encode_utf16().chain(std::iter::once(0)).collect();
        let attrs = GetFileAttributesW(dtest.as_ptr());
        if attrs == INVALID_FILE_ATTRIBUTES || attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
            let path = String::from_utf16_lossy(&buf[..first_end]);
            add_path(st, PathBuf::from(path));
        } else {
            let mut i = first_end + 1;
            while i < buf.len() {
                if buf[i] == 0 {
                    i += 1;
                    continue;
                }
                let end = buf[i..]
                    .iter()
                    .position(|&c| c == 0)
                    .map(|p| i + p)
                    .unwrap_or(buf.len());
                let name = String::from_utf16_lossy(&buf[i..end]);
                add_path(st, PathBuf::from(&dir).join(name));
                i = end + 1;
            }
        }
    }
}

unsafe fn pick_folder(st: &mut State) {
    let title = to_wide("Select a folder to shred");
    let mut bi: BROWSEINFOW = std::mem::zeroed();
    bi.hwndOwner = st.hwnd;
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_STATUSTEXT;

    let pidl = SHBrowseForFolderW(&bi);
    if pidl.is_null() {
        return;
    }
    let mut path_buf = [0u16; 1024];
    if SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != FALSE {
        let path = String::from_utf16_lossy(&path_buf);
        if !path.is_empty() {
            add_path(st, PathBuf::from(path));
        }
    }
    CoTaskMemFree(pidl as *const c_void);
}

/// Fill + border + centered label for an owner-drawn dark button. Shared by
/// the main window and the sanitize dialog.
unsafe fn paint_button(
    hdc: HDC,
    r: RECT,
    pressed: bool,
    danger: bool,
    title: &[u16],
    font: HGDIOBJ,
) {
    let (fill, border) = if danger {
        if pressed {
            (C_SHRED_PRESSED, C_SHRED_BORDER)
        } else {
            (C_SHRED, C_SHRED_BORDER)
        }
    } else if pressed {
        (C_BTN_PRESSED, C_BTN_BORDER)
    } else {
        (C_BTN, C_BTN_BORDER)
    };
    let inner = RECT {
        left: r.left + 1,
        top: r.top + 1,
        right: r.right - 1,
        bottom: r.bottom - 1,
    };
    let brush = CreateSolidBrush(fill);
    FillRect(hdc, &inner, brush);
    DeleteObject(brush as HGDIOBJ);
    let bbrush = CreateSolidBrush(border);
    FrameRect(
        hdc,
        &RECT {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        },
        bbrush,
    );
    DeleteObject(bbrush as HGDIOBJ);
    let old = SelectObject(hdc, font);
    SetBkMode(hdc, BK_MODE_TRANSPARENT);
    SetTextColor(hdc, C_TEXT);
    let mut tr = r;
    DrawTextW(
        hdc,
        title.as_ptr(),
        title.len() as i32,
        &mut tr,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
    );
    SelectObject(hdc, old);
}

// ---------------------------------------------------------------------------
// Window proc
// ---------------------------------------------------------------------------

unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: usize, lp: LPARAM) -> LRESULT {
    let mut result: LRESULT = 0;
    let mut handled = false;
    let mut st = state_of(hwnd);

    match msg {
        WM_DROPFILES => {
            let hdrop = wp as HANDLE;
            let count = DragQueryFileW(hdrop, u32::MAX, std::ptr::null_mut(), 0);
            let mut buf = [0u16; 1024];
            for i in 0..count {
                let n = DragQueryFileW(hdrop, i, buf.as_mut_ptr(), buf.len() as u32);
                if n > 0 {
                    let path = String::from_utf16_lossy(&buf[..n as usize]);
                    if let Some(s) = st.as_mut() {
                        add_path(s, PathBuf::from(path));
                    }
                }
            }
            DragFinish(hdrop);
            handled = true;
        }
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            // While a synchronous crypto run is pumping messages, block the
            // destructive/long actions so they cannot interleave with it.
            if CRYPTO_BUSY.load(Ordering::Relaxed)
                && matches!(
                    id,
                    IDC_SHRED
                        | IDC_WIPE
                        | IDC_SANITIZE
                        | IDC_ENCRYPT
                        | IDC_DECRYPT
                        | IDC_CRYPTO_ERASE
                        | IDC_BUNDLE
                        | IDC_UNBUNDLE
                )
            {
                if let Some(st) = st {
                    set_status(st, "Crypto operation in progress — please wait.");
                }
                handled = true;
            } else if let Some(st) = st {
                match id {
                    IDC_ADD_FILES => pick_files(st),
                    IDC_ADD_FOLDER => pick_folder(st),
                    IDC_REMOVE => {
                        let sel = SendMessageW(st.list, LB_GETCURSEL, 0, 0);
                        if sel >= 0 && (sel as usize) < st.files.len() {
                            st.files.remove(sel as usize);
                            refresh_list(st);
                        }
                        handled = true;
                    }
                    IDC_CLEAR => {
                        st.files.clear();
                        refresh_list(st);
                        handled = true;
                    }
                    IDC_SHRED => {
                        start_shred(st);
                        handled = true;
                    }
                    IDC_WIPE => {
                        start_wipe(st);
                        handled = true;
                    }
                    IDC_CANCEL => {
                        if let Some(c) = &st.cancel {
                            c.store(true, Ordering::Relaxed);
                        }
                        handled = true;
                    }
                    IDC_HELP => {
                        show_help(hwnd);
                        handled = true;
                    }
                    IDC_SANITIZE => {
                        open_sanitize_dialog(hwnd);
                        handled = true;
                    }
                    IDC_ENCRYPT => {
                        gui_encrypt(st);
                        handled = true;
                    }
                    IDC_DECRYPT => {
                        gui_decrypt(st);
                        handled = true;
                    }
                    IDC_CRYPTO_ERASE => {
                        gui_crypto_erase(st);
                        handled = true;
                    }
                    IDC_BUNDLE => {
                        gui_bundle(st);
                        handled = true;
                    }
                    IDC_UNBUNDLE => {
                        gui_unbundle(st);
                        handled = true;
                    }
                    IDC_SAVE_REPORT => {
                        save_report_dialog(st);
                        handled = true;
                    }
                    IDM_TRAY_SHOW => {
                        ShowWindow(hwnd, SW_RESTORE);
                        SetForegroundWindow(hwnd);
                        handled = true;
                    }
                    IDM_TRAY_EXIT => {
                        DestroyWindow(hwnd);
                        handled = true;
                    }
                    _ => {}
                }
            }
        }
        WM_TRAY => {
            // Right-click the tray icon: popup menu (Show / Exit).
            if wp as u32 == WM_RBUTTONUP && st.is_some() {
                let menu = CreatePopupMenu();
                if !menu.is_null() {
                    let show = to_wide("Show ShredWin");
                    let exit = to_wide("Exit");
                    AppendMenuW(menu, MF_STRING, IDM_TRAY_SHOW as usize, show.as_ptr());
                    AppendMenuW(menu, MF_STRING, IDM_TRAY_EXIT as usize, exit.as_ptr());
                    let mut pt = POINT { x: 0, y: 0 };
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, std::ptr::null());
                    DestroyMenu(menu);
                }
            }
            handled = true;
        }
        WM_TIMER => {
            if let Some(st) = st {
                if wp == IDT_RAM_TIMER {
                    update_ram(st);
                } else {
                    drain_events(st);
                    update_ram(st);
                }
            }
            handled = true;
        }
        WM_DRAWITEM => {
            let dis = &*(lp as *const DRAWITEMSTRUCT);
            let hdc = dis.hDC;
            // Owner-draw quirks (verified empirically): listbox items send
            // parent-client-coordinate rects; buttons send item-window-LOCAL
            // rects with a DC whose origin is the button itself. Owner-draw
            // buttons also carry itemID 0, and runtime CtlType is inverted
            // vs. the SDK defines (listbox=2, button=4) — discriminate by
            // hwndItem instead of CtlType.
            let is_list = st.as_ref().is_some_and(|s| dis.hwndItem == s.list);
            let r = if is_list {
                let mut pts = [
                    POINT {
                        x: dis.rcItem.left,
                        y: dis.rcItem.top,
                    },
                    POINT {
                        x: dis.rcItem.right,
                        y: dis.rcItem.bottom,
                    },
                ];
                unsafe {
                    windows_sys::Win32::Graphics::Gdi::MapWindowPoints(
                        dis.hwndItem,
                        hwnd,
                        pts.as_mut_ptr(),
                        2,
                    );
                }
                RECT {
                    left: pts[0].x,
                    top: pts[0].y,
                    right: pts[1].x,
                    bottom: pts[1].y,
                }
            } else {
                dis.rcItem
            };
            if !is_list {
                let pressed = dis.itemState & ODS_SELECTED != 0;
                let danger = dis.hwndItem == GetDlgItem(hwnd, IDC_SHRED)
                    || dis.hwndItem == GetDlgItem(hwnd, IDC_SANITIZE)
                    || dis.hwndItem == GetDlgItem(hwnd, IDC_CRYPTO_ERASE);
                if let Some(st) = st {
                    let title = window_text(dis.hwndItem);
                    paint_button(hdc, r, pressed, danger, &title, st.font);
                }
            } else {
                let bg = if dis.itemID % 2 == 1 {
                    C_LIST_ALT
                } else {
                    C_LIST_BG
                };
                let brush = CreateSolidBrush(bg);
                FillRect(hdc, &r, brush);
                DeleteObject(brush as HGDIOBJ);
                if let Some(st) = st {
                    let text = list_item_text(dis.hwndItem, dis.itemID as i32);
                    let old = SelectObject(hdc, st.font);
                    SetBkMode(hdc, BK_MODE_TRANSPARENT);
                    SetTextColor(hdc, C_TEXT);
                    let s = text;
                    let mut tr = RECT {
                        left: r.left + 6,
                        top: r.top,
                        right: r.right - 4,
                        bottom: r.bottom,
                    };
                    DrawTextW(
                        hdc,
                        s.as_ptr(),
                        s.len() as i32,
                        &mut tr,
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                    SelectObject(hdc, old);
                }
            }
            result = 1;
            handled = true;
        }
        WM_MEASUREITEM => {
            let mi = &mut *(lp as *mut MEASUREITEMSTRUCT);
            mi.itemHeight = 22;
            result = 1;
            handled = true;
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wp as HDC;
            SetTextColor(hdc, C_TEXT);
            SetBkColor(hdc, C_BG);
            result = match st {
                Some(s) => s.bg_brush as isize,
                None => GetStockObject(9) as isize, // WHITE_BRUSH fallback
            };
            handled = true;
        }
        WM_CTLCOLORBTN => {
            // BS_AUTOCHECKBOX draws its label through this message: keep it
            // light-on-dark like the rest of the UI.
            let hdc = wp as HDC;
            SetTextColor(hdc, C_TEXT);
            SetBkColor(hdc, C_BG);
            result = match st {
                Some(s) => s.bg_brush as isize,
                None => GetStockObject(9) as isize,
            };
            handled = true;
        }
        WM_CTLCOLORLISTBOX => {
            // dark background for the empty area below owner-drawn items
            let hdc = wp as HDC;
            SetTextColor(hdc, C_TEXT);
            SetBkColor(hdc, C_LIST_BG);
            result = match st {
                Some(s) => s.list_bg_brush as isize,
                None => GetStockObject(9) as isize,
            };
            handled = true;
        }
        WM_DESTROY => {
            KillTimer(hwnd, IDT_TIMER);
            KillTimer(hwnd, IDT_RAM_TIMER);
            remove_tray_icon(hwnd);
            if let Some(st) = st {
                save_settings(st);
            }
            PostQuitMessage(0);
            result = 0;
            handled = true;
        }
        _ => {}
    }

    if handled {
        result
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

pub fn run(paths: &[PathBuf]) {
    // Startup housekeeping: a force-killed wipe leaves `.shredwin_*.tmp`
    // files on volume roots; sweep them once at launch (best-effort, silent).
    crate::win32fs::sweep_wipe_temps();

    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let class_name = to_wide("ShredWinMain");
        let bg_brush = CreateSolidBrush(C_BG);

        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: LoadIconW(std::ptr::null_mut(), mi_resource(IDI_ICON)),
            hCursor: LoadCursorW(std::ptr::null_mut(), mi_resource(IDC_ARROW as i32)),
            hbrBackground: bg_brush,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        RegisterClassExW(&wc);

        // Client area 560 x 598 (button rows + eco checkbox + Save Report).
        let mut wr = RECT {
            left: 0,
            top: 0,
            right: 560,
            bottom: 598,
        };
        let base_style = WS_OVERLAPPEDWINDOW & !WS_MAXIMIZEBOX;
        AdjustWindowRectEx(&mut wr, base_style, 0, WS_EX_WINDOWEDGE);
        let w = wr.right - wr.left;
        let h = wr.bottom - wr.top;

        let title = to_wide("ShredWin");
        // Restore the last window position (registry); fall back to default.
        let (saved_method, saved_eco, saved_pos) = load_settings();
        let (px, py) = saved_pos.unwrap_or((CW_USEDEFAULT, CW_USEDEFAULT));
        let hwnd = CreateWindowExW(
            WS_EX_WINDOWEDGE,
            class_name.as_ptr(),
            title.as_ptr(),
            base_style,
            px,
            py,
            w,
            h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            return;
        }

        // Dark titlebar.
        let dark: i32 = 1;
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            &dark as *const i32 as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );

        let font = CreateFontW(
            20,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            DEFAULT_PITCH as u32,
            to_wide("Segoe UI").as_ptr(),
        );

        // State lives for the whole process (leaked on purpose).
        let list_bg_brush = CreateSolidBrush(C_LIST_BG);
        let state = Box::new(State {
            hwnd,
            list: std::ptr::null_mut(),
            combo: std::ptr::null_mut(),
            progress: std::ptr::null_mut(),
            status: std::ptr::null_mut(),
            badge: std::ptr::null_mut(),
            ram: std::ptr::null_mut(),
            eco: std::ptr::null_mut(),
            font,
            bg_brush: bg_brush as HGDIOBJ,
            list_bg_brush: list_bg_brush as HGDIOBJ,
            files: paths.to_vec(),
            job: None,
            cancel: None,
            done: 0,
            total: 0,
            last_ram: String::new(),
            last_status: String::new(),
            cur_name: String::new(),
            cur_target: 0,
            bytes_at_start: 0,
            started: None,
            last_report: None,
            bitlocker: HashMap::new(),
        });
        let state_ptr: *mut State = Box::leak(state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        let s = &mut *state_ptr;

        // ---- controls ----
        let button = |text: &str, id: i32, x: i32, y: i32, bw: i32, bh: i32| -> HWND {
            let t = to_wide(text);
            CreateWindowExW(
                0,
                to_wide("BUTTON").as_ptr(),
                t.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                x,
                y,
                bw,
                bh,
                hwnd,
                id as HANDLE,
                hinst,
                std::ptr::null_mut(),
            )
        };
        let label = |text: &str, x: i32, y: i32, lw: i32, id: i32| -> HWND {
            let t = to_wide(text);
            CreateWindowExW(
                0,
                to_wide("STATIC").as_ptr(),
                t.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                x,
                y,
                lw,
                20,
                hwnd,
                id as HANDLE,
                hinst,
                std::ptr::null_mut(),
            )
        };

        label("Targets", 12, 8, 90, 0);
        s.badge = label("—", 100, 8, 324, IDC_DRIVE_BADGE);
        s.ram = label("RAM —", 436, 8, 112, IDC_RAM);
        s.list = CreateWindowExW(
            0,
            to_wide("LISTBOX").as_ptr(),
            std::ptr::null(),
            WS_CHILD
                | WS_VISIBLE
                | WS_VSCROLL
                | WS_TABSTOP
                | LBS_OWNERDRAWFIXED
                | LBS_NOINTEGRALHEIGHT
                | LBS_DISABLENOSCROLL
                | LBS_HASSTRINGS,
            12,
            30,
            536,
            260,
            hwnd,
            IDC_LIST as HANDLE,
            hinst,
            std::ptr::null_mut(),
        );
        SendMessageW(s.list, LB_SETITEMHEIGHT, 0, 22);

        button("Add Files", IDC_ADD_FILES, 12, 298, 122, 32);
        button("Add Folder", IDC_ADD_FOLDER, 142, 298, 136, 32);
        button("Remove", IDC_REMOVE, 286, 298, 106, 32);
        button("Clear", IDC_CLEAR, 400, 298, 98, 32);
        button("?", IDC_HELP, 506, 298, 38, 32);

        label("Method", 12, 344, 60, 0);
        s.combo = CreateWindowExW(
            0,
            to_wide("COMBOBOX").as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
            74,
            340,
            236,
            300,
            hwnd,
            IDC_COMBO as HANDLE,
            hinst,
            std::ptr::null_mut(),
        );
        for m in [
            crate::shred::Method::Zero,
            crate::shred::Method::Dod,
            crate::shred::Method::Schneier,
            crate::shred::Method::Gutmann,
        ] {
            let t = to_wide(m.label());
            SendMessageW(s.combo, CB_ADDSTRING, 0, t.as_ptr() as isize);
        }
        SendMessageW(s.combo, CB_SETCURSEL, saved_method.unwrap_or(1) as usize, 0);

        s.status = label("Ready", 316, 344, 232, IDC_STATUS);

        s.progress = CreateWindowExW(
            0,
            to_wide("msctls_progress32").as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE,
            12,
            382,
            536,
            16,
            hwnd,
            IDC_PROGRESS as HANDLE,
            hinst,
            std::ptr::null_mut(),
        );
        SendMessageW(s.progress, PBM_SETRANGE32, 0, 1);
        SendMessageW(s.progress, PBM_SETPOS, 0, 0);
        SetWindowSubclass(s.progress, Some(progress_subproc), 0, 0);

        button("SHRED", IDC_SHRED, 12, 432, 200, 38);
        button("Wipe Free Space", IDC_WIPE, 220, 432, 150, 38);
        button("Sanitize…", IDC_SANITIZE, 378, 432, 100, 38);
        button("Cancel", IDC_CANCEL, 486, 432, 62, 38);
        button("Encrypt…", IDC_ENCRYPT, 12, 478, 168, 38);
        button("Decrypt…", IDC_DECRYPT, 188, 478, 168, 38);
        button("Crypto-erase…", IDC_CRYPTO_ERASE, 364, 478, 184, 38);
        button("Bundle…", IDC_BUNDLE, 12, 520, 168, 38);
        button("Unbundle…", IDC_UNBUNDLE, 188, 520, 168, 38);

        // Eco / Low-CPU mode checkbox (themed via the v6 manifest; colored
        // by WM_CTLCOLORBTN in the window proc). Width leaves room for the
        // Save Report button on the same row.
        let eco_text = to_wide("Eco / Low-CPU mode");
        s.eco = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            eco_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            12,
            566,
            236,
            22,
            hwnd,
            IDC_ECO as HANDLE,
            hinst,
            std::ptr::null_mut(),
        );
        if saved_eco == Some(true) {
            SendMessageW(s.eco, BM_CHECK, 0, 0);
        }
        button("Save Report…", IDC_SAVE_REPORT, 400, 566, 148, 22);

        // font pass
        for id in [
            IDC_ADD_FILES,
            IDC_ADD_FOLDER,
            IDC_REMOVE,
            IDC_CLEAR,
            IDC_SHRED,
            IDC_WIPE,
            IDC_CANCEL,
            IDC_HELP,
            IDC_SANITIZE,
            IDC_ENCRYPT,
            IDC_DECRYPT,
            IDC_CRYPTO_ERASE,
            IDC_BUNDLE,
            IDC_UNBUNDLE,
            IDC_ECO,
            IDC_SAVE_REPORT,
        ] {
            let child = GetDlgItem(hwnd, id);
            if !child.is_null() {
                SendMessageW(child, WM_SETFONT, font as usize, TRUE as isize);
            }
        }
        for c in [s.list, s.combo, s.status] {
            SendMessageW(c, WM_SETFONT, font as usize, TRUE as isize);
        }
        // statics get the font too
        let mut child = GetWindow(hwnd, 5); // GW_CHILD
        while !child.is_null() {
            SendMessageW(child, WM_SETFONT, font as usize, TRUE as isize);
            child = GetWindow(child, 2); // GW_HWNDNEXT
        }

        // drag and drop
        DragAcceptFiles(hwnd, 1);

        if !s.files.is_empty() {
            refresh_list(s);
        }

        ShowWindow(hwnd, SW_SHOWDEFAULT);
        UpdateWindow(hwnd);

        // Tray icon: right-click menu (Show / Exit). Closing the window quits
        // and removes the icon; while running, the icon offers one-click
        // restore when the window is minimized or buried.
        add_tray_icon(hwnd);

        // Live RAM readout: 500 ms tick, always on (the 150 ms job timer
        // also refreshes it while a shred/wipe runs).
        SetTimer(hwnd, IDT_RAM_TIMER, 500, None);
        update_ram(s);

        // message loop
        let mut msg: MSG = std::mem::zeroed();
        while windows_sys::Win32::UI::WindowsAndMessaging::GetMessageW(
            &mut msg,
            std::ptr::null_mut(),
            0,
            0,
        ) > 0
        {
            DispatchMessageW(&msg);
        }
    }
}

// ---------------------------------------------------------------------------
// Drive Sanitize dialog — modal, dark, typed confirmation. Opens \\.\Physical
// Drive handles through crate::sanitize; the Sanitize click only records the
// choice here, the caller executes the command afterwards.
// ---------------------------------------------------------------------------

struct SndState {
    hwnd: HWND,
    list: HWND,
    combo: HWND,
    edit: HWND,
    status: HWND,
    font: HGDIOBJ,
    bg_brush: HGDIOBJ,
    list_bg_brush: HGDIOBJ,
    drives: Vec<crate::sanitize::PhysicalDrive>,
    done: bool,
    pick: Option<(u32, crate::sanitize::SanitizeAction)>,
}

fn snd_state_of(hwnd: HWND) -> Option<&'static mut SndState> {
    unsafe {
        let p = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut SndState;
        if p.is_null() {
            None
        } else {
            Some(&mut *p)
        }
    }
}

fn set_snd_status(st: &SndState, text: &str) {
    let w = to_wide(text);
    unsafe {
        SetWindowTextW(st.status, w.as_ptr());
    }
}

fn edit_text(hwnd: HWND) -> String {
    unsafe {
        let len = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW(hwnd);
        let mut buf = vec![0u16; len as usize + 2];
        let n = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW(
            hwnd,
            buf.as_mut_ptr(),
            buf.len() as i32,
        );
        buf.truncate(n.max(0) as usize);
        String::from_utf16_lossy(&buf).trim().to_string()
    }
}

/// Supported actions for a drive, in priority order (crypto first).
fn supported_actions(d: &crate::sanitize::PhysicalDrive) -> Vec<crate::sanitize::SanitizeAction> {
    let mut v = Vec::new();
    if d.protocol == crate::sanitize::Protocol::Nvme {
        if d.caps.crypto {
            v.push(crate::sanitize::SanitizeAction::CryptoScramble);
        }
        if d.caps.block {
            v.push(crate::sanitize::SanitizeAction::BlockErase);
        }
    }
    v
}

/// Repopulate the operation combo from the currently selected drive.
fn sync_action_combo(st: &mut SndState) {
    unsafe {
        SendMessageW(st.combo, CB_RESETCONTENT, 0, 0);
    }
    let sel = unsafe { SendMessageW(st.list, LB_GETCURSEL, 0, 0) };
    if sel < 0 || (sel as usize) >= st.drives.len() {
        let t = to_wide("— no drive selected —");
        unsafe {
            SendMessageW(st.combo, CB_ADDSTRING, 0, t.as_ptr() as isize);
            SendMessageW(st.combo, CB_SETCURSEL, 0, 0);
        }
        return;
    }
    let d = &st.drives[sel as usize];
    let acts = supported_actions(d);
    if acts.is_empty() {
        let msg = if d.protocol == crate::sanitize::Protocol::Nvme {
            "no sanitize capability"
        } else {
            "N/A — not NVMe"
        };
        let t = to_wide(msg);
        unsafe {
            SendMessageW(st.combo, CB_ADDSTRING, 0, t.as_ptr() as isize);
            SendMessageW(st.combo, CB_SETCURSEL, 0, 0);
        }
        set_snd_status(st, &format!("PhysicalDrive{}: {}", d.number, msg));
        return;
    }
    for a in &acts {
        let t = to_wide(a.name());
        unsafe {
            SendMessageW(st.combo, CB_ADDSTRING, 0, t.as_ptr() as isize);
        }
    }
    unsafe {
        SendMessageW(st.combo, CB_SETCURSEL, 0, 0);
    }
    let model = if d.model.is_empty() {
        "(unknown model)".to_string()
    } else {
        d.model.clone()
    };
    set_snd_status(
        st,
        &format!(
            "PhysicalDrive{} · {} · capabilities: {}",
            d.number,
            model,
            d.caps.describe()
        ),
    );
}

/// Validate inputs; on success record the pick and close the dialog.
fn try_sanitize(st: &mut SndState) {
    let sel = unsafe { SendMessageW(st.list, LB_GETCURSEL, 0, 0) };
    if sel < 0 || (sel as usize) >= st.drives.len() {
        set_snd_status(st, "Select a drive first.");
        return;
    }
    let (number, protocol, acts) = {
        let d = &st.drives[sel as usize];
        (d.number, d.protocol, supported_actions(d))
    };
    if acts.is_empty() {
        set_snd_status(
            st,
            if protocol == crate::sanitize::Protocol::Nvme {
                "This drive reports no sanitize capability."
            } else {
                "This drive is not NVMe — NVMe Sanitize does not apply."
            },
        );
        return;
    }
    if edit_text(st.edit) != "SANITIZE" {
        set_snd_status(st, "Type SANITIZE (exact, case-sensitive) to confirm.");
        return;
    }
    let csel = unsafe { SendMessageW(st.combo, CB_GETCURSEL, 0, 0) };
    let action = match acts.get(csel.max(0) as usize) {
        Some(a) => *a,
        None => {
            set_snd_status(st, "Pick an operation.");
            return;
        }
    };
    st.pick = Some((number, action));
    unsafe {
        DestroyWindow(st.hwnd);
    }
}

unsafe extern "system" fn snd_proc(hwnd: HWND, msg: u32, wp: usize, lp: LPARAM) -> LRESULT {
    let mut result: LRESULT = 0;
    let mut handled = false;
    let st = snd_state_of(hwnd);
    match msg {
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            if let Some(st) = st {
                match id {
                    IDC_SND_LIST | IDC_SND_COMBO => {
                        sync_action_combo(st);
                        handled = true;
                    }
                    IDC_SND_GO => {
                        try_sanitize(st);
                        handled = true;
                    }
                    IDC_SND_CANCEL => {
                        DestroyWindow(hwnd);
                        handled = true;
                    }
                    _ => {}
                }
            }
        }
        WM_DRAWITEM => {
            let dis = &*(lp as *const DRAWITEMSTRUCT);
            if let Some(st) = st {
                let pressed = dis.itemState & ODS_SELECTED != 0;
                let danger = dis.hwndItem == GetDlgItem(hwnd, IDC_SND_GO);
                let title = window_text(dis.hwndItem);
                paint_button(dis.hDC, dis.rcItem, pressed, danger, &title, st.font);
            }
            result = 1;
            handled = true;
        }
        WM_MEASUREITEM => {
            let mi = &mut *(lp as *mut MEASUREITEMSTRUCT);
            mi.itemHeight = 22;
            result = 1;
            handled = true;
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wp as HDC;
            SetTextColor(hdc, C_TEXT);
            SetBkColor(hdc, C_BG);
            result = match st {
                Some(s) => s.bg_brush as isize,
                None => GetStockObject(9) as isize, // WHITE_BRUSH fallback
            };
            handled = true;
        }
        WM_CTLCOLORLISTBOX => {
            let hdc = wp as HDC;
            SetTextColor(hdc, C_TEXT);
            SetBkColor(hdc, C_LIST_BG);
            result = match st {
                Some(s) => s.list_bg_brush as isize,
                None => GetStockObject(9) as isize,
            };
            handled = true;
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            handled = true;
        }
        WM_DESTROY => {
            if let Some(st) = st {
                st.done = true;
            }
            handled = true;
        }
        _ => {}
    }
    if handled {
        result
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

/// Build and run the modal dialog; returns the chosen (drive, action) or None.
unsafe fn sanitize_dialog_run(
    parent: HWND,
    drives: Vec<crate::sanitize::PhysicalDrive>,
) -> Option<(u32, crate::sanitize::SanitizeAction)> {
    let hinst = GetModuleHandleW(std::ptr::null());
    let class_name = to_wide("ShredWinSanitize");
    let bg = CreateSolidBrush(C_BG);
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(snd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: LoadIconW(std::ptr::null_mut(), mi_resource(IDI_ICON)),
        hCursor: LoadCursorW(std::ptr::null_mut(), mi_resource(IDC_ARROW as i32)),
        hbrBackground: bg,
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: std::ptr::null_mut(),
    };
    RegisterClassExW(&wc);

    // Client area 560 x 416, centered on the parent.
    let mut wr = RECT {
        left: 0,
        top: 0,
        right: 560,
        bottom: 416,
    };
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
    AdjustWindowRectEx(&mut wr, style, 0, 0);
    let dw = wr.right - wr.left;
    let dh = wr.bottom - wr.top;
    let mut pr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    GetWindowRect(parent, &mut pr);
    let x = (pr.left + pr.right) / 2 - dw / 2;
    let y = (pr.top + pr.bottom) / 2 - dh / 2;

    let dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        class_name.as_ptr(),
        to_wide("Drive Sanitize").as_ptr(),
        style,
        x,
        y,
        dw,
        dh,
        parent,
        std::ptr::null_mut(),
        hinst,
        std::ptr::null_mut(),
    );
    if dlg.is_null() {
        return None;
    }
    let dark: i32 = 1;
    DwmSetWindowAttribute(
        dlg,
        DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
        &dark as *const i32 as *const c_void,
        std::mem::size_of::<i32>() as u32,
    );

    let font = CreateFontW(
        20,
        0,
        0,
        0,
        400,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        DEFAULT_PITCH as u32,
        to_wide("Segoe UI").as_ptr(),
    );
    let list_bg = CreateSolidBrush(C_LIST_BG);
    let st = Box::new(SndState {
        hwnd: dlg,
        list: std::ptr::null_mut(),
        combo: std::ptr::null_mut(),
        edit: std::ptr::null_mut(),
        status: std::ptr::null_mut(),
        font,
        bg_brush: bg as HGDIOBJ,
        list_bg_brush: list_bg as HGDIOBJ,
        drives,
        done: false,
        pick: None,
    });
    let st_ptr: *mut SndState = Box::leak(st);
    SetWindowLongPtrW(dlg, GWLP_USERDATA, st_ptr as isize);
    let s = &mut *st_ptr;

    let static_text = |text: &str, x: i32, y: i32, w: i32, h: i32| -> HWND {
        let t = to_wide(text);
        CreateWindowExW(
            0,
            to_wide("STATIC").as_ptr(),
            t.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            x,
            y,
            w,
            h,
            dlg,
            0 as HANDLE,
            hinst,
            std::ptr::null_mut(),
        )
    };

    static_text(
        "IRREVERSIBLE — whole-drive destruction. Sanitize commands the drive's own firmware to erase the ENTIRE physical disk: every partition, every file, unrecoverable. If this drive holds Windows or your data, it is gone. Sanitize continues inside the drive after this window closes.",
        12,
        12,
        536,
        90,
    );
    static_text("Drive", 12, 108, 200, 20);
    s.list = CreateWindowExW(
        0,
        to_wide("LISTBOX").as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP | LBS_HASSTRINGS,
        12,
        130,
        536,
        118,
        dlg,
        IDC_SND_LIST as HANDLE,
        hinst,
        std::ptr::null_mut(),
    );
    for d in &s.drives {
        let t = to_wide(&crate::sanitize::format_drive(d));
        SendMessageW(s.list, LB_ADDSTRING, 0, t.as_ptr() as isize);
    }

    static_text("Operation", 12, 258, 90, 20);
    s.combo = CreateWindowExW(
        0,
        to_wide("COMBOBOX").as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL,
        106,
        254,
        250,
        320,
        dlg,
        IDC_SND_COMBO as HANDLE,
        hinst,
        std::ptr::null_mut(),
    );

    static_text("Type SANITIZE to confirm:", 12, 296, 240, 20);
    s.edit = CreateWindowExW(
        0,
        to_wide("EDIT").as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        256,
        292,
        140,
        26,
        dlg,
        IDC_SND_EDIT as HANDLE,
        hinst,
        std::ptr::null_mut(),
    );

    s.status = CreateWindowExW(
        0,
        to_wide("STATIC").as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE,
        12,
        330,
        536,
        20,
        dlg,
        IDC_SND_STATUS as HANDLE,
        hinst,
        std::ptr::null_mut(),
    );

    let mk_btn = |text: &str, id: i32, x: i32, w: i32| -> HWND {
        let t = to_wide(text);
        CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            t.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
            x,
            368,
            w,
            34,
            dlg,
            id as HANDLE,
            hinst,
            std::ptr::null_mut(),
        )
    };
    let go = mk_btn("Sanitize", IDC_SND_GO, 330, 110);
    let cancel = mk_btn("Cancel", IDC_SND_CANCEL, 448, 100);

    // font pass: buttons, list, combo, edit, status, then any remaining statics
    for c in [s.list, s.combo, s.edit, s.status, go, cancel] {
        SendMessageW(c, WM_SETFONT, font as usize, TRUE as isize);
    }
    let mut child = GetWindow(dlg, 5); // GW_CHILD
    while !child.is_null() {
        SendMessageW(child, WM_SETFONT, font as usize, TRUE as isize);
        child = GetWindow(child, 2); // GW_HWNDNEXT
    }

    if !s.drives.is_empty() {
        SendMessageW(s.list, LB_SETCURSEL, 0, 0);
    }
    sync_action_combo(s);

    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);

    // Nested modal loop (the parent window is disabled by the caller).
    // `done` is flipped by the dialog proc through the raw pointer, which
    // clippy cannot see, so the immutable-condition lint is a false positive.
    #[allow(clippy::while_immutable_condition)]
    while !(*st_ptr).done {
        let mut msg: MSG = std::mem::zeroed();
        if windows_sys::Win32::UI::WindowsAndMessaging::GetMessageW(
            &mut msg,
            std::ptr::null_mut(),
            0,
            0,
        ) <= 0
        {
            break;
        }
        DispatchMessageW(&msg);
    }
    (*st_ptr).pick.take()
}

/// Enumerate drives, run the dialog, then execute the chosen sanitize command.
fn open_sanitize_dialog(parent: HWND) {
    let drives = crate::sanitize::list();
    if drives.is_empty() {
        let m = to_wide(
            "No physical drives could be opened — ShredWin needs administrator rights for drive sanitize.",
        );
        unsafe {
            MessageBoxW(
                parent,
                m.as_ptr(),
                to_wide("ShredWin").as_ptr(),
                MB_OK | MB_ICONWARNING,
            );
        }
        return;
    }
    let pick = unsafe {
        // Disable parent input while the dialog is open. (EnableWindow lives
        // behind an extra windows-sys feature; WS_DISABLED does the same job.)
        let style = GetWindowLongPtrW(parent, GWL_STYLE);
        SetWindowLongPtrW(parent, GWL_STYLE, style | WS_DISABLED as isize);
        let pick = sanitize_dialog_run(parent, drives);
        SetWindowLongPtrW(parent, GWL_STYLE, style);
        SetForegroundWindow(parent);
        pick
    };
    if let Some((number, action)) = pick {
        let (msg, ok) = match crate::sanitize::sanitize(number, action) {
            Ok(msg) => (msg, true),
            Err(e) => (format!("sanitize failed: {e}"), false),
        };
        let m = to_wide(&msg);
        let flags = MB_OK
            | if ok {
                MB_ICONINFORMATION
            } else {
                MB_ICONWARNING
            };
        unsafe {
            MessageBoxW(
                parent,
                m.as_ptr(),
                to_wide("Drive Sanitize").as_ptr(),
                flags,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Crypto actions — Encrypt / Decrypt / Crypto-erase over the queued targets.
// Runs synchronously on the UI thread (same flow as sanitize); messages are
// pumped between files so the window keeps repainting, and CRYPTO_BUSY blocks
// the other long/destructive actions while it runs.
// ---------------------------------------------------------------------------

static CRYPTO_BUSY: AtomicBool = AtomicBool::new(false);

/// Drain the message queue so repaints and timers keep running.
unsafe fn pump_messages() {
    let mut msg: MSG = std::mem::zeroed();
    while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

fn file_label(p: &std::path::Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| p.display().to_string())
}

unsafe fn show_crypto_result(hwnd: HWND, title: &str, msg: &str, ok: bool) {
    let m = to_wide(msg);
    let flags = MB_OK
        | if ok {
            MB_ICONINFORMATION
        } else {
            MB_ICONWARNING
        };
    MessageBoxW(hwnd, m.as_ptr(), to_wide(title).as_ptr(), flags);
}

unsafe fn gui_encrypt(st: &mut State) {
    if st.files.is_empty() {
        set_status(st, "Add files or folders first.");
        return;
    }
    let files = crate::shred::collect_files(&st.files);
    if files.is_empty() {
        set_status(st, "The targets contain no files.");
        return;
    }
    let pw = match ask_passphrase(
        st.hwnd,
        "Encrypt Files",
        "Enter a passphrase to encrypt these files into .swenc containers.\n\
         The originals are kept. There is NO recovery — if the passphrase\n\
         is lost, the encrypted data is gone.",
        true,
    ) {
        Some(p) => p,
        None => return,
    };
    CRYPTO_BUSY.store(true, Ordering::Relaxed);
    let n = files.len();
    let mut ok = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        set_status(
            st,
            &format!("Encrypting {} / {} — {}", i + 1, n, file_label(f)),
        );
        set_progress(st, i as i32, n as i32);
        pump_messages();
        match crate::crypto::encrypt_file(f, &pw) {
            Ok(_) => ok += 1,
            Err(e) => errors.push(format!("{}: {e}", f.display())),
        }
    }
    CRYPTO_BUSY.store(false, Ordering::Relaxed);
    set_progress(st, n as i32, n as i32);
    let summary = if errors.is_empty() {
        format!("Done — {ok} file(s) encrypted (.swenc), originals kept")
    } else {
        format!("Done — {ok} ok, {} failed", errors.len())
    };
    set_status(st, &summary);
    let msg = if errors.is_empty() {
        summary
    } else {
        format!("{summary}\n\n{}", errors.join("\n"))
    };
    show_crypto_result(st.hwnd, "Encrypt", &msg, errors.is_empty());
}

unsafe fn gui_decrypt(st: &mut State) {
    if st.files.is_empty() {
        set_status(st, "Add files or folders first.");
        return;
    }
    let files = crate::shred::collect_files(&st.files);
    if files.is_empty() {
        set_status(st, "The targets contain no files.");
        return;
    }
    let pw = match ask_passphrase(
        st.hwnd,
        "Decrypt Files",
        "Enter the passphrase for these .swenc containers.",
        false,
    ) {
        Some(p) => p,
        None => return,
    };
    CRYPTO_BUSY.store(true, Ordering::Relaxed);
    let n = files.len();
    let mut ok = 0usize;
    let mut skipped = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        set_status(
            st,
            &format!("Decrypting {} / {} — {}", i + 1, n, file_label(f)),
        );
        set_progress(st, i as i32, n as i32);
        pump_messages();
        if !crate::crypto::is_container(f) || crate::crypto::plain_path(f).exists() {
            skipped += 1;
            continue;
        }
        match crate::crypto::decrypt_file(f, &pw, None) {
            Ok(_) => ok += 1,
            Err(e) => errors.push(format!("{}: {e}", f.display())),
        }
    }
    CRYPTO_BUSY.store(false, Ordering::Relaxed);
    set_progress(st, n as i32, n as i32);
    let mut summary = format!("Done — {ok} decrypted");
    if skipped > 0 {
        summary.push_str(&format!(
            ", {skipped} skipped (not a container, or output exists)"
        ));
    }
    if !errors.is_empty() {
        summary.push_str(&format!(", {} failed", errors.len()));
    }
    set_status(st, &summary);
    let msg = if errors.is_empty() {
        summary
    } else {
        format!("{summary}\n\n{}", errors.join("\n"))
    };
    show_crypto_result(st.hwnd, "Decrypt", &msg, errors.is_empty());
}

unsafe fn gui_crypto_erase(st: &mut State) {
    if st.files.is_empty() {
        set_status(st, "Add files or folders first.");
        return;
    }
    let files = crate::shred::collect_files(&st.files);
    if files.is_empty() {
        set_status(st, "The targets contain no files.");
        return;
    }
    let n = files.len();
    let question = format!(
        "Crypto-erase {n} file{}?\n\n\
         Every file is overwritten with random data, then deleted.\n\
         This cannot be undone.",
        if n == 1 { "" } else { "s" }
    );
    if !confirm(st, &question) {
        return;
    }
    CRYPTO_BUSY.store(true, Ordering::Relaxed);
    let mut ok = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        set_status(
            st,
            &format!("Erasing {} / {} — {}", i + 1, n, file_label(f)),
        );
        set_progress(st, i as i32, n as i32);
        pump_messages();
        match crate::crypto::crypto_erase(f) {
            Ok(()) => {
                ok += 1;
                // Keep the queue honest: dropped entries are gone from disk.
                st.files.retain(|q| q != f);
            }
            Err(e) => errors.push(format!("{}: {e}", f.display())),
        }
    }
    CRYPTO_BUSY.store(false, Ordering::Relaxed);
    refresh_list(st);
    set_progress(st, n as i32, n as i32);
    let summary = if errors.is_empty() {
        format!("Done — {ok} file(s) crypto-erased")
    } else {
        format!("Done — {ok} ok, {} failed", errors.len())
    };
    set_status(st, &summary);
    let msg = if errors.is_empty() {
        summary
    } else {
        format!("{summary}\n\n{}", errors.join("\n"))
    };
    show_crypto_result(st.hwnd, "Crypto-erase", &msg, errors.is_empty());
}

// ---------------------------------------------------------------------------
// Bundle / Unbundle — pack the listed files & folders into one encrypted
// .swarc archive, or extract .swarc bundles into a chosen folder.
// ---------------------------------------------------------------------------

unsafe fn choose_folder(parent: HWND, title: &str) -> Option<PathBuf> {
    let t = to_wide(title);
    let mut bi: BROWSEINFOW = std::mem::zeroed();
    bi.hwndOwner = parent;
    bi.lpszTitle = t.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_STATUSTEXT;
    let pidl = SHBrowseForFolderW(&bi);
    if pidl.is_null() {
        return None;
    }
    let mut path_buf = [0u16; 1024];
    let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != FALSE;
    CoTaskMemFree(pidl as *const c_void);
    if !ok {
        return None;
    }
    let path = String::from_utf16_lossy(&path_buf);
    if path.is_empty() {
        return None;
    }
    Some(PathBuf::from(path))
}

unsafe fn gui_bundle(st: &mut State) {
    if st.files.is_empty() {
        set_status(st, "Add files or folders first.");
        return;
    }
    let out = crate::crypto::bundle_output_path(&st.files[0]);
    let pw = match ask_passphrase(
        st.hwnd,
        "Bundle Files",
        &format!(
            "Pack {} item(s) into one encrypted .swarc bundle.\n\
             Output: {}\n\n\
             The originals are kept. There is NO recovery — if the\n\
             passphrase is lost, the bundle is gone.",
            st.files.len(),
            out.display()
        ),
        true,
    ) {
        Some(p) => p,
        None => return,
    };
    CRYPTO_BUSY.store(true, Ordering::Relaxed);
    set_status(st, "Bundling…");
    set_progress(st, 0, 0);
    pump_messages();
    let result = crate::crypto::bundle_encrypt(&st.files, &out, &pw);
    CRYPTO_BUSY.store(false, Ordering::Relaxed);
    match result {
        Ok(()) => {
            set_status(st, &format!("Bundled into {}", out.display()));
            show_crypto_result(
                st.hwnd,
                "Bundle",
                &format!("Bundle created:\n{}", out.display()),
                true,
            );
        }
        Err(e) => {
            set_status(st, &format!("Bundle failed: {e}"));
            show_crypto_result(st.hwnd, "Bundle", &format!("Bundle failed:\n{e}"), false);
        }
    }
}

unsafe fn gui_unbundle(st: &mut State) {
    let mut bundles: Vec<PathBuf> = Vec::new();
    for f in &st.files {
        if crate::crypto::is_bundle(f) {
            bundles.push(f.clone());
        }
    }
    if bundles.is_empty() {
        set_status(st, "Add .swarc bundle files first.");
        return;
    }
    let pw = match ask_passphrase(
        st.hwnd,
        "Unbundle",
        "Enter the passphrase for the bundle(s).\n\
         Files are extracted into the folder you choose.",
        false,
    ) {
        Some(p) => p,
        None => return,
    };
    let dest = match choose_folder(st.hwnd, "Select a folder to extract into") {
        Some(d) => d,
        None => return,
    };
    CRYPTO_BUSY.store(true, Ordering::Relaxed);
    let n = bundles.len();
    let mut extracted = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (i, b) in bundles.iter().enumerate() {
        set_status(
            st,
            &format!("Unbundling {} / {} — {}", i + 1, n, file_label(b)),
        );
        set_progress(st, i as i32, n as i32);
        pump_messages();
        match crate::crypto::bundle_decrypt(b, &pw, &dest) {
            Ok(cnt) => extracted += cnt,
            Err(e) => errors.push(format!("{}: {e}", file_label(b))),
        }
    }
    CRYPTO_BUSY.store(false, Ordering::Relaxed);
    set_progress(st, n as i32, n as i32);
    let summary = if errors.is_empty() {
        format!(
            "Done — extracted {extracted} file(s) into {}",
            dest.display()
        )
    } else {
        format!(
            "Done — {extracted} file(s) extracted, {} bundle(s) failed",
            errors.len()
        )
    };
    set_status(st, &summary);
    let msg = if errors.is_empty() {
        summary
    } else {
        format!("{summary}\n\n{}", errors.join("\n"))
    };
    show_crypto_result(st.hwnd, "Unbundle", &msg, errors.is_empty());
}

// ---------------------------------------------------------------------------
// Passphrase dialog — modal, dark, masked input; optional second field that
// must match (encrypt). Returns the passphrase or None when cancelled.
// ---------------------------------------------------------------------------

struct PwState {
    edit1: HWND,
    edit2: HWND,
    status: HWND,
    font: HGDIOBJ,
    bg_brush: HGDIOBJ,
    confirm: bool,
    done: bool,
    result: Option<String>,
}

unsafe fn pw_state_of(hwnd: HWND) -> Option<&'static mut PwState> {
    let p = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut PwState;
    if p.is_null() {
        None
    } else {
        Some(&mut *p)
    }
}

fn set_pw_status(st: &PwState, text: &str) {
    let w = to_wide(text);
    unsafe {
        SetWindowTextW(st.status, w.as_ptr());
    }
}

/// Edit text without trimming — passphrases must survive verbatim.
unsafe fn edit_raw(hwnd: HWND) -> String {
    let len = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW(hwnd);
    let mut buf = vec![0u16; len as usize + 2];
    let n = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextW(
        hwnd,
        buf.as_mut_ptr(),
        buf.len() as i32,
    );
    buf.truncate(n.max(0) as usize);
    String::from_utf16_lossy(&buf)
}

unsafe extern "system" fn pw_proc(hwnd: HWND, msg: u32, wp: usize, lp: LPARAM) -> LRESULT {
    let mut result: LRESULT = 0;
    let mut handled = false;
    let st = pw_state_of(hwnd);
    match msg {
        WM_COMMAND => {
            let id = (wp & 0xFFFF) as i32;
            if let Some(st) = st {
                match id {
                    IDC_PW_OK => {
                        let p1 = edit_raw(st.edit1);
                        let p2 = edit_raw(st.edit2);
                        if p1.is_empty() {
                            set_pw_status(st, "Enter a passphrase.");
                        } else if st.confirm && p1 != p2 {
                            set_pw_status(st, "The two passphrases do not match.");
                        } else {
                            st.result = Some(p1);
                            DestroyWindow(hwnd);
                        }
                    }
                    IDC_PW_CANCEL => {
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
                handled = true;
            }
        }
        WM_DRAWITEM => {
            let dis = &*(lp as *const DRAWITEMSTRUCT);
            if let Some(st) = pw_state_of(hwnd) {
                let pressed = dis.itemState & ODS_SELECTED != 0;
                let title = window_text(dis.hwndItem);
                paint_button(dis.hDC, dis.rcItem, pressed, false, &title, st.font);
            }
            result = 1;
            handled = true;
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wp as HDC;
            SetTextColor(hdc, C_TEXT);
            SetBkColor(hdc, C_BG);
            result = match st {
                Some(s) => s.bg_brush as isize,
                None => GetStockObject(9) as isize,
            };
            handled = true;
        }
        WM_CTLCOLOREDIT => {
            let hdc = wp as HDC;
            SetTextColor(hdc, C_TEXT);
            SetBkColor(hdc, C_LIST_BG);
            result = match st {
                Some(s) => s.bg_brush as isize,
                None => GetStockObject(9) as isize,
            };
            handled = true;
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            handled = true;
        }
        WM_DESTROY => {
            if let Some(st) = st {
                st.done = true;
            }
            handled = true;
        }
        _ => {}
    }
    if handled {
        result
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

/// Open the passphrase dialog with the parent disabled, like the sanitize
/// dialog flow.
unsafe fn ask_passphrase(parent: HWND, title: &str, prompt: &str, confirm: bool) -> Option<String> {
    let style = GetWindowLongPtrW(parent, GWL_STYLE);
    SetWindowLongPtrW(parent, GWL_STYLE, style | WS_DISABLED as isize);
    let pw = passphrase_dialog(parent, title, prompt, confirm);
    SetWindowLongPtrW(parent, GWL_STYLE, style);
    SetForegroundWindow(parent);
    pw
}

unsafe fn passphrase_dialog(
    parent: HWND,
    title: &str,
    prompt: &str,
    confirm: bool,
) -> Option<String> {
    let hinst = GetModuleHandleW(std::ptr::null());
    let class_name = to_wide("ShredWinPassphrase");
    let bg = CreateSolidBrush(C_BG);
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(pw_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: LoadIconW(std::ptr::null_mut(), mi_resource(IDI_ICON)),
        hCursor: LoadCursorW(std::ptr::null_mut(), mi_resource(IDC_ARROW as i32)),
        hbrBackground: bg,
        lpszMenuName: std::ptr::null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: std::ptr::null_mut(),
    };
    RegisterClassExW(&wc);

    // Client area 400 x 200, centered on the parent.
    let mut wr = RECT {
        left: 0,
        top: 0,
        right: 400,
        bottom: 200,
    };
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
    AdjustWindowRectEx(&mut wr, style, 0, 0);
    let dw = wr.right - wr.left;
    let dh = wr.bottom - wr.top;
    let mut pr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    GetWindowRect(parent, &mut pr);
    let x = (pr.left + pr.right) / 2 - dw / 2;
    let y = (pr.top + pr.bottom) / 2 - dh / 2;

    let dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        class_name.as_ptr(),
        to_wide(title).as_ptr(),
        style,
        x,
        y,
        dw,
        dh,
        parent,
        std::ptr::null_mut(),
        hinst,
        std::ptr::null_mut(),
    );
    if dlg.is_null() {
        return None;
    }
    let dark: i32 = 1;
    DwmSetWindowAttribute(
        dlg,
        DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
        &dark as *const i32 as *const c_void,
        std::mem::size_of::<i32>() as u32,
    );

    let font = CreateFontW(
        20,
        0,
        0,
        0,
        400,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        DEFAULT_PITCH as u32,
        to_wide("Segoe UI").as_ptr(),
    );
    let st = Box::new(PwState {
        edit1: std::ptr::null_mut(),
        edit2: std::ptr::null_mut(),
        status: std::ptr::null_mut(),
        font,
        bg_brush: bg as HGDIOBJ,
        confirm,
        done: false,
        result: None,
    });
    let st_ptr: *mut PwState = Box::leak(st);
    SetWindowLongPtrW(dlg, GWLP_USERDATA, st_ptr as isize);
    let s = &mut *st_ptr;

    let static_text = |text: &str, x: i32, y: i32, w: i32, h: i32| -> HWND {
        let t = to_wide(text);
        CreateWindowExW(
            0,
            to_wide("STATIC").as_ptr(),
            t.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            x,
            y,
            w,
            h,
            dlg,
            0 as HANDLE,
            hinst,
            std::ptr::null_mut(),
        )
    };

    static_text(prompt, 12, 12, 376, 44);
    static_text("Passphrase", 12, 62, 90, 20);
    s.edit1 = CreateWindowExW(
        0,
        to_wide("EDIT").as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
        106,
        58,
        282,
        26,
        dlg,
        IDC_PW_EDIT1 as HANDLE,
        hinst,
        std::ptr::null_mut(),
    );
    let repeat_label = static_text("Repeat", 12, 94, 90, 20);
    s.edit2 = CreateWindowExW(
        0,
        to_wide("EDIT").as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
        106,
        90,
        282,
        26,
        dlg,
        IDC_PW_EDIT2 as HANDLE,
        hinst,
        std::ptr::null_mut(),
    );
    if !confirm {
        ShowWindow(repeat_label, SW_HIDE);
        ShowWindow(s.edit2, SW_HIDE);
    }

    s.status = CreateWindowExW(
        0,
        to_wide("STATIC").as_ptr(),
        std::ptr::null(),
        WS_CHILD | WS_VISIBLE,
        12,
        126,
        376,
        36,
        dlg,
        IDC_PW_STATUS as HANDLE,
        hinst,
        std::ptr::null_mut(),
    );

    let mk_btn = |text: &str, id: i32, x: i32| -> HWND {
        let t = to_wide(text);
        CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            t.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
            x,
            166,
            92,
            30,
            dlg,
            id as HANDLE,
            hinst,
            std::ptr::null_mut(),
        )
    };
    let ok = mk_btn("OK", IDC_PW_OK, 184);
    let cancel = mk_btn("Cancel", IDC_PW_CANCEL, 284);

    for c in [s.edit1, s.edit2, s.status, ok, cancel] {
        SendMessageW(c, WM_SETFONT, font as usize, TRUE as isize);
    }
    let mut child = GetWindow(dlg, 5); // GW_CHILD
    while !child.is_null() {
        SendMessageW(child, WM_SETFONT, font as usize, TRUE as isize);
        child = GetWindow(child, 2); // GW_HWNDNEXT
    }

    ShowWindow(dlg, SW_SHOW);
    UpdateWindow(dlg);

    // Nested modal loop (the parent window is disabled by the caller).
    // `done` is flipped by the dialog proc through the raw pointer, which
    // clippy cannot see, so the immutable-condition lint is a false positive.
    #[allow(clippy::while_immutable_condition)]
    while !(*st_ptr).done {
        let mut msg: MSG = std::mem::zeroed();
        if windows_sys::Win32::UI::WindowsAndMessaging::GetMessageW(
            &mut msg,
            std::ptr::null_mut(),
            0,
            0,
        ) <= 0
        {
            break;
        }
        DispatchMessageW(&msg);
    }
    (*st_ptr).result.take()
}
