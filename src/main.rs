//! ShredWin entry point.
//!
//! Subsystem: `windows` (no console). Console duality:
//!   • Launched headless from a terminal -> AttachConsole(ATTACH_PARENT_PROCESS)
//!     and rebind stdout/stderr to CONOUT$ so the CLI prints normally.
//!   • Launched by double-click / context menu -> FreeConsole() leaves no
//!     terminal behind and the native Win32 GUI opens.
//!
//! Mode selection: any subcommand (shred / shred-bin / wipe-free / sanitize / encrypt /
//! decrypt / crypto-erase / bundle / unbundle / install / uninstall), `--cli`, `--help`,
//! `-V`, or a flag-style `--shred` / `--wipe-free` run headless; anything else opens the GUI.

#![windows_subsystem = "windows"]

mod cli;
mod crypto;
mod gui;
mod menu;
mod sanitize;
mod shred;
mod storage_info;
mod win32fs;

use std::path::PathBuf;

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

    if cli::detect_cli(&args) {
        win32fs::attach_parent_console();
        std::process::exit(cli::run(&args));
    }

    // GUI mode: detach any inherited console, then keep the context-menu verbs
    // registered against THIS exe — double-clicking the exe IS the install.
    // Re-registers when the verbs are missing or point at a stale path (the
    // exe was copied/moved), unless the user removed them on purpose.
    win32fs::detach_console();
    if !menu::registration_current()
        && menu::menu_pref_installed()
        && menu::install_context_menu().is_ok()
    {
        menu::set_menu_pref_installed(true);
    }

    let paths: Vec<PathBuf> = args
        .iter()
        .filter(|a| {
            let s = a.to_string_lossy();
            !(s.starts_with('-')
                && matches!(
                    s.as_ref(),
                    "--cli" | "--cli=shred" | "--force" | "-f" | "--reboot" | "--no-verify"
                ))
        })
        .map(PathBuf::from)
        .collect();
    gui::run(&paths);
}
