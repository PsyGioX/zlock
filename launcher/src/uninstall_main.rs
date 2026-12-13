// Uninstall.exe — полное удаление ZLock Vault (см. uninstall.rs)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
#![cfg_attr(windows, windows_subsystem = "windows")]

#[path = "uninstall.rs"]
mod uninstall;

fn main() {
    let dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::PathBuf::from))
        .unwrap_or_default();
    std::process::exit(uninstall::run(&dir));
}
