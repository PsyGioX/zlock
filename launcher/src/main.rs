// zlock launcher — запускает app\ZLock.exe (GUI), чтобы корень релиза оставался чистым
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
#![cfg_attr(windows, windows_subsystem = "windows")]

#[path = "uninstall.rs"]
mod uninstall;

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn fail(text: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(hwnd: *mut u8, text: *const u16, caption: *const u16, kind: u32) -> i32;
        }
        let wide = |s: &str| -> Vec<u16> { std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect() };
        // MB_OK | MB_ICONERROR
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                wide(text).as_ptr(),
                wide("ZLock Vault").as_ptr(),
                0x10,
            )
        };
    }
    #[cfg(not(windows))]
    eprintln!("{text}");
}

fn main() {
    let dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_default();
    // ZLock.exe --uninstall (также запускается кнопкой в настройках программы)
    if env::args_os()
        .nth(1)
        .is_some_and(|a| a == "--uninstall" || a == "--stage2")
    {
        std::process::exit(uninstall::run(&dir));
    }
    let target = dir.join("app").join("ZLock.exe");
    if !target.is_file() {
        fail(&format!(
            "Не найден / Not found: {}\n\nРаспакуйте архив целиком (папка app должна лежать рядом с ZLock.exe).\nExtract the whole archive (the app folder must be next to ZLock.exe).",
            target.display()
        ));
        std::process::exit(1);
    }
    if let Err(e) = Command::new(&target).args(env::args_os().skip(1)).spawn() {
        fail(&format!("{}: {e}", target.display()));
        std::process::exit(1);
    }
}
