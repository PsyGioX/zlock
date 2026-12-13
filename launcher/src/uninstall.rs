// Удаление ZLock Vault: программа, документы и данные пользователя (настройки).
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Что удаляется (и только это):
//   <папка программы>\ZLock.exe, Uninstall.exe, app\, docs\  — затем сама папка, если она опустела;
//   %LOCALAPPDATA%\ZLockVault\                                 — настройки (язык, тема).
// Архивы, ключи и распакованные файлы пользователя не трогаются.
//
// Работающий exe не может удалить сам себя, поэтому порядок такой: этап 1 копирует себя во временную папку и
// запускает копию (--stage2), этап 2 спрашивает подтверждение, удаляет файлы и в конце стирает собственную копию.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

const STAGE2: &str = "--stage2";

struct Text {
    title: &'static str,
    not_installed: &'static str,
    confirm: &'static str,
    busy: &'static str,
    done: &'static str,
    left: &'static str,
}

const EN: Text = Text {
    title: "ZLock Vault — uninstall",
    not_installed: "ZLock Vault files were not found next to this program (the app folder is missing). Nothing was removed.",
    confirm: "Remove ZLock Vault completely?\n\nThe following will be deleted:\n{list}\n\nYour archives, keys and extracted files are NOT touched.",
    busy: "Some files could not be removed because they are in use:\n{list}\n\nClose ZLock Vault and run the uninstaller again.",
    done: "ZLock Vault has been removed.",
    left: "The folder was not empty, so it was left in place:\n{list}",
};

const RU: Text = Text {
    title: "ZLock Vault — удаление",
    not_installed: "Файлы ZLock Vault рядом с этой программой не найдены (нет папки app). Ничего не удалено.",
    confirm: "Полностью удалить ZLock Vault?\n\nБудет удалено:\n{list}\n\nВаши архивы, ключи и распакованные файлы не затрагиваются.",
    busy: "Не удалось удалить файлы, они используются:\n{list}\n\nЗакройте ZLock Vault и запустите удаление снова.",
    done: "ZLock Vault удалён.",
    left: "Папка не пуста, поэтому оставлена:\n{list}",
};

#[cfg(windows)]
mod win {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: *mut u8, text: *const u16, caption: *const u16, kind: u32) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    /// true — «Да». MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2
    pub fn ask(title: &str, text: &str) -> bool {
        unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide(title).as_ptr(), 0x124) == 6 }
    }

    pub fn info(title: &str, text: &str, error: bool) {
        // MB_OK | MB_ICONINFORMATION / MB_ICONERROR
        let kind = if error { 0x10 } else { 0x40 };
        unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide(title).as_ptr(), kind) };
    }

    pub fn ui_is_russian() -> bool {
        unsafe { GetUserDefaultUILanguage() & 0xFF == 0x19 }
    }
}

#[cfg(not(windows))]
mod win {
    pub fn ask(_: &str, text: &str) -> bool {
        eprintln!("{text}");
        false
    }
    pub fn info(_: &str, text: &str, _: bool) {
        eprintln!("{text}");
    }
    pub fn ui_is_russian() -> bool {
        false
    }
}

fn data_dir() -> Option<PathBuf> {
    env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("ZLockVault"))
}

/// Язык берём из настроек программы, иначе из языка системы.
fn text() -> &'static Text {
    let ru = data_dir()
        .and_then(|d| fs::read_to_string(d.join("settings.json")).ok())
        .map(|s| s.replace(' ', "").contains("\"Language\":\"ru\""))
        .unwrap_or_else(win::ui_is_russian);
    if ru {
        &RU
    } else {
        &EN
    }
}

/// Папка программы признаётся только если в ней лежит app\ZLock.exe и это не корень диска.
fn is_install_dir(dir: &Path) -> bool {
    dir.parent().is_some() && dir.join("app").join("ZLock.exe").is_file()
}

/// Всё, что удаляем из папки программы (точный список имён, ничего «по маске»).
fn targets(dir: &Path) -> Vec<PathBuf> {
    ["ZLock.exe", "Uninstall.exe", "app", "docs"]
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| p.symlink_metadata().is_ok())
        .collect()
}

fn remove_path(p: &Path) -> std::io::Result<()> {
    let meta = p.symlink_metadata()?;
    // ссылку удаляем саму, не заходя внутрь
    if meta.is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    }
}

fn list(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| format!("  {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Точка входа: `install_dir` — папка, где лежит ZLock.exe (лаунчер).
pub fn run(install_dir: &Path) -> i32 {
    // этап 2 запускается из временной копии
    let args: Vec<OsString> = env::args_os().collect();
    if args.get(1).is_some_and(|a| a == STAGE2) {
        return match args.get(2) {
            Some(dir) => stage2(Path::new(dir)),
            None => 1,
        };
    }

    let t = text();
    if !is_install_dir(install_dir) {
        win::info(t.title, t.not_installed, true);
        return 1;
    }
    let me = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            win::info(t.title, &e.to_string(), true);
            return 1;
        }
    };
    let copy = env::temp_dir().join(format!("zlock-uninstall-{}.exe", std::process::id()));
    if let Err(e) = fs::copy(&me, &copy) {
        win::info(t.title, &format!("{}: {e}", copy.display()), true);
        return 1;
    }
    if let Err(e) = Command::new(&copy).arg(STAGE2).arg(install_dir).spawn() {
        win::info(t.title, &format!("{}: {e}", copy.display()), true);
        let _ = fs::remove_file(&copy);
        return 1;
    }
    0
}

fn stage2(install_dir: &Path) -> i32 {
    let t = text();
    if !is_install_dir(install_dir) {
        win::info(t.title, t.not_installed, true);
        self_delete();
        return 1;
    }
    let mut items = targets(install_dir);
    if let Some(d) = data_dir().filter(|d| d.exists()) {
        items.push(d);
    }
    if !win::ask(t.title, &t.confirm.replace("{list}", &list(&items))) {
        self_delete();
        return 0;
    }

    // Процесс-родитель мог ещё не успеть выйти — несколько попыток
    let mut failed: Vec<PathBuf> = Vec::new();
    for attempt in 0..10 {
        failed = items
            .iter()
            .filter(|p| p.symlink_metadata().is_ok() && remove_path(p).is_err())
            .cloned()
            .collect();
        if failed.is_empty() {
            break;
        }
        if attempt < 9 {
            sleep(Duration::from_millis(500));
        }
    }
    if !failed.is_empty() {
        win::info(t.title, &t.busy.replace("{list}", &list(&failed)), true);
        self_delete();
        return 1;
    }

    // сама папка — только если пуста (remove_dir не удаляет непустую)
    let left = fs::remove_dir(install_dir).err().filter(|_| install_dir.exists());
    if left.is_some() {
        win::info(
            t.title,
            &format!(
                "{}\n\n{}",
                t.done,
                t.left.replace("{list}", &list(&[install_dir.to_path_buf()]))
            ),
            false,
        );
    } else {
        win::info(t.title, t.done, false);
    }
    self_delete();
    0
}

/// Удаляет временную копию после выхода процесса.
fn self_delete() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Ok(me) = env::current_exe() {
            let line = format!("ping 127.0.0.1 -n 3 >nul & del /f /q \"{}\"", me.display());
            // CREATE_NO_WINDOW
            let _ = Command::new("cmd")
                .args(["/C", &line])
                .creation_flags(0x0800_0000)
                .spawn();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_only_known_items() {
        let root = env::temp_dir().join(format!("zl-un-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("app/sub")).unwrap();
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("app/ZLock.exe"), b"x").unwrap();
        fs::write(root.join("ZLock.exe"), b"x").unwrap();
        fs::write(root.join("my-archive.zlock"), b"keep").unwrap();
        assert!(is_install_dir(&root));
        for t in targets(&root) {
            remove_path(&t).unwrap();
        }
        assert!(
            root.join("my-archive.zlock").exists(),
            "посторонний файл должен остаться"
        );
        assert!(!root.join("app").exists() && !root.join("docs").exists() && !root.join("ZLock.exe").exists());
        assert!(fs::remove_dir(&root).is_err(), "непустая папка не удаляется");
        fs::remove_dir_all(&root).unwrap();
        assert!(!is_install_dir(&root));
    }
}
