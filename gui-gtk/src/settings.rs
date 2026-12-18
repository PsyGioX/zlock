// zlock-gtk — настройки (язык интерфейса)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Файл `$XDG_CONFIG_HOME/zlock-vault/settings.json` (во Flatpak — внутри песочницы).
// Тема не настраивается: приложение следует системной (светлой/тёмной) теме GNOME.
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Language {
    /// Язык системы (по умолчанию).
    #[default]
    Auto,
    English,
    Russian,
}

impl Language {
    pub const ALL: [Language; 3] = [Language::Auto, Language::English, Language::Russian];

    fn code(self) -> &'static str {
        match self {
            Language::Auto => "auto",
            Language::English => "en",
            Language::Russian => "ru",
        }
    }

    fn from_code(s: &str) -> Self {
        match s {
            "en" => Language::English,
            "ru" => Language::Russian,
            _ => Language::Auto,
        }
    }

    pub fn index(self) -> u32 {
        Self::ALL.iter().position(|l| *l == self).unwrap_or(0) as u32
    }

    pub fn from_index(i: u32) -> Self {
        Self::ALL.get(i as usize).copied().unwrap_or_default()
    }
}

pub fn dir() -> PathBuf {
    gtk::glib::user_config_dir().join("zlock-vault")
}

fn file() -> PathBuf {
    dir().join("settings.json")
}

pub fn load() -> Language {
    std::fs::read_to_string(file())
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v["language"].as_str().map(Language::from_code))
        .unwrap_or_default()
}

pub fn save(lang: Language) {
    // не критично: если записать нельзя, язык просто не запомнится
    let _ = std::fs::create_dir_all(dir());
    let _ = std::fs::write(file(), json!({ "language": lang.code() }).to_string());
}

/// Удаляет только сохранённые настройки программы.
pub fn delete_all() -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
