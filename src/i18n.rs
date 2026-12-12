// zlock: message language (English by default, Russian optional)
// Author: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
use std::sync::atomic::{AtomicBool, Ordering};

static RUSSIAN: AtomicBool = AtomicBool::new(false);

/// "ru" (or "ru-RU", "ru_RU") selects Russian; anything else selects English.
pub fn set_language(lang: &str) {
    RUSSIAN.store(lang.to_ascii_lowercase().starts_with("ru"), Ordering::Relaxed);
}

pub fn is_russian() -> bool {
    RUSSIAN.load(Ordering::Relaxed)
}

/// `tr!("English {x}", "Русский {x}")` formats the text in the current language.
#[macro_export]
macro_rules! tr {
    ($en:literal, $ru:literal $(, $arg:expr)*) => {
        if $crate::i18n::is_russian() {
            format!($ru $(, $arg)*)
        } else {
            format!($en $(, $arg)*)
        }
    };
}
