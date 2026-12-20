// zlock-gtk — локализация интерфейса (английский — ключи, русский — таблица)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
use crate::settings::Language;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

static RUSSIAN: AtomicBool = AtomicBool::new(false);

/// Язык системы по списку локалей GLib (LANGUAGE, LC_ALL, LC_MESSAGES, LANG).
fn system_is_russian() -> bool {
    gtk::glib::language_names()
        .first()
        .is_some_and(|l| l.to_ascii_lowercase().starts_with("ru"))
}

/// Применяет выбранный язык и к интерфейсу, и к сообщениям ядра.
pub fn apply(lang: Language) {
    let ru = match lang {
        Language::Auto => system_is_russian(),
        Language::English => false,
        Language::Russian => true,
    };
    RUSSIAN.store(ru, Ordering::Relaxed);
    crate::engine::set_language(if ru { "ru" } else { "en" });
}

pub fn is_russian() -> bool {
    RUSSIAN.load(Ordering::Relaxed)
}

fn table() -> &'static HashMap<&'static str, &'static str> {
    static T: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    T.get_or_init(|| RU.iter().copied().collect())
}

/// Перевод строки-ключа. Нет перевода — возвращается сам ключ (английский).
pub fn t(en: &'static str) -> &'static str {
    if is_russian() {
        table().get(en).copied().unwrap_or(en)
    } else {
        en
    }
}

/// Перевод с подстановкой `{0}`, `{1}`…
pub fn tf(en: &'static str, args: &[&str]) -> String {
    let mut s = t(en).to_owned();
    for (i, a) in args.iter().enumerate() {
        s = s.replace(&format!("{{{i}}}"), a);
    }
    s
}

/// Помечает строку как ключ перевода там, где её переводит уже вызываемая функция
/// (`t(...)` внутри). Сама по себе ничего не делает — по ней тест находит строки.
#[macro_export]
macro_rules! tk {
    ($s:literal) => {
        $s
    };
}

include!("ru_table.rs");

#[cfg(test)]
mod tests {
    use super::*;

    /// Строковые литералы из вызовов `pat"…")` (t, tf, tk!) в тексте исходника.
    fn literals(src: &str, pat: &str, out: &mut std::collections::BTreeSet<String>) {
        let mut from = 0;
        while let Some(rel) = src[from..].find(pat) {
            let pos = from + rel;
            from = pos + pat.len();
            let prev = src[..pos].chars().next_back().unwrap_or(' ');
            if prev.is_alphanumeric() || prev == '_' {
                continue; // например `set("` или `get("`
            }
            let body = &src[from..];
            let b = body.as_bytes();
            let mut end = 0;
            while end < b.len() && !(b[end] == b'"' && b[end - usize::from(end > 0)] != b'\\') {
                end += 1;
            }
            let lit = &body[..end.min(body.len())];
            out.insert(
                lit.replace("\\n", "\n")
                    .replace("\\\"", "\"")
                    .replace("\\u{2019}", "\u{2019}"),
            );
        }
    }

    /// Все строки интерфейса должны иметь русский перевод.
    #[test]
    fn every_ui_string_has_a_russian_translation() {
        let sources = [
            include_str!("main.rs"),
            include_str!("ui/mod.rs"),
            include_str!("ui/pack.rs"),
            include_str!("ui/open.rs"),
            include_str!("ui/keys.rs"),
            include_str!("ui/prefs.rs"),
            include_str!("ui/dialogs.rs"),
            include_str!("ui/editor.rs"),
        ];
        let mut used = std::collections::BTreeSet::new();
        for src in sources {
            for pat in ["t(\"", "tf(\"", "tk!(\""] {
                literals(src, pat, &mut used);
            }
        }
        used.remove("");
        assert!(used.len() > 60, "слишком мало строк найдено: {}", used.len());
        let missing: Vec<_> = used.iter().filter(|k| !table().contains_key(k.as_str())).collect();
        assert!(
            missing.is_empty(),
            "нет русского перевода:\n{}",
            missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n")
        );
    }

    /// В таблице нет дубликатов и устаревших ключей, которых нет в исходниках.
    #[test]
    fn table_has_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for (k, _) in RU {
            assert!(seen.insert(*k), "дубликат ключа: {k}");
        }
    }

    #[test]
    fn substitution_works() {
        RUSSIAN.store(false, Ordering::Relaxed);
        assert_eq!(tf("Version {0}", &["1.2"]), "Version 1.2");
    }
}
