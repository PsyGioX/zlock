// zlock-gtk — системные диалоги выбора файлов (GtkFileDialog, через портал XDG)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
use crate::i18n::t;
use crate::tk;
use adw::prelude::*;
use gtk::{gio, glib};

/// Группа расширений для фильтра: (название, суффиксы без точки).
pub type Filter = (&'static str, &'static [&'static str]);

pub const ARCHIVES: Filter = (
    tk!("Archives"),
    &[
        "zlock", "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst", "tbz2", "txz", "age",
    ],
);
pub const DOCUMENTS: Filter = (tk!("Documents (.zmd)"), &["zmd", "mdz"]);
pub const IMAGES: Filter = (tk!("Images"), &["png", "jpg", "jpeg", "gif", "webp", "svg", "avif"]);
pub const PUBLIC_KEYS: Filter = (tk!("Public keys (.pub)"), &["pub"]);
pub const SECRET_KEYS: Filter = (tk!("Secret keys (.key)"), &["key"]);
pub const HASH_FILES: Filter = (tk!("SHA-256 files"), &["sha256", "txt"]);

fn dialog(title: &'static str, filters: &[Filter]) -> gtk::FileDialog {
    let d = gtk::FileDialog::builder().title(t(title)).modal(true).build();
    if !filters.is_empty() {
        let store = gio::ListStore::new::<gtk::FileFilter>();
        for (name, suffixes) in filters {
            let f = gtk::FileFilter::new();
            f.set_name(Some(t(name)));
            for s in *suffixes {
                f.add_suffix(s); // без учёта регистра
            }
            store.append(&f);
        }
        let all = gtk::FileFilter::new();
        all.set_name(Some(t("All files")));
        all.add_pattern("*");
        store.append(&all);
        d.set_filters(Some(&store));
        d.set_default_filter(store.item(0).and_downcast_ref::<gtk::FileFilter>());
    }
    d
}

fn path_of(f: &gio::File) -> Option<String> {
    f.path().map(|p| p.to_string_lossy().into_owned())
}

pub async fn pick_file(parent: &impl IsA<gtk::Window>, title: &'static str, filters: &[Filter]) -> Option<String> {
    let f = dialog(title, filters).open_future(Some(parent)).await.ok()?;
    path_of(&f)
}

pub async fn pick_files(parent: &impl IsA<gtk::Window>, title: &'static str) -> Vec<String> {
    let Ok(list) = dialog(title, &[]).open_multiple_future(Some(parent)).await else {
        return vec![];
    };
    (0..list.n_items())
        .filter_map(|i| list.item(i).and_downcast::<gio::File>())
        .filter_map(|f| path_of(&f))
        .collect()
}

pub async fn pick_folder(parent: &impl IsA<gtk::Window>, title: &'static str) -> Option<String> {
    let f = dialog(title, &[]).select_folder_future(Some(parent)).await.ok()?;
    path_of(&f)
}

/// Выбор пути сохранения. Вторая часть — файл уже существовал (перезапись подтверждена в диалоге).
pub async fn save_file(
    parent: &impl IsA<gtk::Window>,
    title: &'static str,
    initial_name: &str,
) -> Option<(String, bool)> {
    let d = dialog(title, &[]);
    d.set_initial_name(Some(initial_name));
    let f = d.save_future(Some(parent)).await.ok()?;
    let path = path_of(&f)?;
    let existed = std::path::Path::new(&path).exists();
    Some((path, existed))
}

/// Открывает папку в «Файлах».
pub fn show_folder(parent: &impl IsA<gtk::Window>, folder: &str) {
    let file = gio::File::for_path(folder);
    let parent = parent.clone().upcast::<gtk::Window>();
    glib::spawn_future_local(async move {
        let _ = gtk::FileLauncher::new(Some(&file)).launch_future(Some(&parent)).await;
    });
}

/// Показывает файл в «Файлах» (его папку с выделением файла).
pub fn show_file(parent: &impl IsA<gtk::Window>, path: &str) {
    let file = gio::File::for_path(path);
    let parent = parent.clone().upcast::<gtk::Window>();
    glib::spawn_future_local(async move {
        let _ = gtk::FileLauncher::new(Some(&file))
            .open_containing_folder_future(Some(&parent))
            .await;
    });
}
