// zlock-gtk — вкладка «Открыть»
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
use super::{dialogs, Ctx, Page};
use crate::engine::{self, ArchiveInfo, UnpackRequest};
use crate::i18n::{t, tf};
use crate::tk;
use adw::prelude::*;
use gtk::glib;
use std::cell::RefCell;
use std::path::Path;
use std::rc::{Rc, Weak};
use zeroize::Zeroizing;

/// Показывается не больше стольких имён: список из сотен тысяч строк тормозит GTK.
const MAX_ENTRIES: usize = 500;

pub struct OpenPage {
    me: Weak<OpenPage>,
    ctx: Rc<Ctx>,
    root: adw::PreferencesPage,
    info: RefCell<Option<ArchiveInfo>>,
    archive: RefCell<String>,
    archive_row: adw::ActionRow,
    info_group: adw::PreferencesGroup,
    format_row: adw::ActionRow,
    protection_row: adw::ActionRow,
    kdf_row: adw::ActionRow,
    keyid_row: adw::ActionRow,
    contents: adw::ExpanderRow,
    content_rows: RefCell<Vec<gtk::Widget>>,
    creds: adw::PreferencesGroup,
    pw: adw::PasswordEntryRow,
    phrase: adw::PasswordEntryRow,
    hw_note: adw::ActionRow,
    key_row: adw::ActionRow,
    key_btn: gtk::Button,
    key_path: RefCell<String>,
    key_pw: adw::PasswordEntryRow,
    verify: adw::SwitchRow,
    sha_value: adw::EntryRow,
    sha_btn: gtk::Button,
    dest_row: adw::ActionRow,
    dest: RefCell<String>,
}

fn property_row(title: &'static str) -> adw::ActionRow {
    let r = adw::ActionRow::builder()
        .title(t(title))
        .use_markup(false)
        .visible(false)
        .build();
    r.add_css_class("property");
    r
}

fn button(label: &'static str) -> gtk::Button {
    gtk::Button::builder()
        .label(t(label))
        .valign(gtk::Align::Center)
        .build()
}

fn human(factors: &[String]) -> String {
    if factors.is_empty() {
        return t("none").to_owned();
    }
    factors
        .iter()
        .map(|f| match f.as_str() {
            "hw" => t("hardware").to_owned(),
            "phrase" => t("secret phrase").to_owned(),
            "password" => t("password").to_owned(),
            "pq" => t("post-quantum key").to_owned(),
            other => other.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Папка назначения по умолчанию: рядом с архивом, имя без расширения (в том числе `.tar.gz`).
fn default_dest(archive: &str) -> String {
    let p = Path::new(archive);
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let stem = [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"]
        .iter()
        .find(|e| lower.ends_with(*e))
        .map(|e| name[..name.len() - e.len()].to_owned())
        .or_else(|| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "extracted".into());
    let stem = if stem.is_empty() { "extracted".into() } else { stem };
    p.parent()
        .unwrap_or_else(|| Path::new(""))
        .join(stem)
        .to_string_lossy()
        .into_owned()
}

impl OpenPage {
    pub fn new(ctx: &Rc<Ctx>) -> Rc<Self> {
        let root = adw::PreferencesPage::new();

        // --- архив ---
        let src = adw::PreferencesGroup::builder()
            .title(t("Verify and extract"))
            .description(t(
                "The whole archive is checked for tampering before any file is written to disk.",
            ))
            .build();
        let archive_row = adw::ActionRow::builder()
            .title(t("Archive (.zlock, .zip, .7z, .rar, .tar.gz…)"))
            .subtitle(t("No file selected"))
            .use_markup(false)
            .build();
        let archive_btn = button(tk!("Browse…"));
        archive_row.add_suffix(&archive_btn);
        src.add(&archive_row);
        root.add(&src);

        // --- описание ---
        let info_group = adw::PreferencesGroup::builder()
            .title(t("What this archive requires"))
            .visible(false)
            .build();
        let format_row = property_row(tk!("Archive"));
        let protection_row = property_row(tk!("Protection"));
        let kdf_row = property_row(tk!("Key derivation"));
        let keyid_row = property_row(tk!("Recipient key ID"));
        for r in [&format_row, &protection_row, &kdf_row, &keyid_row] {
            info_group.add(r);
        }
        let contents = adw::ExpanderRow::builder()
            .title(t("Show contents"))
            .visible(false)
            .build();
        info_group.add(&contents);
        root.add(&info_group);

        // --- факторы для открытия ---
        let creds = adw::PreferencesGroup::builder().title(t("Unlock")).build();
        let pw = adw::PasswordEntryRow::builder().title(t("Password")).build();
        let phrase = adw::PasswordEntryRow::builder().title(t("Secret phrase")).build();
        let hw_note = adw::ActionRow::builder()
            .title(t("Hardware binding: checked automatically on this machine."))
            .use_markup(false)
            .visible(false)
            .build();
        hw_note.add_prefix(&gtk::Image::from_icon_name("computer-symbolic"));
        let key_row = adw::ActionRow::builder()
            .title(t("Secret key (.key)"))
            .subtitle(t("No file selected"))
            .use_markup(false)
            .build();
        let key_btn = button(tk!("Browse…"));
        key_row.add_suffix(&key_btn);
        let key_pw = adw::PasswordEntryRow::builder().title(t("Secret key password")).build();
        for w in [
            pw.upcast_ref::<gtk::Widget>(),
            phrase.upcast_ref(),
            hw_note.upcast_ref(),
            key_row.upcast_ref(),
            key_pw.upcast_ref(),
        ] {
            creds.add(w);
        }
        root.add(&creds);

        // --- SHA-256 ---
        let sha_group = adw::PreferencesGroup::new();
        let verify = adw::SwitchRow::builder()
            .title(t("Check the archive SHA-256 before extracting (optional)"))
            .subtitle(t(
                "If the hash does not match, nothing is extracted and no password is asked.",
            ))
            .build();
        let sha_value = adw::EntryRow::builder()
            .title(t(
                "Expected SHA-256 (hash or .sha256 file; empty = file next to the archive)",
            ))
            .sensitive(false)
            .build();
        let sha_btn = button(tk!("Browse…"));
        sha_btn.set_sensitive(false);
        sha_value.add_suffix(&sha_btn);
        sha_group.add(&verify);
        sha_group.add(&sha_value);
        root.add(&sha_group);

        // --- папка назначения ---
        let dest_group = adw::PreferencesGroup::new();
        let dest_row = adw::ActionRow::builder()
            .title(t("Destination folder"))
            .subtitle(t("No folder selected"))
            .use_markup(false)
            .build();
        let dest_btn = button(tk!("Browse…"));
        dest_row.add_suffix(&dest_btn);
        dest_group.add(&dest_row);
        root.add(&dest_group);

        let go = gtk::Button::builder()
            .label(t("Verify and extract"))
            .halign(gtk::Align::Center)
            .build();
        go.add_css_class("suggested-action");
        go.add_css_class("pill");
        let action = adw::PreferencesGroup::new();
        action.add(&go);
        root.add(&action);

        let this = Rc::new_cyclic(|me| Self {
            me: me.clone(),
            ctx: ctx.clone(),
            root,
            info: RefCell::new(None),
            archive: RefCell::new(String::new()),
            archive_row,
            info_group,
            format_row,
            protection_row,
            kdf_row,
            keyid_row,
            contents,
            content_rows: RefCell::new(vec![]),
            creds,
            pw,
            phrase,
            hw_note,
            key_row,
            key_btn: key_btn.clone(),
            key_path: RefCell::new(String::new()),
            key_pw,
            verify,
            sha_value,
            sha_btn: sha_btn.clone(),
            dest_row,
            dest: RefCell::new(String::new()),
        });

        archive_btn.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    if let Some(p) = dialogs::pick_file(&this.ctx.window, tk!("Archive"), &[dialogs::ARCHIVES]).await {
                        this.set_archive(&p);
                    }
                });
            }
        ));
        this.key_btn.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    if let Some(p) =
                        dialogs::pick_file(&this.ctx.window, tk!("Secret key"), &[dialogs::SECRET_KEYS]).await
                    {
                        *this.key_path.borrow_mut() = p.clone();
                        this.key_row.set_subtitle(&p);
                    }
                });
            }
        ));
        this.sha_btn.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    if let Some(p) =
                        dialogs::pick_file(&this.ctx.window, tk!("SHA-256 file"), &[dialogs::HASH_FILES]).await
                    {
                        this.sha_value.set_text(&p);
                    }
                });
            }
        ));
        dest_btn.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    if let Some(p) = dialogs::pick_folder(&this.ctx.window, tk!("Destination folder")).await {
                        this.set_dest(&p);
                    }
                });
            }
        ));
        this.verify.connect_active_notify(glib::clone!(
            #[weak]
            this,
            move |s| {
                this.sha_value.set_sensitive(s.is_active());
                this.sha_btn.set_sensitive(s.is_active());
            }
        ));
        go.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| this.unpack()
        ));

        this.apply_requirements(None);
        this
    }

    fn set_dest(&self, p: &str) {
        *self.dest.borrow_mut() = p.to_owned();
        self.dest_row
            .set_subtitle(if p.is_empty() { t("No folder selected") } else { p });
    }

    /// Выбирает архив и читает его описание.
    pub fn set_archive(&self, path: &str) {
        *self.archive.borrow_mut() = path.to_owned();
        self.archive_row
            .set_subtitle(if path.is_empty() { t("No file selected") } else { path });
        self.load_info(false);
    }

    fn clear_info(&self) {
        *self.info.borrow_mut() = None;
        self.info_group.set_visible(false);
        self.contents.set_visible(false);
        for w in self.content_rows.borrow_mut().drain(..) {
            self.contents.remove(&w);
        }
        self.apply_requirements(None);
    }

    fn load_info(&self, then_unpack: bool) {
        self.clear_info();
        let path = self.archive.borrow().clone();
        if path.is_empty() {
            return;
        }
        let me = self.me.clone();
        let p = path.clone();
        self.ctx.run(
            move || engine::info(&p),
            move |result| {
                let Some(this) = me.upgrade() else { return };
                match result {
                    Ok(info) => {
                        this.show_info(&info);
                        if this.dest.borrow().is_empty() {
                            this.set_dest(&default_dest(&path));
                        }
                        *this.info.borrow_mut() = Some(info.clone());
                        this.apply_requirements(Some(&info));
                        if then_unpack {
                            this.unpack();
                        }
                    }
                    Err(e) => this.ctx.alert(t("Could not read the archive"), &e),
                }
            },
        );
    }

    fn show_info(&self, info: &ArchiveInfo) {
        let set = |row: &adw::ActionRow, text: &str| {
            row.set_subtitle(text);
            row.set_visible(!text.is_empty());
        };
        set(&self.format_row, &info.format);
        set(&self.protection_row, &human(&info.factors));
        set(&self.kdf_row, &info.kdf);
        set(&self.keyid_row, info.pq_id.as_deref().unwrap_or(""));
        let mut note = t(if info.hidden {
            tk!("File names, sizes and file count are hidden; the list appears only after extraction.")
        } else {
            tk!("File names are not encrypted.")
        })
        .to_owned();
        if info.generic {
            note.push('\n');
            note.push_str(t(
                "This is a regular archive, not a ZLock one: only a password can protect it.",
            ));
        }
        self.info_group.set_description(Some(&note));
        self.info_group.set_visible(true);

        if !info.hidden && !info.entries.is_empty() {
            self.contents.set_subtitle(&info.entries.len().to_string());
            let mut rows = self.content_rows.borrow_mut();
            for name in info.entries.iter().take(MAX_ENTRIES) {
                let row = adw::ActionRow::builder()
                    .title(name)
                    .use_markup(false)
                    .title_lines(1)
                    .build();
                row.add_prefix(&gtk::Image::from_icon_name("text-x-generic-symbolic"));
                self.contents.add_row(&row);
                rows.push(row.upcast());
            }
            if info.entries.len() > MAX_ENTRIES {
                let more = adw::ActionRow::builder()
                    .title(tf("… and {0} more", &[&(info.entries.len() - MAX_ENTRIES).to_string()]))
                    .use_markup(false)
                    .build();
                self.contents.add_row(&more);
                rows.push(more.upcast());
            }
            self.contents.set_visible(true);
        }
    }

    /// Показываем только те поля, которые запросил архив.
    fn apply_requirements(&self, i: Option<&ArchiveInfo>) {
        let (hw, pw, ph, key) = (
            i.is_some_and(|i| i.needs_hardware()),
            i.is_some_and(|i| i.needs_password()),
            i.is_some_and(|i| i.needs_phrase()),
            i.is_some_and(|i| i.needs_key()),
        );
        self.hw_note.set_visible(hw);
        self.pw.set_visible(pw);
        self.phrase.set_visible(ph);
        self.key_row.set_visible(key);
        self.key_pw.set_visible(key);
        self.creds.set_visible(hw || pw || ph || key);
    }

    fn unpack(&self) {
        let ctx = &self.ctx;
        let Some(info) = self.info.borrow().clone() else {
            if self.archive.borrow().is_empty() {
                return ctx.warn(tk!("No archive selected"), tk!("Choose an archive to open."));
            }
            // описание ещё не прочитано — читаем и продолжаем
            return self.load_info(true);
        };
        let dest = self.dest.borrow().clone();
        if dest.is_empty() {
            return ctx.warn(tk!("No folder selected"), tk!("Choose a destination folder."));
        }
        let secret = |e: &adw::PasswordEntryRow| Zeroizing::new(e.text().to_string());
        if info.needs_password() && self.pw.text().is_empty() {
            return ctx.warn(tk!("Password required"), tk!("Enter the password."));
        }
        if info.needs_phrase() && self.phrase.text().is_empty() {
            return ctx.warn(tk!("Phrase required"), tk!("Enter the secret phrase."));
        }
        let key_path = self.key_path.borrow().clone();
        if info.needs_key() && (key_path.is_empty() || self.key_pw.text().is_empty()) {
            return ctx.warn(
                tk!("Key required"),
                tk!("Choose the secret key (.key) and enter its password."),
            );
        }
        let verify = self.verify.is_active();
        let req = UnpackRequest {
            archive: self.archive.borrow().clone(),
            dest: dest.clone(),
            phrase: info.needs_phrase().then(|| secret(&self.phrase)),
            password: info.needs_password().then(|| secret(&self.pw)),
            key_path: info.needs_key().then_some(key_path),
            key_password: info.needs_key().then(|| secret(&self.key_pw)),
            verify_sha256: verify,
            sha256: verify.then(|| self.sha_value.text().to_string()),
        };
        let me = self.me.clone();
        ctx.run(
            move || engine::unpack(&req),
            move |result| {
                let Some(this) = me.upgrade() else { return };
                match result {
                    Ok(_) => {
                        this.pw.set_text("");
                        this.phrase.set_text("");
                        this.key_pw.set_text("");
                        let text = format!(
                            "{}{}",
                            if verify { t("SHA-256 matches. ") } else { "" },
                            tf("Archive verified and extracted to {0}", &[&dest])
                        );
                        let win = this.ctx.window.clone();
                        this.ctx
                            .toast_action(&text, t("Open folder"), move || dialogs::show_folder(&win, &dest));
                    }
                    Err(e) => this.ctx.error(&e),
                }
            },
        );
    }
}

impl Page for OpenPage {
    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn reset(&self) {
        self.clear_info();
        self.archive.borrow_mut().clear();
        self.archive_row.set_subtitle(t("No file selected"));
        self.set_dest("");
        *self.key_path.borrow_mut() = String::new();
        self.key_row.set_subtitle(t("No file selected"));
        self.sha_value.set_text("");
        self.verify.set_active(false);
        for e in [&self.pw, &self.phrase, &self.key_pw] {
            e.set_text("");
        }
    }

    fn dropped(&self, paths: Vec<String>) {
        if let Some(p) = paths.first() {
            self.set_archive(p);
        }
    }
}
