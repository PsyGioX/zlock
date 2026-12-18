// zlock-gtk — вкладка «Создать»
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
use super::{dialogs, Ctx, Page};
use crate::engine::{self, PackRequest};
use crate::i18n::{t, tf};
use crate::tk;
use adw::prelude::*;
use gtk::glib;
use std::cell::RefCell;
use std::path::Path;
use std::rc::{Rc, Weak};
use zeroize::Zeroizing;

/// Форматы архива: (ключ ядра, подпись, расширение для имени по умолчанию).
const FORMATS: [(&str, &str, &str); 5] = [
    ("zlock", tk!("ZLOCK (.zlock)"), "zlock"),
    ("zlock4", tk!("ZLOCK4 (.zlock)"), "zlock"),
    ("zip", tk!("ZIP (.zip)"), "zip"),
    ("7z", tk!("7z (.7z)"), "7z"),
    ("tar.gz", tk!("tar.gz (no encryption)"), "tar.gz"),
];

pub struct PackPage {
    me: Weak<PackPage>,
    ctx: Rc<Ctx>,
    root: adw::PreferencesPage,
    items: RefCell<Vec<String>>,
    list: gtk::ListBox,
    empty: gtk::Label,
    format: adw::ComboRow,
    factors: adw::PreferencesGroup,
    pw_row: adw::ExpanderRow,
    pw: adw::PasswordEntryRow,
    pw2: adw::PasswordEntryRow,
    ph_row: adw::ExpanderRow,
    phrase: adw::PasswordEntryRow,
    hw_row: adw::ExpanderRow,
    for_hwid: adw::EntryRow,
    allow_weak: adw::SwitchRow,
    pq_row: adw::ExpanderRow,
    pub_row: adw::ActionRow,
    pub_path: RefCell<String>,
    out_row: adw::ActionRow,
    out_path: RefCell<String>,
    overwrite: adw::SwitchRow,
    sha: adw::SwitchRow,
}

fn factor_row(title: &'static str, subtitle: &'static str, icon: &str) -> adw::ExpanderRow {
    adw::ExpanderRow::builder()
        .title(t(title))
        .subtitle(t(subtitle))
        .show_enable_switch(true)
        .enable_expansion(false)
        .build()
        .tap(|r| r.add_prefix(&gtk::Image::from_icon_name(icon)))
}

trait Tap: Sized {
    fn tap(self, f: impl FnOnce(&Self)) -> Self {
        f(&self);
        self
    }
}
impl<T> Tap for T {}

fn path_label(path: &str, placeholder: &'static str) -> String {
    if path.is_empty() {
        t(placeholder).to_owned()
    } else {
        path.to_owned()
    }
}

fn button(label: &'static str) -> gtk::Button {
    gtk::Button::builder()
        .label(t(label))
        .valign(gtk::Align::Center)
        .build()
}

impl PackPage {
    pub fn new(ctx: &Rc<Ctx>) -> Rc<Self> {
        let root = adw::PreferencesPage::new();

        // --- файлы ---
        let files = adw::PreferencesGroup::builder()
            .title(t("Create a protected archive"))
            .description(t("Drag files and folders into the window, or use the buttons."))
            .build();
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
        list.add_css_class("boxed-list");
        let empty = gtk::Label::builder()
            .label(t("No files or folders added yet"))
            .margin_top(18)
            .margin_bottom(18)
            .build();
        empty.add_css_class("dim-label");
        files.add(&empty);
        files.add(&list);

        let add_files = button(tk!("Add files…"));
        let add_folder = button(tk!("Add folder…"));
        let clear_items = button(tk!("Clear"));
        clear_items.add_css_class("flat");
        let buttons = gtk::FlowBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .homogeneous(false)
            .max_children_per_line(3)
            .column_spacing(6)
            .row_spacing(6)
            .margin_top(6)
            .halign(gtk::Align::Start)
            .build();
        for b in [&add_files, &add_folder, &clear_items] {
            buttons.append(b);
        }
        files.add(&buttons);
        root.add(&files);

        // --- формат ---
        let format_group = adw::PreferencesGroup::new();
        let names: Vec<&str> = FORMATS.iter().map(|f| t(f.1)).collect();
        let format = adw::ComboRow::builder()
            .title(t("Archive format"))
            .model(&gtk::StringList::new(&names))
            .build();
        format_group.add(&format);
        root.add(&format_group);

        // --- факторы ---
        let factors = adw::PreferencesGroup::builder().title(t("Protection factors")).build();
        let pw_row = factor_row(
            tk!("Password"),
            tk!("Password (at least 8 characters)"),
            "dialog-password-symbolic",
        );
        let pw = adw::PasswordEntryRow::builder().title(t("Password")).build();
        let pw2 = adw::PasswordEntryRow::builder().title(t("Repeat password")).build();
        pw_row.add_row(&pw);
        pw_row.add_row(&pw2);

        let ph_row = factor_row(
            tk!("Secret phrase"),
            tk!("Phrase (4+ words; case and spacing are ignored)"),
            "view-conceal-symbolic",
        );
        let phrase = adw::PasswordEntryRow::builder().title(t("Secret phrase")).build();
        ph_row.add_row(&phrase);

        let hw_row = factor_row(
            tk!("Hardware binding"),
            tk!("HWID of another machine (empty = this one)"),
            "computer-symbolic",
        );
        let for_hwid = adw::EntryRow::builder()
            .title(t("64 hex characters from the Keys tab on the target machine"))
            .build();
        let allow_weak = adw::SwitchRow::builder()
            .title(t("Allow weak protection (hardware only; HWID is not a secret)"))
            .build();
        hw_row.add_row(&for_hwid);
        hw_row.add_row(&allow_weak);

        let pq_row = factor_row(
            tk!("Recipient post-quantum key (ML-KEM-768 + X25519)"),
            tk!("Public key (.pub)"),
            "channel-secure-symbolic",
        );
        let pub_row = adw::ActionRow::builder()
            .title(t("Public key (.pub)"))
            .subtitle(t("No file selected"))
            .use_markup(false)
            .subtitle_selectable(true)
            .build();
        let pub_btn = button(tk!("Browse…"));
        pub_row.add_suffix(&pub_btn);
        pq_row.add_row(&pub_row);

        factors.add(&pw_row);
        factors.add(&ph_row);
        factors.add(&hw_row);
        factors.add(&pq_row);
        root.add(&factors);

        // --- результат ---
        let out_group = adw::PreferencesGroup::new();
        let out_row = adw::ActionRow::builder()
            .title(t("Save archive to"))
            .subtitle(t("No file selected"))
            .use_markup(false)
            .subtitle_selectable(true)
            .build();
        let out_btn = button(tk!("Browse…"));
        out_row.add_suffix(&out_btn);
        let overwrite = adw::SwitchRow::builder()
            .title(t("Overwrite if the file exists"))
            .build();
        let sha = adw::SwitchRow::builder()
            .title(t("Also create a SHA-256 file (.sha256) to check integrity later"))
            .build();
        out_group.add(&out_row);
        out_group.add(&overwrite);
        out_group.add(&sha);
        root.add(&out_group);

        let create = gtk::Button::builder()
            .label(t("Create archive"))
            .halign(gtk::Align::Center)
            .build();
        create.add_css_class("suggested-action");
        create.add_css_class("pill");
        let action = adw::PreferencesGroup::new();
        action.add(&create);
        root.add(&action);

        let this = Rc::new_cyclic(|me| Self {
            me: me.clone(),
            ctx: ctx.clone(),
            root,
            items: RefCell::new(vec![]),
            list,
            empty,
            format,
            factors,
            pw_row,
            pw,
            pw2,
            ph_row,
            phrase,
            hw_row,
            for_hwid,
            allow_weak,
            pq_row,
            pub_row,
            pub_path: RefCell::new(String::new()),
            out_row,
            out_path: RefCell::new(String::new()),
            overwrite,
            sha,
        });

        // выкл./вкл. фактор разворачивает/сворачивает его поля
        for row in [&this.pw_row, &this.ph_row, &this.hw_row, &this.pq_row] {
            row.connect_enable_expansion_notify(|r| r.set_expanded(r.enables_expansion()));
        }

        this.format.connect_selected_notify(glib::clone!(
            #[weak]
            this,
            move |_| this.apply_format()
        ));
        add_files.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    let files = dialogs::pick_files(&this.ctx.window, tk!("Add files")).await;
                    this.add_items(files);
                });
            }
        ));
        add_folder.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    if let Some(f) = dialogs::pick_folder(&this.ctx.window, tk!("Add folder")).await {
                        this.add_items(vec![f]);
                    }
                });
            }
        ));
        clear_items.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                this.items.borrow_mut().clear();
                this.refresh_list();
            }
        ));
        pub_btn.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    if let Some(p) =
                        dialogs::pick_file(&this.ctx.window, tk!("Public key"), &[dialogs::PUBLIC_KEYS]).await
                    {
                        this.set_pub(&p);
                    }
                });
            }
        ));
        out_btn.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    let ext = FORMATS[this.format.selected() as usize % FORMATS.len()].2;
                    let name = format!("archive.{ext}");
                    if let Some((path, existed)) =
                        dialogs::save_file(&this.ctx.window, tk!("Save archive to"), &name).await
                    {
                        this.set_out(&path);
                        // перезапись уже подтверждена в системном диалоге
                        if existed {
                            this.overwrite.set_active(true);
                        }
                    }
                });
            }
        ));
        create.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| this.create()
        ));

        this.apply_format();
        this.refresh_list();
        this
    }

    fn format_key(&self) -> &'static str {
        FORMATS[self.format.selected() as usize % FORMATS.len()].0
    }

    fn set_pub(&self, p: &str) {
        *self.pub_path.borrow_mut() = p.to_owned();
        self.pub_row.set_subtitle(&path_label(p, "No file selected"));
    }

    fn set_out(&self, p: &str) {
        *self.out_path.borrow_mut() = p.to_owned();
        self.out_row.set_subtitle(&path_label(p, "No file selected"));
    }

    fn add_items(&self, paths: Vec<String>) {
        {
            let mut items = self.items.borrow_mut();
            for p in paths {
                if !p.trim().is_empty() && !items.contains(&p) {
                    items.push(p);
                }
            }
        }
        self.refresh_list();
    }

    fn refresh_list(&self) {
        while let Some(c) = self.list.first_child() {
            self.list.remove(&c);
        }
        let none = self.items.borrow().is_empty();
        self.empty.set_visible(none);
        self.list.set_visible(!none);
        for path in self.items.borrow().iter() {
            let p = Path::new(path);
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.clone());
            let dir = p.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
            let row = adw::ActionRow::builder()
                .title(&name)
                .subtitle(&dir)
                .use_markup(false)
                .subtitle_lines(1)
                .title_lines(1)
                .build();
            row.add_prefix(&gtk::Image::from_icon_name(if p.is_dir() {
                "folder-symbolic"
            } else {
                "text-x-generic-symbolic"
            }));
            let remove = gtk::Button::builder()
                .icon_name("edit-delete-symbolic")
                .tooltip_text(t("Remove"))
                .valign(gtk::Align::Center)
                .build();
            remove.add_css_class("flat");
            let target = path.clone();
            let me = self.me.clone();
            remove.connect_clicked(move |_| {
                if let Some(this) = me.upgrade() {
                    this.items.borrow_mut().retain(|x| *x != target);
                    this.refresh_list();
                }
            });
            row.add_suffix(&remove);
            self.list.append(&row);
        }
    }

    /// Фактор-переключатели доступны только тем форматам, которые их поддерживают.
    fn apply_format(&self) {
        let key = self.format_key();
        let zlock = key == "zlock" || key == "zlock4";
        for row in [&self.ph_row, &self.hw_row, &self.pq_row] {
            row.set_sensitive(zlock);
            if !zlock {
                row.set_enable_expansion(false);
            }
        }
        self.pw_row.set_sensitive(key != "tar.gz");
        if key == "tar.gz" {
            self.pw_row.set_enable_expansion(false);
        } else if !zlock {
            self.pw_row.set_enable_expansion(true);
        }
        self.factors.set_sensitive(key != "tar.gz");
        self.format.set_subtitle(t(match key {
            "zip" => tk!("Standard ZIP with AES-256. File names stay visible; any modern archiver can open it."),
            "7z" => tk!("7z with AES-256: contents and file names are encrypted. Needs 7-Zip or similar to open outside ZLock."),
            "zlock4" => tk!("ZLOCK4: segmented format with zstd compression and partial extraction. Signing, threshold, key file and stealth mode are in the command line."),
            "tar.gz" => tk!("tar.gz is not encrypted: anyone can read it. Use it only for packing without secrets."),
            _ => tk!("ZLOCK: file names, sizes and file count are hidden; password, phrase, hardware and post-quantum key can be combined."),
        }));
    }

    fn create(self: &Rc<Self>) {
        let ctx = &self.ctx;
        let format = self.format_key();
        let (pw_on, ph_on, hw_on, pq_on) = (
            self.pw_row.enables_expansion(),
            self.ph_row.enables_expansion(),
            self.hw_row.enables_expansion(),
            self.pq_row.enables_expansion(),
        );
        if self.items.borrow().is_empty() {
            return ctx.warn(tk!("No files"), tk!("Add files or folders."));
        }
        let output = self.out_path.borrow().clone();
        if output.is_empty() {
            return ctx.warn(tk!("No path selected"), tk!("Choose where to save the archive."));
        }
        if format != "tar.gz" && !(pw_on || ph_on || hw_on || pq_on) {
            return ctx.warn(tk!("No protection"), tk!("Turn on at least one factor."));
        }
        let secret = |e: &adw::PasswordEntryRow| Zeroizing::new(e.text().to_string());
        if pw_on && *secret(&self.pw) != *secret(&self.pw2) {
            return ctx.warn(tk!("Passwords do not match"), tk!("Type the same password again."));
        }
        let recipient = self.pub_path.borrow().clone();
        if pq_on && recipient.is_empty() {
            return ctx.warn(tk!("No key"), tk!("Choose the recipient’s public key (.pub)."));
        }

        let mut flags = 0;
        if hw_on {
            flags |= engine::FLAG_HW;
            if self.allow_weak.is_active() {
                flags |= engine::FLAG_ALLOW_WEAK;
            }
        }
        if ph_on {
            flags |= engine::FLAG_PHRASE;
        }
        if pw_on {
            flags |= engine::FLAG_PASSWORD;
        }
        if self.overwrite.is_active() {
            flags |= engine::FLAG_FORCE;
        }
        let want_sha = self.sha.is_active();
        if want_sha {
            flags |= engine::FLAG_SHA256;
        }

        let req = PackRequest {
            inputs: self.items.borrow().clone(),
            output,
            flags,
            format: format.to_owned(),
            for_hwid: hw_on.then(|| self.for_hwid.text().to_string()),
            phrase: ph_on.then(|| secret(&self.phrase)),
            password: pw_on.then(|| secret(&self.pw)),
            recipient: pq_on.then_some(recipient),
        };

        let this = self.clone();
        ctx.run(
            move || engine::pack(&req),
            move |result| match result {
                Ok(created) => {
                    this.pw.set_text("");
                    this.pw2.set_text("");
                    this.phrase.set_text("");
                    let name = Path::new(&created)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| created.clone());
                    let mut text = tf("Archive created: {0}", &[&name]);
                    if want_sha {
                        text.push_str(&format!(" (+ {name}.sha256)"));
                    }
                    let win = this.ctx.window.clone();
                    this.ctx
                        .toast_action(&text, t("Show in Files"), move || dialogs::show_file(&win, &created));
                }
                Err(e) => this.ctx.error(&e),
            },
        );
    }
}

impl Page for PackPage {
    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn reset(&self) {
        self.items.borrow_mut().clear();
        self.refresh_list();
        self.format.set_selected(0);
        self.sha.set_active(false);
        for row in [&self.pw_row, &self.ph_row, &self.hw_row, &self.pq_row] {
            row.set_enable_expansion(false);
        }
        for e in [&self.pw, &self.pw2, &self.phrase] {
            e.set_text("");
        }
        self.for_hwid.set_text("");
        self.set_pub("");
        self.set_out("");
        self.allow_weak.set_active(false);
        self.overwrite.set_active(false);
        self.apply_format();
    }

    fn dropped(&self, paths: Vec<String>) {
        self.add_items(paths);
    }
}
