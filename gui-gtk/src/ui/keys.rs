// zlock-gtk — вкладка «Ключи»: постквантовые ключи и HWID этой машины
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
use super::{dialogs, Ctx, Page};
use crate::engine;
use crate::i18n::{t, tf};
use crate::tk;
use adw::prelude::*;
use gtk::{gdk, glib};
use std::cell::RefCell;
use std::path::Path;
use std::rc::{Rc, Weak};

pub struct KeysPage {
    me: Weak<KeysPage>,
    ctx: Rc<Ctx>,
    root: adw::PreferencesPage,
    prefix: RefCell<String>,
    prefix_row: adw::ActionRow,
    pw1: adw::PasswordEntryRow,
    pw2: adw::PasswordEntryRow,
    overwrite: adw::SwitchRow,
    hwid_row: adw::ActionRow,
    copy_btn: gtk::Button,
}

fn button(label: &'static str) -> gtk::Button {
    gtk::Button::builder()
        .label(t(label))
        .valign(gtk::Align::Center)
        .build()
}

impl KeysPage {
    pub fn new(ctx: &Rc<Ctx>) -> Rc<Self> {
        let root = adw::PreferencesPage::new();

        let keys = adw::PreferencesGroup::builder()
            .title(t("Post-quantum keys"))
            .description(t("Share the public key (.pub) with senders. Keep the secret key (.key) private. It is password-encrypted, and losing the file or password makes your archives unreadable."))
            .build();
        let prefix_row = adw::ActionRow::builder()
            .title(t("Key name (creates .pub and .key)"))
            .subtitle(t("No file selected"))
            .use_markup(false)
            .subtitle_selectable(true)
            .build();
        let browse = button(tk!("Browse…"));
        prefix_row.add_suffix(&browse);
        let pw1 = adw::PasswordEntryRow::builder()
            .title(t("Secret key password (at least 8 characters)"))
            .build();
        let pw2 = adw::PasswordEntryRow::builder().title(t("Repeat password")).build();
        let overwrite = adw::SwitchRow::builder().title(t("Overwrite existing files")).build();
        keys.add(&prefix_row);
        keys.add(&pw1);
        keys.add(&pw2);
        keys.add(&overwrite);
        root.add(&keys);

        let create = gtk::Button::builder()
            .label(t("Create key pair"))
            .halign(gtk::Align::Center)
            .build();
        create.add_css_class("suggested-action");
        create.add_css_class("pill");
        let action = adw::PreferencesGroup::new();
        action.add(&create);
        root.add(&action);

        let hw = adw::PreferencesGroup::builder()
            .title(t("This machine’s HWID"))
            .description(t(
                "Give it to a sender so they can create an archive bound to this machine.",
            ))
            .build();
        let hwid_row = adw::ActionRow::builder()
            .title(t("HWID"))
            .subtitle(t("Not shown"))
            .use_markup(false)
            .subtitle_selectable(true)
            .build();
        hwid_row.add_css_class("property");
        let show = button(tk!("Show HWID"));
        let copy_btn = button(tk!("Copy"));
        copy_btn.set_sensitive(false);
        hwid_row.add_suffix(&show);
        hwid_row.add_suffix(&copy_btn);
        hw.add(&hwid_row);
        root.add(&hw);

        let this = Rc::new_cyclic(|me| Self {
            me: me.clone(),
            ctx: ctx.clone(),
            root,
            prefix: RefCell::new(String::new()),
            prefix_row,
            pw1,
            pw2,
            overwrite,
            hwid_row,
            copy_btn: copy_btn.clone(),
        });

        browse.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                glib::spawn_future_local(async move {
                    if let Some((path, existed)) =
                        dialogs::save_file(&this.ctx.window, tk!("Key name"), "mykey.key").await
                    {
                        // из имени «mykey.key» получаем префикс «mykey» (создадутся mykey.pub и mykey.key)
                        let prefix = Path::new(&path).with_extension("").to_string_lossy().into_owned();
                        this.set_prefix(&prefix);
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
            move |_| this.generate()
        ));
        show.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| this.show_hwid()
        ));
        copy_btn.connect_clicked(glib::clone!(
            #[weak]
            this,
            move |_| {
                if let Some(text) = this.hwid_row.subtitle().filter(|_| this.copy_btn.is_sensitive()) {
                    if let Some(display) = gdk::Display::default() {
                        display.clipboard().set_text(&text);
                        this.ctx.toast(t("Copied to clipboard"));
                    }
                }
            }
        ));
        this
    }

    fn set_prefix(&self, p: &str) {
        *self.prefix.borrow_mut() = p.to_owned();
        self.prefix_row
            .set_subtitle(if p.is_empty() { t("No file selected") } else { p });
    }

    fn generate(&self) {
        let ctx = &self.ctx;
        let prefix = self.prefix.borrow().clone();
        if prefix.is_empty() {
            return ctx.warn(tk!("No name selected"), tk!("Choose where to save the keys."));
        }
        let pw = zeroize::Zeroizing::new(self.pw1.text().to_string());
        if *pw != self.pw2.text().as_str() {
            return ctx.warn(tk!("Passwords do not match"), tk!("Type the same password again."));
        }
        let force = self.overwrite.is_active();
        let me = self.me.clone();
        ctx.run(
            move || engine::keygen(&prefix, &pw, force),
            move |result| {
                let Some(this) = me.upgrade() else { return };
                match result {
                    Ok(k) => {
                        this.pw1.set_text("");
                        this.pw2.set_text("");
                        let body = tf(
                            "Key ID: {0}\nPublic (share): {1}\nSecret (keep private): {2}",
                            &[&k.id, &k.public, &k.secret],
                        );
                        this.ctx.alert(t("Keys created"), &body);
                    }
                    Err(e) => this.ctx.error(&e),
                }
            },
        );
    }

    fn show_hwid(&self) {
        let me = self.me.clone();
        self.ctx.run(engine::hwid, move |result| {
            let Some(this) = me.upgrade() else { return };
            match result {
                Ok(id) => {
                    this.hwid_row.set_subtitle(&id);
                    this.copy_btn.set_sensitive(true);
                }
                Err(e) => this.ctx.alert(t("Could not get the HWID"), &e),
            }
        });
    }
}

impl Page for KeysPage {
    fn widget(&self) -> gtk::Widget {
        self.root.clone().upcast()
    }

    fn reset(&self) {
        self.set_prefix("");
        self.pw1.set_text("");
        self.pw2.set_text("");
        self.overwrite.set_active(false);
        self.hwid_row.set_subtitle(t("Not shown"));
        self.copy_btn.set_sensitive(false);
    }
}
