// zlock-gtk — параметры: язык интерфейса и удаление сохранённых настроек
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
use crate::i18n::{self, t};
use crate::settings::{self, Language};
use adw::prelude::*;
use gtk::glib;

pub fn show(app: &adw::Application, parent: &gtk::Window) {
    let dialog = adw::PreferencesDialog::new();
    dialog.set_title(t("Preferences"));
    let page = adw::PreferencesPage::new();

    let lang_group = adw::PreferencesGroup::builder()
        .title(t("Language"))
        .description(t("The theme (light or dark) follows the system settings."))
        .build();
    let names = [t("System default"), "English", "Русский"];
    let combo = adw::ComboRow::builder()
        .title(t("Language"))
        .model(&gtk::StringList::new(&names))
        .selected(settings::load().index())
        .build();
    lang_group.add(&combo);
    page.add(&lang_group);

    let data = adw::PreferencesGroup::builder()
        .title(t("Settings data"))
        .description(t(
            "ZLock Vault stores only the interface language. Your archives, keys and extracted files are not touched.",
        ))
        .build();
    let delete = gtk::Button::builder()
        .label(t("Delete saved settings…"))
        .halign(gtk::Align::Start)
        .build();
    delete.add_css_class("destructive-action");
    data.add(&delete);
    page.add(&data);
    dialog.add(&page);

    let app_c = app.clone();
    combo.connect_selected_notify(move |c| {
        let lang = Language::from_index(c.selected());
        if lang == settings::load() {
            return;
        }
        settings::save(lang);
        i18n::apply(lang);
        // подписи строятся при создании окна — пересоздаём его на новом языке
        let app = app_c.clone();
        glib::idle_add_local_once(move || super::rebuild(&app));
    });

    let parent_c = parent.clone();
    delete.connect_clicked(glib::clone!(
        #[weak]
        dialog,
        move |_| {
            let parent = parent_c.clone();
            glib::spawn_future_local(async move {
                let confirm = adw::AlertDialog::new(
                    Some(t("Delete ZLock Vault settings?")),
                    Some(t("Removes the saved interface language. Your archives, keys and extracted files are not touched.")),
                );
                confirm.add_response("cancel", t("Cancel"));
                confirm.add_response("delete", t("Delete"));
                confirm.set_response_appearance("delete", adw::ResponseAppearance::Destructive);
                confirm.set_default_response(Some("cancel"));
                confirm.set_close_response("cancel");
                if confirm.choose_future(Some(&parent)).await != "delete" {
                    return;
                }
                let note = match settings::delete_all() {
                    Ok(()) => t("Settings deleted").to_owned(),
                    Err(e) => e.to_string(),
                };
                dialog.add_toast(adw::Toast::builder().title(note).use_markup(false).build());
            });
        }
    ));

    dialog.present(Some(parent));
}
