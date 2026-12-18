// zlock-gtk — ZLock Vault для GNOME (GTK 4 + libadwaita)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Графический интерфейс поверх того же ядра (`zlock_core`), что и CLI и Windows-GUI.
// Секреты передаются ядру напрямую в памяти — не через аргументы командной строки
// и не через переменные окружения; сеть программа не использует.
mod engine;
mod i18n;
mod settings;
mod ui;

use adw::prelude::*;
use gtk::{gio, glib};

pub const APP_ID: &str = "io.github.PsyGioX.ZLock";

fn main() -> glib::ExitCode {
    i18n::apply(settings::load());

    let app = adw::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_OPEN)
        .build();
    app.connect_startup(|app| {
        glib::set_application_name("ZLock Vault");
        glib::set_prgname(Some(APP_ID));
        gtk::Window::set_default_icon_name(APP_ID);
        ui::install_actions(app);
    });
    app.connect_activate(ui::activate);
    app.connect_open(|app, files, _| ui::open_files(app, files));
    app.run()
}
