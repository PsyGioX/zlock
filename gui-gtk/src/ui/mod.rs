// zlock-gtk — главное окно: заголовок, вкладки, тосты, перетаскивание файлов
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
mod dialogs;
mod editor;
mod keys;
mod open;
mod pack;
mod prefs;

use crate::i18n::{t, tf};
use crate::{engine, APP_ID};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// Общий контекст окна: уведомления, «занято», запуск фоновых задач.
pub struct Ctx {
    pub window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    progress: gtk::ProgressBar,
    lockable: RefCell<Vec<gtk::Widget>>,
    pulse: RefCell<Option<glib::SourceId>>,
    busy: Cell<bool>,
}

impl Ctx {
    /// Короткое сообщение внизу окна.
    pub fn toast(&self, text: &str) {
        let toast = adw::Toast::builder().title(text).use_markup(false).timeout(4).build();
        self.toasts.add_toast(toast);
    }

    /// Сообщение с кнопкой действия (например, «Показать в Файлах»).
    pub fn toast_action(&self, text: &str, button: &str, action: impl Fn() + 'static) {
        let toast = adw::Toast::builder()
            .title(text)
            .use_markup(false)
            .button_label(button)
            .timeout(10)
            .build();
        toast.connect_button_clicked(move |_| action());
        self.toasts.add_toast(toast);
    }

    /// Предупреждение о неверно заполненной форме.
    pub fn warn(&self, title: &'static str, message: &'static str) {
        self.toast(&format!("{} — {}", t(title), t(message)));
    }

    /// Диалог с подробностями (ошибки ядра бывают длинными).
    pub fn alert(&self, heading: &str, body: &str) {
        let dialog = adw::AlertDialog::new(Some(heading), Some(body));
        dialog.add_response("close", t("Close"));
        dialog.set_default_response(Some("close"));
        dialog.set_close_response("close");
        dialog.present(Some(&self.window));
    }

    pub fn error(&self, body: &str) {
        self.alert(t("Error"), body);
    }

    fn set_busy(&self, busy: bool) {
        self.busy.set(busy);
        for w in self.lockable.borrow().iter() {
            w.set_sensitive(!busy);
        }
        self.progress.set_visible(busy);
        if busy {
            let bar = self.progress.clone();
            *self.pulse.borrow_mut() = Some(glib::timeout_add_local(
                std::time::Duration::from_millis(80),
                move || {
                    bar.pulse();
                    glib::ControlFlow::Continue
                },
            ));
        } else if let Some(id) = self.pulse.borrow_mut().take() {
            id.remove();
        }
    }

    /// Выполняет тяжёлую работу ядра в отдельном потоке; интерфейс остаётся живым.
    pub fn run<T: Send + 'static>(
        self: &Rc<Self>,
        work: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(T) + 'static,
    ) {
        if self.busy.get() {
            return;
        }
        self.set_busy(true);
        let ctx = self.clone();
        glib::spawn_future_local(async move {
            let result = gio::spawn_blocking(work).await;
            ctx.set_busy(false);
            match result {
                Ok(v) => done(v),
                Err(_) => ctx.error(t("Unexpected error")),
            }
        });
    }
}

/// Страница: виджет, очистка полей и приём перетащенных файлов.
pub trait Page {
    fn widget(&self) -> gtk::Widget;
    /// Очищает поля (в том числе пароли). Вызывается при уходе со вкладки.
    fn reset(&self);
    /// Файлы, перетащенные в окно, пока вкладка открыта.
    fn dropped(&self, _paths: Vec<String>) {}
}

pub struct AppWindow {
    pub ctx: Rc<Ctx>,
    stack: adw::ViewStack,
    pages: Vec<(&'static str, Rc<dyn Page>)>,
    open: Rc<open::OpenPage>,
}

impl AppWindow {
    fn show_page(&self, name: &str) {
        self.stack.set_visible_child_name(name);
    }
}

fn build_window(app: &adw::Application) -> Rc<AppWindow> {
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("ZLock Vault")
        .icon_name(APP_ID)
        .default_width(680)
        .default_height(780)
        .width_request(360)
        .height_request(294)
        .build();

    let toasts = adw::ToastOverlay::new();
    let progress = gtk::ProgressBar::builder().visible(false).build();
    progress.add_css_class("osd");

    let ctx = Rc::new(Ctx {
        window: window.clone(),
        toasts: toasts.clone(),
        progress: progress.clone(),
        lockable: RefCell::new(vec![]),
        pulse: RefCell::new(None),
        busy: Cell::new(false),
    });

    let pack_page = pack::PackPage::new(&ctx);
    let open_page = open::OpenPage::new(&ctx);
    let keys_page = keys::KeysPage::new(&ctx);

    let stack = adw::ViewStack::new();
    stack.set_vexpand(true);
    stack.add_titled_with_icon(
        &pack_page.widget(),
        Some("pack"),
        t("Create"),
        "package-x-generic-symbolic",
    );
    stack.add_titled_with_icon(&open_page.widget(), Some("open"), t("Open"), "folder-open-symbolic");
    stack.add_titled_with_icon(&keys_page.widget(), Some("keys"), t("Keys"), "dialog-password-symbolic");

    let switcher = adw::ViewSwitcher::builder()
        .stack(&stack)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    let bar = adw::ViewSwitcherBar::builder().stack(&stack).build();

    // Главное меню
    let menu = gio::Menu::new();
    let section = gio::Menu::new();
    section.append(Some(t("Preferences")), Some("app.preferences"));
    section.append(Some(&tf("About {0}", &["ZLock Vault"])), Some("app.about"));
    menu.append_section(None, &section);
    let docs = gio::Menu::new();
    docs.append(Some(t("New Markdown document")), Some("app.zmd-new"));
    docs.append(Some(t("Open Markdown document…")), Some("app.zmd-open"));
    menu.append_section(None, &docs);
    let quit = gio::Menu::new();
    quit.append(Some(t("Quit")), Some("app.quit"));
    menu.append_section(None, &quit);
    let menu_button = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .menu_model(&menu)
        .primary(true)
        .tooltip_text(t("Main menu"))
        .build();

    let header = adw::HeaderBar::new();
    header.set_title_widget(Some(&switcher));
    header.pack_end(&menu_button);

    let title = adw::WindowTitle::new("ZLock Vault", "");

    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.add_top_bar(&progress);
    view.set_content(Some(&stack));
    view.add_bottom_bar(&bar);
    toasts.set_child(Some(&view));
    window.set_content(Some(&toasts));

    // Узкое окно (телефон, половина экрана): переключатель уходит вниз
    let bp = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
        adw::BreakpointConditionLengthType::MaxWidth,
        550.0,
        adw::LengthUnit::Sp,
    ));
    bp.add_setter(&bar, "reveal", Some(&true.to_value()));
    bp.add_setter(&header, "title-widget", Some(&title.to_value()));
    window.add_breakpoint(bp);

    ctx.lockable.borrow_mut().extend([
        stack.clone().upcast::<gtk::Widget>(),
        switcher.clone().upcast::<gtk::Widget>(),
        bar.clone().upcast::<gtk::Widget>(),
    ]);

    let pages: Vec<(&'static str, Rc<dyn Page>)> = vec![
        ("pack", pack_page as Rc<dyn Page>),
        ("open", open_page.clone() as Rc<dyn Page>),
        ("keys", keys_page as Rc<dyn Page>),
    ];
    let aw = Rc::new(AppWindow {
        ctx: ctx.clone(),
        stack: stack.clone(),
        pages,
        open: open_page,
    });

    // Уходя со вкладки, очищаем её поля (пароли, пути, списки)
    let previous = Rc::new(RefCell::new(String::from("pack")));
    {
        let aw = Rc::downgrade(&aw);
        stack.connect_visible_child_name_notify(move |s| {
            let Some(aw) = aw.upgrade() else { return };
            let now = s.visible_child_name().map(|n| n.to_string()).unwrap_or_default();
            let prev = previous.replace(now.clone());
            if prev != now {
                if let Some((_, page)) = aw.pages.iter().find(|(n, _)| *n == prev) {
                    page.reset();
                }
            }
        });
    }

    // Переход на вкладку по Alt+1…3
    let nav = gio::SimpleAction::new("show-page", Some(glib::VariantTy::STRING));
    {
        let aw = Rc::downgrade(&aw);
        nav.connect_activate(move |_, v| {
            if let (Some(aw), Some(name)) = (aw.upgrade(), v.and_then(|v| v.str())) {
                aw.show_page(name);
            }
        });
    }
    window.add_action(&nav);

    // Перетаскивание файлов в окно
    let drop = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    {
        let aw = Rc::downgrade(&aw);
        drop.connect_drop(move |_, value, _, _| {
            let Some(aw) = aw.upgrade() else { return false };
            let Ok(list) = value.get::<gdk::FileList>() else {
                return false;
            };
            let paths: Vec<String> = list
                .files()
                .iter()
                .filter_map(|f| f.path())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            if paths.is_empty() {
                return false;
            }
            let name = aw.stack.visible_child_name().map(|n| n.to_string()).unwrap_or_default();
            if let Some((_, page)) = aw.pages.iter().find(|(n, _)| *n == name) {
                page.dropped(paths);
            }
            true
        });
    }
    window.add_controller(drop);

    aw
}

/// Создаёт и показывает главное окно. Возвращает его.
fn present_new(app: &adw::Application) -> Rc<AppWindow> {
    let aw = build_window(app);
    aw.ctx.window.present();
    aw
}

thread_local! {
    static CURRENT: RefCell<Option<Rc<AppWindow>>> = const { RefCell::new(None) };
}

fn current_or_new(app: &adw::Application) -> Rc<AppWindow> {
    if let Some(aw) = CURRENT.with(|c| c.borrow().clone()) {
        if aw.ctx.window.is_visible() {
            return aw;
        }
    }
    let aw = present_new(app);
    CURRENT.with(|c| *c.borrow_mut() = Some(aw.clone()));
    aw
}

/// Пересоздаёт окно (после смены языка: все подписи строятся заново).
pub(crate) fn rebuild(app: &adw::Application) {
    let old = CURRENT.with(|c| c.borrow_mut().take());
    let aw = present_new(app);
    CURRENT.with(|c| *c.borrow_mut() = Some(aw));
    if let Some(old) = old {
        old.ctx.window.destroy();
    }
}

pub fn activate(app: &adw::Application) {
    let aw = current_or_new(app);
    aw.ctx.window.present();
}

/// Файлы, переданные при запуске (`zlock-gtk архив.zlock`): открываем вкладку «Открыть».
pub fn open_files(app: &adw::Application, files: &[gio::File]) {
    let (docs, others): (Vec<_>, Vec<_>) = files
        .iter()
        .filter_map(|f| f.path())
        .partition(|p| editor::is_document(p));
    for d in &docs {
        editor::open_path(app, d);
    }
    if others.is_empty() && !docs.is_empty() {
        return;
    }
    let aw = current_or_new(app);
    aw.ctx.window.present();
    if let Some(path) = others.first() {
        aw.show_page("open");
        aw.open.set_archive(&path.to_string_lossy());
    }
}

/// Действия приложения: меню, настройки, о программе, выход.
pub fn install_actions(app: &adw::Application) {
    let about = gio::SimpleAction::new("about", None);
    {
        let app = app.clone();
        about.connect_activate(move |_, _| {
            if let Some(w) = app.active_window() {
                show_about(&w);
            }
        });
    }
    let preferences = gio::SimpleAction::new("preferences", None);
    {
        let app = app.clone();
        preferences.connect_activate(move |_, _| {
            if let Some(w) = app.active_window() {
                prefs::show(&app, &w);
            }
        });
    }
    let quit = gio::SimpleAction::new("quit", None);
    {
        let app = app.clone();
        quit.connect_activate(move |_, _| app.quit());
    }
    let zmd_new = gio::SimpleAction::new("zmd-new", None);
    {
        let app = app.clone();
        zmd_new.connect_activate(move |_, _| editor::new_document(&app));
    }
    let zmd_open = gio::SimpleAction::new("zmd-open", None);
    {
        let app = app.clone();
        zmd_open.connect_activate(move |_, _| {
            if let Some(w) = app.active_window() {
                editor::pick_and_open_from(&app, &w);
            }
        });
    }
    app.add_action(&zmd_new);
    app.add_action(&zmd_open);
    app.add_action(&about);
    app.add_action(&preferences);
    app.add_action(&quit);
    app.set_accels_for_action("app.quit", &["<Control>q"]);
    app.set_accels_for_action("app.preferences", &["<Control>comma"]);
    app.set_accels_for_action("win.show-page::pack", &["<Alt>1"]);
    app.set_accels_for_action("win.show-page::open", &["<Alt>2"]);
    app.set_accels_for_action("win.show-page::keys", &["<Alt>3"]);
}

fn show_about(parent: &gtk::Window) {
    let debug = format!(
        "zlock_core {}\nGTK {}.{}.{}\nlibadwaita {}.{}.{}",
        engine::version(),
        gtk::major_version(),
        gtk::minor_version(),
        gtk::micro_version(),
        adw::major_version(),
        adw::minor_version(),
        adw::micro_version(),
    );
    let dialog = adw::AboutDialog::builder()
        .application_name("ZLock Vault")
        .application_icon(APP_ID)
        .developer_name("PsyGioX")
        .version(env!("CARGO_PKG_VERSION"))
        .website("https://github.com/PsyGioX/zlock")
        .issue_url("https://github.com/PsyGioX/zlock/issues")
        .support_url("https://github.com/PsyGioX/zlock")
        .developers(vec!["PsyGioX https://github.com/PsyGioX".to_string()])
        .copyright("© 2026 PsyGioX")
        .license_type(gtk::License::MitX11)
        .comments(t("Archiver with strong encryption: AES-256, Argon2id and hybrid post-quantum protection (ML-KEM-768 + X25519). Rust core, GTK 4 and libadwaita interface."))
        .debug_info(debug)
        .debug_info_filename("zlock-debug-info.txt")
        .build();
    dialog.present(Some(parent));
}
