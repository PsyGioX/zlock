// zlock-gtk — редактор документов .zmd (Markdown + картинки, MDZip) с живым просмотром
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Документ целиком живёт в памяти (`zmd::Document`). Просмотр рисуется без веб-движка: события
// pulldown-cmark превращаются в текст с тегами GtkTextBuffer, картинки — в GtkPicture.
use super::dialogs;
use crate::i18n::{t, tf};
use adw::prelude::*;
use gtk::{gdk, gio, glib, pango};
use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use zeroize::Zeroizing;
use zlock_core::archive::{self, Credentials, Kind};
use zlock_core::kdf::Factors;
use zlock_core::zmd;

const MAX_IMAGE: u64 = 32 * 1024 * 1024;
/// Подсветка и просмотр для очень больших файлов отключаются (они пересчитываются целиком).
const MAX_LIVE: usize = 300_000;

type EdAction = Box<dyn Fn(&Rc<Editor>)>;

thread_local! {
    static EDITORS: RefCell<Vec<Rc<Editor>>> = const { RefCell::new(Vec::new()) };
}

/// Что защищает документ при сохранении. Секреты живут только в памяти окна.
#[derive(Clone, Default)]
struct Protect {
    password: Option<Zeroizing<String>>,
    phrase: Option<Zeroizing<String>>,
    hw: bool,
}

impl Protect {
    fn on(&self) -> bool {
        self.password.is_some() || self.phrase.is_some() || self.hw
    }

    fn to_core(&self) -> zmd::Protection {
        zmd::Protection {
            factors: Factors {
                hw: self.hw,
                phrase: self.phrase.is_some(),
                password: self.password.is_some(),
                pq: false,
            },
            phrase: self.phrase.clone(),
            password: self.password.clone(),
            recipient: None,
            for_hwid: None,
            allow_weak: false,
        }
    }
}

pub struct Editor {
    window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    content: gtk::Widget,
    spinner: gtk::Spinner,
    title: adw::WindowTitle,
    buffer: gtk::TextBuffer,
    preview: gtk::TextView,
    preview_widgets: RefCell<Vec<gtk::Widget>>,
    preview_links: RefCell<Vec<(i32, i32, String)>>,
    files_list: gtk::ListBox,
    stats: gtk::Label,
    doc: RefCell<zmd::Document>,
    path: RefCell<Option<PathBuf>>,
    protect: RefCell<Protect>,
    was_protected: Cell<bool>,
    /// Заголовок манифеста следует за первой строкой `# …`.
    title_synced: Cell<bool>,
    dirty: Cell<bool>,
    busy: Cell<bool>,
    closing: Cell<bool>,
    loading: Cell<bool>,
    hl_timer: Rc<RefCell<Option<glib::SourceId>>>,
    pv_timer: Rc<RefCell<Option<glib::SourceId>>>,
}

// ---------- теги ----------

fn init_tags(buf: &gtk::TextBuffer) {
    let dark = adw::StyleManager::default().is_dark();
    let link = if dark {
        gdk::RGBA::new(0.47, 0.68, 0.93, 1.0)
    } else {
        gdk::RGBA::new(0.11, 0.44, 0.83, 1.0)
    };
    let dim = gdk::RGBA::new(0.5, 0.5, 0.5, 1.0);
    let shade = gdk::RGBA::new(0.5, 0.5, 0.5, 0.18);
    let table = buf.tag_table();
    let add = |tag: gtk::TextTag| {
        table.add(&tag);
    };
    for (name, scale) in [("h1", 1.7), ("h2", 1.4), ("h3", 1.2)] {
        add(gtk::TextTag::builder()
            .name(name)
            .weight(700)
            .scale(scale)
            .pixels_above_lines(10)
            .pixels_below_lines(4)
            .build());
    }
    add(gtk::TextTag::builder().name("bold").weight(700).build());
    add(gtk::TextTag::builder()
        .name("italic")
        .style(pango::Style::Italic)
        .build());
    add(gtk::TextTag::builder().name("strike").strikethrough(true).build());
    add(gtk::TextTag::builder()
        .name("code")
        .family("monospace")
        .background_rgba(&shade)
        .build());
    add(gtk::TextTag::builder()
        .name("codeblock")
        .family("monospace")
        .paragraph_background_rgba(&shade)
        .left_margin(12)
        .right_margin(12)
        .build());
    add(gtk::TextTag::builder()
        .name("quote")
        .foreground_rgba(&dim)
        .left_margin(18)
        .style(pango::Style::Italic)
        .build());
    add(gtk::TextTag::builder()
        .name("link")
        .foreground_rgba(&link)
        .underline(pango::Underline::Single)
        .build());
    add(gtk::TextTag::builder().name("dim").foreground_rgba(&dim).build());
}

/// Подсветка Markdown в окне редактирования.
fn highlight(buf: &gtk::TextBuffer) {
    let (s, e) = buf.bounds();
    buf.remove_all_tags(&s, &e);
    let text = buf.text(&s, &e, false).to_string();
    if text.len() > MAX_LIVE / 2 {
        return;
    }
    // смещения pulldown-cmark — в байтах, GtkTextBuffer считает символами
    let mut map = vec![0i32; text.len() + 1];
    let mut n = 0i32;
    for (bi, ch) in text.char_indices() {
        for k in 0..ch.len_utf8() {
            map[bi + k] = n;
        }
        n += 1;
    }
    map[text.len()] = n;
    let apply = |name: &str, r: std::ops::Range<usize>| {
        let a = buf.iter_at_offset(map[r.start]);
        let b = buf.iter_at_offset(map[r.end.min(text.len())]);
        buf.apply_tag_by_name(name, &a, &b);
    };
    for (ev, r) in Parser::new_ext(&text, parser_options()).into_offset_iter() {
        match ev {
            Event::Start(Tag::Heading { level, .. }) => apply(
                match level {
                    HeadingLevel::H1 => "h1",
                    HeadingLevel::H2 => "h2",
                    _ => "h3",
                },
                r,
            ),
            Event::Start(Tag::Strong) => apply("bold", r),
            Event::Start(Tag::Emphasis) => apply("italic", r),
            Event::Start(Tag::Strikethrough) => apply("strike", r),
            Event::Start(Tag::CodeBlock(_)) => apply("codeblock", r),
            Event::Start(Tag::BlockQuote(_)) => apply("quote", r),
            Event::Start(Tag::Link { .. }) => apply("link", r),
            Event::Code(_) => apply("code", r),
            _ => {}
        }
    }
}

fn parser_options() -> Options {
    Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS | Options::ENABLE_FOOTNOTES
}

// ---------- просмотр ----------

struct Renderer<'a> {
    buf: gtk::TextBuffer,
    view: &'a gtk::TextView,
    entry: &'a str,
    assets: &'a BTreeMap<String, Vec<u8>>,
    tags: Vec<&'static str>,
    lists: Vec<Option<u64>>,
    link_start: Vec<(i32, String)>,
    links: Vec<(i32, i32, String)>,
    widgets: Vec<gtk::Widget>,
    image_alt: Option<(String, String)>,
    newlines: u32,
}

impl<'a> Renderer<'a> {
    fn put(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut it = self.buf.end_iter();
        if self.tags.is_empty() {
            self.buf.insert(&mut it, text);
        } else {
            self.buf.insert_with_tags_by_name(&mut it, text, &self.tags);
        }
        let trailing = text.chars().rev().take_while(|c| *c == '\n').count() as u32;
        self.newlines = if trailing == text.chars().count() as u32 {
            self.newlines + trailing
        } else {
            trailing
        };
    }

    /// Пустая строка между блоками.
    fn gap(&mut self) {
        if self.buf.char_count() == 0 {
            return;
        }
        while self.newlines < 2 {
            let mut it = self.buf.end_iter();
            self.buf.insert(&mut it, "\n");
            self.newlines += 1;
        }
    }

    fn line(&mut self) {
        if self.buf.char_count() > 0 && self.newlines < 1 {
            let mut it = self.buf.end_iter();
            self.buf.insert(&mut it, "\n");
            self.newlines = 1;
        }
    }

    fn push(&mut self, tag: &'static str) {
        self.tags.push(tag);
    }

    fn pop(&mut self) {
        self.tags.pop();
    }

    fn image(&mut self, dest: &str, alt: &str) {
        let tex = zmd::resolve_link(self.entry, dest)
            .and_then(|p| self.assets.get(&p))
            .and_then(|b| gdk::Texture::from_bytes(&glib::Bytes::from(b.as_slice())).ok());
        match tex {
            Some(tex) => {
                let (mut w, mut h) = (tex.width().max(1), tex.height().max(1));
                if w > 560 {
                    h = h * 560 / w;
                    w = 560;
                }
                let pic = gtk::Picture::for_paintable(&tex);
                pic.set_can_shrink(true);
                pic.set_size_request(w, h);
                pic.set_halign(gtk::Align::Start);
                pic.set_tooltip_text(Some(alt));
                let mut it = self.buf.end_iter();
                let anchor = self.buf.create_child_anchor(&mut it);
                self.view.add_child_at_anchor(&pic, &anchor);
                self.widgets.push(pic.upcast());
                self.newlines = 0;
            }
            None => {
                self.push("dim");
                self.put(&format!("[{}]", if alt.is_empty() { dest } else { alt }));
                self.pop();
            }
        }
    }

    fn event(&mut self, ev: Event) {
        if let Some((alt, _)) = &mut self.image_alt {
            match &ev {
                Event::Text(s) | Event::Code(s) => alt.push_str(s),
                Event::End(TagEnd::Image) => {
                    let (alt, dest) = self.image_alt.take().unwrap_or_default();
                    self.image(&dest, &alt);
                }
                _ => {}
            }
            return;
        }
        match ev {
            Event::Start(tag) => match tag {
                Tag::Heading { level, .. } => {
                    self.gap();
                    self.push(match level {
                        HeadingLevel::H1 => "h1",
                        HeadingLevel::H2 => "h2",
                        _ => "h3",
                    });
                }
                Tag::Paragraph => {
                    if self.lists.is_empty() {
                        self.gap();
                    } else {
                        self.line();
                    }
                }
                Tag::BlockQuote(_) => {
                    self.gap();
                    self.push("quote");
                }
                Tag::CodeBlock(_) => {
                    self.gap();
                    self.push("codeblock");
                }
                Tag::List(first) => {
                    if self.lists.is_empty() {
                        self.gap();
                    }
                    self.lists.push(first);
                }
                Tag::Item => {
                    self.line();
                    let depth = self.lists.len().saturating_sub(1);
                    let marker = match self.lists.last_mut() {
                        Some(Some(n)) => {
                            let m = format!("{n}. ");
                            *n += 1;
                            m
                        }
                        _ => "• ".to_owned(),
                    };
                    self.put(&format!("{}{marker}", "    ".repeat(depth)));
                }
                Tag::Emphasis => self.push("italic"),
                Tag::Strong => self.push("bold"),
                Tag::Strikethrough => self.push("strike"),
                Tag::Link { dest_url, .. } => {
                    self.link_start.push((self.buf.char_count(), dest_url.to_string()));
                    self.push("link");
                }
                Tag::Image { dest_url, .. } => self.image_alt = Some((String::new(), dest_url.to_string())),
                Tag::Table(_) => self.gap(),
                Tag::TableHead => self.push("bold"),
                Tag::FootnoteDefinition(name) => {
                    self.gap();
                    self.put(&format!("[{name}] "));
                }
                _ => {}
            },
            Event::End(tag) => match tag {
                TagEnd::Heading(_) => {
                    self.pop();
                    self.put("\n");
                }
                TagEnd::Paragraph => self.put("\n"),
                TagEnd::BlockQuote(_) => self.pop(),
                TagEnd::CodeBlock => {
                    self.pop();
                    self.line();
                }
                TagEnd::List(_) => {
                    self.lists.pop();
                }
                TagEnd::Item => self.line(),
                TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough => self.pop(),
                TagEnd::Link => {
                    self.pop();
                    if let Some((start, url)) = self.link_start.pop() {
                        self.links.push((start, self.buf.char_count(), url));
                    }
                }
                TagEnd::TableHead => {
                    self.pop();
                    self.put("\n");
                }
                TagEnd::TableRow => self.put("\n"),
                TagEnd::TableCell => self.put("  │  "),
                _ => {}
            },
            Event::Text(s) => self.put(&s),
            Event::Code(s) => {
                self.push("code");
                self.put(&s);
                self.pop();
            }
            Event::Html(s) | Event::InlineHtml(s) => self.put(&s),
            Event::SoftBreak => self.put(" "),
            Event::HardBreak => self.put("\n"),
            Event::Rule => {
                self.gap();
                self.push("dim");
                self.put(&"─".repeat(32));
                self.put("\n");
                self.pop();
            }
            Event::TaskListMarker(done) => self.put(if done { "☑ " } else { "☐ " }),
            Event::FootnoteReference(name) => {
                self.push("dim");
                self.put(&format!("[{name}]"));
                self.pop();
            }
            _ => {}
        }
    }
}

fn confirm_title(path: Option<&Path>, doc: &zmd::Document) -> String {
    match path {
        Some(p) => p
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| doc.title()),
        None => doc.title(),
    }
}

fn safe_asset_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim_start_matches('.').to_owned();
    if cleaned.is_empty() {
        "image".to_owned()
    } else {
        cleaned
    }
}

fn human_size(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", n as f64 / 1048576.0)
    }
}

/// Одноразовое выполнение тяжёлой работы вне потока интерфейса.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    gio::spawn_blocking(f).await.ok()
}

fn schedule(slot: &Rc<RefCell<Option<glib::SourceId>>>, ms: u64, f: impl FnOnce() + 'static) {
    if let Some(id) = slot.borrow_mut().take() {
        id.remove();
    }
    let s2 = slot.clone();
    let id = glib::timeout_add_local_once(std::time::Duration::from_millis(ms), move || {
        s2.borrow_mut().take();
        f();
    });
    *slot.borrow_mut() = Some(id);
}

// ---------- окно ----------

impl Editor {
    fn build(app: &adw::Application, doc: zmd::Document, path: Option<PathBuf>) -> Rc<Self> {
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .icon_name(crate::APP_ID)
            .default_width(1000)
            .default_height(720)
            .width_request(360)
            .height_request(294)
            .build();

        let buffer = gtk::TextBuffer::new(None);
        init_tags(&buffer);
        let view = gtk::TextView::builder()
            .buffer(&buffer)
            .wrap_mode(gtk::WrapMode::WordChar)
            .left_margin(14)
            .right_margin(14)
            .top_margin(12)
            .bottom_margin(12)
            .accepts_tab(true)
            .monospace(false)
            .build();
        view.update_property(&[gtk::accessible::Property::Label(t("Markdown editor"))]);
        let edit_scroll = gtk::ScrolledWindow::builder()
            .child(&view)
            .hexpand(true)
            .vexpand(true)
            .build();

        let preview = gtk::TextView::builder()
            .editable(false)
            .cursor_visible(false)
            .wrap_mode(gtk::WrapMode::WordChar)
            .left_margin(18)
            .right_margin(18)
            .top_margin(12)
            .bottom_margin(12)
            .build();
        preview.update_property(&[gtk::accessible::Property::Label(t("Preview"))]);
        init_tags(&preview.buffer());
        let preview_scroll = gtk::ScrolledWindow::builder()
            .child(&preview)
            .hexpand(true)
            .vexpand(true)
            .build();
        preview_scroll.add_css_class("view");

        let split = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .vexpand(true)
            .build();
        split.append(&edit_scroll);
        split.append(&gtk::Separator::new(gtk::Orientation::Vertical));
        split.append(&preview_scroll);

        let stats = gtk::Label::builder()
            .halign(gtk::Align::End)
            .margin_end(12)
            .margin_top(4)
            .margin_bottom(4)
            .build();
        stats.add_css_class("dim-label");
        stats.add_css_class("caption");

        let toolbar = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(2)
            .margin_start(6)
            .margin_end(6)
            .margin_top(4)
            .margin_bottom(4)
            .build();
        let tool_scroll = gtk::ScrolledWindow::builder()
            .child(&toolbar)
            .vscrollbar_policy(gtk::PolicyType::Never)
            .hscrollbar_policy(gtk::PolicyType::Automatic)
            .build();

        let spinner = gtk::Spinner::builder().visible(false).build();
        let title = adw::WindowTitle::new("", "");

        let preview_btn = gtk::ToggleButton::builder()
            .icon_name("view-dual-symbolic")
            .tooltip_text(t("Show preview (Ctrl+Shift+P)"))
            .active(true)
            .build();
        preview_btn
            .bind_property("active", &preview_scroll, "visible")
            .sync_create()
            .build();

        let files_list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
        files_list.add_css_class("boxed-list");
        let add_image = gtk::Button::builder()
            .label(t("Add image…"))
            .css_classes(["suggested-action"])
            .build();
        let pop_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .margin_top(8)
            .margin_bottom(8)
            .margin_start(8)
            .margin_end(8)
            .build();
        let pop_scroll = gtk::ScrolledWindow::builder()
            .child(&files_list)
            .propagate_natural_height(true)
            .max_content_height(280)
            .min_content_width(300)
            .build();
        pop_box.append(&pop_scroll);
        pop_box.append(&add_image);
        let files_pop = gtk::Popover::builder().child(&pop_box).build();
        let files_btn = gtk::MenuButton::builder()
            .icon_name("folder-pictures-symbolic")
            .tooltip_text(t("Images and files of the document"))
            .popover(&files_pop)
            .build();

        let menu = gio::Menu::new();
        let s1 = gio::Menu::new();
        s1.append(Some(t("New document")), Some("win.zmd-new"));
        s1.append(Some(t("Open document…")), Some("win.zmd-open"));
        s1.append(Some(t("Save as…")), Some("win.zmd-save-as"));
        menu.append_section(None, &s1);
        let s2 = gio::Menu::new();
        s2.append(Some(t("Protection…")), Some("win.zmd-protect"));
        s2.append(Some(t("Document title…")), Some("win.zmd-title"));
        menu.append_section(None, &s2);
        let menu_btn = gtk::MenuButton::builder()
            .icon_name("open-menu-symbolic")
            .menu_model(&menu)
            .tooltip_text(t("Main menu"))
            .primary(true)
            .build();

        let save_btn = gtk::Button::builder()
            .label(t("Save"))
            .tooltip_text(t("Save (Ctrl+S)"))
            .css_classes(["suggested-action"])
            .build();
        let open_btn = gtk::Button::builder()
            .icon_name("document-open-symbolic")
            .tooltip_text(t("Open document… (Ctrl+O)"))
            .build();

        let header = adw::HeaderBar::new();
        header.set_title_widget(Some(&title));
        header.pack_start(&open_btn);
        header.pack_start(&spinner);
        header.pack_end(&menu_btn);
        header.pack_end(&save_btn);
        header.pack_end(&files_btn);
        header.pack_end(&preview_btn);

        let body = gtk::Box::builder().orientation(gtk::Orientation::Vertical).build();
        body.append(&tool_scroll);
        body.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        body.append(&split);
        body.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        body.append(&stats);

        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&body));
        let tv = adw::ToolbarView::new();
        tv.add_top_bar(&header);
        tv.set_content(Some(&toasts));
        window.set_content(Some(&tv));

        // Узкое окно: редактор и просмотр друг под другом
        let bp = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
            adw::BreakpointConditionLengthType::MaxWidth,
            640.0,
            adw::LengthUnit::Sp,
        ));
        bp.add_setter(&split, "orientation", Some(&gtk::Orientation::Vertical.to_value()));
        bp.add_setter(&open_btn, "visible", Some(&false.to_value()));
        bp.add_setter(&save_btn, "icon-name", Some(&"document-save-symbolic".to_value()));
        window.add_breakpoint(bp);

        let ed = Rc::new(Editor {
            window: window.clone(),
            toasts,
            content: body.clone().upcast(),
            spinner,
            title,
            buffer: buffer.clone(),
            preview,
            preview_widgets: RefCell::new(vec![]),
            preview_links: RefCell::new(vec![]),
            files_list,
            stats,
            doc: RefCell::new(doc),
            path: RefCell::new(path),
            protect: RefCell::new(Protect::default()),
            was_protected: Cell::new(false),
            title_synced: Cell::new(false),
            dirty: Cell::new(false),
            busy: Cell::new(false),
            closing: Cell::new(false),
            loading: Cell::new(false),
            hl_timer: Rc::new(RefCell::new(None)),
            pv_timer: Rc::new(RefCell::new(None)),
        });

        ed.build_toolbar(&toolbar, &view);
        ed.wire(&view, &save_btn, &open_btn, &add_image, &files_pop, &preview_btn);
        ed.load_into_buffer();
        ed.refresh_title();
        EDITORS.with(|e| e.borrow_mut().push(ed.clone()));
        ed
    }

    fn weak_action(self: &Rc<Self>, name: &str, f: impl Fn(&Rc<Editor>) + 'static) {
        let weak = Rc::downgrade(self);
        let a = gio::SimpleAction::new(name, None);
        a.connect_activate(move |_, _| {
            if let Some(ed) = weak.upgrade() {
                f(&ed);
            }
        });
        self.window.add_action(&a);
    }

    fn wire(
        self: &Rc<Self>,
        view: &gtk::TextView,
        save_btn: &gtk::Button,
        open_btn: &gtk::Button,
        add_image: &gtk::Button,
        files_pop: &gtk::Popover,
        preview_btn: &gtk::ToggleButton,
    ) {
        let app = self
            .window
            .application()
            .and_then(|a| a.downcast::<adw::Application>().ok());

        // изменение текста
        {
            let weak = Rc::downgrade(self);
            self.buffer.connect_changed(move |_| {
                let Some(ed) = weak.upgrade() else { return };
                if ed.loading.get() {
                    return;
                }
                if !ed.dirty.replace(true) {
                    ed.refresh_title();
                }
                let w1 = Rc::downgrade(&ed);
                schedule(&ed.hl_timer, 120, move || {
                    if let Some(ed) = w1.upgrade() {
                        highlight(&ed.buffer);
                        ed.update_stats();
                    }
                });
                let w2 = Rc::downgrade(&ed);
                schedule(&ed.pv_timer, 300, move || {
                    if let Some(ed) = w2.upgrade() {
                        ed.render_preview();
                    }
                });
            });
        }

        // действия
        {
            let w = Rc::downgrade(self);
            save_btn.connect_clicked(move |_| {
                if let Some(ed) = w.upgrade() {
                    ed.save(false, false);
                }
            });
            let a = app.clone();
            let w = Rc::downgrade(self);
            open_btn.connect_clicked(move |_| {
                if let (Some(ed), Some(app)) = (w.upgrade(), a.clone()) {
                    ed.pick_and_open(&app);
                }
            });
        }
        self.weak_action("zmd-save-as", |ed| ed.save(true, false));
        self.weak_action("zmd-protect", |ed| ed.protect_dialog());
        self.weak_action("zmd-title", |ed| ed.title_dialog());
        if let Some(app) = app.clone() {
            let a2 = app.clone();
            self.weak_action("zmd-new", move |_| new_document(&a2));
            self.weak_action("zmd-open", move |ed| ed.pick_and_open(&app));
        }
        {
            let w = Rc::downgrade(self);
            add_image.connect_clicked(move |b| {
                if let Some(pop) = b.ancestor(gtk::Popover::static_type()).and_downcast::<gtk::Popover>() {
                    pop.popdown();
                }
                if let Some(ed) = w.upgrade() {
                    ed.add_image_dialog();
                }
            });
            let w = Rc::downgrade(self);
            files_pop.connect_show(move |_| {
                if let Some(ed) = w.upgrade() {
                    ed.rebuild_files();
                }
            });
        }

        // горячие клавиши
        let sc = gtk::ShortcutController::new();
        sc.set_propagation_phase(gtk::PropagationPhase::Capture);
        let bind = |keys: &str, f: EdAction| {
            let w = Rc::downgrade(self);
            let action = gtk::CallbackAction::new(move |_, _| {
                if let Some(ed) = w.upgrade() {
                    f(&ed);
                }
                glib::Propagation::Stop
            });
            if let Some(trigger) = gtk::ShortcutTrigger::parse_string(keys) {
                sc.add_shortcut(gtk::Shortcut::new(Some(trigger), Some(action)));
            }
        };
        bind("<Control>s", Box::new(|ed| ed.save(false, false)));
        bind("<Control><Shift>s", Box::new(|ed| ed.save(true, false)));
        if let Some(app) = app.clone() {
            let a = app.clone();
            bind("<Control>o", Box::new(move |ed| ed.pick_and_open(&a)));
            bind("<Control>n", Box::new(move |_| new_document(&app)));
        }
        let b = view.buffer();
        {
            let b2 = b.clone();
            bind(
                "<Control>b",
                Box::new(move |_| wrap_selection(&b2, "**", "**", t("bold"))),
            );
            let b2 = b.clone();
            bind(
                "<Control>i",
                Box::new(move |_| wrap_selection(&b2, "*", "*", t("italic"))),
            );
            let b2 = b.clone();
            bind("<Control>k", Box::new(move |_| insert_link(&b2)));
        }
        let pb = preview_btn.clone();
        bind("<Control><Shift>p", Box::new(move |_| pb.set_active(!pb.is_active())));
        self.window.add_controller(sc);

        // закрытие окна
        {
            let w = Rc::downgrade(self);
            self.window.connect_close_request(move |_| {
                let Some(ed) = w.upgrade() else {
                    return glib::Propagation::Proceed;
                };
                if ed.closing.get() || !ed.dirty.get() {
                    return glib::Propagation::Proceed;
                }
                ed.ask_close();
                glib::Propagation::Stop
            });
            let w = Rc::downgrade(self);
            self.window.connect_destroy(move |_| {
                if let Some(ed) = w.upgrade() {
                    EDITORS.with(|e| e.borrow_mut().retain(|x| !Rc::ptr_eq(x, &ed)));
                }
            });
        }

        // перетаскивание картинок в окно
        let drop = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
        {
            let w = Rc::downgrade(self);
            drop.connect_drop(move |_, value, _, _| {
                let (Some(ed), Ok(list)) = (w.upgrade(), value.get::<gdk::FileList>()) else {
                    return false;
                };
                let mut any = false;
                for f in list.files().iter().filter_map(|f| f.path()) {
                    any |= ed.add_image_from(&f, true);
                }
                any
            });
        }
        self.window.add_controller(drop);

        // ссылки в просмотре
        let click = gtk::GestureClick::new();
        {
            let w = Rc::downgrade(self);
            click.connect_released(move |g, _, x, y| {
                let Some(ed) = w.upgrade() else { return };
                let (bx, by) = ed
                    .preview
                    .window_to_buffer_coords(gtk::TextWindowType::Widget, x as i32, y as i32);
                if let Some(it) = ed.preview.iter_at_location(bx, by) {
                    let off = it.offset();
                    let url = ed
                        .preview_links
                        .borrow()
                        .iter()
                        .find(|(a, b, _)| off >= *a && off < *b)
                        .map(|(_, _, u)| u.clone());
                    if let Some(url) = url {
                        g.set_state(gtk::EventSequenceState::Claimed);
                        ed.open_link(&url);
                    }
                }
            });
        }
        self.preview.add_controller(click);
    }

    fn open_link(self: &Rc<Self>, url: &str) {
        let l = url.to_ascii_lowercase();
        if l.starts_with("http://") || l.starts_with("https://") || l.starts_with("mailto:") {
            let launcher = gtk::UriLauncher::new(url);
            let win = self.window.clone();
            glib::spawn_future_local(async move {
                let _ = launcher.launch_future(Some(&win)).await;
            });
        } else {
            self.toast(&tf("Link inside the document: {0}", &[url]));
        }
    }

    fn build_toolbar(self: &Rc<Self>, bar: &gtk::Box, view: &gtk::TextView) {
        let buf = view.buffer();
        let btn = |icon: &str, tip: &'static str| {
            gtk::Button::builder()
                .icon_name(icon)
                .tooltip_text(t(tip))
                .css_classes(["flat"])
                .build()
        };
        let b = btn("format-text-bold-symbolic", crate::tk!("Bold (Ctrl+B)"));
        let bb = buf.clone();
        b.connect_clicked(move |_| wrap_selection(&bb, "**", "**", t("bold")));
        bar.append(&b);
        let b = btn("format-text-italic-symbolic", crate::tk!("Italic (Ctrl+I)"));
        let bb = buf.clone();
        b.connect_clicked(move |_| wrap_selection(&bb, "*", "*", t("italic")));
        bar.append(&b);
        let b = btn("format-text-strikethrough-symbolic", crate::tk!("Strikethrough"));
        let bb = buf.clone();
        b.connect_clicked(move |_| wrap_selection(&bb, "~~", "~~", t("text")));
        bar.append(&b);
        let b = btn("utilities-terminal-symbolic", crate::tk!("Code"));
        let bb = buf.clone();
        b.connect_clicked(move |_| wrap_selection(&bb, "`", "`", t("code")));
        bar.append(&b);
        bar.append(&gtk::Separator::new(gtk::Orientation::Vertical));

        let heading = gtk::MenuButton::builder()
            .label("H")
            .tooltip_text(t("Heading"))
            .css_classes(["flat"])
            .build();
        let hbox = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .margin_top(4)
            .margin_bottom(4)
            .margin_start(4)
            .margin_end(4)
            .build();
        let hpop = gtk::Popover::builder().child(&hbox).build();
        for (label, level) in [
            (crate::tk!("Heading 1"), 1usize),
            (crate::tk!("Heading 2"), 2),
            (crate::tk!("Heading 3"), 3),
            (crate::tk!("Normal text"), 0),
        ] {
            let item = gtk::Button::builder().label(t(label)).css_classes(["flat"]).build();
            let bb = buf.clone();
            let hp = hpop.clone();
            item.connect_clicked(move |_| {
                set_heading(&bb, level);
                hp.popdown();
            });
            hbox.append(&item);
        }
        heading.set_popover(Some(&hpop));
        bar.append(&heading);

        let b = btn("view-list-symbolic", crate::tk!("Bulleted list"));
        let bb = buf.clone();
        b.connect_clicked(move |_| toggle_prefix(&bb, "- "));
        bar.append(&b);
        let b = btn("view-list-ordered-symbolic", crate::tk!("Numbered list"));
        let bb = buf.clone();
        b.connect_clicked(move |_| toggle_prefix(&bb, "1. "));
        bar.append(&b);
        let b = btn("object-select-symbolic", crate::tk!("Task list"));
        let bb = buf.clone();
        b.connect_clicked(move |_| toggle_prefix(&bb, "- [ ] "));
        bar.append(&b);
        let b = btn("format-indent-more-symbolic", crate::tk!("Quote"));
        let bb = buf.clone();
        b.connect_clicked(move |_| toggle_prefix(&bb, "> "));
        bar.append(&b);
        bar.append(&gtk::Separator::new(gtk::Orientation::Vertical));
        let b = btn("insert-link-symbolic", crate::tk!("Link (Ctrl+K)"));
        let bb = buf.clone();
        b.connect_clicked(move |_| insert_link(&bb));
        bar.append(&b);
        let b = btn("insert-image-symbolic", crate::tk!("Insert image"));
        let w = Rc::downgrade(self);
        b.connect_clicked(move |_| {
            if let Some(ed) = w.upgrade() {
                ed.add_image_dialog();
            }
        });
        bar.append(&b);
    }

    // ---------- состояние ----------

    fn toast(&self, text: &str) {
        self.toasts
            .add_toast(adw::Toast::builder().title(text).use_markup(false).timeout(4).build());
    }

    fn alert(&self, heading: &str, body: &str) {
        let d = adw::AlertDialog::new(Some(heading), Some(body));
        d.add_response("close", t("Close"));
        d.set_default_response(Some("close"));
        d.set_close_response("close");
        d.present(Some(&self.window));
    }

    fn set_busy(&self, busy: bool) {
        self.busy.set(busy);
        self.content.set_sensitive(!busy);
        self.spinner.set_visible(busy);
        self.spinner.set_spinning(busy);
    }

    fn refresh_title(&self) {
        let doc = self.doc.borrow();
        let name = confirm_title(self.path.borrow().as_deref(), &doc);
        let name = if name.trim().is_empty() {
            t("Untitled").to_owned()
        } else {
            name
        };
        let mark = if self.dirty.get() { "• " } else { "" };
        self.title.set_title(&format!("{mark}{name}"));
        let sub = match self.path.borrow().as_ref() {
            Some(p) => p.to_string_lossy().into_owned(),
            None => t("Not saved yet").to_owned(),
        };
        let lock = if self.protect.borrow().on() { "🔒 " } else { "" };
        self.title.set_subtitle(&format!("{lock}{sub}"));
        self.window.set_title(Some(&format!("{mark}{name} — ZLock Vault")));
    }

    fn text(&self) -> String {
        let (s, e) = self.buffer.bounds();
        self.buffer.text(&s, &e, false).to_string()
    }

    fn update_stats(&self) {
        let n = self.text().split_whitespace().count();
        self.stats.set_text(&tf("{0} words", &[&n.to_string()]));
    }

    fn load_into_buffer(self: &Rc<Self>) {
        let md = self.doc.borrow().markdown().unwrap_or_default();
        let synced = self.doc.borrow().title() == zmd::title_from_markdown(&md).unwrap_or_default();
        self.title_synced.set(synced);
        self.loading.set(true);
        self.buffer.set_text(&md);
        self.loading.set(false);
        self.buffer.place_cursor(&self.buffer.start_iter());
        self.buffer.set_modified(false);
        self.dirty.set(false);
        highlight(&self.buffer);
        self.update_stats();
        self.render_preview();
        self.refresh_title();
    }

    fn render_preview(&self) {
        let md = self.text();
        for w in self.preview_widgets.borrow_mut().drain(..) {
            self.preview.remove(&w);
        }
        let buf = gtk::TextBuffer::new(None);
        init_tags(&buf);
        let doc = self.doc.borrow();
        let entry = doc.entry().unwrap_or_else(|_| zmd::DEFAULT_ENTRY.to_owned());
        if md.len() > MAX_LIVE {
            buf.set_text(t("The document is too large for the live preview."));
            self.preview.set_buffer(Some(&buf));
            return;
        }
        // кладём буфер в вид до вставки картинок: якорям нужен вид
        self.preview.set_buffer(Some(&buf));
        let mut r = Renderer {
            buf: buf.clone(),
            view: &self.preview,
            entry: &entry,
            assets: &doc.files,
            tags: vec![],
            lists: vec![],
            link_start: vec![],
            links: vec![],
            widgets: vec![],
            image_alt: None,
            newlines: 0,
        };
        for ev in Parser::new_ext(&md, parser_options()) {
            r.event(ev);
        }
        *self.preview_links.borrow_mut() = std::mem::take(&mut r.links);
        *self.preview_widgets.borrow_mut() = std::mem::take(&mut r.widgets);
    }

    // ---------- файлы документа ----------

    fn rebuild_files(self: &Rc<Self>) {
        while let Some(c) = self.files_list.first_child() {
            self.files_list.remove(&c);
        }
        let doc = self.doc.borrow();
        let entry = doc.entry().unwrap_or_default();
        let mut any = false;
        for (name, data) in &doc.files {
            if *name == entry {
                continue;
            }
            any = true;
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(name))
                .subtitle(human_size(data.len()))
                .activatable(true)
                .build();
            row.set_tooltip_text(Some(t("Insert into the text")));
            let del = gtk::Button::builder()
                .icon_name("user-trash-symbolic")
                .valign(gtk::Align::Center)
                .tooltip_text(t("Remove from the document"))
                .css_classes(["flat"])
                .build();
            let w = Rc::downgrade(self);
            let n = name.clone();
            del.connect_clicked(move |_| {
                if let Some(ed) = w.upgrade() {
                    ed.doc.borrow_mut().files.remove(&n);
                    ed.mark_changed();
                    ed.rebuild_files();
                }
            });
            row.add_suffix(&del);
            let w = Rc::downgrade(self);
            let n = name.clone();
            row.connect_activated(move |_| {
                if let Some(ed) = w.upgrade() {
                    let is_img = ["png", "jpg", "jpeg", "gif", "webp", "svg", "avif"]
                        .iter()
                        .any(|e| n.to_ascii_lowercase().ends_with(&format!(".{e}")));
                    let label = Path::new(&n)
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let snippet = if is_img {
                        format!("![{label}]({})", zmd::percent_encode_path(&n))
                    } else {
                        format!("[{label}]({})", zmd::percent_encode_path(&n))
                    };
                    ed.buffer.insert_at_cursor(&snippet);
                }
            });
            self.files_list.append(&row);
        }
        if !any {
            let l = gtk::Label::builder()
                .label(t("No images yet"))
                .margin_top(12)
                .margin_bottom(12)
                .build();
            l.add_css_class("dim-label");
            self.files_list.append(&l);
        }
    }

    fn mark_changed(&self) {
        if !self.dirty.replace(true) {
            self.refresh_title();
        }
        self.render_preview();
    }

    fn add_image_dialog(self: &Rc<Self>) {
        let ed = self.clone();
        glib::spawn_future_local(async move {
            if let Some(p) = dialogs::pick_file(&ed.window, crate::tk!("Add image"), &[dialogs::IMAGES]).await {
                ed.add_image_from(Path::new(&p), true);
            }
        });
    }

    /// Добавляет файл-картинку в документ; `insert` — вставить ссылку в текст.
    fn add_image_from(self: &Rc<Self>, path: &Path, insert: bool) -> bool {
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            return false;
        };
        let known = ["png", "jpg", "jpeg", "gif", "webp", "svg", "avif"];
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if !known.contains(&ext.as_str()) {
            return false;
        }
        let data = match std::fs::metadata(path) {
            Ok(m) if m.len() > MAX_IMAGE => {
                self.toast(&tf(
                    "{0} is too large (limit {1} MiB)",
                    &[&name, &(MAX_IMAGE >> 20).to_string()],
                ));
                return false;
            }
            Ok(_) => match std::fs::read(path) {
                Ok(d) => d,
                Err(e) => {
                    self.alert(t("Error"), &e.to_string());
                    return false;
                }
            },
            Err(e) => {
                self.alert(t("Error"), &e.to_string());
                return false;
            }
        };
        let base = safe_asset_name(&name);
        let (stem, dot_ext) = match base.rsplit_once('.') {
            Some((s, e)) => (s.to_owned(), format!(".{e}")),
            None => (base.clone(), String::new()),
        };
        let added = {
            let mut doc = self.doc.borrow_mut();
            let mut candidate = format!("images/{base}");
            let mut n = 2;
            while doc.files.keys().any(|k| k.eq_ignore_ascii_case(&candidate)) {
                candidate = format!("images/{stem}-{n}{dot_ext}");
                n += 1;
            }
            doc.add_asset(&candidate, data)
        };
        match added {
            Ok(p) => {
                if insert {
                    let alt = Path::new(&p)
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    self.buffer
                        .insert_at_cursor(&format!("![{alt}]({})", zmd::percent_encode_path(&p)));
                }
                self.mark_changed();
                true
            }
            Err(e) => {
                self.alert(t("Error"), &format!("{e:#}"));
                false
            }
        }
    }

    // ---------- диалоги ----------

    fn title_dialog(self: &Rc<Self>) {
        let entry = adw::EntryRow::builder().title(t("Title")).build();
        entry.set_text(&self.doc.borrow().title());
        let group = adw::PreferencesGroup::new();
        group.add(&entry);
        let d = adw::AlertDialog::new(
            Some(t("Document title")),
            Some(t("The title is stored in manifest.json of the document.")),
        );
        d.set_extra_child(Some(&group));
        d.add_response("cancel", t("Cancel"));
        d.add_response("ok", t("Apply"));
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("ok"));
        d.set_close_response("cancel");
        let ed = self.clone();
        glib::spawn_future_local(async move {
            if d.choose_future(Some(&ed.window)).await == "ok" {
                let v = entry.text().trim().to_owned();
                ed.doc
                    .borrow_mut()
                    .manifest
                    .insert("title".into(), serde_json::Value::String(v));
                ed.title_synced.set(false);
                ed.mark_changed();
                ed.refresh_title();
            }
        });
    }

    fn protect_dialog(self: &Rc<Self>) {
        let cur = self.protect.borrow().clone();
        let pw = adw::PasswordEntryRow::builder().title(t("Password")).build();
        let ph = adw::PasswordEntryRow::builder().title(t("Secret phrase")).build();
        if let Some(p) = &cur.password {
            pw.set_text(p);
        }
        if let Some(p) = &cur.phrase {
            ph.set_text(p);
        }
        let hw = adw::SwitchRow::builder()
            .title(t("Bind to this computer"))
            .subtitle(t("Opens only on this machine. Weak on its own: add a password."))
            .active(cur.hw)
            .build();
        let group = adw::PreferencesGroup::new();
        group.add(&pw);
        group.add(&ph);
        group.add(&hw);
        let d = adw::AlertDialog::new(
            Some(t("Document protection")),
            Some(t(
                "Leave everything empty to save a plain .zmd that any MDZip reader can open.",
            )),
        );
        d.set_extra_child(Some(&group));
        d.add_response("cancel", t("Cancel"));
        d.add_response("ok", t("Apply"));
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("ok"));
        d.set_close_response("cancel");
        let ed = self.clone();
        glib::spawn_future_local(async move {
            if d.choose_future(Some(&ed.window)).await == "ok" {
                let sec = |r: &adw::PasswordEntryRow| {
                    let s = r.text().to_string();
                    (!s.is_empty()).then(|| Zeroizing::new(s))
                };
                *ed.protect.borrow_mut() = Protect {
                    password: sec(&pw),
                    phrase: sec(&ph),
                    hw: hw.is_active(),
                };
                if !ed.dirty.replace(true) {
                    // смена защиты — тоже несохранённое изменение
                }
                ed.refresh_title();
            }
        });
    }

    async fn confirm(&self, heading: &str, body: &str, ok: &str, destructive: bool) -> bool {
        let d = adw::AlertDialog::new(Some(heading), Some(body));
        d.add_response("cancel", t("Cancel"));
        d.add_response("ok", ok);
        d.set_response_appearance(
            "ok",
            if destructive {
                adw::ResponseAppearance::Destructive
            } else {
                adw::ResponseAppearance::Suggested
            },
        );
        d.set_close_response("cancel");
        d.choose_future(Some(&self.window)).await == "ok"
    }

    fn ask_close(self: &Rc<Self>) {
        let d = adw::AlertDialog::new(
            Some(t("Save changes?")),
            Some(t(
                "The document has unsaved changes. They will be lost if you close it.",
            )),
        );
        d.add_response("cancel", t("Cancel"));
        d.add_response("discard", t("Discard"));
        d.add_response("save", t("Save"));
        d.set_response_appearance("discard", adw::ResponseAppearance::Destructive);
        d.set_response_appearance("save", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("save"));
        d.set_close_response("cancel");
        let ed = self.clone();
        glib::spawn_future_local(async move {
            match d.choose_future(Some(&ed.window)).await.as_str() {
                "discard" => {
                    ed.closing.set(true);
                    ed.window.destroy();
                }
                "save" => ed.save(false, true),
                _ => {}
            }
        });
    }

    // ---------- сохранение ----------

    /// `close` — закрыть окно после успешного сохранения.
    fn save(self: &Rc<Self>, save_as: bool, close: bool) {
        if self.busy.get() {
            return;
        }
        let ed = self.clone();
        glib::spawn_future_local(async move {
            let current = ed.path.borrow().clone();
            let (target, mut force) = match (&current, save_as) {
                (Some(p), false) => (p.clone(), true),
                _ => {
                    let name = format!(
                        "{}.zmd",
                        safe_asset_name(&{
                            let t0 = ed.doc.borrow().title();
                            if t0.trim().is_empty() {
                                t("Untitled").to_owned()
                            } else {
                                t0
                            }
                        })
                    );
                    let Some((p, existed)) = dialogs::save_file(&ed.window, crate::tk!("Save document"), &name).await
                    else {
                        return;
                    };
                    let fixed = zmd::output_path(Path::new(&p));
                    let ok = existed && fixed == Path::new(&p);
                    if !ok && fixed.exists() {
                        // расширение .zmd добавили сами — диалог перезапись не подтверждал
                        if !ed
                            .confirm(
                                &tf("Replace {0}?", &[&fixed.to_string_lossy()]),
                                t("The file already exists."),
                                t("Replace"),
                                true,
                            )
                            .await
                        {
                            return;
                        }
                    }
                    (fixed, true)
                }
            };
            force |= true;
            let prot = ed.protect.borrow().clone();
            if !prot.on() && ed.was_protected.get() {
                let go = ed
                    .confirm(
                        t("Save without protection?"),
                        t("The document was protected, but no password, phrase or computer binding is set now. It will be saved as a plain .zmd."),
                        t("Save unprotected"),
                        true,
                    )
                    .await;
                if !go {
                    return;
                }
            }
            let mut doc = ed.doc.borrow().clone();
            let text = ed.text();
            if let Err(e) = doc.set_markdown(&text) {
                ed.alert(t("Error"), &format!("{e:#}"));
                return;
            }
            if ed.title_synced.get() {
                if let Some(h) = zmd::title_from_markdown(&text) {
                    doc.manifest.insert("title".into(), serde_json::Value::String(h));
                }
            }
            ed.set_busy(true);
            let target2 = target.clone();
            let res = blocking(move || {
                let p = prot.on().then(|| prot.to_core());
                zmd::save(&mut doc, &target2, p, force)
                    .map(|saved| (saved, doc))
                    .map_err(|e| format!("{e:#}"))
            })
            .await;
            ed.set_busy(false);
            match res {
                Some(Ok((saved, doc))) => {
                    *ed.doc.borrow_mut() = doc;
                    *ed.path.borrow_mut() = Some(saved.clone());
                    ed.was_protected.set(ed.protect.borrow().on());
                    ed.dirty.set(false);
                    ed.refresh_title();
                    ed.toast(&tf("Saved: {0}", &[&saved.to_string_lossy()]));
                    if close {
                        ed.closing.set(true);
                        ed.window.destroy();
                    }
                }
                Some(Err(e)) => ed.alert(t("Could not save"), &e),
                None => ed.alert(t("Error"), t("Unexpected error")),
            }
        });
    }

    // ---------- открытие ----------

    fn pick_and_open(self: &Rc<Self>, app: &adw::Application) {
        let ed = self.clone();
        let app = app.clone();
        glib::spawn_future_local(async move {
            if let Some(p) = dialogs::pick_file(&ed.window, crate::tk!("Open document"), &[dialogs::DOCUMENTS]).await {
                open_path(&app, Path::new(&p));
            }
        });
    }

    /// Запрашивает у пользователя то, что нужно для открытия защищённого документа.
    async fn ask_credentials(&self, f: Factors, retry: Option<&str>) -> Option<Credentials> {
        let group = adw::PreferencesGroup::new();
        let pw = adw::PasswordEntryRow::builder().title(t("Password")).build();
        let ph = adw::PasswordEntryRow::builder().title(t("Secret phrase")).build();
        let kp = adw::PasswordEntryRow::builder().title(t("Key password")).build();
        let key_path: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
        let key_row = adw::ActionRow::builder()
            .title(t("Secret key (.key)"))
            .subtitle(t("No file selected"))
            .build();
        if f.phrase {
            group.add(&ph);
        }
        if f.password {
            group.add(&pw);
        }
        if f.pq {
            let choose = gtk::Button::builder()
                .label(t("Browse…"))
                .valign(gtk::Align::Center)
                .build();
            key_row.add_suffix(&choose);
            let win = self.window.clone();
            let kp2 = key_path.clone();
            let row = key_row.clone();
            choose.connect_clicked(move |_| {
                let win = win.clone();
                let kp2 = kp2.clone();
                let row = row.clone();
                glib::spawn_future_local(async move {
                    if let Some(p) = dialogs::pick_file(&win, crate::tk!("Secret key"), &[dialogs::SECRET_KEYS]).await {
                        row.set_subtitle(&glib::markup_escape_text(&p));
                        *kp2.borrow_mut() = Some(p);
                    }
                });
            });
            group.add(&key_row);
            group.add(&kp);
        }
        let d = adw::AlertDialog::new(
            Some(t("Protected document")),
            Some(retry.unwrap_or(t("Enter what protects this document."))),
        );
        d.set_extra_child(Some(&group));
        d.add_response("cancel", t("Cancel"));
        d.add_response("ok", t("Open"));
        d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("ok"));
        d.set_close_response("cancel");
        if d.choose_future(Some(&self.window)).await != "ok" {
            return None;
        }
        let sec = |r: &adw::PasswordEntryRow, need: bool| {
            let s = r.text().to_string();
            (need && !s.is_empty()).then(|| Zeroizing::new(s))
        };
        let key = key_path.borrow().clone().map(PathBuf::from);
        Some(Credentials {
            phrase: sec(&ph, f.phrase),
            password: sec(&pw, f.password),
            key_path: key,
            key_password: sec(&kp, f.pq),
            sha256: None,
        })
    }

    async fn load_file(self: &Rc<Self>, path: PathBuf) -> bool {
        self.loading.set(true);
        self.set_busy(true);
        let p2 = path.clone();
        let probe = blocking(move || match archive::detect(&p2) {
            Ok(Kind::Zlock(h)) => Ok(Some(h.f)),
            Ok(Kind::Plain { encrypted: false }) => Ok(None),
            Ok(_) => Err(t("This is not a .zmd document (not a plain MDZip and not a ZLOCK container).").to_owned()),
            Err(e) => Err(format!("{e:#}")),
        })
        .await;
        self.set_busy(false);
        let factors = match probe {
            Some(Ok(f)) => f,
            Some(Err(e)) => {
                self.alert(t("Could not open"), &e);
                return false;
            }
            None => return false,
        };
        let mut retry: Option<String> = None;
        loop {
            let creds = match factors {
                None => Credentials::default(),
                Some(f) => match self.ask_credentials(f, retry.as_deref()).await {
                    Some(c) => c,
                    None => return false,
                },
            };
            let prot = Protect {
                password: creds.password.clone(),
                phrase: creds.phrase.clone(),
                hw: factors.is_some_and(|f| f.hw),
            };
            let p3 = path.clone();
            self.set_busy(true);
            let res = blocking(move || zmd::load(&p3, creds).map_err(|e| format!("{e:#}"))).await;
            self.set_busy(false);
            match res {
                Some(Ok(doc)) => {
                    *self.doc.borrow_mut() = doc;
                    *self.path.borrow_mut() = Some(path.clone());
                    *self.protect.borrow_mut() = prot;
                    self.was_protected.set(factors.is_some());
                    self.load_into_buffer();
                    if factors.is_some_and(|f| f.pq) {
                        self.toast(t(
                            "Protection by a post-quantum key is not kept on save: set a password or phrase.",
                        ));
                    }
                    return true;
                }
                Some(Err(e)) if factors.is_some() => retry = Some(e),
                Some(Err(e)) => {
                    self.alert(t("Could not open"), &e);
                    return false;
                }
                None => return false,
            }
        }
    }
}

// ---------- правка текста ----------

fn wrap_selection(buf: &gtk::TextBuffer, open: &str, close: &str, placeholder: &str) {
    buf.begin_user_action();
    let (open_n, close_n) = (open.chars().count() as i32, close.chars().count() as i32);
    if let Some((s, e)) = buf.selection_bounds() {
        let txt = buf.text(&s, &e, false).to_string();
        let start = s.offset();
        let n = txt.chars().count() as i32;
        // повторное нажатие снимает оформление
        if txt.starts_with(open) && txt.ends_with(close) && n >= open_n + close_n {
            let inner: String = txt
                .chars()
                .skip(open_n as usize)
                .take((n - open_n - close_n) as usize)
                .collect();
            let (mut a, mut b) = (buf.iter_at_offset(start), buf.iter_at_offset(start + n));
            buf.delete(&mut a, &mut b);
            let mut it = buf.iter_at_offset(start);
            buf.insert(&mut it, &inner);
            buf.select_range(
                &buf.iter_at_offset(start),
                &buf.iter_at_offset(start + n - open_n - close_n),
            );
        } else {
            let (mut a, mut b) = (buf.iter_at_offset(start), buf.iter_at_offset(start + n));
            buf.delete(&mut a, &mut b);
            let mut it = buf.iter_at_offset(start);
            buf.insert(&mut it, &format!("{open}{txt}{close}"));
            buf.select_range(
                &buf.iter_at_offset(start + open_n),
                &buf.iter_at_offset(start + open_n + n),
            );
        }
    } else {
        let start = buf.iter_at_mark(&buf.get_insert()).offset();
        let mut it = buf.iter_at_offset(start);
        buf.insert(&mut it, &format!("{open}{placeholder}{close}"));
        let n = placeholder.chars().count() as i32;
        buf.select_range(
            &buf.iter_at_offset(start + open_n),
            &buf.iter_at_offset(start + open_n + n),
        );
    }
    buf.end_user_action();
    let _ = close_n;
}

fn insert_link(buf: &gtk::TextBuffer) {
    buf.begin_user_action();
    let (label, start) = match buf.selection_bounds() {
        Some((s, e)) => {
            let txt = buf.text(&s, &e, false).to_string();
            let start = s.offset();
            let n = txt.chars().count() as i32;
            let (mut a, mut b) = (buf.iter_at_offset(start), buf.iter_at_offset(start + n));
            buf.delete(&mut a, &mut b);
            (txt, start)
        }
        None => (t("link text").to_owned(), buf.iter_at_mark(&buf.get_insert()).offset()),
    };
    let url = "https://";
    let mut it = buf.iter_at_offset(start);
    buf.insert(&mut it, &format!("[{label}]({url})"));
    // выделяем адрес, чтобы его сразу можно было заменить
    let a = start + label.chars().count() as i32 + 3;
    buf.select_range(&buf.iter_at_offset(a), &buf.iter_at_offset(a + url.len() as i32));
    buf.end_user_action();
}

/// Номера строк, затронутых выделением (или строка курсора).
fn selected_lines(buf: &gtk::TextBuffer) -> (i32, i32) {
    match buf.selection_bounds() {
        Some((s, e)) => {
            let last = if e.line_offset() == 0 && e.line() > s.line() {
                e.line() - 1
            } else {
                e.line()
            };
            (s.line(), last)
        }
        None => {
            let l = buf.iter_at_mark(&buf.get_insert()).line();
            (l, l)
        }
    }
}

fn line_text(buf: &gtk::TextBuffer, line: i32) -> (gtk::TextIter, String) {
    let start = buf.iter_at_line(line).unwrap_or_else(|| buf.end_iter());
    let mut end = start;
    if !end.ends_line() {
        end.forward_to_line_end();
    }
    let s = buf.text(&start, &end, false).to_string();
    (start, s)
}

fn toggle_prefix(buf: &gtk::TextBuffer, prefix: &str) {
    let (first, last) = selected_lines(buf);
    buf.begin_user_action();
    let all = (first..=last).all(|l| line_text(buf, l).1.starts_with(prefix));
    for l in first..=last {
        let (mut start, text) = line_text(buf, l);
        if all {
            let mut end = buf.iter_at_offset(start.offset() + prefix.chars().count() as i32);
            buf.delete(&mut start, &mut end);
        } else if !text.starts_with(prefix) {
            buf.insert(&mut start, prefix);
        }
    }
    buf.end_user_action();
}

fn set_heading(buf: &gtk::TextBuffer, level: usize) {
    let (first, last) = selected_lines(buf);
    buf.begin_user_action();
    for l in first..=last {
        let (mut start, text) = line_text(buf, l);
        let hashes = text.chars().take_while(|c| *c == '#').count();
        let strip = if hashes > 0 && text.chars().nth(hashes) == Some(' ') {
            hashes + 1
        } else {
            0
        };
        if strip > 0 {
            let mut end = buf.iter_at_offset(start.offset() + strip as i32);
            buf.delete(&mut start, &mut end);
        }
        if level > 0 {
            let mut at = buf.iter_at_line(l).unwrap_or_else(|| buf.end_iter());
            buf.insert(&mut at, &format!("{} ", "#".repeat(level)));
        }
    }
    buf.end_user_action();
}

// ---------- точки входа ----------

/// Новый пустой документ в новом окне.
pub fn new_document(app: &adw::Application) {
    let doc = zmd::Document::new(t("Untitled"));
    let ed = Editor::build(app, doc, None);
    ed.window.present();
}

/// Открывает `.zmd` в новом окне (для защищённого спросит пароль и т. п.).
pub fn open_path(app: &adw::Application, path: &Path) {
    // уже открыт в другом окне — просто показываем его
    let existing = EDITORS.with(|e| {
        e.borrow()
            .iter()
            .find(|x| x.path.borrow().as_deref() == Some(path))
            .cloned()
    });
    if let Some(ed) = existing {
        ed.window.present();
        return;
    }
    let ed = Editor::build(app, zmd::Document::new(""), None);
    ed.window.present();
    let path = path.to_path_buf();
    glib::spawn_future_local(async move {
        if !ed.load_file(path).await {
            ed.closing.set(true);
            ed.window.destroy();
        }
    });
}

/// Это путь документа `.zmd`/`.mdz`?
pub fn is_document(path: &Path) -> bool {
    path.extension()
        .map(|e| {
            let e = e.to_string_lossy().to_ascii_lowercase();
            e == "zmd" || e == "mdz"
        })
        .unwrap_or(false)
}

/// Выбор файла из главного окна.
pub fn pick_and_open_from(app: &adw::Application, parent: &gtk::Window) {
    let app = app.clone();
    let parent = parent.clone();
    glib::spawn_future_local(async move {
        if let Some(p) = dialogs::pick_file(&parent, crate::tk!("Open document"), &[dialogs::DOCUMENTS]).await {
            open_path(&app, Path::new(&p));
        }
    });
}
