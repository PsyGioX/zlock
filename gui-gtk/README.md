# ZLock Vault для GNOME (GTK 4 + libadwaita)

Нативный интерфейс для Linux поверх того же ядра `zlock_core`, что и CLI и Windows-GUI
(вызовы идут через C-интерфейс `zlock_core::ffi`, логика шифрования не дублируется).

- Три вкладки: **Создать**, **Открыть**, **Ключи** (постквантовые ключи, HWID), как в Windows-версии.
- Libadwaita: адаптивное окно (до 360 px, переключатель уходит вниз), светлая/тёмная тема системы, `AdwAboutDialog`, `AdwPreferencesDialog`, тосты.
- Файловые диалоги `GtkFileDialog` (через портал XDG — работает и во Flatpak без доступа к `$HOME`), перетаскивание файлов в окно, открытие `.zlock` из «Файлов».
- Тяжёлая работа ядра выполняется в отдельном потоке, интерфейс не зависает; пароли затираются в памяти (`zeroize`) и очищаются при смене вкладки.
- Редактор документов **`.zmd`** (Markdown + картинки, MDZip): окно с подсветкой, живым просмотром, панелью оформления, картинками и защитой документа (меню → «Новый / Открыть документ Markdown»). Подробности: [docs/ZMD.md](../docs/ZMD.md).
- Языки: английский и русский (по системной локали или в «Параметрах»).
- Сети нет; Flatpak-манифест не даёт сетевых прав.

## Совместимость с GNOME 51

Код использует только стабильный API GTK 4.14+ и libadwaita 1.5+ (GNOME 46+); эти версии работают и в GNOME 51,
в Flatpak манифест берёт runtime `org.gnome.Platform//51`. Устаревших (deprecated) API, например `GtkFileChooser`
или `AdwMessageDialog`, нет — используются `GtkFileDialog` и `AdwAlertDialog`.

## Готовая сборка

В релизах на GitHub есть `zlock-gtk-vX.Y.Z-x86_64-linux.tar.gz` (собран на Ubuntu 24.04: нужны GTK ≥ 4.14 и libadwaita ≥ 1.5). Распакуйте и запустите `./install.sh` (в `~/.local`) или `sudo PREFIX=/usr ./install.sh`.

## Сборка и установка

```bash
# Fedora:        sudo dnf install gtk4-devel libadwaita-devel
# Debian/Ubuntu: sudo apt install libgtk-4-dev libadwaita-1-dev pkg-config
cd gui-gtk
./install.sh                    # в ~/.local
sudo PREFIX=/usr ./install.sh   # системно
```

Flatpak: `./packaging/build-flatpak.sh`, затем `flatpak run io.github.PsyGioX.ZLock`.
Для публикации на Flathub замените `--share=network` в манифесте на `cargo-sources.json`
(`flatpak-cargo-generator.py gui-gtk/Cargo.lock`).

Отдельный пакет `gui-gtk` со своим `Cargo.lock`: основной проект и его CI не требуют GTK.

## Разработка

```bash
cargo test    # обёртка над ядром + проверка, что у всех строк UI есть русский перевод
cargo clippy --all-targets -- -D warnings
```

Новая строка интерфейса: оберните в `t("…")` (или `tk!("…")`, если её переводит вызываемая функция)
и добавьте перевод в `src/ru_table.rs` — тест `i18n` упадёт, если перевода нет.
