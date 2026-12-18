#!/usr/bin/env bash
# Сборка и установка ZLock Vault (GTK 4) без Flatpak.
#   ./install.sh                 — в ~/.local
#   sudo PREFIX=/usr ./install.sh — для всех пользователей
# Зависимости: Rust >= 1.89, libgtk-4-dev (>= 4.14), libadwaita-1-dev (>= 1.5), pkg-config.
#   Fedora:        sudo dnf install gtk4-devel libadwaita-devel
#   Debian/Ubuntu: sudo apt install libgtk-4-dev libadwaita-1-dev pkg-config
#   Arch:          sudo pacman -S gtk4 libadwaita
set -euo pipefail
cd "$(dirname "$0")"
ID=io.github.PsyGioX.ZLock
PREFIX="${PREFIX:-$HOME/.local}"
cargo build --release
install -Dm755 target/release/zlock-gtk "$PREFIX/bin/zlock-gtk"
install -Dm644 data/$ID.desktop "$PREFIX/share/applications/$ID.desktop"
install -Dm644 data/$ID.metainfo.xml "$PREFIX/share/metainfo/$ID.metainfo.xml"
install -Dm644 data/$ID.mime.xml "$PREFIX/share/mime/packages/$ID.xml"
install -Dm644 data/icons/hicolor/scalable/apps/$ID.svg "$PREFIX/share/icons/hicolor/scalable/apps/$ID.svg"
install -Dm644 data/icons/hicolor/symbolic/apps/$ID-symbolic.svg "$PREFIX/share/icons/hicolor/symbolic/apps/$ID-symbolic.svg"
update-desktop-database "$PREFIX/share/applications" 2>/dev/null || true
update-mime-database "$PREFIX/share/mime" 2>/dev/null || true
gtk4-update-icon-cache -qtf "$PREFIX/share/icons/hicolor" 2>/dev/null || true
echo "Установлено в $PREFIX. Запуск: zlock-gtk (или из меню приложений GNOME)."
