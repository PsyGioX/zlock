#!/usr/bin/env bash
# Установка готовой сборки ZLock Vault (GTK 4) из релизного архива — без компиляции.
#   ./install.sh                  — в ~/.local
#   sudo PREFIX=/usr ./install.sh — для всех пользователей
# Нужны библиотеки GTK >= 4.14 и libadwaita >= 1.5 (есть в GNOME 46+, Ubuntu 24.04+, Fedora 40+).
set -euo pipefail
cd "$(dirname "$0")"
PREFIX="${PREFIX:-$HOME/.local}"
if [ ! -x bin/zlock-gtk ]; then echo "bin/zlock-gtk не найден: запускайте скрипт из распакованного архива" >&2; exit 1; fi
install -Dm755 bin/zlock-gtk "$PREFIX/bin/zlock-gtk"
find share -type f | while read -r f; do install -Dm644 "$f" "$PREFIX/$f"; done
update-desktop-database "$PREFIX/share/applications" 2>/dev/null || true
update-mime-database "$PREFIX/share/mime" 2>/dev/null || true
gtk4-update-icon-cache -qtf "$PREFIX/share/icons/hicolor" 2>/dev/null || true
echo "Установлено в $PREFIX. Запуск: zlock-gtk (или из меню приложений GNOME)."
