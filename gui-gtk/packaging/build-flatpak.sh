#!/usr/bin/env bash
# Локальная сборка и установка Flatpak (нужны flatpak и flatpak-builder).
set -euo pipefail
cd "$(dirname "$0")/.."
flatpak install -y --user flathub org.gnome.Platform//51 org.gnome.Sdk//51 \
  org.freedesktop.Sdk.Extension.rust-stable
flatpak-builder --user --install --force-clean --install-deps-from=flathub \
  build-flatpak packaging/io.github.PsyGioX.ZLock.yml
echo "Запуск: flatpak run io.github.PsyGioX.ZLock"
