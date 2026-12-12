<!-- zlock — GitHub.com/PsyGioX -->
# zlock

[![CI](https://github.com/PsyGioX/zlock/actions/workflows/ci.yml/badge.svg)](https://github.com/PsyGioX/zlock/actions)
![license](https://img.shields.io/badge/license-MIT-blue)

Утилита на Rust для Windows и Linux: создаёт обычные ZIP-архивы (AES-256)
с многофакторной защитой и **постквантовым шифрованием на ключ получателя**.
Два интерфейса: **графический (WinUI 3, Windows)** и терминальный (Windows, Linux).

Автор: **[PsyGioX](https://github.com/PsyGioX)** · GitHub.com/PsyGioX

## Факторы защиты

Факторы комбинируются; ключ архива выводится из всех сразу через Argon2id (64 МиБ, t=3).

| Флаг | Что это | Примечание |
|---|---|---|
| `--password` | пароль | от 8 символов, NFC-нормализация |
| `--phrase` | секретная фраза | от 4 слов; регистр и пробелы не важны |
| `--hw` | привязка к железу | Linux: `/etc/machine-id`, Windows: `MachineGuid`. Это привязка, не секрет — одиночный `--hw` запрещён без `--allow-weak` |
| `--to KEY.pub` | постквантовый ключ | ML-KEM-768 + X25519 (гибрид) |

## Графический интерфейс (Windows)

WinUI 3 (Windows App SDK) с Mica-фоном и Fluent-стилем: вкладки «Создать», «Открыть», «Ключи», «О программе»,
перетаскивание файлов в окно, выбор факторов переключателями. Ядро — та же Rust-библиотека (`zlock_core.dll`).
Секреты передаются в ядро напрямую в памяти — не через аргументы командной строки и не через переменные окружения.

Скачайте `zlock-gui-*-win-x64.zip` со страницы Releases, распакуйте, запустите `ZLock.exe`
(Windows 10 1809+ или 11, x64; установка не нужна, среда выполнения .NET и Windows App SDK уже внутри).

```
gui/ZLock.App/              WinUI 3 приложение (XAML + C#)
gui/ZLock.Interop.Tests/    тест моста C# ↔ Rust (работает на Linux)
src/ffi.rs                  C-интерфейс ядра (7 функций zlock_*)
```

## Установка

```bash
cargo install --git https://github.com/PsyGioX/zlock --locked
# или из исходников
git clone https://github.com/PsyGioX/zlock && cd zlock
cargo build --release          # нужен Rust 1.89+
```

Готовые сборки (GUI и CLI) — на странице Releases. К каждому релизу приложены `SHA256SUMS`,
таблица SHA-256 в описании и подписанная аттестация сборки:

```bash
sha256sum -c SHA256SUMS                                  # Linux
Get-FileHash .\zlock-gui-v0.3.1-win-x64.zip -Algorithm SHA256   # PowerShell
gh attestation verify zlock-gui-v0.3.1-win-x64.zip --repo PsyGioX/zlock
```

Сборка GUI из исходников (Windows, .NET 8 SDK + Rust):

```powershell
cargo build --release --lib
dotnet publish gui/ZLock.App/ZLock.App.csproj -c Release -r win-x64 -p:Platform=x64 -o publish
```

## Использование

```bash
# пароль + фраза + железо
zlock pack docs/ report.pdf -o secret.zip --password --phrase --hw
zlock info   secret.zip
zlock unpack secret.zip -d out/

# постквантовый режим: шифрование на публичный ключ получателя
zlock keygen -o alice                      # alice.pub (передать) и alice.key (хранить!)
zlock pack data/ -o for_alice.zip --to alice.pub
zlock unpack for_alice.zip -d out/ --key alice.key

# привязка к другой машине
zlock hwid                                 # выполнить на целевой машине
zlock pack data/ -o srv.zip --password --for-hwid <HWID>
```

Секреты вводятся скрытно. Для скриптов: `ZLOCK_PASSWORD`, `ZLOCK_PHRASE`, `ZLOCK_KEY_PASSWORD`
(внимание: переменные окружения видны другим процессам пользователя).

## Как это устроено

```
пароль ─┐
фраза  ─┤                                   ┌─ ZIP AES-256 (WinZip AE-2), все записи
HWID   ─┼─► Argon2id(заголовок ‖ факторы) ──┤
PQ-KEM ─┘      ▲                            └─ .zlock/manifest: SHA-256 + размер + имя
               └ соль, параметры, капсула KEM в комментарии ZIP
```

- **Постквантовость.** AES-256 и Argon2id к квантовым атакам уже устойчивы (Гровер сводит AES-256 к ~128 битам).
  Уязвима классическая криптография с открытым ключом, поэтому режим `--to` использует гибрид
  ML-KEM-768 (FIPS 203) + X25519: архив безопасен, пока стоек хотя бы один из алгоритмов.
- **Целостность.** Манифест защищает имена и состав архива, чего формат ZIP AES не делает.
  Любая вставка, удаление или подмена записи отвергается до записи на диск.
- **Безопасная распаковка.** Сначала проверяется весь архив, затем файлы пишутся без перезаписи,
  без `..`, абсолютных путей и перехода по символическим ссылкам.

Подробности и остаточные риски — в [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).

## Ограничения

Имена файлов и их размеры в ZIP видны без ключа; пустые папки, права и время файлов не сохраняются;
символические ссылки пропускаются; PQ-режим даёт конфиденциальность, но не подпись отправителя;
один получатель на архив. Подробнее — в аудите.

## Выпуск релизов

Тег `vX.Y.Z` (или ручной запуск workflow «Release») собирает GUI и CLI, считает SHA-256 и публикует релиз — см. [docs/RELEASING.md](docs/RELEASING.md).

## Разработка

```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --release
cargo install cargo-audit && cargo audit
```

## Безопасность

Нашли уязвимость? См. [SECURITY.md](SECURITY.md). Не публикуйте её в открытом issue.

## Лицензия

MIT — см. [LICENSE](LICENSE). © 2026 [PsyGioX](https://github.com/PsyGioX)
