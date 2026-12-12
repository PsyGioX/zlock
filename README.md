<!-- zlock — GitHub.com/PsyGioX -->
# zlock

[![CI](https://github.com/PsyGioX/zlock/actions/workflows/ci.yml/badge.svg)](https://github.com/PsyGioX/zlock/actions)
![license](https://img.shields.io/badge/license-MIT-blue)

Утилита на Rust для Windows и Linux: создаёт архивы **`.zlock`** (внутри обычный ZIP с AES-256)
с многофакторной защитой и **постквантовым шифрованием на ключ получателя**,
а также распаковывает **любые обычные ZIP** (см. ниже).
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
перетаскивание файлов в окно, выбор факторов переключателями, кнопки «Очистить все поля»; при смене вкладки поля (в том числе пароли) очищаются. Ядро — та же Rust-библиотека (`zlock_core.dll`).
Секреты передаются в ядро напрямую в памяти — не через аргументы командной строки и не через переменные окружения.

Скачайте `zlock-gui-*-win-x64.zip` со страницы Releases, распакуйте целиком, запустите `ZLock.exe` из корня
(сама программа и библиотеки лежат в папке `app/`, документы — в `docs/`; корень остаётся чистым)
(Windows 10 1809+ или 11, x64; установка не нужна, среда выполнения .NET и Windows App SDK уже внутри).

```
gui/ZLock.App/              WinUI 3 приложение (XAML + C#)
gui/ZLock.Interop.Tests/    тест моста C# ↔ Rust (работает на Linux)
src/ffi.rs                  C-интерфейс ядра (7 функций zlock_*)
launcher/                   крошечный ZLock.exe для корня релиза (запускает app\ZLock.exe)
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
Get-FileHash .\zlock-gui-v0.3.2-win-x64.zip -Algorithm SHA256   # PowerShell
gh attestation verify zlock-gui-v0.3.2-win-x64.zip --repo PsyGioX/zlock
```

Сборка GUI из исходников (Windows, .NET 8 SDK + Rust):

```powershell
cargo build --release --lib
dotnet publish gui/ZLock.App/ZLock.App.csproj -c Release -r win-x64 -p:Platform=x64 -o publish
```

## Использование

```bash
# пароль + фраза + железо (расширение .zlock добавляется само: secret → secret.zlock)
zlock pack docs/ report.pdf -o secret.zlock --password --phrase --hw
zlock info   secret.zlock
zlock unpack secret.zlock -d out/

# любой обычный ZIP (WinZip, 7-Zip, Info-ZIP…): пароль спросят, только если архив зашифрован
zlock unpack photos.zip -d out/

# постквантовый режим: шифрование на публичный ключ получателя
zlock keygen -o alice                      # alice.pub (передать) и alice.key (хранить!)
zlock pack data/ -o for_alice.zlock --to alice.pub
zlock unpack for_alice.zlock -d out/ --key alice.key

# привязка к другой машине
zlock hwid                                 # выполнить на целевой машине
zlock pack data/ -o srv.zlock --password --for-hwid <HWID>
```

Секреты вводятся скрытно. Для скриптов: `ZLOCK_PASSWORD`, `ZLOCK_PHRASE`, `ZLOCK_KEY_PASSWORD`
(внимание: переменные окружения видны другим процессам пользователя).

## Расширение `.zlock` и обычные ZIP

- Свои архивы получают расширение `.zlock`; формат внутри — ZIP, поэтому при необходимости файл можно переименовать в `.zip`.
  Тип архива определяется по заголовку в комментарии ZIP, а не по расширению.
- Распаковываются любые ZIP: Stored, Deflate, Deflate64, BZip2, LZMA, XZ, PPMd, Zstd, shrink/reduce/implode;
  шифрование ZipCrypto и WinZip AES; ZIP64; SFX-архивы с данными перед ZIP; пустые папки.
- Для обычного ZIP манифеста zlock нет: целостность проверяется по CRC (а у AES — по HMAC), состав архива не аутентифицирован.
  Остальные защиты те же: проверка до записи, без перезаписи, без `..`, абсолютных путей и ссылок.
- Файл `.zlock` без заголовка zlock **не** распаковывается как обычный ZIP — это защита от подмены архива.
- Не поддерживаются многотомные (split) ZIP и ZIP с несколькими паролями на разные записи.

## Как это устроено

```
пароль ─┐
фраза  ─┤                                   ┌─ ZIP AES-256 (WinZip AE-2), одна запись payload.bin
HWID   ─┼─► Argon2id(заголовок ‖ факторы) ──┤    └ deflate( файлы: имя, размер, данные, SHA-256 ; трейлер )
PQ-KEM ─┘      ▲                            └─ комментарий ZIP: ZLOCK3, соль, параметры, капсула KEM
               └ заголовок входит в материал ключа
```

- **Постквантовость.** AES-256 и Argon2id к квантовым атакам уже устойчивы (Гровер сводит AES-256 к ~128 битам).
  Уязвима классическая криптография с открытым ключом, поэтому режим `--to` использует гибрид
  ML-KEM-768 (FIPS 203) + X25519: архив безопасен, пока стоек хотя бы один из алгоритмов.
- **Скрытые метаданные (ZLOCK3).** Файлы пишутся одним зашифрованным потоком внутри ZIP-контейнера с единственной записью `payload.bin`:
  имена, размеры и число файлов не видны. Список файлов доступен только после ввода факторов, поэтому «Показать состав» до распаковки пуст.
- **Целостность.** SHA-256 каждого файла и хеш-трейлер со списком файлов защищают состав архива (в ZLOCK2 это делал манифест),
  а HMAC AES — весь шифртекст. Любое изменение отвергается до записи на диск.
  Любая вставка, удаление или подмена записи отвергается до записи на диск.
- **Безопасная распаковка.** Сначала проверяется весь архив, затем файлы пишутся без перезаписи,
  без `..`, абсолютных путей и перехода по символическим ссылкам.

Подробности и остаточные риски — в [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).

## Ограничения

В архивах `.zlock` (ZLOCK3) имена, размеры и число файлов зашифрованы; снаружи виден лишь общий размер файла (сжатый и зашифрованный).
В старых архивах ZLOCK2 и в обычных ZIP имена видны. Пустые папки, права и время файлов не сохраняются;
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
