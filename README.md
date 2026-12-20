<!-- zlock — GitHub.com/PsyGioX -->
# zlock

[![CI](https://github.com/PsyGioX/zlock/actions/workflows/ci.yml/badge.svg)](https://github.com/PsyGioX/zlock/actions)
![license](https://img.shields.io/badge/license-MIT-blue)

Утилита на Rust для Windows и Linux: создаёт архивы **`.zlock`** (внутри обычный ZIP с AES-256)
с многофакторной защитой и **постквантовым шифрованием на ключ получателя**,
умеет создавать **ZIP (AES-256), 7z (AES-256) и tar.gz**, а распаковывает **ZIP любого вида, 7z, RAR и tar** (см. ниже).
По желанию создаёт и проверяет **SHA-256 архива** — до распаковки.
Два интерфейса: **графический (WinUI 3, Windows)** и терминальный (Windows, Linux).

Автор: **[PsyGioX](https://github.com/PsyGioX)** · GitHub.com/PsyGioX

## Проверка скачанного (Verify your download)

Каждый релиз содержит `SHA256SUMS`, таблицу SHA-256 в описании и подписанную аттестацию сборки (Sigstore, GitHub Actions). Бинарники собираются только из этого репозитория.

```powershell
Get-FileHash .\zlock-gui-v0.4.0-win-x64.zip -Algorithm SHA256        # сверить с SHA256SUMS
gh attestation verify zlock-gui-v0.4.0-win-x64.zip --repo PsyGioX/zlock
Get-AuthenticodeSignature .\ZLock.exe                                # подпись издателя (SignPath), если релиз подписан
```

Программа ничего не отправляет в сеть, не пишет в реестр и не устанавливает служб. Подробности — в [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md).

## Интерфейс для GNOME (GTK 4 + libadwaita)

Для Linux есть нативное приложение на GTK 4 и libadwaita (GNOME 46+, проверено на совместимость с GNOME 51):
вкладки «Создать / Открыть / Ключи», адаптивное окно, тёмная тема, перетаскивание файлов, Flatpak.
Сборка и установка — в [gui-gtk/README.md](gui-gtk/README.md); готовый архив `zlock-gtk-*-x86_64-linux.tar.gz` есть в [релизах](https://github.com/PsyGioX/zlock/releases) (внутри `install.sh`).
В приложение встроен редактор документов `.zmd`.

## Документы `.zmd` (Markdown + картинки)

`.zmd` — документ Markdown с картинками в одном файле на основе открытого формата [MDZip](https://github.com/mdzip-project/mdzip-spec):
обычный `.zmd` открывается любой программой для MDZip, защищённый — шифруется как `.zlock` (пароль, фраза, привязка к железу).
Есть CLI (`zlock zmd new|pack|unpack|info|html`) и встроенные редакторы с живым просмотром: для GNOME (GTK 4) и для Windows (WinUI 3).
Подробности и модель безопасности — [docs/ZMD.md](docs/ZMD.md).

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
перетаскивание файлов в окно, выбор формата архива, выбор факторов переключателями, необязательная проверка SHA-256, плавные анимации (учитывают системную настройку анимаций), кнопки «Очистить все поля»; при смене вкладки поля (в том числе пароли) очищаются. Ядро — та же Rust-библиотека (`zlock_core.dll`).
Секреты передаются в ядро напрямую в памяти — не через аргументы командной строки и не через переменные окружения.

Скачайте `zlock-gui-*-win-x64.zip` со страницы Releases, распакуйте целиком в отдельную папку и запустите `ZLock.exe`
(программа портативная; документы лежат в `docs/`)
(Windows 10 1809+ или 11, x64; установка не нужна, среда выполнения .NET и Windows App SDK уже внутри).

```
gui/ZLock.App/              WinUI 3 приложение (XAML + C#)
gui/ZLock.Interop.Tests/    тест моста C# ↔ Rust (работает на Linux)
src/ffi.rs                  C-интерфейс ядра (8 функций zlock_*)
```

## Удаление (Windows, GUI)

Программа портативная: закройте её и удалите папку. Установки в реестр и службы нет, поэтому ничего больше чистить не нужно.
Кнопка «Настройки → Удалить сохранённые настройки…» стирает только `%LOCALAPPDATA%\ZLockVault` (язык, тема). Ваши архивы, ключи и распакованные файлы не затрагиваются.

## Установка

```bash
cargo install --git https://github.com/PsyGioX/zlock --locked
# или из исходников
git clone https://github.com/PsyGioX/zlock && cd zlock
cargo build --release          # нужен Rust 1.89+ и компилятор C++ (для чтения RAR)
cargo build --release --no-default-features   # lite: без чтения RAR и без C++
cargo build --profile min-size --bin zlock    # CLI минимального размера
```

Готовые сборки (GUI и CLI) — на странице Releases. К каждому релизу приложены `SHA256SUMS`,
таблица SHA-256 в описании и подписанная аттестация сборки:

```bash
sha256sum -c SHA256SUMS                                  # Linux
Get-FileHash .\zlock-gui-v0.4.0-win-x64.zip -Algorithm SHA256   # PowerShell
gh attestation verify zlock-gui-v0.4.0-win-x64.zip --repo PsyGioX/zlock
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

# любой чужой архив (ZIP, 7z, RAR, tar.gz…): формат определяется по содержимому, пароль спросят, только если он нужен
zlock unpack photos.zip -d out/
zlock unpack backup.7z  -d out/
zlock unpack old.rar    -d out/

# выбор формата при создании: zlock (по умолчанию), zip, 7z, tar.gz
zlock pack docs/ -o docs.7z  --format 7z            # AES-256, имена тоже шифруются (пароль обязателен)
zlock pack docs/ -o docs.zip --format zip           # ZIP с AES-256 (пароль обязателен)
zlock pack docs/ -o docs.tar.gz --format tar.gz     # без шифрования

# SHA-256 — только если вы сами этого хотите
zlock pack docs/ -o secret.zlock --password --sha256   # рядом появится secret.zlock.sha256
zlock unpack secret.zlock -d out/ --sha256             # сверка ДО распаковки и запроса пароля
zlock unpack secret.zlock -d out/ --sha256 <ХЭШ>       # или с хэшем из надёжного источника (также SHA256SUMS)
zlock sha256 secret.zlock                              # просто посчитать хэш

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

## Форматы

| Формат | Создание | Распаковка | Шифрование |
|---|---|---|---|
| `.zlock` (ZLOCK3, ZLOCK2) | да (по умолчанию) | да | AES-256 + Argon2id, фраза/железо/PQ-ключ, имена скрыты |
| ZIP (все методы сжатия) | да, `--format zip` | да | AES-256 (при создании); ZipCrypto и AES (при чтении) |
| 7z | да, `--format 7z` | да | AES-256, имена шифруются |
| RAR | нет | да (только чтение) | пароль, в т. ч. шифрованные заголовки |
| tar, tar.gz/.tgz, tar.bz2, tar.xz, tar.zst, одиночные .gz/.bz2/.xz/.zst | tar.gz | да | нет |

Чужие форматы проходят те же проверки, что и ZIP: сначала проверка всего архива, потом запись; без перезаписи, без `..`,
абсолютных путей и ссылок (они пропускаются с предупреждением). В них нет манифеста zlock, поэтому состав не аутентифицирован
(кроме AES-шифрованных 7z/ZIP, где подмена шифртекста обнаруживается). Для tar.gz защиты нет вообще — для секретов выбирайте `.zlock` или 7z.
RAR читается библиотекой `unrar` (исходный код RARLAB разрешает только распаковку, создавать RAR-архивы нельзя).

## SHA-256 архива (по желанию)

Контрольная сумма **не создаётся и не проверяется, пока вы сами не попросите** (`--sha256` / флажки в GUI).
Файл `<архив>.sha256` пишется в формате `sha256sum`; при распаковке хэш сверяется **до** разбора архива, запроса паролей и записи файлов —
подменённый или повреждённый архив отвергается сразу. Ожидаемое значение можно задать хэшем (`sha256:…`), путём к файлу `.sha256`/`SHA256SUMS`
или оставить пустым — тогда берётся файл рядом с архивом. Хэш рядом с архивом защищает от повреждений, но не от злоумышленника,
который подменил оба файла: храните хэш отдельно или берите его из доверенного источника.

## Расширение `.zlock` и обычные ZIP

- Свои архивы получают расширение `.zlock`; формат внутри — ZIP, поэтому при необходимости файл можно переименовать в `.zip`.
  Тип архива определяется по заголовку в комментарии ZIP, а не по расширению.
- Распаковываются любые ZIP: Stored, Deflate, Deflate64, BZip2, LZMA, XZ, PPMd, Zstd, shrink/reduce/implode;
  шифрование ZipCrypto и WinZip AES; ZIP64; SFX-архивы с данными перед ZIP; пустые папки.
- Для обычного ZIP манифеста zlock нет: целостность проверяется по CRC (а у AES — по HMAC), состав архива не аутентифицирован.
  Остальные защиты те же: проверка до записи, без перезаписи, без `..`, абсолютных путей и ссылок.
- Файл `.zlock` без заголовка zlock **не** распаковывается как обычный ZIP — это защита от подмены архива.
- Не поддерживаются многотомные (split) ZIP и ZIP с несколькими паролями на разные записи.

## ZLOCK4: продвинутый формат (`--format zlock4`)

Новый контейнер для больших архивов и сложных сценариев. Старый формат (ZLOCK3) остаётся по умолчанию и открывается как раньше; ZLOCK4 определяется по содержимому, GUI открывает его по паролю, фразе или ключу получателя.

| Возможность | Команда |
|---|---|
| Несколько получателей (PQ-ключи) | `zlock pack дан -o out -f zlock4 --to alice.pub --to bob.pub` |
| Подпись отправителя ML-DSA-65 (FIPS 204) | `zlock keygen --sign -o me`, затем `pack … --sign me.skey`; получатель: `unpack … --verify-from me.spub` |
| Порог «k из n» факторов (Шамир) | `pack … --password --phrase --keyfile ключ.bin --threshold 2` |
| Файл-ключ как фактор (флешка, любой файл) | `--keyfile FILE` |
| Сжатие zstd, сегменты по 4 МиБ | по умолчанию; `--level 1..19`, `--level 0` без сжатия |
| Частичная распаковка и список без распаковки всего | `unpack … --only папка/файл`, `zlock list` |
| Скрытие точного размера (Padmé) | `--pad` |
| Невидимый режим: ни магии, ни структуры | `pack … --stealth`, открывать `unpack … --stealth --password` |
| Защита от «гниения» носителя (Рид-Соломон) | `zlock protect архив`, `zlock repair архив` |
| Бумажная копия ключа и QR | `zlock paperkey-export ключ.key --qr`, `zlock paperkey-import текст -o ключ.key` |

Ограничения: `--stealth` работает только в режиме «все факторы»; порог нельзя сочетать с ключами получателей; для порога нужно минимум 3 фактора. Формат описан в [docs/FORMAT_ZLOCK4.md](docs/FORMAT_ZLOCK4.md), аудит и допущения — в [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) (раздел 8). Формат новый и независимым аудитом не проверялся.

## Совместимость с age

Для обмена с людьми, у которых есть обычный [age](https://age-encryption.org):

```
zlock age-keygen -o id.txt                       # печатает age1… (публичный), секрет — в id.txt
zlock age-pack папка --to age1… -o out           # → out.tar.gz.age (можно --to несколько раз или файл)
zlock age-pack папка --passphrase -o out         # по паролю (scrypt)
zlock unpack out.tar.gz.age --identity id.txt    # или без --identity: спросит пароль
```

Реализовано без внешней библиотеки age; поддерживаются получатели X25519 и пароль. Плагины age, SSH-ключи и armor не поддерживаются. Внутри — tar.gz, поэтому и `age -d … | tar xz` работает.

## Секрет из внешней команды

Формат ZLOCK4 может принимать секрет из программы:
`--keyfile "cmd:ваша_утилита арг1 арг2"` (без оболочки; stdout 1 байт…1 МиБ хешируется как файл-ключ). Один и тот же вывод должен получаться при распаковке.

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

## Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

- **What is signed:** `ZLock.exe`, `ZLock.dll`, `zlock_core.dll` (GUI) and `zlock.exe` (Windows CLI), built from this repository by GitHub Actions (`.github/workflows/release.yml`). Details: [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md).
- **Team roles:** committer, reviewer and approver of signing requests: [PsyGioX](https://github.com/PsyGioX).
- **Privacy policy:** this program does not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. ZLock Vault makes no network connections, collects no telemetry, and processes all files and secrets locally.
