# Changelog

Автор: [PsyGioX](https://github.com/PsyGioX)

## 0.3.1

- Core and CLI messages in English by default; Russian via the GUI setting or `ZLOCK_LANG=ru`.
- ZLock Vault name, app icon, English (default) and Russian UI, theme selection, author info.

## 0.3.0
- **Графический интерфейс WinUI 3** (Windows): создание, проверка и распаковка архивов, генерация ключей, HWID, drag-and-drop.
- Ядро разделено на библиотеку `zlock_core` (rlib + cdylib) и CLI; добавлен C-интерфейс `src/ffi.rs` (panic перехватывается, секреты затираются).
- Ядро больше не запрашивает ввод сама: интерактивные запросы остались только в CLI.
- GitHub Actions: релиз по тегу `v*` или вручную; сборка GUI + CLI, `SHA256SUMS`, таблица SHA-256 в описании, аттестация происхождения; проверка версий тега/Cargo.toml/csproj.
- CI: интероп-тест C# ↔ Rust на Linux, сборка GUI на Windows, `cargo audit`.
- Статическая CRT в Windows (не нужен VC++ Redistributable); `panic=unwind` в release.

## 0.2.0
- Постквантовый режим: гибридный KEM ML-KEM-768 + X25519 (`keygen`, `pack --to`, `unpack --key`).
- Формат ZLOCK2: заголовок входит в материал ключа; зашифрованный манифест SHA-256 аутентифицирует имена и состав архива.
- Незашифрованные и посторонние записи отвергаются; распаковка «всё или ничего», без перезаписи и без перехода по символическим ссылкам.
- Одиночный `--hw` запрещён без `--allow-weak`; Unicode-нормализация фразы и пароля; затирание секретов (zeroize).
- Атомарная запись архива; границы параметров Argon2 в заголовке.
- Зависимости обновлены (zip 9, x25519-dalek 3): закрыты RUSTSEC-2026-0367/0429/0620 и др.
- Модульная структура, 13 тестов, CI (Linux + Windows), `cargo audit`.

## 0.1.0
- Первая версия: ZIP AES-256, факторы hw / phrase / password.
