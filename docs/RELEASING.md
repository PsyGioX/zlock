<!-- GitHub.com/PsyGioX -->
# Выпуск релиза

Workflow `.github/workflows/release.yml` собирает:

| Артефакт | Содержимое |
|---|---|
| `zlock-gui-vX.Y.Z-win-x64.zip` | GUI (WinUI 3, self-contained, портативный). `ZLock.exe`, `zlock_core.dll`, библиотеки и папка `docs/` |
| `zlock-gtk-vX.Y.Z-x86_64-linux.tar.gz` | GUI для GNOME (GTK 4 + libadwaita), бинарник и данные для `install.sh`; не подписывается (Authenticode только для Windows) |
| `zlock-cli-vX.Y.Z-x86_64-pc-windows-msvc.zip` | CLI для Windows |
| `zlock-cli-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | CLI для Linux |
| `SHA256SUMS` | контрольные суммы всех архивов |

Текст релиза берётся из `CHANGELOG.md`: раздел `## X.Y.Z` текущей версии подставляется в описание автоматически
(нет раздела — релиз не запустится), затем идут таблица файлов, SHA-256 и автоматический список изменений GitHub.
В описание релиза автоматически попадает таблица SHA-256, а к архивам создаётся подписанная
аттестация происхождения (`gh attestation verify`).

## Способ A — через тег

```bash
# 1. поднять версию в ТРЁХ местах: Cargo.toml, gui/ZLock.App/ZLock.App.csproj (<Version>), CHANGELOG.md
#    (Cargo.lock обновится при сборке — закоммитьте и его)
# 2. закоммитить и отправить
git commit -am "Release 0.4.0" && git push
# 3. поставить тег и отправить его
git tag v0.4.0 && git push origin v0.4.0
```

## Способ B — кнопкой (тег создастся сам)

**Actions → Release → Run workflow → version = `0.4.0`.** Тег `v0.4.0` будет создан на выбранной ветке
после успешной сборки. Если тег уже существует, workflow остановится с ошибкой.

## Проверки перед сборкой

Job `prepare` останавливает релиз, если формат тега не `vX.Y.Z[-suffix]` или версия в теге
не совпадает с `Cargo.toml` и `ZLock.App.csproj`, либо в `CHANGELOG.md` нет раздела этой версии. Теги с суффиксом (`v0.4.0-rc.1`) публикуются как pre-release.

## Подпись кода

Если задана переменная репозитория `SIGNPATH_ORGANIZATION_ID` (и секрет `SIGNPATH_API_TOKEN`), workflow отправляет `.exe`/`.dll` проекта
на подпись в SignPath и останавливается, если подпись не `Valid`. Без переменной релиз собирается без подписи. Настройка — в [CODE_SIGNING.md](CODE_SIGNING.md).

## Для пользователей: проверка скачанного

```bash
sha256sum -c SHA256SUMS
gh attestation verify zlock-gui-v0.4.0-win-x64.zip --repo PsyGioX/zlock
```

## Если что-то пошло не так

Не удалось собрать GUI: проверьте версии пакетов `Microsoft.WindowsAppSDK` и `Microsoft.Windows.SDK.BuildTools`
в `gui/ZLock.App/ZLock.App.csproj` (NuGet) — при обновлении Dependabot создаст pull request.
Релиз не публикуется, пока не собраны ВСЕ артефакты.
