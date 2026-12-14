<!-- GitHub.com/PsyGioX -->
# Подпись кода (SignPath Foundation)

Релизы подписываются Authenticode-сертификатом, который бесплатно предоставляет [SignPath Foundation](https://signpath.org/)
проектам с открытым исходным кодом. Подпись нужна, чтобы Windows и антивирусы видели издателя, а пользователь мог проверить, что файл собран из этого репозитория.

## Что подписывается

| Артефакт | Конфигурация | Файлы |
|---|---|---|
| `zlock-gui-*-win-x64.zip` | `.signpath/artifact-configurations/gui.xml` | `ZLock.exe`, `ZLock.dll`, `zlock_core.dll` |
| `zlock-cli-*-x86_64-pc-windows-msvc.zip` | `.signpath/artifact-configurations/cli.xml` | `zlock.exe` |

Файлы Microsoft (.NET, Windows App SDK) уже подписаны Microsoft и не пересоздаются. Подписываются только бинарники, собранные из исходников этого репозитория
в GitHub Actions (job `build-gui` и `build-cli` в `.github/workflows/release.yml`).

## Включение (после одобрения заявки)

1. В SignPath создайте проект со slug `zlock`, политику подписи `release-signing` и две конфигурации артефактов со slug `gui` и `cli`
   (содержимое — из `.signpath/artifact-configurations/`; slug в workflow должны совпадать).
2. Подключите доверенный источник сборки: GitHub-репозиторий `PsyGioX/zlock`, workflow `release.yml`.
3. В репозитории создайте окружение **Settings → Environments → `release-signing`** и задайте значения **только в нём** (не в Repository secrets):
   - Environment secret `SIGNPATH_API_TOKEN` — токен CI-пользователя SignPath;
   - Environment variable `SIGNPATH_ORGANIZATION_ID` — ID организации SignPath (не секрет, но тоже в окружении).
   - **Deployment branches and tags** → «Selected branches and tags» → правило тега `v*`. Тогда секрет не получит ни одна ветка, pull request или форк.
   - По желанию «Required reviewers» (вы сами): каждый релиз будет ждать ручного подтверждения.
4. Выпустите релиз (`docs/RELEASING.md`). Workflow проверит подпись (`Get-AuthenticodeSignature` → `Valid`) и не опубликует релиз при ошибке.

Пока переменная `SIGNPATH_ORGANIZATION_ID` не задана, подпись пропускается, а в описании релиза указано, что файлы не подписаны.

> Версия action (`signpath/github-action-submit-signing-request@v1`) и синтаксис конфигураций проверяйте по [документации SignPath](https://docs.signpath.io/) при первом запуске.

## Проверка пользователем

```powershell
Get-AuthenticodeSignature .\ZLock.exe | Format-List Status, SignerCertificate
gh attestation verify zlock-gui-vX.Y.Z-win-x64.zip --repo PsyGioX/zlock
```

## Как защищены секреты подписи

Закрытого ключа сертификата в репозитории нет и быть не может: он хранится у SignPath (в HSM), а проект получает только право отправлять запросы на подпись.

| Мера | Где |
|---|---|
| Токен SignPath — секрет окружения `release-signing`, доступный только jobs, запущенным на тегах `v*` | Settings → Environments |
| Jobs с подписью имеют минимальные права (`contents: read`, `actions: read`) | `release.yml` |
| Секрет передаётся только шагу SignPath через `with:`, в `run:`-скрипты и логи не попадает; `pull_request_target` не используется | `release.yml` |
| Подписанные файлы проверяются (`Get-AuthenticodeSignature` = `Valid`), иначе релиз не публикуется | `release.yml` |
| Файлы ключей и сертификатов исключены (`*.pfx`, `*.p12`, `*.pem`, `*.key`, `.env`…), gitleaks проверяет всю историю на каждый push и PR | `.gitignore`, `secret-scan.yml` |
| Правки workflow, конфигураций подписи и зависимостей требуют ревью владельца | `.github/CODEOWNERS` |
| В SignPath политика `release-signing` требует подтверждения (approval) и принимает только сборки из этого репозитория | настройка SignPath |

Рекомендуемые настройки GitHub (один раз): **Settings → Code security** — включить Secret scanning и Push protection; **Rules → Rulesets** — защитить ветку `main` (обязательные проверки CI и ревью) и запретить создание/перемещение тегов `v*` всем, кроме владельца.

Если токен мог утечь: отзовите его в SignPath (раздел CI-пользователя), создайте новый и замените секрет окружения. Подпись уже выпущенных релизов от этого не страдает.
