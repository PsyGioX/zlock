// ZLock Vault — localization and settings
// Author: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ZLock.App;

public sealed class AppSettings
{
    public string Language { get; set; } = "en";
    public int Theme { get; set; } // 0 system, 1 light, 2 dark
}

/// English strings are the keys; other languages are looked up in a table.
internal static class L
{
    private static readonly string FilePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ZLockVault", "settings.json");

    public static AppSettings Settings { get; } = Load();

    private static AppSettings Load()
    {
        try { return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return new(); }
    }

    public static void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(Settings));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* not critical */ }
    }

    public static string T(string en) => Settings.Language == "ru" && Ru.TryGetValue(en, out var ru) ? ru : en;
    public static string T(string en, params object[] args) => string.Format(T(en), args);

    private static readonly Dictionary<string, string> Ru = new()
    {
        ["Create"] = "Создать",
        ["Open"] = "Открыть",
        ["Keys"] = "Ключи",
        ["About"] = "О программе",
        ["Create a protected archive"] = "Создать защищённый архив",
        ["Drag files and folders into the window, or use the buttons."] = "Перетащите файлы и папки в окно или добавьте кнопками.",
        ["Add files…"] = "Добавить файлы…",
        ["Add folder…"] = "Добавить папку…",
        ["Remove selected"] = "Убрать выбранные",
        ["Clear"] = "Очистить",
        ["Protection factors"] = "Факторы защиты",
        ["Password"] = "Пароль",
        ["On"] = "Включён",
        ["Off"] = "Выключен",
        ["Enabled"] = "Включена",
        ["Disabled"] = "Выключена",
        ["Password (at least 8 characters)"] = "Пароль (от 8 символов)",
        ["Repeat password"] = "Повторите пароль",
        ["Secret phrase"] = "Секретная фраза",
        ["Phrase (4+ words; case and spacing are ignored)"] = "Фраза (от 4 слов; регистр и пробелы не важны)",
        ["Hardware binding"] = "Привязка к железу",
        ["HWID of another machine (empty = this one)"] = "HWID другой машины (пусто — эта машина)",
        ["64 hex characters from the About tab on the target machine"] = "64 hex-символа из вкладки «О программе» на целевой машине",
        ["Allow weak protection (hardware only; HWID is not a secret)"] = "Разрешить слабую защиту (только железо — HWID не секрет)",
        ["Recipient post-quantum key (ML-KEM-768 + X25519)"] = "Постквантовый ключ получателя (ML-KEM-768 + X25519)",
        ["Public key (.pub)"] = "Публичный ключ (.pub)",
        ["Browse…"] = "Обзор…",
        ["Save archive to"] = "Куда сохранить архив",
        ["Overwrite if the file exists"] = "Перезаписать, если файл существует",
        ["Create archive"] = "Создать архив",
        ["Verify and extract"] = "Проверить и распаковать",
        ["The whole archive is checked for tampering before any file is written to disk."] = "Сначала весь архив проверяется на подмену, и только потом файлы пишутся на диск.",
        ["Archive (.zlock, .zip, .7z, .rar, .tar.gz…)"] = "Архив (.zlock, .zip, .7z, .rar, .tar.gz…)",
        ["Clear all fields"] = "Очистить все поля",
        ["none"] = "нет",
        ["Show contents"] = "Показать состав",
        ["What this archive requires"] = "Что запросил архив",
        ["Hardware binding: checked automatically on this machine."] = "Привязка к железу: проверяется автоматически на этой машине.",
        ["Secret key (.key)"] = "Секретный ключ (.key)",
        ["Secret key password"] = "Пароль секретного ключа",
        ["Destination folder"] = "Папка назначения",
        ["Post-quantum keys"] = "Постквантовые ключи",
        ["Share the public key (.pub) with senders. Keep the secret key (.key) private. It is password-encrypted, and losing the file or password makes your archives unreadable."] = "Публичный ключ (.pub) можно передавать отправителям. Секретный (.key) храните в тайне: он зашифрован паролем, но потеря пароля или файла делает архивы недоступными.",
        ["Key name (creates .pub and .key)"] = "Имя ключа (создадутся .pub и .key)",
        ["Secret key password (at least 8 characters)"] = "Пароль секретного ключа (от 8 символов)",
        ["Overwrite existing files"] = "Перезаписать существующие файлы",
        ["Create key pair"] = "Создать пару ключей",
        ["Archiver with strong encryption: AES-256, Argon2id and hybrid post-quantum protection (ML-KEM-768 + X25519). Rust core, WinUI 3 interface."] = "Архиватор с сильным шифрованием: AES-256, Argon2id и гибридная постквантовая защита (ML-KEM-768 + X25519). Ядро на Rust, интерфейс на WinUI 3.",
        ["What it can do"] = "Что умеет",
        ["• Create .zlock, ZIP (AES-256), 7z (AES-256, encrypted names) and tar.gz archives."] = "• Создаёт архивы .zlock, ZIP (AES-256), 7z (AES-256, шифрованные имена) и tar.gz.",
        ["• Extract .zlock, ZIP of any kind, 7z, RAR, tar, tar.gz, tar.bz2, tar.xz and tar.zst."] = "• Распаковывает .zlock, любые ZIP, 7z, RAR, tar, tar.gz, tar.bz2, tar.xz и tar.zst.",
        ["• .zlock hides file names, sizes and file count; it can be locked to a password, a phrase, hardware and a post-quantum key."] = "• .zlock скрывает имена, размеры и число файлов; его можно закрыть паролем, фразой, привязкой к железу и постквантовым ключом.",
        ["• Optional SHA-256 file and check before extracting: tampering is caught before any file is written."] = "• Необязательные файл SHA-256 и проверка перед распаковкой: подмена обнаруживается до записи любых файлов.",
        ["• Extraction never overwrites files and never follows links out of the destination folder."] = "• Распаковка не перезаписывает файлы и не выходит по ссылкам за пределы папки назначения.",
        ["Archive format"] = "Формат архива",
        ["ZLOCK (.zlock): all protection factors, names hidden"] = "ZLOCK (.zlock): все факторы защиты, имена скрыты",
        ["ZIP (.zip): AES-256 password, opens in any archiver"] = "ZIP (.zip): пароль AES-256, открывается любым архиватором",
        ["7z (.7z): AES-256 password, names encrypted"] = "7z (.7z): пароль AES-256, имена зашифрованы",
        ["tar.gz (.tar.gz): no encryption"] = "tar.gz (.tar.gz): без шифрования",
        ["Standard ZIP with AES-256. File names stay visible; any modern archiver can open it."] = "Обычный ZIP с AES-256. Имена файлов видны; откроет любой современный архиватор.",
        ["7z with AES-256: contents and file names are encrypted. Needs 7-Zip or similar to open outside ZLock."] = "7z с AES-256: шифруются и содержимое, и имена файлов. Вне ZLock нужен 7-Zip или аналог.",
        ["tar.gz is not encrypted: anyone can read it. Use it only for packing without secrets."] = "tar.gz не шифруется: его прочитает любой. Используйте только для упаковки без секретов.",
        ["ZLOCK: file names, sizes and file count are hidden; password, phrase, hardware and post-quantum key can be combined."] = "ZLOCK: имена, размеры и число файлов скрыты; пароль, фразу, железо и постквантовый ключ можно сочетать.",
        ["Also create a SHA-256 file (.sha256) to check integrity later"] = "Создать также файл SHA-256 (.sha256) для проверки целостности позже",
        ["Check the archive SHA-256 before extracting (optional)"] = "Проверить SHA-256 архива перед распаковкой (необязательно)",
        ["Expected SHA-256 (hash or .sha256 file; empty = file next to the archive)"] = "Ожидаемый SHA-256 (хэш или файл .sha256; пусто — файл рядом с архивом)",
        ["If the hash does not match, nothing is extracted and no password is asked."] = "Если хэш не совпадёт, ничего не распаковывается и пароль не запрашивается.",
        ["File names are not encrypted."] = "Имена файлов не шифруются.",
        ["SHA-256 file: {0}"] = "Файл SHA-256: {0}",
        ["SHA-256 matches. "] = "SHA-256 совпадает. ",
        ["Archive"] = "Архив",
        ["Settings data"] = "Данные настроек",
        ["ZLock Vault is portable: to remove it, delete its folder. This button deletes only saved settings. Your archives, keys and extracted files are not touched."] = "ZLock Vault портативный: чтобы удалить его, удалите папку программы. Эта кнопка удаляет только сохранённые настройки. Ваши архивы, ключи и распакованные файлы не затрагиваются.",
        ["Delete saved settings…"] = "Удалить сохранённые настройки…",
        ["Delete ZLock Vault settings?"] = "Удалить настройки ZLock Vault?",
        ["Removes saved language and theme settings. Your archives, keys and extracted files are not touched."] = "Удаляет сохранённые язык и тему. Ваши архивы, ключи и распакованные файлы не затрагиваются.",
        ["Delete"] = "Удалить",
        ["Cancel"] = "Отмена",
        ["Settings deleted"] = "Настройки удалены",
        ["To remove the program, close it and delete its folder."] = "Чтобы удалить программу, закройте её и удалите папку.",
        ["ZLOCK4 (.zlock): large archives, zstd, partial extraction, several keys"] = "ZLOCK4 (.zlock): большие архивы, zstd, частичная распаковка, несколько ключей",
        ["ZLOCK4: segmented format with zstd compression and partial extraction. Signing, threshold, key file and stealth mode are in the command line."] = "ZLOCK4: сегментный формат со сжатием zstd и частичной распаковкой. Подпись, порог, файл-ключ и режим stealth — в командной строке.",
        ["This machine’s HWID"] = "HWID этой машины",
        ["Give it to a sender so they can create an archive bound to this machine."] = "Передайте его отправителю, чтобы он создал архив, привязанный к этой машине.",
        ["Show HWID"] = "Показать HWID",
        ["Copy"] = "Копировать",
        ["Error"] = "Ошибка",
        ["zlock_core.dll was not found next to the program."] = "Не найден zlock_core.dll рядом с программой.",
        ["Unexpected error"] = "Непредвиденная ошибка",
        ["zlock archive"] = "Архив zlock",
        ["No files"] = "Нет файлов",
        ["Add files or folders."] = "Добавьте файлы или папки.",
        ["No path selected"] = "Не выбран путь",
        ["Choose where to save the archive."] = "Укажите, куда сохранить архив.",
        ["No protection"] = "Нет защиты",
        ["Turn on at least one factor."] = "Включите хотя бы один фактор.",
        ["Passwords do not match"] = "Пароли не совпадают",
        ["Type the same password again."] = "Повторите пароль точно.",
        ["No key"] = "Нет ключа",
        ["Choose the recipient’s public key (.pub)."] = "Выберите публичный ключ получателя (.pub).",
        ["Done"] = "Готово",
        ["hardware"] = "железо",
        ["secret phrase"] = "секретная фраза",
        ["password"] = "пароль",
        ["post-quantum key"] = "постквантовый ключ",
        ["Could not read the archive"] = "Не удалось прочитать архив",
        ["No folder selected"] = "Не выбрана папка",
        ["Choose a destination folder."] = "Укажите папку назначения.",
        ["Password required"] = "Нужен пароль",
        ["Enter the password."] = "Введите пароль.",
        ["Phrase required"] = "Нужна фраза",
        ["Enter the secret phrase."] = "Введите секретную фразу.",
        ["Key required"] = "Нужен ключ",
        ["Choose the secret key (.key) and enter its password."] = "Выберите секретный ключ (.key) и введите его пароль.",
        ["zlock secret key"] = "Секретный ключ zlock",
        ["No name selected"] = "Не выбрано имя",
        ["Choose where to save the keys."] = "Укажите, где сохранить ключи.",
        ["Keys created"] = "Ключи созданы",
        ["Could not get the HWID"] = "Не удалось получить HWID",
        ["This machine's HWID"] = "HWID этой машины",
        ["Choose the recipient's public key (.pub)."] = "Выберите публичный ключ получателя (.pub).",
        ["Settings"] = "Настройки",
        ["Language"] = "Язык",
        ["Theme"] = "Тема",
        ["System"] = "Системная",
        ["Light"] = "Светлая",
        ["Dark"] = "Тёмная",
        ["Author: PsyGioX"] = "Автор: PsyGioX",
        ["© 2026 PsyGioX. MIT License."] = "© 2026 PsyGioX. Лицензия MIT.",
        ["Version {0}"] = "Версия {0}",
        ["Protection"] = "Защита",
        ["Recipient key ID"] = "ID ключа получателя",
        ["File names, sizes and file count are hidden; the list appears only after extraction."] = "Имена, размеры и число файлов скрыты; список появится только после распаковки.",
        ["File names inside the ZIP are not encrypted."] = "Имена файлов в ZIP не шифруются.",
        ["Archive created: {0}"] = "Архив создан: {0}",
        ["Archive verified and extracted to {0}"] = "Архив проверен и распакован в {0}",
        ["Key ID: {0}\nPublic (share): {1}\nSecret (keep private): {2}"] = "ID ключа: {0}\nПубличный (передавать): {1}\nСекретный (хранить в тайне): {2}",
        // редактор .zmd
        ["Apply"] = "Применить",
        ["Bind to this computer"] = "Привязать к этому компьютеру",
        ["Binding to this computer is weak on its own: add a password."] = "Привязка к компьютеру сама по себе слаба: добавьте пароль.",
        ["Browse…"] = "Обзор…",
        ["Could not open"] = "Не удалось открыть",
        ["Could not save"] = "Не удалось сохранить",
        ["Discard"] = "Не сохранять",
        ["Document protection"] = "Защита документа",
        ["Document title"] = "Заголовок документа",
        ["Enter what protects this document."] = "Введите то, чем защищён документ.",
        ["Image is too large"] = "Картинка слишком велика",
        ["Key password"] = "Пароль ключа",
        ["Leave everything empty to save a plain .zmd that any MDZip reader can open."] = "Оставьте всё пустым — получится обычный .zmd, который откроет любая программа для MDZip.",
        ["Protected document"] = "Защищённый документ",
        ["Protection by a post-quantum key is not kept on save"] = "Защита постквантовым ключом при сохранении не сохраняется",
        ["Removed images: {0}"] = "Удалено картинок: {0}",
        ["Save changes?"] = "Сохранить изменения?",
        ["Save unprotected"] = "Сохранить без защиты",
        ["Save without protection?"] = "Сохранить без защиты?",
        ["Save"] = "Сохранить",
        ["Saved"] = "Сохранено",
        ["Secret key (.key)"] = "Секретный ключ (.key)",
        ["Secret phrase"] = "Секретная фраза",
        ["Set a password or phrase in “Protection…” before saving."] = "Задайте пароль или фразу в «Защита…» перед сохранением.",
        ["The document has unsaved changes. They will be lost if you close it."] = "В документе есть несохранённые изменения. При закрытии они пропадут.",
        ["The document was protected, but no password, phrase or computer binding is set now. It will be saved as a plain .zmd."] = "Документ был защищён, но сейчас не задан ни пароль, ни фраза, ни привязка к компьютеру. Он будет сохранён как обычный .zmd.",
        ["Title"] = "Заголовок",
        ["Untitled"] = "Без названия",
        ["ZLock Markdown document"] = "Документ Markdown ZLock",
        ["bold"] = "жирный",
        ["code"] = "код",
        ["italic"] = "курсив",
        ["link text"] = "текст ссылки",
        ["text"] = "текст",
        ["{0} words"] = "Слов: {0}",
        ["New"] = "Создать",
        ["Open…"] = "Открыть…",
        ["Save as…"] = "Сохранить как…",
        ["Protection…"] = "Защита…",
        ["Title…"] = "Заголовок…",
        ["Preview"] = "Просмотр",
        ["Remove unused images"] = "Убрать неиспользуемые картинки",
        ["Image…"] = "Картинка…",
        ["Quote"] = "Цитата",
        ["Link"] = "Ссылка",
        ["• List"] = "• Список",
        ["1. List"] = "1. Список",
        ["New .zmd"] = "Новый .zmd",
        ["Open .zmd…"] = "Открыть .zmd…",
        ["Bold (Ctrl+B)"] = "Жирный (Ctrl+B)",
        ["Italic (Ctrl+I)"] = "Курсив (Ctrl+I)",
        ["Strikethrough"] = "Зачёркнутый",
        ["Code"] = "Код",
        ["Heading 1"] = "Заголовок 1",
        ["Heading 2"] = "Заголовок 2",
        ["Heading 3"] = "Заголовок 3",
        ["Bulleted list"] = "Маркированный список",
        ["Numbered list"] = "Нумерованный список",
        ["Link (Ctrl+K)"] = "Ссылка (Ctrl+K)",
        ["Insert image"] = "Вставить картинку",
    };
}

/// Remembers the English texts from XAML so the language can be switched without a restart.
internal static class Loc
{
    public static void Capture(object? node, List<Action> texts)
    {
        void Text(object? value, Action<string> set)
        {
            if (value is string en) texts.Add(() => set(L.T(en)));
        }

        switch (node)
        {
            case NavigationView n:
                foreach (var item in n.MenuItems) Capture(item, texts);
                Capture(n.PaneHeader, texts);
                Capture(n.Content, texts);
                break;
            case SelectorBar sb:
                foreach (var item in sb.Items) Text(item.Text, v => item.Text = v);
                break;
            case Panel p:
                foreach (var child in p.Children) Capture(child, texts);
                break;
            case Border b: Capture(b.Child, texts); break;
            case TextBlock t:
                if (t.Text.Length > 0) Text(t.Text, v => t.Text = v);
                break;
            case TextBox t:
                Text(t.Header, v => t.Header = v);
                if (t.PlaceholderText.Length > 0) Text(t.PlaceholderText, v => t.PlaceholderText = v);
                break;
            case PasswordBox p: Text(p.Header, v => p.Header = v); break;
            case ToggleSwitch s:
                Text(s.Header, v => s.Header = v);
                Text(s.OnContent, v => s.OnContent = v);
                Text(s.OffContent, v => s.OffContent = v);
                break;
            case ComboBox c:
                Text(c.Header, v => c.Header = v);
                foreach (var item in c.Items) Capture(item, texts);
                break;
            case ContentControl c:
                if (c.Content is string) Text(c.Content, v => c.Content = v);
                else Capture(c.Content, texts);
                break;
        }
    }
}
