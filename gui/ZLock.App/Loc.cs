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
        ["Archive (.zlock or .zip)"] = "Архив (.zlock или .zip)",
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
        ["ZIP archives with AES-256, Argon2id and hybrid post-quantum encryption (ML-KEM-768 + X25519). Rust core, WinUI 3 interface."] = "ZIP-архивы с AES-256, Argon2id и гибридным постквантовым шифрованием ML-KEM-768 + X25519. Ядро написано на Rust, интерфейс — WinUI 3.",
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
