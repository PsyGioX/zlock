// zlock GUI (WinUI 3) — главное окно
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace ZLock.App;

public sealed partial class MainWindow : Window
{
    public ObservableCollection<string> PackItems { get; } = new();
    public ObservableCollection<string> ArchiveEntries { get; } = new();

    private bool _ready;
    private ArchiveInfo? _info;
    private string _page = "pack";

    public MainWindow()
    {
        InitializeComponent();
        Title = "ZLock Vault";
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico"));
        Loc.Capture(Root, _texts);
        LangBox.SelectedIndex = L.Settings.Language == "ru" ? 1 : 0;
        ThemeBox.SelectedIndex = Math.Clamp(L.Settings.Theme, 0, 2);
        ApplyLanguage();
        ApplyTheme();
        SystemBackdrop = new MicaBackdrop();
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1040, 820));
        foreach (var sv in Pages.Children.OfType<ScrollViewer>()) sv.SizeChanged += Page_SizeChanged;
        _ready = true;
        try { ApplyFormat(); } catch (Exception ex) { Crash.Log(ex); }
    }

    // ---------- language and theme ----------

    private readonly List<Action> _texts = new();

    private void ApplyLanguage()
    {
        foreach (var apply in _texts) apply();
        Status.IsOpen = false;
        try
        {
            Core.SetLanguage(L.Settings.Language);
            if (_info is not null) _info = Core.Info(ArcPath.Text.Trim()); // re-read localized descriptions
        }
        catch (Exception ex) when (ex is ZLockException or DllNotFoundException) { _info = null; InfoText.Text = ""; }
        ShowInfo();
        ApplyFormat();
        try { VersionText.Text = L.T("Version {0}", Core.Version) + " · GitHub.com/PsyGioX"; }
        catch (DllNotFoundException) { Show(InfoBarSeverity.Error, L.T("Error"), L.T("zlock_core.dll was not found next to the program.")); }
    }

    private void ApplyTheme()
    {
        var t = Math.Clamp(L.Settings.Theme, 0, 2);
        Root.RequestedTheme = (ElementTheme)t; // Default, Light, Dark
        AppWindow.TitleBar.PreferredTheme = t switch
        {
            1 => Microsoft.UI.Windowing.TitleBarTheme.Light,
            2 => Microsoft.UI.Windowing.TitleBarTheme.Dark,
            _ => Microsoft.UI.Windowing.TitleBarTheme.UseDefaultAppMode,
        };
    }

    private void Lang_Changed(object sender, SelectionChangedEventArgs e)
    {
        var lang = LangBox.SelectedIndex == 1 ? "ru" : "en";
        if (lang == L.Settings.Language) return;
        L.Settings.Language = lang;
        L.Save();
        ApplyLanguage();
    }

    private void Theme_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (ThemeBox.SelectedIndex < 0 || ThemeBox.SelectedIndex == L.Settings.Theme) return;
        L.Settings.Theme = ThemeBox.SelectedIndex;
        L.Save();
        ApplyTheme();
    }

    private void ShowInfo()
    {
        if (_info is null) return;
        var protection = _info.Factors.Length == 0 ? L.T("none") : Human(_info.Factors);
        InfoText.Text = $"{_info.Format}\n{L.T("Protection")}: {protection}" +
                        (_info.Kdf.Length == 0 ? "" : $"\n{_info.Kdf}") +
                        (_info.PqId is null ? "" : $"\n{L.T("Recipient key ID")}: {_info.PqId}") +
                        "\n" + (_info.Hidden
                            ? L.T("File names, sizes and file count are hidden; the list appears only after extraction.")
                            : L.T("File names are not encrypted."));
    }

    // ---------- навигация / состояние ----------

    private void Nav_SelectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        if (!_ready) return; // событие приходит ещё во время InitializeComponent
        var previous = _page;
        _page = (sender.SelectedItem as SelectorBarItem)?.Tag as string ?? "pack";
        PackPage.Visibility = _page == "pack" ? Visibility.Visible : Visibility.Collapsed;
        OpenPage.Visibility = _page == "open" ? Visibility.Visible : Visibility.Collapsed;
        KeysPage.Visibility = _page == "keys" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPage.Visibility = _page == "settings" ? Visibility.Visible : Visibility.Collapsed;
        AboutPage.Visibility = _page == "about" ? Visibility.Visible : Visibility.Collapsed;

        try { AnimatePage(_page switch { "open" => OpenPage, "keys" => KeysPage, "settings" => SettingsPage, "about" => AboutPage, _ => PackPage }); }
        catch (Exception ex) { Crash.Log(ex); }

        // Уходя со вкладки, очищаем её поля (пароли, пути, списки) и закрываем сообщение о статусе.
        if (previous != _page)
        {
            ResetPage(previous);
            Status.IsOpen = false;
        }
    }

    // ---------- анимации ----------

    private static bool AnimationsOn()
    {
        try { return new Windows.UI.ViewManagement.UISettings().AnimationsEnabled; }
        catch (Exception) { return true; }
    }

    /// Короткое мягкое появление вкладки (только прозрачность: без сдвигов и мерцания).
    private void AnimatePage(FrameworkElement? page)
    {
        if (page is null || !AnimationsOn()) return;
        page.Opacity = 0;
        var fade = new DoubleAnimation
        {
            From = 0, To = 1, Duration = TimeSpan.FromMilliseconds(160),
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut },
        };
        Storyboard.SetTarget(fade, page);
        Storyboard.SetTargetProperty(fade, "Opacity");
        var sb = new Storyboard();
        sb.Children.Add(fade);
        sb.Completed += (_, _) => page.Opacity = 1;
        sb.Begin();
    }

    /// Содержимое вкладки занимает ширину окна (но не больше 900) и остаётся по центру; на узком окне поля уменьшаются.
    private void Page_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (sender is not ScrollViewer { Content: FrameworkElement content }) return;
        var gutter = e.NewSize.Width < 640 ? 12 : 28;
        var width = Math.Clamp(e.NewSize.Width - 2 * gutter - 16, 280, 900); // 16 — полоса прокрутки
        if (Math.Abs(content.Width - width) > 0.5) content.Width = width;
    }

    // ---------- очистка полей ----------

    private void ResetPage(string page)
    {
        switch (page)
        {
            case "pack": ResetPack(); break;
            case "open": ResetOpen(); break;
            case "keys": ResetKeys(); break;
            case "about": HwidBox.Text = ""; break;
        }
    }

    private void ResetPack()
    {
        PackItems.Clear();
        FormatBox.SelectedIndex = 0;
        ShaCheck.IsChecked = false;
        PwSwitch.IsOn = PhSwitch.IsOn = HwSwitch.IsOn = PqSwitch.IsOn = false;
        Pw.Password = Pw2.Password = Phrase.Password = "";
        ForHwid.Text = PubPath.Text = OutPath.Text = "";
        AllowWeak.IsChecked = Overwrite.IsChecked = false;
    }

    private void ResetOpen()
    {
        _info = null;
        ArchiveEntries.Clear();
        InfoText.Text = "";
        ArcPath.Text = DestPath.Text = KeyPath.Text = ShaValue.Text = "";
        VerifySha.IsChecked = false;
        OpPw.Password = OpPhrase.Password = OpKeyPw.Password = "";
        ApplyRequirements(null);
    }

    private void ResetKeys()
    {
        KeyPrefix.Text = "";
        KeyPw1.Password = KeyPw2.Password = "";
        KeyOverwrite.IsChecked = false;
    }

    private string CurrentFormat => (FormatBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "zlock";

    private void Format_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_ready) ApplyFormat();
    }

    /// Фактор-переключатели доступны только тем форматам, которые их поддерживают.
    private void ApplyFormat()
    {
        if (!_ready) return;
        var fmt = CurrentFormat;
        var zlock = fmt == "zlock" || fmt == "zlock4";
        PhSwitch.IsEnabled = HwSwitch.IsEnabled = PqSwitch.IsEnabled = zlock;
        if (!zlock) PhSwitch.IsOn = HwSwitch.IsOn = PqSwitch.IsOn = false;
        PwSwitch.IsEnabled = fmt != "tar.gz";
        if (fmt == "tar.gz") PwSwitch.IsOn = false;
        else if (!zlock) PwSwitch.IsOn = true;
        FactorsCard.Opacity = fmt == "tar.gz" ? 0.5 : 1;
        FormatNote.Text = fmt switch
        {
            "zip" => L.T("Standard ZIP with AES-256. File names stay visible; any modern archiver can open it."),
            "7z" => L.T("7z with AES-256: contents and file names are encrypted. Needs 7-Zip or similar to open outside ZLock."),
            "zlock4" => L.T("ZLOCK4: segmented format with zstd compression and partial extraction. Signing, threshold, key file and stealth mode are in the command line."),
            "tar.gz" => L.T("tar.gz is not encrypted: anyone can read it. Use it only for packing without secrets."),
            _ => L.T("ZLOCK: file names, sizes and file count are hidden; password, phrase, hardware and post-quantum key can be combined."),
        };
    }

    private string SaveExt => CurrentFormat switch { "zip" => ".zip", "7z" => ".7z", "tar.gz" => ".gz", _ => ".zlock" };

    private void VerifySha_Changed(object sender, RoutedEventArgs e)
    {
        var on = VerifySha.IsChecked == true;
        ShaValue.IsEnabled = BrowseShaBtn.IsEnabled = on;
    }

    private async void BrowseSha_Click(object sender, RoutedEventArgs e)
    {
        var path = await PickOpenFileAsync(".sha256", ".txt");
        if (path is not null) ShaValue.Text = path;
    }

    private void ClearPack_Click(object sender, RoutedEventArgs e) { ResetPack(); Status.IsOpen = false; }
    private void ClearOpen_Click(object sender, RoutedEventArgs e) { ResetOpen(); Status.IsOpen = false; }
    private void ClearKeys_Click(object sender, RoutedEventArgs e) { ResetKeys(); Status.IsOpen = false; }

    private void Show(InfoBarSeverity severity, string title, string message)
    {
        Status.Severity = severity;
        Status.Title = title;
        Status.Message = message;
        Status.IsOpen = true;
    }

    private void SetBusy(bool busy)
    {
        Busy.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        // Grid не имеет IsEnabled — отключаем вкладки по отдельности.
        Nav.IsEnabled = !busy;
        foreach (var sv in Pages.Children.OfType<ScrollViewer>()) sv.IsEnabled = !busy;
        if (busy) Status.IsOpen = false;
    }

    private async Task RunAsync(Func<string> work, string okTitle, Action<string>? onSuccess = null)
    {
        SetBusy(true);
        try
        {
            var result = await Task.Run(work);
            Show(InfoBarSeverity.Success, okTitle, result);
            onSuccess?.Invoke(result);
        }
        catch (ZLockException ex) { Show(InfoBarSeverity.Error, L.T("Error"), ex.Message); }
        catch (DllNotFoundException) { Show(InfoBarSeverity.Error, L.T("Error"), L.T("zlock_core.dll was not found next to the program.")); }
        catch (Exception ex) { Show(InfoBarSeverity.Error, L.T("Unexpected error"), ex.Message); }
        finally { SetBusy(false); }
    }

    // ---------- документы .zmd ----------

    private void NewZmd_Click(object sender, RoutedEventArgs e) => EditorWindow.NewDocument();

    private async void OpenZmd_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var path = await PickOpenFileAsync(".zmd", ".mdz");
            if (path is not null) EditorWindow.OpenDocument(path);
        }
        catch (Exception ex) { Crash.Log(ex); }
    }

    // ---------- пикеры ----------

    private T Init<T>(T picker) where T : class
    {
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        return picker;
    }

    private async Task<string?> PickOpenFileAsync(params string[] extensions)
    {
        var p = Init(new FileOpenPicker());
        foreach (var e in extensions.Length > 0 ? extensions : new[] { "*" }) p.FileTypeFilter.Add(e);
        return (await p.PickSingleFileAsync())?.Path;
    }

    private async Task<string?> PickFolderAsync()
    {
        var p = Init(new FolderPicker());
        p.FileTypeFilter.Add("*");
        return (await p.PickSingleFolderAsync())?.Path;
    }

    /// FileSavePicker создаёт пустой файл-заглушку: удаляем её, а если файл уже был — считаем,
    /// что пользователь подтвердил перезапись в системном диалоге.
    private async Task<(string? Path, bool Existed)> PickSavePathAsync(string description, string ext, string suggested)
    {
        var p = Init(new FileSavePicker());
        p.FileTypeChoices.Add(description, new List<string> { ext });
        p.SuggestedFileName = suggested;
        var file = await p.PickSaveFileAsync();
        if (file is null) return (null, false);
        var existed = false;
        try
        {
            var fi = new FileInfo(file.Path);
            if (fi.Exists && fi.Length == 0) fi.Delete(); else existed = fi.Exists;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* оставим как есть */ }
        return (file.Path, existed);
    }

    // ---------- перетаскивание ----------

    private void Root_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
            e.AcceptedOperation = DataPackageOperation.Copy;
    }

    private async void Root_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems)) return;
        var items = await e.DataView.GetStorageItemsAsync();
        if (_page == "pack")
        {
            foreach (var it in items) AddItem(it.Path);
        }
        else if (_page == "open" && items.Count > 0)
        {
            ArcPath.Text = items[0].Path;
            await LoadInfoAsync();
        }
    }

    // ---------- СОЗДАТЬ ----------

    private void AddItem(string path)
    {
        if (!string.IsNullOrWhiteSpace(path) && !PackItems.Contains(path)) PackItems.Add(path);
    }

    private async void AddFiles_Click(object sender, RoutedEventArgs e)
    {
        var p = Init(new FileOpenPicker());
        p.FileTypeFilter.Add("*");
        var files = await p.PickMultipleFilesAsync();
        if (files is null) return;
        foreach (var f in files) AddItem(f.Path);
    }

    private async void AddFolder_Click(object sender, RoutedEventArgs e)
    {
        var folder = await PickFolderAsync();
        if (folder is not null) AddItem(folder);
    }

    private void RemoveSelected_Click(object sender, RoutedEventArgs e)
    {
        foreach (var s in PackList.SelectedItems.Cast<string>().ToList()) PackItems.Remove(s);
    }

    private void ClearItems_Click(object sender, RoutedEventArgs e) => PackItems.Clear();

    private async void BrowsePub_Click(object sender, RoutedEventArgs e)
    {
        var path = await PickOpenFileAsync(".pub");
        if (path is not null) PubPath.Text = path;
    }

    private async void BrowseOut_Click(object sender, RoutedEventArgs e)
    {
        var (path, existed) = await PickSavePathAsync(L.T("Archive"), SaveExt, "archive");
        if (path is null) return;
        OutPath.Text = path;
        if (existed) Overwrite.IsChecked = true;
    }

    private async void CreateArchive_Click(object sender, RoutedEventArgs e)
    {
        if (PackItems.Count == 0) { Show(InfoBarSeverity.Warning, L.T("No files"), L.T("Add files or folders.")); return; }
        if (string.IsNullOrWhiteSpace(OutPath.Text)) { Show(InfoBarSeverity.Warning, L.T("No path selected"), L.T("Choose where to save the archive.")); return; }
        var format = CurrentFormat;
        if (format != "tar.gz" && !(PwSwitch.IsOn || PhSwitch.IsOn || HwSwitch.IsOn || PqSwitch.IsOn))
        { Show(InfoBarSeverity.Warning, L.T("No protection"), L.T("Turn on at least one factor.")); return; }
        if (PwSwitch.IsOn && Pw.Password != Pw2.Password) { Show(InfoBarSeverity.Warning, L.T("Passwords do not match"), L.T("Type the same password again.")); return; }
        if (PqSwitch.IsOn && string.IsNullOrWhiteSpace(PubPath.Text)) { Show(InfoBarSeverity.Warning, L.T("No key"), L.T("Choose the recipient's public key (.pub).")); return; }

        uint flags = 0;
        if (HwSwitch.IsOn) flags |= Core.FlagHw;
        if (PhSwitch.IsOn) flags |= Core.FlagPhrase;
        if (PwSwitch.IsOn) flags |= Core.FlagPassword;
        if (HwSwitch.IsOn && AllowWeak.IsChecked == true) flags |= Core.FlagAllowWeak;
        if (Overwrite.IsChecked == true) flags |= Core.FlagForce;
        var sha = ShaCheck.IsChecked == true;
        if (sha) flags |= Core.FlagSha256;

        var inputs = PackItems.ToList();
        var output = OutPath.Text.Trim();
        var forHwid = HwSwitch.IsOn ? ForHwid.Text : null;
        var phrase = PhSwitch.IsOn ? Phrase.Password : null;
        var password = PwSwitch.IsOn ? Pw.Password : null;
        var pub = PqSwitch.IsOn ? PubPath.Text : null;

        await RunAsync(
            // ядро всегда создаёт файл с расширением .zlock и возвращает итоговый путь
            () =>
            {
                var created = Core.Pack(inputs, output, flags, forHwid, phrase, password, pub, format);
                var text = L.T("Archive created: {0}", created);
                return sha ? text + "\n" + L.T("SHA-256 file: {0}", created + ".sha256") : text;
            },
            L.T("Done"),
            _ => { Pw.Password = Pw2.Password = Phrase.Password = ""; });
    }

    // ---------- ОТКРЫТЬ ----------

    private static string Human(string factors) => string.Join(", ", factors.Split(',').Select(f => f switch
    {
        "hw" => L.T("hardware"),
        "phrase" => L.T("secret phrase"),
        "password" => L.T("password"),
        "pq" => L.T("post-quantum key"),
        _ => f,
    }));

    private async void BrowseArchive_Click(object sender, RoutedEventArgs e)
    {
        var path = await PickOpenFileAsync(".zlock", ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst");
        if (path is null) return;
        ArcPath.Text = path;
        await LoadInfoAsync();
    }

    private async void LoadInfo_Click(object sender, RoutedEventArgs e) => await LoadInfoAsync();

    private async Task LoadInfoAsync()
    {
        var path = ArcPath.Text.Trim();
        _info = null;
        ArchiveEntries.Clear();
        InfoText.Text = "";
        ApplyRequirements(null);
        if (string.IsNullOrEmpty(path)) return;

        SetBusy(true);
        try
        {
            _info = await Task.Run(() => Core.Info(path));
            ShowInfo();
            foreach (var n in _info.Entries) ArchiveEntries.Add(n);
            ApplyRequirements(_info);
            if (string.IsNullOrWhiteSpace(DestPath.Text))
                DestPath.Text = Path.Combine(Path.GetDirectoryName(path) ?? "", Path.GetFileNameWithoutExtension(path));
        }
        catch (ZLockException ex) { Show(InfoBarSeverity.Error, L.T("Could not read the archive"), ex.Message); }
        catch (DllNotFoundException) { Show(InfoBarSeverity.Error, L.T("Error"), L.T("zlock_core.dll was not found next to the program.")); }
        catch (Exception ex) { Show(InfoBarSeverity.Error, L.T("Unexpected error"), ex.Message); }
        finally { SetBusy(false); }
    }

    private void ApplyRequirements(ArchiveInfo? i)
    {
        // ZLOCK3: имён файлов до распаковки нет — список состава (предпросмотр) скрываем целиком
        EntriesList.Visibility = i?.Hidden == true ? Visibility.Collapsed : Visibility.Visible;
        HwNote.Visibility = i?.NeedsHardware == true ? Visibility.Visible : Visibility.Collapsed;
        OpPw.IsEnabled = i?.NeedsPassword == true;
        OpPhrase.IsEnabled = i?.NeedsPhrase == true;
        KeyPath.IsEnabled = BrowseKeyBtn.IsEnabled = OpKeyPw.IsEnabled = i?.NeedsKey == true;
    }

    private async void BrowseKey_Click(object sender, RoutedEventArgs e)
    {
        var path = await PickOpenFileAsync(".key");
        if (path is not null) KeyPath.Text = path;
    }

    private async void BrowseDest_Click(object sender, RoutedEventArgs e)
    {
        var folder = await PickFolderAsync();
        if (folder is not null) DestPath.Text = folder;
    }

    private async void Unpack_Click(object sender, RoutedEventArgs e)
    {
        if (_info is null) { await LoadInfoAsync(); if (_info is null) return; }
        var info = _info;
        if (string.IsNullOrWhiteSpace(DestPath.Text)) { Show(InfoBarSeverity.Warning, L.T("No folder selected"), L.T("Choose a destination folder.")); return; }
        if (info.NeedsPassword && OpPw.Password.Length == 0) { Show(InfoBarSeverity.Warning, L.T("Password required"), L.T("Enter the password.")); return; }
        if (info.NeedsPhrase && OpPhrase.Password.Length == 0) { Show(InfoBarSeverity.Warning, L.T("Phrase required"), L.T("Enter the secret phrase.")); return; }
        if (info.NeedsKey && (string.IsNullOrWhiteSpace(KeyPath.Text) || OpKeyPw.Password.Length == 0))
        { Show(InfoBarSeverity.Warning, L.T("Key required"), L.T("Choose the secret key (.key) and enter its password.")); return; }

        var archive = ArcPath.Text.Trim();
        var dest = DestPath.Text.Trim();
        var phrase = info.NeedsPhrase ? OpPhrase.Password : null;
        var password = info.NeedsPassword ? OpPw.Password : null;
        var key = info.NeedsKey ? KeyPath.Text : null;
        var keyPw = info.NeedsKey ? OpKeyPw.Password : null;
        var verify = VerifySha.IsChecked == true;
        var expected = ShaValue.Text.Trim();

        await RunAsync(
            () => { Core.Unpack(archive, dest, phrase, password, key, keyPw, verify, expected); return (verify ? L.T("SHA-256 matches. ") : "") + L.T("Archive verified and extracted to {0}", dest); },
            L.T("Done"),
            _ => { OpPw.Password = OpPhrase.Password = OpKeyPw.Password = ""; });
    }

    // ---------- КЛЮЧИ ----------

    private async void BrowseKeyPrefix_Click(object sender, RoutedEventArgs e)
    {
        var (path, existed) = await PickSavePathAsync(L.T("zlock secret key"), ".key", "mykey");
        if (path is null) return;
        KeyPrefix.Text = Path.ChangeExtension(path, null);
        if (existed) KeyOverwrite.IsChecked = true;
    }

    private async void Keygen_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(KeyPrefix.Text)) { Show(InfoBarSeverity.Warning, L.T("No name selected"), L.T("Choose where to save the keys.")); return; }
        if (KeyPw1.Password != KeyPw2.Password) { Show(InfoBarSeverity.Warning, L.T("Passwords do not match"), L.T("Type the same password again.")); return; }
        var prefix = Path.ChangeExtension(KeyPrefix.Text.Trim(), null);
        var pw = KeyPw1.Password;
        var force = KeyOverwrite.IsChecked == true;

        await RunAsync(
            () =>
            {
                var k = Core.Keygen(prefix, pw, force);
                return L.T("Key ID: {0}\nPublic (share): {1}\nSecret (keep private): {2}", k.Id, k.Pub, k.Key);
            },
            L.T("Keys created"),
            _ => { KeyPw1.Password = KeyPw2.Password = ""; });
    }

    // ---------- удаление ----------

    private async void ClearSettings_Click(object sender, RoutedEventArgs e)
    {
        // Только файлы настроек в %LOCALAPPDATA%\ZLockVault. Программа портативная: чтобы удалить её, достаточно удалить папку.
        var dlg = new ContentDialog
        {
            XamlRoot = Content.XamlRoot,
            Title = L.T("Delete ZLock Vault settings?"),
            Content = L.T("Removes saved language and theme settings. Your archives, keys and extracted files are not touched."),
            PrimaryButtonText = L.T("Delete"),
            CloseButtonText = L.T("Cancel"),
            DefaultButton = ContentDialogButton.Close,
        };
        if (await dlg.ShowAsync() != ContentDialogResult.Primary) return;
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ZLockVault");
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
            Show(InfoBarSeverity.Success, L.T("Settings deleted"),
                 L.T("To remove the program, close it and delete its folder."));
        }
        catch (Exception ex) { Show(InfoBarSeverity.Error, L.T("Error"), ex.Message); }
    }

    // ---------- О ПРОГРАММЕ ----------

    private async void ShowHwid_Click(object sender, RoutedEventArgs e)
    {
        try { HwidBox.Text = await Task.Run(Core.Hwid); }
        catch (Exception ex) { Show(InfoBarSeverity.Error, L.T("Could not get the HWID"), ex.Message); }
    }

    private void CopyHwid_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(HwidBox.Text)) return;
        var dp = new DataPackage();
        dp.SetText(HwidBox.Text);
        Clipboard.SetContent(dp);
    }
}
