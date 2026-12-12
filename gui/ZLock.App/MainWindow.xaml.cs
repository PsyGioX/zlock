// zlock GUI (WinUI 3) — главное окно
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
using System.Collections.ObjectModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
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

    private ArchiveInfo? _info;
    private string _page = "pack";

    public MainWindow()
    {
        InitializeComponent();
        Title = "zlock — GitHub.com/PsyGioX";
        SystemBackdrop = new MicaBackdrop();
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1040, 820));
        try { VersionText.Text = $"Версия {Core.Version} · GitHub.com/PsyGioX"; }
        catch (DllNotFoundException) { Show(InfoBarSeverity.Error, "Ошибка", "Не найден zlock_core.dll рядом с программой."); }
    }

    // ---------- навигация / состояние ----------

    private void Nav_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        _page = (args.SelectedItem as NavigationViewItem)?.Tag as string ?? "pack";
        PackPage.Visibility = _page == "pack" ? Visibility.Visible : Visibility.Collapsed;
        OpenPage.Visibility = _page == "open" ? Visibility.Visible : Visibility.Collapsed;
        KeysPage.Visibility = _page == "keys" ? Visibility.Visible : Visibility.Collapsed;
        AboutPage.Visibility = _page == "about" ? Visibility.Visible : Visibility.Collapsed;
    }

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
        // Grid — не Control и IsEnabled не имеет; отключённый NavigationView отключает и всё содержимое.
        Nav.IsEnabled = !busy;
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
        catch (ZLockException ex) { Show(InfoBarSeverity.Error, "Ошибка", ex.Message); }
        catch (DllNotFoundException) { Show(InfoBarSeverity.Error, "Ошибка", "Не найден zlock_core.dll рядом с программой."); }
        catch (Exception ex) { Show(InfoBarSeverity.Error, "Непредвиденная ошибка", ex.Message); }
        finally { SetBusy(false); }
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
        var (path, existed) = await PickSavePathAsync("Архив zlock", ".zip", "archive");
        if (path is null) return;
        OutPath.Text = path;
        if (existed) Overwrite.IsChecked = true;
    }

    private async void CreateArchive_Click(object sender, RoutedEventArgs e)
    {
        if (PackItems.Count == 0) { Show(InfoBarSeverity.Warning, "Нет файлов", "Добавьте файлы или папки."); return; }
        if (string.IsNullOrWhiteSpace(OutPath.Text)) { Show(InfoBarSeverity.Warning, "Не выбран путь", "Укажите, куда сохранить архив."); return; }
        if (!(PwSwitch.IsOn || PhSwitch.IsOn || HwSwitch.IsOn || PqSwitch.IsOn))
        { Show(InfoBarSeverity.Warning, "Нет защиты", "Включите хотя бы один фактор."); return; }
        if (PwSwitch.IsOn && Pw.Password != Pw2.Password) { Show(InfoBarSeverity.Warning, "Пароли не совпадают", "Повторите пароль точно."); return; }
        if (PqSwitch.IsOn && string.IsNullOrWhiteSpace(PubPath.Text)) { Show(InfoBarSeverity.Warning, "Нет ключа", "Выберите публичный ключ получателя (.pub)."); return; }

        uint flags = 0;
        if (HwSwitch.IsOn) flags |= Core.FlagHw;
        if (PhSwitch.IsOn) flags |= Core.FlagPhrase;
        if (PwSwitch.IsOn) flags |= Core.FlagPassword;
        if (HwSwitch.IsOn && AllowWeak.IsChecked == true) flags |= Core.FlagAllowWeak;
        if (Overwrite.IsChecked == true) flags |= Core.FlagForce;

        var inputs = PackItems.ToList();
        var output = OutPath.Text.Trim();
        var forHwid = HwSwitch.IsOn ? ForHwid.Text : null;
        var phrase = PhSwitch.IsOn ? Phrase.Password : null;
        var password = PwSwitch.IsOn ? Pw.Password : null;
        var pub = PqSwitch.IsOn ? PubPath.Text : null;

        await RunAsync(
            () => { Core.Pack(inputs, output, flags, forHwid, phrase, password, pub); return $"Архив создан: {output}"; },
            "Готово",
            _ => { Pw.Password = Pw2.Password = Phrase.Password = ""; });
    }

    // ---------- ОТКРЫТЬ ----------

    private static string Human(string factors) => string.Join(", ", factors.Split(',').Select(f => f switch
    {
        "hw" => "железо",
        "phrase" => "секретная фраза",
        "password" => "пароль",
        "pq" => "постквантовый ключ",
        _ => f,
    }));

    private async void BrowseArchive_Click(object sender, RoutedEventArgs e)
    {
        var path = await PickOpenFileAsync(".zip");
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
            InfoText.Text = $"{_info.Format}\nЗащита: {Human(_info.Factors)}\n{_info.Kdf}" +
                            (_info.PqId is null ? "" : $"\nID ключа получателя: {_info.PqId}") +
                            "\nИмена файлов в ZIP не шифруются.";
            foreach (var n in _info.Entries) ArchiveEntries.Add(n);
            ApplyRequirements(_info);
            if (string.IsNullOrWhiteSpace(DestPath.Text))
                DestPath.Text = Path.Combine(Path.GetDirectoryName(path) ?? "", Path.GetFileNameWithoutExtension(path));
        }
        catch (ZLockException ex) { Show(InfoBarSeverity.Error, "Не удалось прочитать архив", ex.Message); }
        catch (DllNotFoundException) { Show(InfoBarSeverity.Error, "Ошибка", "Не найден zlock_core.dll рядом с программой."); }
        catch (Exception ex) { Show(InfoBarSeverity.Error, "Непредвиденная ошибка", ex.Message); }
        finally { SetBusy(false); }
    }

    private void ApplyRequirements(ArchiveInfo? i)
    {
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
        if (string.IsNullOrWhiteSpace(DestPath.Text)) { Show(InfoBarSeverity.Warning, "Не выбрана папка", "Укажите папку назначения."); return; }
        if (info.NeedsPassword && OpPw.Password.Length == 0) { Show(InfoBarSeverity.Warning, "Нужен пароль", "Введите пароль."); return; }
        if (info.NeedsPhrase && OpPhrase.Password.Length == 0) { Show(InfoBarSeverity.Warning, "Нужна фраза", "Введите секретную фразу."); return; }
        if (info.NeedsKey && (string.IsNullOrWhiteSpace(KeyPath.Text) || OpKeyPw.Password.Length == 0))
        { Show(InfoBarSeverity.Warning, "Нужен ключ", "Выберите секретный ключ (.key) и введите его пароль."); return; }

        var archive = ArcPath.Text.Trim();
        var dest = DestPath.Text.Trim();
        var phrase = info.NeedsPhrase ? OpPhrase.Password : null;
        var password = info.NeedsPassword ? OpPw.Password : null;
        var key = info.NeedsKey ? KeyPath.Text : null;
        var keyPw = info.NeedsKey ? OpKeyPw.Password : null;

        await RunAsync(
            () => { Core.Unpack(archive, dest, phrase, password, key, keyPw); return $"Архив проверен и распакован в {dest}"; },
            "Готово",
            _ => { OpPw.Password = OpPhrase.Password = OpKeyPw.Password = ""; });
    }

    // ---------- КЛЮЧИ ----------

    private async void BrowseKeyPrefix_Click(object sender, RoutedEventArgs e)
    {
        var (path, existed) = await PickSavePathAsync("Секретный ключ zlock", ".key", "mykey");
        if (path is null) return;
        KeyPrefix.Text = Path.ChangeExtension(path, null);
        if (existed) KeyOverwrite.IsChecked = true;
    }

    private async void Keygen_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(KeyPrefix.Text)) { Show(InfoBarSeverity.Warning, "Не выбрано имя", "Укажите, где сохранить ключи."); return; }
        if (KeyPw1.Password != KeyPw2.Password) { Show(InfoBarSeverity.Warning, "Пароли не совпадают", "Повторите пароль точно."); return; }
        var prefix = Path.ChangeExtension(KeyPrefix.Text.Trim(), null);
        var pw = KeyPw1.Password;
        var force = KeyOverwrite.IsChecked == true;

        await RunAsync(
            () =>
            {
                var k = Core.Keygen(prefix, pw, force);
                return $"ID ключа: {k.Id}\nПубличный (передавать): {k.Pub}\nСекретный (хранить в тайне): {k.Key}";
            },
            "Ключи созданы",
            _ => { KeyPw1.Password = KeyPw2.Password = ""; });
    }

    // ---------- О ПРОГРАММЕ ----------

    private async void ShowHwid_Click(object sender, RoutedEventArgs e)
    {
        try { HwidBox.Text = await Task.Run(Core.Hwid); }
        catch (Exception ex) { Show(InfoBarSeverity.Error, "Не удалось получить HWID", ex.Message); }
    }

    private void CopyHwid_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(HwidBox.Text)) return;
        var dp = new DataPackage();
        dp.SetText(HwidBox.Text);
        Clipboard.SetContent(dp);
    }
}
