// zlock GUI (WinUI 3) — редактор документов .zmd (Markdown + картинки, MDZip)
// Автор: PsyGioX | GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
//
// Документ раскладывается в рабочую папку во временном каталоге; текст правится в TextBox,
// просмотр строится из блоков, которые отдаёт ядро (zlock_zmd_blocks), — без веб-движка.
// Рабочая папка удаляется при закрытии окна.
using System.Text;
using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace ZLock.App;

public sealed partial class EditorWindow : Window
{
    private static readonly List<EditorWindow> Instances = new();
    private const long MaxImage = 32L * 1024 * 1024;
    private static readonly string[] ImageExt = { ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".avif" };

    private readonly List<Action> _texts = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private string _dir = "";
    private string _entry = "index.md";
    private string? _path;
    private string _title = "";
    private bool _titleSynced = true;
    private bool _dirty, _loading, _closing, _wasProtected;
    private int _rev;
    private string? _password, _phrase;
    private bool _hw;

    // ---------- создание и открытие ----------

    public static EditorWindow NewDocument()
    {
        var w = new EditorWindow();
        try { w.StartNew(); }
        catch (Exception ex) when (ex is ZLockException or DllNotFoundException) { w.Show(InfoBarSeverity.Error, L.T("Error"), ex.Message); }
        w.Activate();
        return w;
    }

    public static async void OpenDocument(string path)
    {
        try
        {
            var existing = Instances.FirstOrDefault(w => string.Equals(w._path, path, StringComparison.OrdinalIgnoreCase));
            if (existing is not null) { existing.Activate(); return; }
            var w = new EditorWindow();
            w.Activate();
            if (!await w.LoadAsync(path)) { w._closing = true; w.Close(); }
        }
        catch (Exception ex) { Crash.Log(ex); }
    }

    public EditorWindow()
    {
        InitializeComponent();
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico"));
        Loc.Capture(Root, _texts);
        foreach (var apply in _texts) apply();
        SetTip(BoldBtn, "Bold (Ctrl+B)"); SetTip(ItalicBtn, "Italic (Ctrl+I)"); SetTip(StrikeBtn, "Strikethrough");
        SetTip(CodeBtn, "Code"); SetTip(H1Btn, "Heading 1"); SetTip(H2Btn, "Heading 2"); SetTip(H3Btn, "Heading 3");
        SetTip(ListBtn, "Bulleted list"); SetTip(NumBtn, "Numbered list"); SetTip(QuoteBtn, "Quote");
        SetTip(LinkBtn, "Link (Ctrl+K)"); SetTip(ImageBtn, "Insert image");
        Root.RequestedTheme = (ElementTheme)Math.Clamp(L.Settings.Theme, 0, 2);
        SystemBackdrop = new MicaBackdrop();
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1180, 820));
        _timer.Tick += (_, _) => { _timer.Stop(); _ = RenderPreviewAsync(); };
        AppWindow.Closing += AppWindow_Closing;
        Closed += (_, _) =>
        {
            Instances.Remove(this);
            try { Preview.Blocks.Clear(); } catch (Exception) { /* окно закрывается */ }
            TryDelete(_dir);
        };
        Instances.Add(this);
        UpdateTitle();
    }

    private static void SetTip(FrameworkElement e, string en) => ToolTipService.SetToolTip(e, L.T(en));

    private static string NewWorkDir()
    {
        var d = Path.Combine(Path.GetTempPath(), "zlock-zmd-" + Guid.NewGuid().ToString("N"));
        return d; // папку создаёт ядро (с закрытыми правами)
    }

    private static void TryDelete(string dir)
    {
        if (string.IsNullOrEmpty(dir)) return;
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* временная папка, не критично */ }
    }

    private string EntryPath => Path.Combine(_dir, _entry.Replace('/', Path.DirectorySeparatorChar));

    private void StartNew()
    {
        _dir = NewWorkDir();
        var info = Core.ZmdNew(_dir, L.T("Untitled"));
        _entry = info.Entry;
        _title = info.Title;
        _path = null;
        LoadText();
    }

    private void LoadText()
    {
        _loading = true;
        Editor.Text = File.ReadAllText(EntryPath, Encoding.UTF8).Replace("\r\n", "\n").Replace('\n', '\r');
        _loading = false;
        _dirty = false;
        _titleSynced = _title == (TitleFromMarkdown(Editor.Text) ?? "");
        UpdateTitle();
        UpdateStats();
        _ = RenderPreviewAsync();
    }

    private async Task<bool> LoadAsync(string path)
    {
        SetBusy(true);
        try
        {
            var prot = await Task.Run(() => Core.ZmdIsProtected(path));
            string? ph = null, pw = null, kp = null, kpw = null, retry = null;
            while (true)
            {
                if (prot)
                {
                    ArchiveInfo? info = null;
                    try { info = await Task.Run(() => Core.Info(path)); } catch (ZLockException) { /* покажем все поля */ }
                    var c = await AskCredentialsAsync(info, retry);
                    if (c is null) return false;
                    (ph, pw, kp, kpw) = c.Value;
                }
                var dir = NewWorkDir();
                try
                {
                    var zi = await Task.Run(() => Core.ZmdOpen(path, dir, ph, pw, kp, kpw));
                    TryDelete(_dir);
                    _dir = dir;
                    _entry = zi.Entry;
                    _title = zi.Title;
                    _path = path;
                    _wasProtected = zi.Protected;
                    _password = pw;
                    _phrase = ph;
                    _hw = WasHardwareBound(prot, path);
                    LoadText();
                    if (kp is not null)
                        Show(InfoBarSeverity.Warning, L.T("Protection by a post-quantum key is not kept on save"),
                             L.T("Set a password or phrase in “Protection…” before saving."));
                    return true;
                }
                catch (ZLockException ex) when (prot)
                {
                    TryDelete(dir);
                    retry = ex.Message;
                }
                catch (Exception)
                {
                    TryDelete(dir);
                    throw;
                }
            }
        }
        catch (Exception ex) when (ex is ZLockException or DllNotFoundException)
        {
            Show(InfoBarSeverity.Error, L.T("Could not open"), ex.Message);
            return false;
        }
        finally { SetBusy(false); }
    }

    /// Привязка к железу сохраняется, если документ был ею защищён.
    private static bool WasHardwareBound(bool prot, string path)
    {
        if (!prot) return false;
        try { return Core.Info(path).NeedsHardware; } catch (ZLockException) { return false; }
    }

    // ---------- заголовок, статус ----------

    private static string? TitleFromMarkdown(string text)
    {
        foreach (var line in text.Split('\r', '\n'))
            if (line.StartsWith("# ")) { var t = line[2..].Trim(); return t.Length > 0 ? t : null; }
        return null;
    }

    private void UpdateTitle()
    {
        var name = _path is not null ? Path.GetFileNameWithoutExtension(_path)
                 : string.IsNullOrWhiteSpace(_title) ? L.T("Untitled") : _title;
        Title = (_dirty ? "• " : "") + name + " — ZLock Vault";
    }

    private void UpdateStats()
    {
        var n = Editor.Text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Length;
        Stats.Text = L.T("{0} words", n);
    }

    private void Show(InfoBarSeverity severity, string title, string message)
    {
        Status.Severity = severity;
        Status.Title = title;
        Status.Message = message;
        Status.IsOpen = true;
    }

    private void SetBusy(bool busy) => Busy.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;

    // ---------- правка ----------

    private void Editor_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_loading) return;
        if (!_dirty) { _dirty = true; UpdateTitle(); }
        UpdateStats();
        _timer.Stop();
        _timer.Start();
    }

    private static bool IsDown(Windows.System.VirtualKey k) =>
        Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(k)
            .HasFlag(Windows.UI.Core.CoreVirtualKeyStates.Down);

    private async void Editor_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (!IsDown(Windows.System.VirtualKey.Control)) return;
        var shift = IsDown(Windows.System.VirtualKey.Shift);
        switch (e.Key)
        {
            case Windows.System.VirtualKey.B: e.Handled = true; Wrap("**", "**", L.T("bold")); break;
            case Windows.System.VirtualKey.I: e.Handled = true; Wrap("*", "*", L.T("italic")); break;
            case Windows.System.VirtualKey.K: e.Handled = true; InsertLink(); break;
            case Windows.System.VirtualKey.S: e.Handled = true; await SaveAsync(shift); break;
        }
    }

    private void Wrap(string open, string close, string placeholder)
    {
        var sel = Editor.SelectedText;
        var start = Editor.SelectionStart;
        if (sel.Length >= open.Length + close.Length && sel.StartsWith(open, StringComparison.Ordinal)
            && sel.EndsWith(close, StringComparison.Ordinal))
        {
            Editor.SelectedText = sel.Substring(open.Length, sel.Length - open.Length - close.Length);
        }
        else if (sel.Length == 0)
        {
            Editor.SelectedText = open + placeholder + close;
            Editor.Select(start + open.Length, placeholder.Length);
        }
        else
        {
            Editor.SelectedText = open + sel + close;
            Editor.Select(start + open.Length, sel.Length);
        }
        Editor.Focus(FocusState.Programmatic);
    }

    private void InsertLink()
    {
        var sel = Editor.SelectedText;
        var label = sel.Length > 0 ? sel : L.T("link text");
        var start = Editor.SelectionStart;
        const string url = "https://";
        Editor.SelectedText = $"[{label}]({url})";
        Editor.Select(start + label.Length + 3, url.Length);
        Editor.Focus(FocusState.Programmatic);
    }

    /// Правит строки, затронутые выделением (в TextBox перевод строки — '\r').
    private void EditLines(Func<string[], string[]> change)
    {
        var text = Editor.Text;
        var s = Editor.SelectionStart;
        var e = s + Editor.SelectionLength;
        var ls = s == 0 ? 0 : text.LastIndexOf('\r', s - 1) + 1;
        var le = text.IndexOf('\r', e);
        if (le < 0) le = text.Length;
        var block = string.Join('\r', change(text[ls..le].Split('\r')));
        Editor.Select(ls, le - ls);
        Editor.SelectedText = block;
        Editor.Select(ls, block.Length);
        Editor.Focus(FocusState.Programmatic);
    }

    private void TogglePrefix(string prefix) => EditLines(lines =>
    {
        var all = lines.All(l => l.StartsWith(prefix, StringComparison.Ordinal));
        return lines.Select(l => all ? l[prefix.Length..] : l.StartsWith(prefix, StringComparison.Ordinal) ? l : prefix + l).ToArray();
    });

    private void SetHeading(int level) => EditLines(lines => lines.Select(l =>
    {
        var n = l.TakeWhile(c => c == '#').Count();
        var body = n > 0 && n < l.Length && l[n] == ' ' ? l[(n + 1)..] : l;
        return new string('#', level) + " " + body;
    }).ToArray());

    private void Bold_Click(object s, RoutedEventArgs e) => Wrap("**", "**", L.T("bold"));
    private void Italic_Click(object s, RoutedEventArgs e) => Wrap("*", "*", L.T("italic"));
    private void Strike_Click(object s, RoutedEventArgs e) => Wrap("~~", "~~", L.T("text"));
    private void Code_Click(object s, RoutedEventArgs e) => Wrap("`", "`", L.T("code"));
    private void H1_Click(object s, RoutedEventArgs e) => SetHeading(1);
    private void H2_Click(object s, RoutedEventArgs e) => SetHeading(2);
    private void H3_Click(object s, RoutedEventArgs e) => SetHeading(3);
    private void List_Click(object s, RoutedEventArgs e) => TogglePrefix("- ");
    private void Num_Click(object s, RoutedEventArgs e) => TogglePrefix("1. ");
    private void Quote_Click(object s, RoutedEventArgs e) => TogglePrefix("> ");
    private void Link_Click(object s, RoutedEventArgs e) => InsertLink();

    // ---------- просмотр ----------

    private void Preview_Click(object sender, RoutedEventArgs e)
    {
        var on = PreviewBtn.IsChecked == true;
        PreviewScroll.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        PreviewCol.Width = on ? new GridLength(1, GridUnitType.Star) : new GridLength(0);
        if (on) _ = RenderPreviewAsync();
    }

    private async Task RenderPreviewAsync()
    {
        if (PreviewBtn.IsChecked != true) return;
        var rev = ++_rev;
        var md = Editor.Text.Replace('\r', '\n');
        string json;
        try { json = await Task.Run(() => Core.ZmdBlocks(md, _entry)); }
        catch (Exception ex) when (ex is ZLockException or DllNotFoundException)
        {
            Show(InfoBarSeverity.Error, L.T("Error"), ex.Message);
            return;
        }
        if (rev != _rev) return; // пришёл более свежий текст
        try { BuildPreview(json); }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) { Crash.Log(ex); }
    }

    private static string? Str(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool Flag(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;

    private static int Num(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;

    private void BuildPreview(string json)
    {
        Preview.Blocks.Clear();
        using var doc = JsonDocument.Parse(json);
        foreach (var b in doc.RootElement.EnumerateArray())
        {
            var kind = Str(b, "kind") ?? "para";
            var level = Num(b, "level");
            var quote = Flag(b, "quote");
            var p = new Paragraph { Margin = new Thickness(Num(b, "indent") * 24 + (quote ? 16 : 0), 0, 0, 8) };
            switch (kind)
            {
                case "heading":
                    p.FontSize = level switch { 1 => 30, 2 => 24, 3 => 20, _ => 17 };
                    p.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
                    p.Margin = new Thickness(0, 10, 0, 6);
                    break;
                case "code":
                    p.FontFamily = new FontFamily("Consolas");
                    p.Margin = new Thickness(12, 0, 0, 10);
                    break;
                case "row" when Flag(b, "header"):
                    p.FontWeight = Microsoft.UI.Text.FontWeights.SemiBold;
                    break;
            }
            if (quote) p.FontStyle = Windows.UI.Text.FontStyle.Italic;
            if (kind == "rule")
                p.Inlines.Add(new Run { Text = new string('─', 40), Foreground = new SolidColorBrush(Microsoft.UI.Colors.Gray) });
            var marker = Str(b, "marker");
            if (!string.IsNullOrEmpty(marker)) p.Inlines.Add(new Run { Text = marker });
            if (b.TryGetProperty("runs", out var runs) && runs.ValueKind == JsonValueKind.Array)
                foreach (var r in runs.EnumerateArray()) AddRun(p, r);
            Preview.Blocks.Add(p);
        }
    }

    private void AddRun(Paragraph p, JsonElement r)
    {
        var text = Str(r, "text") ?? "";
        var image = Str(r, "image");
        if (image is not null)
        {
            var ui = MakeImage(image);
            if (ui is not null) p.Inlines.Add(new InlineUIContainer { Child = ui });
            else p.Inlines.Add(new Run { Text = "[" + (text.Length > 0 ? text : image) + "]" });
            return;
        }
        if (text == "\n") { p.Inlines.Add(new LineBreak()); return; }
        var run = new Run { Text = text };
        if (Flag(r, "bold")) run.FontWeight = Microsoft.UI.Text.FontWeights.Bold;
        if (Flag(r, "italic")) run.FontStyle = Windows.UI.Text.FontStyle.Italic;
        if (Flag(r, "strike")) run.TextDecorations = Windows.UI.Text.TextDecorations.Strikethrough;
        if (Flag(r, "code")) run.FontFamily = new FontFamily("Consolas");
        var link = Str(r, "link");
        if (link is not null && Uri.TryCreate(link, UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeMailto))
        {
            var h = new Hyperlink { NavigateUri = uri };
            h.Inlines.Add(run);
            p.Inlines.Add(h);
        }
        else p.Inlines.Add(run);
    }

    /// Картинка только из рабочей папки документа; внешние адреса не загружаются.
    private UIElement? MakeImage(string rel)
    {
        try
        {
            var root = Path.GetFullPath(_dir) + Path.DirectorySeparatorChar;
            var full = Path.GetFullPath(Path.Combine(_dir, rel.Replace('/', Path.DirectorySeparatorChar)));
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase) || !File.Exists(full)) return null;
            ImageSource source = full.EndsWith(".svg", StringComparison.OrdinalIgnoreCase)
                ? new SvgImageSource(new Uri(full))
                : new BitmapImage(new Uri(full));
            return new Image { Source = source, MaxWidth = 560, MaxHeight = 420, Stretch = Stretch.Uniform, HorizontalAlignment = HorizontalAlignment.Left };
        }
        catch (Exception ex) when (ex is ArgumentException or UriFormatException or IOException or NotSupportedException) { return null; }
    }

    // ---------- картинки ----------

    private static string SafeName(string name)
    {
        var sb = new StringBuilder();
        foreach (var c in name) sb.Append(char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_');
        var s = sb.ToString().TrimStart('.');
        return s.Length == 0 ? "image" : s;
    }

    private bool AddImage(string src)
    {
        try
        {
            var ext = Path.GetExtension(src).ToLowerInvariant();
            if (!ImageExt.Contains(ext)) return false;
            var fi = new FileInfo(src);
            if (fi.Length > MaxImage)
            {
                Show(InfoBarSeverity.Warning, L.T("Image is too large"), fi.Name);
                return false;
            }
            var imgDir = Path.Combine(_dir, "images");
            Directory.CreateDirectory(imgDir);
            var name = SafeName(fi.Name);
            var stem = Path.GetFileNameWithoutExtension(name);
            for (var n = 2; File.Exists(Path.Combine(imgDir, name)); n++) name = $"{stem}-{n}{ext}";
            File.Copy(src, Path.Combine(imgDir, name));
            Editor.SelectedText = $"![{Path.GetFileNameWithoutExtension(name)}](images/{Uri.EscapeDataString(name)})";
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Show(InfoBarSeverity.Error, L.T("Error"), ex.Message);
            return false;
        }
    }

    private async void Image_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var p = Init(new FileOpenPicker());
            foreach (var x in ImageExt) p.FileTypeFilter.Add(x);
            var f = await p.PickSingleFileAsync();
            if (f is not null && AddImage(f.Path)) { _timer.Stop(); _timer.Start(); }
        }
        catch (Exception ex) { Crash.Log(ex); }
    }

    private void Clean_Click(object sender, RoutedEventArgs e)
    {
        var imgDir = Path.Combine(_dir, "images");
        if (!Directory.Exists(imgDir)) return;
        var text = Editor.Text;
        var removed = 0;
        foreach (var f in Directory.GetFiles(imgDir))
        {
            var n = Path.GetFileName(f);
            if (text.Contains(n, StringComparison.Ordinal) || text.Contains(Uri.EscapeDataString(n), StringComparison.Ordinal)) continue;
            try { File.Delete(f); removed++; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        if (removed > 0) { _dirty = true; UpdateTitle(); _ = RenderPreviewAsync(); }
        Show(InfoBarSeverity.Success, L.T("Done"), L.T("Removed images: {0}", removed));
    }

    private void Root_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems)) e.AcceptedOperation = DataPackageOperation.Copy;
    }

    private async void Root_Drop(object sender, DragEventArgs e)
    {
        try
        {
            if (!e.DataView.Contains(StandardDataFormats.StorageItems)) return;
            foreach (var item in await e.DataView.GetStorageItemsAsync())
            {
                var path = item.Path;
                if (string.IsNullOrEmpty(path)) continue;
                var ext = Path.GetExtension(path).ToLowerInvariant();
                if (ext is ".zmd" or ".mdz") OpenDocument(path);
                else if (AddImage(path)) { _timer.Stop(); _timer.Start(); }
            }
        }
        catch (Exception ex) { Crash.Log(ex); }
    }

    // ---------- пикеры ----------

    private T Init<T>(T picker) where T : class
    {
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        return picker;
    }

    private async Task<string?> PickSavePathAsync()
    {
        var p = Init(new FileSavePicker());
        p.FileTypeChoices.Add(L.T("ZLock Markdown document"), new List<string> { ".zmd" });
        var t = _path is not null ? Path.GetFileNameWithoutExtension(_path) : TitleFromMarkdown(Editor.Text) ?? L.T("Untitled");
        p.SuggestedFileName = SafeName(t);
        var file = await p.PickSaveFileAsync();
        if (file is null) return null;
        try
        {
            // FileSavePicker оставляет пустой файл-заглушку; перезапись пользователь уже подтвердил в диалоге
            var fi = new FileInfo(file.Path);
            if (fi.Exists && fi.Length == 0) fi.Delete();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return file.Path;
    }

    // ---------- кнопки файла ----------

    private void New_Click(object sender, RoutedEventArgs e) => NewDocument();

    private async void Open_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var p = Init(new FileOpenPicker());
            p.FileTypeFilter.Add(".zmd");
            p.FileTypeFilter.Add(".mdz");
            var f = await p.PickSingleFileAsync();
            if (f is not null) OpenDocument(f.Path);
        }
        catch (Exception ex) { Crash.Log(ex); }
    }

    private async void Save_Click(object sender, RoutedEventArgs e) => await SaveAsync(false);
    private async void SaveAs_Click(object sender, RoutedEventArgs e) => await SaveAsync(true);

    private async Task<bool> SaveAsync(bool saveAs)
    {
        try
        {
            var target = _path;
            if (saveAs || target is null)
            {
                target = await PickSavePathAsync();
                if (target is null) return false;
            }
            var protectedNow = _hw || !string.IsNullOrEmpty(_password) || !string.IsNullOrEmpty(_phrase);
            if (!protectedNow && _wasProtected)
            {
                var dlg = new ContentDialog
                {
                    XamlRoot = Root.XamlRoot,
                    Title = L.T("Save without protection?"),
                    Content = L.T("The document was protected, but no password, phrase or computer binding is set now. It will be saved as a plain .zmd."),
                    PrimaryButtonText = L.T("Save unprotected"),
                    CloseButtonText = L.T("Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                };
                if (await dlg.ShowAsync() != ContentDialogResult.Primary) return false;
            }

            var text = Editor.Text.Replace("\r\n", "\n").Replace('\r', '\n');
            File.WriteAllText(EntryPath, text, new UTF8Encoding(false));
            var title = _titleSynced ? TitleFromMarkdown(text) ?? _title : _title;
            var flags = Core.FlagForce;
            if (_hw) flags |= Core.FlagHw;
            if (!string.IsNullOrEmpty(_phrase)) flags |= Core.FlagPhrase;
            if (!string.IsNullOrEmpty(_password)) flags |= Core.FlagPassword;

            SetBusy(true);
            try
            {
                var phrase = _phrase; var password = _password; var dir = _dir; var t = target;
                var saved = await Task.Run(() => Core.ZmdSave(dir, t, flags, phrase, password, title));
                _path = saved;
                _title = title;
                _dirty = false;
                _wasProtected = protectedNow;
                UpdateTitle();
                Show(InfoBarSeverity.Success, L.T("Saved"), saved);
                return true;
            }
            finally { SetBusy(false); }
        }
        catch (Exception ex) when (ex is ZLockException or DllNotFoundException or IOException or UnauthorizedAccessException)
        {
            Show(InfoBarSeverity.Error, L.T("Could not save"), ex.Message);
            return false;
        }
    }

    // ---------- диалоги ----------

    private async void Protect_Click(object sender, RoutedEventArgs e)
    {
        var pw = new PasswordBox { Header = L.T("Password"), Password = _password ?? "" };
        var ph = new PasswordBox { Header = L.T("Secret phrase"), Password = _phrase ?? "" };
        var hw = new ToggleSwitch { Header = L.T("Bind to this computer"), IsOn = _hw };
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.7,
            Text = L.T("Leave everything empty to save a plain .zmd that any MDZip reader can open."),
        });
        panel.Children.Add(pw);
        panel.Children.Add(ph);
        panel.Children.Add(hw);
        panel.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Opacity = 0.7,
            Text = L.T("Binding to this computer is weak on its own: add a password."),
        });
        var dlg = new ContentDialog
        {
            XamlRoot = Root.XamlRoot,
            Title = L.T("Document protection"),
            Content = panel,
            PrimaryButtonText = L.T("Apply"),
            CloseButtonText = L.T("Cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };
        if (await dlg.ShowAsync() != ContentDialogResult.Primary) return;
        _password = pw.Password.Length > 0 ? pw.Password : null;
        _phrase = ph.Password.Length > 0 ? ph.Password : null;
        _hw = hw.IsOn;
        if (!_dirty) { _dirty = true; UpdateTitle(); }
    }

    private async void Title_Click(object sender, RoutedEventArgs e)
    {
        var box = new TextBox { Header = L.T("Title"), Text = _title, MinWidth = 380 };
        var dlg = new ContentDialog
        {
            XamlRoot = Root.XamlRoot,
            Title = L.T("Document title"),
            Content = box,
            PrimaryButtonText = L.T("Apply"),
            CloseButtonText = L.T("Cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };
        if (await dlg.ShowAsync() != ContentDialogResult.Primary) return;
        _title = box.Text.Trim();
        _titleSynced = false;
        if (!_dirty) { _dirty = true; UpdateTitle(); }
    }

    private async Task<(string?, string?, string?, string?)?> AskCredentialsAsync(ArchiveInfo? info, string? retry)
    {
        var all = info is null;
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Text = retry ?? L.T("Enter what protects this document."),
        });
        var ph = new PasswordBox { Header = L.T("Secret phrase") };
        var pw = new PasswordBox { Header = L.T("Password") };
        var kpw = new PasswordBox { Header = L.T("Key password") };
        var keyBox = new TextBox { Header = L.T("Secret key (.key)"), IsReadOnly = true };
        var browse = new Button { Content = L.T("Browse…") };
        browse.Click += async (_, _) =>
        {
            var p = Init(new FileOpenPicker());
            p.FileTypeFilter.Add(".key");
            var f = await p.PickSingleFileAsync();
            if (f is not null) keyBox.Text = f.Path;
        };
        if (all || info!.NeedsPhrase) panel.Children.Add(ph);
        if (all || info!.NeedsPassword) panel.Children.Add(pw);
        if (all || info!.NeedsKey)
        {
            panel.Children.Add(keyBox);
            panel.Children.Add(browse);
            panel.Children.Add(kpw);
        }
        var dlg = new ContentDialog
        {
            XamlRoot = Root.XamlRoot,
            Title = L.T("Protected document"),
            Content = panel,
            PrimaryButtonText = L.T("Open"),
            CloseButtonText = L.T("Cancel"),
            DefaultButton = ContentDialogButton.Primary,
        };
        if (await dlg.ShowAsync() != ContentDialogResult.Primary) return null;
        static string? N(string s) => s.Length > 0 ? s : null;
        return (N(ph.Password), N(pw.Password), N(keyBox.Text), N(kpw.Password));
    }

    private async void AppWindow_Closing(Microsoft.UI.Windowing.AppWindow sender, Microsoft.UI.Windowing.AppWindowClosingEventArgs args)
    {
        if (_closing || !_dirty) return;
        args.Cancel = true;
        try
        {
            var dlg = new ContentDialog
            {
                XamlRoot = Root.XamlRoot,
                Title = L.T("Save changes?"),
                Content = L.T("The document has unsaved changes. They will be lost if you close it."),
                PrimaryButtonText = L.T("Save"),
                SecondaryButtonText = L.T("Discard"),
                CloseButtonText = L.T("Cancel"),
                DefaultButton = ContentDialogButton.Primary,
            };
            var r = await dlg.ShowAsync();
            if (r == ContentDialogResult.Primary) { if (await SaveAsync(false)) { _closing = true; Close(); } }
            else if (r == ContentDialogResult.Secondary) { _closing = true; Close(); }
        }
        catch (Exception ex) { Crash.Log(ex); }
    }
}
