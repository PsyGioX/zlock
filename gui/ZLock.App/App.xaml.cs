// zlock GUI — GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
using Microsoft.UI.Xaml;

namespace ZLock.App;

public partial class App : Application
{
    private Window? _window;

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) => { Crash.Log(e.Exception); e.Handled = true; };
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Crash.Log(e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) => { Crash.Log(e.Exception); e.SetObserved(); };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            // «Открыть с помощью» → .zmd: сразу редактор, без главного окна
            var doc = Environment.GetCommandLineArgs().Skip(1).FirstOrDefault(a =>
                a.EndsWith(".zmd", StringComparison.OrdinalIgnoreCase) || a.EndsWith(".mdz", StringComparison.OrdinalIgnoreCase));
            if (doc is not null && File.Exists(doc))
            {
                EditorWindow.OpenDocument(Path.GetFullPath(doc));
                return;
            }
            _window = new MainWindow();
            _window.Activate();
        }
        catch (Exception ex)
        {
            Crash.Log(ex);
            throw;
        }
    }
}

/// Пишет сбой в %LOCALAPPDATA%\ZLockVault\crash.log, чтобы причину можно было узнать, даже если окно не открылось.
internal static class Crash
{
    public static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ZLockVault", "crash.log");

    public static void Log(Exception? ex)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.AppendAllText(FilePath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {ex}\n\n");
        }
        catch (Exception) { /* логирование не должно ронять программу */ }
    }
}
