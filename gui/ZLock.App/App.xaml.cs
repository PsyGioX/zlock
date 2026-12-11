// zlock GUI — GitHub.com/PsyGioX
// SPDX-License-Identifier: MIT
using Microsoft.UI.Xaml;

namespace ZLock.App;

public partial class App : Application
{
    private Window? _window;

    public App() => InitializeComponent();

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _window = new MainWindow();
        _window.Activate();
    }
}
