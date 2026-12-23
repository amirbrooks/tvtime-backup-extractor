using Microsoft.UI.Xaml;

namespace TVTimeRecovery.Windows;

// Stands in for the app's own entry point when script/picture_windows_screens.ps1 builds a throwaway
// copy. It opens one screen with invented values, so no picture ever needs a real recovery.
public partial class App : Application
{
    private MainWindow? _window;

    public App()
    {
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _window = new MainWindow();
        _window.PreviewWhenLoaded(Environment.GetCommandLineArgs().LastOrDefault() ?? string.Empty);
        _window.Activate();
    }
}
