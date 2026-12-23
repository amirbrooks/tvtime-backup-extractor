using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

public sealed partial class SourceView : UserControl, IScreen
{
    private DriveProtectionState _drive = DriveProtectionState.Unknown;
    private string? _path;

    internal event Action? ChooseRequested;
    internal event Action<string, string, bool>? RecoverRequested;
    internal event Action? BackRequested;

    public string Announcement => HeadingText.Text;

    public SourceView()
    {
        InitializeComponent();
    }

    internal void Show(string kind)
    {
        Clear();
        SetSource(null);
        SensitiveConfirmation.IsChecked = false;
        UnprotectedDriveConfirmation.IsChecked = false;
        (HeadingText.Text, GuidanceText.Text, ChooseSourceButton.Content) = kind switch
        {
            "android_legacy_backup" => (
                "Use an Android backup file",
                "This works for older Android backup files that hold TV Time's database. Most newer Android versions leave it out.",
                "Choose the backup file"),
            "android_preserved_snapshot" => (
                "Use a saved Android database",
                "Choose the folder that holds DioCache.db. The app stops if it doesn't recognize what's inside.",
                "Choose the folder"),
            _ => (
                "Use a TV Time export",
                "Choose the ZIP that TV Time sent you, or the file tracking-prod-records.csv or tracking-prod-records-v2.csv.",
                "Choose the export"),
        };
        SourcePassword.Visibility = kind == "tvtime_official_export"
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    internal void SetSource(string? path)
    {
        Clear();
        SensitiveConfirmation.IsChecked = false;
        UnprotectedDriveConfirmation.IsChecked = false;
        _path = path;
        SelectionStatus.Text = path is null ? "Nothing chosen yet" : "Chosen";
        if (path is not null) ScreenReader.Say(SelectionStatus, SelectionStatus.Text);
        UpdateRecoverButton();
    }

    internal void ResetUnprotectedDriveConsent()
    {
        UnprotectedDriveConfirmation.IsChecked = false;
        UpdateRecoverButton();
    }

    // The tick stands for the drive as it is now, so it goes once the drive is protected.
    internal void ShowDriveState(DriveProtectionState state)
    {
        _drive = state;
        DriveNoticeText.Show(DriveNotice, state, onStartScreen: false);
        var isProtected = state == DriveProtectionState.On;
        if (isProtected) UnprotectedDriveConfirmation.IsChecked = false;
        UnprotectedDriveConfirmation.Visibility =
            isProtected ? Visibility.Collapsed : Visibility.Visible;
        UpdateRecoverButton();
    }

    // The password leaves the screen as soon as it is used or the screen changes.
    internal void Clear() => SourcePassword.Password = string.Empty;

    public void FocusFirst() => ChooseSourceButton.Focus(FocusState.Programmatic);

    private void Input_Changed(object sender, RoutedEventArgs e) => UpdateRecoverButton();

    private bool AcceptedUnprotectedDrive => UnprotectedDriveConfirmation.IsChecked == true;

    private void UpdateRecoverButton() =>
        RecoverButton.IsEnabled = DriveProtection.AllowsRecovery(_drive, AcceptedUnprotectedDrive) &&
            _path is not null && SensitiveConfirmation.IsChecked == true;

    private void Choose_Click(object sender, RoutedEventArgs e) => ChooseRequested?.Invoke();

    private void Recover_Click(object sender, RoutedEventArgs e)
    {
        if (_path is { } path)
            RecoverRequested?.Invoke(path, SourcePassword.Password, AcceptedUnprotectedDrive);
    }

    private void Back_Click(object sender, RoutedEventArgs e) => BackRequested?.Invoke();
}
