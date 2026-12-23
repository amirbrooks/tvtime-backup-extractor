using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

public sealed partial class StartView : UserControl, IScreen
{
    internal event Action? FindRequested;
    internal event Action<HelpTopic>? HelpRequested;
    internal event Action<string>? OtherSourceRequested;
    internal event Action? EarlierRequested;
    internal event Action? DriveCheckRequested;

    public string Announcement => string.Empty;

    public StartView()
    {
        InitializeComponent();
    }

    internal void ShowDriveState(DriveProtectionState state) =>
        DriveNoticeText.Show(DriveNotice, state, onStartScreen: true);

    internal void ShowEarlierNote(string? note)
    {
        EarlierNote.Text = note ?? string.Empty;
        EarlierNote.Visibility = note is null ? Visibility.Collapsed : Visibility.Visible;
        if (note is not null) ScreenReader.Say(EarlierNote, note);
    }

    public void FocusFirst() => FindButton.Focus(FocusState.Programmatic);

    private void Find_Click(object sender, RoutedEventArgs e) => FindRequested?.Invoke();

    private void NoBackup_Click(object sender, RoutedEventArgs e) =>
        HelpRequested?.Invoke(HelpTopic.NoBackup);

    private void DeletedApp_Click(object sender, RoutedEventArgs e) =>
        HelpRequested?.Invoke(HelpTopic.DeletedApp);

    private void OtherSource_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string kind }) OtherSourceRequested?.Invoke(kind);
    }

    private void Earlier_Click(object sender, RoutedEventArgs e) => EarlierRequested?.Invoke();

    private void CheckDrive_Click(object sender, RoutedEventArgs e) => DriveCheckRequested?.Invoke();
}
