using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

public sealed partial class StartView : UserControl
{
    internal event Action? FindRequested;
    internal event Action<HelpTopic>? HelpRequested;
    internal event Action<string>? OtherSourceRequested;
    internal event Action? EarlierRequested;
    internal event Action? DriveCheckRequested;

    public StartView()
    {
        InitializeComponent();
    }

    internal void ShowDriveProblem(string? problem) => DriveNoticeText.Show(DriveNotice, problem);

    internal void ShowNoEarlierRecoveries() => EarlierNote.Visibility = Visibility.Visible;

    internal void FocusFirst() => FindButton.Focus(FocusState.Programmatic);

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
