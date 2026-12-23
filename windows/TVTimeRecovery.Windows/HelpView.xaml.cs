using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

internal enum HelpTopic
{
    NoBackup,
    DeletedApp,
    ForgottenPassword,
}

public sealed partial class HelpView : UserControl, IScreen
{
    internal event Action? BackRequested;
    internal event Action? LookAgainRequested;
    internal event Action? LookInFolderRequested;
    internal event Action? WhereToLookRequested;

    public string Announcement => (NoBackupHelp.Visibility, DeletedAppHelp.Visibility) switch
    {
        (Visibility.Visible, _) => $"{NoBackupHeading.Text}. {SearchedNote.Text}",
        (_, Visibility.Visible) => DeletedAppHeading.Text,
        _ => PasswordHeading.Text,
    };

    public HelpView()
    {
        InitializeComponent();
    }

    internal void Show(HelpTopic topic, string? searched = null)
    {
        NoBackupHelp.Visibility = Shown(topic == HelpTopic.NoBackup);
        DeletedAppHelp.Visibility = Shown(topic == HelpTopic.DeletedApp);
        PasswordHelp.Visibility = Shown(topic == HelpTopic.ForgottenPassword);
        SearchedNote.Text = searched ?? string.Empty;
        SearchedNote.Visibility = Shown(searched is not null);
        // From the password screen, the way on is back to that screen.
        LookInFolderButton.Visibility = Shown(topic != HelpTopic.ForgottenPassword);
        LookAgainButton.Visibility = Shown(topic != HelpTopic.ForgottenPassword);
    }

    public void FocusFirst() => HelpBackButton.Focus(FocusState.Programmatic);

    private static Visibility Shown(bool value) =>
        value ? Visibility.Visible : Visibility.Collapsed;

    private void Back_Click(object sender, RoutedEventArgs e) => BackRequested?.Invoke();

    private void LookAgain_Click(object sender, RoutedEventArgs e) => LookAgainRequested?.Invoke();

    private void LookInFolder_Click(object sender, RoutedEventArgs e) =>
        LookInFolderRequested?.Invoke();

    private void WhereToLook_Click(object sender, RoutedEventArgs e) =>
        WhereToLookRequested?.Invoke();
}
