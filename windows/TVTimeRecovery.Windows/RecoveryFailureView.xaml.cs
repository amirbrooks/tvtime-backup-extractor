using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

public sealed partial class RecoveryFailureView : UserControl, IScreen
{
    internal event Action? TryAgainRequested;
    internal event Action? StartAgainRequested;
    internal event Action<BackupCandidate>? BackupChosen;

    public string Announcement => $"{HeadingText.Text}. {MessageText.Text} {ReferenceText.Text}";

    public RecoveryFailureView()
    {
        InitializeComponent();
    }

    internal void Show(RecoveryFailureText failure, IReadOnlyCollection<BackupCandidate> others)
    {
        HeadingText.Text = failure.Title;
        MessageText.Text = failure.Message;
        ReferenceText.Text = $"Reference: {failure.ReferenceCode}";
        // Opens in the person's browser. The app itself makes no connection.
        FollowProblemLink.Visibility = failure.ReferenceCode == "unsupported_schema"
            ? Visibility.Visible
            : Visibility.Collapsed;
        BackupRows.Fill(OtherBackups, others, backup => BackupChosen?.Invoke(backup));
        OtherBackupsPanel.Visibility = others.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    public void FocusFirst() => TryAgainButton.Focus(FocusState.Programmatic);

    private void TryAgain_Click(object sender, RoutedEventArgs e) => TryAgainRequested?.Invoke();

    private void StartAgain_Click(object sender, RoutedEventArgs e) => StartAgainRequested?.Invoke();
}
