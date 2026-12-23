using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

public sealed partial class RecoveryResultView : UserControl, IScreen
{
    internal event Action? HtmlRequested;
    internal event Action? PdfRequested;
    internal event Action? MarkdownRequested;
    internal event Action? TrackerRequested;
    internal event Action? RevealRequested;
    internal event Action? StartAgainRequested;

    public string Announcement => EmptyNote.Visibility == Visibility.Visible
        ? $"{HeadingText.Text}. {EmptyNote.Text}"
        : HeadingText.Text;

    public RecoveryResultView()
    {
        InitializeComponent();
    }

    internal void Show(RecoverySummary summary, bool hasPdf, bool fromBackup)
    {
        OpenProblem.IsOpen = false;
        HeadingText.Text = summary.HasRecords
            ? "Your TV Time history is back"
            : "We couldn't find any TV Time shows";
        EmptyNote.Text = "TV Time's files were copied, but they held no shows, films, or watch dates." +
            (fromBackup ? " An older backup may have more." : string.Empty);
        EmptyNote.Visibility = Shown(!summary.HasRecords);
        KeepOriginalNote.Text = summary.HasRecords
            ? (fromBackup
                ? "Keep your backup until you've checked that your shows look right."
                : "Keep your original files until you've checked that your shows look right.")
            : (fromBackup
                ? "Keep your backup in case a newer version can read more from it."
                : "Keep your original files until you've checked the reports.");
        SizeDifferences.IsOpen = summary.SizeDifferences > 0;
        (AccountNotice.Title, AccountNotice.Message, AccountNotice.IsOpen) =
            summary.ParserStatus switch
            {
                "account_pages_unconfirmed" => (
                    "Check that this history is yours",
                    "TV Time's main database held no history, so these counts come from saved pages for one account. Open the report to make sure the titles are yours before importing them into another tracker.",
                    true),
                "account_pages_skipped" => (
                    "Some saved pages were left out",
                    "The backup held personal pages that couldn't be matched to your account, so none of them were used. Some of your own history may be missing.",
                    true),
                _ => (string.Empty, string.Empty, false),
            };
        MainActions.Visibility = Shown(summary.HasRecords);
        OpenPdfButton.Visibility = Shown(hasPdf);
        PdfOmitted.Visibility = Shown(!hasPdf);

        Counts.Children.Clear();
        AddCount(summary.Shows, "show records");
        AddCount(summary.Episodes, "episodes found");
        AddCount(summary.FilmsWatched, "films watched");
        AddCount(summary.FilmsSaved, "films saved");
        AddCount(summary.FavoriteShows, "favorite shows");
        AddCount(summary.FavoriteFilms, "favorite films");
        AddCount(summary.WatchDates, "watch dates");
        Counts.Visibility = Shown(Counts.Children.Count > 0);

        CountDetails.Children.Clear();
        AddDetail("Show records", summary.Shows);
        AddDetail("Episodes found", summary.Episodes);
        AddDetail("Films watched", summary.FilmsWatched);
        AddDetail("Films saved", summary.FilmsSaved);
        AddDetail("Favorite shows", summary.FavoriteShows);
        AddDetail("Favorite films", summary.FavoriteFilms);
        AddDetail("Watch dates", summary.WatchDates);
        AddDetail("Watch dates matched to a title", summary.WatchDatesWithTitles);
        AddDetail("TV Time files copied", summary.FilesCopied);
        AddDetail("Files with a different size than expected", summary.SizeDifferences);
        CountDetails.Children.Add(new TextBlock
        {
            Text = "The app checked every file it made against its size and fingerprint before it showed this screen.",
            TextWrapping = TextWrapping.Wrap,
        });
    }

    internal void ShowOpenProblem() => OpenProblem.IsOpen = true;

    public void FocusFirst()
    {
        if (MainActions.Visibility == Visibility.Visible)
            OpenHtmlButton.Focus(FocusState.Programmatic);
        else StartAgainButton.Focus(FocusState.Programmatic);
    }

    private static Visibility Shown(bool value) =>
        value ? Visibility.Visible : Visibility.Collapsed;

    // A zero is left out here. Every count, zero or not, is in the details below.
    private void AddCount(long value, string label)
    {
        if (value == 0) return;
        var number = new TextBlock
        {
            Text = value.ToString("N0"),
            FontSize = 30,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
        };
        var caption = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap };
        var card = new StackPanel { Padding = new Thickness(0, 0, 12, 12) };
        card.Children.Add(number);
        card.Children.Add(caption);
        AutomationProperties.SetName(card, $"{number.Text} {label}");
        Counts.Children.Add(card);
    }

    private void AddDetail(string label, long value) =>
        CountDetails.Children.Add(new TextBlock
        {
            Text = $"{label}: {value:N0}",
            TextWrapping = TextWrapping.Wrap,
        });

    private void OpenHtml_Click(object sender, RoutedEventArgs e) => HtmlRequested?.Invoke();

    private void OpenPdf_Click(object sender, RoutedEventArgs e) => PdfRequested?.Invoke();

    private void OpenMarkdown_Click(object sender, RoutedEventArgs e) => MarkdownRequested?.Invoke();

    private void Tracker_Click(object sender, RoutedEventArgs e) => TrackerRequested?.Invoke();

    private void Reveal_Click(object sender, RoutedEventArgs e) => RevealRequested?.Invoke();

    private void StartAgain_Click(object sender, RoutedEventArgs e) => StartAgainRequested?.Invoke();
}
