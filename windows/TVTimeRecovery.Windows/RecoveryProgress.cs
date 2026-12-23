namespace TVTimeRecovery.Windows;

internal enum RecoveryStep
{
    Checking,
    Copying,
    Reading,
    Building,
    Verifying,
}

internal sealed record RecoveryProgress(RecoveryStep Step, long? Current = null, long? Total = null)
{
    // The helper names its stages in the shared engine's words. Anything new counts as checking.
    internal static RecoveryStep StepFor(string? stage) => stage switch
    {
        "extraction" => RecoveryStep.Copying,
        "analysis" => RecoveryStep.Reading,
        "report" => RecoveryStep.Building,
        "complete" => RecoveryStep.Verifying,
        _ => RecoveryStep.Checking,
    };
}

// Counts from the sealed completion record. They are shown on screen only.
internal sealed record RecoverySummary(
    long Shows,
    long Episodes,
    long FilmsWatched,
    long FilmsSaved,
    long FavoriteShows,
    long FavoriteFilms,
    long WatchDates,
    long WatchDatesWithTitles,
    long FilesCopied,
    long SizeDifferences,
    string ParserStatus = "recognized")
{
    internal bool HasRecords =>
        Shows + Episodes + FilmsWatched + FilmsSaved + FavoriteShows + FavoriteFilms + WatchDates > 0;
}
