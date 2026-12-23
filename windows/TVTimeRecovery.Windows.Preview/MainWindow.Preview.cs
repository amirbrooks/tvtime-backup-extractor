namespace TVTimeRecovery.Windows;

public sealed partial class MainWindow
{
    private static readonly RecoverySummary InventedSummary = new(
        Shows: 214,
        Episodes: 9_482,
        FilmsWatched: 131,
        FilmsSaved: 27,
        FavoriteShows: 18,
        FavoriteFilms: 0,
        WatchDates: 8_905,
        WatchDatesWithTitles: 8_871,
        FilesCopied: 46,
        SizeDifferences: 2);

    private static readonly BackupCandidate[] InventedBackups =
    {
        Invented("Synthetic iPhone", 2026, TVTimePresence.Listed),
        Invented("Synthetic iPad", 2025, TVTimePresence.Unknown),
        Invented("Old Synthetic iPhone", 2023, TVTimePresence.NotListed),
    };

    private static BackupCandidate Invented(string name, int year, TVTimePresence presence) => new(
        name,
        name,
        new DateTimeOffset(year, 6, 1, 9, 30, 0, TimeSpan.Zero),
        presence,
        BackupReadiness.Ready);

    internal void PreviewWhenLoaded(string screen) => PageScroller.Loaded += (_, _) => Preview(screen);

    private void Preview(string screen)
    {
        // Encryption is always unknown to this copy, so it stops asking.
        Activated -= Window_Activated;
        _backups = InventedBackups;
        _selectedBackup = InventedBackups[0];
        switch (screen)
        {
            case "found":
                ShowBackup(InventedBackups[0]);
                Found.ShowDriveState(DriveProtectionState.On);
                break;
            case "progress":
                Progress.Begin(fromBackup: true);
                Progress.Update(new RecoveryProgress(RecoveryStep.Copying, 18, 46));
                ShowScreen(Progress);
                break;
            case "progress-export":
                Progress.Begin(fromBackup: false);
                Progress.Update(new RecoveryProgress(RecoveryStep.Copying));
                ShowScreen(Progress);
                break;
            case "stop":
                Progress.Begin(fromBackup: true);
                Progress.Update(new RecoveryProgress(RecoveryStep.Reading));
                ShowScreen(Progress);
                AskToStop();
                break;
            case "result":
                Result.Show(InventedSummary, hasPdf: true, fromBackup: true);
                ShowScreen(Result);
                break;
            case "result-empty":
                Result.Show(
                    new RecoverySummary(0, 0, 0, 0, 0, 0, 0, 0, 3, 0),
                    hasPdf: false,
                    fromBackup: true);
                ShowScreen(Result);
                break;
            case "failure-password":
                ShowFailure(RecoveryFailureText.For(
                    RecoveryCoordinator.SafeFailure("backup_password_rejected")));
                break;
            case "failure-version":
                ShowFailure(RecoveryFailureText.For(
                    RecoveryCoordinator.SafeFailure("unsupported_schema")));
                break;
            case "failure-space":
                ShowFailure(RecoveryFailureText.For(
                    RecoveryCoordinator.SafeFailure("insufficient_space")));
                break;
            default:
                throw new ArgumentException("Unknown preview screen.");
        }
    }
}
