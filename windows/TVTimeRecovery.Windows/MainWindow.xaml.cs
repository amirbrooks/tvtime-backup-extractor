using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.System;
using WinRT.Interop;

namespace TVTimeRecovery.Windows;

// Moves between the screens and runs the recovery. Each screen only shows what it's given.
public sealed partial class MainWindow : Window
{
    private const string EncryptedBackup = "ios_encrypted_backup";

    private readonly Control[] _screens;
    private IReadOnlyList<BackupCandidate> _backups = Array.Empty<BackupCandidate>();
    private BackupCandidate? _selectedBackup;
    private string _sourceKind = EncryptedBackup;
    private CancellationTokenSource? _cancellation;
    private Task? _activeRecovery;
    private ValidatedRecoveryOutput? _completedOutput;
    private ContentDialog? _stopQuestion;
    private bool _closePending;
    private bool _allowClose;

    public MainWindow()
    {
        InitializeComponent();
        _screens = new Control[] { Start, Help, Found, Source, Progress, Result, Failure };
        ConnectScreens();
        AppWindow.Closing += Window_Closing;
        // People leave to turn encryption on, so look again whenever they come back.
        Activated += Window_Activated;
        ShowDriveState();
    }

    private void Window_Activated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState != WindowActivationState.Deactivated) ShowDriveState();
    }

    private void ConnectScreens()
    {
        Start.FindRequested += FindBackups;
        Start.HelpRequested += topic => ShowHelp(topic);
        Start.OtherSourceRequested += ShowSource;
        Start.EarlierRequested += OpenEarlierRecoveries;
        Start.DriveCheckRequested += () => ShowDriveState();

        Help.BackRequested += LeaveHelp;
        Help.LookAgainRequested += FindBackups;
        Help.LookInFolderRequested += LookInFolder;
        Help.WhereToLookRequested += () => ShowHelp(HelpTopic.DeletedApp);

        Found.RecoverRequested += RecoverBackup;
        Found.BackupChosen += ShowBackup;
        Found.LookInFolderRequested += LookInFolder;
        Found.ForgottenRequested += () => ShowHelp(HelpTopic.ForgottenPassword);
        Found.MakeBackupRequested += () => ShowHelp(HelpTopic.NoBackup);
        Found.BackRequested += ShowStart;

        Source.ChooseRequested += ChooseSource;
        Source.RecoverRequested += (path, password, acceptedUnprotectedDrive) =>
            StartRecovery(_sourceKind, path, password, acceptedUnprotectedDrive);
        Source.BackRequested += ShowStart;

        Progress.CancelRequested += AskToStop;

        Result.HtmlRequested += () => OpenReport(output => output.HtmlReport);
        Result.PdfRequested += () => OpenReport(output => output.PdfReport);
        Result.MarkdownRequested += () => OpenReport(output => output.MarkdownReport);
        Result.TrackerRequested += () => RevealOutput(output => output.TrackerImport);
        Result.RevealRequested += () => RevealOutput(_ => null);
        Result.StartAgainRequested += ShowStart;

        Failure.TryAgainRequested += TryAgain;
        Failure.StartAgainRequested += ShowStart;
        Failure.BackupChosen += ShowBackup;
    }

    // Say this before anyone picks a backup or types a password, not after.
    private DriveProtectionState ShowDriveState()
    {
        var protection = PrivateRecoveryStore.ReadDriveProtection();
        Start.ShowDriveState(protection);
        Found.ShowDriveState(protection);
        Source.ShowDriveState(protection);
        return protection;
    }

    private void ShowScreen<TScreen>(TScreen screen)
        where TScreen : Control, IScreen
    {
        // A password never waits on a screen that nobody is looking at.
        Found.Clear();
        Source.Clear();
        foreach (var other in _screens)
            other.Visibility = ReferenceEquals(other, screen)
                ? Visibility.Visible
                : Visibility.Collapsed;
        PageScroller.ChangeView(null, 0, null, disableAnimation: true);
        // A control can take focus only once its screen has been laid out.
        DispatcherQueue.TryEnqueue(() =>
        {
            screen.FocusFirst();
            ScreenReader.Say(screen, screen.Announcement);
        });
    }

    private void ShowStart()
    {
        ClearCompletedOutput();
        _selectedBackup = null;
        ShowDriveState();
        Start.ShowEarlierNote(null);
        ShowScreen(Start);
    }

    private void ShowHelp(HelpTopic topic, string? searched = null)
    {
        Help.Show(topic, searched);
        ShowScreen(Help);
    }

    // The password help is only reached from a backup, so it goes back to that backup.
    private void LeaveHelp()
    {
        if (_selectedBackup is { } backup) ShowBackup(backup);
        else ShowStart();
    }

    private async void FindBackups()
    {
        var folders = BackupCatalog.UsualFolders();
        var problem = await SearchAsync(folders, replace: true);
        if (_activeRecovery is not null) return;
        if (_backups.Count > 0)
        {
            ShowBackup(_backups[0]);
            return;
        }
        ShowHelp(HelpTopic.NoBackup, problem switch
        {
            FolderProblem.Link =>
                "The folder Apple's Windows apps use holds a link to another place, and the app doesn't follow links. Choose Look in a folder, then pick the real folder.",
            FolderProblem.Unreadable =>
                "Windows didn't let the app open the folder where Apple's Windows apps keep backups. Choose Look in a folder, then pick your backup.",
            _ =>
                "The app looked in the two folders where Apple's Windows apps keep backups. If yours is somewhere else, choose Look in a folder.",
        });
    }

    private async void LookInFolder()
    {
        StorageFolder? folder;
        try
        {
            var picker = new FolderPicker();
            picker.FileTypeFilter.Add("*");
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
            folder = await picker.PickSingleFolderAsync();
        }
        catch
        {
            return;
        }
        if (folder is null || string.IsNullOrWhiteSpace(folder.Path)) return;
        var known = _backups;
        // People often pick a folder one or two levels above the backups.
        var problem = await SearchAsync(new[]
        {
            folder.Path,
            Path.Combine(folder.Path, "Backup"),
            Path.Combine(folder.Path, "MobileSync", "Backup"),
        });
        if (_activeRecovery is not null) return;
        if (!ReferenceEquals(_backups, known))
        {
            ShowBackup(_backups[0]);
            return;
        }
        var note = problem switch
        {
            FolderProblem.Link =>
                "That folder is a link or holds one, and the app doesn't follow links. Pick the real folder it points to.",
            FolderProblem.Unreadable =>
                "Windows didn't let the app open that folder.",
            _ =>
                "That folder doesn't hold an iPhone or iPad backup. A backup is a folder with a file named Manifest.db inside.",
        };
        if (_selectedBackup is not null && Found.Visibility == Visibility.Visible)
            Found.ShowFolderNote(note);
        else ShowHelp(HelpTopic.NoBackup, note);
    }

    // Puts what it finds ahead of the backups already known. The screen waits, so nobody can start
    // a recovery that the end of a slow search would then replace.
    private async Task<FolderProblem> SearchAsync(
        IReadOnlyList<string> folders, bool replace = false)
    {
        foreach (var screen in _screens) screen.IsEnabled = false;
        Searching.Visibility = Visibility.Visible;
        try
        {
            var known = _backups;
            var (merged, problem) = await Task.Run(() =>
            {
                var found = BackupCatalog.Find(folders);
                if (found.Count == 0)
                    return (replace ? Array.Empty<BackupCandidate>() : known,
                        BackupCatalog.ProblemWith(folders));
                if (replace) return (found, FolderProblem.None);
                var existingKnown = known.Where(old =>
                    Directory.Exists(old.Path) &&
                    found.All(backup => !SameBackup(backup, old)));
                return ((IReadOnlyList<BackupCandidate>)found.Concat(existingKnown).ToArray(),
                    FolderProblem.None);
            });
            _backups = merged;
            return problem;
        }
        finally
        {
            Searching.Visibility = Visibility.Collapsed;
            foreach (var screen in _screens) screen.IsEnabled = true;
        }
    }

    private static bool SameBackup(BackupCandidate first, BackupCandidate second) =>
        string.Equals(first.Path, second.Path, StringComparison.OrdinalIgnoreCase);

    private void ShowBackup(BackupCandidate backup)
    {
        _sourceKind = EncryptedBackup;
        _selectedBackup = backup;
        Found.Show(backup, OtherBackups(backup));
        ShowDriveState();
        ShowScreen(Found);
    }

    private BackupCandidate[] OtherBackups(BackupCandidate chosen) =>
        _backups.Where(backup => !SameBackup(backup, chosen)).ToArray();

    private void ShowSource(string kind)
    {
        _sourceKind = kind;
        _selectedBackup = null;
        Source.Show(kind);
        ShowDriveState();
        ShowScreen(Source);
    }

    private async void Window_Closing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        var activeRecovery = _activeRecovery;
        if (_allowClose || activeRecovery is null)
        {
            ClearCompletedOutput();
            return;
        }

        args.Cancel = true;
        if (_closePending) return;
        _closePending = true;
        _cancellation?.Cancel();
        try
        {
            await activeRecovery;
        }
        finally
        {
            ClearCompletedOutput();
            _allowClose = true;
            Close();
        }
    }

    private async void ChooseSource()
    {
        IStorageItem? chosen;
        try
        {
            if (_sourceKind == "android_preserved_snapshot")
            {
                var picker = new FolderPicker();
                picker.FileTypeFilter.Add("*");
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
                chosen = await picker.PickSingleFolderAsync();
            }
            else
            {
                var picker = new FileOpenPicker();
                picker.FileTypeFilter.Add("*");
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
                chosen = await picker.PickSingleFileAsync();
            }
        }
        catch
        {
            return;
        }
        if (chosen is not null && !string.IsNullOrWhiteSpace(chosen.Path))
            Source.SetSource(chosen.Path);
    }

    private void RecoverBackup(string password, bool acceptedUnprotectedDrive)
    {
        if (_selectedBackup is { } backup)
            StartRecovery(EncryptedBackup, backup.Path, password, acceptedUnprotectedDrive);
    }

    private async void StartRecovery(
        string sourceKind, string sourcePath, string password, bool acceptedUnprotectedDrive)
    {
        if (_activeRecovery is not null ||
            !DriveProtection.AllowsRecovery(ShowDriveState(), acceptedUnprotectedDrive))
            return;
        ClearCompletedOutput();
        Progress.Begin(sourceKind == EncryptedBackup);
        ShowScreen(Progress);
        var activeRecovery =
            RunRecoveryAsync(sourceKind, sourcePath, password, acceptedUnprotectedDrive);
        _activeRecovery = activeRecovery;
        try
        {
            await activeRecovery;
        }
        finally
        {
            if (ReferenceEquals(_activeRecovery, activeRecovery)) _activeRecovery = null;
        }
    }

    private async Task RunRecoveryAsync(
        string sourceKind, string sourcePath, string password, bool acceptedUnprotectedDrive)
    {
        _cancellation = new CancellationTokenSource();
        try
        {
            var outputParent = PrivateRecoveryStore.RequirePrivateParent(acceptedUnprotectedDrive);
            var output = PrivateRecoveryStore.FreshOutput(outputParent);
            var recovery = new RecoveryCoordinator();
            var completed = await recovery.RecoverAsync(
                sourceKind,
                sourcePath,
                output,
                password,
                progress => DispatcherQueue.TryEnqueue(() =>
                {
                    if (Progress.Visibility == Visibility.Visible) Progress.Update(progress);
                }),
                _cancellation.Token);
            _completedOutput = completed;
            Result.Show(
                completed.Summary,
                hasPdf: completed.PdfReport is not null,
                fromBackup: sourceKind == EncryptedBackup);
            ShowScreen(Result);
            RecoveryDiagnostics.Record(RecoveryDiagnostic.RecoveryCompleted);
        }
        catch (OperationCanceledException)
        {
            ShowFailure(RecoveryFailureText.Cancelled);
            RecoveryDiagnostics.Record(RecoveryDiagnostic.RecoveryCancelled);
        }
        catch (RecoveryUserException error)
        {
            ShowFailure(RecoveryFailureText.For(error));
            RecoveryDiagnostics.Record(error.Diagnostic);
        }
        catch
        {
            ShowFailure(RecoveryFailureText.Unrecognized);
            RecoveryDiagnostics.Record(RecoveryDiagnostic.UnrecognizedFailure);
        }
        finally
        {
            _stopQuestion?.Hide();
            _cancellation?.Dispose();
            _cancellation = null;
        }
    }

    private void ShowFailure(RecoveryFailureText failure)
    {
        var others = _selectedBackup is { } backup && failure.AnotherBackupMayHelp
            ? OtherBackups(backup).Where(other => other.CanBeRead).ToArray()
            : Array.Empty<BackupCandidate>();
        Failure.Show(failure, others);
        ShowScreen(Failure);
    }

    private void TryAgain()
    {
        ShowDriveState();
        Found.ResetUnprotectedDriveConsent();
        Source.ResetUnprotectedDriveConsent();
        if (_sourceKind == EncryptedBackup) ShowScreen(Found);
        else ShowScreen(Source);
    }

    private async void AskToStop()
    {
        if (_stopQuestion is not null || Content.XamlRoot is null) return;
        _stopQuestion = new ContentDialog
        {
            XamlRoot = Content.XamlRoot,
            Title = "Stop getting your shows back?",
            Content = _sourceKind == EncryptedBackup
                ? "Your backup stays as it is. Next time, the app starts from the beginning."
                : "Your original files stay as they are. Next time, the app starts from the beginning.",
            PrimaryButtonText = "Stop",
            CloseButtonText = "Keep going",
            DefaultButton = ContentDialogButton.Close,
        };
        try
        {
            if (await _stopQuestion.ShowAsync() != ContentDialogResult.Primary) return;
            if (_cancellation is not { } cancellation) return;
            Progress.ShowStopping();
            cancellation.Cancel();
        }
        finally
        {
            _stopQuestion = null;
        }
    }

    private void ClearCompletedOutput()
    {
        _completedOutput?.Dispose();
        _completedOutput = null;
    }

    private async void OpenReport(Func<ValidatedRecoveryOutput, string?> report)
    {
        if (_completedOutput is not { } completed) return;
        var root = completed.OutputRoot;
        try
        {
            using var validated = await Task.Run(
                () => RecoveryOutputValidator.ValidateCompletedOutput(root));
            await LaunchPrivateFileAsync(report(validated) ?? throw new InvalidOperationException());
        }
        catch
        {
            Result.ShowOpenProblem();
        }
    }

    // Opens the folder that holds a file, with the file selected, or the whole recovery.
    private async void RevealOutput(Func<ValidatedRecoveryOutput, string?> selected)
    {
        if (_completedOutput is not { } completed) return;
        var root = completed.OutputRoot;
        try
        {
            using var validated = await Task.Run(
                () => RecoveryOutputValidator.ValidateCompletedOutput(root));
            var options = new FolderLauncherOptions();
            var folder = validated.OutputRoot;
            if (selected(validated) is { } path)
            {
                folder = Path.GetDirectoryName(path) ?? throw new InvalidOperationException();
                options.ItemsToSelect.Add(await StorageFile.GetFileFromPathAsync(path));
            }
            await LaunchPrivateFolderAsync(folder, options);
        }
        catch
        {
            Result.ShowOpenProblem();
        }
    }

    private async void OpenEarlierRecoveries()
    {
        try
        {
            if (PrivateRecoveryStore.ExistingParent() is { } parent)
            {
                await LaunchPrivateFolderAsync(parent, new FolderLauncherOptions());
                return;
            }
        }
        catch
        {
            Start.ShowEarlierNote("Windows couldn't open the folder. Your earlier recoveries are still there.");
            return;
        }
        Start.ShowEarlierNote("There are no earlier recoveries on this PC.");
    }

    private static async Task LaunchPrivateFileAsync(string path)
    {
        var file = await StorageFile.GetFileFromPathAsync(path);
        if (!await Launcher.LaunchFileAsync(file)) throw new InvalidOperationException();
    }

    private static async Task LaunchPrivateFolderAsync(string path, FolderLauncherOptions options)
    {
        var folder = await StorageFolder.GetFolderFromPathAsync(path);
        if (!await Launcher.LaunchFolderAsync(folder, options)) throw new InvalidOperationException();
    }
}
