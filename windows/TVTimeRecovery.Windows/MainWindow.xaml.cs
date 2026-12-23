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

    private readonly UIElement[] _screens;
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
        _screens = new UIElement[] { Start, Help, Found, Source, Progress, Result, Failure };
        ConnectScreens();
        AppWindow.Closing += Window_Closing;
        // People leave to turn encryption on, so look again whenever they come back.
        Activated += (_, args) =>
        {
            if (args.WindowActivationState != WindowActivationState.Deactivated) ShowDriveProblem();
        };
        ShowDriveProblem();
    }

    private void ConnectScreens()
    {
        Start.FindRequested += FindBackups;
        Start.HelpRequested += topic => ShowHelp(topic);
        Start.OtherSourceRequested += ShowSource;
        Start.EarlierRequested += OpenEarlierRecoveries;
        Start.DriveCheckRequested += () => ShowDriveProblem();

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
        Source.RecoverRequested += (path, password) => StartRecovery(_sourceKind, path, password);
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
    private bool ShowDriveProblem()
    {
        var problem = PrivateRecoveryStore.DriveProblem();
        Start.ShowDriveProblem(problem);
        Found.ShowDriveProblem(problem);
        Source.ShowDriveProblem(problem);
        return problem is not null;
    }

    private void ShowScreen(UIElement screen, Action focus)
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
        DispatcherQueue.TryEnqueue(() => focus());
    }

    private void ShowStart()
    {
        ClearCompletedOutput();
        _selectedBackup = null;
        ShowDriveProblem();
        ShowScreen(Start, Start.FocusFirst);
    }

    private void ShowHelp(HelpTopic topic, string? searched = null)
    {
        Help.Show(topic, searched);
        ShowScreen(Help, Help.FocusFirst);
    }

    // The password help is only reached from a backup, so it goes back to that backup.
    private void LeaveHelp()
    {
        if (_selectedBackup is { } backup) ShowBackup(backup);
        else ShowStart();
    }

    private async void FindBackups()
    {
        var backups = await FindAsync(BackupCatalog.UsualFolders());
        _backups = backups;
        if (backups.Count > 0)
        {
            ShowBackup(backups[0]);
            return;
        }
        _selectedBackup = null;
        ShowHelp(
            HelpTopic.NoBackup,
            "The app looked in the two folders where Apple's Windows apps keep backups. If yours is somewhere else, choose Look in a folder.");
    }

    private async void LookInFolder()
    {
        var picker = new FolderPicker();
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        if (await picker.PickSingleFolderAsync() is not { } folder) return;
        // People often pick a folder one or two levels above the backups.
        var backups = await FindAsync(new[]
        {
            folder.Path,
            Path.Combine(folder.Path, "Backup"),
            Path.Combine(folder.Path, "MobileSync", "Backup"),
        });
        if (backups.Count == 0)
        {
            _selectedBackup = null;
            ShowHelp(
                HelpTopic.NoBackup,
                "That folder doesn't hold an iPhone or iPad backup. A backup is a folder with a file named Manifest.db inside.");
            return;
        }
        _backups = backups
            .Concat(_backups.Where(known => backups.All(backup => !SameBackup(backup, known))))
            .ToArray();
        ShowBackup(backups[0]);
    }

    private static Task<IReadOnlyList<BackupCandidate>> FindAsync(IEnumerable<string> folders) =>
        Task.Run(() => BackupCatalog.Find(folders));

    private static bool SameBackup(BackupCandidate first, BackupCandidate second) =>
        string.Equals(first.Path, second.Path, StringComparison.OrdinalIgnoreCase);

    private void ShowBackup(BackupCandidate backup)
    {
        _sourceKind = EncryptedBackup;
        _selectedBackup = backup;
        Found.Show(backup, OtherBackups(backup));
        ShowDriveProblem();
        ShowScreen(Found, Found.FocusFirst);
    }

    private BackupCandidate[] OtherBackups(BackupCandidate chosen) =>
        _backups.Where(backup => !SameBackup(backup, chosen)).ToArray();

    private void ShowSource(string kind)
    {
        _sourceKind = kind;
        _selectedBackup = null;
        Source.Show(kind);
        ShowDriveProblem();
        ShowScreen(Source, Source.FocusFirst);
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
        if (chosen is not null) Source.SetSource(chosen.Path);
    }

    private void RecoverBackup(string password)
    {
        if (_selectedBackup is { } backup) StartRecovery(EncryptedBackup, backup.Path, password);
    }

    private async void StartRecovery(string sourceKind, string sourcePath, string password)
    {
        if (_activeRecovery is not null || ShowDriveProblem()) return;
        ClearCompletedOutput();
        Progress.Begin();
        ShowScreen(Progress, Progress.FocusFirst);
        var activeRecovery = RunRecoveryAsync(sourceKind, sourcePath, password);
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

    private async Task RunRecoveryAsync(string sourceKind, string sourcePath, string password)
    {
        _cancellation = new CancellationTokenSource();
        try
        {
            var outputParent = PrivateRecoveryStore.RequireEncryptedParent();
            var output = PrivateRecoveryStore.FreshOutput(outputParent);
            var recovery = new RecoveryCoordinator();
            var completed = await recovery.RecoverAsync(
                sourceKind,
                sourcePath,
                output,
                password,
                progress => DispatcherQueue.TryEnqueue(() => Progress.Update(progress)),
                _cancellation.Token);
            _completedOutput = completed;
            Result.Show(completed.Summary, completed.PdfReport is not null);
            ShowScreen(Result, Result.FocusFirst);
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
        ShowScreen(Failure, Failure.FocusFirst);
    }

    private void TryAgain()
    {
        if (_selectedBackup is { } backup) ShowBackup(backup);
        else ShowSource(_sourceKind);
    }

    private async void AskToStop()
    {
        if (_stopQuestion is not null) return;
        _stopQuestion = new ContentDialog
        {
            XamlRoot = Content.XamlRoot,
            Title = "Stop getting your shows back?",
            Content = "Your backup stays as it is. Next time, the app starts from the beginning.",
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
        if (_completedOutput is null) return;
        try
        {
            using var validated = RecoveryOutputValidator.ValidateCompletedOutput(
                _completedOutput.OutputRoot);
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
        if (_completedOutput is null) return;
        try
        {
            using var validated = RecoveryOutputValidator.ValidateCompletedOutput(
                _completedOutput.OutputRoot);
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
            // The same short note covers a folder that isn't there and one Windows won't open.
        }
        Start.ShowNoEarlierRecoveries();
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
