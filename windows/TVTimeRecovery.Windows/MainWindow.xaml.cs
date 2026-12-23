using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Windowing;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.System;
using WinRT.Interop;

namespace TVTimeRecovery.Windows;

public sealed partial class MainWindow : Window
{
    private string? _backupPath;
    private string _sourceKind = "ios_encrypted_backup";
    private CancellationTokenSource? _cancellation;
    private Task? _activeRecovery;
    private ValidatedRecoveryOutput? _completedOutput;
    private bool _closePending;
    private bool _allowClose;
    private DriveProtectionState? _driveProtection;

    public MainWindow()
    {
        InitializeComponent();
        SourceKind.SelectedIndex = 0;
        AppWindow.Closing += Window_Closing;
        Activated += Window_Activated;
        // Say this before anyone picks a backup or types a password, not after.
        RefreshDriveProtection();
        ShowDriveWarning();
    }

    private bool DriveAllowsRecovery =>
        DriveProtection.AllowsRecovery(
            _driveProtection ?? DriveProtectionState.Unknown,
            UnprotectedDriveConfirmation.IsChecked == true);

    // Acceptance lasts only while this window is open, and is dropped once the drive is protected.
    private void RefreshDriveProtection()
    {
        var protection = PrivateRecoveryStore.ReadDriveProtection();
        _driveProtection = protection;
        var isProtected = protection == DriveProtectionState.On;
        if (isProtected) UnprotectedDriveConfirmation.IsChecked = false;
        UnprotectedDriveConfirmation.Visibility =
            isProtected ? Visibility.Collapsed : Visibility.Visible;
        UpdateRecoverButton();
    }

    private bool ShowDriveWarning()
    {
        if (DriveAllowsRecovery) return false;
        StatusBar.Severity = InfoBarSeverity.Warning;
        StatusBar.Title = "Drive encryption isn't confirmed";
        StatusBar.Message =
            DriveProtection.Warning(_driveProtection ?? DriveProtectionState.Unknown) ?? string.Empty;
        return true;
    }

    private void UpdateRecoverButton()
    {
        RecoverButton.IsEnabled =
            _backupPath is not null && _cancellation is null && DriveAllowsRecovery;
    }

    private void UnprotectedDriveConfirmation_Changed(object sender, RoutedEventArgs e)
    {
        UpdateRecoverButton();
    }

    // Someone may turn encryption on in Windows Settings and come back to this window.
    private void Window_Activated(object sender, WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated ||
            _cancellation is not null)
            return;
        var previous = _driveProtection;
        RefreshDriveProtection();
        if (_driveProtection == previous || ShowDriveWarning()) return;
        if (_driveProtection != DriveProtectionState.On) return;
        StatusBar.Severity = InfoBarSeverity.Informational;
        StatusBar.Title = "Drive encryption is on";
        StatusBar.Message = "Windows reports that this PC's drive is protected.";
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

    private async void SelectBackup_Click(object sender, RoutedEventArgs e)
    {
        IStorageItem? selectedItem;
        if (_sourceKind is "ios_encrypted_backup" or "android_preserved_snapshot")
        {
            var picker = new FolderPicker();
            picker.FileTypeFilter.Add("*");
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
            selectedItem = await picker.PickSingleFolderAsync();
        }
        else
        {
            var picker = new FileOpenPicker();
            picker.FileTypeFilter.Add("*");
            InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
            selectedItem = await picker.PickSingleFileAsync();
        }
        if (selectedItem is null) return;
        _backupPath = selectedItem.Path;
        SelectionStatus.Text = "Private local source selected";
        RefreshDriveProtection();
        if (ShowDriveWarning()) return;
        StatusBar.Severity = InfoBarSeverity.Informational;
        StatusBar.Title = "Source selected";
        StatusBar.Message = "The app will validate the selected source before accepting any completed report.";
    }

    private void SourceKind_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (SourceKind.SelectedItem is not ComboBoxItem item || item.Tag is not string kind) return;
        _sourceKind = kind;
        _backupPath = null;
        ClearCompletedOutput();
        ResultActions.Visibility = Visibility.Collapsed;
        SelectionStatus.Text = "No source selected";
        UpdateRecoverButton();
        SelectBackupButton.Content = kind switch
        {
            "ios_encrypted_backup" => "Select encrypted iOS backup folder",
            "android_preserved_snapshot" => "Select preserved Android database folder",
            "android_legacy_backup" => "Select Android backup file",
            _ => "Select official TV Time export",
        };
        BackupPassword.Header = kind == "ios_encrypted_backup"
            ? "Encrypted local-backup password"
            : "Export password (only if the ZIP is encrypted)";
        BackupPassword.IsEnabled = kind is "ios_encrypted_backup" or "tvtime_official_export";
        BackupPassword.Password = string.Empty;
    }

    private async void Recover_Click(object sender, RoutedEventArgs e)
    {
        var backupPath = _backupPath;
        if (backupPath is null ||
            SensitiveConfirmation.IsChecked != true ||
            (_sourceKind == "ios_encrypted_backup" && BackupPassword.Password.Length == 0))
        {
            StatusBar.Severity = InfoBarSeverity.Warning;
            StatusBar.Title = "Confirmation required";
            StatusBar.Message = "Complete the required source password and sensitive-output confirmation.";
            return;
        }

        if (_activeRecovery is not null) return;
        RefreshDriveProtection();
        if (ShowDriveWarning()) return;
        var acceptedUnprotectedDrive = UnprotectedDriveConfirmation.IsChecked == true;
        var sourceKind = _sourceKind;
        var password = BackupPassword.Password;
        BackupPassword.Password = string.Empty;
        var activeRecovery = RunRecoveryAsync(
            sourceKind, backupPath, password, acceptedUnprotectedDrive);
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
        string sourceKind,
        string backupPath,
        string password,
        bool acceptedUnprotectedDrive)
    {
        RecoverButton.IsEnabled = false;
        SelectBackupButton.IsEnabled = false;
        UnprotectedDriveConfirmation.IsEnabled = false;
        CancelButton.IsEnabled = true;
        ClearCompletedOutput();
        ResultActions.Visibility = Visibility.Collapsed;
        _cancellation = new CancellationTokenSource();
        try
        {
            var outputParent = PrivateRecoveryStore.RequirePrivateParent(
                acceptedUnprotectedDrive);
            var output = PrivateRecoveryStore.FreshOutput(outputParent);
            var recovery = new RecoveryCoordinator();
            _completedOutput = await recovery.RecoverAsync(
                sourceKind,
                backupPath,
                output,
                password,
                progress => DispatcherQueue.TryEnqueue(() =>
                {
                    StatusBar.Severity = InfoBarSeverity.Informational;
                    StatusBar.Title = "Recovery in progress";
                    StatusBar.Message = progress;
                }),
                _cancellation.Token);
            ResultActions.Visibility = Visibility.Visible;
            StatusBar.Severity = InfoBarSeverity.Success;
            StatusBar.Title = "Recovery complete";
            StatusBar.Message = "The private Markdown and offline HTML reports are ready in app-managed storage.";
            RecoveryDiagnostics.Record(RecoveryDiagnostic.RecoveryCompleted);
        }
        catch (OperationCanceledException)
        {
            StatusBar.Severity = InfoBarSeverity.Warning;
            StatusBar.Title = "Recovery cancelled";
            StatusBar.Message = "Incomplete output was preserved. Start again with a fresh private folder.";
            RecoveryDiagnostics.Record(RecoveryDiagnostic.RecoveryCancelled);
        }
        catch (RecoveryUserException error)
        {
            StatusBar.Severity = InfoBarSeverity.Error;
            StatusBar.Title = "Recovery stopped safely";
            StatusBar.Message = $"{error.SafeMessage} Reference: {error.ReferenceCode}";
            RecoveryDiagnostics.Record(error.Diagnostic);
        }
        catch
        {
            StatusBar.Severity = InfoBarSeverity.Error;
            StatusBar.Title = "Recovery stopped safely";
            StatusBar.Message = "No completed report was accepted. The app only reads your source and doesn't intentionally change it. Reference: unrecognized_failure";
            RecoveryDiagnostics.Record(RecoveryDiagnostic.UnrecognizedFailure);
        }
        finally
        {
            _cancellation?.Dispose();
            _cancellation = null;
            CancelButton.IsEnabled = false;
            SelectBackupButton.IsEnabled = true;
            UnprotectedDriveConfirmation.IsEnabled = true;
            // The drive's state may have changed during the run, when activation checks are skipped.
            RefreshDriveProtection();
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        _cancellation?.Cancel();
    }

    private void ClearCompletedOutput()
    {
        _completedOutput?.Dispose();
        _completedOutput = null;
    }

    private async void OpenMarkdown_Click(object sender, RoutedEventArgs e)
    {
        if (_completedOutput is null) return;
        await LaunchValidatedOutputAsync(output => output.MarkdownReport);
    }

    private async void OpenHtml_Click(object sender, RoutedEventArgs e)
    {
        if (_completedOutput is null) return;
        await LaunchValidatedOutputAsync(output => output.HtmlReport);
    }

    private async void RevealOutput_Click(object sender, RoutedEventArgs e)
    {
        if (_completedOutput is null) return;
        try
        {
            using var validated = RecoveryOutputValidator.ValidateCompletedOutput(
                _completedOutput.OutputRoot);
            var folder = await StorageFolder.GetFolderFromPathAsync(validated.OutputRoot);
            if (!await Launcher.LaunchFolderAsync(folder)) throw new InvalidOperationException();
        }
        catch
        {
            ShowOpenFailure();
        }
    }

    private async Task LaunchValidatedOutputAsync(Func<ValidatedRecoveryOutput, string> selectedPath)
    {
        if (_completedOutput is null) return;
        try
        {
            using var validated = RecoveryOutputValidator.ValidateCompletedOutput(
                _completedOutput.OutputRoot);
            await LaunchPrivateFileAsync(selectedPath(validated));
        }
        catch
        {
            ShowOpenFailure();
        }
    }

    private async Task LaunchPrivateFileAsync(string path)
    {
        try
        {
            var file = await StorageFile.GetFileFromPathAsync(path);
            if (!await Launcher.LaunchFileAsync(file)) throw new InvalidOperationException();
        }
        catch
        {
            throw new InvalidOperationException();
        }
    }

    private void ShowOpenFailure()
    {
        StatusBar.Severity = InfoBarSeverity.Warning;
        StatusBar.Title = "Private report retained";
        StatusBar.Message = "Windows could not open the validated private result. The recovery was not deleted.";
    }
}
