using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace TVTimeRecovery.Windows;

public sealed partial class FoundBackupView : UserControl, IScreen
{
    private DriveProtectionState _drive = DriveProtectionState.Unknown;

    internal event Action<string, bool>? RecoverRequested;
    internal event Action<BackupCandidate>? BackupChosen;
    internal event Action? LookInFolderRequested;
    internal event Action? ForgottenRequested;
    internal event Action? MakeBackupRequested;
    internal event Action? BackRequested;

    public string Announcement => $"{HeadingText.Text}. {SelectedName.Text}. {SelectedDetail.Text}";

    public FoundBackupView()
    {
        InitializeComponent();
    }

    internal void Show(BackupCandidate selected, IEnumerable<BackupCandidate> others)
    {
        Clear();
        SensitiveConfirmation.IsChecked = false;
        UnprotectedDriveConfirmation.IsChecked = false;
        FolderNote.Visibility = Visibility.Collapsed;
        UnlockPanel.Visibility = Shown(selected.CanBeRead);
        UnreadableNote.Visibility = Shown(!selected.CanBeRead);
        OtherBackupsExpander.IsExpanded = !selected.CanBeRead;
        HeadingText.Text = selected.CanBeRead
            ? selected.TVTime switch
            {
                TVTimePresence.Listed => "Found a backup with TV Time in it",
                TVTimePresence.NotListed => "This backup may not have TV Time in it",
                _ => "Found your backup",
            }
            : "This backup can't be read";
        SelectedName.Text = selected.Name;
        SelectedDetail.Text = selected.Detail;
        BackupRows.Fill(OtherBackups, others, backup => BackupChosen?.Invoke(backup));
    }

    // Keeps the backup that's already here when another folder holds none.
    internal void ShowFolderNote(string note)
    {
        FolderNote.Text = note;
        FolderNote.Visibility = Visibility.Visible;
        LookInFolderButton.Focus(FocusState.Programmatic);
        ScreenReader.Say(FolderNote, note);
    }

    internal void ResetUnprotectedDriveConsent()
    {
        UnprotectedDriveConfirmation.IsChecked = false;
        UpdateRecoverButton();
    }

    // The tick stands for the drive as it is now, so it goes once the drive is protected.
    internal void ShowDriveState(DriveProtectionState state)
    {
        _drive = state;
        DriveNoticeText.Show(DriveNotice, state, onStartScreen: false);
        var isProtected = state == DriveProtectionState.On;
        if (isProtected) UnprotectedDriveConfirmation.IsChecked = false;
        UnprotectedDriveConfirmation.Visibility =
            isProtected ? Visibility.Collapsed : Visibility.Visible;
        UpdateRecoverButton();
    }

    private static Visibility Shown(bool value) =>
        value ? Visibility.Visible : Visibility.Collapsed;

    // The password leaves the screen as soon as it is used or the screen changes.
    internal void Clear() => BackupPassword.Password = string.Empty;

    public void FocusFirst()
    {
        if (UnlockPanel.Visibility == Visibility.Visible)
            BackupPassword.Focus(FocusState.Programmatic);
        else FoundBackButton.Focus(FocusState.Programmatic);
    }

    private void Input_Changed(object sender, RoutedEventArgs e) => UpdateRecoverButton();

    private bool AcceptedUnprotectedDrive => UnprotectedDriveConfirmation.IsChecked == true;

    private void UpdateRecoverButton() =>
        RecoverButton.IsEnabled = DriveProtection.AllowsRecovery(_drive, AcceptedUnprotectedDrive) &&
            BackupPassword.Password.Length > 0 && SensitiveConfirmation.IsChecked == true;

    private void BackupPassword_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key != VirtualKey.Enter) return;
        e.Handled = true;
        RequestRecovery();
    }

    private void Recover_Click(object sender, RoutedEventArgs e) => RequestRecovery();

    private void RequestRecovery()
    {
        if (!RecoverButton.IsEnabled) return;
        RecoverRequested?.Invoke(BackupPassword.Password, AcceptedUnprotectedDrive);
    }

    private void LookInFolder_Click(object sender, RoutedEventArgs e) =>
        LookInFolderRequested?.Invoke();

    private void Forgotten_Click(object sender, RoutedEventArgs e) => ForgottenRequested?.Invoke();

    private void MakeBackup_Click(object sender, RoutedEventArgs e) =>
        MakeBackupRequested?.Invoke();

    private void Back_Click(object sender, RoutedEventArgs e) => BackRequested?.Invoke();
}
