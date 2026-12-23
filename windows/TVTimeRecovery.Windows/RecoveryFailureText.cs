namespace TVTimeRecovery.Windows;

// Everything the failure screen says. The message is one of the app's own fixed sentences.
internal sealed record RecoveryFailureText(string Title, string Message, string ReferenceCode)
{
    internal static RecoveryFailureText For(RecoveryUserException error) =>
        new(TitleFor(error.ReferenceCode), error.SafeMessage, error.ReferenceCode);

    internal static RecoveryFailureText Cancelled { get; } = new(
        "Recovery stopped",
        "You stopped it before it finished. The unfinished files were kept in the app's private folder, and a new recovery starts fresh.",
        "cancelled");

    internal static RecoveryFailureText Unrecognized { get; } = new(
        "Recovery stopped safely",
        "No completed report was accepted. The app only reads your source and doesn't intentionally change it.",
        "unrecognized_failure");

    // True when another backup from the same computer could get past this failure.
    internal bool AnotherBackupMayHelp => ReferenceCode is
        "backup_unencrypted" or "backup_unfinished" or "app_data_missing" or "source_changed" or
        "unsupported_schema" or "backup_password_rejected";

    private static string TitleFor(string code) => code switch
    {
        "backup_password_rejected" => "That password didn't open it",
        "unsupported_schema" => "We can't read this version of TV Time yet",
        "app_data_missing" => "TV Time isn't in this backup",
        "backup_unencrypted" => "This backup isn't encrypted",
        "backup_unfinished" => "This backup didn't finish",
        "source_changed" => "The source changed while it was read",
        "insufficient_space" => "This PC needs more free space",
        "destination_unencrypted" => "Turn on drive encryption first",
        _ => "Recovery stopped safely",
    };
}
