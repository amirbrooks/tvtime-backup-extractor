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
        "backup_password_rejected" || IsUnsupportedData;

    // Every cause has its own code, and they all share this start.
    internal bool IsUnsupportedData =>
        ReferenceCode.StartsWith("unsupported_schema", StringComparison.Ordinal);

    // An older backup is the only way past saved error messages, so that problem isn't followed.
    internal bool ShowsOpenProblem => IsUnsupportedData && ReferenceCode != NoHistoryCode;

    private const string NoHistoryCode = "unsupported_schema_error_replies";

    private static string TitleFor(string code) => code switch
    {
        "backup_password_rejected" => "That password didn't open it",
        NoHistoryCode => "There's no watch history in this source",
        _ when code.StartsWith("unsupported_schema", StringComparison.Ordinal) =>
            "We can't read this TV Time data yet",
        "app_data_missing" => "TV Time isn't in this backup",
        "backup_unencrypted" => "This backup isn't encrypted",
        "backup_unfinished" => "This backup didn't finish",
        "source_changed" => "The source changed while it was read",
        "insufficient_space" => "This PC needs more free space",
        "destination_unencrypted" => "Drive encryption isn't confirmed",
        _ => "Recovery stopped safely",
    };
}
