using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Windows.Storage;

namespace TVTimeRecovery.Windows;

internal enum RecoveryDiagnostic
{
    PreflightStarted,
    PreflightCompleted,
    RecoveryStarted,
    RecoveryCompleted,
    RecoveryCancelled,
    DestinationUnencrypted,
    DestinationUnavailable,
    BackupRejected,
    OutputValidationFailed,
    LocalHelperError,
    UnrecognizedFailure,
}

internal static class RecoveryDiagnostics
{
    public static void Record(RecoveryDiagnostic diagnostic)
    {
        // Deliberately local and value-free. No paths, identifiers, counts,
        // exceptions, helper output, or recovered content are persisted.
        Debug.WriteLine($"RecoveryDiagnostics:{diagnostic}");
    }
}

internal sealed class RecoveryUserException : Exception
{
    public string SafeMessage { get; }
    public RecoveryDiagnostic Diagnostic { get; }

    // A fixed code that a person can quote in a support request. It never holds a private value.
    public string ReferenceCode { get; }

    public RecoveryUserException(
        string safeMessage,
        RecoveryDiagnostic diagnostic,
        string? referenceCode = null)
        : base("A privacy-safe recovery error occurred.")
    {
        SafeMessage = safeMessage;
        Diagnostic = diagnostic;
        ReferenceCode = referenceCode ?? diagnostic switch
        {
            RecoveryDiagnostic.DestinationUnencrypted => "destination_unencrypted",
            RecoveryDiagnostic.DestinationUnavailable => "destination_unavailable",
            RecoveryDiagnostic.BackupRejected => "backup_rejected",
            RecoveryDiagnostic.OutputValidationFailed => "output_validation_failed",
            RecoveryDiagnostic.LocalHelperError => "local_helper_error",
            RecoveryDiagnostic.RecoveryCancelled => "cancelled",
            _ => "unrecognized_failure",
        };
    }
}

internal sealed class ValidatedRecoveryOutput : IDisposable
{
    private readonly IReadOnlyList<IDisposable> _leases;
    private int _disposed;

    public string OutputRoot { get; }
    public string MarkdownReport { get; }
    public string HtmlReport { get; }
    public string? PdfReport { get; }
    public string TrackerImport { get; }
    public RecoverySummary Summary { get; }

    public ValidatedRecoveryOutput(
        string outputRoot,
        string markdownReport,
        string htmlReport,
        string? pdfReport,
        string trackerImport,
        RecoverySummary summary,
        IReadOnlyList<IDisposable> leases)
    {
        OutputRoot = outputRoot;
        MarkdownReport = markdownReport;
        HtmlReport = htmlReport;
        PdfReport = pdfReport;
        TrackerImport = trackerImport;
        Summary = summary;
        _leases = leases;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        for (var index = _leases.Count - 1; index >= 0; index--) _leases[index].Dispose();
    }
}

internal static class PrivateRecoveryStore
{
    public static DriveProtectionState ReadDriveProtection()
    {
        try
        {
            var drive = Path.GetPathRoot(ApplicationData.Current.LocalFolder.Path);
            return string.IsNullOrWhiteSpace(drive)
                ? DriveProtectionState.Unknown
                : DriveProtection.Read(drive);
        }
        catch (Exception)
        {
            // The window asks this question as it opens, so a failed lookup must count as
            // unprotected rather than close the app.
            return DriveProtectionState.Unknown;
        }
    }

    public static string RequirePrivateParent(bool acceptedUnprotectedDrive)
    {
        var root = ApplicationData.Current.LocalFolder.Path;
        var protection = ReadDriveProtection();
        if (!DriveProtection.AllowsRecovery(protection, acceptedUnprotectedDrive))
        {
            throw new RecoveryUserException(
                DriveProtection.Warning(protection) ?? string.Empty,
                RecoveryDiagnostic.DestinationUnencrypted);
        }
        var parent = Path.Combine(root, "Private Recoveries");
        Directory.CreateDirectory(parent);
        var attributes = File.GetAttributes(parent);
        if ((attributes & System.IO.FileAttributes.ReparsePoint) != 0)
        {
            throw new RecoveryUserException(
                "The app-managed recovery location could not be verified as private local storage.",
                RecoveryDiagnostic.DestinationUnavailable);
        }
        return parent;
    }

    // Null when no recovery has left anything on this PC.
    public static string? ExistingParent()
    {
        var parent = Path.Combine(ApplicationData.Current.LocalFolder.Path, "Private Recoveries");
        return Directory.Exists(parent) && Directory.EnumerateDirectories(parent).Any()
            ? parent
            : null;
    }

    public static string FreshOutput(string parent)
    {
        // Keep this name short. Recovered files sit deep below it, and Windows limits path length.
        var suffix = Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        return Path.Combine(parent, $"{DateTime.UtcNow:yyyyMMdd-HHmmss}-{suffix}");
    }
}

internal sealed class RecoveryCoordinator
{
    private const int ProtocolVersion = 3;
    private readonly string _helper;

    public RecoveryCoordinator()
        : this(Path.Combine(AppContext.BaseDirectory, "Helpers", "tvtime-helper.exe"))
    {
    }

    internal RecoveryCoordinator(string helper)
    {
        _helper = helper;
    }

    public async Task<ValidatedRecoveryOutput> RecoverAsync(
        string sourceKind,
        string backup,
        string output,
        string password,
        Action<RecoveryProgress> progress,
        CancellationToken cancellationToken)
    {
        if (sourceKind is not (
            "ios_encrypted_backup" or "android_legacy_backup" or "android_preserved_snapshot" or
            "tvtime_official_export"))
        {
            throw new RecoveryUserException(
                "The selected recovery source is not supported by this private installation.",
                RecoveryDiagnostic.BackupRejected);
        }
        var helper = _helper;
        if (!File.Exists(helper))
        {
            throw new RecoveryUserException(
                "The private recovery helper is unavailable. Reinstall the private app package.",
                RecoveryDiagnostic.LocalHelperError);
        }
        var parent = Path.GetDirectoryName(output) ?? throw new RecoveryUserException(
            "The app-managed recovery location was unavailable.",
            RecoveryDiagnostic.DestinationUnavailable);

        try
        {
            if (sourceKind == "ios_encrypted_backup")
            {
                await RecoverEncryptedIosAsync(
                    helper, backup, output, parent, password, progress, cancellationToken);
            }
            else
            {
                await AcquireAsync(
                    helper, sourceKind, backup, output, parent, password, progress, cancellationToken);
            }
        }
        catch (Exception error) when (
            error is IOException or TimeoutException or Win32Exception or InvalidDataException or
            JsonException)
        {
            // Stopping the helper can break its pipes before the read notices the cancellation.
            cancellationToken.ThrowIfCancellationRequested();
            throw new RecoveryUserException(
                "The private recovery helper stopped before it finished. Try again.",
                RecoveryDiagnostic.LocalHelperError);
        }
        progress(new RecoveryProgress(RecoveryStep.Verifying));
        return await Task.Run(
            () => RecoveryOutputValidator.ValidateCompletedOutput(output, cancellationToken),
            cancellationToken);
    }

    private static async Task RecoverEncryptedIosAsync(
        string helper,
        string backup,
        string output,
        string parent,
        string password,
        Action<RecoveryProgress> progress,
        CancellationToken cancellationToken)
    {
        if (password.Length == 0)
        {
            throw new RecoveryUserException(
                "Enter the encrypted local-backup password before recovery.",
                RecoveryDiagnostic.BackupRejected);
        }

        RecoveryDiagnostics.Record(RecoveryDiagnostic.PreflightStarted);
        progress(new RecoveryProgress(RecoveryStep.Checking));
        JsonElement receipt;
        await using (var preflight = NativeHelperProcess.Start(helper, parent))
        {
            var payload = EncryptedIosPayload(
                backup, output, preflight.DestinationIdentity, receipt: null);
            await preflight.SendControlAsync(
                EncryptedIosRequest("preflight", payload),
                cancellationToken);
            var completed = await ReadToCompletionAsync(preflight, progress, cancellationToken);
            if (!completed.TryGetProperty("backup_receipt", out var receiptValue) ||
                receiptValue.ValueKind != JsonValueKind.Object)
            {
                throw new RecoveryUserException(
                    "The private helper did not return a valid backup confirmation.",
                    RecoveryDiagnostic.LocalHelperError);
            }
            receipt = receiptValue.Clone();
        }
        RecoveryDiagnostics.Record(RecoveryDiagnostic.PreflightCompleted);

        RecoveryDiagnostics.Record(RecoveryDiagnostic.RecoveryStarted);
        progress(new RecoveryProgress(RecoveryStep.Copying));
        await using var recovery = NativeHelperProcess.Start(helper, parent);
        var recoveryPayload = EncryptedIosPayload(
            backup, output, recovery.DestinationIdentity, receipt);
        await recovery.SendControlAsync(
            EncryptedIosRequest("recover", recoveryPayload),
            cancellationToken);
        await recovery.SendSecretAsync(password, cancellationToken);
        await ReadToCompletionAsync(recovery, progress, cancellationToken);
    }

    private static Dictionary<string, object?> EncryptedIosPayload(
        string backup,
        string output,
        DestinationIdentity destination,
        JsonElement? receipt)
    {
        return new Dictionary<string, object?>
        {
            ["backup_directory"] = backup,
            ["output_directory"] = output,
            ["destination_parent_identity"] = new Dictionary<string, ulong>
            {
                ["device"] = destination.Device,
                ["inode"] = destination.Inode,
            },
            ["acknowledge_sensitive_output"] = true,
            ["include_raw_cache"] = false,
            ["include_decrypted_manifest"] = false,
            ["backup_receipt"] = receipt,
        };
    }

    private static byte[] EncryptedIosRequest(
        string action,
        Dictionary<string, object?> payload)
    {
        return JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["protocolVersion"] = ProtocolVersion,
            ["type"] = action,
            ["payload"] = payload,
        });
    }

    private static async Task AcquireAsync(
        string helper,
        string sourceKind,
        string source,
        string output,
        string parent,
        string sourcePassword,
        Action<RecoveryProgress> progress,
        CancellationToken cancellationToken)
    {
        if (sourceKind is not (
            "android_legacy_backup" or "android_preserved_snapshot" or "tvtime_official_export"))
        {
            throw new RecoveryUserException(
                "The selected recovery source is not supported by this private installation.",
                RecoveryDiagnostic.BackupRejected);
        }
        RecoveryDiagnostics.Record(RecoveryDiagnostic.RecoveryStarted);
        progress(new RecoveryProgress(RecoveryStep.Checking));
        await using var acquisition = NativeHelperProcess.Start(helper, parent);
        var hasSecret = sourceKind == "tvtime_official_export" && sourcePassword.Length > 0;
        var payload = new Dictionary<string, object?>
        {
            ["source_kind"] = sourceKind,
            ["source_path"] = source,
            ["output_directory"] = output,
            ["destination_parent_identity"] = new Dictionary<string, ulong>
            {
                ["device"] = acquisition.DestinationIdentity.Device,
                ["inode"] = acquisition.DestinationIdentity.Inode,
            },
            ["acknowledge_sensitive_output"] = true,
            ["include_raw_cache"] = false,
            ["has_source_secret"] = hasSecret,
        };
        var request = JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["protocolVersion"] = ProtocolVersion,
            ["type"] = "acquire",
            ["payload"] = payload,
        });
        await acquisition.SendControlAsync(request, cancellationToken);
        if (hasSecret) await acquisition.SendSecretAsync(sourcePassword, cancellationToken);
        await ReadToCompletionAsync(acquisition, progress, cancellationToken);
    }

    private static async Task<JsonElement> ReadToCompletionAsync(
        NativeHelperProcess helper,
        Action<RecoveryProgress> progress,
        CancellationToken cancellationToken)
    {
        using var cancellationRegistration = cancellationToken.Register(
            static state => _ = ((NativeHelperProcess)state!).CancelAsync(), helper);
        var expectedSequence = 1;
        await foreach (var document in helper.EventsAsync(cancellationToken))
        {
            using (document)
            {
                var root = document.RootElement;
                if (root.GetProperty("protocolVersion").GetInt32() != ProtocolVersion ||
                    root.GetProperty("sequence").GetInt32() != expectedSequence++)
                {
                    throw new RecoveryUserException(
                        "The app and private helper protocol did not match.",
                        RecoveryDiagnostic.LocalHelperError);
                }
                var type = root.GetProperty("type").GetString();
                if (type == "progress")
                {
                    var update = root.GetProperty("payload");
                    progress(new RecoveryProgress(
                        RecoveryProgress.StepFor(update.GetProperty("stage").GetString()),
                        OptionalCount(update, "current"),
                        OptionalCount(update, "total")));
                }
                else if (type == "completed")
                {
                    var completion = root.GetProperty("payload").Clone();
                    await helper.WaitForSuccessfulExitAsync();
                    return completion;
                }
                else if (type == "cancelled")
                {
                    throw new OperationCanceledException(cancellationToken);
                }
                else if (type == "failed")
                {
                    var code = root.GetProperty("payload").GetProperty("code").GetString();
                    throw SafeFailure(code);
                }
            }
        }
        cancellationToken.ThrowIfCancellationRequested();
        throw new RecoveryUserException(
            "The private helper ended before recovery completed.",
            RecoveryDiagnostic.LocalHelperError);
    }

    private static long? OptionalCount(JsonElement update, string name) =>
        update.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number &&
        value.TryGetInt64(out var count) && count >= 0
            ? count
            : null;

    internal static RecoveryUserException SafeFailure(string? code)
    {
        // Every code the shared recovery engine can send has its own plain message here. Anything
        // else stays unrecognized, so an unexpected value is never shown.
        return code switch
        {
            "invalid_input" => Rejected(
                "One of the selections didn't pass a safety check. Choose the source again.", code),
            "insufficient_space" => Rejected(
                "This PC doesn't have enough free space. Free some up, then try again.", code),
            "output_exists" => Rejected(
                "The private folder for this recovery was already in use. Try again to get a new one.", code),
            "unsafe_path" => Rejected(
                "A file or folder didn't pass a safety check. Keep the source in an ordinary folder on this PC, outside OneDrive, shared folders, and code projects, then try again.", code),
            "backup_unencrypted" => Rejected(
                "This backup isn't encrypted. Turn on local backup encryption in Apple Devices or iTunes, back up again, then choose the new backup.", code),
            "backup_unfinished" => Rejected(
                "This backup didn't finish. Let Apple Devices or iTunes complete it, then choose it again.", code),
            "app_data_missing" => Rejected(
                "This backup doesn't contain TV Time data. Choose one made while TV Time was still on the phone.", code),
            "source_changed" => Rejected(
                "The source changed while it was being read. Wait for any backup or sync to finish, then try again.", code),
            "unsupported_schema_error_replies" => Rejected(
                "This source only holds error messages from TV Time, not your watch history. Try an older backup made before TV Time closed.", code),
            "unsupported_schema"
                or "unsupported_schema_table"
                or "unsupported_schema_columns"
                or "unsupported_schema_values"
                or "unsupported_schema_text"
                or "unsupported_schema_size"
                or "unsupported_schema_complexity"
                or "unsupported_schema_output_size"
                or "unsupported_schema_accounts"
                or "unsupported_schema_unreadable"
                or "unsupported_schema_unknown_data"
                or "unsupported_schema_unknown_url_cache"
                or "unsupported_schema_report" => Rejected(
                "This version can't read this TV Time data yet. Keep your backup and check for a newer version.", code),
            "backup_password_rejected" => Rejected(
                "That password didn't unlock the source. For an iPhone or iPad backup, use the password set for local backups, not your Apple Account password or phone passcode.", code),
            "partial_extraction" => new(
                "Some TV Time files couldn't be copied, so no report was made.",
                RecoveryDiagnostic.LocalHelperError, code),
            "recovery_failed" => new(
                "Recovery stopped safely before a completed report was accepted.",
                RecoveryDiagnostic.LocalHelperError, code),
            _ => new(
                "Recovery stopped safely before a completed report was accepted.",
                RecoveryDiagnostic.UnrecognizedFailure),
        };
    }

    private static RecoveryUserException Rejected(string message, string code) =>
        new(message, RecoveryDiagnostic.BackupRejected, code);
}
