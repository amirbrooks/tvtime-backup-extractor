using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TVTimeRecovery.Windows;

internal static class CompileCheckProgram
{
    private static readonly UTF8Encoding Utf8WithoutBom = new(false, true);

    private const string BinaryInformation =
        "YnBsaXN0MDDUAQIDBAUGCQpbRGV2aWNlIE5hbWVfEBZJbnN0YWxsZWQgQXBwbGljYXRpb25zXxAQ" +
        "TGFzdCBCYWNrdXAgRGF0ZV1VbnJlYWQgbnVtYmVybxATAFMAeQBuAHQAaABlAHQAaQBjACAAVADp" +
        "AGwA6QBwAGgAbwBuAGWiBwhXYXBwLm9uZV8QF2NvbS50b3plbGFicy50dnNob3d0aW1lM0HHg7aS" +
        "gAAAEAcIER02SVeAg4ulrgAAAAAAAAEBAAAAAAAAAAsAAAAAAAAAAAAAAAAAAACw";

    public static async Task<int> Main(string[] arguments)
    {
        if (arguments is ["recover", var helper, var fixtures])
            return await RecoverFixturesAsync(helper, fixtures);
        if (arguments.Length != 0) return 2;
        RequireFailureMessages();
        RequireDriveProtectionRules();
        RequireProgressAndFailureWords();
        var temporaryRoot = Path.Combine(
            Path.GetTempPath(), $"tvtime-windows-validator-{Guid.NewGuid():N}");
        Directory.CreateDirectory(temporaryRoot);
        try
        {
            RequireArtifactContractLimits();
            RequireBackupCatalog(temporaryRoot);
            var output = CreateValidOutput(temporaryRoot);
            using (var accepted = RecoveryOutputValidator.ValidateCompletedOutput(output))
            {
                Require(File.Exists(accepted.MarkdownReport));
                Require(File.Exists(accepted.HtmlReport));
                Require(File.Exists(accepted.TrackerImport));
                Require(accepted.PdfReport is null);
                Require(!accepted.Summary.HasRecords && accepted.Summary.FilesCopied == 1);
                Require(accepted.Summary.ParserStatus == "empty");
            }
            var legacyOutput = CreateValidOutput(temporaryRoot, useLegacyInventoryPath: true);
            using (var accepted = RecoveryOutputValidator.ValidateCompletedOutput(legacyOutput))
            {
                Require(File.Exists(accepted.MarkdownReport));
                Require(File.Exists(accepted.HtmlReport));
            }
            RequireCancellation(output);

            // The app keeps results inside its own package folder, where recovered files can pass
            // the 260-character limit of an ordinary Win32 path.
            var deepRoot = Path.Combine(temporaryRoot, new string('d', 90), new string('e', 90));
            Directory.CreateDirectory(deepRoot);
            var deepOutput = CreateValidOutput(deepRoot);
            using (var accepted = RecoveryOutputValidator.ValidateCompletedOutput(deepOutput))
            {
                Require(accepted.MarkdownReport.Length > 260);
                Require(File.Exists(accepted.MarkdownReport));
            }

            var rejected = 0;
            var analysis = Path.Combine(output, "TVTime-Extraction", "analysis");
            var marker = Path.Combine(analysis, "recovery_state.json");
            var canonicalMarker = File.ReadAllText(marker, Encoding.UTF8);

            var extra = Path.Combine(analysis, "synthetic-extra.txt");
            File.WriteAllText(extra, "synthetic", Utf8WithoutBom);
            rejected += Rejects(output) ? 1 : 0;
            File.Delete(extra);

            var markdown = Path.Combine(analysis, "TVTime-Recovered-Data.md");
            var canonicalMarkdown = File.ReadAllBytes(markdown);
            File.AppendAllText(markdown, "tampered", Utf8WithoutBom);
            rejected += Rejects(output) ? 1 : 0;
            File.WriteAllBytes(markdown, canonicalMarkdown);

            File.WriteAllText(
                marker,
                canonicalMarker.Replace(
                    "\"status\": \"complete\",",
                    "\"status\": \"complete\",\n  \"status\": \"complete\","),
                Utf8WithoutBom);
            rejected += Rejects(output) ? 1 : 0;
            File.WriteAllText(marker, canonicalMarker, Utf8WithoutBom);

            File.WriteAllText(
                marker,
                canonicalMarker.Replace(
                    "analysis/TVTime-Recovered-Data.html",
                    "analysis/synthetic-wrong-name.html"),
                Utf8WithoutBom);
            rejected += Rejects(output) ? 1 : 0;
            File.WriteAllText(marker, canonicalMarker, Utf8WithoutBom);

            File.WriteAllText(
                marker,
                canonicalMarker.Replace(
                    "\"contract\": \"tvtime-source-snapshot-v0.2\"",
                    "\"contract\": \"synthetic-invalid-contract\""),
                Utf8WithoutBom);
            rejected += Rejects(output) ? 1 : 0;
            File.WriteAllText(marker, canonicalMarker, Utf8WithoutBom);

            File.WriteAllText(
                marker,
                canonicalMarker.Replace("\"files_extracted\": 1", "\"files_extracted\": 2"),
                Utf8WithoutBom);
            rejected += Rejects(output) ? 1 : 0;
            File.WriteAllText(marker, canonicalMarker, Utf8WithoutBom);

            var extraRaw = Path.Combine(
                output, "TVTime-Extraction", "raw", "AppDomain-com.tozelabs.tvshowtime",
                "synthetic-extra.db");
            File.WriteAllText(extraRaw, "synthetic", Utf8WithoutBom);
            rejected += Rejects(output) ? 1 : 0;
            File.Delete(extraRaw);

            File.WriteAllText(marker, "{not json", Utf8WithoutBom);
            try
            {
                using var accepted = RecoveryOutputValidator.ValidateCompletedOutput(output);
                throw new InvalidOperationException("Malformed recovery_state.json was accepted.");
            }
            catch (RecoveryUserException error)
            {
                Require(error.ReferenceCode == "output_validation_failed");
                rejected++;
            }
            File.WriteAllText(marker, canonicalMarker, Utf8WithoutBom);

            Require(rejected == 8);
            Console.WriteLine("Windows output validator: valid output accepted; 8 tamper cases rejected");
            return 0;
        }
        finally
        {
            if (Path.GetFileName(temporaryRoot).StartsWith(
                    "tvtime-windows-validator-", StringComparison.Ordinal))
                Directory.Delete(temporaryRoot, recursive: true);
        }
    }

    // Runs the app's own coordinator, process launch, pipes, and validator against the real
    // recovery engine with invented sources.
    private static async Task<int> RecoverFixturesAsync(string helper, string fixtures)
    {
        var recovery = new RecoveryCoordinator(helper);
        // This password belongs to the invented backup in tests/cross_platform_fixtures.py.
        const string backupPassword = "synthetic passphrase";
        foreach (var (kind, name, password) in new[]
        {
            ("tvtime_official_export", "export.zip", string.Empty),
            ("android_legacy_backup", "android.ab", string.Empty),
            ("android_preserved_snapshot", "snapshot", string.Empty),
            ("ios_encrypted_backup", "ios-backup", backupPassword),
        })
        {
            var output = PrivateRecoveryStore.FreshOutput(fixtures);
            var steps = new HashSet<RecoveryStep>();
            using var accepted = await recovery.RecoverAsync(
                kind, Path.Combine(fixtures, "sources", name), output, password,
                update => steps.Add(update.Step), CancellationToken.None);
            Require(File.Exists(accepted.MarkdownReport));
            Require(File.Exists(accepted.HtmlReport));
            Require(File.Exists(accepted.TrackerImport));
            Require(accepted.PdfReport is null || File.Exists(accepted.PdfReport));
            Require(accepted.Summary.HasRecords);
            Require(steps.Contains(RecoveryStep.Copying) && steps.Contains(RecoveryStep.Verifying));
            Console.WriteLine($"Windows app recovery completed: {kind}");
        }

        try
        {
            using var accepted = await recovery.RecoverAsync(
                "android_legacy_backup",
                Path.Combine(fixtures, "sources", "android-encrypted.ab"),
                PrivateRecoveryStore.FreshOutput(fixtures),
                string.Empty,
                static _ => { },
                CancellationToken.None);
            throw new InvalidOperationException("An unsupported synthetic source was accepted.");
        }
        catch (RecoveryUserException error)
        {
            Require(error.ReferenceCode == "unsupported_schema");
        }

        try
        {
            using var accepted = await recovery.RecoverAsync(
                "ios_encrypted_backup",
                Path.Combine(fixtures, "sources", "ios-backup"),
                PrivateRecoveryStore.FreshOutput(fixtures),
                "not " + backupPassword,
                static _ => { },
                CancellationToken.None);
            throw new InvalidOperationException("A wrong synthetic password was accepted.");
        }
        catch (RecoveryUserException error)
        {
            Require(error.ReferenceCode == "backup_password_rejected");
        }

        using var cancelled = new CancellationTokenSource();
        var updates = 0;
        var cancelledOutput = PrivateRecoveryStore.FreshOutput(fixtures);
        try
        {
            using var accepted = await recovery.RecoverAsync(
                "tvtime_official_export",
                Path.Combine(fixtures, "sources", "export.zip"),
                cancelledOutput,
                string.Empty,
                _ =>
                {
                    // The second update comes from the running helper, not from the app.
                    if (++updates == 2) cancelled.Cancel();
                },
                cancelled.Token);
            throw new InvalidOperationException("A cancelled synthetic recovery was accepted.");
        }
        catch (OperationCanceledException)
        {
            Require(updates >= 2);
        }
        // By now the helper has exited or been ended, so nothing can still finish this recovery.
        Require(!File.Exists(Path.Combine(
            cancelledOutput, "TVTime-Extraction", "analysis", "recovery_state.json")));
        Console.WriteLine(
            "Windows app recovery: unsupported source and wrong password refused; "
            + "cancelled run left no completed report");
        return 0;
    }

    private static void RequireFailureMessages()
    {
        foreach (var code in new[]
        {
            "invalid_input", "insufficient_space", "output_exists", "unsafe_path",
            "backup_unencrypted", "backup_unfinished", "app_data_missing", "source_changed",
            "unsupported_schema", "backup_password_rejected", "partial_extraction",
            "recovery_failed",
            "unsupported_schema_table",
            "unsupported_schema_columns",
            "unsupported_schema_values",
            "unsupported_schema_text",
            "unsupported_schema_size",
            "unsupported_schema_complexity",
            "unsupported_schema_output_size",
            "unsupported_schema_accounts",
            "unsupported_schema_unreadable",
            "unsupported_schema_error_replies",
            "unsupported_schema_unknown_data",
            "unsupported_schema_unknown_url_cache",
            "unsupported_schema_report",
        })
        {
            var failure = RecoveryCoordinator.SafeFailure(code);
            Require(failure.ReferenceCode == code && failure.SafeMessage.Length > 0);
        }
        Require(
            RecoveryCoordinator.SafeFailure("synthetic-private-value").ReferenceCode ==
            "unrecognized_failure");
    }

    private static void RequireProgressAndFailureWords()
    {
        foreach (var (stage, step) in new[]
        {
            ("extraction", RecoveryStep.Copying),
            ("analysis", RecoveryStep.Reading),
            ("report", RecoveryStep.Building),
            ("complete", RecoveryStep.Verifying),
            ("synthetic-new-stage", RecoveryStep.Checking),
        })
            Require(RecoveryProgress.StepFor(stage) == step);

        var password = RecoveryFailureText.For(
            RecoveryCoordinator.SafeFailure("backup_password_rejected"));
        Require(password.Title == "That password didn't open it" && password.AnotherBackupMayHelp);
        var space = RecoveryFailureText.For(RecoveryCoordinator.SafeFailure("insufficient_space"));
        Require(!space.AnotherBackupMayHelp && !space.ShowsOpenProblem);
        foreach (var code in new[] { "unsupported_schema", "unsupported_schema_table" })
        {
            var unsupported = RecoveryFailureText.For(RecoveryCoordinator.SafeFailure(code));
            Require(unsupported.Title == "We can't read this TV Time data yet");
            Require(unsupported.AnotherBackupMayHelp && unsupported.ShowsOpenProblem);
        }
        var noHistory = RecoveryFailureText.For(
            RecoveryCoordinator.SafeFailure("unsupported_schema_error_replies"));
        Require(noHistory.Title == "There's no watch history in this source");
        Require(noHistory.AnotherBackupMayHelp && !noHistory.ShowsOpenProblem);
        Require(RecoveryFailureText.Cancelled.ReferenceCode == "cancelled");
        Require(RecoveryFailureText.Unrecognized.ReferenceCode == "unrecognized_failure");
    }

    // Invented backups in both property list formats, as the find button would meet them.
    private static void RequireBackupCatalog(string temporaryRoot)
    {
        const string tvTime = "com.tozelabs.tvshowtime";
        var folder = Path.Combine(temporaryRoot, "backups");
        var older = InventedBackup(
            folder, "older", "Synthetic Phone", "2026-01-02T03:04:05Z", new[] { "app.one", tvTime });
        InventedBackup(
            folder, "newer-without", "Synthetic Tablet", "2026-05-02T03:04:05Z", new[] { "app.one" });
        InventedBackup(
            folder, "unencrypted", "Synthetic Phone", "2026-06-02T03:04:05Z", new[] { tvTime },
            encrypted: false);
        InventedBackup(
            folder, "unfinished", "Synthetic Phone", "2026-06-03T03:04:05Z", new[] { tvTime },
            state: "new");
        var damaged = InventedBackup(
            folder, "damaged", "Synthetic Phone", "2026-07-02T03:04:05Z", new[] { tvTime });
        File.WriteAllText(Path.Combine(damaged, "Info.plist"), "<plist><dict><key>", Utf8WithoutBom);
        Directory.CreateDirectory(Path.Combine(folder, "not-a-backup"));

        var found = BackupCatalog.Find(new[] { folder, folder, Path.Combine(folder, "missing") });
        Require(found.Count == 5);
        Require(found[0].Path == older && found[0].Name == "Synthetic Phone");
        Require(found[0].TVTime == TVTimePresence.Listed);
        Require(found[0].Readiness == BackupReadiness.Ready);
        Require(found[0].BackedUpAt == new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
        // A damaged list hides nothing. It only means the app can't say what is inside.
        Require(found[1].Path == damaged && found[1].TVTime == TVTimePresence.Unknown);
        Require(found[1].DeviceName is null && found[1].CanBeRead);
        Require(found[2].TVTime == TVTimePresence.NotListed);
        Require(found[3].Readiness == BackupReadiness.Unfinished && !found[3].CanBeRead);
        Require(found[4].Readiness == BackupReadiness.NotEncrypted && !found[4].CanBeRead);

        // A person can also open the backup itself.
        Require(BackupCatalog.Find(new[] { older }).Single().Path == older);

        // The same values in the binary format, as Python's plistlib writes them.
        File.WriteAllBytes(
            Path.Combine(older, "Info.plist"), Convert.FromBase64String(BinaryInformation));
        var binary = BackupCatalog.Find(new[] { older }).Single();
        Require(binary.Name == "Synthetic Téléphone" && binary.TVTime == TVTimePresence.Listed);
        Require(binary.BackedUpAt == new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));

        // Many items can point at one long text. None of it is read, and nothing slows down.
        File.WriteAllBytes(Path.Combine(older, "Info.plist"), RepeatedTextPropertyList());
        Require(BackupCatalog.Find(new[] { older }).Single().TVTime == TVTimePresence.NotListed);

        // A negative 8-byte binary count must be rejected as damaged, not treated as an empty list.
        File.WriteAllBytes(Path.Combine(older, "Info.plist"), NegativeCountPropertyList());
        Require(BackupCatalog.Find(new[] { older }).Single().TVTime == TVTimePresence.Unknown);

        Require(BackupCatalog.UsualFolders().Count == 2);
        Require(BackupCatalog.ProblemWith(new[] { folder, Path.Combine(folder, "missing") }) ==
            FolderProblem.None);
        Console.WriteLine("Windows backup list: 5 invented backups found and put in order");
    }

    // {"Installed Applications": [one 1,000,000-character text, 50,000 times]}
    private static byte[] RepeatedTextPropertyList()
    {
        const int items = 50_000;
        const int length = 1_000_000;
        using var stream = new MemoryStream();
        var offsets = new List<int>();
        void Begin() => offsets.Add((int)stream.Position);
        void WriteNumber(int value) => stream.Write(new[]
        {
            (byte)0x12, (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value,
        });
        stream.Write("bplist00"u8);
        Begin();
        stream.Write(new byte[] { 0xD1, 1, 2 });
        Begin();
        stream.Write(new byte[] { 0x5F, 0x10, 22 });
        stream.Write("Installed Applications"u8);
        Begin();
        stream.WriteByte(0xAF);
        WriteNumber(items);
        stream.Write(Enumerable.Repeat((byte)3, items).ToArray());
        Begin();
        stream.WriteByte(0x5F);
        WriteNumber(length);
        stream.Write(Enumerable.Repeat((byte)'a', length).ToArray());
        var table = (int)stream.Position;
        foreach (var offset in offsets) stream.Write(BigEndian(offset, 4));
        stream.Write(new byte[] { 0, 0, 0, 0, 0, 0, 4, 1 });
        stream.Write(BigEndian(offsets.Count, 8));
        stream.Write(BigEndian(0, 8));
        stream.Write(BigEndian(table, 8));
        return stream.ToArray();

        static byte[] BigEndian(long value, int size) =>
            Enumerable.Range(0, size)
                .Select(index => (byte)(value >> (8 * (size - 1 - index))))
                .ToArray();
    }

    // {"Installed Applications": <array with malformed 8-byte count 0xFFFFFFFFFFFFFFFF>}
    private static byte[] NegativeCountPropertyList()
    {
        using var stream = new MemoryStream();
        var offsets = new List<int>();
        void Begin() => offsets.Add((int)stream.Position);
        stream.Write("bplist00"u8);
        Begin();
        stream.Write(new byte[] { 0xD1, 1, 2 });
        Begin();
        stream.Write(new byte[] { 0x5F, 0x10, 22 });
        stream.Write("Installed Applications"u8);
        Begin();
        stream.Write(new byte[] { 0xAF, 0x13, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF });
        var table = (int)stream.Position;
        foreach (var offset in offsets) stream.Write(BigEndian(offset, 4));
        stream.Write(new byte[] { 0, 0, 0, 0, 0, 0, 4, 1 });
        stream.Write(BigEndian(offsets.Count, 8));
        stream.Write(BigEndian(0, 8));
        stream.Write(BigEndian(table, 8));
        return stream.ToArray();

        static byte[] BigEndian(long value, int size) =>
            Enumerable.Range(0, size)
                .Select(index => (byte)(value >> (8 * (size - 1 - index))))
                .ToArray();
    }

    private static string InventedBackup(
        string folder,
        string name,
        string device,
        string date,
        string[] applications,
        bool encrypted = true,
        string state = "finished")
    {
        var backup = Path.Combine(folder, name);
        Directory.CreateDirectory(backup);
        var listed = string.Concat(applications.Select(value => $"<string>{value}</string>"));
        WritePropertyList(
            Path.Combine(backup, "Info.plist"),
            "<key>Applications</key><dict><key>app.one</key><dict><key>Device Name</key>" +
            "<string>Nested value</string></dict></dict>" +
            $"<key>Device Name</key><string>{device}</string>" +
            $"<key>Installed Applications</key><array>{listed}</array>" +
            $"<key>Last Backup Date</key><date>{date}</date>");
        WritePropertyList(
            Path.Combine(backup, "Manifest.plist"),
            $"<key>IsEncrypted</key><{(encrypted ? "true" : "false")}/>");
        WritePropertyList(
            Path.Combine(backup, "Status.plist"),
            $"<key>SnapshotState</key><string>{state}</string>");
        File.WriteAllText(Path.Combine(backup, "Manifest.db"), "synthetic", Utf8WithoutBom);
        return backup;
    }

    private static void WritePropertyList(string path, string entries) =>
        File.WriteAllText(
            path,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" " +
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
            $"<plist version=\"1.0\">\n<dict>\n{entries}\n</dict>\n</plist>\n",
            Utf8WithoutBom);

    private static void RequireDriveProtectionRules()
    {
        var protectedDrive = DriveProtection.FromPropertyValue(1);
        Require(DriveProtection.Warning(protectedDrive) is null);
        Require(DriveProtection.AllowsRecovery(protectedDrive, acceptedUnprotected: false));
        foreach (var value in new[] { -1, 0, 2, 3, 4, 5, 6, 7, 8 })
        {
            var state = DriveProtection.FromPropertyValue(value);
            Require(DriveProtection.Warning(state) is { Length: > 0 });
            Require(!DriveProtection.AllowsRecovery(state, acceptedUnprotected: false));
            Require(DriveProtection.AllowsRecovery(state, acceptedUnprotected: true));
        }
        // Hosted runners rarely have BitLocker. This proves the lookup itself runs without
        // administrator rights and without throwing.
        var systemDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        Console.WriteLine($"Drive protection lookup returned: {DriveProtection.Read(systemDrive)}");
    }

    private static void RequireArtifactContractLimits()
    {
        Require(RecoveryArtifactContract.MaximumStateBytes == 64L * 1024);
        Require(RecoveryArtifactContract.MaximumSummaryBytes == 16L * 1024 * 1024);
        Require(RecoveryArtifactContract.MaximumGeneratedArtifactBytes == 64L * 1024 * 1024);
        Require(RecoveryArtifactContract.MaximumInventoryBytes == 256L * 1024 * 1024);
        Require(RecoveryArtifactContract.MaximumDomainsBytes == 32L * 1024);
        Require(
            RecoveryArtifactContract.MaximumBytesFor("extraction_run_state") ==
            RecoveryArtifactContract.MaximumStateBytes);
        Require(
            RecoveryArtifactContract.MaximumBytesFor("extraction_inventory") ==
            RecoveryArtifactContract.MaximumInventoryBytes);
        Require(
            RecoveryArtifactContract.MaximumBytesFor("analysis_summary") ==
            RecoveryArtifactContract.MaximumSummaryBytes);
        Require(
            RecoveryArtifactContract.MaximumBytesFor("markdown_report") ==
            RecoveryArtifactContract.MaximumGeneratedArtifactBytes);
    }

    private static string CreateValidOutput(
        string temporaryRoot,
        bool useLegacyInventoryPath = false)
    {
        var output = Path.Combine(
            temporaryRoot,
            useLegacyInventoryPath ? "legacy-output" : "output");
        var extraction = Path.Combine(output, "TVTime-Extraction");
        Directory.CreateDirectory(Path.Combine(extraction, "metadata"));
        Directory.CreateDirectory(Path.Combine(extraction, "analysis"));
        Directory.CreateDirectory(Path.Combine(extraction, "manifest"));
        var rawDomain = Path.Combine(extraction, "raw", "AppDomain-com.tozelabs.tvshowtime");
        var rawDocuments = Path.Combine(rawDomain, "=Synthetic");
        Directory.CreateDirectory(rawDocuments);
        var rawPayload = Encoding.UTF8.GetBytes("synthetic-private-database\n");
        var rawHash = Convert.ToHexString(SHA256.HashData(rawPayload)).ToLowerInvariant();
        File.WriteAllBytes(Path.Combine(rawDocuments, "DioCache.db"), rawPayload);
        var inventoryPayload = Encoding.UTF8.GetBytes(
            "file_id,domain,relative_path,declared_size,actual_size,size_match,mtime,sha256\r\n" +
            $"{new string('0', 40)},AppDomain-com.tozelabs.tvshowtime," +
            $"{(useLegacyInventoryPath ? "=Synthetic/DioCache.db" : "./=Synthetic/DioCache.db")}," +
            $"{rawPayload.Length},{rawPayload.Length},True,,{rawHash}\r\n");

        var bindings = new List<Dictionary<string, object>>();
        foreach (var (identifier, relativePath) in RecoveryArtifactContract.RequiredArtifacts)
        {
            var path = Path.Combine(
                extraction, relativePath.Replace('/', Path.DirectorySeparatorChar));
            var payload = identifier == "extraction_inventory"
                ? inventoryPayload
                : Encoding.UTF8.GetBytes($"synthetic:{identifier}\n");
            File.WriteAllBytes(path, payload);
            bindings.Add(new Dictionary<string, object>
            {
                ["id"] = identifier,
                ["relative_path"] = relativePath,
                ["bytes"] = payload.Length,
                ["sha256"] = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant(),
            });
        }

        var state = new Dictionary<string, object?>
        {
            ["schema_version"] = 2,
            ["contract"] = "tvtime-recovery-state-v0.2",
            ["status"] = "complete",
            ["completed_utc"] = "2000-01-01T00:00:00+00:00",
            ["pdf"] = new Dictionary<string, object?>
            {
                ["status"] = "omitted",
                ["artifact_id"] = null,
            },
            ["source_snapshot"] = new Dictionary<string, object>
            {
                ["contract"] = "tvtime-source-snapshot-v0.2",
                ["inventory"] = new Dictionary<string, object>
                {
                    ["bytes"] = bindings.Single(item =>
                        (string)item["id"] == "extraction_inventory")["bytes"],
                    ["sha256"] = bindings.Single(item =>
                        (string)item["id"] == "extraction_inventory")["sha256"],
                },
                ["raw_tree"] = new Dictionary<string, object>
                {
                    ["files"] = 1,
                    ["bytes"] = rawPayload.Length,
                    ["sha256"] = RawTreeDigest(rawPayload.Length, rawHash),
                },
            },
            ["aggregates"] = new Dictionary<string, object>
            {
                ["extraction"] = new Dictionary<string, object>
                {
                    ["files_expected"] = 1,
                    ["files_extracted"] = 1,
                    ["bytes_extracted"] = rawPayload.Length,
                    ["selected_declared_bytes"] = rawPayload.Length,
                    ["size_discrepancy_count"] = 0,
                },
                ["analysis"] = new Dictionary<string, object>
                {
                    ["series_library"] = 0,
                    ["watched_movies"] = 0,
                    ["movie_watchlist"] = 0,
                    ["favorite_shows"] = 0,
                    ["favorite_movies"] = 0,
                    ["watch_events"] = 0,
                    ["watch_events_with_titles"] = 0,
                    ["episode_cache_unique"] = 0,
                    ["parser_status"] = "empty",
                },
                ["report"] = new Dictionary<string, object>
                {
                    ["image_cache_references"] = 0,
                    ["trailer_references"] = 0,
                    ["media_urls"] = 0,
                    ["pdf_status"] = "omitted",
                    ["pdf_omission_reason"] = "Synthetic renderer omission.",
                },
            },
            ["artifacts"] = bindings,
        };
        File.WriteAllText(
            Path.Combine(extraction, "analysis", "recovery_state.json"),
            JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true }),
            Utf8WithoutBom);
        return output;
    }

    private static string RawTreeDigest(int byteSize, string rawHash)
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        digest.AppendData("tvtime-raw-tree-digest-v0.2\0"u8);
        var path = Encoding.UTF8.GetBytes(
            "AppDomain-com.tozelabs.tvshowtime/=Synthetic/DioCache.db");
        Span<byte> size = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(size, (ulong)path.Length);
        digest.AppendData(size);
        digest.AppendData(path);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(size, (ulong)byteSize);
        digest.AppendData(size);
        digest.AppendData(Convert.FromHexString(rawHash));
        return Convert.ToHexString(digest.GetHashAndReset()).ToLowerInvariant();
    }

    private static bool Rejects(string output)
    {
        try
        {
            using var accepted = RecoveryOutputValidator.ValidateCompletedOutput(output);
            return false;
        }
        catch
        {
            return true;
        }
    }

    private static void RequireCancellation(string output)
    {
        try
        {
            using var accepted = RecoveryOutputValidator.ValidateCompletedOutput(
                output,
                new CancellationToken(canceled: true));
            throw new InvalidOperationException("A cancelled synthetic validation was accepted.");
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("A synthetic validator check failed.");
    }
}
