namespace TVTimeRecovery.Windows;

internal enum TVTimePresence
{
    Listed,
    Unknown,
    NotListed,
}

internal enum BackupReadiness
{
    Ready,
    Unknown,
    NotEncrypted,
    Unfinished,
}

// One backup, as the screen shows it. A device name or a date never reaches a diagnostic, a
// reference code, or a recovery folder.
internal sealed record BackupCandidate(
    string Path,
    string? DeviceName,
    DateTimeOffset? BackedUpAt,
    TVTimePresence TVTime,
    BackupReadiness Readiness)
{
    internal bool CanBeRead => Readiness is BackupReadiness.Ready or BackupReadiness.Unknown;

    internal string Name => DeviceName ?? "iPhone or iPad backup";

    internal string Detail
    {
        get
        {
            var date = BackedUpAt is { } value
                ? $"Backed up on {value.ToLocalTime():f}"
                : "Backup date unknown";
            return Readiness switch
            {
                BackupReadiness.NotEncrypted => $"{date}. It isn't encrypted, so the app can't read it.",
                BackupReadiness.Unfinished => $"{date}. This backup didn't finish.",
                _ => TVTime switch
                {
                    TVTimePresence.Listed => $"{date}. TV Time is listed in this one.",
                    TVTimePresence.NotListed => $"{date}. TV Time isn't listed in this one.",
                    _ => $"{date}.",
                },
            };
        }
    }
}

// Why a search found nothing, when the folder itself is the reason.
internal enum FolderProblem
{
    None,
    Link,
    Unreadable,
}

// Finds backups and says which one to try first. What a backup says about itself is only a hint, so
// a missing or unusual list never hides a backup from the person who owns it.
internal static class BackupCatalog
{
    private const string TVTimeBundleIdentifier = "com.tozelabs.tvshowtime";
    private const int MaximumBackups = 200;
    private const int MaximumNameLength = 80;

    // Apple Devices and iTunes from the Microsoft Store use the first folder. iTunes from Apple's
    // own site uses the second.
    internal static IReadOnlyList<string> UsualFolders()
    {
        var folders = new List<string>();
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (profile.Length > 0)
            folders.Add(System.IO.Path.Combine(profile, "Apple", "MobileSync", "Backup"));
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (roaming.Length > 0)
            folders.Add(System.IO.Path.Combine(roaming, "Apple Computer", "MobileSync", "Backup"));
        return folders;
    }

    // Each folder may be a backup itself, or hold several. Best first.
    internal static IReadOnlyList<BackupCandidate> Find(IEnumerable<string> folders)
    {
        var found = new Dictionary<string, BackupCandidate>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in folders)
        {
            foreach (var path in BackupsAt(folder))
            {
                if (found.Count >= MaximumBackups) break;
                found.TryAdd(path, Describe(path));
            }
        }
        return found.Values
            .OrderByDescending(backup => backup.CanBeRead)
            .ThenBy(backup => backup.TVTime)
            .ThenByDescending(backup => backup.BackedUpAt ?? DateTimeOffset.MinValue)
            .ThenBy(backup => backup.Path, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    // The app and the engine never follow a link. Someone who moved their backups to another drive
    // that way has to pick the real folder, so they need to be told.
    internal static FolderProblem ProblemWith(IEnumerable<string> folders)
    {
        var worst = FolderProblem.None;
        foreach (var folder in folders)
        {
            if (HasReparseAncestor(folder)) return FolderProblem.Link;
            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(folder);
            }
            catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException)
            {
                continue;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                worst = FolderProblem.Unreadable;
                continue;
            }
            if ((attributes & FileAttributes.ReparsePoint) != 0) return FolderProblem.Link;
            try
            {
                foreach (var child in Directory.EnumerateDirectories(folder))
                {
                    if (Attributes(child) is { } value && (value & FileAttributes.ReparsePoint) != 0)
                        return FolderProblem.Link;
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                worst = FolderProblem.Unreadable;
            }
        }
        return worst;
    }

    private static IEnumerable<string> BackupsAt(string folder)
    {
        try
        {
            var root = System.IO.Path.GetFullPath(folder);
            if (IsBackup(root)) return new[] { root };
            if (!IsOrdinaryDirectory(root)) return Array.Empty<string>();
            return Directory.EnumerateDirectories(root).Where(IsBackup).ToArray();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            ArgumentException or NotSupportedException)
        {
            return Array.Empty<string>();
        }
    }

    private static BackupCandidate Describe(string path)
    {
        var information = PropertyListFile.Read(
            System.IO.Path.Combine(path, "Info.plist"),
            "Device Name", "Last Backup Date", "Installed Applications");
        var presence = information.GetValueOrDefault("Installed Applications") is List<string> apps
            ? apps.Contains(TVTimeBundleIdentifier)
                ? TVTimePresence.Listed
                : TVTimePresence.NotListed
            : TVTimePresence.Unknown;
        return new BackupCandidate(
            path,
            DisplayName(information.GetValueOrDefault("Device Name") as string),
            information.GetValueOrDefault("Last Backup Date") as DateTimeOffset?,
            presence,
            ReadinessOf(path));
    }

    private static BackupReadiness ReadinessOf(string path)
    {
        var encrypted = PropertyListFile.Read(
            System.IO.Path.Combine(path, "Manifest.plist"), "IsEncrypted")
            .GetValueOrDefault("IsEncrypted") as bool?;
        if (encrypted == false) return BackupReadiness.NotEncrypted;
        var state = PropertyListFile.Read(
            System.IO.Path.Combine(path, "Status.plist"), "SnapshotState")
            .GetValueOrDefault("SnapshotState") as string;
        if (state is not null &&
            !string.Equals(state.Trim(), "finished", StringComparison.OrdinalIgnoreCase))
            return BackupReadiness.Unfinished;
        return encrypted is null || state is null ? BackupReadiness.Unknown : BackupReadiness.Ready;
    }

    private static string? DisplayName(string? value)
    {
        if (value is null) return null;
        var name = new string(value.Where(character => !char.IsControl(character)).ToArray()).Trim();
        if (name.Length == 0) return null;
        return name.Length <= MaximumNameLength ? name : name[..MaximumNameLength];
    }

    private static bool IsBackup(string path) =>
        IsOrdinaryDirectory(path) &&
        IsOrdinaryFile(System.IO.Path.Combine(path, "Manifest.plist")) &&
        IsOrdinaryFile(System.IO.Path.Combine(path, "Manifest.db"));

    private static bool IsOrdinaryDirectory(string path) =>
        !HasReparseAncestor(path) &&
        Attributes(path) is { } value &&
        (value & FileAttributes.Directory) != 0 && (value & FileAttributes.ReparsePoint) == 0;

    private static bool HasReparseAncestor(string path)
    {
        try
        {
            for (var parent = Directory.GetParent(System.IO.Path.GetFullPath(path));
                parent is not null;
                parent = parent.Parent)
            {
                if (parent.Parent is null) break;
                if (Attributes(parent.FullName) is { } value &&
                    (value & FileAttributes.ReparsePoint) != 0)
                    return true;
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            ArgumentException or NotSupportedException)
        {
            return false;
        }
        return false;
    }

    private static bool IsOrdinaryFile(string path) =>
        Attributes(path) is { } value &&
        (value & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;

    private static FileAttributes? Attributes(string path)
    {
        try
        {
            return File.GetAttributes(path);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
