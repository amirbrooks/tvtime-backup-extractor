namespace TVTimeRecovery.Windows;

internal static class WindowsExtendedPath
{
    private const string LocalPrefix = @"\\?\";

    // .NET file APIs accept long paths by themselves, but a direct CreateFileW call stops at 260
    // characters. Recovered files sit deep inside the app's own folder, so real backups pass that.
    internal static string For(string path)
    {
        if (path.StartsWith(@"\\", StringComparison.Ordinal)) return path;
        return LocalPrefix + Path.GetFullPath(path);
    }
}
