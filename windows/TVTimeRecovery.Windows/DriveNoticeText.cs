using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

// The same words on every screen that can start a recovery.
internal static class DriveNoticeText
{
    internal static void Show(InfoBar notice, DriveProtectionState state)
    {
        var warning = DriveProtection.Warning(state);
        notice.Title = "Drive encryption isn't confirmed";
        notice.Message = warning ?? string.Empty;
        notice.IsOpen = warning is not null;
    }
}
