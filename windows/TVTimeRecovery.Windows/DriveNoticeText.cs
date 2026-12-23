using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

// The same words on every screen that can start a recovery.
internal static class DriveNoticeText
{
    internal static void Show(
        InfoBar notice, DriveProtectionState state, bool onStartScreen = true)
    {
        var warning = DriveProtection.Warning(state, onStartScreen);
        notice.Title = state switch
        {
            DriveProtectionState.Off => "This PC's drive isn't encrypted",
            DriveProtectionState.Encrypting => "Drive encryption is still running",
            DriveProtectionState.Suspended => "Drive encryption is paused",
            _ => "Drive encryption isn't confirmed",
        };
        notice.Message = warning ?? string.Empty;
        notice.IsOpen = warning is not null;
    }
}
