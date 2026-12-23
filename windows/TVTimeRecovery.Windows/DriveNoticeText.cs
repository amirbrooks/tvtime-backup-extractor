using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

// The same words on every screen that can start a recovery.
internal static class DriveNoticeText
{
    internal static void Show(InfoBar notice, string? problem)
    {
        notice.Title = "Turn on drive encryption first";
        notice.Message = problem is null
            ? string.Empty
            : $"{problem} Reference: destination_unencrypted";
        notice.IsOpen = problem is not null;
    }
}
