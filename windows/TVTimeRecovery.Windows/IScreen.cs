using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;

namespace TVTimeRecovery.Windows;

internal interface IScreen
{
    // What a screen reader says as the screen appears: its heading, and any bad news with it.
    string Announcement { get; }

    void FocusFirst();
}

internal static class ScreenReader
{
    // A changed text is silent on its own, so the app says it. Nothing private is ever passed here
    // that isn't already on the screen.
    internal static void Say(FrameworkElement source, string text)
    {
        if (text.Length == 0) return;
        FrameworkElementAutomationPeer.CreatePeerForElement(source)?.RaiseNotificationEvent(
            AutomationNotificationKind.ActionCompleted,
            AutomationNotificationProcessing.ImportantMostRecent,
            text,
            "TVTimeRecoveryScreen");
    }
}
