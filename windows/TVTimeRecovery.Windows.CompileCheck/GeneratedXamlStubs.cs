using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

// The real WinUI XAML compiler generates these members on Windows. This
// compile-only partial keeps the handwritten C# checked against the actual
// locked Windows App SDK reference assemblies on non-Windows build hosts.
public partial class App
{
    private void InitializeComponent() { }
}

public sealed partial class MainWindow
{
    private readonly ProgressBar Searching = new();
    private readonly ScrollViewer PageScroller = new();
    private readonly StartView Start = new();
    private readonly HelpView Help = new();
    private readonly FoundBackupView Found = new();
    private readonly SourceView Source = new();
    private readonly RecoveryProgressView Progress = new();
    private readonly RecoveryResultView Result = new();
    private readonly RecoveryFailureView Failure = new();

    private void InitializeComponent() { }
}

public sealed partial class StartView
{
    private readonly InfoBar DriveNotice = new();
    private readonly Button FindButton = new();
    private readonly TextBlock EarlierNote = new();

    private void InitializeComponent() { }
}

public sealed partial class HelpView
{
    private readonly StackPanel NoBackupHelp = new();
    private readonly TextBlock NoBackupHeading = new();
    private readonly TextBlock SearchedNote = new();
    private readonly StackPanel DeletedAppHelp = new();
    private readonly TextBlock DeletedAppHeading = new();
    private readonly StackPanel PasswordHelp = new();
    private readonly TextBlock PasswordHeading = new();
    private readonly Button HelpBackButton = new();
    private readonly Button LookInFolderButton = new();
    private readonly Button LookAgainButton = new();

    private void InitializeComponent() { }
}

public sealed partial class FoundBackupView
{
    private readonly TextBlock HeadingText = new();
    private readonly InfoBar DriveNotice = new();
    private readonly TextBlock SelectedName = new();
    private readonly TextBlock SelectedDetail = new();
    private readonly StackPanel UnreadableNote = new();
    private readonly StackPanel UnlockPanel = new();
    private readonly PasswordBox BackupPassword = new();
    private readonly CheckBox SensitiveConfirmation = new();
    private readonly CheckBox UnprotectedDriveConfirmation = new();
    private readonly Button RecoverButton = new();
    private readonly Expander OtherBackupsExpander = new();
    private readonly StackPanel OtherBackups = new();
    private readonly Button LookInFolderButton = new();
    private readonly TextBlock FolderNote = new();
    private readonly Button FoundBackButton = new();

    private void InitializeComponent() { }
}

public sealed partial class SourceView
{
    private readonly TextBlock HeadingText = new();
    private readonly TextBlock GuidanceText = new();
    private readonly InfoBar DriveNotice = new();
    private readonly Button ChooseSourceButton = new();
    private readonly TextBlock SelectionStatus = new();
    private readonly PasswordBox SourcePassword = new();
    private readonly CheckBox SensitiveConfirmation = new();
    private readonly CheckBox UnprotectedDriveConfirmation = new();
    private readonly Button RecoverButton = new();

    private void InitializeComponent() { }
}

public sealed partial class RecoveryProgressView
{
    private readonly TextBlock GuidanceNote = new();
    private readonly ProgressBar StepProgress = new();
    private readonly StackPanel StepList = new();
    private readonly TextBlock StepNote = new();
    private readonly Button CancelButton = new();

    private void InitializeComponent() { }
}

public sealed partial class RecoveryResultView
{
    private readonly TextBlock HeadingText = new();
    private readonly TextBlock EmptyNote = new();
    private readonly VariableSizedWrapGrid Counts = new();
    private readonly InfoBar AccountNotice = new();
    private readonly StackPanel MainActions = new();
    private readonly Button OpenHtmlButton = new();
    private readonly InfoBar OpenProblem = new();
    private readonly InfoBar SizeDifferences = new();
    private readonly TextBlock KeepOriginalNote = new();
    private readonly Button OpenPdfButton = new();
    private readonly TextBlock PdfOmitted = new();
    private readonly StackPanel CountDetails = new();
    private readonly Button StartAgainButton = new();

    private void InitializeComponent() { }
}

public sealed partial class RecoveryFailureView
{
    private readonly TextBlock HeadingText = new();
    private readonly TextBlock MessageText = new();
    private readonly TextBlock ReferenceText = new();
    private readonly HyperlinkButton FollowProblemLink = new();
    private readonly StackPanel OtherBackupsPanel = new();
    private readonly StackPanel OtherBackups = new();
    private readonly Button TryAgainButton = new();

    private void InitializeComponent() { }
}
