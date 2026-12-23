using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

public sealed partial class RecoveryProgressView : UserControl, IScreen
{
    private static readonly (RecoveryStep From, string Words)[] BackupSteps =
    {
        (RecoveryStep.Checking, "Checking what you chose"),
        (RecoveryStep.Copying, "Copying what TV Time saved"),
        (RecoveryStep.Reading, "Reading your shows and films"),
        (RecoveryStep.Building, "Putting your history together"),
        (RecoveryStep.Verifying, "Checking the result"),
    };

    // The engine reads an export or Android files in one go, so the app shows no finer steps.
    private static readonly (RecoveryStep From, string Words)[] FileSteps =
    {
        (RecoveryStep.Checking, "Checking what you chose"),
        (RecoveryStep.Copying, "Reading your shows and films"),
        (RecoveryStep.Verifying, "Checking the result"),
    };

    private readonly List<TextBlock> _rows = new();
    private (RecoveryStep From, string Words)[] _steps = BackupSteps;
    private int _step = -1;

    internal event Action? CancelRequested;

    public string Announcement => "Getting your shows back";

    public RecoveryProgressView()
    {
        InitializeComponent();
    }

    internal void Begin(bool fromBackup)
    {
        GuidanceNote.Text = fromBackup
            ? "Leave this window open and keep the PC awake. Nothing in your backup changes."
            : "Leave this window open and keep the PC awake. Nothing in your files changes.";
        _steps = fromBackup ? BackupSteps : FileSteps;
        _step = -1;
        _rows.Clear();
        StepList.Children.Clear();
        foreach (var (_, words) in _steps)
        {
            var row = new TextBlock { Text = words, TextWrapping = TextWrapping.Wrap };
            _rows.Add(row);
            StepList.Children.Add(row);
        }
        CancelButton.IsEnabled = true;
        Update(new RecoveryProgress(RecoveryStep.Checking));
    }

    internal void Update(RecoveryProgress progress)
    {
        var reported = Array.FindLastIndex(_steps, step => step.From <= progress.Step);
        // The engine checks the source again after the password, so a step never moves back.
        var current = Math.Max(_step, reported);
        if (current != _step)
        {
            _step = current;
            for (var index = 0; index < _rows.Count; index++)
            {
                var words = _steps[index].Words;
                _rows[index].Text = index < current ? $"✓ {words}" : words;
                _rows[index].Opacity = index > current ? 0.6 : 1;
                _rows[index].FontWeight = index == current
                    ? Microsoft.UI.Text.FontWeights.SemiBold
                    : Microsoft.UI.Text.FontWeights.Normal;
            }
            Say($"Step {current + 1} of {_steps.Length}", _steps[current].Words);
        }
        var known = progress is { Current: not null, Total: > 0 } && reported == current;
        StepProgress.IsIndeterminate = !known;
        if (known)
        {
            StepProgress.Maximum = progress.Total!.Value;
            StepProgress.Value = Math.Min(progress.Current!.Value, progress.Total.Value);
        }
    }

    internal void ShowStopping()
    {
        CancelButton.IsEnabled = false;
        Say("Stopping safely. This can take a few seconds.");
    }

    private void Say(string note, string? spokenDetail = null)
    {
        StepNote.Text = note;
        ScreenReader.Say(StepNote, spokenDetail is null ? note : $"{note}: {spokenDetail}");
    }

    public void FocusFirst() => CancelButton.Focus(FocusState.Programmatic);

    private void Cancel_Click(object sender, RoutedEventArgs e) => CancelRequested?.Invoke();
}
