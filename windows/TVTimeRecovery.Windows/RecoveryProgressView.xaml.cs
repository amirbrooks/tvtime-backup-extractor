using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

public sealed partial class RecoveryProgressView : UserControl
{
    private static readonly string[] Steps =
    {
        "Checking what you chose",
        "Copying what TV Time saved",
        "Reading your shows and films",
        "Putting your history together",
        "Checking the result",
    };

    private readonly List<TextBlock> _rows = new();
    private int _step = -1;

    internal event Action? CancelRequested;

    public RecoveryProgressView()
    {
        InitializeComponent();
        foreach (var step in Steps)
        {
            var row = new TextBlock { Text = step, TextWrapping = TextWrapping.Wrap };
            _rows.Add(row);
            StepList.Children.Add(row);
        }
    }

    internal void Begin()
    {
        _step = -1;
        CancelButton.IsEnabled = true;
        Update(new RecoveryProgress(RecoveryStep.Checking));
    }

    internal void Update(RecoveryProgress progress)
    {
        // The engine checks the source again after the password, so a step never moves back.
        var step = Math.Max(_step, (int)progress.Step);
        if (step != _step)
        {
            _step = step;
            for (var index = 0; index < _rows.Count; index++)
            {
                _rows[index].Text = index < step ? $"✓ {Steps[index]}" : Steps[index];
                _rows[index].Opacity = index > step ? 0.6 : 1;
                _rows[index].FontWeight = index == step
                    ? Microsoft.UI.Text.FontWeights.SemiBold
                    : Microsoft.UI.Text.FontWeights.Normal;
            }
            StepAnnouncement.Text = $"Step {step + 1} of {Steps.Length}";
        }
        var known = progress is { Current: not null, Total: > 0 } && (int)progress.Step == step;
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
        StepAnnouncement.Text = "Stopping safely. This can take a few seconds.";
    }

    internal void FocusFirst() => CancelButton.Focus(FocusState.Programmatic);

    private void Cancel_Click(object sender, RoutedEventArgs e) => CancelRequested?.Invoke();
}
