using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;

namespace TVTimeRecovery.Windows;

// Lists backups, each with its own button, wherever a person can pick another one.
internal static class BackupRows
{
    internal static void Fill(
        Panel panel, IEnumerable<BackupCandidate> backups, Action<BackupCandidate> choose)
    {
        panel.Children.Clear();
        foreach (var backup in backups) panel.Children.Add(Row(backup, choose));
    }

    private static Grid Row(BackupCandidate backup, Action<BackupCandidate> choose)
    {
        var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock
        {
            Text = backup.Name,
            TextWrapping = TextWrapping.Wrap,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
        });
        text.Children.Add(new TextBlock
        {
            Text = backup.Detail,
            TextWrapping = TextWrapping.Wrap,
        });
        var button = new Button
        {
            Content = "Use this one",
            VerticalAlignment = VerticalAlignment.Center,
        };
        AutomationProperties.SetName(button, $"Use {backup.Name}. {backup.Detail}");
        button.Click += (_, _) => choose(backup);
        Grid.SetColumn(button, 1);

        var row = new Grid { ColumnSpacing = 12 };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        row.Children.Add(text);
        row.Children.Add(button);
        return row;
    }
}
