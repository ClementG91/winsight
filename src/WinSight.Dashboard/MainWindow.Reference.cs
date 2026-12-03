using System.Windows;

using WinSight.Application;

namespace WinSight.Dashboard;

/// <summary>
/// The changes tool: what differs from the reference the user saved, and the button that saves it.
/// </summary>
public partial class MainWindow
{
    private const string ChangesCommand = ReportComparison.Tool;

    private static bool IsChanges(DashboardTool tool) => tool.Command == ChangesCommand;

    private async Task ScanChangesAsync(CancellationToken cancellationToken)
    {
        var progress = new Progress<ScanProgress>(UpdateProgress);
        var changes = await Task.Run(
            () => _reference.Changes(flaggedOnly: false, progress, cancellationToken), cancellationToken);
        // Every change is worth reading, the flagged ones come first, and a filter that is on by default
        // would show an empty list after an installation. So this view has none.
        _reportCache.Store(changes, flaggedOnly: false);
        _reportCache.Store(changes, flaggedOnly: true);
    }

    private void ShowReferencePanel(DashboardTool tool)
    {
        ReferencePanel.Visibility = IsChanges(tool) ? Visibility.Visible : Visibility.Collapsed;
        if (IsChanges(tool))
        {
            var (savedAt, unusable) = _reference.State();
            ReferenceStatus.Text = savedAt is { } moment
                ? Text.Format("ReferenceSavedAt", moment.ToLocalTime())
                : Text[unusable ? "ReferenceUnusable" : "ReferenceNone"];
        }
    }

    private async void ReferenceSaveButton_Click(object sender, RoutedEventArgs e)
    {
        if (_scanCancellation is not null || ToolPicker.SelectedItem is not DashboardTool tool)
        {
            return;
        }

        using var cancellation = new CancellationTokenSource();
        _scanCancellation = cancellation;
        SetScanningState(tool, scanning: true);
        ProgressText.Text = Text["ReferenceSaving"];
        string outcome;
        try
        {
            var progress = new Progress<ScanProgress>(UpdateProgress);
            var saved = await Task.Run(
                () => _reference.Save(progress, cancellation.Token), cancellation.Token);
            outcome = Text[saved is null ? "ReferenceSaveFailed" : "ReferenceSaved"];
            if (saved is not null)
            {
                // They were about the previous reference.
                _reportCache.Remove(tool, flaggedOnly: false);
                _reportCache.Remove(tool, flaggedOnly: true);
            }
        }
        catch (OperationCanceledException)
        {
            outcome = Text["ReferenceSaveStopped"];
        }
        catch (Exception ex)
        {
            outcome = Text.Format("ActionFailed", WinSight.Reporting.UntrustedDisplayText.Neutralize(ex.Message));
        }
        finally
        {
            _scanCancellation = null;
            SetScanningState(tool, scanning: false);
        }
        ShowToolContext(tool);
        SummaryText.Text = outcome;
    }
}
