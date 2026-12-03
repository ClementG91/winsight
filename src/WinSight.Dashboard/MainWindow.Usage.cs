using System.Windows;
using System.Windows.Automation;

using WinSight.Application;
using WinSight.Core;
using WinSight.NetUsage;
using WinSight.Reporting;

namespace WinSight.Dashboard;

/// <summary>
/// The network usage tool: its period, its chart, and one application followed over time.
/// </summary>
public partial class MainWindow
{
    private const string UsageCommand = CliContract.UsageVerb;
    private static readonly int[] UsagePeriods = [1, 7, 30, UsagePeriod.MaxDays];

    private NetworkUsageScan? _usage;
    // Every application over time. Windows answers it slice by slice, so it is read once, on demand,
    // and kept for the applications selected afterwards.
    private AppTimelines? _usageTimelines;
    private AppUsage? _usageApp;

    private int SelectedUsageDays => UsagePeriodPicker.SelectedValue is int days ? days : Adapters.DefaultUsageDays;

    private static bool IsUsage(DashboardTool tool) => tool.Command == UsageCommand;

    private async Task ScanUsageAsync(CancellationToken cancellationToken)
    {
        var days = SelectedUsageDays;
        var scan = await Task.Run(() => Adapters.NetworkUsage(days, cancellationToken), cancellationToken);
        ForgetUsage();
        _usage = scan;
        // Nothing in these reports is flagged, so the filter would only hide everything.
        _reportCache.Store(scan.Reports, flaggedOnly: false);
        _reportCache.Store(scan.Reports, flaggedOnly: true);
    }

    private void ForgetUsage()
    {
        _usage = null;
        _usageTimelines = null;
        _usageApp = null;
    }

    private void ShowUsagePanel(DashboardTool tool)
    {
        var usage = IsUsage(tool);
        UsagePanel.Visibility = usage ? Visibility.Visible : Visibility.Collapsed;
        FlaggedOnly.Visibility = usage || IsChanges(tool) ? Visibility.Hidden : Visibility.Visible;
        if (!usage)
        {
            return;
        }
        var days = SelectedUsageDays;
        UsagePeriodPicker.ItemsSource = UsagePeriods
            .Select(choice => KeyValuePair.Create(
                choice, choice == 1 ? Text["UsagePeriodToday"] : Text.Format("UsagePeriodDays", choice)))
            .ToList();
        UsagePeriodPicker.SelectedValue = days;
        DrawUsage();
    }

    /// <summary>Draws the chart for the followed application, or for all of them.</summary>
    private void DrawUsage()
    {
        UsageChartPanel.Visibility = _usage is null ? Visibility.Collapsed : Visibility.Visible;
        if (_usage?.History is not { } history)
        {
            return;
        }

        var followed = _usageTimelines is null ? null : _usageApp;
        var points = followed is null ? history.Timeline : _usageTimelines!.Of(followed.Id);
        var total = points.Aggregate(default(UsageAmount), (sum, point) => sum + point.Amount);
        var name = followed is null
            ? Text["UsageAllApps"]
            : UsageAppName(followed);
        UsageTitle.Text = Text.Format("UsageChartTitle", name, DashboardFindingPresenter.UsageVolumes(total, Text));
        UsageAllAppsButton.IsEnabled = followed is not null;

        var hourly = history.Period.Hourly;
        UsageTrafficChart.Show(points, new UsageChartText(
            bytes => DashboardFindingPresenter.RoundBytes(bytes, Text),
            bucket => bucket.Start.ToString(hourly ? "t" : Text["UsageDayFormat"], Text.Culture)));
        AutomationProperties.SetName(
            UsageTrafficChart, Text.Format(hourly ? "UsageChartPerHour" : "UsageChartPerDay", UsageTitle.Text));
        UsageReadout.Text = Text["UsageReadoutHint"];

        var notes = new List<string>();
        if (history.ConnectionsWithTraffic > 1)
        {
            notes.Add(Text["UsageVpnNote"]);
        }
        if (!history.Apps.IsComplete || (followed is not null && _usageTimelines!.UnreadableWindows > 0))
        {
            notes.Add(Text["UsageIncompleteNote"]);
        }
        UsageNote.Text = string.Join(" ", notes);
        UsageNote.Visibility = notes.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private string UsageAppName(AppUsage app)
    {
        var apps = _usage!.Reports[0];
        var row = apps.Items.First(item => ReferenceEquals(_usage.AppOf(item), app));
        return UntrustedDisplayText.Neutralize(DashboardFindingPresenter.Present(apps.Tool, row, Text).Title);
    }

    private void UsageTrafficChart_CurrentChanged(object? sender, UsagePoint? point) =>
        UsageReadout.Text = point is null || _usage is null
            ? Text["UsageReadoutHint"]
            : Text.Format(
                "UsageReadout",
                DashboardFindingPresenter.UsageMoment(point.Bucket.Start, _usage.History.Period.Hourly, Text),
                DashboardFindingPresenter.UsageVolumes(point.Amount, Text));

    /// <summary>
    /// Once the timelines are read, choosing a row is enough; before that it only offers to read them.
    /// </summary>
    private void FollowSelectedUsage(FindingView? finding)
    {
        OfferToFollow(_scanCancellation is null);
        var app = finding is null ? null : _usage?.AppOf(finding.Item);
        if (app is not null && _usageTimelines is not null)
        {
            _usageApp = app;
            DrawUsage();
        }
    }

    private void OfferToFollow(bool idle) =>
        UsageFollowButton.IsEnabled =
            idle && ResultsGrid.SelectedItem is FindingView finding && _usage?.AppOf(finding.Item) is not null;

    private void UsageAllAppsButton_Click(object sender, RoutedEventArgs e)
    {
        _usageApp = null;
        DrawUsage();
    }

    private async void UsageFollowButton_Click(object sender, RoutedEventArgs e)
    {
        if (_scanCancellation is not null
            || ToolPicker.SelectedItem is not DashboardTool tool
            || _usage is not { } usage
            || ResultsGrid.SelectedItem is not FindingView finding
            || usage.AppOf(finding.Item) is not { } app)
        {
            return;
        }

        if (_usageTimelines is null && !await ReadUsageTimelinesAsync(tool, usage.History))
        {
            return;
        }
        _usageApp = app;
        DrawUsage();
    }

    /// <returns>False when stopped or failed, which the window has then said.</returns>
    private async Task<bool> ReadUsageTimelinesAsync(DashboardTool tool, NetworkUsageHistory history)
    {
        using var cancellation = new CancellationTokenSource();
        _scanCancellation = cancellation;
        var summary = SummaryText.Text;
        SetScanningState(tool, scanning: true);
        ProgressText.Text = Text["UsageReadingTimelines"];
        try
        {
            var progress = new Progress<int>(percent =>
            {
                ScanProgressBar.IsIndeterminate = false;
                ScanProgressBar.Value = percent;
            });
            _usageTimelines = await Task.Run(
                () => NetworkUsageReader.CreateDefault().ReadAppTimelinesAsync(history, progress, cancellation.Token),
                cancellation.Token);
            ProgressText.Text = Text["ProgressComplete"];
            SummaryText.Text = summary;
            return true;
        }
        catch (OperationCanceledException)
        {
            ProgressText.Text = Text["ProgressCancelled"];
            SummaryText.Text = summary;
            return false;
        }
        catch (Exception ex)
        {
            ProgressText.Text = Text["UnexpectedError"];
            SummaryText.Text = Text.Format("ActionFailed", UntrustedDisplayText.Neutralize(ex.Message));
            return false;
        }
        finally
        {
            _scanCancellation = null;
            SetScanningState(tool, scanning: false);
        }
    }
}
