using System.IO;
using System.Windows;
using System.Windows.Threading;

using WinSight.Application;
using WinSight.Attribution;
using WinSight.Firewall;
using WinSight.Reporting;

namespace WinSight.Dashboard;

/// <summary>
/// The dashboard's side of Ask: it asks the service for the applications that were blocked and shows
/// them. Asking is also what tells the service that somebody is there.
/// </summary>
public partial class MainWindow
{
    private FirewallPromptWindows? _promptWindows;
    private FirewallAskView? _latestAsk;
    private DispatcherTimer? _askTimer;
    private bool _askPolling;

    private void StartAskPolling()
    {
        _promptWindows = new FirewallPromptWindows(
            (ticket, answer) => FirewallElevation.AnswerAsync(_firewallGateway, ticket, answer), window => window.Show());
        _askTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1) };
        _askTimer.Tick += AskTimer_Tick;
        _askTimer.Start();
    }

    private void StopAskPolling()
    {
        if (_askTimer is not null)
        {
            _askTimer.Stop();
            _askTimer.Tick -= AskTimer_Tick;
            _askTimer = null;
        }
        _promptWindows?.CloseAll();
    }

    private async void AskTimer_Tick(object? sender, EventArgs e) => await PollAskAsync();

    private async Task PollAskAsync()
    {
        if (_askPolling || _disposed)
        {
            return;
        }
        _askPolling = true;
        try
        {
            var previous = _latestAsk;
            _latestAsk = await _firewallGateway.GetAskAsync(CancellationToken.None);
            if (_disposed)
            {
                return;
            }
            _promptWindows?.Follow(_latestAsk);
            if (Changed(previous, _latestAsk) && IsFirewallPageIdle())
            {
                await RefreshFirewallAsync();
            }
        }
        finally
        {
            _askPolling = false;
            if (_askTimer is { } timer)
            {
                timer.Interval = FirewallPromptGate.NextPoll(_latestAsk);
            }
        }
    }

    /// <summary>The page is redrawn only for something new to read: redrawing loses the selected row.</summary>
    private static bool Changed(FirewallAskView? before, FirewallAskView? after) =>
        (before?.State, before?.Pause) != (after?.State, after?.Pause)
        || !(before?.Prompts ?? []).Select(prompt => prompt.Ticket)
            .SequenceEqual((after?.Prompts ?? []).Select(prompt => prompt.Ticket))
        || !(before?.Temporary ?? []).SequenceEqual(after?.Temporary ?? []);

    private bool IsFirewallPageIdle() =>
        _scanCancellation is null
        && _latestFirewallView is not null
        && CurrentTool.Command == FirewallServiceAdapter.ReportTool;

    private async void FirewallAskButton_Click(object sender, RoutedEventArgs e)
    {
        FirewallAskButton.IsEnabled = false;
        try
        {
            var stopping = _latestFirewallView is { Ask: not FirewallAskState.Off };
            var result = stopping
                ? await FirewallElevation.StopAskingAsync(_firewallGateway)
                : await StartAskingAsync();
            await PollAskAsync();
            await RefreshFirewallAsync();
            SummaryText.Text = Text[result switch
            {
                FirewallMutationResult.Applied => stopping ? "FirewallAskStopped" : "FirewallAskStarted",
                FirewallMutationResult.Unauthorized => "FirewallPromptNotApproved",
                _ => FirewallControlPresenter.ResultMessageKey(result),
            }];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                     or TimeoutException or InvalidOperationException)
        {
            SummaryText.Text = Text.Format("ActionFailed", UntrustedDisplayText.Neutralize(ex.Message));
        }
        finally
        {
            UpdateFirewallEnableControl(_latestFirewallView);
        }
    }

    private Task<FirewallMutationResult> StartAskingAsync()
    {
        if (!AttributionHost.IsElevated())
        {
            return FirewallElevation.AskWindowsAsync(FirewallElevation.AskOnArgument);
        }
        var window = new FirewallAskWindow(_firewallGateway) { Owner = this };
        window.ShowDialog();
        return Task.FromResult(window.Result);
    }
}
