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
    private readonly FirewallPromptGate _promptGate = new();
    private readonly List<FirewallPromptWindow> _promptWindows = [];
    private FirewallAskView? _latestAsk;
    private DispatcherTimer? _askTimer;
    private bool _askPolling;

    private void StartAskPolling()
    {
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
        foreach (var window in _promptWindows.ToList())
        {
            window.Close();
        }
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
            ShowPrompts(_latestAsk?.Prompts ?? []);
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

    private void ShowPrompts(IReadOnlyList<FirewallPrompt> prompts)
    {
        foreach (var window in _promptWindows.ToList())
        {
            // Answered from the page, by another dashboard, or forgotten by the service.
            window.Update(prompts.FirstOrDefault(prompt => prompt.Ticket == window.Ticket));
        }
        foreach (var prompt in _promptGate.TakeNext(prompts, DateTimeOffset.UtcNow))
        {
            try
            {
                var window = new FirewallPromptWindow(
                    prompt, answer => FirewallElevation.AnswerAsync(_firewallGateway, prompt.Ticket, answer));
                window.Closed += (_, _) =>
                {
                    _promptWindows.Remove(window);
                    _promptGate.Closed(window.Ticket, window.Attempts, DateTimeOffset.UtcNow);
                };
                _promptWindows.Add(window);
                window.Show();
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException
                                         or System.Windows.Markup.XamlParseException)
            {
                // Still in the list of the outbound firewall page.
                _promptGate.Closed(prompt.Ticket, prompt.Attempts, DateTimeOffset.UtcNow);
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
        && ToolPicker.SelectedItem is DashboardTool { Command: FirewallServiceAdapter.ReportTool };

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
