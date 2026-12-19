using Xunit;

namespace WinSight.Firewall.Tests;

public sealed class AskPolicyTests
{
    private const string Unknown = @"C:\apps\unknown.exe";
    private static readonly AppFirewallPolicy[] Rules =
    [
        new(@"C:\apps\blocked.exe", OutboundAction.Block),
        new(@"C:\apps\allowed.exe", OutboundAction.Allow),
        new(@"C:\apps\off.exe", OutboundAction.Allow, Enabled: false),
    ];

    /// <summary>Applies the filters the way Windows does: the heaviest matching one decides.</summary>
    private static bool Passes(
        IReadOnlyList<OutboundFilter> plan, string application, bool loopback = false, bool alreadyOpen = false) =>
        plan.Where(filter => filter.Matches(application, loopback, alreadyOpen))
            .MaxBy(filter => filter.Weight)?.Permits ?? true;

    [Fact]
    public void UnknownApp_IsBlockedOnlyWhenAskIsArmed()
    {
        Assert.True(Passes(AskPolicy.Plan(Rules, blockUnknown: false), Unknown));
        Assert.False(Passes(AskPolicy.Plan(Rules, blockUnknown: true), Unknown));
    }

    [Fact]
    public void LearningMode_BlocksNothingButTheUsersOwnBlocks()
    {
        var plan = AskPolicy.Plan(Rules, blockUnknown: false);

        var filter = Assert.Single(plan);
        Assert.Equal(new OutboundFilter(OutboundFilterRole.BlockApplication, @"C:\apps\blocked.exe"), filter);
        Assert.Empty(AskPolicy.Plan([], blockUnknown: false));
    }

    [Fact]
    public void Loopback_IsNeverBlockedByDefault() =>
        Assert.True(Passes(AskPolicy.Plan(Rules, blockUnknown: true), Unknown, loopback: true));

    [Fact]
    public void AnOpenConnection_IsNotCutByTheDefaultBlock() =>
        Assert.True(Passes(AskPolicy.Plan(Rules, blockUnknown: true), Unknown, alreadyOpen: true));

    [Fact]
    public void Windows_PassesWithoutBeingAsked()
    {
        var plan = AskPolicy.Plan([], blockUnknown: true);

        Assert.True(Passes(plan, AskPolicy.WindowsServiceHost));
        Assert.True(Passes(plan, AskPolicy.WindowsKernel));
    }

    [Fact]
    public void ExplicitBlock_WinsOverWindowsServicesAndLocalTraffic()
    {
        var plan = AskPolicy.Plan(
            [new AppFirewallPolicy(AskPolicy.WindowsServiceHost, OutboundAction.Block)], blockUnknown: true);

        Assert.False(Passes(plan, AskPolicy.WindowsServiceHost));
        Assert.False(Passes(plan, AskPolicy.WindowsServiceHost, loopback: true));
    }

    [Fact]
    public void AllowedApp_Passes_AndADisabledRuleDoesNotCount()
    {
        var plan = AskPolicy.Plan(Rules, blockUnknown: true);

        Assert.True(Passes(plan, @"c:\APPS\allowed.exe"));
        Assert.False(Passes(plan, @"C:\apps\off.exe"));
        Assert.False(Passes(plan, @"C:\apps\blocked.exe"));
    }

    [Fact]
    public void TwoRulesForOneApp_AreRefused() =>
        Assert.Throws<InvalidDataException>(() => AskPolicy.Plan(
            [new(Unknown, OutboundAction.Allow), new(@"c:\APPS\unknown.exe", OutboundAction.Block)], true));
}

public sealed class AskMonitorTests
{
    private readonly SettableTime _time = new();

    private AskMonitor Ready()
    {
        var monitor = new AskMonitor(_time);
        monitor.SetBlocksReported(true);
        monitor.NoteDashboard();
        return monitor;
    }

    [Fact]
    public void AskIsActiveOnlyWhenArmedAndSomebodyCanAnswer()
    {
        var monitor = Ready();

        Assert.Equal((FirewallAskState.Asking, FirewallAskPause.None), monitor.Evaluate(armed: true));
        Assert.Equal((FirewallAskState.Off, FirewallAskPause.None), monitor.Evaluate(armed: false));
    }

    [Fact]
    public void DashboardSilentFor30Seconds_FailsOpen()
    {
        var monitor = Ready();
        _time.Now += TimeSpan.FromSeconds(29);
        Assert.Equal(FirewallAskState.Asking, monitor.Evaluate(true).State);

        _time.Now += TimeSpan.FromSeconds(1);
        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.NobodyToAsk), monitor.Evaluate(true));

        monitor.NoteDashboard();
        Assert.Equal(FirewallAskState.Asking, monitor.Evaluate(true).State);
    }

    [Fact]
    public void AClockThatWentBack_FailsOpen()
    {
        var monitor = Ready();
        _time.Now -= TimeSpan.FromHours(1);

        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.NobodyToAsk), monitor.Evaluate(true));
    }

    [Fact]
    public void BeforeAnyDashboard_NothingIsBlocked()
    {
        var monitor = new AskMonitor(_time);
        monitor.SetBlocksReported(true);

        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.NobodyToAsk), monitor.Evaluate(true));
    }

    [Fact]
    public void LostSubscription_FailsOpen()
    {
        var monitor = Ready();
        monitor.SetBlocksReported(false);

        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.BlocksNotReported), monitor.Evaluate(true));
    }

    [Fact]
    public void UnexpectedFilters_FailOpen()
    {
        var monitor = Ready();
        monitor.SetFiltersExact(false);

        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.FiltersNotExact), monitor.Evaluate(true));
    }

    [Fact]
    public void FiltersNotConfirmed_FailOpenAndResumeByThemselves()
    {
        var monitor = Ready();
        monitor.FiltersConfirmed = false;
        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.FiltersNotConfirmed), monitor.Evaluate(true));

        // Filters known to be wrong are the more serious of the two.
        monitor.SetFiltersExact(false);
        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.FiltersNotExact), monitor.Evaluate(true));

        monitor.SetFiltersExact(true);
        monitor.FiltersConfirmed = true;
        Assert.Equal(FirewallAskState.Asking, monitor.Evaluate(true).State);
    }

    [Fact]
    public void OneAppGetsOnePrompt_HoweverOftenItRetries()
    {
        var monitor = Ready();
        monitor.Observe(@"C:\apps\a.exe", "192.0.2.1:443");
        var ticket = Assert.Single(monitor.Prompts()).Ticket;
        monitor.Observe(@"c:\APPS\A.exe", "192.0.2.2:443");

        var prompt = Assert.Single(monitor.Prompts());
        Assert.Equal(ticket, prompt.Ticket);
        Assert.Equal(2, prompt.Attempts);
        Assert.Equal("192.0.2.1:443", prompt.Remote);
        Assert.Equal(prompt, monitor.Find(ticket));
    }

    [Fact]
    public void Prompts_AreBoundedAndTheRestIsCounted()
    {
        var monitor = Ready();
        for (var index = 0; index < AskMonitor.MaxPrompts + 5; index++)
        {
            monitor.Observe($@"C:\apps\{index}.exe", "192.0.2.1:443");
        }

        Assert.Equal(AskMonitor.MaxPrompts, monitor.Prompts().Count);
        Assert.Equal(5, monitor.UnshownBlocks);
    }

    [Fact]
    public void ResolvedPrompt_CannotBeAnsweredAgain()
    {
        var monitor = Ready();
        monitor.Observe(@"C:\apps\a.exe", "192.0.2.1:443");
        var ticket = monitor.Prompts()[0].Ticket;

        monitor.Resolve(@"C:\APPS\a.exe");

        Assert.Null(monitor.Find(ticket));
        Assert.Empty(monitor.Prompts());
    }

    private sealed class SettableTime : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
