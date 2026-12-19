using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using WinSight.Firewall;
using WinSight.FirewallService;
using Xunit;

namespace WinSight.FirewallService.Tests;

/// <summary>
/// Ask in the service: what is blocked, when it stops, and what it remembers. Windows is replaced
/// by a recorder; whether real filters behave this way is checked in the virtual machine.
/// </summary>
public sealed class AskCoordinatorTests : IDisposable
{
    private const string App = @"C:\apps\new.exe";
    private const string Other = @"C:\apps\blocked.exe";
    private static readonly Dictionary<string, string> Volumes = new(StringComparer.OrdinalIgnoreCase) { [@"\Device\HarddiskVolume3"] = "C:" };

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"winsight-ask-{Guid.NewGuid():N}");
    private readonly FakeFilters _filters = new();
    private readonly Clock _clock = new();
    private readonly AskMonitor _monitor;
    private readonly List<FakeSource> _sources = [];

    public AskCoordinatorTests() => _monitor = new AskMonitor(_clock);

    [Fact]
    public async Task Arming_BlocksNothingUntilSomeoneCanAnswer()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = Supervise(coordinator);

        await supervisor.StepAsync(default);
        Assert.False(_filters.BlockUnknown);

        _monitor.NoteDashboard();
        await supervisor.StepAsync(default);
        Assert.True(_filters.BlockUnknown);
        Assert.True((await coordinator.GetRuntimeStatusAsync()).BlocksUnknown);
    }

    [Fact]
    public async Task DashboardGone_LetsUnknownApplicationsPassAndKeepsTheUsersBlocks()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);

        _clock.Advance(AskFailOpenPolicy.DashboardSilence);
        await supervisor.StepAsync(default);

        Assert.False(_filters.BlockUnknown);
        Assert.Equal([Other], _filters.Blocked);
        Assert.Equal(FirewallEnforcementState.Active, coordinator.EffectiveState);
    }

    [Fact]
    public async Task WindowsStopsReportingBlocks_LetsUnknownApplicationsPass()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        _sources[^1].IsReporting = false;
        _subscribeFails = true;

        await supervisor.StepAsync(default);

        Assert.False(_filters.BlockUnknown);
        Assert.True(_sources[^1].Disposed);
    }

    [Fact]
    public async Task FailedAdd_RestoresThePreviousSet()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = Supervise(coordinator);
        _monitor.NoteDashboard();
        _filters.RefuseBlockUnknown = true;

        await supervisor.StepAsync(default);

        Assert.False(_filters.BlockUnknown);
        Assert.Equal([Other], _filters.Blocked);
        Assert.Equal(FirewallAskPause.FiltersNotExact, _monitor.Evaluate(true).Pause);

        // Not tried again by itself, even once it would work.
        _filters.RefuseBlockUnknown = false;
        _monitor.NoteDashboard();
        await supervisor.StepAsync(default);
        Assert.False(_filters.BlockUnknown);
    }

    [Fact]
    public async Task FailedRemoval_RemovesEveryFilterAndIsRetried()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        _filters.RefuseEverything = true;
        _clock.Advance(AskFailOpenPolicy.DashboardSilence);

        await supervisor.StepAsync(default);
        Assert.True(coordinator.BlocksUnknown);

        _filters.RefuseEverything = false;
        await supervisor.StepAsync(default);
        Assert.False(coordinator.BlocksUnknown);
        Assert.False(_filters.BlockUnknown);
    }

    [Fact]
    public async Task UnreadablePolicyFile_StillLetsUnknownApplicationsPass()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        await File.WriteAllTextAsync(PolicyPath, "{ broken");
        _clock.Advance(AskFailOpenPolicy.DashboardSilence);

        await supervisor.StepAsync(default);

        Assert.False(_filters.BlockUnknown);
        Assert.Empty(_filters.Blocked);
        Assert.Equal(FirewallEnforcementState.Degraded, coordinator.EffectiveState);
    }

    [Fact]
    public async Task AlteredFilters_PauseUntilTheUserArmsAgain()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        _filters.Altered = true;

        for (var tick = 0; tick < 12; tick++)
        {
            _monitor.NoteDashboard();
            await supervisor.StepAsync(default);
        }

        Assert.False(_filters.BlockUnknown);
        Assert.Equal(FirewallAskPause.FiltersNotExact, _monitor.Evaluate(true).Pause);
    }

    [Fact]
    public async Task EmergencyDisable_RemovesEveryFilterAndForgetsAsk()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        await coordinator.DecideUntilRestartAsync(App, OutboundAction.Block);

        await coordinator.EmergencyDisableAsync();
        _monitor.NoteDashboard();
        await supervisor.StepAsync(default);

        Assert.False(_filters.BlockUnknown);
        Assert.Empty(_filters.Blocked);
        Assert.Empty(coordinator.TemporaryDecisions);
        var stored = await Store().LoadAsync();
        Assert.False(stored.AskUnknown);
        Assert.Equal(OutboundFirewallMode.AuditOnly, stored.Mode);
    }

    [Fact]
    public async Task DisableAsk_KeepsTheUsersBlocks()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);

        await coordinator.DisableAskAsync();

        Assert.False(_filters.BlockUnknown);
        Assert.Equal([Other], _filters.Blocked);
        var stored = await Store().LoadAsync();
        Assert.False(stored.AskUnknown);
        Assert.Equal(OutboundFirewallMode.Enforcement, stored.Mode);
    }

    [Fact]
    public async Task TemporaryRule_IsNeverPersistedAndEndsWithTheService()
    {
        await using (var coordinator = await ArmedAsync())
        {
            using var supervisor = await AskingAsync(coordinator);
            await coordinator.DecideUntilRestartAsync(App, OutboundAction.Allow);
            Assert.Contains(App, _filters.Allowed);
            Assert.DoesNotContain("new.exe", await File.ReadAllTextAsync(PolicyPath), StringComparison.Ordinal);
        }

        await using var restarted = Coordinator();
        await restarted.ApplyBlocksAsync();
        Assert.True(restarted.AskArmed);
        Assert.False(_filters.BlockUnknown);
        Assert.Empty(restarted.TemporaryDecisions);
        Assert.Empty(_filters.Allowed);
    }

    [Fact]
    public async Task StoredRule_WinsOverATemporaryAnswer_AndItsRemovalAsksAgain()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        await coordinator.DecideUntilRestartAsync(App, OutboundAction.Allow);

        await coordinator.SetPolicyAsync(App, OutboundAction.Block);
        Assert.Contains(App, _filters.Blocked);
        Assert.DoesNotContain(App, _filters.Allowed);

        // Answering again cannot undo what an administrator stored.
        await coordinator.DecideUntilRestartAsync(App, OutboundAction.Allow);
        Assert.DoesNotContain(App, _filters.Allowed);

        await coordinator.RemovePolicyAsync(App);
        Assert.DoesNotContain(App, _filters.Blocked);
        Assert.DoesNotContain(App, _filters.Allowed);
    }

    [Fact]
    public async Task FailedTemporaryAnswer_IsForgotten()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        _filters.FailNextReconcile = true;

        await Assert.ThrowsAsync<FirewallTransitionException>(
            () => coordinator.DecideUntilRestartAsync(App, OutboundAction.Allow));

        Assert.Empty(coordinator.TemporaryDecisions);
        Assert.DoesNotContain(App, _filters.Allowed);
    }

    [Fact]
    public async Task TemporaryAnswer_WithoutAsk_IsRefused()
    {
        await using var coordinator = Coordinator();
        await coordinator.EnableAsync();

        await Assert.ThrowsAsync<NotSupportedException>(
            () => coordinator.DecideUntilRestartAsync(App, OutboundAction.Allow));
    }

    [Fact]
    public async Task BlockedConnection_BecomesOnePrompt()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);

        supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\apps\new.exe"));
        supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\apps\new.exe"));
        await supervisor.StepAsync(default);

        var prompt = Assert.Single(_monitor.Prompts());
        Assert.Equal(App, prompt.ExecutablePath, ignoreCase: true);
        Assert.Equal(2, prompt.Attempts);
    }

    [Fact]
    public async Task BlockedConnection_IsAskedWithoutWaitingForTheNextCheck()
    {
        // Windows already takes about a second to report a block: the question must not wait
        // for the next safety check on top of it.
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator, tick: TimeSpan.FromHours(1));
        await supervisor.StartAsync(default);
        try
        {
            supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\apps\new.exe"));

            var asked = Stopwatch.StartNew();
            while (_monitor.Prompts().Count == 0 && asked.Elapsed < TimeSpan.FromSeconds(10))
            {
                await Task.Delay(20);
            }

            var prompt = Assert.Single(_monitor.Prompts());
            Assert.Equal(App, prompt.ExecutablePath, ignoreCase: true);
        }
        finally
        {
            await supervisor.StopAsync(default);
        }
    }

    [Fact]
    public async Task UnreadableFiltersWhileAsking_PauseAskAndLetApplicationsPass()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        _filters.RefuseIds = true;

        supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\apps\new.exe"));
        await supervisor.PromptAsync(default);
        _monitor.NoteDashboard();
        await supervisor.StepAsync(default);

        Assert.Empty(_monitor.Prompts());
        Assert.False(_filters.BlockUnknown);
        Assert.Equal(FirewallAskPause.FiltersNotExact, _monitor.Evaluate(true).Pause);
    }

    [Fact]
    public async Task DropFromAnotherFilter_IsIgnored()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);

        supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\apps\new.exe") with { FilterId = 999 });
        await supervisor.StepAsync(default);

        Assert.Empty(_monitor.Prompts());
        Assert.Equal(0, _monitor.UnshownBlocks);
    }

    [Fact]
    public async Task RebuiltFilters_AreStillRecognised()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        _filters.UnknownId = 77;

        supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\apps\new.exe"));
        await supervisor.StepAsync(default);

        Assert.Single(_monitor.Prompts());
    }

    [Theory]
    [InlineData(@"\device\mup\server\share\new.exe")]
    [InlineData(@"\device\harddiskvolume9\new.exe")]
    [InlineData("")]
    public async Task UnmappablePath_IsCountedNotPrompted(string application)
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);

        supervisor.OnBlocked(Blocked(application));
        await supervisor.StepAsync(default);

        Assert.Empty(_monitor.Prompts());
        Assert.Equal(1, _monitor.UnshownBlocks);
    }

    [Fact]
    public async Task BlockReadAfterTheAnswer_IsNotAskedAgain()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\apps\new.exe"));

        await coordinator.SetPolicyAsync(App, OutboundAction.Allow);
        await supervisor.StepAsync(default);

        Assert.Empty(_monitor.Prompts());
    }

    [Fact]
    public async Task Flood_IsBoundedAndCounted()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        const int Total = AskSupervisor.QueueCapacity + 50;

        for (var index = 0; index < Total; index++)
        {
            supervisor.OnBlocked(Blocked($@"\device\harddiskvolume3\apps\flood{index}.exe"));
        }
        await supervisor.StepAsync(default);

        Assert.Equal(AskMonitor.MaxPrompts, _monitor.Prompts().Count);
        Assert.Equal(Total - AskMonitor.MaxPrompts, _monitor.UnshownBlocks);
    }

    [Fact]
    public async Task EventCallback_NeverWaitsForTheStore()
    {
        await using var coordinator = await ArmedAsync();
        using var supervisor = await AskingAsync(coordinator);
        using var release = new ManualResetEventSlim();
        using var entered = new ManualResetEventSlim();
        _filters.OnReconcile = () => { entered.Set(); release.Wait(TimeSpan.FromSeconds(20)); };
        var change = Task.Run(() => coordinator.SetPolicyAsync(App, OutboundAction.Block));
        Assert.True(entered.Wait(TimeSpan.FromSeconds(20)));

        var reported = Task.Run(() => supervisor.OnBlocked(Blocked(@"\device\harddiskvolume3\x.exe")));
        var first = await Task.WhenAny(reported, Task.Delay(TimeSpan.FromSeconds(10)));

        release.Set();
        await change;
        Assert.Same(reported, first);
    }

    private bool _subscribeFails;
    private string PolicyPath => Path.Combine(_directory, "policies.json");
    private FirewallPolicyStore Store() => new(PolicyPath, allowEnforcement: true);
    private EnforcementCoordinator Coordinator() => new(Store(), _filters, new RecordingStartModeController());

    private async Task<EnforcementCoordinator> ArmedAsync()
    {
        await Store().SaveAsync(new OutboundFirewallConfiguration(
            OutboundFirewallMode.AuditOnly, [new AppFirewallPolicy(Other, OutboundAction.Block)]));
        var coordinator = Coordinator();
        await coordinator.EnableAskAsync();
        return coordinator;
    }

    private AskSupervisor Supervise(EnforcementCoordinator coordinator, TimeSpan? tick = null) => new(
        coordinator, _monitor, NullLogger<AskSupervisor>.Instance,
        _ =>
        {
            if (_subscribeFails) throw new System.ComponentModel.Win32Exception(5);
            _sources.Add(new FakeSource());
            return _sources[^1];
        },
        () => Volumes,
        tick);

    private async Task<AskSupervisor> AskingAsync(EnforcementCoordinator coordinator, TimeSpan? tick = null)
    {
        var supervisor = Supervise(coordinator, tick);
        _monitor.NoteDashboard();
        await supervisor.StepAsync(default);
        Assert.True(_filters.BlockUnknown);
        return supervisor;
    }

    private BlockedConnection Blocked(string application) => new(
        _filters.UnknownId, Encoding.Unicode.GetBytes(application + '\0'), "203.0.113.7:443");

    public void Dispose()
    {
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }

    private sealed class FakeSource : IBlockedConnectionSource
    {
        public bool IsReporting { get; set; } = true;
        public bool Disposed { get; private set; }
        public void Dispose() => Disposed = true;
    }

    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        public void Advance(TimeSpan by) => _now += by;
        public override DateTimeOffset GetUtcNow() => _now;
    }

    /// <summary>Holds the filter set a real engine would hold.</summary>
    private sealed class FakeFilters : IWinSightWfpReconciler
    {
        public ulong UnknownId { get; set; } = 41;
        public bool BlockUnknown { get; private set; }
        public string[] Blocked { get; private set; } = [];
        public string[] Allowed { get; private set; } = [];
        public bool RefuseBlockUnknown { get; set; }
        public bool RefuseEverything { get; set; }
        public bool FailNextReconcile { get; set; }
        public bool RefuseIds { get; set; }
        public bool Altered { get; set; }
        public Action? OnReconcile { get; set; }
        public bool IsSupported => true;

        public Task ReconcileExactAsync(IReadOnlyList<AppFirewallPolicy> policies, CancellationToken cancellationToken = default) =>
            ReconcileExactAsync(policies, false, cancellationToken);

        public Task<bool> VerifyExactAsync(IReadOnlyList<AppFirewallPolicy> policies, CancellationToken cancellationToken = default) =>
            VerifyExactAsync(policies, false, cancellationToken);

        public Task ReconcileExactAsync(
            IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown, CancellationToken cancellationToken)
        {
            OnReconcile?.Invoke();
            if (RefuseEverything || FailNextReconcile)
            {
                FailNextReconcile = false;
                throw new IOException("synthetic failure");
            }
            // A failed addition leaves part of the new set behind, as Windows could.
            BlockUnknown = blockUnknown;
            Blocked = Paths(policies, OutboundAction.Block);
            Allowed = Paths(policies, OutboundAction.Allow);
            Altered = false;
            return blockUnknown && RefuseBlockUnknown
                ? throw new IOException("synthetic failure")
                : Task.CompletedTask;
        }

        public Task<bool> VerifyExactAsync(
            IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown, CancellationToken cancellationToken) =>
            Task.FromResult(!Altered && blockUnknown == BlockUnknown
                && Blocked.SequenceEqual(Paths(policies, OutboundAction.Block))
                && Allowed.SequenceEqual(Paths(policies, OutboundAction.Allow)));

        public Task CleanupAllAsync(CancellationToken cancellationToken = default)
        {
            if (RefuseEverything) throw new IOException("synthetic failure");
            BlockUnknown = false;
            Blocked = [];
            Allowed = [];
            return Task.CompletedTask;
        }

        public IReadOnlySet<ulong> UnknownBlockFilterIds() =>
            RefuseIds ? throw new IOException("synthetic failure") : new HashSet<ulong> { UnknownId };

        private static string[] Paths(IReadOnlyList<AppFirewallPolicy> policies, OutboundAction action) =>
            [.. policies.Where(policy => policy.Enabled && policy.Action == action).Select(policy => policy.ExecutablePath)];
    }
}
