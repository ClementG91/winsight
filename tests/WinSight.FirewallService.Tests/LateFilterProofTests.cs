using System.ComponentModel;
using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using WinSight.Firewall;
using WinSight.FirewallService;
using Xunit;

namespace WinSight.FirewallService.Tests;

/// <summary>
/// A check of the filters that Windows answers too late proves nothing, either way. It must not be
/// remembered as "the filters were changed": on a busy computer, one slow second then stopped Ask,
/// and kept the status Degraded, until somebody turned them on again.
/// </summary>
public sealed class LateFilterProofTests : IDisposable
{
    private const string Blocked = @"C:\apps\blocked.exe";
    private const int TicksPerProof = 10;
    private static readonly TimeSpan Deadline = TimeSpan.FromMilliseconds(100);
    /// <summary>Checks are ten seconds apart in the service, so each one reads a new status.</summary>
    private static readonly TimeSpan StatusExpires = TimeSpan.FromSeconds(2.2);
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"winsight-late-{Guid.NewGuid():N}");
    private readonly SlowWindows _windows = new();
    private readonly AskMonitor _monitor = new();

    [Fact]
    public async Task LateAnswer_IsDegradedThenCheckedAgain()
    {
        await using var coordinator = await AskingServiceAsync();
        _windows.Hold();

        Assert.Equal(FirewallEnforcementState.Degraded, (await coordinator.GetRuntimeStatusAsync()).EffectiveState);

        _windows.Release(exact: true);
        await UntilAsync(async () =>
            (await coordinator.GetRuntimeStatusAsync()).EffectiveState == FirewallEnforcementState.Active);
        Assert.Equal(FirewallEnforcementState.Active, coordinator.EffectiveState);
    }

    [Fact]
    public async Task ReaderThatLeaves_DoesNotLeaveTheStatusDegraded()
    {
        await using var coordinator = await AskingServiceAsync(Patience);
        _windows.Hold();
        var checks = _windows.Checks;
        using var leaving = new CancellationTokenSource();
        var read = coordinator.GetRuntimeStatusAsync(leaving.Token);
        await UntilAsync(() => Task.FromResult(_windows.Checks > checks));
        await leaving.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read);

        _windows.Release(exact: true);
        await UntilAsync(async () =>
            (await coordinator.GetRuntimeStatusAsync()).EffectiveState == FirewallEnforcementState.Active);
    }

    [Fact]
    public async Task ChangedFilters_StayDegradedWithoutAnotherCheck()
    {
        await using var coordinator = await AskingServiceAsync();
        _windows.Exact = false;
        Assert.Equal(FirewallEnforcementState.Degraded, (await coordinator.GetRuntimeStatusAsync()).EffectiveState);

        _windows.Exact = true;
        var checks = _windows.Checks;
        await Task.Delay(StatusExpires);

        var status = await coordinator.GetRuntimeStatusAsync();
        Assert.Equal(FirewallEnforcementState.Degraded, status.EffectiveState);
        Assert.False(status.Unconfirmed);
        Assert.Equal(checks, _windows.Checks);
    }

    [Fact]
    public async Task AnswerAboutAnOlderSet_IsNotHeldAgainstTheNewOne()
    {
        await using var coordinator = await AskingServiceAsync();
        _windows.Hold();
        await coordinator.GetRuntimeStatusAsync();

        // The set changes while Windows still reads the old one, whose answer is then "not exact".
        await coordinator.SetPolicyAsync(@"C:\apps\other.exe", OutboundAction.Block);
        var joined = coordinator.GetRuntimeStatusAsync();
        _windows.Release(exact: false);
        await joined;

        await UntilAsync(async () =>
            (await coordinator.GetRuntimeStatusAsync()).EffectiveState == FirewallEnforcementState.Active);
    }

    [Fact]
    public async Task OneLateProof_KeepsAsking()
    {
        await using var coordinator = await AskingServiceAsync();
        using var supervisor = await AskingAsync(coordinator);
        _windows.Hold();

        await ProofAsync(supervisor);

        Assert.True(_windows.BlocksUnknown);
        Assert.Equal((FirewallAskState.Asking, FirewallAskPause.None), _monitor.Evaluate(true));

        _windows.Release(exact: true);
        await Task.Delay(StatusExpires);
        await ProofAsync(supervisor);
        Assert.Equal(FirewallEnforcementState.Active, coordinator.EffectiveState);
        Assert.True(_windows.BlocksUnknown);
    }

    [Fact]
    public async Task OneUnreadableProof_KeepsAsking()
    {
        await using var coordinator = await AskingServiceAsync();
        using var supervisor = await AskingAsync(coordinator);
        _windows.Unreadable = true;

        await ProofAsync(supervisor);
        _windows.Unreadable = false;

        Assert.True(_windows.BlocksUnknown);
        Assert.Equal((FirewallAskState.Asking, FirewallAskPause.None), _monitor.Evaluate(true));
    }

    [Fact]
    public async Task NoProofForHalfAMinute_LetsApplicationsPassThenAsksAgainByItself()
    {
        await using var coordinator = await AskingServiceAsync();
        using var supervisor = await AskingAsync(coordinator);
        _windows.Hold();

        for (var proof = 0; proof < AskSupervisor.LateProofs; proof++)
        {
            Assert.True(_windows.BlocksUnknown);
            await ProofAsync(supervisor);
        }

        Assert.False(_windows.BlocksUnknown);
        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.FiltersNotConfirmed), _monitor.Evaluate(true));

        _windows.Release(exact: true);
        await UntilAsync(async () =>
        {
            await ProofAsync(supervisor);
            return _windows.BlocksUnknown;
        });
        Assert.Equal((FirewallAskState.Asking, FirewallAskPause.None), _monitor.Evaluate(true));
    }

    [Fact]
    public async Task FiltersChangedWhileWindowsWasSlow_PauseUntilTheUserArmsAgain()
    {
        await using var coordinator = await AskingServiceAsync();
        using var supervisor = await AskingAsync(coordinator);
        _windows.Hold();
        await ProofAsync(supervisor);

        _windows.Exact = false;
        _windows.Release(exact: true);
        await Task.Delay(StatusExpires);
        await ProofAsync(supervisor);

        Assert.False(_windows.BlocksUnknown);
        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.FiltersNotExact), _monitor.Evaluate(true));
    }

    private async Task<EnforcementCoordinator> AskingServiceAsync(TimeSpan? deadline = null)
    {
        var store = new FirewallPolicyStore(Path.Combine(_directory, "policies.json"), allowEnforcement: true);
        await store.SaveAsync(new OutboundFirewallConfiguration(
            OutboundFirewallMode.AuditOnly, [new AppFirewallPolicy(Blocked, OutboundAction.Block)]));
        var coordinator = new EnforcementCoordinator(store, _windows, new RecordingStartModeController(), deadline ?? Deadline);
        await coordinator.EnableAskAsync();
        return coordinator;
    }

    private async Task<AskSupervisor> AskingAsync(EnforcementCoordinator coordinator)
    {
        var supervisor = new AskSupervisor(
            coordinator, _monitor, NullLogger<AskSupervisor>.Instance,
            _ => new ReportingSource(), () => new Dictionary<string, string>());
        _monitor.NoteDashboard();
        await supervisor.StepAsync(default);
        Assert.True(_windows.BlocksUnknown);
        return supervisor;
    }

    /// <summary>Enough passes of the service loop for exactly one check of the filters.</summary>
    private async Task ProofAsync(AskSupervisor supervisor)
    {
        for (var tick = 0; tick < TicksPerProof; tick++)
        {
            _monitor.NoteDashboard();
            await supervisor.StepAsync(default);
        }
    }

    private static async Task UntilAsync(Func<Task<bool>> reached)
    {
        var watch = Stopwatch.StartNew();
        while (!await reached())
        {
            Assert.True(watch.Elapsed < Patience, "The state was never reached.");
            await Task.Delay(50);
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }

    private sealed class ReportingSource : IBlockedConnectionSource
    {
        public bool IsReporting => true;
        public void Dispose()
        {
        }
    }

    /// <summary>
    /// Windows, whose answer to a status check can be held back. The check that belongs to a change
    /// of the filters answers at once, as it has no deadline in the service.
    /// </summary>
    private sealed class SlowWindows : IWinSightWfpReconciler
    {
        private TaskCompletionSource<bool>? _held;
        private int _changesToProve;
        private int _checks;

        public bool Exact { get; set; } = true;
        public bool Unreadable { get; set; }
        public bool BlocksUnknown { get; private set; }
        public int Checks => Volatile.Read(ref _checks);
        public bool IsSupported => true;

        public void Hold() => _held = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Release(bool exact)
        {
            var held = _held;
            _held = null;
            held!.SetResult(exact);
        }

        public Task ReconcileExactAsync(IReadOnlyList<AppFirewallPolicy> policies, CancellationToken cancellationToken = default) =>
            ReconcileExactAsync(policies, false, cancellationToken);

        public Task ReconcileExactAsync(
            IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown, CancellationToken cancellationToken)
        {
            BlocksUnknown = blockUnknown;
            Interlocked.Increment(ref _changesToProve);
            return Task.CompletedTask;
        }

        public Task<bool> VerifyExactAsync(IReadOnlyList<AppFirewallPolicy> policies, CancellationToken cancellationToken = default) =>
            VerifyExactAsync(policies, false, cancellationToken);

        public Task<bool> VerifyExactAsync(
            IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown, CancellationToken cancellationToken)
        {
            if (Interlocked.Exchange(ref _changesToProve, 0) > 0)
            {
                return Task.FromResult(true);
            }
            Interlocked.Increment(ref _checks);
            if (Unreadable)
            {
                throw new Win32Exception(1722);
            }
            return _held?.Task ?? Task.FromResult(Exact);
        }

        public Task CleanupAllAsync(CancellationToken cancellationToken = default)
        {
            BlocksUnknown = false;
            return Task.CompletedTask;
        }

        public IReadOnlySet<ulong> UnknownBlockFilterIds() => new HashSet<ulong>();
    }
}
