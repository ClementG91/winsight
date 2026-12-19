using System.ComponentModel;
using System.Text;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using WinSight.Core;
using WinSight.Firewall;

namespace WinSight.FirewallService;

/// <summary>
/// Keeps Ask honest, once a second: unknown applications are blocked only while Windows reports the
/// blocks, a dashboard can show them, and the filters are the ones WinSight installed. Anything
/// else lets them pass again. It also turns reported blocks into prompts as soon as they arrive.
/// </summary>
public sealed partial class AskSupervisor : BackgroundService
{
    internal const int QueueCapacity = 256;
    private const int ProofEveryTicks = 10;

    /// <summary>
    /// How many checks in a row Windows may leave without an answer, 30 seconds in all, before
    /// unknown applications pass: one slow second on a busy computer is no reason to stop asking.
    /// </summary>
    internal const int LateProofs = 3;

    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan PromptSpacing = TimeSpan.FromMilliseconds(100);

    private readonly TimeSpan _tick;
    private readonly EnforcementCoordinator _coordinator;
    private readonly AskMonitor _monitor;
    private readonly ILogger<AskSupervisor> _logger;
    private readonly Func<Action<BlockedConnection>, IBlockedConnectionSource> _subscribe;
    private readonly Func<IReadOnlyDictionary<string, string>> _volumes;
    private readonly Channel<BlockedConnection> _blocked = Channel.CreateBounded<BlockedConnection>(
        new BoundedChannelOptions(QueueCapacity) { SingleReader = true });
    private IBlockedConnectionSource? _source;
    private FirewallAskPause _reported = FirewallAskPause.None;
    private int _ticks;
    private int _late;
    private int _overflow;
    private bool _failing;

    public AskSupervisor(EnforcementCoordinator coordinator, AskMonitor monitor, ILogger<AskSupervisor> logger)
        : this(coordinator, monitor, logger,
            static onBlocked => new WfpProvisioning.DropSubscription(onBlocked), VolumeMap.Current)
    {
    }

    internal AskSupervisor(
        EnforcementCoordinator coordinator,
        AskMonitor monitor,
        ILogger<AskSupervisor> logger,
        Func<Action<BlockedConnection>, IBlockedConnectionSource> subscribe,
        Func<IReadOnlyDictionary<string, string>> volumes,
        TimeSpan? tick = null)
    {
        _tick = tick ?? Tick;
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _monitor = monitor ?? throw new ArgumentNullException(nameof(monitor));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _subscribe = subscribe ?? throw new ArgumentNullException(nameof(subscribe));
        _volumes = volumes ?? throw new ArgumentNullException(nameof(volumes));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_tick);
        try
        {
            // Windows already takes about a second to report a block: a question waits for it, not
            // for the next safety check as well.
            var tick = timer.WaitForNextTickAsync(stoppingToken).AsTask();
            // No token: the wait never fails, so nothing is left unobserved at shutdown.
            var queued = _blocked.Reader.WaitToReadAsync(CancellationToken.None).AsTask();
            while (true)
            {
                await Task.WhenAny(tick, queued).ConfigureAwait(false);
                if (tick.IsCompleted)
                {
                    if (!await tick.ConfigureAwait(false))
                    {
                        break;
                    }
                    await StepAsync(stoppingToken).ConfigureAwait(false);
                    tick = timer.WaitForNextTickAsync(stoppingToken).AsTask();
                }
                else
                {
                    await queued.ConfigureAwait(false);
                    await PromptAsync(stoppingToken).ConfigureAwait(false);
                    // A flood is read in batches, so the safety checks keep their turn.
                    await Task.Delay(PromptSpacing, stoppingToken).ConfigureAwait(false);
                }
                if (queued.IsCompleted)
                {
                    queued = _blocked.Reader.WaitToReadAsync(CancellationToken.None).AsTask();
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException
            && stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown. The filters go with the dynamic session.
        }
        finally
        {
            Unsubscribe();
        }
    }

    /// <summary>One pass. Separate from the timer so that every decision is tested without waiting.</summary>
    internal async Task StepAsync(CancellationToken cancellationToken)
    {
        try
        {
            var armed = _coordinator.AskArmed;
            Subscribe(armed);
            if ((_coordinator.BlocksUnknown || !_monitor.FiltersConfirmed) && ++_ticks % ProofEveryTicks == 0)
            {
                await ProveAsync(cancellationToken).ConfigureAwait(false);
            }
            var (state, pause) = _monitor.Evaluate(armed);
            await ApplyAsync(state == FirewallAskState.Asking, cancellationToken).ConfigureAwait(false);
            Report(armed ? pause : FirewallAskPause.None);
            await TurnIntoPromptsAsync(cancellationToken).ConfigureAwait(false);
            _failing = false;
        }
        catch (Exception ex) when (IsFailure(ex, cancellationToken))
        {
            Fail(ex);
        }
    }

    /// <summary>Only the blocks reported since the last pass, without the safety checks.</summary>
    internal async Task PromptAsync(CancellationToken cancellationToken)
    {
        try
        {
            await TurnIntoPromptsAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (IsFailure(ex, cancellationToken))
        {
            Fail(ex);
        }
    }

    private static bool IsFailure(Exception ex, CancellationToken cancellationToken) =>
        !cancellationToken.IsCancellationRequested
        && ex is Win32Exception or InvalidOperationException or IOException or InvalidDataException
            or UnauthorizedAccessException or OperationCanceledException or TimeoutException
            or NotSupportedException;

    private void Fail(Exception ex)
    {
        // Ask stays paused until the user turns it on again: blocking again without being asked
        // could cut the network once a second. Letting applications pass is retried every second.
        _monitor.SetFiltersExact(false);
        if (!_failing)
        {
            LogFailed(ex.GetType().Name);
        }
        _failing = true;
    }

    private void Subscribe(bool armed)
    {
        if (!armed)
        {
            Unsubscribe();
            return;
        }
        if (_source is { IsReporting: false })
        {
            Unsubscribe();
        }
        try
        {
            _source ??= _subscribe(OnBlocked);
        }
        catch (Win32Exception)
        {
            _source = null;
        }
        _monitor.SetBlocksReported(_source is { IsReporting: true });
    }

    private void Unsubscribe()
    {
        _source?.Dispose();
        _source = null;
        _monitor.SetBlocksReported(false);
    }

    private async Task ProveAsync(CancellationToken cancellationToken)
    {
        var (active, unconfirmed) = await ReadProofAsync(cancellationToken).ConfigureAwait(false);
        if (active)
        {
            _late = 0;
            _monitor.FiltersConfirmed = true;
        }
        else if (!unconfirmed)
        {
            _monitor.SetFiltersExact(false);
        }
        else if (++_late >= LateProofs)
        {
            _monitor.FiltersConfirmed = false;
        }
    }

    private async Task<(bool Active, bool Unconfirmed)> ReadProofAsync(CancellationToken cancellationToken)
    {
        try
        {
            var status = await _coordinator.GetRuntimeStatusAsync(cancellationToken).ConfigureAwait(false);
            return (status.EffectiveState == FirewallEnforcementState.Active, status.Unconfirmed);
        }
        catch (Win32Exception)
        {
            // Windows could not be asked, which says nothing about its filters.
            return (false, true);
        }
    }

    private async Task ApplyAsync(bool block, CancellationToken cancellationToken)
    {
        if (block == _coordinator.BlocksUnknown)
        {
            return;
        }
        await _coordinator.SetBlockUnknownAsync(block, cancellationToken).ConfigureAwait(false);
        if (block)
        {
            LogAsking();
        }
    }

    /// <summary>
    /// Called on a Windows thread for every blocked connection of the machine. It only queues: a
    /// slow reader here would make Windows drop events.
    /// </summary>
    internal void OnBlocked(BlockedConnection blocked)
    {
        if (!_blocked.Writer.TryWrite(blocked))
        {
            Interlocked.Increment(ref _overflow);
        }
    }

    private async Task TurnIntoPromptsAsync(CancellationToken cancellationToken)
    {
        var lost = Interlocked.Exchange(ref _overflow, 0);
        if (lost > 0)
        {
            _monitor.RecordUnshown(lost);
        }
        // Only what is queued now: a flood must not keep this pass, and the safety checks, waiting.
        var left = _blocked.Reader.Count;
        if (left == 0)
        {
            return;
        }
        // Read each time: Windows gives the filters new ids whenever the set is rebuilt.
        var filterIds = await _coordinator.UnknownBlockFilterIdsAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyDictionary<string, string>? volumes = null;
        for (; left > 0 && _blocked.Reader.TryRead(out var blocked); left--)
        {
            if (!filterIds.Contains(blocked.FilterId))
            {
                // Blocked by the user's own rule, by Windows Firewall, or by another product.
                continue;
            }
            volumes ??= _volumes();
            if (PathOf(blocked, volumes) is not { } path)
            {
                _monitor.RecordUnshown();
                continue;
            }
            // Blocked before the answer, read after it.
            if (!_coordinator.IsRuled(path))
            {
                _monitor.Observe(path, blocked.Remote);
            }
        }
    }

    /// <summary>
    /// The drive path a rule can be written for, or null: a network share or a volume without a
    /// letter has none, and the application then stays blocked without a question.
    /// </summary>
    private static string? PathOf(BlockedConnection blocked, IReadOnlyDictionary<string, string> volumes)
    {
        if (blocked.ApplicationId is not { Length: > 2 } id || id.Length % 2 != 0)
        {
            return null;
        }
        var path = VolumeMap.ToDrivePath(Encoding.Unicode.GetString(id).TrimEnd('\0'), volumes);
        if (path is null || path.Any(char.IsControl))
        {
            return null;
        }
        try
        {
            return OutboundPolicyEvaluator.CanonicalPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    private void Report(FirewallAskPause pause)
    {
        if (pause != _reported && pause != FirewallAskPause.None)
        {
            LogPaused(pause);
        }
        _reported = pause;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "[FW_ASK_ACTIVE] Applications without a rule are blocked until someone answers.")]
    private partial void LogAsking();

    [LoggerMessage(Level = LogLevel.Warning, Message = "[FW_ASK_PAUSED] Applications without a rule are allowed again: {Pause}.")]
    private partial void LogPaused(FirewallAskPause pause);

    [LoggerMessage(Level = LogLevel.Error, Message = "[FW_ASK_FAILED] The Ask filters could not be applied, proven or removed ({ErrorType}). Ask stays paused until it is turned on again.")]
    private partial void LogFailed(string errorType);
}
