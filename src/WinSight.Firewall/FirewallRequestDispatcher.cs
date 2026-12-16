namespace WinSight.Firewall;

/// <summary>
/// Optional contract for privileged transition exceptions that carry a stable, non-sensitive
/// diagnostic code. The dispatcher validates the code before exposing it to its local observer;
/// exception messages and native details never leave the failure boundary.
/// </summary>
public interface IFirewallFailureCode
{
    string Code { get; }
}

public enum FirewallDispatchFailureKind
{
    Coded,
    Native,
    StorageTrust,
    Unauthorized,
    Io,
    InvalidOperation,
    Configuration,
    Unexpected,
}

/// <summary>Sanitized local diagnostic for a command that collapsed to InternalFailure.</summary>
public readonly record struct FirewallDispatchFailure(
    FirewallCommand Command,
    FirewallDispatchFailureKind Kind,
    string? Code = null);

/// <summary>
/// Executes a validated <see cref="FirewallCommandRequest"/> against the durable policy
/// store and the outbound engine, producing a <see cref="FirewallCommandResponse"/>. It
/// is the only place that turns a request into an effect, so the named-pipe host stays a
/// thin transport. It is pure with respect to transport and fully unit-testable.
///
/// Safety invariants:
/// - An unauthenticated/unauthorised caller only ever receives <see cref="FirewallProtocolError.Unauthorized"/>.
/// - Store and engine failures collapse to <see cref="FirewallProtocolError.InternalFailure"/>;
///   no exception text ever crosses IPC.
/// - Promoting the persisted mode to enforcement is a mutation, so it needs
///   <see cref="FirewallCallerCapability.MutateMachinePolicy"/>: an elevated administrator or
///   SYSTEM. A caller holding only <see cref="FirewallCallerCapability.ReadStatus"/> — which is
///   what an unprivileged dashboard gets — can observe the machine but never arm it. The
///   privileged service, not the caller, performs the WFP mutation.
/// - Enforcement is refused outright when the engine cannot filter, rather than persisting a
///   mode that reports as armed while nothing is enforced.
/// </summary>
public sealed partial class FirewallRequestDispatcher
{
    private readonly FirewallPolicyStore _store;
    private readonly IFirewallMutationAuthority _authority;
    private readonly PendingOutboundLog _pending;
    private readonly AskMonitor _ask;
    private readonly Action<FirewallDispatchFailure>? _failureObserver;

    /// <param name="pending">
    /// The apps observed reaching the network with no policy. Optional because a host that does
    /// not observe is a valid configuration; an empty log then reports honestly that nothing was
    /// seen, rather than the command failing.
    /// </param>
    public FirewallRequestDispatcher(
        FirewallPolicyStore store,
        IFirewallMutationAuthority authority,
        PendingOutboundLog? pending = null,
        Action<FirewallDispatchFailure>? failureObserver = null,
        AskMonitor? ask = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _authority = authority ?? throw new ArgumentNullException(nameof(authority));
        _pending = pending ?? new PendingOutboundLog();
        _failureObserver = failureObserver;
        _ask = ask ?? new AskMonitor();
    }

    public async Task<FirewallCommandResponse> DispatchAsync(
        FirewallCommandRequest request,
        bool callerAuthorised,
        CancellationToken cancellationToken = default) =>
        await DispatchAsync(request, callerAuthorised ? FirewallCallerCapability.MutateMachinePolicy : FirewallCallerCapability.None,
            cancellationToken).ConfigureAwait(false);

    public async Task<FirewallCommandResponse> DispatchAsync(
        FirewallCommandRequest request,
        FirewallCallerCapability capability,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (capability == FirewallCallerCapability.None ||
            (NeedsAdministrator(request) && capability != FirewallCallerCapability.MutateMachinePolicy))
        {
            return Failure(request, FirewallProtocolError.Unauthorized);
        }

        try
        {
            return request.Command switch
            {
                FirewallCommand.GetStatus => await GetStatusAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.ListPolicies => await ListPoliciesAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.ListPending => await ListPendingAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.UpsertPolicy => await UpsertPolicyAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.RemovePolicy => await RemovePolicyAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.EnableEnforcement => await EnableEnforcementAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.EmergencyDisable => await EmergencyDisableAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.ListPrompts => await ListPromptsAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.AnswerPrompt => await AnswerPromptAsync(request, cancellationToken).ConfigureAwait(false),
                FirewallCommand.EnableAsk => await SetAskAsync(request, enable: true, cancellationToken).ConfigureAwait(false),
                FirewallCommand.DisableAsk => await SetAskAsync(request, enable: false, cancellationToken).ConfigureAwait(false),
                _ => Failure(request, FirewallProtocolError.InvalidRequest),
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // No exception detail crosses the wire: the caller learns only that the
            // command could not be completed.
            //
            // The filter is deliberately every type but cancellation, rather than a list.
            // It used to name six exception types, and Win32Exception was not among them —
            // yet Win32Exception is what the entire WFP path raises: FwpmGetAppIdFromFileName0
            // fails as soon as a blocked application's binary is gone, and that call sits under
            // a plain GetStatus, reachable by any interactive caller the pipe ACL admits for
            // reading. The escape reached the listener, which classified it as terminal, stopped
            // the host, and closed the dynamic WFP session — so BFE destroyed every filter it
            // owned. Deleting one's own blocked binary and opening the dashboard disabled
            // enforcement for every application on the machine, with no privilege at all.
            // JsonException escaped identically.
            //
            // A dispatch failure is a fact about one command. Whether the endpoint itself is
            // still sound is a separate question, decided by the transport, and no enumeration
            // of exception types written in advance can be trusted to keep the two apart.
            ObserveFailure(request.Command, ex);
            return Failure(request, FirewallProtocolError.InternalFailure);
        }
    }

    private void ObserveFailure(FirewallCommand command, Exception exception)
    {
        if (_failureObserver is null)
        {
            return;
        }

        try
        {
            _failureObserver(ClassifyFailure(command, exception));
        }
        catch (Exception)
        {
            // Diagnostics are strictly best-effort. A failing logger must never change the IPC
            // response, escape into the listener, or tear down the dynamic WFP session.
        }
    }

    internal static FirewallDispatchFailure ClassifyFailure(
        FirewallCommand command,
        Exception exception)
    {
        if (exception is IFirewallFailureCode coded && StableFailureCode(coded.Code) is { } code)
        {
            return new(command, FirewallDispatchFailureKind.Coded, code);
        }

        var failure = exception.GetBaseException();
        var kind = failure switch
        {
            System.ComponentModel.Win32Exception => FirewallDispatchFailureKind.Native,
            FirewallStorageTrustException => FirewallDispatchFailureKind.StorageTrust,
            UnauthorizedAccessException or System.Security.SecurityException =>
                FirewallDispatchFailureKind.Unauthorized,
            IOException => FirewallDispatchFailureKind.Io,
            InvalidOperationException => FirewallDispatchFailureKind.InvalidOperation,
            ArgumentException => FirewallDispatchFailureKind.Configuration,
            _ => FirewallDispatchFailureKind.Unexpected,
        };
        return new(command, kind);
    }

    private static string? StableFailureCode(string? code) =>
        code is { Length: > 0 and <= 64 }
        && code.All(character => char.IsAsciiLetterOrDigit(character) || character == '_')
            ? code
            : null;

    private async Task<FirewallCommandResponse> GetStatusAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        FirewallRuntimeStatus status;
        try
        {
            status = await _authority.GetRuntimeStatusAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (FirewallStorageTrustException)
        {
            return Failure(request, FirewallProtocolError.NotSupported);
        }
        return Success(request) with { Status = DescribeStatus(status) };
    }

    private async Task<FirewallCommandResponse> ListPoliciesAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        var offset = request.Offset!.Value;
        var limit = request.Limit!.Value;

        var load = await _store.LoadOrAuditAsync(cancellationToken).ConfigureAwait(false);
        if (!load.StorageTrusted)
        {
            return Failure(request, FirewallProtocolError.NotSupported);
        }
        if (load.RecoveredToAuditOnly)
        {
            return Failure(request, FirewallProtocolError.InternalFailure);
        }
        // Deterministic ordering so paging is stable across calls.
        var ordered = load.Configuration.Policies
            .OrderBy(policy => policy.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(policy => policy.ExecutablePath, StringComparer.Ordinal)
            .ToList();

        if (request.ProtocolVersion < FirewallProtocolCodec.SnapshotPagingVersion)
        {
            return offset != 0 || ordered.Count > limit
                ? Failure(request, FirewallProtocolError.NotSupported)
                : Success(request) with { Policies = ordered.ToArray() };
        }

        var snapshotVersion = FirewallSnapshotVersion.ForPolicies(ordered);
        if (offset > 0 && !string.Equals(
                request.SnapshotVersion, snapshotVersion, StringComparison.Ordinal))
        {
            return Failure(request, FirewallProtocolError.SnapshotChanged);
        }
        if (offset > ordered.Count)
        {
            return Failure(request, FirewallProtocolError.InvalidRequest);
        }

        var page = ordered.Skip(offset).Take(limit).ToArray();
        var consumed = offset + page.Length;
        int? nextOffset = consumed < ordered.Count ? consumed : null;

        return Success(request) with
        {
            Policies = page,
            NextOffset = nextOffset,
            SnapshotVersion = snapshotVersion,
            SnapshotCount = ordered.Count,
        };
    }

    /// <summary>
    /// The apps seen reaching the network that the operator has never ruled on. Paged like the
    /// policy list, and for the same reason: a page of long paths would otherwise overrun the
    /// message budget the codec enforces.
    /// </summary>
    private async Task<FirewallCommandResponse> ListPendingAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        var offset = request.Offset!.Value;
        var limit = request.Limit!.Value;

        var load = await _store.LoadOrAuditAsync(cancellationToken).ConfigureAwait(false);
        if (!load.StorageTrusted)
        {
            return Failure(request, FirewallProtocolError.NotSupported);
        }
        if (load.RecoveredToAuditOnly)
        {
            return Failure(request, FirewallProtocolError.InternalFailure);
        }

        // The observer already filters on a snapshot a few seconds old, so an app ruled on just
        // now could still be in the log. Filtering here too means the operator never sees a
        // decision they have already taken offered back to them.
        var ruled = load.Configuration.Policies
            .Where(policy => policy.Enabled && policy.Action != OutboundAction.Ask)
            .Select(policy => policy.ExecutablePath)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var ordered = _pending.Snapshot()
            .Where(app => !ruled.Contains(app.ExecutablePath))
            .OrderByDescending(app => app.LastSeenUtc)
            .ThenBy(app => app.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(app => app.ExecutablePath, StringComparer.Ordinal)
            .ToList();

        if (request.ProtocolVersion < FirewallProtocolCodec.SnapshotPagingVersion)
        {
            return offset != 0 || ordered.Count > limit
                ? Failure(request, FirewallProtocolError.NotSupported)
                : Success(request) with { Pending = ordered.ToArray() };
        }

        var snapshotVersion = FirewallSnapshotVersion.ForPending(ordered);
        if (offset > 0 && !string.Equals(
                request.SnapshotVersion, snapshotVersion, StringComparison.Ordinal))
        {
            return Failure(request, FirewallProtocolError.SnapshotChanged);
        }
        if (offset > ordered.Count)
        {
            return Failure(request, FirewallProtocolError.InvalidRequest);
        }

        var page = ordered.Skip(offset).Take(limit).ToArray();
        var consumed = offset + page.Length;
        int? nextOffset = consumed < ordered.Count ? consumed : null;

        return Success(request) with
        {
            Pending = page,
            NextOffset = nextOffset,
            SnapshotVersion = snapshotVersion,
            SnapshotCount = ordered.Count,
        };
    }

    private async Task<FirewallCommandResponse> UpsertPolicyAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        var policy = NormalisePolicy(request.Policy!);
        if (policy.Action == OutboundAction.Ask)
        {
            // Ask means "no durable ruling" in the current user-mode design: WFP cannot suspend
            // a connection while waiting for UI. Remove any prior Allow/Block and keep the app in
            // pending so its next observed connection is offered again.
            await _authority.RemovePolicyAsync(policy.ExecutablePath, cancellationToken).ConfigureAwait(false);
            return Success(request);
        }

        await _authority.UpsertPolicyAsync(policy, cancellationToken).ConfigureAwait(false);
        // Ruled on, so no longer pending: drop it now rather than let it linger until the
        // observer's snapshot goes stale and offer the operator a decision they just took.
        _pending.Resolve(policy.ExecutablePath);
        _ask.Resolve(policy.ExecutablePath);

        return Success(request);
    }

    private async Task<FirewallCommandResponse> RemovePolicyAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        await _authority.RemovePolicyAsync(request.ExecutablePath!, cancellationToken).ConfigureAwait(false);

        return Success(request);
    }

    private async Task<FirewallCommandResponse> EnableEnforcementAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        // Arming a machine whose engine cannot filter would persist Enforcement while every
        // stored block stays inert. The status would then read "audit-only" for a mode that
        // says otherwise, and the operator would believe the blocks are live. Refuse instead.
        if (!_authority.EngineSupported)
        {
            return Failure(request, FirewallProtocolError.NotSupported);
        }

        // The returned configuration is deliberately discarded: the status reported back is taken
        // from the authority afterwards, under its own serialization, so the reply can never mix a
        // pre-transition mode with a post-transition runtime state.
        _ = await _authority.EnableEnforcementAsync(cancellationToken).ConfigureAwait(false);

        return Success(request) with { Status = await DescribeStatusAsync(cancellationToken).ConfigureAwait(false) };
    }

    private async Task<FirewallCommandResponse> EmergencyDisableAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        // The emergency path always attempts removal of WinSight-owned WFP state. Corrupt content
        // in trusted storage is replaced with AuditOnly. Untrusted storage is never touched: after
        // cleanup the authority raises a coded, audited partial-recovery failure instead.
        _ = await _authority.EmergencyDisableAsync(cancellationToken).ConfigureAwait(false);
        _ask.Clear();

        return Success(request) with { Status = await DescribeStatusAsync(cancellationToken).ConfigureAwait(false) };
    }

    private async Task<FirewallServiceStatus> DescribeStatusAsync(CancellationToken cancellationToken)
    {
        var status = await _authority.GetRuntimeStatusAsync(cancellationToken).ConfigureAwait(false);
        return DescribeStatus(status);
    }

    private FirewallServiceStatus DescribeStatus(FirewallRuntimeStatus status)
    {
        // The desired durable mode says what the service should attempt after a restart. It is
        // not evidence that native filters were applied. Only the serialized authority can
        // attest an active runtime state.
        var enforcementEnabled = status.EnforcementEnabled;
        // Carry every known observation gap, not only capacity drops. An unrulable connection or a
        // dead ETW pump must not produce the same zero as a healthy observer on a quiet machine.
        var (ask, pause) = DescribeAsk(status);
        return new FirewallServiceStatus(
            status.Mode, status.EngineSupported, enforcementEnabled, _pending.UnrecordedObservations,
            status.EffectiveState, ask, pause, _ask.UnshownBlocks);
    }

    private static AppFirewallPolicy NormalisePolicy(AppFirewallPolicy policy) =>
        policy with { ExecutablePath = OutboundPolicyEvaluator.CanonicalPath(policy.ExecutablePath) };

    private static FirewallCommandResponse Success(FirewallCommandRequest request) =>
        new(request.ProtocolVersion, request.RequestId, Success: true);

    private static FirewallCommandResponse Failure(
        FirewallCommandRequest request, FirewallProtocolError error) =>
        new(request.ProtocolVersion, request.RequestId, Success: false, error);
}
