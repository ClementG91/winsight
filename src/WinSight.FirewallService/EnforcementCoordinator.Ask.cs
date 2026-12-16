using WinSight.Firewall;

namespace WinSight.FirewallService;

/// <summary>
/// Ask, under the same lock as every other change to the filters. Three things are kept apart:
/// what the user asked for, which is stored; whether unknown applications are blocked right now,
/// which the service loop decides; and the temporary answers, which live here only.
/// </summary>
public sealed partial class EnforcementCoordinator
{
    /// <summary>One answer per application, so a bound is enough; more are refused, never replaced.</summary>
    internal const int MaxTemporaryDecisions = FirewallProtocolCodec.MaxPoliciesPerMessage;

    private IReadOnlyList<AppFirewallPolicy> _temporary = [];
    private bool _askArmed;
    private bool _blockUnknown;
    private IReadOnlySet<string> _ruled = new HashSet<string>();

    /// <summary>The user turned Ask on and the service reached enforcement with it.</summary>
    internal bool AskArmed => Volatile.Read(ref _askArmed);

    /// <summary>The filters that block unknown applications are installed and were proven exact.</summary>
    internal bool BlocksUnknown => Volatile.Read(ref _blockUnknown);

    public IReadOnlyList<AppFirewallPolicy> TemporaryDecisions => Volatile.Read(ref _temporary);

    /// <summary>The filters already decide about this application, so there is nothing to ask.</summary>
    internal bool IsRuled(string path) => Volatile.Read(ref _ruled).Contains(path);

    public async Task EnableAskAsync(CancellationToken cancellationToken = default) =>
        _ = await EnableEnforcementAsync(askUnknown: true, cancellationToken).ConfigureAwait(false);

    public Task DisableAskAsync(CancellationToken cancellationToken = default) =>
        LockedTransitionAsync(async () =>
        {
            var configuration = (await TrustedLoadAsync(cancellationToken).ConfigureAwait(false)).Configuration;
            ForgetAsk();
            if (configuration.Mode == OutboundFirewallMode.Enforcement)
            {
                // Traffic first: whatever happens to the file, unknown applications pass again.
                await ReconcileOrRemoveAllAsync(configuration.Policies).ConfigureAwait(false);
            }
            if (configuration.AskUnknown)
            {
                await _store.SaveAsync(configuration with { AskUnknown = false }, cancellationToken)
                    .ConfigureAwait(false);
            }
        }, cancellationToken);

    public Task DecideUntilRestartAsync(
        string executablePath, OutboundAction action, CancellationToken cancellationToken = default)
    {
        if (action == OutboundAction.Ask)
        {
            throw new ArgumentOutOfRangeException(nameof(action));
        }
        var path = OutboundPolicyEvaluator.CanonicalPath(executablePath);
        return LockedTransitionAsync(async () =>
        {
            var configuration = (await TrustedLoadAsync(cancellationToken).ConfigureAwait(false)).Configuration;
            if (!configuration.AskUnknown || !AskArmed)
            {
                // Not a failed transition: nothing was touched.
                throw new NotSupportedException("Ask is not active.");
            }
            if (configuration.Policies.Any(policy => Rules(policy) && PathEquals(policy.ExecutablePath, path)))
            {
                return;
            }
            var previous = TemporaryDecisions;
            var others = previous.Where(policy => !PathEquals(policy.ExecutablePath, path)).ToArray();
            if (others.Length >= MaxTemporaryDecisions)
            {
                throw new NotSupportedException("Too many temporary answers.");
            }
            SetTemporary([.. others, new AppFirewallPolicy(path, action)]);
            try
            {
                await ReconcileAndVerifyAsync(GetReconciler(), configuration.Policies, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception failure) when (IsTransitionFailure(failure))
            {
                SetTemporary(previous);
                await ReconcileOrRemoveAllAsync(configuration.Policies).ConfigureAwait(false);
                throw new FirewallTransitionException("AnswerApplyFailed", failure);
            }
        }, cancellationToken);
    }

    /// <summary>
    /// Adds or removes the filters that block unknown applications. Adding fails safe: if the new
    /// set cannot be proven, the old one comes back, and if even that fails, every filter goes.
    /// </summary>
    internal Task SetBlockUnknownAsync(bool block, CancellationToken cancellationToken = default) =>
        LockedTransitionAsync(async () =>
        {
            if (block == BlocksUnknown || (block && !AskArmed))
            {
                return;
            }
            if (!block)
            {
                await UnblockUnknownAsync().ConfigureAwait(false);
                return;
            }
            var configuration = (await TrustedLoadAsync(cancellationToken).ConfigureAwait(false)).Configuration;
            SetBlockUnknown(true);
            try
            {
                await ReconcileAndVerifyAsync(GetReconciler(), configuration.Policies, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception failure) when (IsTransitionFailure(failure))
            {
                SetBlockUnknown(false);
                await ReconcileOrRemoveAllAsync(configuration.Policies).ConfigureAwait(false);
                throw new FirewallTransitionException("AskApplyFailed", failure);
            }
        }, cancellationToken);

    private async Task UnblockUnknownAsync()
    {
        IReadOnlyList<AppFirewallPolicy> policies;
        try
        {
            policies = (await TrustedLoadAsync(CancellationToken.None).ConfigureAwait(false)).Configuration.Policies;
        }
        catch (Exception failure) when (IsTransitionFailure(failure))
        {
            // Letting unknown applications pass cannot wait for a file that no longer reads.
            await RemoveAllAsync(failure).ConfigureAwait(false);
            throw new FirewallTransitionException("AskPolicyUnreadable", failure);
        }
        SetBlockUnknown(false);
        await ReconcileOrRemoveAllAsync(policies).ConfigureAwait(false);
        SetEffectiveState(FirewallEnforcementState.Active);
    }

    /// <summary>Tells a block made by Ask from a block made by any other filter on the machine.</summary>
    internal async Task<IReadOnlySet<ulong>> UnknownBlockFilterIdsAsync(CancellationToken cancellationToken)
    {
        IReadOnlySet<ulong> ids = new HashSet<ulong>();
        await LockedAsync(() =>
        {
            if (BlocksUnknown)
            {
                ids = GetReconciler().UnknownBlockFilterIds();
            }
            return Task.CompletedTask;
        }, cancellationToken).ConfigureAwait(false);
        return ids;
    }

    /// <summary>
    /// Returns to a set that only contains the user's own blocks. When it cannot be proven, every
    /// WinSight filter is removed: an application blocked by mistake is worse here than one that
    /// passes, because nobody may be there to see it. The failure is then reported as degraded.
    /// </summary>
    private async Task ReconcileOrRemoveAllAsync(IReadOnlyList<AppFirewallPolicy> policies)
    {
        try
        {
            await ReconcileAndVerifyAsync(GetReconciler(), policies, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception failure) when (IsTransitionFailure(failure))
        {
            await RemoveAllAsync(failure).ConfigureAwait(false);
            throw new FirewallTransitionException("AskRollbackFailed", failure);
        }
    }

    private async Task RemoveAllAsync(Exception cause)
    {
        try
        {
            await GetReconciler().CleanupAllAsync(CancellationToken.None).ConfigureAwait(false);
            SetBlockUnknown(false);
        }
        catch (Exception cleanupFailure) when (IsTransitionFailure(cleanupFailure))
        {
            // The block may still be there. Saying so makes the service loop try again.
            SetBlockUnknown(true);
            throw RollbackFailed("AskCleanupFailed", cause, cleanupFailure);
        }
    }

    /// <summary>The stored rules plus the temporary answers no stored rule contradicts.</summary>
    private IReadOnlyList<AppFirewallPolicy> Effective(IReadOnlyList<AppFirewallPolicy> policies)
    {
        var temporary = TemporaryDecisions;
        if (temporary.Count == 0)
        {
            return policies;
        }
        var ruled = policies.Where(Rules)
            .Select(policy => policy.ExecutablePath)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. policies, .. temporary.Where(policy => !ruled.Contains(policy.ExecutablePath))];
    }

    private static bool Rules(AppFirewallPolicy policy) => policy.Enabled && policy.Action != OutboundAction.Ask;

    private void ForgetTemporary(string path)
    {
        if (TemporaryDecisions.Any(policy => PathEquals(policy.ExecutablePath, path)))
        {
            SetTemporary([.. TemporaryDecisions.Where(policy => !PathEquals(policy.ExecutablePath, path))]);
        }
    }

    private void ForgetAsk()
    {
        Volatile.Write(ref _askArmed, false);
        SetTemporary([]);
        SetBlockUnknown(false);
    }

    private void SetTemporary(IReadOnlyList<AppFirewallPolicy> decisions) =>
        Volatile.Write(ref _temporary, decisions);

    private void SetBlockUnknown(bool block)
    {
        Volatile.Write(ref _blockUnknown, block);
        InvalidateStatus();
    }
}
