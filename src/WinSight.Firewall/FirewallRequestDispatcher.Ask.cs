using System.Text;

namespace WinSight.Firewall;

/// <summary>The commands behind Ask: who waits for an answer, the answer, and the switch.</summary>
public sealed partial class FirewallRequestDispatcher
{
    /// <summary>
    /// Anything that outlives the service needs an administrator. An answer that lasts until it
    /// restarts does not: someone sitting at the machine was just interrupted by the block.
    /// </summary>
    private static bool NeedsAdministrator(FirewallCommandRequest request) => request.Command switch
    {
        FirewallCommand.GetStatus or FirewallCommand.ListPolicies or FirewallCommand.ListPending
            or FirewallCommand.ListPrompts => false,
        FirewallCommand.AnswerPrompt =>
            request.Answer is not (FirewallAnswer.AllowUntilRestart or FirewallAnswer.BlockUntilRestart),
        _ => true,
    };

    /// <summary>
    /// The applications waiting for an answer. Asking for them is also how a dashboard says that
    /// somebody is there: without this call, unknown applications stop being blocked.
    /// </summary>
    private async Task<FirewallCommandResponse> ListPromptsAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        _ask.NoteDashboard();
        var status = await DescribeStatusAsync(cancellationToken).ConfigureAwait(false);
        var budget = FirewallProtocolCodec.MaxPathUtf8BytesPerMessage;
        bool Fits(string path) => (budget -= Encoding.UTF8.GetByteCount(path)) >= 0;
        return Success(request) with
        {
            Status = status,
            // Prompts first: they are the ones somebody is waiting for.
            Prompts = [.. _ask.Prompts().TakeWhile(prompt => Fits(prompt.ExecutablePath))],
            Temporary = [.. _authority.TemporaryDecisions
                .Take(FirewallProtocolCodec.MaxPoliciesPerMessage)
                .TakeWhile(decision => Fits(decision.ExecutablePath))],
        };
    }

    private async Task<FirewallCommandResponse> AnswerPromptAsync(
        FirewallCommandRequest request, CancellationToken cancellationToken)
    {
        // The path comes from the service's own record. A ticket it did not issue, or that was
        // already answered, decides nothing.
        if (_ask.Find(request.Ticket!.Value) is not { } prompt)
        {
            return Failure(request, FirewallProtocolError.InvalidRequest);
        }
        var action = request.Answer is FirewallAnswer.AllowAlways or FirewallAnswer.AllowUntilRestart
            ? OutboundAction.Allow
            : OutboundAction.Block;
        if (request.Answer is FirewallAnswer.AllowAlways or FirewallAnswer.BlockAlways)
        {
            await _authority.UpsertPolicyAsync(
                new AppFirewallPolicy(prompt.ExecutablePath, action), cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await _authority.DecideUntilRestartAsync(prompt.ExecutablePath, action, cancellationToken)
                .ConfigureAwait(false);
        }
        _ask.Resolve(prompt.ExecutablePath);
        _pending.Resolve(prompt.ExecutablePath);
        return Success(request);
    }

    private async Task<FirewallCommandResponse> SetAskAsync(
        FirewallCommandRequest request, bool enable, CancellationToken cancellationToken)
    {
        if (!_authority.EngineSupported)
        {
            return Failure(request, FirewallProtocolError.NotSupported);
        }
        if (enable)
        {
            await _authority.EnableAskAsync(cancellationToken).ConfigureAwait(false);
            // Turning it on again is how the user accepts a retry after the filters were altered.
            _ask.SetFiltersExact(true);
        }
        else
        {
            await _authority.DisableAskAsync(cancellationToken).ConfigureAwait(false);
            _ask.Clear();
        }
        return Success(request) with { Status = await DescribeStatusAsync(cancellationToken).ConfigureAwait(false) };
    }

    private (FirewallAskState State, FirewallAskPause Pause) DescribeAsk(FirewallRuntimeStatus status)
    {
        var (ask, pause) = _ask.Evaluate(status.AskUnknown);
        // Safe to ask is not yet asking: the service loop installs the filters within a second, and
        // until they are proven, unknown applications pass.
        return ask == FirewallAskState.Asking && !(status.BlocksUnknown && status.EnforcementEnabled)
            ? (FirewallAskState.Paused, FirewallAskPause.Starting)
            : (ask, pause);
    }
}
