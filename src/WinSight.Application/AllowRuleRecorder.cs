using WinSight.Response;

namespace WinSight.Application;

/// <summary>
/// Stores an operator's "stop telling me about this" and journals it, for every monitor that offers one.
/// A suppression that cannot be audited is never left active.
/// </summary>
internal sealed class AllowRuleRecorder(RuleStore rules, IActionJournal journal, Func<DateTimeOffset> clock)
{
    private readonly RuleStore _rules = rules;

    /// <summary>
    /// The stored rule, or null when nothing is in force, so a caller never reports an Allow that did not
    /// happen.
    /// </summary>
    public ResponseRule? Allow(ResponseRule rule, string targetDescription, out ResponseResult result)
    {
        var prepared = Prepare(rule.Id, targetDescription);
        if (!prepared.Durable)
        {
            result = AddResult(rule.Id, ResponseOutcome.Failed, targetDescription,
                "action was not attempted because its audit intent could not be written; " + prepared.Detail) with
            {
                Diagnostics = new() { AuditIntent = prepared },
            };
            return null;
        }
        var stored = _rules.Add(rule, out var storage);
        var completed = Complete(
            stored is null ? ResponseOutcome.Failed : ResponseOutcome.Succeeded,
            rule.Id,
            targetDescription,
            reversible: stored is not null);
        result = AddResult(rule.Id,
            stored is null ? ResponseOutcome.Failed : ResponseOutcome.Succeeded, targetDescription,
            stored is null || storage.IgnoredEntries > 0 ? storage.Detail : null) with
        {
            Diagnostics = new() { AuditIntent = prepared, RuleMutation = storage, AuditCompletion = completed },
        };
        if (completed.Durable || stored is null)
        {
            if (!completed.Durable)
            {
                result = result with { Detail = result.Detail + "; " + completed.Detail };
            }
            return stored;
        }
        // A suppression whose completion cannot be audited must not silently remain active. Roll it
        // back only if it is still the exact object we added. The store checks its byte version and
        // activity under the same writer lock as removal; an ID or WriteFailed alone proves neither.
        // Prepared keeps the audit gap visible, including a replacement that we must preserve.
        var rollback = _rules.RemoveIfUnchanged(rule, out var rollbackStorage, out var activeConfirmed);
        var rolledBack = rollback is ResponseOutcome.Succeeded or ResponseOutcome.TargetNotFound;
        result = result with
        {
            Outcome = rolledBack ? ResponseOutcome.Failed : ResponseOutcome.PartiallyApplied,
            Reversible = activeConfirmed,
            Diagnostics = result.Diagnostics! with
            {
                AllowRollback = new(rollback, rollbackStorage,
                    rolledBack ? AllowRollbackState.ConfirmedAbsent
                    : activeConfirmed ? AllowRollbackState.ConfirmedActive
                    : rollback == ResponseOutcome.TargetChanged ? AllowRollbackState.TargetChanged
                    : AllowRollbackState.Unconfirmed),
            },
            Detail = "Allow completion could not be journalled; " + completed.Detail
                + (rolledBack ? "; the new rule is confirmed absent after rollback"
                    : activeConfirmed ? "; rollback failed and the rule remains active"
                    : rollback == ResponseOutcome.TargetChanged ? "; the rollback target changed; the replacement was preserved; the original rule's active state is unconfirmed; inspect winsight rules"
                    : "; rollback could not be verified; the rule's active state is unconfirmed; inspect winsight rules when storage is readable")
                + "; " + rollbackStorage.Detail,
        };
        return activeConfirmed ? stored : null;
    }

    private ResponseResult AddResult(Guid actionId, ResponseOutcome outcome, string target, string? detail) =>
        new(actionId, ResponseActionKind.AddRule, outcome, target, clock(),
            Reversible: outcome is ResponseOutcome.Succeeded or ResponseOutcome.PartiallyApplied, Detail: detail);

    private ActionJournalWriteResult Prepare(Guid actionId, string target) =>
        journal.TryAppendWithStatus(new ActionJournalEntry(
            actionId, ResponseActionKind.AddRule, ResponseOutcome.AuditPrepared, target, clock(),
            Reversible: false, Phase: ActionJournalPhase.Prepared));

    private ActionJournalWriteResult Complete(ResponseOutcome outcome, Guid actionId, string target, bool reversible) =>
        journal.TryAppendWithStatus(new ActionJournalEntry(
            actionId, ResponseActionKind.AddRule, outcome, target, clock(), reversible));
}
