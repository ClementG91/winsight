using WinSight.Attribution;
using WinSight.Persistence;

namespace WinSight.Application;

/// <summary>
/// UI-agnostic rendering of a live persistence detection (Guardian) into the sentence an operator
/// reads and the localization key the tray balloon uses. Kept out of WPF so both are unit-tested
/// without a UI.
/// </summary>
/// <remarks>
/// This once also built a parallel <c>persistence-live</c> report of the current session's arrivals.
/// Nothing ever rendered it: Guardian's detections reach the operator through the alert journal,
/// which does the same job and survives a restart and a suppressed balloon — the failure modes the
/// journal was built for in the first place. A second, unreachable rendering path in a security tool
/// is worse than no second path, because it drifts from the live one while still looking tested, so
/// it was removed rather than wired up, and the one thing it showed that the journal did not — the
/// signature verdict — moved into the journal line below.
/// </remarks>
public static class PersistenceMonitorPresenter
{
    /// <summary>
    /// The journal line for a detection: what arrived, where it points, whether it is signed, and —
    /// when attribution was watching and can say — which program put it there.
    /// </summary>
    /// <remarks>
    /// Lives here rather than in the dashboard because it is the one sentence an operator reads when
    /// they come back to a machine that alerted while they were away, and a sentence that important
    /// should be pinned by tests instead of assembled inline in a WPF event handler.
    ///
    /// The journal records the full executable path, not just the file name shown in the balloon: it
    /// is opened deliberately, on one's own machine, precisely because one needs to know exactly
    /// which program to look at.
    /// </remarks>
    /// <param name="health">
    /// Attribution's account of itself, so an absent author is explained rather than merely missing.
    /// A nameless alert that does not say why is read as "attribution had nothing to report", which
    /// is indistinguishable from "attribution was never running".
    /// </param>
    public static string AlertDetail(
        PersistenceEvent detection,
        Func<string?, DateTimeOffset, WriteObservation?>? attribute = null,
        AttributionHealth? health = null)
    {
        ArgumentNullException.ThrowIfNull(detection);
        var entry = detection.Entry;
        // The executable, never the raw command: this line is journalled and served to MCP clients
        // as prose, outside the sensitive-evidence gate that withholds command lines, and an entry
        // with no resolvable image fell back to its whole command, arguments and payload included.
        var target = entry.ImagePath ?? entry.ExpectedImagePath ?? Adapters.CommandHead(entry.Command);
        var line = $"{entry.Name} — {target} [{StatusLabel(entry.Status)}{AbuseSuffix(entry)}]";
        return AttributionNote.Describe(
            line, attribute?.Invoke(entry.Location, detection.FirstSeenUtc), health);
    }

    /// <summary>
    /// The journal line for an arrival that an Allow rule kept from interrupting the operator.
    /// </summary>
    /// <remarks>
    /// Allow silences the interruption, never the record. The rule store is writable by anything that
    /// runs as this user, so software installing persistence could first plant a rule for its own
    /// entry; if silenced arrivals left no trace, that would make the entry vanish from WinSight. The
    /// arrival is therefore still journalled - shown by <c>winsight alerts</c> and to MCP clients - and
    /// names the rule together with the command that revokes it.
    /// </remarks>
    public static string SuppressedDetail(string alertDetail, Guid ruleId)
    {
        ArgumentNullException.ThrowIfNull(alertDetail);
        return $"not announced: allowed by rule {ruleId} (winsight revoke {ruleId} --confirm) — {alertDetail}";
    }

    /// <summary>The journal line for WinSight's own sign-in entry: recorded, not announced.</summary>
    public static string OwnEntryDetail(string alertDetail)
    {
        ArgumentNullException.ThrowIfNull(alertDetail);
        return $"not announced: WinSight's own start at sign-in, turned on in its settings — {alertDetail}";
    }

    /// <summary>
    /// The command-line reason, appended to the signature verdict rather than replacing it.
    /// </summary>
    /// <remarks>
    /// This is the line an operator reads when they come back to a machine that alerted while they
    /// were away, and it is what <c>winsight_alerts</c> hands an MCP client. An entry flagged for
    /// its command line has a perfectly valid signature, so without this the loudest, least
    /// attended path in the product would announce a notable detection and then describe it as
    /// "signature valid" — the one reading that would send somebody back to bed.
    /// </remarks>
    private static string AbuseSuffix(AutostartEntry entry) =>
        InterpreterAbuseTriage.Describe(entry.Abuse) is { } reason ? $"; {reason}" : string.Empty;

    /// <summary>
    /// The localization key for the tray balloon shown when a new entry is detected. A notable
    /// arrival (unsigned / untrusted / missing) is loud; a signed-trusted arrival is calm.
    /// </summary>
    public static string BalloonMessageKey(PersistenceEvent detection)
    {
        ArgumentNullException.ThrowIfNull(detection);
        return detection.IsNotable ? "GuardianDetectedNotable" : "GuardianDetectedSigned";
    }

    /// <summary>The words the journal uses for a status. A recorded line keeps them, so they must not change.</summary>
    public static string StatusLabel(PersistenceStatus status) => status switch
    {
        PersistenceStatus.FileMissing => "file missing, signature not checked",
        PersistenceStatus.SignatureValid => "signature valid",
        PersistenceStatus.Unsigned => "unsigned",
        PersistenceStatus.InvalidSignature => "invalid signature",
        PersistenceStatus.AccessDenied => "access denied, signature not checked",
        _ => "verification error",
    };
}
