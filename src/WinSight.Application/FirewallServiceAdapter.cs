using WinSight.Firewall;
using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// Projects the outbound-firewall service view into the shared report shape the
/// dashboard renders, and builds a gateway over the real pipe client. Read-only: it
/// never mutates policy. Executable paths are preserved verbatim as forensic evidence;
/// only the WinSight-owned status and action labels are localized downstream.
/// </summary>
public static class FirewallServiceAdapter
{
    /// <summary>The report tool name, matching the dashboard navigation entry.</summary>
    public const string ReportTool = "outbound-firewall";

    /// <summary>A gateway over the real, authenticated firewall service pipe.</summary>
    public static FirewallServiceGateway CreateGateway() => new(new FirewallServiceClient());

    /// <summary>
    /// A posture-only view of the same pipe, for callers that must never be able to change policy.
    /// </summary>
    public static IFirewallPostureReader CreatePostureReader() => new FirewallPostureReader(CreateGateway());

    /// <summary>Maps a service view into a report, optionally retaining only actionable rows.</summary>
    /// <param name="ask">The prompts and temporary answers, which only the dashboard reads.</param>
    public static ToolReport BuildReport(
        FirewallServiceView view, bool flaggedOnly = false, FirewallAskView? ask = null)
    {
        ArgumentNullException.ThrowIfNull(view);
        var builder = new ToolReport.Builder(ReportTool);

        var statusNotable = !view.ServiceAvailable
            || view.EffectiveState == FirewallEnforcementState.Degraded
            || view.Ask == FirewallAskState.Paused
            || view.UnshownBlocks > 0
            || view.UnrecordedApps > 0;
        if (!flaggedOnly || statusNotable)
        {
            builder.Add(
                statusNotable ? Severity.Notable : Severity.Info,
                "service",
                view.ServiceAvailable ? view.EffectiveState.ToString() : "Unavailable",
                new Dictionary<string, string?>
                {
                    ["kind"] = "status",
                    ["available"] = view.ServiceAvailable.ToString(),
                    ["mode"] = view.Mode.ToString(),
                    ["enforcement"] = view.EnforcementEnabled.ToString(),
                    ["effectiveState"] = view.EffectiveState.ToString(),
                    ["ask"] = view.Ask == FirewallAskState.Paused ? view.AskPause.ToString() : view.Ask.ToString(),
                    ["unshown"] = view.UnshownBlocks.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["unrecorded"] = view.UnrecordedApps.ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
        }

        // Blocked right now and waiting for somebody: before everything else.
        foreach (var prompt in ask?.Prompts ?? [])
        {
            builder.Add(
                Severity.Notable,
                prompt.ExecutablePath,
                prompt.Remote,
                new Dictionary<string, string?>
                {
                    ["kind"] = "prompt",
                    ["path"] = prompt.ExecutablePath,
                    ["remote"] = prompt.Remote,
                    ["firstSeen"] = prompt.FirstSeenUtc.ToString("o", System.Globalization.CultureInfo.InvariantCulture),
                    ["attempts"] = prompt.Attempts.ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
        }

        var asked = (ask?.Prompts.Select(prompt => prompt.ExecutablePath) ?? [])
            .Concat(ask?.Temporary.Select(decision => decision.ExecutablePath) ?? [])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // An app that reached the network with nobody having ruled on it is the one thing here that
        // genuinely wants a human, so it is Notable: it survives the "only what needs attention"
        // filter and makes a scripted check exit non-zero. It is listed before the settled policies.
        foreach (var app in view.Pending.Where(app => !asked.Contains(app.ExecutablePath)))
        {
            builder.Add(
                Severity.Notable,
                app.ExecutablePath,
                app.LastRemote,
                new Dictionary<string, string?>
                {
                    ["kind"] = "pending",
                    ["path"] = app.ExecutablePath,
                    ["remote"] = app.LastRemote,
                    ["firstSeen"] = app.FirstSeenUtc.ToString("o", System.Globalization.CultureInfo.InvariantCulture),
                    ["lastSeen"] = app.LastSeenUtc.ToString("o", System.Globalization.CultureInfo.InvariantCulture),
                    ["observations"] = app.Observations.ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
        }

        foreach (var decision in flaggedOnly ? [] : ask?.Temporary ?? [])
        {
            builder.Add(
                Severity.Info,
                decision.ExecutablePath,
                decision.Action.ToString(),
                new Dictionary<string, string?>
                {
                    ["kind"] = "temporary",
                    ["path"] = decision.ExecutablePath,
                    ["action"] = decision.Action.ToString(),
                });
        }

        foreach (var policy in view.Policies
                     .Where(_ => !flaggedOnly)
                     .OrderBy(p => p.ExecutablePath, StringComparer.OrdinalIgnoreCase))
        {
            builder.Add(
                Severity.Info,
                policy.ExecutablePath,
                policy.Action.ToString(),
                new Dictionary<string, string?>
                {
                    ["kind"] = "policy",
                    ["path"] = policy.ExecutablePath,
                    ["action"] = policy.Action.ToString(),
                    ["enabled"] = policy.Enabled.ToString(),
                });
        }

        // Summary is a protocol-facing invariant, not dashboard presentation. The dashboard
        // localizes status from the structured fields above; keeping this bounded avoids adding
        // an English-only sentence to an otherwise localized user surface.
        var summary = view.ServiceAvailable ? view.EffectiveState.ToString() : "Unavailable";
        return builder.Build(summary);
    }
}
