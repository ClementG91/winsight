using System.Globalization;
using System.Text;

using WinSight.Core;
using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// The state of this computer the operator chose to remember, and what changed since.
/// </summary>
/// <remarks>
/// <b>What it cannot promise.</b> The reference is a file of the user. A program running as that user
/// can rewrite it and make its own traces look old, so a comparison with nothing in it is no proof.
/// Copy the file elsewhere and use <c>winsight diff</c> when that matters.
///
/// <b>Saving is apart from reading.</b> Only the command line's <c>--save</c> and the dashboard's button
/// write it, so the MCP server, which can only read, cannot make the changes it is asked about disappear.
/// </remarks>
public sealed class SystemReference
{
    /// <summary>On the one line of a comparison that could not be made, beside why.</summary>
    public const string UnavailableKind = "referenceUnavailable";

    private const string ReportTool = "reference";

    private readonly string _path;
    private readonly Func<string, CancellationToken, ToolReport> _scan;

    /// <param name="path">Where the reference is kept.</param>
    /// <param name="scan">Runs one check in full, from its command.</param>
    internal SystemReference(string path, Func<string, CancellationToken, ToolReport> scan)
    {
        _path = path;
        _scan = scan;
    }

    /// <summary>
    /// The checks it keeps: what is configured or installed, which stays the same until somebody changes
    /// it. Connections, processes and loaded modules come and go by themselves.
    /// </summary>
    public static IReadOnlyList<string> Commands { get; } =
        ["persistence", "av", "extensions", "certs", "hosts", "input", "integrity", "drivers", "hijack", "firewall",
            "netconfig", "remote"];

    public static SystemReference CreateDefault() => new(
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WinSight", "reference.json"),
        // Never a network lookup: what VirusTotal answers today is not a change of this computer.
        (command, cancellationToken) => Adapters.Run(
            command, flaggedOnly: false, allowNetworkLookups: false, cancellationToken));

    /// <summary>Reads this computer and keeps the result, replacing the previous reference.</summary>
    /// <returns>What was kept, or null when the file could not be written.</returns>
    public ToolReport? Save(IProgress<ScanProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        var reports = Scan(progress, cancellationToken);
        using var json = new StringWriter();
        ReportRenderer.RenderJson(reports, json);
        return AtomicFile.TryWrite(_path, Encoding.UTF8.GetBytes(json.ToString())) ? Describe() : null;
    }

    /// <summary>When the reference was saved, and what it holds.</summary>
    public ToolReport Describe()
    {
        var (reference, error) = Read();
        if (reference is null)
        {
            return Unavailable(ReportTool, error);
        }
        var items = reference.Reports.Select(report => new ReportItem(
            Severity.Info,
            report.Tool,
            $"{report.Items.Count} item(s), {report.NotableCount} flagged",
            new Dictionary<string, string?>
            {
                ["tool"] = report.Tool,
                ["itemCount"] = report.Items.Count.ToString(CultureInfo.InvariantCulture),
                ["notableCount"] = report.NotableCount.ToString(CultureInfo.InvariantCulture),
            })).ToList();
        return new ToolReport(
            ReportTool,
            $"saved {reference.GeneratedAt.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)}, {items.Count} check(s)",
            items);
    }

    /// <summary>When the reference was saved, or whether there is one that cannot be read.</summary>
    public (DateTimeOffset? SavedAt, bool Unusable) State()
    {
        var (reference, error) = Read();
        return (reference?.GeneratedAt, error is not null);
    }

    /// <summary>What changed on this computer since the reference was saved.</summary>
    public ToolReport Changes(
        bool flaggedOnly = false,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var (reference, error) = Read();
        if (reference is null)
        {
            return Unavailable(ReportComparison.Tool, error);
        }
        return ReportComparison.Filter(
            ReportComparison.Compare(reference.Reports, reference.GeneratedAt, Scan(progress, cancellationToken)),
            flaggedOnly);
    }

    /// <summary>Whether a report says that there was nothing to compare with.</summary>
    public static bool IsUnavailable(ToolReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        return report.Items is [var only] && only.Fields.GetValueOrDefault("kind") == UnavailableKind
            && !only.Fields.ContainsKey("change");
    }

    private List<ToolReport> Scan(IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var reports = new List<ToolReport>(Commands.Count);
        foreach (var command in Commands)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(new ScanProgress(reports.Count, Commands.Count, command));
            reports.Add(_scan(command, cancellationToken));
            progress?.Report(new ScanProgress(reports.Count, Commands.Count, command));
        }
        return reports;
    }

    private (ReportEnvelope? Reference, string? Error) Read()
    {
        using var file = AutomaticFileAccess.TryAcquire(_path, out var missing);
        return missing ? (null, null) : SavedReportFile.Read(_path);
    }

    /// <param name="tool">The report that was asked for.</param>
    /// <param name="error">Why the file could not be read, or null when there is none.</param>
    private static ToolReport Unavailable(string tool, string? error)
    {
        var reason = error is null
            ? "no reference saved yet"
            : $"the saved reference cannot be used: {error}";
        var summary = tool == ReportComparison.Tool ? $"{reason}; nothing was compared" : reason;
        return new ToolReport(tool, summary, [
            new ReportItem(
                Severity.Unverified,
                reason,
                "save one with `winsight reference --save`, or in the dashboard",
                new Dictionary<string, string?>
                {
                    ["kind"] = UnavailableKind,
                    ["reason"] = error is null ? "missing" : "unreadable",
                }),
        ]);
    }
}
