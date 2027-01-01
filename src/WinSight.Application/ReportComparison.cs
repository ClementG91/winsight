using System.Globalization;

using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// What changed between two sets of reports: items added, removed or modified.
/// </summary>
/// <remarks>
/// <b>Why each check has a rule.</b> Reports are lists of what is there now, and most of what they say
/// moves by itself: pids, the peers of a browser, the date a certificate was last revoked-checked. Each
/// check therefore names the fields that identify an item and the few whose change means something.
/// Everything else is carried along and never compared.
///
/// <b>What is not a change.</b> A field only one of the two reports has, since the other came from
/// another version. A signature that could not be checked on one side, since that contradicts nothing.
/// And a list that was not read completely is said to be incomplete, because an item that could not be
/// read looks exactly like one that is gone.
/// </remarks>
public static class ReportComparison
{
    /// <summary>The name of the report this produces.</summary>
    public const string Tool = "changes";

    /// <summary>Before the name of a field, its value in the older report.</summary>
    public const string PreviousPrefix = "previous";

    /// <summary>On the line that says a check was not read completely.</summary>
    public const string Coverage = "comparisonCoverage";

    internal const string SeverityField = "severity";
    private const string SignatureField = "signature";
    private const string CommandField = "command";
    private const string UsersField = "users";
    private const string CoverageKind = "acquisitionCoverage";

    // Windows gives these ports out by itself, so they differ after each restart.
    private const int FirstDynamicPort = 49152;

    private static readonly string[] UserCountFields = ["userCount", "broadGroupCount"];

    private static readonly string[] SignatureFields =
        [SignatureField, "signer", "status", "userInstalledTrust", "microsoftSigned"];

    private static readonly Dictionary<string, Rule> Rules = new(StringComparer.Ordinal)
    {
        ["persistence"] = new(
            "persistence",
            Key: ["vector", "location", "name"],
            Compared:
            [
                CommandField, "image", "status", .. Signed, "commandLineConcern", "privilegedHost",
                "overridesMachineClass",
            ],
            KeyField: ServiceField),
        // In use or not is the moment the report was taken, so neither that nor the severity it sets counts.
        ["camera-mic"] = new("av", Key: ["kind", "app"], Compared: [], ComparesSeverity: false),
        ["connections"] = new(
            "net", Key: ["protocol", "external"], Compared: Signed, Identify: Endpoint),
        ["processes"] = new("processes", Key: ["name"], Compared: Signed, Identify: item => [Field(item, "path")]),
        ["modules"] = new("modules", Key: ["process", "path"], Compared: Signed),
        ["extensions"] = new(
            "extensions",
            Key: ["browser", "id"],
            Compared: ["version", "permissions", "hostPermissions", "highRisk", "location", "unsigned"],
            Identify: item => [ExtensionFolder(item)]),
        ["certificates"] = new(
            "certs", Key: ["store", "thumbprint"], Compared: ["risks", "hasPrivateKey", "userInstalled"]),
        ["hosts"] = new("hosts", Key: ["hostname", "ip"], Compared: []),
        ["netconfig"] = new(
            "netconfig", Key: ["scope", "kind", "subject"], Compared: ["value", "image", .. Signed]),
        ["remote"] = new(
            "remote",
            Key: ["kind"],
            Compared: ["state", "configured", "settings", "concern", UsersField],
            IsComparable: RemoteAccessComparison.IsComparable),
        ["input"] = new("input", Key: ["stack", "position", "name"], Compared: ["image", .. Signed, "concern"]),
        ["integrity"] = new(
            "integrity", Key: ["protection"], Compared: ["state", "concern", "registeredAntivirus"]),
        ["drivers"] = new("drivers", Key: ["name", "kind"], Compared: ["image", "start", .. Signed, "concern"]),
        ["hijack"] = new("hijack", Key: ["kind", "subject", "context"], Compared: ["exposure", "actionablePath"]),
        // A rule has no name of its own: several share one, and what it allows is what it is.
        ["firewall"] = new(
            "firewall", Key: ["name", "direction", "action", "enabled", "program", "ports"], Compared: []),
    };

    private static string[] Signed => [SignatureField, "signer", "userInstalledTrust"];

    // Compared without case: Windows paths and account names, which Windows itself does not tell apart
    // by case and reports in varying case. Every other field is compared exactly: an argument, a
    // Base64 payload or a URL path that only changed case is read differently by what uses it.
    private static readonly HashSet<string> CaseInsensitiveFields = new(StringComparer.Ordinal)
    {
        "image", "location", "actionablePath", "signer", "users", "broadGroup", "registeredAntivirus",
    };

    /// <summary>The scan commands whose reports can be compared.</summary>
    public static IReadOnlyList<string> Commands { get; } = Rules.Values.Select(rule => rule.Command).ToList();

    /// <summary>Every field whose change is reported, for whoever names them in another language.</summary>
    public static IReadOnlyList<string> ComparedFields { get; } =
        Rules.Values.SelectMany(rule => rule.Compared).Append(SeverityField).Distinct().ToList();

    /// <summary>The scan command behind a report that can be compared, or null.</summary>
    public static string? CommandFor(string tool) => Rules.GetValueOrDefault(tool)?.Command;

    /// <param name="before">The older reports.</param>
    /// <param name="beforeAt">When they were taken.</param>
    /// <param name="after">The newer reports.</param>
    public static ToolReport Compare(
        IReadOnlyList<ToolReport> before, DateTimeOffset beforeAt, IReadOnlyList<ToolReport> after)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);

        var old = ByTool(before);
        var current = ByTool(after);
        var items = old.Keys.Union(current.Keys)
            .SelectMany(tool => CompareTool(tool, old.GetValueOrDefault(tool), current.GetValueOrDefault(tool)))
            .OrderByDescending(item => item.Severity)
            .ToList();

        var incomplete = items.Count(item => Field(item, "kind") == Coverage && Field(item, "change") is null);
        var summary = $"since {beforeAt.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)}: "
            + $"{Count("added")} added, {Count("removed")} removed, {Count("modified")} modified, "
            + $"{items.Count(item => item.Severity == Severity.Notable)} flagged"
            + (incomplete == 0 ? string.Empty : $", {incomplete} check(s) not read completely");
        return new ToolReport(Tool, summary, items);

        int Count(string change) => items.Count(item => Field(item, "change") == change);
    }

    /// <summary>Only what needs attention, under the same counts.</summary>
    public static ToolReport Filter(ToolReport changes, bool flaggedOnly)
    {
        ArgumentNullException.ThrowIfNull(changes);
        return flaggedOnly
            ? changes with { Items = changes.Items.Where(item => item.Severity == Severity.Notable).ToList() }
            : changes;
    }

    // The same check can appear twice in a file somebody put together; the first one is kept.
    private static Dictionary<string, ToolReport> ByTool(IReadOnlyList<ToolReport> reports) =>
        reports.DistinctBy(report => report.Tool).ToDictionary(report => report.Tool, StringComparer.Ordinal);

    private static List<ReportItem> CompareTool(string tool, ToolReport? before, ToolReport? after)
    {
        if (!Rules.TryGetValue(tool, out var rule))
        {
            return [Note("notComparable", tool, "not compared: this is a history or a momentary reading")];
        }
        if (before is null)
        {
            return [Note("missingBefore", tool, "not compared: the older report does not have it")];
        }
        if (after is null)
        {
            return [Note("missingAfter", tool, "not compared: the newer report does not have it")];
        }

        var old = Index(before, rule);
        var current = Index(after, rule);
        var changes = new List<ReportItem>();
        foreach (var (key, item) in current)
        {
            if (!old.TryGetValue(key, out var previous))
            {
                changes.Add(Change("added", tool, item.Severity, item, item.Detail));
            }
            else if (ChangedFields(previous, item, rule) is { Count: > 0 } fields)
            {
                changes.Add(Modified(tool, previous, item, fields));
            }
        }
        changes.AddRange(old
            .Where(pair => !current.ContainsKey(pair.Key))
            .Select(pair => Change("removed", tool, Severity.Info, pair.Value, pair.Value.Detail)));
        if (IncompleteIn(before, after, rule) is { } incomplete)
        {
            changes.Add(new ReportItem(
                Severity.Unverified,
                $"{tool}: not read completely",
                $"incomplete in {(incomplete == "both" ? "both reports" : $"the report {(incomplete == "before" ? "taken before" : "taken after")}")}; "
                    + "an item that could not be read looks like one that is absent",
                new Dictionary<string, string?>
                {
                    ["kind"] = Coverage,
                    ["tool"] = tool,
                    ["incomplete"] = incomplete,
                }));
        }
        return changes;
    }

    private static Dictionary<string, ReportItem> Index(ToolReport report, Rule rule) => report.Items
        .Select(item => (Key: Identity(item, rule), Item: item))
        .Where(pair => pair.Key is not null)
        .GroupBy(pair => pair.Key!, StringComparer.OrdinalIgnoreCase)
        .ToDictionary(
            group => group.Key,
            group => group.Select(pair => pair.Item).MaxBy(item => item.Severity)!,
            StringComparer.OrdinalIgnoreCase);

    /// <summary>Null for a line that is about the reading and not about an item.</summary>
    private static string? Identity(ReportItem item, Rule rule) =>
        rule.Key.All(item.Fields.ContainsKey)
            ? string.Join('\0', rule.Key.Select(name => (rule.KeyField ?? Field)(item, name))
                .Concat(rule.Identify?.Invoke(item) ?? []))
            : null;

    /// <summary>
    /// The copy of a per-user service goes by the service it copies: Windows gives it another name at each
    /// sign-in.
    /// </summary>
    private static string? ServiceField(ReportItem item, string name)
    {
        var value = Field(item, name);
        return name is "name" or "location"
            && Field(item, "userServiceTemplate") is { } template
            && Field(item, "name") is { Length: > 0 } copy
            && value?.EndsWith(copy, StringComparison.Ordinal) == true
                ? value[..^copy.Length] + template
                : value;
    }

    private static string? IncompleteIn(ToolReport before, ToolReport after, Rule rule) =>
        (IsIncomplete(before, rule), IsIncomplete(after, rule)) switch
        {
            (true, true) => "both",
            (true, false) => "before",
            (false, true) => "after",
            _ => null,
        };

    private static bool IsIncomplete(ToolReport report, Rule rule) => report.Items.Any(item =>
        Identity(item, rule) is null
        && (Field(item, "kind") == CoverageKind || item.Fields.ContainsKey("unreadableLocations")));

    private static List<string> ChangedFields(ReportItem before, ReportItem after, Rule rule)
    {
        var signatureKnown = IsKnown(before) && IsKnown(after);
        var changed = rule.Compared
            .Where(name => signatureKnown || !SignatureFields.Contains(name))
            .Where(name => before.Fields.ContainsKey(name) && after.Fields.ContainsKey(name))
            .Where(name => !string.Equals(Field(before, name), Field(after, name), FieldComparison(name)))
            .Where(name => rule.IsComparable?.Invoke(name, before, after) ?? true);
        var flagChanged = rule.ComparesSeverity
            && signatureKnown
            && (rule.IsComparable?.Invoke(SeverityField, before, after) ?? true)
            && (before.Severity == Severity.Notable) != (after.Severity == Severity.Notable);
        return (flagChanged ? changed.Append(SeverityField) : changed).Order(StringComparer.Ordinal).ToList();
    }

    private static StringComparison FieldComparison(string name) =>
        CaseInsensitiveFields.Contains(name) ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    /// <summary>Whether the signature was checked, for an item that has one at all.</summary>
    private static bool IsKnown(ReportItem item) =>
        !item.Fields.TryGetValue(SignatureField, out var signature) || signature is not (null or "Unknown");

    private static ReportItem Modified(
        string tool, ReportItem before, ReportItem after, IReadOnlyList<string> changed)
    {
        string Say(string name) => name == CommandField
            // Never quoted: the MCP server withholds command lines by field, and cannot find one in prose.
            ? "command changed"
            : $"{name}: {Value(before, name) ?? "none"} -> {Value(after, name) ?? "none"}";
        var detail = string.Join("; ", changed.Select(Say));
        // The accounts are in their fields; whoever is not cleared for names still gets how many.
        var withoutNames = string.Join("; ", changed.Select(name => name == UsersField ? "users changed" : Say(name)));
        var fields = changed
            .Concat(changed.Contains(UsersField) ? UserCountFields.Where(before.Fields.ContainsKey) : [])
            .Select(name => KeyValuePair.Create(
                PreviousPrefix + char.ToUpperInvariant(name[0]) + name[1..], Value(before, name)))
            .Prepend(KeyValuePair.Create<string, string?>("changedFields", string.Join(", ", changed)));
        return Change("modified", tool, after.Severity, after, detail, fields) with
        {
            DetailWithoutNames = withoutNames,
        };
    }

    private static string? Value(ReportItem item, string name) =>
        name == SeverityField ? item.Severity.ToString().ToLowerInvariant() : Field(item, name);

    private static ReportItem Change(
        string change,
        string tool,
        Severity severity,
        ReportItem item,
        string detail,
        IEnumerable<KeyValuePair<string, string?>>? more = null)
    {
        var fields = new Dictionary<string, string?>(item.Fields)
        {
            ["change"] = change,
            ["tool"] = tool,
            ["item"] = item.Title,
        };
        foreach (var (name, value) in more ?? [])
        {
            fields[name] = value;
        }
        return new ReportItem(severity, $"{change}: {tool}, {item.Title}", detail, fields)
        {
            DetailWithoutNames = item.DetailWithoutNames,
        };
    }

    private static ReportItem Note(string kind, string tool, string detail) =>
        new(Severity.Info, tool, detail, new Dictionary<string, string?> { ["kind"] = kind, ["tool"] = tool });

    /// <summary>
    /// The program, and the port when it waits on a fixed one. Not the peer: which addresses a browser
    /// talks to changes every second.
    /// </summary>
    private static IEnumerable<string?> Endpoint(ReportItem item)
    {
        var local = Field(item, "local");
        var waits = Field(item, "protocol") == "UDP" || Field(item, "state") == "LISTENING";
        var fixedPort = int.TryParse(
            local?[(local.LastIndexOf(':') + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            && port < FirstDynamicPort;
        // A process gone before it could be named is listed by its pid, which is never the same twice.
        var process = Field(item, "process") is { } name && !name.StartsWith('(') ? name : null;
        return [Field(item, "image") ?? process, waits ? "waits" : "connects", waits && fixedPort ? local : null];
    }

    /// <summary>
    /// Where the extension is, without the folder named after its version. An unpacked one is its folder.
    /// </summary>
    private static string? ExtensionFolder(ReportItem item)
    {
        var path = Field(item, "path");
        return Field(item, "location") == "Profile" ? Path.GetDirectoryName(path) : path;
    }

    private static string? Field(ReportItem item, string name) => item.Fields.GetValueOrDefault(name);

    /// <param name="Command">The scan command that makes the report.</param>
    /// <param name="Key">The fields that identify an item. A line without all of them is not an item.</param>
    /// <param name="Compared">The fields whose change is a change of the item.</param>
    /// <param name="ComparesSeverity">Whether becoming flagged, or no longer being, counts by itself.</param>
    /// <param name="Identify">What else identifies an item, when it is not a field as it is.</param>
    /// <param name="KeyField">How a key field is read, when not as it is.</param>
    /// <param name="IsComparable">Whether a field that differs says something here, when that depends.</param>
    private sealed record Rule(
        string Command,
        IReadOnlyList<string> Key,
        IReadOnlyList<string> Compared,
        bool ComparesSeverity = true,
        Func<ReportItem, IEnumerable<string?>>? Identify = null,
        Func<string, ReportItem, ReportItem, bool>? IsComparable = null,
        Func<ReportItem, string, string?>? KeyField = null);
}
