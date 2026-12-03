using System.Globalization;

using WinSight.Core;
using WinSight.NetUsage;
using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// The two reports of <c>winsight usage</c>: one line per application, then one per day or hour.
/// </summary>
/// <remarks>
/// <b>Every line is <see cref="Severity.Info"/>.</b> A volume proves nothing: a backup and an
/// exfiltration look the same from here. The signature beside it is what makes a line worth a look,
/// and the flagged-only filter is not applied, since it would leave nothing to consult.
/// </remarks>
internal static class NetworkUsageReports
{
    internal const string AppsTool = "network-usage";
    internal const string TimelineTool = "network-usage-timeline";

    internal static IReadOnlyList<ToolReport> Build(
        NetworkUsageHistory history,
        ISignatureVerifier verifier,
        PackageNameResolver names,
        CancellationToken cancellationToken) =>
        [Apps(history, verifier, names, cancellationToken), Timeline(history)];

    private static ToolReport Apps(
        NetworkUsageHistory history,
        ISignatureVerifier verifier,
        PackageNameResolver names,
        CancellationToken cancellationToken)
    {
        var apps = history.Apps.Items;
        var verdicts = verifier.VerifyMany(
            apps.Select(app => app.Path).OfType<string>().ToList(), cancellationToken);
        var b = new ToolReport.Builder(AppsTool);
        foreach (var app in apps)
        {
            var family = app.Kind == UsageAppKind.Named && PackageNameResolver.IsPackageFamily(app.Id) ? app.Id : null;
            var appName = family is null ? null : names.NameOfFamily(family);
            SignatureVerdict? verdict =
                app.Path is not null && verdicts.TryGetValue(app.Path, out var known) ? known : null;
            b.Add(
                Severity.Info,
                Title(app, appName),
                Detail(app, verdict),
                new Dictionary<string, string?>(Volumes(app.Amount))
                {
                    ["kind"] = Kind(app, family),
                    ["app"] = AppKey(app),
                    ["path"] = app.Path,
                    ["appName"] = appName,
                    ["packageFamily"] = family,
                    ["signature"] = verdict?.State.ToString(),
                    ["signer"] = verdict?.Signer,
                    ["userInstalledTrust"] = verdict?.RestsOnUserInstalledTrust == true ? "true" : null,
                    ["microsoftSigned"] = verdict is { } verified ? Adapters.MicrosoftSignedField(verified) : null,
                });
        }
        Adapters.AddCoverageFinding(b, history.Apps);

        var since = history.Period.From.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var suffix = Adapters.CoverageSuffix(history.Apps);
        return b.Build(apps.Count == 0
            ? $"no network usage recorded by Windows since {since}{suffix}"
            : $"{apps.Count} application(s) since {since}, {Text(Total(apps))}"
                + (history.ConnectionsWithTraffic > 1
                    ? $", over {history.ConnectionsWithTraffic} connections (traffic through a VPN is counted for the application and again for the VPN program)"
                    : string.Empty)
                + suffix);
    }

    private static ToolReport Timeline(NetworkUsageHistory history)
    {
        var hourly = history.Period.Hourly;
        var b = new ToolReport.Builder(TimelineTool);
        foreach (var point in history.Timeline)
        {
            b.Add(
                Severity.Info,
                point.Bucket.Start.ToString(hourly ? "yyyy-MM-dd HH:mm" : "yyyy-MM-dd", CultureInfo.InvariantCulture),
                Text(point.Amount),
                new Dictionary<string, string?>(Volumes(point.Amount))
                {
                    ["kind"] = hourly ? "hour" : "day",
                    ["start"] = point.Bucket.Start.ToString("O", CultureInfo.InvariantCulture),
                    ["end"] = point.Bucket.End.ToString("O", CultureInfo.InvariantCulture),
                });
        }
        Adapters.AddCoverageFinding(b, history.Apps);
        return b.Build(
            $"traffic per {(hourly ? "hour" : "day")}, oldest first, all applications together"
            + Adapters.CoverageSuffix(history.Apps));
    }

    private static Dictionary<string, string?> Volumes(UsageAmount amount) => new()
    {
        ["receivedBytes"] = amount.Received.ToString(CultureInfo.InvariantCulture),
        ["sentBytes"] = amount.Sent.ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>
    /// What identifies a line. The drive path rather than the kernel one Windows records, because MCP
    /// hides the user's folder in drive paths only.
    /// </summary>
    internal static string AppKey(AppUsage app) => app.Path ?? app.Id;

    private static string Kind(AppUsage app, string? family) => app.Kind switch
    {
        UsageAppKind.Executable => "executable",
        UsageAppKind.System => "system",
        UsageAppKind.Unattributed => "unattributed",
        _ => family is null ? "other" : "package",
    };

    private static string Title(AppUsage app, string? appName) => app.Kind switch
    {
        UsageAppKind.Executable => Path.GetFileName(app.Id),
        UsageAppKind.System => "Windows kernel (System)",
        UsageAppKind.Unattributed => "not attributed to an application by Windows",
        _ => AvPresenter.Label(app.Id, appName),
    };

    private static string Detail(AppUsage app, SignatureVerdict? verdict)
    {
        var where = app.Kind == UsageAppKind.Executable ? $", {app.Path ?? app.Id}" : string.Empty;
        var signature = verdict is not { } known ? string.Empty
            : string.IsNullOrWhiteSpace(known.Signer) ? $"  [{known.State}]"
            : $"  [{known.State}, {known.Signer}]";
        return Adapters.WithUserRootNote(
            $"{Text(app.Amount)}{where}{signature}", verdict?.RestsOnUserInstalledTrust == true);
    }

    private static UsageAmount Total(IEnumerable<AppUsage> apps) =>
        apps.Aggregate(default(UsageAmount), (sum, app) => sum + app.Amount);

    private static string Text(UsageAmount amount) =>
        $"received {ByteText.English(amount.Received)}, sent {ByteText.English(amount.Sent)}";
}
