using System.Globalization;

using WinSight.Core;
using WinSight.NetConfig;
using WinSight.NetMonitor;
using WinSight.Reporting;

namespace WinSight.Application;

public static partial class Adapters
{
    /// <summary>
    /// Where this computer sends its names and its traffic: DNS servers, name rules, proxies and scripts.
    /// </summary>
    /// <remarks>
    /// A DNS server or a proxy somebody chose is ordinary: they are listed so that a change can be seen,
    /// and only two things are flagged. A script fetched without encryption chooses the proxy of every
    /// site, and whoever is on the way can rewrite it. A proxy on this computer sees all the traffic, so
    /// the program behind it has to be one somebody signed.
    /// </remarks>
    public static ToolReport NetworkConfig(bool flaggedOnly, CancellationToken cancellationToken = default) =>
        NetworkConfig(
            NetworkConfigReader.Read(),
            () => new ConnectionMonitor(SharedVerifier).Snapshot(cancellationToken),
            flaggedOnly);

    /// <param name="settings">What was read.</param>
    /// <param name="connections">Asked only when an address points at this computer: it is the slow part.</param>
    /// <param name="flaggedOnly">Leave out what needs no attention.</param>
    internal static ToolReport NetworkConfig(
        AcquisitionSnapshot<NetworkSetting> settings, Func<IReadOnlyList<Connection>> connections, bool flaggedOnly)
    {
        var listening = new Lazy<IReadOnlyList<Connection>>(
            () => connections().Where(c => c.State.Equals("LISTENING", StringComparison.OrdinalIgnoreCase)).ToList());
        var rows = settings.Items
            .Select(setting => NetworkConfigRow(setting, listening))
            .OrderByDescending(row => row.Severity)
            .ToList();
        var b = new ToolReport.Builder("netconfig");
        foreach (var row in rows.Where(row => !flaggedOnly || row.Severity != Severity.Info))
        {
            b.Add(row.Severity, row.Title, row.Detail, row.Fields);
        }
        AddCoverageFinding(b, settings);
        return b.Build(
            $"{rows.Count} network setting(s), {rows.Count(row => row.Severity == Severity.Notable)} flagged"
                + CoverageSuffix(settings));
    }

    private static ReportItem NetworkConfigRow(NetworkSetting setting, Lazy<IReadOnlyList<Connection>> listening)
    {
        var fields = new Dictionary<string, string?>
        {
            ["kind"] = setting.Kind.ToString(),
            ["scope"] = setting.Scope,
            // Not "subject" for what the network hands out: it changes with the network, so a comparison
            // of two reports must not take it for something somebody changed.
            [setting.Kind == NetworkSettingKind.DhcpDns ? "adapter" : "subject"] = setting.Subject,
            ["value"] = setting.Value,
            ["location"] = setting.Location,
        };
        var severity = Severity.Info;
        string? note = null;
        if (setting.Kind is NetworkSettingKind.Proxy or NetworkSettingKind.AutoConfig
            or NetworkSettingKind.ServiceProxy or NetworkSettingKind.ProxyVariable)
        {
            (severity, note) = ProxyConcern(setting, listening, fields);
        }
        var subject = setting.Subject == "*" ? string.Empty : $" {setting.Subject}";
        return new ReportItem(
            severity,
            $"{NetworkSettingLabel(setting.Kind)} ({setting.Scope}){subject}",
            note is null ? setting.Value : $"{setting.Value}  [{note}]",
            fields);
    }

    private static (Severity Severity, string? Note) ProxyConcern(
        NetworkSetting setting, Lazy<IReadOnlyList<Connection>> listening, Dictionary<string, string?> fields)
    {
        var ports = ProxyAddress.LocalPorts(setting.Value);
        if (ports.Count == 0)
        {
            return setting.Kind == NetworkSettingKind.AutoConfig && ProxyAddress.IsPlainHttp(setting.Value)
                ? Found(Severity.Notable, "PlainHttpScript", "fetched without encryption: whoever is on the way can choose the proxy")
                : (Severity.Info, null);
        }
        var owners = ports.SelectMany(port => listening.Value.Where(c => ListensLocally(c, port))).ToList();
        if (owners.Count == 0)
        {
            return Found(Severity.Info, "LocalProxyIdle", "on this computer, where no program listens on that port now");
        }
        // The worst of them: one program that nobody signed is enough to read the traffic.
        var owner = owners.MaxBy(OwnerSeverity)!;
        fields["process"] = owner.Process;
        fields["pid"] = owner.Pid.ToString(CultureInfo.InvariantCulture);
        fields["image"] = owner.ImagePath;
        fields["signature"] = owner.Signature.State.ToString();
        fields["signer"] = owner.Signature.Signer;
        fields["userInstalledTrust"] = owner.Signature.RestsOnUserInstalledTrust ? "true" : null;
        return OwnerSeverity(owner) switch
        {
            Severity.Notable => Found(
                Severity.Notable, "LocalProxyUnsigned", $"on this computer, run by {owner.Process}, which no trusted publisher signed"),
            Severity.Unverified => Found(
                Severity.Unverified, "LocalProxyUnverified", $"on this computer, run by {owner.Process}, which could not be checked"),
            _ => Found(Severity.Info, "LocalProxySigned", $"on this computer, run by {owner.Process}, signed by {owner.Signature.Signer}"),
        };

        (Severity, string?) Found(Severity severity, string concern, string note)
        {
            fields["concern"] = concern;
            return (severity, note);
        }
    }

    private static Severity OwnerSeverity(Connection owner) => owner.Signature switch
    {
        { RestsOnUserInstalledTrust: true } => Severity.Notable,
        { State: SignatureState.Unsigned or SignatureState.SignedUntrusted } => Severity.Notable,
        { State: SignatureState.SignedTrusted } => Severity.Info,
        _ => Severity.Unverified,
    };

    /// <summary>Whether a program waits where an address of this computer itself leads.</summary>
    private static bool ListensLocally(Connection connection, int port) =>
        connection.Local.EndsWith(":" + port.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
        && (connection.Local.StartsWith("127.", StringComparison.Ordinal)
            || connection.Local.StartsWith("0.0.0.0:", StringComparison.Ordinal)
            || connection.Local.StartsWith("[::]:", StringComparison.Ordinal)
            || connection.Local.StartsWith("[::1]:", StringComparison.Ordinal));

    private static string NetworkSettingLabel(NetworkSettingKind kind) => kind switch
    {
        NetworkSettingKind.ManualDns => "DNS servers, set by hand",
        NetworkSettingKind.DhcpDns => "DNS servers, from the network",
        NetworkSettingKind.PolicyDns => "DNS servers, by policy",
        NetworkSettingKind.NameRule => "DNS servers for some names",
        NetworkSettingKind.Proxy => "proxy",
        NetworkSettingKind.AutoConfig => "proxy script",
        NetworkSettingKind.ServiceProxy => "proxy of Windows services",
        _ => "proxy variable",
    };
}
