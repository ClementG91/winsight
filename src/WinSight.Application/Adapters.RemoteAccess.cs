using WinSight.Core;
using WinSight.NetConfig;
using WinSight.Reporting;

namespace WinSight.Application;

public static partial class Adapters
{
    /// <summary>
    /// How this computer can be reached from elsewhere: Remote Desktop, Remote Assistance, WinRM and
    /// the OpenSSH server, on or off, and how each is protected.
    /// </summary>
    /// <remarks>
    /// Each way in is listed, on or off, so that turning one on shows as a change. Four settings are
    /// flagged: Remote Desktop open without Network Level Authentication, Remote Desktop open to a
    /// group of every account (such as Everyone or Users), a policy that lets a session be watched or
    /// taken over without asking its user, and WinRM allowed to accept unencrypted traffic or plain
    /// passwords while it listens. Windows lets only administrators read the WinRM
    /// listeners: without them, WinRM set to start with Windows is shown as not checked.
    /// </remarks>
    public static ToolReport RemoteAccess(bool flaggedOnly) => RemoteAccess(RemoteAccessReader.Read(), flaggedOnly);

    internal static ToolReport RemoteAccess(AcquisitionSnapshot<RemoteAccess> access, bool flaggedOnly)
    {
        var rows = access.Items.Select(RemoteAccessRow).OrderByDescending(row => row.Severity).ToList();
        var b = new ToolReport.Builder("remote");
        foreach (var row in rows.Where(row => !flaggedOnly || row.Severity != Severity.Info))
        {
            b.Add(row.Severity, row.Title, row.Detail, row.Fields);
        }
        AddCoverageFinding(b, access);
        return b.Build(
            $"{rows.Count} way(s) in, {access.Items.Count(a => a.Enabled)} on, "
                + $"{rows.Count(row => row.Severity == Severity.Notable)} flagged"
                + CoverageSuffix(access));
    }

    /// <summary>The settings that say who may sign in, kept out of the compared "settings" field.</summary>
    private static readonly string[] AccountSettings = ["users", "broadGroup"];

    private static ReportItem RemoteAccessRow(RemoteAccess access)
    {
        static string Join(IEnumerable<KeyValuePair<string, string>> settings) =>
            string.Join("; ", settings.Select(setting => $"{setting.Key}: {setting.Value}"));

        // Who may sign in has fields of its own, out of "settings": a reference taken before WinSight read
        // the group has no such field, so it is compared from the next reference on, not shown as changed.
        var settings = Join(access.Settings.Where(setting => !AccountSettings.Contains(setting.Key)));
        var fields = new Dictionary<string, string?>
        {
            ["kind"] = access.Kind.ToString(),
            ["settings"] = settings,
            ["location"] = access.Location,
        };
        foreach (var (name, value) in access.Settings)
        {
            fields[name] = value;
        }
        var (concern, note) = RemoteAccessConcern(access);
        fields["concern"] = concern;
        var severity = concern is null ? Severity.Info : Severity.Notable;
        // WinRM set to start with Windows is how remote management is turned on; whether it listens
        // could not be read, so it is neither flagged nor called off.
        if (concern is null && access.Kind == RemoteAccessKind.RemoteManagement
            && access.Settings.GetValueOrDefault("startup") == "automatic"
            && access.Settings.GetValueOrDefault("listeners") == "not readable without administrator rights")
        {
            severity = Severity.Unverified;
        }
        var state = access.Enabled ? "on" : severity == Severity.Unverified ? "unknown" : "off";
        fields["state"] = state;
        return new ReportItem(
            severity,
            $"{RemoteAccessLabel(access.Kind)}: {state}",
            note is null ? Join(access.Settings) : $"{Join(access.Settings)}  [{note}]",
            fields);
    }

    /// <summary>What makes a way in worth a look, if anything.</summary>
    private static (string? Concern, string? Note) RemoteAccessConcern(RemoteAccess access)
    {
        string? Setting(string name) => access.Settings.GetValueOrDefault(name);

        return access.Kind switch
        {
            RemoteAccessKind.RemoteDesktop when Setting("shadow") is { } shadow
                && shadow.EndsWith("without consent", StringComparison.Ordinal) =>
                ("ShadowWithoutConsent", "a policy lets a session be watched or taken over without asking its user"),
            RemoteAccessKind.RemoteDesktop when access.Enabled && Setting("nla") == "not required" =>
                ("NoNetworkLevelAuthentication", "the sign-in screen opens for anyone who reaches it, before they prove who they are"),
            RemoteAccessKind.RemoteDesktop when access.Enabled && Setting("broadGroup") is not null =>
                ("BroadRemoteDesktopGroup", "a group of every account, or of anyone, may sign in through Remote Desktop"),
            RemoteAccessKind.RemoteManagement when access.Enabled
                && (Setting("unencrypted") is not null || Setting("basic") is not null) =>
                ("UnprotectedRemoteManagement", "accepts unencrypted traffic or plain passwords"),
            _ => (null, null),
        };
    }

    private static string RemoteAccessLabel(RemoteAccessKind kind) => kind switch
    {
        RemoteAccessKind.RemoteDesktop => "Remote Desktop",
        RemoteAccessKind.RemoteAssistance => "Remote Assistance",
        RemoteAccessKind.RemoteManagement => "Windows Remote Management (WinRM)",
        _ => "OpenSSH server",
    };
}
