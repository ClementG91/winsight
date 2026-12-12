using System.Globalization;
using System.Text.Json;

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
    /// passwords.
    ///
    /// <b>What each row keeps apart.</b> <c>state</c> is what is seen now, <c>configured</c> what the
    /// settings of a service will do by themselves, <c>coverage</c> whether all of it could be read, and
    /// <c>reachability</c> says that nobody tried to connect. A flag follows the settings, so it stays
    /// while the service is stopped. Windows lets only administrators read the WinRM listeners: without
    /// them, WinRM set to start with Windows is shown as not verified even while it is stopped.
    /// </remarks>
    public static ToolReport RemoteAccess(bool flaggedOnly) => RemoteAccess(RemoteAccessReader.Read(), flaggedOnly);

    internal static ToolReport RemoteAccess(AcquisitionSnapshot<RemoteAccess> access, bool flaggedOnly)
    {
        var rows = access.Items.Select(RemoteAccessRow).OrderByDescending(row => row.Severity).ToList();
        var b = new ToolReport.Builder("remote");
        foreach (var row in rows.Where(row => !flaggedOnly || row.Severity != Severity.Info))
        {
            b.Add(row);
        }
        AddCoverageFinding(b, access);
        var waiting = access.Items.Count(StartsWithWindows);
        return b.Build(
            $"{rows.Count} way(s) in, {access.Items.Count(a => a.State == RemoteAccessState.On)} on, "
                + (waiting == 0 ? string.Empty : $"{waiting} off but set to start with Windows, ")
                + $"{rows.Count(row => row.Severity == Severity.Notable)} flagged"
                + CoverageSuffix(access));
    }

    /// <summary>
    /// Kept out of the compared "settings" field: who may sign in, which a reference taken before WinSight
    /// read it does not have, and whether the service runs now, which moves by itself.
    /// </summary>
    private static readonly string[] AccountSettings = ["users", "broadGroup", "service"];

    private static ReportItem RemoteAccessRow(RemoteAccess access)
    {
        var (concern, note) = RemoteAccessConcern(access);
        var state = access.State.ToString().ToLowerInvariant();
        var fields = new Dictionary<string, string?>
        {
            ["kind"] = access.Kind.ToString(),
            // Who may sign in has fields of its own, out of "settings": a reference taken before WinSight
            // read the group has no such field, so it is compared from the next reference on, not shown as
            // changed.
            ["settings"] = JoinSettings(access.Settings.Where(setting => !AccountSettings.Contains(setting.Key))),
            ["location"] = access.Location,
            ["concern"] = concern,
            ["state"] = state,
            ["coverage"] = access.FullyRead ? "complete" : "partial",
            ["reachability"] = "notMeasured",
        };
        foreach (var (name, value) in access.Settings)
        {
            fields[name] = value;
        }
        if (access.Configured is { } configured)
        {
            fields["configured"] = JsonNamingPolicy.CamelCase.ConvertName(configured.ToString());
        }
        if (access.Settings.ContainsKey("users"))
        {
            fields["userCount"] = Count(access.UserCount);
            fields["broadGroupCount"] = Count(access.BroadGroupCount);
        }
        var later = StartsWithWindows(access) ? ", starts with Windows" : string.Empty;
        return new ReportItem(
            concern is not null ? Severity.Notable : IsSettled(access) ? Severity.Info : Severity.Unverified,
            $"{RemoteAccessLabel(access.Kind)}: {state}{later}",
            Detail(access.Settings),
            fields)
        {
            DetailWithoutNames = Detail(access.Settings.Select(setting => WithoutNames(setting, access))),
        };

        string Detail(IEnumerable<KeyValuePair<string, string>> settings) =>
            note is null ? JoinSettings(settings) : $"{JoinSettings(settings)}  [{note}]";

        static string Count(int? count) => count?.ToString(CultureInfo.InvariantCulture) ?? "not readable";
    }

    private static string JoinSettings(IEnumerable<KeyValuePair<string, string>> settings) =>
        string.Join("; ", settings.Select(setting => $"{setting.Key}: {setting.Value}"));

    private static KeyValuePair<string, string> WithoutNames(
        KeyValuePair<string, string> setting, RemoteAccess access) => setting.Key switch
        {
            "users" => KeyValuePair.Create("users", access.UserCount switch
            {
                null => "not readable",
                0 => "none",
                var count => $"{count} member(s)",
            }),
            "broadGroup" => KeyValuePair.Create("broadGroup", $"{access.BroadGroupCount} of them"),
            _ => setting,
        };

    /// <summary>Off now, and back by itself after the next start of Windows.</summary>
    private static bool StartsWithWindows(RemoteAccess access) =>
        access is { State: RemoteAccessState.Off, Configured: RemoteAccessSetup.On };

    /// <summary>
    /// Whether what the row says is proven. WinRM started by hand and seen stopped is, though its listeners
    /// need administrator rights: Windows ships that way, and every ordinary run would end with a flag.
    /// Started with Windows, whether it will listen is the question, so it is not.
    /// </summary>
    private static bool IsSettled(RemoteAccess access) =>
        access.State != RemoteAccessState.Unknown
        && (access.Configured != RemoteAccessSetup.Unknown || access.Settings.GetValueOrDefault("startup") == "manual");

    /// <summary>
    /// What makes a way in worth a look, if anything. It follows the settings: a service that is stopped
    /// now keeps its flag as long as something can start it.
    /// </summary>
    private static (string? Concern, string? Note) RemoteAccessConcern(RemoteAccess access)
    {
        string? Setting(string name) => access.Settings.GetValueOrDefault(name);
        var on = access.State == RemoteAccessState.On;

        return access.Kind switch
        {
            RemoteAccessKind.RemoteDesktop when Setting("shadow") is { } shadow
                && shadow.EndsWith("without consent", StringComparison.Ordinal) =>
                ("ShadowWithoutConsent", "a policy lets a session be watched or taken over without asking its user"),
            RemoteAccessKind.RemoteDesktop when on && Setting("nla") == "not required" =>
                ("NoNetworkLevelAuthentication", "the sign-in screen opens for anyone who reaches it, before they prove who they are"),
            RemoteAccessKind.RemoteDesktop when on && Setting("broadGroup") is not null =>
                (RemoteAccessComparison.BroadGroupConcern, "a group of every account, or of anyone, may sign in through Remote Desktop"),
            RemoteAccessKind.RemoteManagement when (on || access.Configured != RemoteAccessSetup.Off)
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
