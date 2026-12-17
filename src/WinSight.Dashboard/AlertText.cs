using System.Globalization;
using System.Text.RegularExpressions;

using WinSight.Application;
using WinSight.Persistence;

namespace WinSight.Dashboard;

/// <summary>
/// Shows a recorded alert in the language of the interface.
/// </summary>
/// <remarks>
/// The journal is written once, in English, and read by the command line and MCP clients too. Only the
/// words WinSight wrote around a name or a path are translated, and only where WinSight writes them: at
/// the start or the end of the line. A program that calls itself "author unknown" keeps its name, and a
/// line this class does not recognise is shown as recorded.
/// </remarks>
internal static partial class AlertText
{
    private const string Guardian = "Guardian";
    private const string Ransomware = "Ransomware";

    /// <summary>The names the scan gives to the places it reads, by the kind of item found there.</summary>
    private static readonly Dictionary<string, AutostartVector> Surfaces = new(StringComparer.Ordinal)
    {
        [".NET profiler injection"] = AutostartVector.ProfilerInjection,
        ["Active Setup"] = AutostartVector.ActiveSetup,
        ["AppCertDLLs"] = AutostartVector.AppCertDll,
        ["AppInit_DLLs"] = AutostartVector.AppInitDll,
        ["BootExecute"] = AutostartVector.BootExecute,
        ["Browser helper objects"] = AutostartVector.BrowserHelperObject,
        ["COM (HKCU CLSID)"] = AutostartVector.ComHijack,
        ["Command Processor AutoRun"] = AutostartVector.CommandProcessorAutoRun,
        ["Credential providers"] = AutostartVector.CredentialProvider,
        ["Group Policy scripts"] = AutostartVector.GroupPolicyScript,
        ["IFEO debuggers"] = AutostartVector.ImageHijack,
        ["Just-in-time debugger"] = AutostartVector.JustInTimeDebugger,
        ["LSA packages"] = AutostartVector.LsaPackage,
        ["Logon script"] = AutostartVector.LogonScript,
        ["Multimedia drivers"] = AutostartVector.MultimediaDriver,
        ["Netsh helpers"] = AutostartVector.NetshHelper,
        ["Network providers"] = AutostartVector.NetworkProvider,
        ["Office add-ins"] = AutostartVector.OfficeAddin,
        ["Office test"] = AutostartVector.OfficeTest,
        ["PowerShell profiles"] = AutostartVector.PowerShellProfile,
        ["Print monitors"] = AutostartVector.PrintMonitor,
        ["Print providers"] = AutostartVector.PrintProvider,
        ["Remote Desktop initial program"] = AutostartVector.RemoteDesktopProgram,
        ["Run keys"] = AutostartVector.RunKey,
        ["RunOnceEx"] = AutostartVector.RunOnceEx,
        ["Scheduled Tasks"] = AutostartVector.ScheduledTask,
        ["Screensaver"] = AutostartVector.Screensaver,
        ["Security providers"] = AutostartVector.SecurityProvider,
        ["Services & drivers"] = AutostartVector.Service,
        ["Shared task scheduler"] = AutostartVector.SharedTaskScheduler,
        ["SilentProcessExit monitors"] = AutostartVector.SilentProcessExit,
        ["Startup folders"] = AutostartVector.StartupFolder,
        ["Time providers"] = AutostartVector.TimeProvider,
        ["WMI subscriptions"] = AutostartVector.WmiSubscription,
        ["Windows Load/Run"] = AutostartVector.WindowsLoadRun,
        ["Winlogon logon hooks"] = AutostartVector.Winlogon,
    };

    /// <summary>What happened: the kind of startup item for Guardian, the event for the others.</summary>
    public static string Kind(string source, string kind, LocalizationManager text) =>
        text.GetOrFallback(
            $"AlertKind{kind}",
            source == Guardian ? text.GetOrFallback($"PersistenceVector{kind}", kind) : kind);

    /// <summary>A comma-separated list of startup locations, as the scan names them.</summary>
    public static string StartupLocations(string surfaces, LocalizationManager text) =>
        string.Join(", ", surfaces.Split(", ").Select(surface =>
            surface == "Other user hives" ? text["PersistenceOtherAccounts"]
                : Surfaces.TryGetValue(surface, out var vector) ? text[$"PersistenceVector{vector}"]
                : surface));

    public static string Detail(string source, string? kind, string detail, LocalizationManager text) => (source, kind) switch
    {
        (Ransomware, "CleanupIncomplete") => text["AlertCleanupIncomplete"],
        (Ransomware, "Suspects") => SuspectList(detail, text),
        (Ransomware, not null) => Author(WithoutKind(detail, kind), text),
        (Guardian, GuardianHost.CoverageGainKind) => CoverageGain(detail, text),
        (Guardian, not null) => Arrival(detail, text),
        _ => detail,
    };

    /// <summary>"Rename: C:\…": the title already says what happened.</summary>
    private static string WithoutKind(string detail, string kind) =>
        detail.StartsWith(kind + ": ", StringComparison.Ordinal) ? detail[(kind.Length + 2)..] : detail;

    private static string Arrival(string detail, LocalizationManager text)
    {
        if (OwnStart().Match(detail) is { Success: true } own)
        {
            return $"{Arrival(detail[own.Length..], text)} - {text["AlertOwnStart"]}";
        }
        if (AllowedByRule().Match(detail) is { Success: true } allowed)
        {
            return $"{Arrival(detail[allowed.Length..], text)} - {text.Format("AlertAllowedByRule", allowed.Groups["rule"].Value)}";
        }
        return Author(detail, text);
    }

    /// <summary>The end of the line: who wrote the item, or why that is not known.</summary>
    private static string Author(string detail, LocalizationManager text)
    {
        if (WrittenBy().Match(detail) is { Success: true } written)
        {
            return $"{Status(written.Groups["item"].Value, text)} - "
                + text.Format(
                    // A bare name is not a located file, and the difference matters to whoever looks for it.
                    written.Groups["nameOnly"].Success ? "AlertWrittenByNameOnly" : "AlertWrittenBy",
                    written.Groups["program"].Value, written.Groups["pid"].Value);
        }
        return AuthorUnknown().Match(detail) is { Success: true } unknown
            ? $"{Status(unknown.Groups["item"].Value, text)} - {NoAuthor(unknown.Groups["reason"].Value, text)}"
            : Status(detail, text);
    }

    private static string NoAuthor(string reason, LocalizationManager text) => reason switch
    {
        "attribution not running" => text["AlertAuthorOff"],
        "attribution needs Administrator" => text["AlertAuthorNeedsAdministrator"],
        "attribution stopped" => text["AlertAuthorStopped"],
        "attribution watching, no matching write seen" => text["AlertAuthorNotSeen"],
        _ when reason.StartsWith("attribution unavailable", StringComparison.Ordinal) => text["AlertAuthorUnavailable"],
        _ when reason.StartsWith("attribution coverage incomplete", StringComparison.Ordinal) => text["AlertAuthorIncomplete"],
        _ => text.Format("AlertAuthorUnknown", reason),
    };

    /// <summary>The verdict in brackets after a Guardian item, with the reason its command is suspicious.</summary>
    private static string Status(string item, LocalizationManager text)
    {
        if (Brackets().Match(item) is not { Success: true } match)
        {
            return item;
        }
        var verdict = match.Groups["verdict"].Value;
        foreach (var status in Enum.GetValues<PersistenceStatus>())
        {
            var recorded = PersistenceMonitorPresenter.StatusLabel(status);
            if (verdict != recorded && !verdict.StartsWith(recorded + "; ", StringComparison.Ordinal))
            {
                continue;
            }
            var shown = text[$"PersistenceStatus{status}"];
            if (verdict != recorded)
            {
                var reason = verdict[(recorded.Length + 2)..];
                var abuse = Enum.GetValues<InterpreterAbuse>()
                    .Where(value => InterpreterAbuseTriage.Describe(value) == reason)
                    .Select(value => text[$"PersistenceAbuse{value}"])
                    .FirstOrDefault(reason);
                shown = $"{shown}; {abuse}";
            }
            return $"{match.Groups["name"].Value}  [{shown}]";
        }
        return item;
    }

    private static string CoverageGain(string detail, LocalizationManager text)
    {
        if (Gain().Match(detail) is not { Success: true } gain)
        {
            return detail;
        }
        var items = gain.Groups["items"].Value;
        var more = AndMore().Match(items);
        if (more.Success)
        {
            items = items[..more.Index];
        }
        var listed = items.Split("; ").Select(item =>
            item.Split(' ', 2) is [var vector, var rest] && Enum.TryParse<AutostartVector>(vector, out _)
                ? $"{text.GetOrFallback($"PersistenceVector{vector}", vector)}/{rest}"
                : item);
        return text.Format(
                "AlertCoverageGain", gain.Groups["count"].Value, StartupLocations(gain.Groups["surfaces"].Value, text))
            + " " + string.Join("; ", listed)
            + (more.Success ? "; " + text.Format("AlertMoreItems", more.Groups["count"].Value) : string.Empty);
    }

    private static string SuspectList(string detail, LocalizationManager text)
    {
        const string ended = "already ended: ";
        return detail.StartsWith(ended, StringComparison.Ordinal)
            ? text.Format("AlertAlreadyEnded", detail[ended.Length..])
            : string.Join("; ", detail.Split("; ").Select(suspect =>
                suspect.Split(": ", 2) is [var evidence, var program] && Enum.TryParse<SuspectEvidence>(evidence, out _)
                    ? $"{program} - {text[$"RansomwareEvidence{evidence}"]}"
                    : suspect));
    }

    /// <summary>The phases of a connection a person can use; the export keeps the exact TCP state.</summary>
    public static string ConnectionState(string state, LocalizationManager text) => state.ToUpper(CultureInfo.InvariantCulture) switch
    {
        "LISTENING" => text["ConnectionStateListening"],
        "ESTABLISHED" => text["ConnectionStateEstablished"],
        "SYN_SENT" or "SYN_RCVD" => text["ConnectionStateOpening"],
        "FIN_WAIT1" or "FIN_WAIT2" or "CLOSE_WAIT" or "CLOSING" or "LAST_ACK" or "TIME_WAIT" or "DELETE_TCB" => text["ConnectionStateClosing"],
        "CLOSED" => text["ConnectionStateClosed"],
        _ => text["UnknownValue"],
    };

    [GeneratedRegex("^not announced: WinSight's own start at sign-in, turned on in its settings — ", RegexOptions.CultureInvariant)]
    private static partial Regex OwnStart();

    [GeneratedRegex(@"^not announced: allowed by rule (?<rule>[0-9a-f-]{36}) \(winsight revoke \k<rule> --confirm\) — ", RegexOptions.CultureInvariant)]
    private static partial Regex AllowedByRule();

    // Greedy up to the last separator: an earlier one belongs to a name.
    [GeneratedRegex(@"^(?<item>.*) — author unknown \((?<reason>.+)\)$", RegexOptions.CultureInvariant)]
    private static partial Regex AuthorUnknown();

    [GeneratedRegex(@"^(?<item>.*) — written by (?<program>.+) \(pid (?<pid>[0-9]+)(?<nameOnly>, full path unknown)?\)$", RegexOptions.CultureInvariant)]
    private static partial Regex WrittenBy();

    [GeneratedRegex(@"^(?<name>.*) \[(?<verdict>[^\[\]]+)\]$", RegexOptions.CultureInvariant)]
    private static partial Regex Brackets();

    [GeneratedRegex(@"^(?<count>[0-9]+) existing startup entr\(ies\) became readable for the first time \((?<surfaces>.*?)\) and were added to the baseline .*?\(winsight persistence\): (?<items>.*)$", RegexOptions.CultureInvariant)]
    private static partial Regex Gain();

    [GeneratedRegex("; and (?<count>[0-9]+) more$", RegexOptions.CultureInvariant)]
    private static partial Regex AndMore();
}
