using System.Globalization;
using WinSight.Application;
using WinSight.Firewall;
using WinSight.NetUsage;
using WinSight.Reporting;

namespace WinSight.Dashboard;

public sealed record FindingPresentation(string Title, string Detail);

/// <summary>
/// Turns structured report evidence into localized UI text. Paths, process names,
/// domains and other forensic values are preserved exactly; only WinSight-owned
/// semantic labels are translated.
/// </summary>
public static class DashboardFindingPresenter
{
    public static FindingPresentation Present(
        string tool,
        ReportItem item,
        LocalizationManager text) => tool switch
        {
            "persistence" => Persistence(item, text),
            "camera-mic" => CameraMic(item, text),
            "camera-mic-history" => CameraMicSession(item, text),
            "network-usage" => NetworkUsage(item, text),
            "network-usage-timeline" => NetworkUsageMoment(item, text),
            "processes" => Process(item, text),
            "modules" => Module(item, text),
            "hosts" => Hosts(item, text),
            "certificates" => Certificate(item, text),
            "extensions" => Extension(item, text),
            "firewall" => Firewall(item, text),
            "outbound-firewall" => OutboundFirewall(item, text),
            "connections" => Connection(item, text),
            "integrity" => Integrity(item, text),
            // Six tools rendered raw English into the French and Spanish dashboards because they had
            // no presenter and fell back to item.Detail - among them the strongest sentence the whole
            // product produces, about a driver that is unsigned and can see every keystroke.
            "input" => InputHook(item, text),
            "drivers" => Driver(item, text),
            "hijack" => Hijack(item, text),
            "presence" => Presence(item, text),
            "dns" => Dns(item, text),
            "netconfig" => NetworkConfig(item, text),
            "remote" => RemoteAccess(item, text),
            "alerts" => Alert(item, text),
            ReportComparison.Tool => ChangePresenter.Present(item, text),
            _ => new FindingPresentation(item.Title, item.Detail),
        };

    /// <summary>
    /// A driver on the keyboard or mouse path: what it is, and whether its signature vouches for it.
    /// </summary>
    private static FindingPresentation InputHook(ReportItem item, LocalizationManager text)
    {
        var name = Field(item, "name") ?? item.Title;
        var concern = Field(item, "concern");
        var detail = string.Join("; ", new[] { SignatureLabel(item, text) }
            .Concat(TrustNotes(item, text))
            .Append(string.IsNullOrWhiteSpace(concern) ? null : text.GetOrFallback($"InputConcern{concern}", concern))
            .OfType<string>());
        var image = FirstNonEmpty(item, "image", "registeredImage");
        return new FindingPresentation(
            name,
            string.IsNullOrWhiteSpace(image) ? detail : $"{image}  [{detail}]");
    }

    private static FindingPresentation Driver(ReportItem item, LocalizationManager text)
    {
        var name = Field(item, "name") ?? item.Title;
        var concern = Field(item, "concern");
        var detail = string.Join("; ", new[] { SignatureLabel(item, text) }
            .Concat(TrustNotes(item, text))
            .Append(string.IsNullOrWhiteSpace(concern) ? null : text.GetOrFallback($"DriverConcern{concern}", concern))
            .OfType<string>());
        var image = FirstNonEmpty(item, "image", "expectedImage");
        return new FindingPresentation(
            name,
            string.IsNullOrWhiteSpace(image) ? detail : $"{image}  [{detail}]");
    }

    /// <summary>
    /// A hijackable configuration, graded by whether it is exploitable on this machine rather than
    /// merely present - the distinction the whole scanner is built around, so it must survive
    /// translation.
    /// </summary>
    private static FindingPresentation Hijack(ReportItem item, LocalizationManager text)
    {
        var kind = Field(item, "kind");
        var subject = Field(item, "subject") ?? item.Title;
        var exposure = Field(item, "exposure");
        var title = string.IsNullOrWhiteSpace(kind)
            ? subject
            : $"{text.GetOrFallback($"HijackKind{kind}", kind)}/{subject}";
        var label = string.IsNullOrWhiteSpace(exposure)
            ? item.Detail
            : text.GetOrFallback($"HijackExposure{exposure}", exposure);
        var path = FirstNonEmpty(item, "actionablePath", "context");
        return new FindingPresentation(
            title,
            string.IsNullOrWhiteSpace(path) ? label : $"{path}  [{label}]");
    }

    /// <summary>
    /// Why the machine woke, and whether that means somebody was at it. Localised carefully: the
    /// cause is a code, never the device name Windows rendered.
    /// </summary>
    private static FindingPresentation Presence(ReportItem item, LocalizationManager text)
    {
        var cause = Field(item, "cause");
        var label = string.IsNullOrWhiteSpace(cause)
            ? item.Detail
            : text.GetOrFallback($"PresenceCause{cause}", cause);
        var woke = Field(item, "wokeUtc");
        var title = DateTimeOffset.TryParse(
            woke, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var when)
            ? when.ToLocalTime().ToString("g", text.Culture)
            : item.Title;
        var source = Field(item, "source");
        return new FindingPresentation(
            title,
            string.IsNullOrWhiteSpace(source) ? label : $"{label} - {source}");
    }

    private static FindingPresentation Dns(ReportItem item, LocalizationManager text)
    {
        var name = Field(item, "name") ?? item.Title;
        var type = Field(item, "type");
        var data = Field(item, "data");
        // The cache snapshot carries no origin at all, and every record in it was labelled
        // "resolved over the network". It is a record in the resolver cache; only a source that
        // says where an answer came from gets to claim either.
        var origin = Field(item, "local") is null
            ? text["DnsInResolverCache"]
            : BoolField(item, "local") ? text["DnsFromCache"] : text["DnsFromNetwork"];
        var detail = string.IsNullOrWhiteSpace(data) ? origin : $"{data}  [{origin}]";
        return new FindingPresentation(
            string.IsNullOrWhiteSpace(type) ? name : $"{name} ({type})", detail);
    }

    private const string CoverageKind = "acquisitionCoverage";

    /// <summary>The camera/mic line saying live uses are missing from the Windows consent store.</summary>
    private const string ConsentStoreNotKeptKind = "consentStoreNotKept";

    /// <summary>The row that says part of the data could not be read.</summary>
    private static FindingPresentation IncompleteRead(LocalizationManager text) =>
        new(text["IncompleteReadTitle"], text["IncompleteReadDetail"]);

    private static FindingPresentation Alert(ReportItem item, LocalizationManager text)
    {
        if (Field(item, "kind") == CoverageKind)
        {
            return IncompleteRead(text);
        }
        var source = Field(item, "source") ?? item.Title;
        var kind = Field(item, "kind");
        var title = string.IsNullOrWhiteSpace(kind)
            ? source
            : $"{source}/{text.GetOrFallback($"AlertKind{kind}", kind)}";
        var when = Field(item, "time");
        var detail = CameraMicAlertDetail(item, text)
            ?? NetworkAlertDetail(source, kind, Field(item, "detail"), text)
            ?? Field(item, "detail")
            ?? item.Detail;
        return new FindingPresentation(
            title,
            DateTimeOffset.TryParse(
                when, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var moment)
                ? $"{moment.ToLocalTime().ToString("g", text.Culture)} - {detail}"
                : detail);
    }

    /// <summary>The two network entries whose detail is a count. Null for every other alert.</summary>
    private static string? NetworkAlertDetail(string source, string? kind, string? detail, LocalizationManager text) =>
        source == NetworkAppAlerts.Source
            && kind is NetworkAppAlerts.Learned or NetworkAppAlerts.NotListed
            && int.TryParse(detail, NumberStyles.None, CultureInfo.InvariantCulture, out var count)
            ? text.Format($"Alert{kind}", count)
            : null;

    /// <summary>
    /// A camera/microphone entry from its parts, so the words WinSight adds are translated and the
    /// application and processes are not. Null for every other alert.
    /// </summary>
    private static string? CameraMicAlertDetail(ReportItem item, LocalizationManager text)
    {
        if (Field(item, "source") != CameraMicJournalDetail.Source || Field(item, "app") is not { } app)
        {
            return null;
        }
        var label = AvPresenter.Label(app, Field(item, "appName"));
        return Field(item, "processes") is { } processes
            ? $"{label}  [{text.Format("AlertProcess", processes)}]"
            : Field(item, "noProcess") is not null
            ? $"{label}  [{text["AlertNoProcess"]}]"
            : label;
    }

    /// <summary>
    /// The signature verdict shared by the driver-shaped tools, so one translation serves both.
    /// </summary>
    private static string SignatureLabel(ReportItem item, LocalizationManager text)
    {
        var signature = Field(item, "signature");
        var label = string.IsNullOrWhiteSpace(signature)
            ? text["UnknownValue"]
            : text.GetOrFallback($"SignatureState{signature}", signature);
        var signer = Field(item, "signer");
        return string.IsNullOrWhiteSpace(signer) ? label : $"{label} - {signer}";
    }

    public static string Detail(string tool, ReportItem item, LocalizationManager text) =>
        Present(tool, item, text).Detail;

    private static FindingPresentation Persistence(ReportItem item, LocalizationManager text)
    {
        // The row saying which surfaces could not be read is not an entry: it has no status, and
        // drawing it as one appended "verification error" to a gap in what was looked at.
        if (Field(item, "unreadableSurfaces") is { } surfaces)
        {
            var locations = Field(item, "unreadableLocations");
            return new FindingPresentation(
                text["PersistenceUnreadableTitle"],
                locations is null or "0"
                    ? text.Format("PersistenceUnreadableSurfacesDetail", surfaces)
                    : text.Format("PersistenceUnreadableDetail", locations, surfaces));
        }
        var status = Field(item, "status");
        var label = Field(item, "namesNoProgram") == "true"
            ? text["PersistenceStatusNoProgram"]
            : string.IsNullOrWhiteSpace(status)
                ? text["PersistenceStatusVerificationError"]
                : text.GetOrFallback($"PersistenceStatus{status}", status);
        var evidence = FirstNonEmpty(item, "image", "expectedImage", "command") ?? item.Detail;
        var suffix = HasVirusTotal(item, out var malicious, out var total)
            ? $"{label}; VT {malicious}/{total}"
            : label;
        // Appended, never substituted. This presenter rebuilds the line from fields rather than
        // reusing item.Detail, so an entry flagged for its command line would otherwise render in
        // the dashboard as "Signature valid" alone — the reassuring half of the finding, and the
        // one sentence this check exists to stop anybody reading on its own.
        if (Field(item, "commandLineConcern") is { } concern)
        {
            suffix = $"{suffix}; {text.GetOrFallback($"PersistenceAbuse{concern}", concern)}";
        }
        foreach (var note in TrustNotes(item, text))
        {
            suffix = $"{suffix}; {note}";
        }
        if (Field(item, "privilegedHost") is not null)
        {
            suffix = $"{suffix}; {text["PersistencePrivilegedForeignCode"]}";
        }
        if (Field(item, "overridesMachineClass") is not null)
        {
            suffix = $"{suffix}; {text["PersistenceOverridesMachineClass"]}";
        }
        var vector = Field(item, "vector");
        var name = Field(item, "name");
        var title = !string.IsNullOrWhiteSpace(vector) && !string.IsNullOrWhiteSpace(name)
            ? StartupItem(vector, name, text)
            : item.Title;
        return new FindingPresentation(title, $"{evidence}  [{suffix}]");
    }

    /// <summary>A startup item named the same way in the results, the decision window and the notification.</summary>
    internal static string StartupItem(string vector, string name, LocalizationManager text) =>
        $"{text.GetOrFallback($"PersistenceVector{vector}", vector)}/{name}";

    private static FindingPresentation CameraMic(ReportItem item, LocalizationManager text)
    {
        if (Field(item, "kind") == CoverageKind)
        {
            return IncompleteRead(text);
        }
        if (Field(item, "kind") == ConsentStoreNotKeptKind)
        {
            return new FindingPresentation(
                text["ConsentStoreNotKeptTitle"],
                text.Format("ConsentStoreNotKeptDetail", Field(item, "unrecordedLiveUses") ?? text["UnknownValue"]));
        }
        var title = SensorTitle(item, text);
        var path = SensorPath(item);
        if (BoolField(item, "startedBeforeBoot"))
        {
            return new FindingPresentation(
                title, text.Format("SensorLeftOpen", LocalTime(item, "lastStart", text) ?? text["UnknownValue"]) + path);
        }
        if (BoolField(item, "active"))
        {
            return new FindingPresentation(title, text["SensorInUseNow"] + path);
        }

        var timestamp = FirstNonEmpty(item, "lastStop", "lastStart");
        if (DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var used))
        {
            return new FindingPresentation(
                title, text.Format("SensorLastUsed", used.ToLocalTime().ToString("g", text.Culture)) + path);
        }
        return new FindingPresentation(title, text.Format("SensorLastUsed", text["UnknownValue"]) + path);
    }

    /// <summary>One recorded use: from when to when, for how long, and by which processes.</summary>
    private static FindingPresentation CameraMicSession(ReportItem item, LocalizationManager text)
    {
        if (Field(item, "kind") == CoverageKind)
        {
            return IncompleteRead(text);
        }
        var start = LocalTime(item, "start", text) ?? text["SensorStartUnknown"];
        var end = LocalTime(item, "end", text) ?? text["SensorEndUnknown"];
        var length = long.TryParse(
            Field(item, "durationSeconds"), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            ? $" ({Adapters.DurationText(TimeSpan.FromSeconds(seconds))})"
            : string.Empty;
        var processes = Field(item, "processes") is { } named
            ? $"  [{text.Format("AlertProcess", named)}]"
            : string.Empty;
        return new FindingPresentation(SensorTitle(item, text), $"{start} → {end}{length}{processes}{SensorPath(item)}");
    }

    /// <summary>
    /// The app in the title: a desktop program by its file name, a package by its name and family.
    /// </summary>
    /// <remarks>
    /// A desktop program is recorded by its full path. As a title that was four lines of the user's
    /// folders before the part that says "Discord.exe"; the path moves to the detail, where it is
    /// still read, because a Discord.exe in a temporary folder is not Discord.
    /// </remarks>
    private static string SensorTitle(ReportItem item, LocalizationManager text) =>
        text.Format(
            "SensorItemTitle",
            Field(item, "kind") == "webcam" ? text["SensorWebcam"] : text["SensorMicrophone"],
            Field(item, "app") is not { } app
                ? text["UnknownValue"]
                : DesktopProgramPath(item) is { } path
                    ? System.IO.Path.GetFileName(path)
                    : AvPresenter.Label(app, Field(item, "appName")));

    /// <summary>The full path of a desktop program, after the detail; empty for a package.</summary>
    private static string SensorPath(ReportItem item) =>
        DesktopProgramPath(item) is { } path ? $"  — {path}" : string.Empty;

    private static string? DesktopProgramPath(ReportItem item) =>
        // A package family has no directory in it, so only a fully qualified path is shortened.
        Field(item, "app") is { } app
        && System.IO.Path.IsPathFullyQualified(app)
        && System.IO.Path.GetFileName(app.TrimEnd('\\', '/')) is { Length: > 0 }
            ? app.TrimEnd('\\', '/')
            : null;

    /// <summary>One application: what it moved, where it is, and its signature.</summary>
    private static FindingPresentation NetworkUsage(ReportItem item, LocalizationManager text)
    {
        if (Field(item, "kind") == CoverageKind)
        {
            return IncompleteRead(text);
        }
        var app = Field(item, "app") ?? text["UnknownValue"];
        var executable = Field(item, "kind") == "executable";
        var title = Field(item, "kind") switch
        {
            "executable" => System.IO.Path.GetFileName(app),
            "system" => text["UsageSystem"],
            "unattributed" => text["UsageUnattributed"],
            _ => AvPresenter.Label(app, Field(item, "appName")),
        };
        var volumes = UsageVolumes(UsageAmountOf(item), text);
        return new FindingPresentation(title, WithSignature(executable ? $"{volumes}, {app}" : volumes, item, text));
    }

    /// <summary>One day or hour, all applications together.</summary>
    private static FindingPresentation NetworkUsageMoment(ReportItem item, LocalizationManager text)
    {
        if (Field(item, "kind") == CoverageKind)
        {
            return IncompleteRead(text);
        }
        return new FindingPresentation(
            DateTimeOffset.TryParse(
                Field(item, "start"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var start)
                ? UsageMoment(start, Field(item, "kind") == "hour", text)
                : item.Title,
            UsageVolumes(UsageAmountOf(item), text));
    }

    /// <summary>
    /// The start of a slice, in the clock it was cut in: its offset is the machine's on that day.
    /// </summary>
    internal static string UsageMoment(DateTimeOffset start, bool hourly, LocalizationManager text) =>
        start.ToString(hourly ? "g" : "D", text.Culture);

    internal static string UsageVolumes(UsageAmount amount, LocalizationManager text) =>
        text.Format("UsageVolumes", Bytes(amount.Received, text), Bytes(amount.Sent, text));

    internal static string Bytes(ulong amount, LocalizationManager text) =>
        ByteText.Format(amount, text.Culture, text["UsageByteUnits"].Split(' '));

    /// <summary>For an axis, whose amounts are round: "20 GB" rather than "20.0 GB".</summary>
    internal static string RoundBytes(ulong amount, LocalizationManager text) =>
        ByteText.Format(amount, text.Culture, text["UsageByteUnits"].Split(' '), "0.#");

    private static UsageAmount UsageAmountOf(ReportItem item) =>
        new(BytesField(item, "receivedBytes"), BytesField(item, "sentBytes"));

    private static ulong BytesField(ReportItem item, string field) =>
        ulong.TryParse(Field(item, field), NumberStyles.None, CultureInfo.InvariantCulture, out var bytes) ? bytes : 0;

    private static string? LocalTime(ReportItem item, string field, LocalizationManager text) =>
        DateTimeOffset.TryParse(
            Field(item, field), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time)
            ? time.ToLocalTime().ToString("g", text.Culture)
            : null;

    private static FindingPresentation Process(ReportItem item, LocalizationManager text)
    {
        var name = Field(item, "name") ?? item.Title;
        var pid = Field(item, "pid") ?? "?";
        return new FindingPresentation(
            text.Format("ProcessWithPid", name, pid),
            WithSignature(Field(item, "path") ?? text["NoImage"], item, text));
    }

    private static FindingPresentation Module(ReportItem item, LocalizationManager text)
    {
        var process = Field(item, "process") ?? text["UnknownValue"];
        var pid = Field(item, "pid") ?? "?";
        var module = Field(item, "module") ?? text["UnknownValue"];
        return new FindingPresentation(
            text.Format("ModuleLoadedByProcess", process, pid, module),
            WithSignature(Field(item, "path") ?? text["UnknownValue"], item, text));
    }

    /// <summary>
    /// The evidence, then its signature standing and any reason it is flagged anyway. Process and
    /// module rows used to show the path alone, so a row marked [!] never said why - least of all
    /// when the signature is valid only through a root the user could have installed.
    /// </summary>
    private static string WithSignature(string evidence, ReportItem item, LocalizationManager text)
    {
        if (Field(item, "signature") is null)
        {
            return evidence;
        }
        var parts = new[] { SignatureLabel(item, text) }.Concat(TrustNotes(item, text));
        return $"{evidence}  [{string.Join("; ", parts)}]";
    }

    /// <summary>
    /// Why a signature that reads as valid is still flagged, in the operator's language. The
    /// adapters say it in English in the detail; the dashboard rebuilds its lines from fields, and
    /// without this the reason vanished and "Signature valid" sat beside a [!] mark.
    /// </summary>
    private static IEnumerable<string> TrustNotes(ReportItem item, LocalizationManager text)
    {
        if (BoolField(item, "userInstalledTrust"))
        {
            yield return text["TrustUserInstalledRoot"];
        }
        if (string.Equals(Field(item, "revocation"), "Revoked", StringComparison.Ordinal))
        {
            yield return text["TrustCertificateRevoked"];
        }
    }

    private static FindingPresentation Hosts(ReportItem item, LocalizationManager text)
    {
        // Only a mapping row speaks as a mapping. The rows about the file itself - unreadable,
        // malformed, relocated - used to fall into the redirect branch below and read "redirects a
        // hostname to an external address", which is not what any of them says.
        if (Field(item, "hostname") is null)
        {
            return HostsFileRow(item, text);
        }
        var detail = item.Severity == Severity.Info
            ? text["StaticMapping"]
            : BoolField(item, "isSink")
                ? text["HostSecurityBlackhole"]
                : BoolField(item, "isPrivate")
                    ? text["HostPrivateRedirect"]
                    : text["HostExternalRedirect"];
        return new FindingPresentation(item.Title, detail);
    }

    /// <summary>A setting that decides where names and traffic go. Its value is shown as it is.</summary>
    private static FindingPresentation NetworkConfig(ReportItem item, LocalizationManager text)
    {
        var kind = Field(item, "kind");
        if (kind == CoverageKind)
        {
            return IncompleteRead(text);
        }
        var value = Field(item, "value") ?? item.Detail;
        var scope = text.GetOrFallback($"NetConfigScope_{Field(item, "scope")}", Field(item, "scope") ?? string.Empty);
        var subject = FirstNonEmpty(item, "subject", "adapter");
        var title = $"{text.GetOrFallback($"NetConfig{kind}", item.Title)} ({scope})"
            + (subject is null or "*" ? string.Empty : $" {subject}");
        return new FindingPresentation(
            title,
            Field(item, "concern") is { } concern
                ? $"{value}  [{text.Format($"NetConfigConcern{concern}", Field(item, "process") ?? text["UnknownValue"], Field(item, "signer") ?? text["UnknownValue"])}]"
                : value);
    }

    /// <summary>A way in from elsewhere: on or off, and what about it is worth a look.</summary>
    private static FindingPresentation RemoteAccess(ReportItem item, LocalizationManager text)
    {
        var kind = Field(item, "kind");
        if (kind == CoverageKind)
        {
            return IncompleteRead(text);
        }
        var state = Field(item, "state") switch
        {
            "on" => text["RemoteAccessOn"],
            // Stopped, and back by itself after the next start of Windows: "off" alone would reassure.
            "off" when Field(item, "configured") == "on" => text["RemoteAccessOffStartsWithWindows"],
            "off" => text["RemoteAccessOff"],
            "unknown" => text["RemoteAccessUnknown"],
            var other => other ?? string.Empty,
        };
        var title = text.Format("RemoteAccessTitle", text.GetOrFallback($"RemoteAccess{kind}", item.Title), state);
        // Who may sign in and whether the service runs are fields of their own, out of "settings"
        // (see Adapters.RemoteAccess).
        var users = Field(item, "users") is { } members ? $"; users: {members}" : string.Empty;
        var service = Field(item, "service") is { } running ? $"; service: {running}" : string.Empty;
        var settings = string.Join(
            "; ",
            (Field(item, "settings") + users + service)
                .Split("; ", StringSplitOptions.RemoveEmptyEntries)
                .Select(setting => setting.Split(": ", 2) is [var name, var value]
                    ? text.Format(
                        "RemoteSettingFormat",
                        text.GetOrFallback($"RemoteSetting_{name}", name),
                        text.GetOrFallback($"RemoteValue_{new string([.. value.Where(char.IsAsciiLetter)])}", value))
                    : setting));
        return new FindingPresentation(
            title,
            Field(item, "concern") is { } concern
                ? $"{settings}  [{text.GetOrFallback($"RemoteAccessConcern{concern}", concern)}]"
                : settings);
    }

    private static FindingPresentation HostsFileRow(ReportItem item, LocalizationManager text)
    {
        var path = Field(item, "path") ?? text["UnknownValue"];
        var standard = Field(item, "standardPath") ?? text["UnknownValue"];
        return Field(item, "kind") switch
        {
            "hostsUnreadable" => new FindingPresentation(
                text["HostsUnreadableTitle"], text.Format("HostsUnreadableDetail", path)),
            "acquisitionCoverage" => new FindingPresentation(
                text["HostsMalformedTitle"],
                text.Format("HostsMalformedDetail", Field(item, "malformedLines") ?? text["UnknownValue"])),
            "hostsLocation" => new FindingPresentation(
                text["HostsRelocatedTitle"],
                Field(item, "path") is null
                    ? text.Format(
                        "HostsRelocatedUnresolvedDetail", Field(item, "registered") ?? text["UnknownValue"], standard)
                    : text.Format("HostsRelocatedDetail", path, standard)),
            "hostsLocationUnverified" => new FindingPresentation(
                text["HostsLocationUnverifiedTitle"], text.Format("HostsLocationUnverifiedDetail", path)),
            _ => new FindingPresentation(item.Title, item.Detail),
        };
    }

    private static FindingPresentation Certificate(ReportItem item, LocalizationManager text)
    {
        if (item.Severity == Severity.Info)
        {
            return new FindingPresentation(
                item.Title,
                text.Format("CertificateProperties", Field(item, "signatureAlgorithm"), Field(item, "keyBits")));
        }

        var risks = new List<string>();
        var publisher = Field(item, "role") == "TrustedPublisher";
        if (BoolField(item, "userInstalled"))
        {
            risks.Add(text[publisher ? "CertificateUserTrustedPublisherRisk" : "CertificateUserRootRisk"]);
        }
        if (BoolField(item, "hasPrivateKey"))
        {
            risks.Add(text[publisher ? "CertificatePublisherPrivateKeyRisk" : "CertificatePrivateKeyRisk"]);
        }
        if (!publisher && !BoolField(item, "isSelfSigned") && IsWeakSignature(Field(item, "signatureAlgorithm")))
        {
            risks.Add(text.Format("CertificateWeakSignatureRisk", Field(item, "signatureAlgorithm")));
        }
        if (BoolField(item, "isRsa") && int.TryParse(Field(item, "keyBits"), out var bits) && bits is > 0 and < 2048)
        {
            risks.Add(text.Format("CertificateSmallRsaRisk", bits));
        }
        return new FindingPresentation(item.Title, risks.Count == 0 ? item.Detail : string.Join("; ", risks));
    }

    private static FindingPresentation Extension(ReportItem item, LocalizationManager text)
    {
        var permissions = new[] { Field(item, "permissions"), Field(item, "hostPermissions") }
            .Where(value => !string.IsNullOrWhiteSpace(value));
        var detail = string.Join(" ", permissions);
        if (detail.Length == 0)
        {
            detail = text["NoDeclaredPermissions"];
        }
        var origin = Field(item, "location") switch
        {
            "Unpacked" or "CommandLine" => text["ExtensionLoadedFromFolderRisk"],
            "Temporary" => text["ExtensionTemporaryRisk"],
            "Sideloaded" => text["ExtensionSideloadedRisk"],
            _ when BoolField(item, "unsigned") => text["ExtensionUnsignedRisk"],
            // A report saved before 0.16.1 has no fromStore field and says nothing about the store.
            _ when !BoolField(item, "highRisk") || Field(item, "fromStore") is null => null,
            _ when !BoolField(item, "fromStore") => text["ExtensionNotFromStoreRisk"],
            _ => text["ExtensionStoreBroadReach"],
        };
        if (origin is not null)
        {
            detail = text.Format("ExtensionOriginDetail", origin, detail);
        }
        return new FindingPresentation(item.Title, detail);
    }

    private static FindingPresentation Firewall(ReportItem item, LocalizationManager text)
    {
        var direction = LocalizedEnum(text, "FirewallDirection", Field(item, "direction"));
        var action = LocalizedEnum(text, "FirewallAction", Field(item, "action"));
        var name = Field(item, "name") ?? item.Title;
        var details = new[] { Field(item, "program"), Field(item, "ports") }
            .Where(value => !string.IsNullOrWhiteSpace(value));
        return new FindingPresentation(text.Format("FirewallRuleTitle", direction, action, name), string.Join("  ", details));
    }

    /// <summary>
    /// Renders one row of the outbound-firewall report.
    /// </summary>
    /// <remarks>
    /// The dispatch is explicit on kind, and an unrecognised kind falls back to the report's own
    /// values rather than to the status branch. An earlier version tested kind only for "policy"
    /// and let everything else fall through: when pending rows arrived they had no "available"
    /// field, read as unavailable, and every one of them rendered as "the service is not
    /// installed" while the service was running. A row that is not a status row must never be able
    /// to speak as one — that is not a cosmetic slip, it is the UI stating the opposite of the
    /// truth about whether the machine is protected.
    /// </remarks>
    private static FindingPresentation OutboundFirewall(ReportItem item, LocalizationManager text) =>
        Field(item, "kind") switch
        {
            "policy" => OutboundFirewallPolicy(item, text),
            "pending" => OutboundFirewallPending(item, text),
            "prompt" => new FindingPresentation(
                Field(item, "path") ?? item.Title,
                text.Format("FirewallPromptRow", Field(item, "remote") ?? item.Detail, Field(item, "attempts") ?? "1")),
            "temporary" => new FindingPresentation(
                Field(item, "path") ?? item.Title,
                text[Field(item, "action") == nameof(OutboundAction.Allow)
                    ? "FirewallTemporaryAllowRow"
                    : "FirewallTemporaryBlockRow"]),
            "status" => OutboundFirewallStatus(item, text),
            _ => new FindingPresentation(item.Title, item.Detail),
        };

    private static FindingPresentation OutboundFirewallPolicy(ReportItem item, LocalizationManager text)
    {
        var action = Field(item, "action");
        var actionLabel = text.GetOrFallback($"OutboundAction{action}", action ?? item.Detail);
        // A policy the operator switched off does not filter, so showing only its action would read
        // as if it still did. Mark a disabled policy explicitly, or the row implies protection that
        // is turned off. Only an explicit "False" disables it; a missing field stays enabled.
        var detail = string.Equals(Field(item, "enabled"), "False", StringComparison.OrdinalIgnoreCase)
            ? text.Format("OutboundActionDisabled", actionLabel)
            : actionLabel;
        return new FindingPresentation(Field(item, "path") ?? item.Title, detail);
    }

    /// <summary>An app that reached the network with nobody having ruled on it: the row that wants a human.</summary>
    private static FindingPresentation OutboundFirewallPending(ReportItem item, LocalizationManager text)
    {
        var remote = Field(item, "remote") ?? text["UnknownValue"];
        var observations = Field(item, "observations") ?? "1";
        return new FindingPresentation(
            Field(item, "path") ?? item.Title,
            text.Format("OutboundFirewallPending", remote, observations));
    }

    private static FindingPresentation OutboundFirewallStatus(ReportItem item, LocalizationManager text)
    {
        if (!BoolField(item, "available"))
        {
            return new FindingPresentation(text["OutboundFirewallServiceTitle"], text["OutboundFirewallUnavailable"]);
        }

        var detail = Field(item, "effectiveState") switch
        {
            nameof(FirewallEnforcementState.Active) => text["OutboundFirewallEnforcing"],
            nameof(FirewallEnforcementState.Degraded) => text["OutboundFirewallDegraded"],
            _ => text["OutboundFirewallAuditOnly"],
        };
        if (int.TryParse(
                Field(item, "unrecorded"),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var unrecorded)
            && unrecorded > 0)
        {
            detail = $"{detail} {text.Format("OutboundFirewallObservationGaps", unrecorded)}";
        }
        if (WinSight.Application.FirewallControlPresenter.AskMessageKey(Field(item, "ask")) is { } ask)
        {
            detail = $"{detail} {text[ask]}";
        }
        if (Field(item, "unshown") is { } unshown and not "0")
        {
            detail = $"{detail} {text.Format("FirewallAskUnshown", unshown)}";
        }
        return new FindingPresentation(text["OutboundFirewallServiceTitle"], detail);
    }

    private static FindingPresentation Connection(ReportItem item, LocalizationManager text)
    {
        var process = Field(item, "process") ?? text["UnknownValue"];
        var pid = Field(item, "pid") ?? "?";
        var state = Field(item, "state");
        // UDP has no state.
        var detail = string.IsNullOrEmpty(state)
            ? text.Format("ProcessWithPid", process, pid)
            : text.Format("ConnectionProcessState", process, pid, state);
        if (item.Severity == Severity.Notable)
        {
            // The owner's standing is the reason an external connection is flagged; say it.
            detail = WithSignature(detail, item, text);
        }
        if (HasVirusTotal(item, out var malicious, out var total))
        {
            detail += $"  [VT {malicious}/{total}]";
        }
        return new FindingPresentation(item.Title, detail);
    }

    private static FindingPresentation Integrity(ReportItem item, LocalizationManager text) =>
        Field(item, "protection") switch
        {
            "Antivirus" => Antivirus(item, text),
            "Controlled Folder Access" => ControlledFolderAccess(item, text),
            { } protection => Protection(item, text, protection),
            _ => new FindingPresentation(item.Title, item.Detail),
        };

    /// <summary>
    /// One kernel or boot protection, in the operator's language.
    /// </summary>
    /// <remarks>
    /// <b>The regression this closes.</b> Only Antivirus and Controlled Folder Access were handled.
    /// The other five - driver signature enforcement, test signing, memory integrity, Secure Boot and
    /// the kernel debugger - fell through to <c>item.Detail</c>, which is the English source string.
    /// <c>integrity</c> is in the default scan, so a French operator read a title spelled
    /// <c>test-signing</c> followed by an English sentence, on the one check that reframes every
    /// other kernel finding. The resource files were faultless; nothing connected the triage's
    /// vocabulary to them.
    ///
    /// <b>Why the state and not just the concern.</b> A protection reaches the same verdict by
    /// different routes: HVCI is a hardening gap both when it is not running and when it is in audit
    /// mode, and "it reads as enabled while enforcing nothing" is the whole point of the second one.
    /// Keying the sentence on the concern alone would have translated the finding by discarding it.
    ///
    /// <c>IntegrityLocalizationTests</c> walks every state the triage can produce and fails the
    /// build on any without a key, which is the part that stops this recurring.
    /// </remarks>
    private static FindingPresentation Protection(
        ReportItem item, LocalizationManager text, string protection)
    {
        var title = text.GetOrFallback(IntegrityTitleKey(protection), item.Title);
        var state = Field(item, "state");
        var detail = state is null
            ? item.Detail
            : text.GetOrFallback(IntegrityDetailKey(protection, state), item.Detail);
        return new FindingPresentation(title, detail);
    }

    /// <summary>
    /// The resource key naming a protection: <c>secure-boot</c> becomes
    /// <c>IntegrityProtectionSecureBoot</c>.
    /// </summary>
    internal static string IntegrityTitleKey(string protection) =>
        "IntegrityProtection" + Pascal(protection);

    /// <summary>
    /// The resource key explaining one sub-case: (<c>memory-integrity</c>, <c>audit</c>) becomes
    /// <c>IntegrityStateMemoryIntegrityAudit</c>.
    /// </summary>
    internal static string IntegrityDetailKey(string protection, string state) =>
        "IntegrityState" + Pascal(protection) + Pascal(state);

    private static string Pascal(string identifier) =>
        string.Concat(identifier
            .Split('-', StringSplitOptions.RemoveEmptyEntries)
            .Select(part => char.ToUpperInvariant(part[0]) + part[1..].ToLowerInvariant()));

    private static FindingPresentation Antivirus(ReportItem item, LocalizationManager text)
    {
        var products = AntivirusProducts(item);
        var concern = Field(item, "concern");
        var detail = concern switch
        {
            "Protected" => text.Format(
                "AntivirusProtected",
                ProductNames(products.Where(product =>
                    product.Activity == "On" && product.Signature == "UpToDate"), text)),
            "SignaturesOutOfDate" => text.Format(
                "AntivirusSignaturesOutOfDate",
                ProductNames(products.Where(product => product.Activity == "On"), text)),
            "SignatureStatusUnknown" => text.Format(
                "AntivirusSignatureStatusUnknown",
                ProductNames(products.Where(product => product.Activity == "On"), text)),
            "ActivityStatusUnknown" => text.Format(
                "AntivirusActivityStatusUnknown",
                ProductNames(products.Where(product => product.Activity == "Unknown"), text)),
            "NoActiveAntiVirus" => text.Format(
                "AntivirusNoActive",
                InactiveProducts(products, text)),
            "NoAntiVirusRegistered" => text["AntivirusNoneRegistered"],
            "Unavailable" => text["AntivirusUnavailable"],
            _ => text["IntegrityEvidenceUnavailable"],
        };
        return new FindingPresentation(text["AntivirusProtectionTitle"], detail);
    }

    private static FindingPresentation ControlledFolderAccess(ReportItem item, LocalizationManager text)
    {
        var concern = Field(item, "concern");
        var detail = concern switch
        {
            "Off" => text["CfaOff"],
            "AuditOnly" => text["CfaAuditOnly"],
            "BlockDiskModificationOnly" => text["CfaBlockDiskModificationOnly"],
            "AuditDiskModificationOnly" => text["CfaAuditDiskModificationOnly"],
            "Protecting" => text["CfaProtecting"],
            "RuntimeRequirementsNotMet" => text["CfaRuntimeRequirementsNotMet"],
            "UnknownMode" => text.Format("CfaUnknownMode", Field(item, "rawStateValue") ?? text["UnknownValue"]),
            "Unavailable" => text["CfaUnavailable"],
            "DefenderNotRunning" => DefenderNotRunning(item, text),
            _ => text["IntegrityEvidenceUnavailable"],
        };
        return new FindingPresentation(text["CfaTitle"], detail);
    }

    private static string DefenderNotRunning(ReportItem item, LocalizationManager text)
    {
        var antivirusConcern = Field(item, "antivirusConcern");
        var protectedThirdParty = Field(item, "protectedThirdPartyAntivirus");
        if (antivirusConcern == "Protected" && protectedThirdParty is not null)
        {
            return text.Format("CfaDefenderNotRunningProtectedThirdParty", protectedThirdParty);
        }

        return antivirusConcern switch
        {
            "Unavailable" => text["CfaDefenderNotRunningAvUnavailable"],
            "ActivityStatusUnknown" => text.Format(
                "CfaDefenderNotRunningActivityUnknown",
                Field(item, "activityUnknownAntivirus") ?? text["UnknownValue"]),
            "SignatureStatusUnknown" => text.Format(
                "CfaDefenderNotRunningSignatureUnknown",
                Field(item, "onAntivirus") ?? text["UnknownValue"]),
            "SignaturesOutOfDate" => text.Format(
                "CfaDefenderNotRunningSignaturesOutOfDate",
                Field(item, "onAntivirus") ?? text["UnknownValue"]),
            "Protected" => text["CfaDefenderNotRunningInconsistent"],
            _ => text["CfaDefenderNotRunningNoOnAntivirus"],
        };
    }

    private static List<AntivirusProductEvidence> AntivirusProducts(ReportItem item)
    {
        if (!int.TryParse(
                Field(item, "registeredAntivirusCount"),
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var count))
        {
            return [];
        }

        var products = new List<AntivirusProductEvidence>(Math.Clamp(count, 0, 64));
        for (var index = 0; index < Math.Clamp(count, 0, 64); index++)
        {
            var prefix = $"antivirusProduct.{index}.";
            if (Field(item, $"{prefix}name") is not { } name)
            {
                continue;
            }
            products.Add(new AntivirusProductEvidence(
                name,
                Field(item, $"{prefix}activity") ?? "Unknown",
                Field(item, $"{prefix}signature") ?? "Unknown"));
        }
        return products;
    }

    private static string ProductNames(
        IEnumerable<AntivirusProductEvidence> products,
        LocalizationManager text)
    {
        var names = products.Select(product => product.Name).ToArray();
        return names.Length == 0 ? text["UnknownValue"] : string.Join(", ", names);
    }

    private static string InactiveProducts(
        List<AntivirusProductEvidence> products,
        LocalizationManager text)
    {
        var groups = new[]
        {
            (State: "Off", Resource: "AntivirusStateOff"),
            (State: "Snoozed", Resource: "AntivirusStateSnoozed"),
            (State: "Expired", Resource: "AntivirusStateExpired"),
        };
        var descriptions = groups.Select(group =>
        {
            var names = products
                .Where(product => product.Activity == group.State)
                .Select(product => product.Name)
                .ToArray();
            return names.Length == 0
                ? null
                : text.Format("AntivirusStateGroup", text[group.Resource], string.Join(", ", names));
        }).Where(description => description is not null);
        var result = string.Join("; ", descriptions!);
        return result.Length == 0 ? text["UnknownValue"] : result;
    }

    private sealed record AntivirusProductEvidence(string Name, string Activity, string Signature);

    private static string LocalizedEnum(LocalizationManager text, string prefix, string? value)
    {
        var normalized = string.IsNullOrWhiteSpace(value) ? "Unknown" : value;
        return text.GetOrFallback($"{prefix}{normalized}", normalized);
    }

    private static bool HasVirusTotal(ReportItem item, out string malicious, out string total)
    {
        malicious = Field(item, "vtMalicious") ?? string.Empty;
        total = Field(item, "vtTotal") ?? string.Empty;
        return malicious.Length > 0 && total.Length > 0;
    }

    private static bool IsWeakSignature(string? algorithm) =>
        algorithm?.Contains("md5", StringComparison.OrdinalIgnoreCase) == true ||
        algorithm?.Contains("sha1", StringComparison.OrdinalIgnoreCase) == true ||
        algorithm?.Contains("md2", StringComparison.OrdinalIgnoreCase) == true;

    private static bool BoolField(ReportItem item, string name) =>
        bool.TryParse(Field(item, name), out var value) && value;

    private static string? Field(ReportItem item, string name) =>
        item.Fields.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value) ? value : null;

    private static string? FirstNonEmpty(ReportItem item, params string[] names)
    {
        foreach (var name in names)
        {
            if (Field(item, name) is { } value)
            {
                return value;
            }
        }
        return null;
    }
}
