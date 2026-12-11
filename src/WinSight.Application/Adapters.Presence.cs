using WinSight.AvMonitor;
using WinSight.Core;
using WinSight.Presence;
using WinSight.Reporting;

namespace WinSight.Application;

public static partial class Adapters
{
    public static ToolReport CameraMic(bool flaggedOnly)
    {
        using var sources = new CameraMicLiveSources();
        return CameraMic(
            sources.ReadOnce(),
            new PackageNameResolver(new InstalledPackageNameSource()),
            flaggedOnly,
            DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64));
    }

    /// <summary>Room for a clock adjusted slightly after Windows started.</summary>
    private static readonly TimeSpan BootMargin = TimeSpan.FromMinutes(5);

    /// <summary>Composes the report from a given observation, so tests do not depend on this machine.</summary>
    /// <remarks>
    /// Windows marks a device in use by a start without a stop, and an app that is killed never writes
    /// the stop. A start older than the last boot is therefore a leftover, not a live use: it is
    /// <see cref="Severity.Unverified"/>, still listed because a wrong clock gives the same dates.
    /// </remarks>
    internal static ToolReport CameraMic(
        AcquisitionSnapshot<DeviceUsage> acquisition,
        PackageNameResolver names,
        bool flaggedOnly,
        DateTime bootUtc)
    {
        var usages = acquisition.Items;
        var nameOf = names.ForOneScan();
        var b = new ToolReport.Builder("camera-mic");
        foreach (var u in usages.Where(u => !flaggedOnly || u.Active).OrderByDescending(u => u.Active))
        {
            var device = u.Kind == DeviceKind.Webcam ? "webcam" : "mic";
            var appName = nameOf(u);
            var leftOpen = LeftOpen(u);
            b.Add(
                leftOpen ? Severity.Unverified : u.Active ? Severity.Notable : Severity.Info,
                $"{device}/{AvPresenter.Label(u.App, appName)}",
                leftOpen
                    ? $"no stop recorded since {u.LastStart:u}, before Windows last started: probably a leftover record"
                    : u.Active ? "in use now" : $"last used {u.LastStop?.ToString("u") ?? u.LastStart?.ToString("u") ?? "unknown"}",
                new Dictionary<string, string?>
                {
                    ["kind"] = device,
                    ["source"] = SourceName(u.Store),
                    ["pid"] = u.ProcessId?.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["app"] = u.App,
                    ["appName"] = appName,
                    ["packageFamily"] = u.Packaged ? u.App : null,
                    ["packaged"] = u.Packaged.ToString(),
                    ["active"] = u.Active.ToString(),
                    ["startedBeforeBoot"] = leftOpen ? "True" : null,
                    ["lastStart"] = u.LastStart?.ToString("o"),
                    ["lastStop"] = u.LastStop?.ToString("o"),
                });
        }
        AddConsentStoreFinding(b, usages, bootUtc);
        AddCoverageFinding(b, acquisition);
        var leftovers = usages.Count(LeftOpen);
        return b.Build(
            $"{usages.Count} recorded use(s), {usages.Count(u => u.Active) - leftovers} live now"
            + (leftovers > 0 ? $", {leftovers} without a recorded stop" : string.Empty)
            + CoverageSuffix(acquisition));

        bool LeftOpen(DeviceUsage usage) => usage.Active && usage.LastStart < bootUtc - BootMargin;
    }

    /// <summary>The name a report gives the source of an observation.</summary>
    private static string? SourceName(CapabilityStore? store) => store switch
    {
        CapabilityStore.CurrentUser or CapabilityStore.LocalMachine => "consentStore",
        CapabilityStore.AudioSession => "audioSession",
        CapabilityStore.CameraSensor => "cameraSensor",
        _ => null,
    };

    /// <summary>
    /// Says so when the live sources see a use the Windows consent store has not recorded since Windows
    /// started: the store's history is then frozen, not complete.
    /// </summary>
    /// <remarks>
    /// Windows 11 builds 26200 and 26300 stopped writing the consent store with the October 2026
    /// cumulative updates; its history ends at the last use recorded before. Without this line a frozen
    /// history reads like a quiet machine.
    /// </remarks>
    private static void AddConsentStoreFinding(ToolReport.Builder b, IReadOnlyList<DeviceUsage> usages, DateTime bootUtc)
    {
        var unrecorded = ConsentStoreFreshness.Unrecorded(usages, bootUtc - BootMargin);
        if (unrecorded.Count == 0)
        {
            return;
        }
        b.Add(
            Severity.Unverified,
            "Windows consent store not kept",
            $"{unrecorded.Count} live use(s) are missing from the Windows camera/microphone consent store. "
            + "On Windows 11 builds 26200 and later Windows stopped writing it, so its history ends at the "
            + "last use it recorded. Live uses are still seen; their history is kept by `av --watch` and the dashboard.",
            new Dictionary<string, string?>
            {
                ["kind"] = "consentStoreNotKept",
                ["unrecordedLiveUses"] = unrecorded.Count.ToString(System.Globalization.CultureInfo.InvariantCulture),
            });
    }

    /// <summary>
    /// When this machine woke, and which of those wakes mean somebody was physically at it.
    /// </summary>
    /// <remarks>
    /// <b>Deliberately not in the default overview.</b> This is a timeline you consult when you
    /// suspect somebody was at your desk, not a check that should speak on every routine scan: a
    /// machine in daily use wakes constantly, and the one thing that would make a wake suspicious —
    /// knowing a person caused it — is exactly what Windows most often declines to record.
    /// </remarks>
    public static ToolReport Presence(bool flaggedOnly)
    {
        var report = new PresenceScanner().Scan();
        var builder = new ToolReport.Builder("presence");
        foreach (var wake in report.Wakes.Where(wake => !flaggedOnly || wake.IndicatesPresence))
        {
            builder.Add(
                // Only a wake attributable to a human hand is notable. A timer, a Wake-on-LAN packet
                // or a cause Windows never recorded are all reported without being dressed up as a
                // visitor — measured on a real desktop, none of twelve resumes was a person.
                wake.IndicatesPresence ? Severity.Notable : Severity.Info,
                $"{wake.WokeUtc:u} {wake.Cause}",
                Describe(wake),
                new Dictionary<string, string?>
                {
                    ["wokeUtc"] = wake.WokeUtc.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                    ["sleptUtc"] = wake.SleptUtc?.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
                    ["cause"] = wake.Cause.ToString(),
                    ["source"] = wake.Source,
                    ["indicatesPresence"] = wake.IndicatesPresence.ToString(),
                });
        }

        if (report.Unreadable)
        {
            // An empty timeline and an unreadable log look identical from outside, and only one of
            // them is a fact about the machine.
            builder.Add(
                Severity.Notable,
                "resume history unavailable",
                "the Windows System event log could not be queried",
                new Dictionary<string, string?>
                {
                    ["kind"] = "acquisitionCoverage",
                    ["unreadableSources"] = "1",
                });
            return builder.Build("the System event log could not be read, so no resume history is available");
        }
        if (report.UnreadableItems > 0)
        {
            builder.Add(
                Severity.Notable,
                "resume history incomplete",
                $"{report.UnreadableItems} event record(s) could not be parsed",
                new Dictionary<string, string?>
                {
                    ["kind"] = "acquisitionCoverage",
                    ["unreadableItems"] = report.UnreadableItems.ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
        }
        return builder.Build(report.UnreadableItems > 0
            ? $"resume history incomplete: {report.UnreadableItems} event record(s) unreadable"
            : report.Wakes.Count == 0
            ? "no resume from sleep recorded"
            : $"{report.Wakes.Count} resume(s), {report.PresenceCount} indicating someone was physically present");
    }

    private static string Describe(WakeRecord wake)
    {
        var asleep = wake.Asleep is { } duration ? $" after {SleepDuration(duration)} asleep" : string.Empty;
        return wake.Cause switch
        {
            WakeCause.PhysicalInput => $"woken by {wake.Source ?? "a button or input device"}{asleep} — somebody was at the machine",
            WakeCause.Network => $"woken over the network by {wake.Source}{asleep} — a packet, not a person",
            WakeCause.Timer => $"woken by scheduled work{asleep}",
            WakeCause.Device => $"woken by {wake.Source}{asleep} — Windows named the device but not why",
            _ => $"woken{asleep}, cause not recorded by Windows",
        };
    }

    /// <summary>
    /// A sleep length that keeps its days. The <c>hh\:mm</c> format it replaced shows the hours
    /// component only, so a machine asleep for 30 hours read "06:00" - a weekend reported as a nap,
    /// on the one check that asks how long somebody was away.
    /// </summary>
    internal static string SleepDuration(TimeSpan duration) =>
        duration.TotalDays >= 1
            ? string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"{(int)duration.TotalDays} d {duration.Hours:D2}:{duration.Minutes:D2}")
            : string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"{duration.Hours:D2}:{duration.Minutes:D2}");
}
