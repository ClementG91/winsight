using System.Globalization;

using WinSight.AvMonitor;
using WinSight.Reporting;

namespace WinSight.Application;

public static partial class Adapters
{
    /// <summary>
    /// When the camera and microphone were used, by what and for how long, read back from
    /// <see cref="AlertJournal"/>.
    /// </summary>
    /// <remarks>
    /// Every session is <see cref="Severity.Info"/>: a past use is a fact to consult, not a finding,
    /// and the live report is what flags a device in use now. The flagged-only filter is therefore not
    /// applied, as for <see cref="Alerts(int)"/>: it would hide the whole timeline.
    /// </remarks>
    public static ToolReport CameraMicHistory() => CameraMicHistory(AlertJournal.DefaultPath);

    internal static ToolReport CameraMicHistory(string journalPath)
    {
        var journal = AlertJournal.ReadWithCoverage(journalPath, AlertJournal.MaxEntries);
        var sessions = Application.CameraMicHistory.Sessions(journal.Entries);
        var b = new ToolReport.Builder("camera-mic-history");
        AddJournalCoverageFinding(b, journal);
        foreach (var session in sessions)
        {
            var device = session.Device == DeviceKind.Webcam ? "webcam" : "mic";
            b.Add(
                Severity.Info,
                $"{device}/{AvPresenter.Label(session.App, session.AppName)}",
                Describe(session),
                new Dictionary<string, string?>
                {
                    ["kind"] = device,
                    ["app"] = session.App,
                    ["appName"] = session.AppName,
                    ["packageFamily"] = PackageNameResolver.IsPackageFamily(session.App) ? session.App : null,
                    ["start"] = session.Start?.ToString("O", CultureInfo.InvariantCulture),
                    ["end"] = session.End?.ToString("O", CultureInfo.InvariantCulture),
                    ["durationSeconds"] = session.Duration is { } length
                        ? ((long)length.TotalSeconds).ToString(CultureInfo.InvariantCulture)
                        : null,
                    ["processes"] = session.Processes,
                });
        }
        var limits = "recorded only while the dashboard runs, from the bounded alert journal";
        return b.Build(journal.Unreadable
            ? "the alert journal could not be read, so no camera/microphone history is available"
            : sessions.Count == 0
            ? $"no camera or microphone use recorded ({limits})"
            : $"{sessions.Count} camera/microphone use(s), newest first ({limits})"
                + (journal.MalformedEntries > 0 ? ", journal incomplete" : string.Empty));
    }

    private static string Describe(CameraMicSession session)
    {
        var start = session.Start is { } from ? Local(from) : "start not recorded";
        var end = session.End is { } to ? Local(to) : "end not recorded (still in use, or the dashboard closed)";
        var length = session.Duration is { } duration ? $", {DurationText(duration)}" : string.Empty;
        var processes = session.Processes is { } named ? $", {named}" : string.Empty;
        return $"{start} to {end}{length}{processes}";

        static string Local(DateTimeOffset time) =>
            time.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    }

    /// <summary>A length in hours, minutes and seconds, with hours past a day kept as hours.</summary>
    public static string DurationText(TimeSpan duration) =>
        string.Create(
            CultureInfo.InvariantCulture, $"{(long)duration.TotalHours}:{duration.Minutes:00}:{duration.Seconds:00}");
}
