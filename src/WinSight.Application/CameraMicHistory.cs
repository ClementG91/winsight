using WinSight.AvMonitor;

namespace WinSight.Application;

/// <summary>One use of the camera or microphone, as the alert journal recorded it.</summary>
/// <param name="Start">When it turned on, or null when that was not recorded.</param>
/// <param name="End">When it was released, or null when that was not recorded.</param>
public sealed record CameraMicSession(
    DeviceKind Device,
    string App,
    string? AppName,
    string? Processes,
    DateTimeOffset? Start,
    DateTimeOffset? End)
{
    /// <summary>The length, or null when an end is missing or the clock moved back in between.</summary>
    public TimeSpan? Duration => End - Start is { } length && length >= TimeSpan.Zero ? length : null;
}

/// <summary>
/// Rebuilds the camera/microphone timeline from the alert journal the dashboard already keeps.
/// </summary>
/// <remarks>
/// The journal is only written while the dashboard runs, so a start or an end can be missing: a use
/// that began before it opened, or ended after it closed. Those sessions are kept with the missing
/// side left empty. Filling it in would turn "not recorded" into a fact.
/// </remarks>
public static class CameraMicHistory
{
    /// <summary>The sessions in <paramref name="newestFirst"/> (the journal's own order), newest first.</summary>
    public static IReadOnlyList<CameraMicSession> Sessions(IReadOnlyList<SecurityAlert> newestFirst)
    {
        ArgumentNullException.ThrowIfNull(newestFirst);
        var sessions = new List<CameraMicSession>();
        // Where the still-open session of each device and application sits in the list.
        var open = new Dictionary<(DeviceKind, string), int>();
        foreach (var alert in newestFirst.Reverse())
        {
            if (Transition(alert) is not var (device, kind))
            {
                continue;
            }
            var detail = CameraMicJournalDetail.Parse(alert.Detail);
            var key = (device, detail.App.ToUpperInvariant());
            if (kind == AvEventKind.Activated)
            {
                // A second start without an end leaves the first one open-ended.
                open[key] = sessions.Count;
                sessions.Add(new CameraMicSession(
                    device, detail.App, detail.AppName, detail.Processes, alert.TimeUtc, End: null));
            }
            else if (open.Remove(key, out var index))
            {
                sessions[index] = sessions[index] with { End = alert.TimeUtc };
            }
            else
            {
                sessions.Add(new CameraMicSession(
                    device, detail.App, detail.AppName, Processes: null, Start: null, alert.TimeUtc));
            }
        }
        sessions.Reverse();
        return sessions;
    }

    private static (DeviceKind Device, AvEventKind Kind)? Transition(SecurityAlert alert)
    {
        if (alert.Source != CameraMicJournalDetail.Source)
        {
            return null;
        }
        foreach (var device in Enum.GetValues<DeviceKind>())
        {
            foreach (var kind in Enum.GetValues<AvEventKind>())
            {
                if (alert.Kind == $"{device}{kind}")
                {
                    return (device, kind);
                }
            }
        }
        return null;
    }
}
