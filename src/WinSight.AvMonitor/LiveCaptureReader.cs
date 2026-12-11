using System.Globalization;

using WinSight.Core;

namespace WinSight.AvMonitor;

/// <summary>
/// Turns live sources (who is capturing now) into <see cref="DeviceUsage"/> observations the monitor and
/// the report already understand: one active usage per app, keyed by the identity the consent store
/// would give it, so a live observation and a consent-store record of the same app are one app.
/// </summary>
/// <remarks>
/// <para>A live source knows no history, so the start of a use is the moment this reader first saw it,
/// and it is kept for as long as the use lasts, through reads the source could not make. A reader is
/// meant to be reused across reads for that reason.</para>
/// <para>A process that cannot be resolved is still reported, under its pid: the device is in use, and
/// hiding the use because its process could not be named would be worse than an unnamed use.</para>
/// </remarks>
public sealed class LiveCaptureReader : ICapabilityAccessReader
{
    private readonly IReadOnlyList<ILiveCaptureSource> _sources;
    private readonly ICaptureProcessResolver _resolver;
    private readonly Func<DateTime> _utcNow;
    private readonly Lock _gate = new();

    // When each use (device, store, app) was first seen, for as long as it lasts.
    private readonly Dictionary<UseKey, DateTime> _firstSeen = [];

    public LiveCaptureReader(
        IReadOnlyList<ILiveCaptureSource> sources, ICaptureProcessResolver resolver, Func<DateTime>? utcNow = null)
    {
        _sources = sources ?? throw new ArgumentNullException(nameof(sources));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    /// <summary>The app name given to a capturing process whose identity could not be read.</summary>
    public static string UnidentifiedApp(int processId) =>
        string.Create(CultureInfo.InvariantCulture, $"unidentified process (pid {processId})");

    public AcquisitionSnapshot<DeviceUsage> ReadWithCoverage() => ReadWithProvenance().ToCoverage();

    public CapabilityAccessSnapshot ReadWithProvenance()
    {
        var items = new List<DeviceUsage>();
        var gaps = new List<CapabilityGap>();
        lock (_gate)
        {
            var now = _utcNow();
            var seen = new HashSet<UseKey>();
            foreach (var source in _sources)
            {
                var read = source.Read();
                if (read.Failed)
                {
                    // The source could not look: its earlier uses are neither confirmed nor ended.
                    gaps.Add(new CapabilityGap(source.Kind, source.Store));
                    seen.UnionWith(_firstSeen.Keys.Where(key => key.Kind == source.Kind && key.Store == source.Store));
                    continue;
                }
                foreach (var app in Group(read.Sessions))
                {
                    var key = new UseKey(source.Kind, source.Store, app.App.ToUpperInvariant());
                    seen.Add(key);
                    if (!_firstSeen.TryGetValue(key, out var start))
                    {
                        start = now;
                        _firstSeen[key] = start;
                    }
                    items.Add(new DeviceUsage(source.Kind, app.App, app.Packaged, start, LastStop: null, Active: true)
                    {
                        Store = source.Store,
                        ProcessId = app.ProcessId,
                    });
                }
            }
            foreach (var ended in _firstSeen.Keys.Where(key => !seen.Contains(key)).ToList())
            {
                _firstSeen.Remove(ended);
            }
        }
        return new CapabilityAccessSnapshot(items, gaps);
    }

    /// <summary>The capturing processes grouped per app, with the pid kept only when it is the only one.</summary>
    private List<LiveApp> Group(IReadOnlyList<LiveCaptureSession> sessions)
    {
        var apps = new Dictionary<string, LiveApp>(StringComparer.OrdinalIgnoreCase);
        foreach (var session in sessions)
        {
            if (!session.Capturing)
            {
                continue; // opened without capturing: not a use
            }
            var identity = _resolver.Resolve(session.ProcessId);
            if (session.Start is { } seen)
            {
                if (seen.Ticks is { } then && identity?.StartTicks is { } now && then != now)
                {
                    continue; // the pid now belongs to another process: the one seen has gone
                }
                if (seen.Ticks is null || identity?.StartTicks is null)
                {
                    identity = null; // cannot be confirmed to be the process seen: not named
                }
            }
            var app = identity is null
                ? new LiveApp(UnidentifiedApp(session.ProcessId), false, session.ProcessId)
                : identity.PackageFamily is { Length: > 0 } family
                    ? new LiveApp(family, true, session.ProcessId)
                    : new LiveApp(identity.ImagePath, false, session.ProcessId);
            if (apps.TryGetValue(app.App, out var existing))
            {
                if (existing.ProcessId != app.ProcessId)
                {
                    apps[app.App] = existing with { ProcessId = null };
                }
            }
            else
            {
                apps[app.App] = app;
            }
        }
        return [.. apps.Values];
    }

    private readonly record struct UseKey(DeviceKind Kind, CapabilityStore Store, string App);

    private sealed record LiveApp(string App, bool Packaged, int? ProcessId);
}
