using WinSight.AvMonitor;
using WinSight.Response;

namespace WinSight.Application;

/// <summary>
/// The decisions offered when an application uses the camera or the microphone: stop being told about
/// it, or close it. Kept out of the window so it is tested without one.
/// </summary>
/// <remarks>
/// WinSight watches; it does not stand between the application and the device. Closing the application
/// does not keep it from coming back, so nothing here is called a block.
/// </remarks>
public sealed class CaptureDecision
{
    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe",
        "chromium.exe", "librewolf.exe", "waterfox.exe", "zen.exe", "arc.exe", "iexplore.exe",
        "msedgewebview2.exe",
    };

    private readonly RuleStore _rules;
    private readonly AllowRuleRecorder _recorder;
    private readonly ProcessResponder _responder;
    private readonly Func<DeviceUsage, CaptureDeviceProcessMatch> _locate;
    private readonly Func<DateTimeOffset> _clock;

    public CaptureDecision(
        RuleStore? rules = null,
        IActionJournal? journal = null,
        ProcessResponder? responder = null,
        Func<DeviceUsage, CaptureDeviceProcessMatch>? locate = null,
        Func<DateTimeOffset>? clock = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        var actions = journal ?? new ActionJournal();
        _rules = rules ?? new RuleStore(clock: _clock);
        _recorder = new AllowRuleRecorder(_rules, actions, _clock);
        _responder = responder ?? new ProcessResponder(new Win32ProcessInspector(), new Win32ProcessController(), actions);
        _locate = locate ?? new CaptureDeviceProcessLocator(new RunningImageSource(), new Win32ProcessInspector()).Locate;
    }

    /// <summary>
    /// The Allow rule covering this use, or null when it must be announced. An unreadable rule store
    /// covers nothing, so the alert goes out.
    /// </summary>
    public ResponseRule? SuppressingRule(DeviceUsage usage) =>
        RuleKey(usage) is { } key
        && _rules.Match(RuleScopeKind.CameraMicrophone, item: key) is { Decision: RuleDecision.Allow } rule
            ? rule
            : null;

    /// <summary>False when Windows recorded no application: a rule would then cover all such uses.</summary>
    public static bool CanAllow(DeviceUsage usage) => RuleKey(usage) is not null;

    /// <summary>A browser is one application for Windows, so a rule covers every site opened in it.</summary>
    public static bool IsBrowser(DeviceUsage usage)
    {
        ArgumentNullException.ThrowIfNull(usage);
        return !usage.Packaged && Browsers.Contains(Path.GetFileName(usage.App));
    }

    /// <summary>Stops the alerts for this application and this device. Undone with <c>winsight revoke</c>.</summary>
    public ResponseRule? Allow(DeviceUsage usage, out ResponseResult result)
    {
        var key = RuleKey(usage) ?? throw new ArgumentException("No application was recorded for this use.", nameof(usage));
        var rule = new ResponseRule(Guid.NewGuid(), RuleScopeKind.CameraMicrophone, RuleDecision.Allow,
            RuleDuration.Permanent, _clock(), Item: key);
        return _recorder.Allow(rule, $"allow {key}", out result);
    }

    /// <summary>The processes the application is running as now, for the person to confirm.</summary>
    public IReadOnlyList<CaptureDeviceProcess> Running(DeviceUsage usage) => _locate(usage).Processes;

    /// <summary>
    /// Ends the confirmed processes. Each one is checked again first, so a process id Windows has since
    /// given to another program is left alone.
    /// </summary>
    /// <returns>
    /// Succeeded when none of them remains, otherwise the first refusal, or PartiallyApplied when some
    /// ended and some did not.
    /// </returns>
    public ResponseOutcome Close(IReadOnlyList<CaptureDeviceProcess> processes)
    {
        ArgumentNullException.ThrowIfNull(processes);
        var outcomes = processes
            .Select(p => _responder.Terminate(p.Identity, $"{Path.GetFileName(p.ImagePath)} (pid {p.Identity.Pid})").Outcome)
            .ToArray();
        // Ending the main process often ends the others before their turn: gone is what was asked for.
        var left = outcomes
            .Where(o => o is not (ResponseOutcome.Succeeded or ResponseOutcome.TargetNotFound or ResponseOutcome.TargetChanged))
            .ToArray();
        var ended = outcomes.Contains(ResponseOutcome.Succeeded);
        return (ended, left) switch
        {
            (true, []) => ResponseOutcome.Succeeded,
            (false, []) => ResponseOutcome.TargetNotFound,
            (true, _) => ResponseOutcome.PartiallyApplied,
            (false, [var first, ..]) => first,
        };
    }

    /// <summary>
    /// The device with the application: allowing the microphone does not allow the camera. A packaged
    /// app is recorded by its package family, which an update keeps; a path holds a backslash and a
    /// family never does, so the two cannot be confused.
    /// </summary>
    private static string? RuleKey(DeviceUsage usage)
    {
        ArgumentNullException.ThrowIfNull(usage);
        return string.IsNullOrWhiteSpace(usage.App) ? null : $"{usage.Kind}: {usage.App}";
    }
}

/// <summary>Keeps camera and microphone windows few: one per application and device, and never a pile.</summary>
public sealed class CaptureWindowGate
{
    public const int MaxOpen = 3;

    /// <summary>How long an answered window stays away; the notification still comes each time.</summary>
    public static readonly TimeSpan Quiet = TimeSpan.FromMinutes(5);

    private readonly HashSet<(DeviceKind, string)> _open = [];
    private readonly Dictionary<(DeviceKind, string), DateTimeOffset> _closed = [];

    public bool TryOpen(DeviceUsage usage, DateTimeOffset now)
    {
        foreach (var old in _closed.Where(pair => now - pair.Value >= Quiet).Select(pair => pair.Key).ToArray())
        {
            _closed.Remove(old);
        }
        var key = Key(usage);
        return _open.Count < MaxOpen && !_closed.ContainsKey(key) && _open.Add(key);
    }

    public void Closed(DeviceUsage usage, DateTimeOffset now)
    {
        _open.Remove(Key(usage));
        _closed[Key(usage)] = now;
    }

    private static (DeviceKind, string) Key(DeviceUsage usage)
    {
        ArgumentNullException.ThrowIfNull(usage);
        return (usage.Kind, usage.App.ToUpperInvariant());
    }
}
