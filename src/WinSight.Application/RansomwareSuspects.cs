using System.Diagnostics;

using WinSight.Attribution;
using WinSight.Ransomware;
using WinSight.Response;

namespace WinSight.Application;

/// <summary>Why a program is on the list, from the strongest evidence to the weakest.</summary>
public enum SuspectEvidence
{
    /// <summary>The kernel trace saw it write the file. Needs an elevated dashboard.</summary>
    WroteTheFile,

    /// <summary>Windows says it holds the touched file open.</summary>
    HoldsTheFile,

    /// <summary>It only has another file of that folder open, as a word processor would.</summary>
    OpenInTheFolder,
}

/// <summary>A running program that can be acted on, and the evidence against it.</summary>
public sealed record RansomwareSuspect(ProcessIdentity Identity, string Name, SuspectEvidence Evidence)
{
    /// <summary>How the action journal names it.</summary>
    public string Target => $"{Name} (pid {Identity.Pid})";
}

/// <summary>What the search found. An empty list is an answer, never a reason to stay silent.</summary>
/// <param name="Suspects">Programs still running, strongest evidence first.</param>
/// <param name="ExitedWriter">The program the trace saw writing, when it has already ended.</param>
public sealed record RansomwareSearch(IReadOnlyList<RansomwareSuspect> Suspects, string? ExitedWriter)
{
    public static RansomwareSearch Nothing { get; } = new([], null);

    /// <summary>
    /// The only suspect, when the evidence is about the touched file itself. Several programs, or one that
    /// merely has a file open nearby, are for the person at the screen to choose between.
    /// </summary>
    public RansomwareSuspect? Obvious =>
        Suspects is [{ Evidence: not SuspectEvidence.OpenInTheFolder } only] ? only : null;

    /// <summary>The journal line naming what was found, or null when nothing was.</summary>
    public string? JournalDetail => Suspects.Count > 0
        ? string.Join("; ", Suspects.Select(s =>
            $"{s.Evidence}: {(string.IsNullOrEmpty(s.Identity.ImagePath) ? s.Name : s.Identity.ImagePath)} (pid {s.Identity.Pid})"))
        : ExitedWriter is { } writer ? $"already ended: {writer}" : null;
}

/// <summary>Looks for the program behind a ransomware detection.</summary>
/// <remarks>
/// Windows announces a change when the file is closed, so asking once who holds it names nobody: measured
/// on this code, 0 times out of 160. The search therefore also watches the rest of the folder for a
/// moment, which catches a program that keeps each file open for some tens of milliseconds. A faster one
/// escapes it; only the kernel trace of an elevated dashboard names that one.
/// </remarks>
public sealed class RansomwareSuspectFinder
{
    public static readonly TimeSpan DefaultDuration = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Pause = TimeSpan.FromMilliseconds(15);
    private const int MaxFiles = 200;

    private readonly FileHolderIdentifier _holders;
    private readonly HashOnceInspector _inspector;
    private readonly Func<string?, DateTimeOffset, WriteObservation?>? _attribute;
    private readonly TimeSpan _duration;

    /// <param name="locks">Who holds a file.</param>
    /// <param name="inspector">What a process is.</param>
    /// <param name="attribute">The kernel trace lookup, null when the dashboard is not elevated.</param>
    /// <param name="duration">How long to keep looking.</param>
    public RansomwareSuspectFinder(
        IFileLockInspector locks,
        IProcessInspector inspector,
        Func<string?, DateTimeOffset, WriteObservation?>? attribute = null,
        TimeSpan? duration = null)
    {
        ArgumentNullException.ThrowIfNull(inspector);
        _inspector = new HashOnceInspector(inspector);
        _holders = new FileHolderIdentifier(locks, _inspector);
        _attribute = attribute;
        _duration = duration ?? DefaultDuration;
    }

    public RansomwareSearch Find(string? touchedPath, DateTimeOffset detectedAtUtc, CancellationToken cancellation = default)
    {
        if (string.IsNullOrWhiteSpace(touchedPath))
        {
            return RansomwareSearch.Nothing;
        }
        var found = new Dictionary<int, RansomwareSuspect>();
        string? exited = null;
        var started = Stopwatch.GetTimestamp();
        do
        {
            exited = AddWriter(found, touchedPath, detectedAtUtc) ?? exited;
            AddHolders(found, [touchedPath], SuspectEvidence.HoldsTheFile);
            if (found.Values.Any(s => s.Evidence != SuspectEvidence.OpenInTheFolder))
            {
                break;
            }
            AddHolders(found, FilesBeside(touchedPath), SuspectEvidence.OpenInTheFolder);
        }
        while (Stopwatch.GetElapsedTime(started) < _duration && !cancellation.WaitHandle.WaitOne(Pause));

        return new RansomwareSearch(
            [.. found.Values.OrderBy(s => s.Evidence).ThenBy(s => s.Identity.Pid)],
            found.Values.Any(s => s.Evidence == SuspectEvidence.WroteTheFile) ? null : exited);
    }

    /// <summary>Adds the traced writer. Returns its path when that process is gone or is no longer it.</summary>
    private string? AddWriter(Dictionary<int, RansomwareSuspect> found, string path, DateTimeOffset detectedAtUtc)
    {
        if (_attribute?.Invoke(path, detectedAtUtc) is not { } write || write.ProcessId == Environment.ProcessId)
        {
            return null;
        }
        var identity = _inspector.Capture(write.ProcessId, hashImage: true);
        if (identity is null || !IsTheWriter(identity, write))
        {
            return write.ExecutablePath;
        }
        if (!ProtectedProcesses.IsProtected(identity))
        {
            Add(found, new RansomwareSuspect(identity, Path.GetFileName(identity.ImagePath), SuspectEvidence.WroteTheFile));
        }
        return null;
    }

    /// <summary>The trace gives a pid, and Windows reuses them: the image and the start must fit too.</summary>
    private static bool IsTheWriter(ProcessIdentity identity, WriteObservation write)
    {
        var sameImage = write.PathIsExact
            ? string.Equals(identity.ImagePath, write.ExecutablePath, StringComparison.OrdinalIgnoreCase)
            : string.Equals(Path.GetFileName(identity.ImagePath), Path.GetFileName(write.ExecutablePath), StringComparison.OrdinalIgnoreCase);
        return sameImage && DateTimeOffset.FromFileTime(identity.StartTimestampUtcTicks) <= write.WhenUtc;
    }

    private void AddHolders(Dictionary<int, RansomwareSuspect> found, string[] files, SuspectEvidence evidence)
    {
        if (files.Length == 0)
        {
            return;
        }
        foreach (var holder in _holders.Identify(files).Candidates)
        {
            // The dashboard itself reads changed files to measure their entropy.
            if (holder.Identity.Pid != Environment.ProcessId)
            {
                Add(found, new RansomwareSuspect(holder.Identity, holder.AppName, evidence));
            }
        }
    }

    private static void Add(Dictionary<int, RansomwareSuspect> found, RansomwareSuspect suspect)
    {
        if (!found.TryGetValue(suspect.Identity.Pid, out var known) || suspect.Evidence < known.Evidence)
        {
            found[suspect.Identity.Pid] = suspect;
        }
    }

    private static string[] FilesBeside(string path)
    {
        try
        {
            return Path.GetDirectoryName(path) is { Length: > 0 } folder
                ? [.. Directory.EnumerateFiles(folder).Take(MaxFiles)]
                : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return [];
        }
    }

    /// <summary>Hashes each process image once: the search asks many times a second.</summary>
    private sealed class HashOnceInspector(IProcessInspector inner) : IProcessInspector
    {
        private readonly Dictionary<(int Pid, long Start), ProcessIdentity> _hashed = [];

        public ProcessIdentity? Capture(int pid, bool hashImage = false)
        {
            var current = inner.Capture(pid);
            if (current is null || !hashImage)
            {
                return current;
            }
            var key = (current.Pid, current.StartTimestampUtcTicks);
            if (!_hashed.TryGetValue(key, out var hashed))
            {
                hashed = inner.Capture(pid, hashImage: true) ?? current;
                _hashed[key] = hashed;
            }
            return hashed;
        }
    }
}

/// <summary>One decision window per wave of detections, however many files a program touches.</summary>
public sealed class RansomwareWaveGate
{
    /// <summary>How long a closed window stays closed while the same wave goes on.</summary>
    public static readonly TimeSpan Quiet = TimeSpan.FromMinutes(1);

    private bool _open;
    private bool _critical;
    private DateTimeOffset? _closedAt;

    /// <summary>
    /// True when this detection should open a window. A touched decoy reopens one after a mere burst was
    /// dismissed: it is stronger evidence than what the person saw.
    /// </summary>
    public bool TryOpen(RansomwareSignalKind kind, DateTimeOffset now)
    {
        var critical = RansomwarePresenter.IsCritical(kind);
        var quiet = _closedAt is { } closed && now - closed < Quiet && !(critical && !_critical);
        if (_open || quiet)
        {
            return false;
        }
        _open = true;
        _critical = critical;
        return true;
    }

    public void Closed(DateTimeOffset now)
    {
        _open = false;
        _closedAt = now;
    }
}
