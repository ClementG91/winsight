using WinSight.Response;

namespace WinSight.Application;

/// <summary>
/// The decisions offered for one ransomware detection, kept out of the window so they are tested without
/// one. Nothing here runs unless a person clicked.
/// </summary>
/// <remarks>
/// Suspending comes first because it can be undone; ending a program is offered only once it is suspended.
/// There is no "always allow": a rule would also silence a real encryptor running under that name.
/// </remarks>
public sealed class RansomwareIncident
{
    private readonly ProcessResponder _responder;
    private readonly Dictionary<int, RansomwareSuspect> _suspended = [];

    public RansomwareIncident(RansomwareSearch search, ProcessResponder? responder = null)
    {
        Search = search ?? throw new ArgumentNullException(nameof(search));
        _responder = responder ?? new ProcessResponder(new Win32ProcessInspector(), new Win32ProcessController());
    }

    public RansomwareSearch Search { get; }

    /// <summary>Programs this incident left suspended. They stay frozen until resumed or ended.</summary>
    public IReadOnlyList<RansomwareSuspect> Suspended => [.. _suspended.Values];

    public bool IsSuspended(RansomwareSuspect? suspect) =>
        suspect is not null && _suspended.ContainsKey(suspect.Identity.Pid);

    public ResponseResult Suspend(RansomwareSuspect suspect)
    {
        ArgumentNullException.ThrowIfNull(suspect);
        var result = _responder.Suspend(suspect.Identity, suspect.Target);
        // Partly applied counts: some threads may be frozen, so it must still be possible to resume.
        if (result.Outcome is ResponseOutcome.Succeeded or ResponseOutcome.PartiallyApplied)
        {
            _suspended[suspect.Identity.Pid] = suspect;
        }
        return result;
    }

    public ResponseResult Resume(RansomwareSuspect suspect) => Release(suspect, _responder.Resume);

    public ResponseResult Terminate(RansomwareSuspect suspect) => Release(suspect, _responder.Terminate);

    private ResponseResult Release(RansomwareSuspect suspect, Func<ProcessIdentity, string, ResponseResult> act)
    {
        ArgumentNullException.ThrowIfNull(suspect);
        var result = act(suspect.Identity, suspect.Target);
        if (result.Outcome is ResponseOutcome.Succeeded or ResponseOutcome.PartiallyApplied
            or ResponseOutcome.TargetNotFound or ResponseOutcome.TargetChanged)
        {
            _suspended.Remove(suspect.Identity.Pid);
        }
        return result;
    }
}
