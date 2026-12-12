namespace WinSight.Dashboard;

/// <summary>A failure of one step of the dashboard's exit.</summary>
internal sealed record ShutdownFailure(string Step, Exception Exception);

/// <summary>The steps of the dashboard's exit, run in order, each whatever the one before it did.</summary>
/// <remarks>
/// Each step releases something the process must not leave behind: decoys, a kernel trace session, the
/// tray icon. In v0.16.4 the camera monitor threw while it was released and the exit stopped there, so the
/// ETW attribution session outlived the dashboard. A failing step is kept for the caller to report; the
/// steps after it still run.
/// </remarks>
internal sealed class ShutdownSequence
{
    private readonly List<(string Step, Action Run)> _steps = [];
    private bool _ran;

    public void Add(string step, Action run) => _steps.Add((step, run));

    public IReadOnlyList<ShutdownFailure> Run()
    {
        if (_ran)
        {
            return [];
        }
        _ran = true;
        var failures = new List<ShutdownFailure>();
        foreach (var (step, run) in _steps)
        {
            try
            {
                run();
            }
#pragma warning disable CA1031 // every failure is kept and reported by the caller; the exit must go on
            catch (Exception ex)
#pragma warning restore CA1031
            {
                failures.Add(new ShutdownFailure(step, ex));
            }
        }
        return failures;
    }
}
