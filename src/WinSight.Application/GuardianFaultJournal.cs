using WinSight.Persistence;

namespace WinSight.Application;

/// <summary>
/// Journals each contained Guardian failure once, for the dashboard's health refresh.
/// </summary>
/// <remarks>
/// The failure is often the journal itself: a full disk fails the arrival, the save and this record
/// alike (RB-02). A fault is therefore handled only once its line is written; until then each refresh
/// tries again, so the journal still says Guardian was degraded after the space comes back.
/// </remarks>
public sealed class GuardianFaultJournal
{
    private readonly Func<SecurityAlert, bool> _tryAppend;
    private PersistenceMonitorFault? _recorded;

    /// <param name="tryAppend">The journal write; the real alert journal when null.</param>
    public GuardianFaultJournal(Func<SecurityAlert, bool>? tryAppend = null)
    {
        _tryAppend = tryAppend ?? AlertJournal.TryAppend;
    }

    /// <summary>Writes the fault unless it was already handled. True when this call wrote it.</summary>
    public bool Record(PersistenceMonitorFault? fault)
    {
        if (fault is null || ReferenceEquals(fault, _recorded))
        {
            return false;
        }
        if (!_tryAppend(GuardianHost.FaultAlert(fault)))
        {
            return false;
        }
        _recorded = fault;
        return true;
    }
}
