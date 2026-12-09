using WinSight.Persistence;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// RB-02: a Guardian fault is often the journal itself failing (a full disk). It must reach the
/// journal once the journal accepts it, and only once.
/// </summary>
public sealed class GuardianFaultJournalTests
{
    private static PersistenceMonitorFault Fault(string message) =>
        new(PersistenceMonitorOperation.Notification, new IOException(message), DateTimeOffset.UtcNow);

    [Fact]
    public void AFaultWhoseWriteFailedIsWrittenOnTheNextRefresh()
    {
        var accept = false;
        var written = new List<SecurityAlert>();
        var journal = new GuardianFaultJournal(alert =>
        {
            if (!accept)
            {
                return false;
            }
            written.Add(alert);
            return true;
        });
        var fault = Fault("There is not enough space on the disk.");

        Assert.False(journal.Record(fault));
        Assert.Empty(written);

        accept = true;
        Assert.True(journal.Record(fault));
        var alert = Assert.Single(written);
        Assert.Equal("MonitorFault", alert.Kind);
        Assert.Contains("not enough space", alert.Detail);
    }

    [Fact]
    public void AFaultAlreadyWrittenIsNotWrittenAgain()
    {
        var writes = 0;
        var journal = new GuardianFaultJournal(_ => { writes++; return true; });
        var fault = Fault("first");

        Assert.True(journal.Record(fault));
        Assert.False(journal.Record(fault));
        Assert.Equal(1, writes);

        Assert.True(journal.Record(Fault("second")));
        Assert.Equal(2, writes);
    }

    [Fact]
    public void NoFaultWritesNothing()
    {
        var writes = 0;
        var journal = new GuardianFaultJournal(_ => { writes++; return true; });

        Assert.False(journal.Record(null));
        Assert.Equal(0, writes);
    }
}
