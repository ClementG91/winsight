using WinSight.Application;
using WinSight.Core;
using WinSight.Persistence;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// One act by the operator should produce one alert.
/// </summary>
/// <remarks>
/// Guardian raised a tray balloon per new autostart entry, and an ordinary software installation
/// creates several at once - a service, a scheduled task, a Run key, a COM registration. Six
/// balloons in a few seconds is not six times the information; it is how somebody learns to dismiss
/// this product's alerts without reading them, and the one that matters then arrives in the same
/// shape as the five that did not. Alert fatigue is a security failure, not a presentation one.
/// </remarks>
public sealed class GuardianAlertBatcherTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private static PersistenceEvent Detection(string name, bool notable)
    {
        var entry = new AutostartEntry(
            AutostartVector.RunKey,
            name,
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            $@"C:\Program Files\Vendor\{name}.exe",
            ImagePath: $@"C:\Program Files\Vendor\{name}.exe",
            ExpectedImagePath: $@"C:\Program Files\Vendor\{name}.exe",
            ImageResolutionStatus.Present,
            notable
                ? SignatureVerdict.Unsigned
                : new SignatureVerdict(SignatureState.SignedTrusted, "CN=Vendor"));
        return new PersistenceEvent(
            PersistenceIdentity.FromEntry(entry), entry, T0, T0, Observations: 1);
    }

    [Fact]
    public void OneDetectionIsAnnouncedAsItself()
    {
        var batch = GuardianAlertBatcher.Describe([Detection("a", notable: false)]);

        Assert.True(batch.IsSingle);
        Assert.Equal(1, batch.Count);
        Assert.NotNull(batch.Single);
    }

    [Fact]
    public void SeveralDetectionsBecomeOneCountedAnnouncement()
    {
        var batch = GuardianAlertBatcher.Describe(
        [
            Detection("a", notable: false),
            Detection("b", notable: false),
            Detection("c", notable: false),
        ]);

        Assert.False(batch.IsSingle);
        Assert.Equal(3, batch.Count);
        Assert.Equal(0, batch.NotableCount);
        Assert.False(batch.IsNotable);
    }

    /// <summary>
    /// A batch containing anything notable is announced as notable. Merging a real finding into a
    /// calm summary would be worse than the fatigue it was meant to cure.
    /// </summary>
    [Fact]
    public void ANotableArrivalIsNeverMergedIntoSilence()
    {
        var batch = GuardianAlertBatcher.Describe(
        [
            Detection("a", notable: false),
            Detection("b", notable: false),
            Detection("c", notable: true),
        ]);

        Assert.True(batch.IsNotable);
        Assert.Equal(1, batch.NotableCount);
    }

    /// <summary>
    /// The notable one leads, so a batch of six whose sixth is the interesting one does not present
    /// the first as its representative when the operator clicks through.
    /// </summary>
    [Fact]
    public void TheNotableDetectionRepresentsTheBatch()
    {
        var batch = GuardianAlertBatcher.Describe(
        [
            Detection("boring", notable: false),
            Detection("interesting", notable: true),
        ]);

        Assert.Equal("interesting", batch.Single!.Entry.Name);
    }

    [Fact]
    public void AnEmptyBatchAnnouncesNothing()
    {
        var batch = GuardianAlertBatcher.Describe([]);

        Assert.Equal(0, batch.Count);
        Assert.False(batch.IsSingle);
        Assert.False(batch.IsNotable);
    }

    /// <summary>
    /// The single-entry path keeps the existing keys, so nothing about a lone detection changes.
    /// </summary>
    [Theory]
    [InlineData(true, "GuardianDetectedNotable")]
    [InlineData(false, "GuardianDetectedSigned")]
    public void OneDetectionKeepsItsExistingMessage(bool notable, string expected) =>
        Assert.Equal(
            expected,
            GuardianAlertBatcher.BalloonMessageKey(
                GuardianAlertBatcher.Describe([Detection("a", notable)])));

    [Theory]
    [InlineData(true, "GuardianDetectedBatchNotable")]
    [InlineData(false, "GuardianDetectedBatchSigned")]
    public void ABatchGetsItsOwnMessage(bool notable, string expected) =>
        Assert.Equal(
            expected,
            GuardianAlertBatcher.BalloonMessageKey(
                GuardianAlertBatcher.Describe([Detection("a", notable), Detection("b", false)])));

    /// <summary>
    /// Long enough to cover an installer writing several surfaces, short enough that a real alert is
    /// not noticeably delayed.
    /// </summary>
    [Fact]
    public void TheWindowIsSecondsRatherThanMinutes()
    {
        Assert.True(GuardianAlertBatcher.DefaultWindow > TimeSpan.FromSeconds(1));
        Assert.True(GuardianAlertBatcher.DefaultWindow <= TimeSpan.FromSeconds(10));
    }

    [Fact]
    public void FailedJournalBypassesBatchAndDrainsInOrderAsSlotsOpen()
    {
        var decisions = new GuardianDecisionQueue();
        var items = Enumerable.Range(1, 5).Select(i => Detection($"item{i}", true)).ToArray();
        foreach (var item in items)
        {
            Assert.True(decisions.Route(item, journaled: false));
            Assert.True(decisions.Route(item, journaled: false));
        }
        var shown = new List<PersistenceEvent>();
        decisions.Drain(3, item => { shown.Add(item); return true; });
        Assert.Equal(items.Take(3), shown);
        Assert.Equal(2, decisions.Count);
        decisions.Drain(0, _ => throw new InvalidOperationException("No slot"));
        decisions.Drain(1, item => { shown.Add(item); return true; });
        decisions.Drain(3, item => { shown.Add(item); return true; });
        Assert.Equal(items, shown);
        Assert.Equal(0, decisions.Count);

        // A successful delivery retry must not interrupt the operator again.
        Assert.True(decisions.Route(items[0], journaled: true));
        Assert.Equal(0, decisions.Count);
        Assert.False(decisions.Route(Detection("new", false), journaled: true));
        Assert.True(decisions.Route(items[0] with { Observations = 2 }, journaled: false));
        Assert.Equal(1, decisions.Count);
    }

    [Fact]
    public void FailedWindowDoesNotBlockAnotherDecisionOrLoseItsOwnPlace()
    {
        var decisions = new GuardianDecisionQueue();
        var first = Detection("first", false);
        var second = Detection("second", true);
        decisions.Route(first, journaled: false);
        decisions.Route(second, journaled: false);
        var attempts = new List<PersistenceEvent>();
        decisions.Drain(1, item => { attempts.Add(item); return item != first; });
        Assert.Equal(new[] { first, second }, attempts);
        Assert.Equal(1, decisions.Count);
        decisions.Drain(1, item => { Assert.Same(first, item); return true; });
        Assert.Equal(0, decisions.Count);
    }

    [Fact]
    public void AThrowingPresenterLeavesTheArrivalAvailableForRetry()
    {
        var decisions = new GuardianDecisionQueue();
        var arrival = Detection("retry", true);
        decisions.Route(arrival, journaled: false);
        Assert.Throws<IOException>(() => decisions.Drain(1, _ => throw new IOException("test")));
        Assert.Equal(1, decisions.Count);
        decisions.Drain(1, item => { Assert.Same(arrival, item); return true; });
        Assert.Equal(0, decisions.Count);
    }

    [Fact]
    public void FullDecisionQueueReportsOverflowAndAllowsALaterRetry()
    {
        var decisions = new GuardianDecisionQueue();
        for (var i = 0; i < PersistenceChangeLog.MaxChanges; i++)
        {
            Assert.True(decisions.Route(Detection($"item{i}", true), journaled: false));
        }
        var extra = Detection("extra", false);
        Assert.False(decisions.Route(extra, journaled: false));
        Assert.Equal(1, decisions.OverflowCount);
        Assert.Equal(PersistenceChangeLog.MaxChanges, decisions.Count);
        decisions.Drain(1, _ => true);
        Assert.True(decisions.Route(extra, journaled: false));
        Assert.Equal(PersistenceChangeLog.MaxChanges, decisions.Count);
    }
}
