using WinSight.Ransomware;

using Xunit;

namespace WinSight.Ransomware.Tests;

/// <summary>
/// The burst window measures when changes happened, not when the watcher got round to them.
/// </summary>
/// <remarks>
/// The drain thread reads each written file for entropy, one at a time, and stamped the change only
/// afterwards. Under the disk load a mass encryption causes - the case the detector exists for -
/// that read is slow, so changes that arrived within a second were stamped seconds apart and fell
/// out of the window. Here no file is scored before all six have arrived, and scoring each one moves
/// the clock by half a second: six files that arrived together must still read as a burst in a
/// two-second window. The clock is the test's own, so a slow machine cannot spread the arrivals.
/// </remarks>
public sealed class RansomwareArrivalTimeTests
{
    private static readonly DateTimeOffset T0 = new(2026, 9, 20, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ChangesThatArriveTogetherCountTogetherHoweverSlowlyTheyAreScored()
    {
        const int Files = 6;
        var root = Directory.CreateTempSubdirectory("wsg-arrival-").FullName;
        var staging = Directory.CreateDirectory(Path.Combine(root, "staging")).FullName;
        var watched = Directory.CreateDirectory(Path.Combine(root, "watched")).FullName;
        using var arrived = new ManualResetEventSlim();
        using var detected = new ManualResetEventSlim();
        var stamped = 0;
        var scored = 0;
        var watcher = new RansomwareFileWatcher(
            [watched],
            isCanary: _ => false,
            detector: new RansomwareBurstDetector(threshold: Files, window: TimeSpan.FromSeconds(2)),
            clock: () =>
            {
                var now = T0.AddMilliseconds(500 * Volatile.Read(ref scored));
                if (Interlocked.Increment(ref stamped) == Files)
                {
                    arrived.Set();
                }
                return now;
            },
            looksEncrypted: _ =>
            {
                arrived.Wait();
                Interlocked.Increment(ref scored);
                return true;
            });
        watcher.Detected += (_, _) => detected.Set();
        try
        {
            watcher.Start();
            for (var i = 0; i < Files; i++)
            {
                // Moved in rather than written in place: one change for each file.
                var name = $"document-{i}.bin";
                File.WriteAllBytes(Path.Combine(staging, name), [1, 2, 3]);
                File.Move(Path.Combine(staging, name), Path.Combine(watched, name));
            }

            Assert.True(arrived.Wait(TimeSpan.FromSeconds(30)),
                $"only {Volatile.Read(ref stamped)} of {Files} changes were stamped before scoring (overflows: {watcher.OverflowCount})");
            Assert.True(detected.Wait(TimeSpan.FromSeconds(30)),
                "six files written together were not a burst once scoring them was slow");
        }
        finally
        {
            arrived.Set();
            watcher.Dispose();
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void ConcurrentCallbacksMayBeObservedOutOfTimestampOrder()
    {
        var detector = new RansomwareBurstDetector(
            threshold: 3, window: TimeSpan.FromSeconds(2), cooldown: TimeSpan.Zero);

        Assert.False(detector.Observe(RansomwareSignalKind.Rename, T0.AddMilliseconds(2), @"C:\d\later.docx"));
        Assert.False(detector.Observe(RansomwareSignalKind.Rename, T0, @"C:\d\first.docx"));
        Assert.True(detector.Observe(RansomwareSignalKind.Rename, T0.AddMilliseconds(1), @"C:\d\middle.docx"));
    }

    [Fact]
    public void AStaleCallbackThatArrivesLateDoesNotReenterTheWindow()
    {
        var detector = new RansomwareBurstDetector(
            threshold: 3, window: TimeSpan.FromSeconds(2), cooldown: TimeSpan.Zero);

        Assert.False(detector.Observe(RansomwareSignalKind.Delete, T0.AddSeconds(10), @"C:\d\recent-a.docx"));
        Assert.False(detector.Observe(RansomwareSignalKind.Delete, T0, @"C:\d\stale.docx"));
        Assert.False(detector.Observe(RansomwareSignalKind.Delete, T0.AddSeconds(11), @"C:\d\recent-b.docx"));
        Assert.Equal(2, detector.RecentCount);
    }
}
