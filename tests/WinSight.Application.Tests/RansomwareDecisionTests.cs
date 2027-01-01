using System.Diagnostics;

using WinSight.Attribution;
using WinSight.Ransomware;
using WinSight.Response;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>Who is named after a ransomware detection, and what a click then does.</summary>
public sealed class RansomwareDecisionTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
    private static readonly long Started = Now.AddMinutes(-1).ToFileTime();
    private readonly string _root = Directory.CreateTempSubdirectory("winsight-ransomware-decision-").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Decoy
    {
        get
        {
            var path = Path.Combine(_root, "decoy.docx");
            File.WriteAllText(path, "decoy");
            File.WriteAllText(Path.Combine(_root, "report.docx"), "mine");
            return path;
        }
    }

    private static ProcessIdentity Identity(int pid, string image = @"C:\Temp\enc.exe", long? start = null) =>
        new(pid, start ?? Started, image, "AB");

    private static RansomwareSuspectFinder Finder(
        FakeLocks locks, FakeProcesses processes, Func<string?, DateTimeOffset, WriteObservation?>? attribute = null,
        TimeSpan? duration = null) =>
        new(locks, processes, attribute, duration ?? TimeSpan.FromMilliseconds(60));

    [Fact]
    public void TheHolderOfTheDecoyIsTheObviousSuspect()
    {
        var locks = new FakeLocks { ["decoy.docx"] = [100] };

        var search = Finder(locks, new() { [100] = Identity(100) }).Find(Decoy, Now);

        Assert.Equal(SuspectEvidence.HoldsTheFile, Assert.Single(search.Suspects).Evidence);
        Assert.Same(search.Suspects[0], search.Obvious);
        Assert.Contains(@"C:\Temp\enc.exe (pid 100)", search.JournalDetail, StringComparison.Ordinal);
    }

    [Fact]
    public void AProgramWithAnotherFileOpenIsShownButNeverObvious()
    {
        var locks = new FakeLocks { ["report.docx"] = [200] };

        var search = Finder(locks, new() { [200] = Identity(200, @"C:\Office\winword.exe") }).Find(Decoy, Now);

        Assert.Equal(SuspectEvidence.OpenInTheFolder, Assert.Single(search.Suspects).Evidence);
        Assert.Null(search.Obvious);
    }

    [Fact]
    public void SeveralSuspectsLeaveTheChoiceToThePerson()
    {
        var locks = new FakeLocks { ["decoy.docx"] = [100, 200] };

        var search = Finder(locks, new() { [100] = Identity(100), [200] = Identity(200) }).Find(Decoy, Now);

        Assert.Equal(2, search.Suspects.Count);
        Assert.Null(search.Obvious);
    }

    [Fact]
    public void TheSearchGoesOnWhileNobodyHoldsTheFile()
    {
        // As measured: the first questions come too late or too early, a later one lands.
        var locks = new FakeLocks { ["report.docx"] = [100], AppearsAfter = 4 };

        // Three rounds, two 15 ms pauses: 60 ms left no room on a loaded machine (seen failing
        // while the whole suite ran). The window is not what this checks.
        var search = Finder(locks, new() { [100] = Identity(100) }, duration: TimeSpan.FromMilliseconds(500));

        Assert.Single(search.Find(Decoy, Now).Suspects);
    }

    [Fact]
    public void NobodyFoundIsAnAnswerAndEndsInTime()
    {
        var clock = Stopwatch.StartNew();

        var search = Finder(new FakeLocks(), []).Find(Decoy, Now);

        Assert.Empty(search.Suspects);
        Assert.Null(search.JournalDetail);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20)); // bounded, not a performance claim
    }

    [Fact]
    public void ProtectedProcessesAndTheDashboardItselfAreNeverSuspects()
    {
        var system = Path.Combine(Environment.SystemDirectory, "svchost.exe");
        var locks = new FakeLocks { ["decoy.docx"] = [300, Environment.ProcessId] };

        var search = Finder(locks, new() { [300] = Identity(300, system), [Environment.ProcessId] = Identity(Environment.ProcessId) })
            .Find(Decoy, Now);

        Assert.Empty(search.Suspects);
    }

    [Fact]
    public void TheTracedWriterIsNamedEvenAfterItClosedTheFile()
    {
        var search = Finder(new FakeLocks(), new() { [100] = Identity(100) },
            (path, _) => new WriteObservation(Now, 100, @"C:\Temp\enc.exe", path!)).Find(Decoy, Now);

        Assert.Equal(SuspectEvidence.WroteTheFile, search.Obvious?.Evidence);
    }

    [Theory]
    [InlineData(@"C:\Other\app.exe", -1)] // the pid now belongs to another program
    [InlineData(@"C:\Temp\enc.exe", 1)] // same program, started after the write
    public void ARecycledPidIsNotTheWriter(string image, int startedMinutesAfter)
    {
        var processes = new FakeProcesses { [100] = Identity(100, image, Now.AddMinutes(startedMinutesAfter).ToFileTime()) };

        var search = Finder(new FakeLocks(), processes,
            (path, _) => new WriteObservation(Now, 100, @"C:\Temp\enc.exe", path!)).Find(Decoy, Now);

        Assert.Empty(search.Suspects);
        Assert.Equal(@"C:\Temp\enc.exe", search.ExitedWriter);
    }

    [Fact]
    public void OneWaveOpensOneWindow()
    {
        var gate = new RansomwareWaveGate();

        Assert.True(gate.TryOpen(RansomwareSignalKind.CanaryTouched, Now));
        Assert.False(gate.TryOpen(RansomwareSignalKind.CanaryTouched, Now.AddSeconds(5)));
        gate.Closed(Now.AddSeconds(10));
        Assert.False(gate.TryOpen(RansomwareSignalKind.CanaryTouched, Now.AddSeconds(11)));
        Assert.True(gate.TryOpen(RansomwareSignalKind.CanaryTouched, Now.AddSeconds(71)));
    }

    [Fact]
    public void ATouchedDecoyReopensAWindowDismissedForAMereBurst()
    {
        var gate = new RansomwareWaveGate();
        Assert.True(gate.TryOpen(RansomwareSignalKind.Rename, Now));
        gate.Closed(Now);

        Assert.False(gate.TryOpen(RansomwareSignalKind.Delete, Now.AddSeconds(1)));
        Assert.True(gate.TryOpen(RansomwareSignalKind.CanaryTouched, Now.AddSeconds(1)));
    }

    /// <summary>A real Windows process: frozen, running again, then ended.</summary>
    [Fact]
    public void ARealChildIsSuspendedResumedAndEnded()
    {
        using var child = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/q")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        })!;
        try
        {
            var inspector = new Win32ProcessInspector();
            var journal = new ActionJournal(Path.Combine(_root, "journal.jsonl"));
            var suspect = new RansomwareSuspect(inspector.Capture(child.Id, hashImage: true)!, "cmd.exe", SuspectEvidence.HoldsTheFile);
            var incident = new RansomwareIncident(new RansomwareSearch([suspect], null),
                new ProcessResponder(inspector, new Win32ProcessController(), journal));
            var proof = Path.Combine(_root, "ran.txt");

            Assert.Equal(ResponseOutcome.Succeeded, incident.Suspend(suspect).Outcome);
            Assert.True(incident.IsSuspended(suspect));
            child.StandardInput.WriteLine($"echo ran> \"{proof}\"");
            child.StandardInput.Flush();
            Thread.Sleep(700);
            Assert.False(File.Exists(proof), "a suspended program kept working");

            Assert.Equal(ResponseOutcome.Succeeded, incident.Resume(suspect).Outcome);
            Assert.False(incident.IsSuspended(suspect));
            Assert.True(SpinWait.SpinUntil(() => File.Exists(proof), TimeSpan.FromSeconds(20)), "the program did not run again");

            Assert.Equal(ResponseOutcome.Succeeded, incident.Suspend(suspect).Outcome);
            Assert.Equal(ResponseOutcome.Succeeded, incident.Terminate(suspect).Outcome);
            Assert.True(child.WaitForExit(20000));
            Assert.Empty(incident.Suspended);
            Assert.Contains(journal.Read(), e => e.Kind == ResponseActionKind.TerminateProcess);
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
            }
        }
    }

    private sealed class FakeLocks : Dictionary<string, int[]>, IFileLockInspector
    {
        private int _asked;

        public int AppearsAfter { get; init; }

        public IReadOnlyList<RestartManagerProcess> ProcessesHolding(IReadOnlyCollection<string> files) =>
            ++_asked <= AppearsAfter
                ? []
                : [.. files.SelectMany(f => TryGetValue(Path.GetFileName(f), out var pids) ? pids : [])
                    .Select(pid => new RestartManagerProcess(pid, Started, $"app{pid}"))];
    }

    private sealed class FakeProcesses : Dictionary<int, ProcessIdentity>, IProcessInspector
    {
        public ProcessIdentity? Capture(int pid, bool hashImage = false) => TryGetValue(pid, out var identity) ? identity : null;
    }
}
