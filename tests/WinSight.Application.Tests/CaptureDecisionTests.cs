using WinSight.AvMonitor;
using WinSight.Response;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>What "always allow" and "close" mean for a camera or microphone use.</summary>
public sealed class CaptureDecisionTests : IDisposable
{
    private const string Family = "Contoso.Meet_8wekyb3d8bbwe";
    private static readonly DateTimeOffset Now = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
    private readonly string _root = Directory.CreateTempSubdirectory("winsight-capture-decision-").FullName;
    private readonly FakeProcesses _processes = new();

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string RulesPath => Path.Combine(_root, "rules.json");
    private ActionJournal Journal => new(Path.Combine(_root, "actions.jsonl"));

    private CaptureDecision Decision(Func<DeviceUsage, CaptureDeviceProcessMatch>? locate = null) => new(
        new RuleStore(RulesPath), Journal, new ProcessResponder(_processes, _processes, Journal), locate);

    private static DeviceUsage Usage(string app, DeviceKind kind = DeviceKind.Microphone, bool packaged = false) =>
        new(kind, app, packaged, null, null, Active: true);

    [Fact]
    public void AnAllowedApplicationIsSilencedForThatDeviceOnly()
    {
        var usage = Usage(@"C:\Apps\meet.exe");
        Assert.Null(Decision().SuppressingRule(usage));

        var rule = Decision().Allow(usage, out var result);

        Assert.Equal(ResponseOutcome.Succeeded, result.Outcome);
        Assert.Equal(rule!.Id, Decision().SuppressingRule(Usage(@"c:\apps\MEET.exe"))?.Id);
        Assert.Null(Decision().SuppressingRule(Usage(@"C:\Apps\meet.exe", DeviceKind.Webcam)));
        Assert.Null(Decision().SuppressingRule(Usage(@"C:\Other\meet.exe")));
        Assert.Contains(Journal.Read(), e => e.Kind == ResponseActionKind.AddRule && e.Outcome == ResponseOutcome.Succeeded);
    }

    [Fact]
    public void TheRuleIsListedAndRevokedLikeAnyOther()
    {
        var usage = Usage(@"C:\Apps\meet.exe");
        var rule = Decision().Allow(usage, out _)!;
        var presenter = new GuardianAlertPresenter(rules: new RuleStore(RulesPath), journal: Journal);

        var listed = Assert.Single(Adapters.Rules(presenter).Items);
        Assert.Contains("CameraMicrophone", listed.Fields["scope"]!, StringComparison.Ordinal);
        Assert.Contains("meet.exe", listed.Fields["item"]!, StringComparison.Ordinal);
        Assert.Equal(ResponseOutcome.Succeeded, presenter.Revoke(rule.Id));

        Assert.Null(Decision().SuppressingRule(usage));
    }

    /// <summary>The folder of a Store app carries its version; the family does not.</summary>
    [Fact]
    public void APackagedRuleIsKeptByTheFamily()
    {
        Assert.NotNull(Decision().Allow(Usage(Family, packaged: true), out _));

        Assert.NotNull(Decision().SuppressingRule(Usage(Family, packaged: true)));
        Assert.Null(Decision().SuppressingRule(Usage("Contoso.Other_8wekyb3d8bbwe", packaged: true)));
    }

    [Fact]
    public void UnreadableRulesStillAlert()
    {
        var usage = Usage(@"C:\Apps\meet.exe");
        Assert.NotNull(Decision().Allow(usage, out _));
        File.WriteAllText(RulesPath, "{ not json");

        Assert.Null(Decision().SuppressingRule(usage));
    }

    [Fact]
    public void AUseWithoutAnApplicationCannotBeAllowed()
    {
        Assert.False(CaptureDecision.CanAllow(Usage(" ")));
        Assert.Null(Decision().SuppressingRule(Usage(" ")));
        Assert.Throws<ArgumentException>(() => Decision().Allow(Usage(" "), out _));
    }

    [Theory]
    [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", false, true)]
    [InlineData(@"C:\Apps\meet.exe", false, false)]
    [InlineData(Family, true, false)]
    public void BrowsersAreRecognised(string app, bool packaged, bool browser) =>
        Assert.Equal(browser, CaptureDecision.IsBrowser(Usage(app, packaged: packaged)));

    [Fact]
    public void AnAllowedUseStaysInTheJournalWithItsRule()
    {
        var usage = Usage(@"C:\Apps\meet.exe");
        var rule = Decision().Allow(usage, out _)!;

        var alert = CaptureDeviceAlertComposer.CreateDefault()
            .Compose(new DeviceEvent(AvEventKind.Activated, usage), Now, rule);

        Assert.Equal(rule.Id.ToString(), CameraMicJournalDetail.Parse(alert.Journal.Detail).AllowedBy);
        Assert.Equal(usage.App, CameraMicJournalDetail.Parse(alert.Journal.Detail).App);
    }

    [Fact]
    public void ClosingChecksEachProcessAgain()
    {
        var shown = new[] { Process(10), Process(11), Process(12) };
        _processes.Running[10] = shown[0].Identity;
        _processes.Running[11] = shown[1].Identity with { StartTimestampUtcTicks = 999 }; // the pid was reused

        Assert.Equal(ResponseOutcome.Succeeded, Decision().Close(shown));

        Assert.Equal([10], _processes.Ended);
    }

    [Fact]
    public void ARefusedCloseIsNotReportedAsClosed()
    {
        var shown = new[] { Process(10), Process(11) };
        _processes.Running[10] = shown[0].Identity;
        _processes.Running[11] = shown[1].Identity;
        _processes.Refused.Add(11);

        Assert.Equal(ResponseOutcome.PartiallyApplied, Decision().Close(shown));
        Assert.Equal(ResponseOutcome.Failed, Decision().Close([shown[1]]));
        Assert.Equal(ResponseOutcome.TargetNotFound, Decision().Close([Process(99)]));
    }

    [Fact]
    public void ABurstOfActivationsIsBounded()
    {
        var gate = new CaptureWindowGate();
        var first = Usage(@"C:\Apps\0.exe");

        Assert.True(gate.TryOpen(first, Now));
        Assert.False(gate.TryOpen(first, Now));
        Assert.True(gate.TryOpen(Usage(@"C:\Apps\0.exe", DeviceKind.Webcam), Now));
        Assert.True(gate.TryOpen(Usage(@"C:\Apps\1.exe"), Now));
        Assert.False(gate.TryOpen(Usage(@"C:\Apps\2.exe"), Now)); // three are already open

        gate.Closed(first, Now);
        Assert.False(gate.TryOpen(first, Now.AddMinutes(4)));
        Assert.True(gate.TryOpen(Usage(@"C:\Apps\2.exe"), Now.AddMinutes(4)));
        gate.Closed(Usage(@"C:\Apps\2.exe"), Now.AddMinutes(4));
        Assert.True(gate.TryOpen(first, Now.AddMinutes(5)));
    }

    private static CaptureDeviceProcess Process(int pid) =>
        new(new ProcessIdentity(pid, pid, @"C:\Apps\meet.exe", null), @"C:\Apps\meet.exe");

    private sealed class FakeProcesses : IProcessInspector, IProcessController
    {
        public Dictionary<int, ProcessIdentity> Running { get; } = [];
        public List<int> Ended { get; } = [];
        public HashSet<int> Refused { get; } = [];

        public ProcessIdentity? Capture(int pid, bool hashImage = false) =>
            Running.TryGetValue(pid, out var identity) ? identity : null;

        public ProcessControlOutcome SuspendThreads(ProcessIdentity expected) => ProcessControlOutcome.Failed;
        public ProcessControlOutcome ResumeThreads(ProcessIdentity expected) => ProcessControlOutcome.Failed;

        public ProcessControlOutcome TerminateProcess(ProcessIdentity expected)
        {
            if (Refused.Contains(expected.Pid))
            {
                return ProcessControlOutcome.Failed;
            }
            Ended.Add(expected.Pid);
            return ProcessControlOutcome.Succeeded;
        }
    }
}
