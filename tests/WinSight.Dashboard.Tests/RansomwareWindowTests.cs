using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

using WinSight.Application;
using WinSight.Ransomware;
using WinSight.Response;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The ransomware decision window: nothing happens without a click, and it never forgets a frozen program.</summary>
[Collection(LocalizationCollection.Name)]
public sealed class RansomwareWindowTests
{
    private static readonly string[] Cultures = ["en", "fr", "es"];

    [Fact]
    public void NothingActsWithoutAClickAndEnterOrEscapeMeanDoNothing() => RunSta(state =>
    {
        var window = state.Open(Suspect(1));

        Assert.True(window.CloseButton.IsDefault);
        Assert.True(window.CloseButton.IsCancel);
        foreach (var button in new[] { window.SuspendButton, window.ResumeButton, window.TerminateButton })
        {
            Assert.False(button.IsDefault);
            Assert.False(button.IsCancel);
        }
        Assert.True(window.SuspendButton.IsEnabled); // the only suspect is preselected
        Assert.False(window.ResumeButton.IsEnabled);
        Assert.False(window.TerminateButton.IsEnabled); // only once suspended
        window.Close();
        Assert.Empty(state.Controller.Calls);
        Assert.Empty(state.Journal.Read());
    });

    [Fact]
    public void SeveralCandidatesPreselectNone() => RunSta(state =>
    {
        var window = state.Open(Suspect(1), Suspect(2));

        Assert.Equal(-1, window.SuspectsList.SelectedIndex);
        Assert.False(window.SuspendButton.IsEnabled);
        window.SuspectsList.SelectedIndex = 1;
        Click(window.SuspendButton);
        Assert.Equal(["suspend 2"], state.Controller.Calls);
        window.ForceClose();
    });

    [Fact]
    public void NoCandidateOffersNoActionAndSaysWhy() => RunSta(state =>
    {
        foreach (var culture in Cultures)
        {
            LocalizationManager.Instance.SetCulture(culture);
            var window = state.Open();
            Assert.Equal(Visibility.Collapsed, window.SuspendButton.Visibility);
            Assert.Equal(Visibility.Collapsed, window.TerminateButton.Visibility);
            Assert.Equal(Visibility.Collapsed, window.SuspectsPanel.Visibility);
            Assert.Equal(LocalizationManager.Instance["RansomwareNoSuspect"], window.HintText.Text);
            window.Close();
        }
    });

    [Fact]
    public void EndingAProgramNeedsAConfirmation() => RunSta(state =>
    {
        state.Answer = false;
        var window = state.Open(Suspect(1));
        Click(window.SuspendButton);
        Click(window.TerminateButton);
        Assert.Equal(["suspend 1"], state.Controller.Calls);

        state.Answer = true;
        Click(window.TerminateButton);
        Assert.Equal(["suspend 1", "terminate 1"], state.Controller.Calls);
        Assert.False(window.TerminateButton.IsEnabled);
        window.Close();
        Assert.Equal(2, state.Questions.Count);
    });

    [Fact]
    public void ClosingWhileSuspendedWarnsOnceAndNamesTheResumeCommand() => RunSta(state =>
    {
        var window = state.Open(Suspect(42));
        var closed = false;
        window.Closed += (_, _) => closed = true;
        Click(window.SuspendButton);

        window.Close();
        Assert.False(closed);
        Assert.Contains("winsight resume 42 --confirm", window.StatusText.Text, StringComparison.Ordinal);

        window.Close();
        Assert.True(closed);
        Assert.Equal(["suspend 42"], state.Controller.Calls);
    });

    [Theory]
    [InlineData(ProcessControlOutcome.Failed, "RansomwareActionRefused")] // an elevated target
    [InlineData(ProcessControlOutcome.TargetChanged, "RansomwareTargetGone")] // a recycled pid
    [InlineData(ProcessControlOutcome.RollbackIncomplete, "RansomwareActionPartial")]
    public void ARefusalIsNeverShownAsSuccess(ProcessControlOutcome outcome, string key) => RunSta(state =>
    {
        state.Controller.Outcome = outcome;
        var window = state.Open(Suspect(1));

        Click(window.SuspendButton);

        Assert.Equal(LocalizationManager.Instance.Format(key, "enc1.exe (pid 1)"), window.StatusText.Text);
        window.ForceClose();
    });

    [Fact]
    public void AnActionThatCannotBeRecordedIsNotAttempted() => RunSta(state =>
    {
        var window = state.Open(new ActionJournal("D:\\invalid\0journal.jsonl"), Suspect(1));

        Click(window.SuspendButton);

        Assert.Empty(state.Controller.Calls);
        Assert.Equal(LocalizationManager.Instance.Format("RansomwareActionNotRecorded", "enc1.exe (pid 1)"), window.StatusText.Text);
        window.Close();
    });

    [Fact]
    public void AHostileNameIsNeutralized() => RunSta(state =>
    {
        var hostile = new RansomwareSuspect(new ProcessIdentity(1, 1, "C:\\a\u202Efdp.exe", null), "a\u202Efdp\nx", SuspectEvidence.HoldsTheFile);
        var window = state.Open(hostile);

        var row = Assert.IsType<SuspectView>(Assert.Single(window.SuspectsList.Items));
        Assert.DoesNotContain("\u202E", row.Label + row.Path, StringComparison.Ordinal);
        Assert.DoesNotContain("\n", row.Label, StringComparison.Ordinal);
        window.Close();
    });

    private static void Click(Button button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    internal static RansomwareSuspect Suspect(int pid) => new(
        new ProcessIdentity(pid, pid, $@"C:\Temp\enc{pid}.exe", null), $"enc{pid}.exe", SuspectEvidence.HoldsTheFile);

    internal sealed class State(string root)
    {
        public FakeController Controller { get; } = new();
        public ActionJournal Journal { get; } = new(Path.Combine(root, "journal.jsonl"));
        public List<string> Questions { get; } = [];
        public bool Answer { get; set; }

        public RansomwareWindow Open(params RansomwareSuspect[] suspects) => Open(Journal, suspects);

        public RansomwareWindow Open(ActionJournal journal, params RansomwareSuspect[] suspects)
        {
            var responder = new ProcessResponder(new FakeInspector(suspects), Controller, journal);
            return new RansomwareWindow(
                new RansomwareIncident(new RansomwareSearch(suspects, null), responder),
                RansomwareSignalKind.CanaryTouched, @"C:\Docs\decoy.docx", writesWereRecorded: false,
                question =>
                {
                    Questions.Add(question);
                    return Answer;
                });
        }
    }

    internal sealed class FakeInspector(RansomwareSuspect[] suspects) : IProcessInspector
    {
        public ProcessIdentity? Capture(int pid, bool hashImage = false) =>
            suspects.FirstOrDefault(s => s.Identity.Pid == pid)?.Identity;
    }

    internal sealed class FakeController : IProcessController
    {
        public List<string> Calls { get; } = [];
        public ProcessControlOutcome Outcome { get; set; } = ProcessControlOutcome.Succeeded;

        public ProcessControlOutcome SuspendThreads(ProcessIdentity expected) => Record("suspend", expected);
        public ProcessControlOutcome ResumeThreads(ProcessIdentity expected) => Record("resume", expected);
        public ProcessControlOutcome TerminateProcess(ProcessIdentity expected) => Record("terminate", expected);

        private ProcessControlOutcome Record(string verb, ProcessIdentity expected)
        {
            Calls.Add($"{verb} {expected.Pid}");
            return Outcome;
        }
    }

    private static void RunSta(Action<State> body)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            var root = Directory.CreateTempSubdirectory("winsight-ransomwarewindow-").FullName;
            var original = LocalizationManager.Instance.CurrentCode;
            try
            {
                LocalizationManager.Instance.SetCulture("en");
                body(new State(root));
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                LocalizationManager.Instance.SetCulture(original);
                Directory.Delete(root, recursive: true);
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(90)), "The ransomware window test did not finish.");
        Assert.Null(failure);
    }
}
