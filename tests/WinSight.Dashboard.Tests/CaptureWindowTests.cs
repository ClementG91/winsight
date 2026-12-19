using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

using WinSight.Application;
using WinSight.AvMonitor;
using WinSight.Response;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The camera and microphone window: it never claims to stand between an app and the device.</summary>
[Collection(LocalizationCollection.Name)]
public sealed class CaptureWindowTests
{
    private static readonly string[] BlockWords = ["block", "bloqu"];
    private static readonly string[] Cultures = ["en", "fr", "es"];
    private static readonly int[] Pids = [41, 42];
    private static readonly string[] Keys =
    [
        "CaptureWindowTitle", "CaptureHeadingWebcam", "CaptureHeadingMicrophone", "CaptureAllowHint",
        "CaptureBrowserNote", "CaptureCloseHint", "CaptureLater", "CaptureAllow", "CaptureClose",
        "CapturePrivacy", "CaptureCloseConfirm", "CaptureClosed", "CaptureNotRunning", "CapturePartlyClosed",
    ];

    [Fact]
    public void NoTextOfTheWindowSaysBlocked() => RunSta(_ =>
    {
        foreach (var culture in Cultures)
        {
            LocalizationManager.Instance.SetCulture(culture);
            foreach (var key in Keys)
            {
                var text = LocalizationManager.Instance[key];
                Assert.NotEqual(key, text);
                Assert.DoesNotContain(BlockWords, word => text.Contains(word, StringComparison.OrdinalIgnoreCase));
            }
        }
    });

    [Fact]
    public void EnterAndEscapeMeanLater() => RunSta(state =>
    {
        var window = state.Open(@"C:\Apps\meet.exe");

        Assert.True(window.LaterButton.IsDefault && window.LaterButton.IsCancel);
        foreach (var button in new[] { window.AllowButton, window.EndButton, window.PrivacyButton })
        {
            Assert.False(button.IsDefault || button.IsCancel);
        }
        Assert.False(window.ShowActivated); // typing elsewhere must not answer it
        window.Close();
        Assert.Empty(state.Journal.Read());
    });

    [Fact]
    public void OnlyABrowserCarriesTheNoteAboutItsSites() => RunSta(state =>
    {
        Assert.Equal(Visibility.Visible, state.Open(@"C:\Chrome\chrome.exe").BrowserText.Visibility);
        Assert.Equal(Visibility.Collapsed, state.Open(@"C:\Apps\meet.exe").BrowserText.Visibility);
    });

    [Fact]
    public void AllowNamesTheCommandThatUndoesIt() => RunSta(state =>
    {
        var window = state.Open(@"C:\Apps\meet.exe");

        Click(window.AllowButton);

        var rule = Assert.Single(state.Rules.ActiveRules(RuleScopeKind.CameraMicrophone));
        Assert.Contains($"winsight revoke {rule.Id} --confirm", window.StatusText.Text, StringComparison.Ordinal);
        Assert.False(window.AllowButton.IsEnabled);
    });

    [Fact]
    public void ClosingTheApplicationAsksFirstAndNamesTheProcesses() => RunSta(state =>
    {
        state.Answer = false;
        var window = state.Open(@"C:\Apps\meet.exe");
        Click(window.EndButton);
        Assert.Contains("meet.exe (pid 41, 42)", Assert.Single(state.Questions), StringComparison.Ordinal);
        Assert.Empty(state.Processes.Ended);

        state.Answer = true;
        Click(window.EndButton);
        Assert.Equal(Pids, state.Processes.Ended);
        Assert.Equal(LocalizationManager.Instance["CaptureClosed"], window.StatusText.Text);
    });

    [Fact]
    public void AnUnknownApplicationCanNeitherBeAllowedNorClosed() => RunSta(state =>
    {
        var window = state.Open(string.Empty);

        Assert.False(window.AllowButton.IsEnabled);
        Assert.False(window.EndButton.IsEnabled);
    });

    private static void Click(Button button) => button.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));

    internal sealed class State(string root)
    {
        public RuleStore Rules { get; } = new(Path.Combine(root, "rules.json"));
        public ActionJournal Journal { get; } = new(Path.Combine(root, "journal.jsonl"));
        public FakeProcesses Processes { get; } = new();
        public List<string> Questions { get; } = [];
        public bool Answer { get; set; }

        public CaptureWindow Open(string app)
        {
            var usage = new DeviceUsage(DeviceKind.Webcam, app, false, null, null, Active: true);
            var decision = new CaptureDecision(Rules, Journal, new ProcessResponder(Processes, Processes, Journal), _ =>
                new CaptureDeviceProcessMatch(DeviceProcessResolution.Ambiguous,
                    [.. Pids.Select(pid => new CaptureDeviceProcess(FakeProcesses.Identity(pid), @"C:\Apps\meet.exe"))], "test"));
            var alert = new CaptureDeviceAlert(
                new SecurityAlert(DateTimeOffset.UtcNow, "Camera/Mic", "WebcamActivated", app), Path.GetFileName(app), null);
            return new CaptureWindow(usage, alert, decision, question =>
            {
                Questions.Add(question);
                return Answer;
            });
        }
    }

    internal sealed class FakeProcesses : IProcessInspector, IProcessController
    {
        public List<int> Ended { get; } = [];
        public static ProcessIdentity Identity(int pid) => new(pid, pid, @"C:\Apps\meet.exe", null);
        public ProcessIdentity? Capture(int pid, bool hashImage = false) => Identity(pid);
        public ProcessControlOutcome SuspendThreads(ProcessIdentity expected) => ProcessControlOutcome.Failed;
        public ProcessControlOutcome ResumeThreads(ProcessIdentity expected) => ProcessControlOutcome.Failed;

        public ProcessControlOutcome TerminateProcess(ProcessIdentity expected)
        {
            Ended.Add(expected.Pid);
            return ProcessControlOutcome.Succeeded;
        }
    }

    private static void RunSta(Action<State> body)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            var root = Directory.CreateTempSubdirectory("winsight-capturewindow-").FullName;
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
        Assert.True(thread.Join(TimeSpan.FromSeconds(90)), "The capture window test did not finish.");
        Assert.Null(failure);
    }
}
