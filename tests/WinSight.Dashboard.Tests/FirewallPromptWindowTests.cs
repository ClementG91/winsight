using System.IO;
using System.Threading;
using System.Windows.Controls;

using WinSight.Application;
using WinSight.Firewall;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The firewall windows: nothing is allowed by accident, and nothing is claimed that was not done.</summary>
[Collection(LocalizationCollection.Name)]
public sealed class FirewallPromptWindowTests
{
    private static readonly string[] Cultures = ["en", "fr", "es"];
    internal static readonly FirewallPrompt Prompt = new(
        Guid.NewGuid(), @"C:\apps\my_app.exe", "203.0.113.7:443", DateTimeOffset.UtcNow, 1);

    [Fact]
    public void Prompt_SaysTheFirstAttemptFailed_InThreeLanguages() => RunSta(() =>
    {
        var texts = new HashSet<string>();
        foreach (var culture in Cultures)
        {
            LocalizationManager.Instance.SetCulture(culture);
            var window = Open(_ => FirewallMutationResult.Applied);
            Assert.NotEqual("FirewallPromptFirstAttempt", window.FirstAttemptText.Text);
            texts.Add(window.FirstAttemptText.Text);
            Assert.Contains("my_app.exe", window.HeadingText.Text, StringComparison.Ordinal);
            window.Close();
        }
        Assert.Equal(3, texts.Count);
    });

    [Fact]
    public void EnterAndEscape_KeepTheBlock() => RunSta(() =>
    {
        var answers = new List<FirewallAnswer>();
        var window = Open(answer => { answers.Add(answer); return FirewallMutationResult.Applied; });

        Assert.True(window.KeepButton.IsDefault && window.KeepButton.IsCancel);
        foreach (var button in new[]
                 { window.AllowOnceButton, window.AllowAlwaysButton, window.BlockOnceButton, window.BlockAlwaysButton })
        {
            Assert.False(button.IsDefault || button.IsCancel);
        }
        Assert.False(window.ShowActivated);
        window.KeepButton.RaiseEvent(new System.Windows.RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
        Assert.Empty(answers);
    });

    [Fact]
    public void EachButton_SendsItsOwnAnswer() => RunSta(() =>
    {
        var answers = new List<FirewallAnswer>();
        foreach (var pick in new Func<FirewallPromptWindow, Button>[]
                 { w => w.AllowOnceButton, w => w.BlockOnceButton, w => w.AllowAlwaysButton, w => w.BlockAlwaysButton })
        {
            var window = Open(answer => { answers.Add(answer); return FirewallMutationResult.Applied; });
            pick(window).RaiseEvent(new System.Windows.RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));
            window.Close();
        }
        Assert.Equal(
            [FirewallAnswer.AllowUntilRestart, FirewallAnswer.BlockUntilRestart, FirewallAnswer.AllowAlways, FirewallAnswer.BlockAlways],
            answers);
    });

    [Fact]
    public void HostilePath_IsNeutralized() => RunSta(() =>
    {
        var window = new FirewallPromptWindow(
            Prompt with { ExecutablePath = "C:\\apps\\good\u202Eexe.evil.exe" },
            _ => Task.FromResult(FirewallMutationResult.Applied));
        Assert.DoesNotContain('\u202E', window.HeadingText.Text);
        Assert.DoesNotContain('\u202E', window.PathText.Text);
        window.Close();
    });

    [Fact]
    public void RefusedAnswer_SaysNothingChangedAndCanBeAnsweredAgain() => RunSta(() =>
    {
        var window = Open(_ => FirewallMutationResult.Unauthorized);
        window.AnswerAsync(FirewallAnswer.AllowAlways).GetAwaiter().GetResult();

        Assert.Equal(LocalizationManager.Instance["FirewallPromptNotApproved"], window.StatusText.Text);
        Assert.True(window.AnswerButtons.IsEnabled);
        window.Close();
    });

    [Fact]
    public void QuestionAnsweredElsewhere_ClosesTheWindow() => RunSta(() =>
    {
        var closed = false;
        var window = Open(_ => FirewallMutationResult.Applied);
        window.Closed += (_, _) => closed = true;
        window.Update(Prompt with { Attempts = 4 });
        Assert.False(closed);
        Assert.Equal(4, window.Attempts);
        window.Update(null);
        Assert.True(closed);
    });

    /// <summary>One late answer closed every question, even one that was being answered.</summary>
    [Fact]
    public void ServiceThatAnswersTooLate_LeavesTheQuestionsOnScreen() => RunSta(() =>
    {
        var shown = new List<FirewallPromptWindow>();
        var windows = new FirewallPromptWindows((_, _) => Task.FromResult(FirewallMutationResult.Applied), shown.Add);
        windows.Follow(Asking(Prompt));
        var window = Assert.Single(windows.Open);

        windows.Follow(null);
        Assert.Same(window, Assert.Single(windows.Open));
        windows.Follow(Asking(Prompt));
        Assert.Same(window, Assert.Single(shown));

        windows.Follow(Asking());
        Assert.Empty(windows.Open);
    });

    [Fact]
    public void ServiceThatAnswersTooLate_DoesNotBringBackAClosedQuestion() => RunSta(() =>
    {
        var shown = new List<FirewallPromptWindow>();
        var windows = new FirewallPromptWindows((_, _) => Task.FromResult(FirewallMutationResult.Applied), shown.Add);
        windows.Follow(Asking(Prompt));
        windows.Open[0].Close();

        windows.Follow(null);
        windows.Follow(Asking(Prompt with { Attempts = 2 }));
        Assert.Single(shown);
        Assert.Empty(windows.Open);
    });

    private static FirewallAskView Asking(params FirewallPrompt[] prompts) =>
        new(FirewallAskState.Asking, FirewallAskPause.None, prompts, []);

    [Fact]
    public void Arming_AllowsTheTickedApplicationsBeforeBlockingTheOthers() => RunSta(() =>
    {
        var client = new Client();
        var window = new FirewallAskWindow(new FirewallServiceGateway(client));
        window.LoadAsync().GetAwaiter().GetResult();
        var checks = window.Applications.Children.OfType<CheckBox>().ToArray();
        Assert.Equal(2, checks.Length);
        Assert.All(checks, check => Assert.False(check.IsChecked));

        checks[1].IsChecked = true;
        client.Requests.Clear();
        window.StartAsync().GetAwaiter().GetResult();

        Assert.Equal([FirewallCommand.UpsertPolicy, FirewallCommand.EnableAsk], client.Requests.Select(r => r.Command));
        Assert.Equal(new AppFirewallPolicy(@"C:\apps\b_c.exe", OutboundAction.Allow), client.Requests[0].Policy);
        Assert.Equal(FirewallMutationResult.Applied, window.Result);
    });

    /// <summary>Narrator ticks the box through its automation pattern, which raises no click.</summary>
    [Fact]
    public void Arming_TickAllWorksThroughAccessibility() => RunSta(() =>
    {
        var client = new Client();
        var window = new FirewallAskWindow(new FirewallServiceGateway(client));
        window.LoadAsync().GetAwaiter().GetResult();
        var toggle = (System.Windows.Automation.Provider.IToggleProvider)
            System.Windows.Automation.Peers.UIElementAutomationPeer.CreatePeerForElement(window.AllCheck);

        toggle.Toggle();
        Assert.All(window.Applications.Children.OfType<CheckBox>(), check => Assert.True(check.IsChecked));
        toggle.Toggle();
        Assert.All(window.Applications.Children.OfType<CheckBox>(), check => Assert.False(check.IsChecked));
        window.Close();
    });

    [Fact]
    public void Arming_StopsWhenARuleIsRefused_AndCancelChangesNothing() => RunSta(() =>
    {
        var client = new Client { RefuseRules = true };
        var window = new FirewallAskWindow(new FirewallServiceGateway(client));
        window.LoadAsync().GetAwaiter().GetResult();
        window.Applications.Children.OfType<CheckBox>().First().IsChecked = true;
        window.StartAsync().GetAwaiter().GetResult();

        Assert.DoesNotContain(client.Requests, request => request.Command == FirewallCommand.EnableAsk);
        Assert.Equal(LocalizationManager.Instance["FirewallActionUnauthorized"], window.StatusText.Text);
        Assert.True(window.CancelButton.IsDefault && window.CancelButton.IsCancel);
        Assert.Equal(FirewallMutationResult.Unauthorized, window.Result);
        window.Close();
    });

    [Theory]
    [InlineData("AllowAlways", true)]
    [InlineData("BlockAlways", true)]
    [InlineData("AllowUntilRestart", false)]
    [InlineData("2", false)]
    [InlineData("", false)]
    public void ElevatedCopy_AcceptsOnlyPermanentAnswers(string answer, bool accepted) =>
        Assert.Equal(accepted, FirewallElevation.ParseAnswer(
            [FirewallElevation.AnswerArgument, Guid.NewGuid().ToString("D"), answer]) is not null);

    [Fact]
    public void ElevatedCopy_RefusesAnythingThatIsNotATicket()
    {
        Assert.Null(FirewallElevation.ParseAnswer([FirewallElevation.AnswerArgument, @"C:\apps\evil.exe", "AllowAlways"]));
        Assert.Null(FirewallElevation.ParseAnswer([FirewallElevation.AnswerArgument]));
        Assert.False(FirewallElevation.IsRequest(["--language", "fr", FirewallElevation.AskOnArgument]));
        Assert.False(FirewallElevation.IsRequest([]));
    }

    [Fact]
    public void ElevatedCopy_ReportsEveryResultAsItIs() =>
        Assert.All(Enum.GetValues<FirewallMutationResult>(), result =>
            Assert.Equal(result, FirewallElevation.FromExitCode(FirewallElevation.ToExitCode(result))));

    [Theory]
    [InlineData(0)] // WPF ends with 0 when its last window closes
    [InlineData(1)]
    [InlineData(-532462766)] // an unhandled .NET exception
    public void ElevatedCopy_ThatSaidNothing_ChangedNothing(int code) =>
        Assert.Equal(FirewallMutationResult.Rejected, FirewallElevation.FromExitCode(code));

    [Fact]
    public void ElevatedCopy_IsStartedThroughTheWindowsPrompt()
    {
        var start = FirewallElevation.StartInfo([FirewallElevation.AskOffArgument]);
        Assert.Equal(("runas", true), (start.Verb, start.UseShellExecute));
        Assert.Equal([FirewallElevation.AskOffArgument, "--language", LocalizationManager.Instance.CurrentCode], start.ArgumentList);
    }

    private static FirewallPromptWindow Open(Func<FirewallAnswer, FirewallMutationResult> answer) =>
        new(Prompt, given => Task.FromResult(answer(given)));

    internal sealed class Client : IFirewallServiceClient
    {
        public List<FirewallCommandRequest> Requests { get; } = [];
        public bool RefuseRules { get; init; }

        public Task<FirewallCommandResponse> SendAsync(
            FirewallCommandRequest request, TimeSpan connectTimeout, CancellationToken cancellationToken = default)
        {
            Requests.Add(request);
            var now = DateTimeOffset.UtcNow;
            PendingOutboundApp[] pending =
                [new(@"C:\apps\a.exe", "203.0.113.7:443", now, now, 1), new(@"C:\apps\b_c.exe", "203.0.113.8:443", now, now, 1)];
            var refused = RefuseRules && request.Command == FirewallCommand.UpsertPolicy;
            var response = new FirewallCommandResponse(request.ProtocolVersion, request.RequestId, !refused,
                refused ? FirewallProtocolError.Unauthorized : FirewallProtocolError.None);
            return Task.FromResult(request.Command switch
            {
                FirewallCommand.GetStatus => response with
                {
                    Status = new FirewallServiceStatus(OutboundFirewallMode.AuditOnly, true, false),
                },
                FirewallCommand.ListPolicies => response with
                {
                    Policies = [],
                    SnapshotVersion = new string('A', 64),
                    SnapshotCount = 0,
                },
                FirewallCommand.ListPending => response with
                {
                    Pending = pending,
                    SnapshotVersion = new string('A', 64),
                    SnapshotCount = pending.Length,
                },
                _ => response,
            });
        }
    }

    private static void RunSta(Action body)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            var original = LocalizationManager.Instance.CurrentCode;
            try
            {
                LocalizationManager.Instance.SetCulture("en");
                body();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                LocalizationManager.Instance.SetCulture(original);
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(90)), "The firewall window test did not finish.");
        Assert.Null(failure);
    }
}
