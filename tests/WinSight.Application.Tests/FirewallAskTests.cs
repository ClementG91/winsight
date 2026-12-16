using WinSight.Application;
using WinSight.Firewall;
using WinSight.Reporting;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>The dashboard's side of Ask, without a window: what is sent, what is shown, and when.</summary>
public sealed class FirewallAskTests
{
    private const string App = @"C:\apps\new.exe";
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task GetView_NeverClaimsThatSomebodyIsThere()
    {
        var client = new Client();
        await new FirewallServiceGateway(client).GetViewAsync();

        Assert.NotEmpty(client.Requests);
        Assert.DoesNotContain(client.Requests, request => request.Command == FirewallCommand.ListPrompts);
    }

    [Fact]
    public async Task GetAsk_ReturnsPromptsAndTemporaryAnswers()
    {
        var client = new Client { Prompts = [Prompt(App)], Temporary = [new(@"C:\apps\t.exe", OutboundAction.Allow)] };
        var ask = await new FirewallServiceGateway(client).GetAskAsync();

        Assert.Equal(FirewallAskState.Asking, ask!.State);
        Assert.Equal(App, Assert.Single(ask.Prompts).ExecutablePath);
        Assert.Single(ask.Temporary);
    }

    [Fact]
    public async Task GetAsk_IsNullWhenTheServiceIsMissing() =>
        Assert.Null(await new FirewallServiceGateway(new Client { Failure = new TimeoutException() }).GetAskAsync());

    [Fact]
    public async Task Answer_SendsTheTicketAndNoPath()
    {
        var client = new Client();
        var ticket = Guid.NewGuid();

        Assert.Equal(FirewallMutationResult.Applied,
            await new FirewallServiceGateway(client).AnswerAsync(ticket, FirewallAnswer.BlockAlways));

        var sent = Assert.Single(client.Requests);
        Assert.Equal((FirewallCommand.AnswerPrompt, ticket, FirewallAnswer.BlockAlways),
            (sent.Command, sent.Ticket!.Value, sent.Answer!.Value));
        Assert.Null(sent.ExecutablePath);
        Assert.Null(sent.Policy);
    }

    [Fact]
    public void Report_ListsBlockedApplicationsFirstAndOnlyOnce()
    {
        var pending = new PendingOutboundApp(App, "203.0.113.7:443", Now, Now, 3);
        var view = View() with { Pending = [pending] };
        var ask = new FirewallAskView(FirewallAskState.Asking, FirewallAskPause.None, [Prompt(App)],
            [new(@"C:\apps\t.exe", OutboundAction.Block)]);

        var all = FirewallServiceAdapter.BuildReport(view, ask: ask).Items;
        Assert.Equal(["status", "prompt", "temporary"], all.Select(item => item.Fields["kind"]));
        Assert.Equal(App, FirewallControlPresenter.ActionablePath(all[1]));
        Assert.NotNull(FirewallControlPresenter.ActionablePath(all[2]));
        // Neither is stored, so there is nothing to remove.
        Assert.All(all, item => Assert.Null(FirewallControlPresenter.PolicyPath(item)));

        var flagged = FirewallServiceAdapter.BuildReport(view, flaggedOnly: true, ask).Items;
        Assert.Equal(["prompt"], flagged.Select(item => item.Fields["kind"]));
    }

    [Theory]
    [InlineData(FirewallAskState.Paused, FirewallAskPause.NobodyToAsk, 0, Severity.Notable)]
    [InlineData(FirewallAskState.Asking, FirewallAskPause.None, 2, Severity.Notable)]
    [InlineData(FirewallAskState.Asking, FirewallAskPause.None, 0, Severity.Info)]
    [InlineData(FirewallAskState.Off, FirewallAskPause.None, 0, Severity.Info)]
    public void Status_StandsOutWhenAskDoesNotDoWhatWasAsked(
        FirewallAskState state, FirewallAskPause pause, int unshown, Severity expected)
    {
        var view = View() with { Ask = state, AskPause = pause, UnshownBlocks = unshown };
        Assert.Equal(expected, FirewallServiceAdapter.BuildReport(view).Items[0].Severity);
    }

    [Fact]
    public void EveryPause_HasItsOwnMessage()
    {
        var keys = Enum.GetValues<FirewallAskPause>().Where(pause => pause != FirewallAskPause.None)
            .Select(pause => FirewallControlPresenter.AskMessageKey(pause.ToString())).ToArray();
        Assert.All(keys, Assert.NotNull);
        Assert.Equal(keys.Length, keys.Distinct().Count());
        Assert.Null(FirewallControlPresenter.AskMessageKey(nameof(FirewallAskState.Off)));
    }

    [Fact]
    public void Gate_OpensThreeWindowsThenWaits()
    {
        var gate = new FirewallPromptGate();
        var prompts = Enumerable.Range(0, 5).Select(index => Prompt($@"C:\apps\{index}.exe")).ToArray();

        Assert.Equal(prompts[..3], gate.TakeNext(prompts, Now));
        Assert.Empty(gate.TakeNext(prompts, Now));

        gate.Closed(prompts[0].Ticket, 1, Now);
        Assert.Equal([prompts[3]], gate.TakeNext(prompts, Now));
    }

    [Fact]
    public void Gate_AsksAgainOnlyLaterAndOnlyIfTheApplicationStillTries()
    {
        var gate = new FirewallPromptGate();
        var prompt = Prompt(App);
        gate.TakeNext([prompt], Now);
        gate.Closed(prompt.Ticket, prompt.Attempts, Now);
        var again = prompt with { Attempts = 2 };

        Assert.Empty(gate.TakeNext([again], Now + FirewallPromptGate.Quiet - TimeSpan.FromSeconds(1)));
        Assert.Empty(gate.TakeNext([prompt], Now + FirewallPromptGate.Quiet));
        Assert.Single(gate.TakeNext([again], Now + FirewallPromptGate.Quiet));
    }

    [Fact]
    public void Polling_StaysWellUnderTheSilenceTheServiceAccepts()
    {
        Assert.True(FirewallPromptGate.PollWhileOff < AskFailOpenPolicy.DashboardSilence);
        Assert.Equal(FirewallPromptGate.PollWhileOff, FirewallPromptGate.NextPoll(null));
        Assert.Equal(FirewallPromptGate.PollWhileOn, FirewallPromptGate.NextPoll(
            new FirewallAskView(FirewallAskState.Paused, FirewallAskPause.NobodyToAsk, [], [])));
    }

    private static FirewallPrompt Prompt(string path) => new(Guid.NewGuid(), path, "203.0.113.7:443", Now, 1);

    private static FirewallServiceView View() =>
        new(true, OutboundFirewallMode.Enforcement, true, [], [], 0, FirewallEnforcementState.Active, FirewallAskState.Asking);

    private sealed class Client : IFirewallServiceClient
    {
        public List<FirewallCommandRequest> Requests { get; } = [];
        public FirewallPrompt[] Prompts { get; init; } = [];
        public AppFirewallPolicy[] Temporary { get; init; } = [];
        public Exception? Failure { get; init; }

        public Task<FirewallCommandResponse> SendAsync(
            FirewallCommandRequest request, TimeSpan connectTimeout, CancellationToken cancellationToken = default)
        {
            Requests.Add(request);
            if (Failure is not null) throw Failure;
            var listing = request.Command == FirewallCommand.ListPrompts;
            return Task.FromResult(new FirewallCommandResponse(
                request.ProtocolVersion, request.RequestId, true,
                Status: new FirewallServiceStatus(OutboundFirewallMode.Enforcement, true, true,
                    EffectiveState: FirewallEnforcementState.Active, Ask: FirewallAskState.Asking),
                Prompts: listing ? Prompts : null,
                Temporary: listing ? Temporary : null));
        }
    }
}
