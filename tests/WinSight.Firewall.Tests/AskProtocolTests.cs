using System.Text;
using WinSight.Firewall;
using Xunit;

namespace WinSight.Firewall.Tests;

/// <summary>Who may say what about Ask through the pipe, and what older versions still understand.</summary>
public sealed class AskProtocolTests : IDisposable
{
    private const string App = @"C:\apps\new.exe";
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"winsight-askp-{Guid.NewGuid():N}");
    private readonly AskMonitor _monitor = new();
    private readonly Authority _authority = new();

    private string PolicyPath => Path.Combine(_directory, "policies.json");
    private FirewallRequestDispatcher Dispatcher() =>
        new(new FirewallPolicyStore(PolicyPath), _authority, ask: _monitor);

    private static FirewallCommandRequest Request(FirewallCommand command) =>
        new(FirewallProtocolCodec.CurrentVersion, Guid.NewGuid(), command);

    [Fact]
    public async Task Answer_WithUnknownTicket_IsRefused()
    {
        var response = await Dispatcher().DispatchAsync(
            Request(FirewallCommand.AnswerPrompt) with { Ticket = Guid.NewGuid(), Answer = FirewallAnswer.AllowAlways },
            FirewallCallerCapability.MutateMachinePolicy);

        Assert.Equal(FirewallProtocolError.InvalidRequest, response.Error);
        Assert.Empty(_authority.Calls);
    }

    [Theory]
    [InlineData(FirewallAnswer.AllowUntilRestart, "temporary Allow")]
    [InlineData(FirewallAnswer.BlockUntilRestart, "temporary Block")]
    [InlineData(FirewallAnswer.AllowAlways, "stored Allow")]
    [InlineData(FirewallAnswer.BlockAlways, "stored Block")]
    public async Task Answer_UsesTheServicePathAndClosesThePrompt(FirewallAnswer answer, string expected)
    {
        _monitor.Observe(App, "203.0.113.7:443");
        var ticket = _monitor.Prompts()[0].Ticket;

        var response = await Dispatcher().DispatchAsync(
            Request(FirewallCommand.AnswerPrompt) with { Ticket = ticket, Answer = answer },
            FirewallCallerCapability.MutateMachinePolicy);

        Assert.True(response.Success);
        Assert.Equal([$"{expected} {App}"], _authority.Calls);
        Assert.Empty(_monitor.Prompts());
    }

    [Fact]
    public async Task Answer_CannotCarryAPath()
    {
        var request = Request(FirewallCommand.AnswerPrompt) with
        {
            Ticket = Guid.NewGuid(),
            Answer = FirewallAnswer.AllowAlways,
            ExecutablePath = App,
        };
        await Assert.ThrowsAsync<FirewallProtocolException>(() => RoundTripAsync(request));
    }

    [Theory]
    [InlineData(FirewallCommand.EnableAsk)]
    [InlineData(FirewallCommand.DisableAsk)]
    public async Task StandardUser_CannotArmOrDisarm(FirewallCommand command)
    {
        var response = await Dispatcher().DispatchAsync(Request(command), FirewallCallerCapability.ReadStatus);

        Assert.Equal(FirewallProtocolError.Unauthorized, response.Error);
        Assert.Empty(_authority.Calls);
    }

    [Theory]
    [InlineData(FirewallAnswer.AllowAlways, false)]
    [InlineData(FirewallAnswer.BlockAlways, false)]
    [InlineData(FirewallAnswer.AllowUntilRestart, true)]
    [InlineData(FirewallAnswer.BlockUntilRestart, true)]
    public async Task StandardUser_OnlyAnswersUntilRestart(FirewallAnswer answer, bool accepted)
    {
        _monitor.Observe(App, "203.0.113.7:443");
        var response = await Dispatcher().DispatchAsync(
            Request(FirewallCommand.AnswerPrompt) with { Ticket = _monitor.Prompts()[0].Ticket, Answer = answer },
            FirewallCallerCapability.ReadStatus);

        Assert.Equal(accepted, response.Success);
        Assert.Equal(accepted ? 1 : 0, _authority.Calls.Count);
        Assert.Equal(accepted ? 0 : 1, _monitor.Prompts().Count);
    }

    [Theory]
    [InlineData(FirewallCommand.ListPrompts)]
    [InlineData(FirewallCommand.AnswerPrompt)]
    [InlineData(FirewallCommand.EnableAsk)]
    [InlineData(FirewallCommand.DisableAsk)]
    public async Task CallerWithoutCapability_IsRefusedAndDoesNotCountAsSomeone(FirewallCommand command)
    {
        _monitor.SetBlocksReported(true);
        _monitor.Observe(App, "203.0.113.7:443");
        var request = Request(command);
        if (command == FirewallCommand.AnswerPrompt)
        {
            request = request with
            {
                Ticket = _monitor.Prompts()[0].Ticket,
                Answer = FirewallAnswer.AllowUntilRestart,
            };
        }

        var response = await Dispatcher().DispatchAsync(request, FirewallCallerCapability.None);

        Assert.Equal(FirewallProtocolError.Unauthorized, response.Error);
        Assert.Empty(_authority.Calls);
        Assert.Equal(FirewallAskPause.NobodyToAsk, _monitor.Evaluate(true).Pause);
    }

    [Fact]
    public async Task OnlyListingPrompts_CountsAsSomeoneAtTheMachine()
    {
        _monitor.SetBlocksReported(true);
        foreach (var command in new[] { FirewallCommand.GetStatus, FirewallCommand.ListPending })
        {
            await Dispatcher().DispatchAsync(
                Request(command) with { Offset = command == FirewallCommand.ListPending ? 0 : null },
                FirewallCallerCapability.MutateMachinePolicy);
        }
        Assert.Equal(FirewallAskPause.NobodyToAsk, _monitor.Evaluate(true).Pause);

        await Dispatcher().DispatchAsync(Request(FirewallCommand.ListPrompts), FirewallCallerCapability.ReadStatus);
        Assert.Equal(FirewallAskState.Asking, _monitor.Evaluate(true).State);
    }

    [Fact]
    public async Task Status_SaysAskingOnlyWhenTheFiltersAreThere()
    {
        _monitor.SetBlocksReported(true);
        _monitor.Observe(App, "203.0.113.7:443");
        _authority.Status = new(OutboundFirewallMode.Enforcement, true, FirewallEnforcementState.Active, AskUnknown: true);

        var before = await ListAsync();
        Assert.Equal((FirewallAskState.Paused, FirewallAskPause.Starting), (before.Status!.Ask, before.Status.AskPause));

        _authority.Status = _authority.Status with { BlocksUnknown = true };
        var after = await ListAsync();
        Assert.Equal((FirewallAskState.Asking, FirewallAskPause.None), (after.Status!.Ask, after.Status.AskPause));
        Assert.Equal(App, Assert.Single(after.Prompts!).ExecutablePath);

        async Task<FirewallCommandResponse> ListAsync()
        {
            var response = await Dispatcher().DispatchAsync(
                Request(FirewallCommand.ListPrompts), FirewallCallerCapability.ReadStatus);
            using var stream = new MemoryStream();
            await FirewallProtocolCodec.WriteResponseAsync(stream, response);
            stream.Position = 0;
            return await FirewallProtocolCodec.ReadResponseAsync(stream);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task OlderDashboard_StillReadsStatus(int version)
    {
        _authority.Status = new(
            OutboundFirewallMode.Enforcement, true, FirewallEnforcementState.Active, AskUnknown: true, BlocksUnknown: true);
        var response = await Dispatcher().DispatchAsync(
            new FirewallCommandRequest(version, Guid.NewGuid(), FirewallCommand.GetStatus),
            FirewallCallerCapability.ReadStatus);
        using var stream = new MemoryStream();
        await FirewallProtocolCodec.WriteResponseAsync(stream, response);

        // An older reader refuses any member it does not know, so none may appear.
        var json = Encoding.UTF8.GetString(stream.ToArray(), 4, (int)stream.Length - 4);
        Assert.DoesNotContain("ask", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("unshown", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("prompts", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("temporary", json, StringComparison.OrdinalIgnoreCase);
        stream.Position = 0;
        Assert.Equal(OutboundFirewallMode.Enforcement,
            (await FirewallProtocolCodec.ReadResponseAsync(stream)).Status!.Mode);
    }

    [Theory]
    [InlineData(FirewallCommand.ListPrompts)]
    [InlineData(FirewallCommand.EnableAsk)]
    [InlineData(FirewallCommand.DisableAsk)]
    public async Task OlderVersion_CannotUseAsk(FirewallCommand command) =>
        await Assert.ThrowsAsync<FirewallProtocolException>(
            () => RoundTripAsync(new FirewallCommandRequest(3, Guid.NewGuid(), command)));

    [Fact]
    public async Task AskingWithoutEnforcement_IsRefusedByTheReader()
    {
        var lie = new FirewallCommandResponse(FirewallProtocolCodec.CurrentVersion, Guid.NewGuid(), true,
            Status: new FirewallServiceStatus(OutboundFirewallMode.Enforcement, true, false,
                EffectiveState: FirewallEnforcementState.Degraded, Ask: FirewallAskState.Asking));
        using var stream = new MemoryStream();
        await Assert.ThrowsAsync<FirewallProtocolException>(async () =>
        {
            await FirewallProtocolCodec.WriteResponseAsync(stream, lie);
            stream.Position = 0;
            await FirewallProtocolCodec.ReadResponseAsync(stream);
        });
    }

    [Fact]
    public async Task Ask_IsWrittenInASchemaOlderVersionsRefuse_AndReturnsToTheOldOne()
    {
        var store = new FirewallPolicyStore(PolicyPath, allowEnforcement: true);
        var armed = new OutboundFirewallConfiguration(OutboundFirewallMode.Enforcement, [], AskUnknown: true);
        await store.SaveAsync(armed);
        Assert.Contains("\"schemaVersion\": 2", await File.ReadAllTextAsync(PolicyPath), StringComparison.Ordinal);
        Assert.True((await store.LoadAsync()).AskUnknown);

        await store.SaveAsync(armed with { AskUnknown = false });
        var text = await File.ReadAllTextAsync(PolicyPath);
        Assert.Contains("\"schemaVersion\": 1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ask", text, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("""{ "schemaVersion": 1, "mode": "Enforcement", "policies": [], "askUnknown": true }""")]
    [InlineData("""{ "schemaVersion": 2, "mode": "Enforcement", "policies": [] }""")]
    [InlineData("""{ "schemaVersion": 2, "mode": "AuditOnly", "policies": [], "askUnknown": true }""")]
    public async Task InconsistentAskFile_IsRefused(string content)
    {
        Directory.CreateDirectory(_directory);
        await File.WriteAllTextAsync(PolicyPath, content);
        await Assert.ThrowsAsync<InvalidDataException>(
            () => new FirewallPolicyStore(PolicyPath, allowEnforcement: true).LoadAsync());
    }

    private static async Task<FirewallCommandRequest> RoundTripAsync(FirewallCommandRequest request)
    {
        using var stream = new MemoryStream();
        await FirewallProtocolCodec.WriteRequestAsync(stream, request);
        stream.Position = 0;
        return await FirewallProtocolCodec.ReadRequestAsync(stream);
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }

    private sealed class Authority : IFirewallMutationAuthority
    {
        public List<string> Calls { get; } = [];
        public FirewallRuntimeStatus Status { get; set; } =
            new(OutboundFirewallMode.AuditOnly, true, FirewallEnforcementState.AuditOnly);
        public bool EngineSupported => true;
        public FirewallEnforcementState EffectiveState => Status.EffectiveState;
        public Task<FirewallRuntimeStatus> GetRuntimeStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Status);
        public Task UpsertPolicyAsync(AppFirewallPolicy policy, CancellationToken cancellationToken = default) =>
            Record($"stored {policy.Action} {policy.ExecutablePath}");
        public Task RemovePolicyAsync(string executablePath, CancellationToken cancellationToken = default) =>
            Record("remove");
        public Task EnableAskAsync(CancellationToken cancellationToken = default) => Record("enable-ask");
        public Task DisableAskAsync(CancellationToken cancellationToken = default) => Record("disable-ask");
        public Task DecideUntilRestartAsync(
            string executablePath, OutboundAction action, CancellationToken cancellationToken = default) =>
            Record($"temporary {action} {executablePath}");
        public Task<OutboundFirewallConfiguration> EnableEnforcementAsync(CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
        public Task<OutboundFirewallConfiguration> EmergencyDisableAsync(CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        private Task Record(string call)
        {
            Calls.Add(call);
            return Task.CompletedTask;
        }
    }
}
