using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinSight.Firewall;

/// <summary>Commands accepted by the local firewall service.</summary>
public enum FirewallCommand
{
    GetStatus = 1,
    ListPolicies = 2,
    UpsertPolicy = 3,
    RemovePolicy = 4,
    EmergencyDisable = 5,
    EnableEnforcement = 6,
    ListPending = 7,
    ListPrompts = 8,
    AnswerPrompt = 9,
    EnableAsk = 10,
    DisableAsk = 11,
}

/// <summary>Stable machine-readable service errors; no exception detail crosses IPC.</summary>
public enum FirewallProtocolError
{
    None,
    InvalidRequest,
    UnsupportedVersion,
    Unauthorized,
    NotSupported,
    InternalFailure,
    SnapshotChanged,
}

/// <summary>
/// Effective enforcement state observed by the running privileged service. This is deliberately
/// independent of the durable desired mode: persisted <c>Enforcement</c> does not mean that WFP
/// filters were successfully applied during this service lifetime.
/// </summary>
public enum FirewallEnforcementState
{
    AuditOnly,
    Active,
    Degraded,
}

public sealed record FirewallCommandRequest(
    int ProtocolVersion,
    Guid RequestId,
    FirewallCommand Command,
    AppFirewallPolicy? Policy = null,
    string? ExecutablePath = null,
    int? Offset = null,
    int? Limit = null,
    string? SnapshotVersion = null,
    Guid? Ticket = null,
    FirewallAnswer? Answer = null);

/// <param name="UnrecordedApps">
/// Conservative lower bound on outbound observations not represented by the pending-app list:
/// capacity drops, connections without a safe executable identity, native ETW loss, and a terminal
/// observer failure.
/// The legacy wire name is retained for protocol compatibility.
/// </param>
/// <param name="Ask">Whether unknown applications are really being blocked, not what was asked for.</param>
/// <param name="UnshownBlocks">Blocked connections nobody could be asked about.</param>
public sealed record FirewallServiceStatus(
    OutboundFirewallMode Mode,
    bool EngineSupported,
    bool EnforcementEnabled,
    int UnrecordedApps = 0,
    FirewallEnforcementState EffectiveState = FirewallEnforcementState.AuditOnly,
    FirewallAskState Ask = FirewallAskState.Off,
    FirewallAskPause AskPause = FirewallAskPause.None,
    int UnshownBlocks = 0);

public sealed record FirewallCommandResponse(
    int ProtocolVersion,
    Guid RequestId,
    bool Success,
    FirewallProtocolError Error = FirewallProtocolError.None,
    FirewallServiceStatus? Status = null,
    AppFirewallPolicy[]? Policies = null,
    int? NextOffset = null,
    PendingOutboundApp[]? Pending = null,
    string? SnapshotVersion = null,
    int? SnapshotCount = null,
    FirewallPrompt[]? Prompts = null,
    AppFirewallPolicy[]? Temporary = null);

/// <summary>An invalid, unsupported or over-sized local protocol frame.</summary>
public sealed class FirewallProtocolException : IOException
{
    public FirewallProtocolException(FirewallProtocolError error, string message)
        : base(message) => Error = error;

    public FirewallProtocolException(
        FirewallProtocolError error,
        string message,
        Exception innerException)
        : base(message, innerException) => Error = error;

    public FirewallProtocolError Error { get; }
}

/// <summary>
/// The connected peer could not be proven to be the expected LocalSystem service, or
/// its response was not bound to the request that was sent. The message is deliberately
/// fixed: ownership and protocol details must not cross the dashboard boundary.
/// </summary>
public sealed class FirewallPeerValidationException : IOException
{
    public const string FixedMessage = "The WinSight firewall service peer could not be validated.";

    public FirewallPeerValidationException()
        : base(FixedMessage)
    {
    }
}

/// <summary>
/// An authenticated peer closed before writing any response byte. The typed exception is
/// retained for low-level API compatibility and diagnostics; the current dashboard treats
/// it as service unavailability and never retries with a lower protocol version.
/// </summary>
public sealed class FirewallLegacyPeerClosedException : IOException
{
    public const string FixedMessage =
        "The WinSight firewall service closed without a response.";

    public FirewallLegacyPeerClosedException()
        : base(FixedMessage)
    {
    }
}

/// <summary>
/// Strict length-prefixed JSON framing for authenticated local IPC. This codec does
/// not authenticate either peer: the client must prove the connected pipe owner is
/// LocalSystem, while the host must use a restrictive ACL and validate the impersonated
/// Windows identity before decoding or executing any command.
/// </summary>
public static class FirewallProtocolCodec
{
    /// <summary>
    /// Version 4 adds Ask. Version 3 binds every paginated page to one complete immutable snapshot.
    /// Version 2 carries runtime enforcement proof and version 1 remains conservative for staged
    /// upgrades.
    /// </summary>
    public const int CurrentVersion = 4;
    public const int SnapshotPagingVersion = 3;
    public const int RuntimeProofVersion = 2;
    public const int LegacyVersion = 1;
    public const int MaxMessageBytes = 64 * 1024;
    public const int MaxPoliciesPerMessage = 128;
    public const int MaxPathUtf8BytesPerMessage = 32 * 1024;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        PropertyNameCaseInsensitive = false,
        MaxDepth = 16,
        Converters =
        {
            new JsonStringEnumConverter<FirewallCommand>(),
            new JsonStringEnumConverter<FirewallProtocolError>(),
            new JsonStringEnumConverter<FirewallEnforcementState>(),
            new JsonStringEnumConverter<OutboundFirewallMode>(),
            new JsonStringEnumConverter<OutboundAction>(),
            new JsonStringEnumConverter<FirewallAnswer>(),
            new JsonStringEnumConverter<FirewallAskState>(),
            new JsonStringEnumConverter<FirewallAskPause>(),
        },
    };

    public static Task WriteRequestAsync(
        Stream stream,
        FirewallCommandRequest request,
        CancellationToken cancellationToken = default)
    {
        ValidateRequest(request);
        return WriteFrameAsync(stream, request, cancellationToken);
    }

    public static async Task<FirewallCommandRequest> ReadRequestAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        var request = await ReadFrameAsync<FirewallCommandRequest>(
            stream,
            cancellationToken).ConfigureAwait(false);
        ValidateRequest(request);
        return request;
    }

    public static Task WriteResponseAsync(
        Stream stream,
        FirewallCommandResponse response,
        CancellationToken cancellationToken = default)
    {
        ValidateResponse(response);
        // Version 1 clients reject unmapped JSON members. Never send effectiveState to one:
        // legacy protocol has no runtime proof and must remain conservative for older clients.
        return response.ProtocolVersion switch
        {
            LegacyVersion => WriteFrameAsync(stream, LegacyResponse.From(response), cancellationToken),
            RuntimeProofVersion => WriteFrameAsync(stream, RuntimeProofResponse.From(response), cancellationToken),
            SnapshotPagingVersion => WriteFrameAsync(stream, SnapshotResponse.From(response), cancellationToken),
            _ => WriteFrameAsync(stream, response, cancellationToken),
        };
    }

    public static async Task<FirewallCommandResponse> ReadResponseAsync(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        var frame = await ReadFrameAsync<JsonElement>(
            stream,
            cancellationToken,
            classifyEmptyResponse: true).ConfigureAwait(false);
        var version = ReadProtocolVersion(frame);
        var response = version switch
        {
            LegacyVersion => LegacyResponse.ToCurrent(Deserialize<LegacyResponse>(frame)),
            RuntimeProofVersion => RuntimeProofResponse.ToCurrent(Deserialize<RuntimeProofResponse>(frame)),
            SnapshotPagingVersion => SnapshotResponse.ToCurrent(Deserialize<SnapshotResponse>(frame)),
            _ => Deserialize<FirewallCommandResponse>(frame),
        };
        ValidateResponse(response);
        return response;
    }

    private static int ReadProtocolVersion(JsonElement frame)
    {
        if (frame.ValueKind != JsonValueKind.Object
            || !frame.TryGetProperty("protocolVersion", out var version)
            || !version.TryGetInt32(out var value))
        {
            throw InvalidFrame("Protocol response version is invalid.");
        }
        return value;
    }

    private static T Deserialize<T>(JsonElement frame)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(frame.GetRawText(), SerializerOptions)
                ?? throw InvalidFrame("Protocol message is empty.");
        }
        catch (JsonException ex)
        {
            throw InvalidFrame("Protocol message is not valid strict JSON.", ex);
        }
    }

    private static async Task WriteFrameAsync<T>(
        Stream stream,
        T message,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanWrite)
        {
            throw new ArgumentException("Protocol stream must be writable.", nameof(stream));
        }

        var payload = JsonSerializer.SerializeToUtf8Bytes(message, SerializerOptions);
        if (payload.Length is <= 0 or > MaxMessageBytes)
        {
            throw new FirewallProtocolException(
                FirewallProtocolError.InvalidRequest,
                $"Protocol message exceeds the {MaxMessageBytes}-byte limit.");
        }

        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<T> ReadFrameAsync<T>(
        Stream stream,
        CancellationToken cancellationToken,
        bool classifyEmptyResponse = false)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead)
        {
            throw new ArgumentException("Protocol stream must be readable.", nameof(stream));
        }

        var header = new byte[sizeof(int)];
        try
        {
            var firstByteCount = await stream.ReadAsync(
                header.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (firstByteCount == 0)
            {
                if (classifyEmptyResponse)
                {
                    throw new FirewallLegacyPeerClosedException();
                }
                throw new EndOfStreamException();
            }
            await stream.ReadExactlyAsync(header.AsMemory(1), cancellationToken).ConfigureAwait(false);
        }
        catch (FirewallLegacyPeerClosedException)
        {
            throw;
        }
        catch (EndOfStreamException ex)
        {
            throw InvalidFrame("Protocol frame header is truncated.", ex);
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > MaxMessageBytes)
        {
            throw new FirewallProtocolException(
                FirewallProtocolError.InvalidRequest,
                $"Protocol frame length must be between 1 and {MaxMessageBytes} bytes.");
        }

        var payload = new byte[length];
        try
        {
            await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw InvalidFrame("Protocol frame payload is truncated.", ex);
        }

        try
        {
            return JsonSerializer.Deserialize<T>(payload, SerializerOptions)
                ?? throw InvalidFrame("Protocol message is empty.");
        }
        catch (JsonException ex)
        {
            throw InvalidFrame("Protocol message is not valid strict JSON.", ex);
        }
    }

    private static void ValidateRequest(FirewallCommandRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ValidateEnvelope(request.ProtocolVersion, request.RequestId);
        if (!Enum.IsDefined(request.Command))
        {
            throw InvalidFrame("Protocol command is invalid.");
        }
        if (request.ProtocolVersion != CurrentVersion && request.Command >= FirewallCommand.ListPrompts)
        {
            throw InvalidFrame("Protocol command needs a newer version.");
        }
        if (request.Command != FirewallCommand.AnswerPrompt
            && (request.Ticket is not null || request.Answer is not null))
        {
            throw InvalidFrame("Protocol command contains an unexpected payload.");
        }

        switch (request.Command)
        {
            case FirewallCommand.GetStatus:
            case FirewallCommand.EmergencyDisable:
            case FirewallCommand.EnableEnforcement:
            case FirewallCommand.ListPrompts:
            case FirewallCommand.EnableAsk:
            case FirewallCommand.DisableAsk:
                if (HasPayload(request) || HasPaging(request))
                {
                    throw InvalidFrame("Protocol command contains an unexpected payload.");
                }
                break;
            case FirewallCommand.ListPolicies:
            case FirewallCommand.ListPending:
                if (HasPayload(request)
                    || request.Offset is not >= 0
                    || request.Limit is not > 0 or > MaxPoliciesPerMessage
                    || (request.ProtocolVersion >= SnapshotPagingVersion
                        && ((request.Offset == 0 && request.SnapshotVersion is not null)
                            || (request.Offset > 0 && !IsSnapshotVersion(request.SnapshotVersion))))
                    || (request.ProtocolVersion < SnapshotPagingVersion && request.SnapshotVersion is not null))
                {
                    throw InvalidFrame(
                        $"A list command requires an offset and a limit up to {MaxPoliciesPerMessage}.");
                }
                break;
            case FirewallCommand.UpsertPolicy:
                if (request.Policy is null || request.ExecutablePath is not null || HasPaging(request))
                {
                    throw InvalidFrame("UpsertPolicy requires exactly one policy payload.");
                }
                ValidatePolicy(request.Policy);
                break;
            case FirewallCommand.RemovePolicy:
                if (request.Policy is not null
                    || string.IsNullOrWhiteSpace(request.ExecutablePath)
                    || HasPaging(request))
                {
                    throw InvalidFrame("RemovePolicy requires exactly one executable path.");
                }
                ValidatePath(request.ExecutablePath);
                break;
            case FirewallCommand.AnswerPrompt:
                if (request.Ticket is not { } ticket || ticket == Guid.Empty
                    || request.Answer is not { } answer || !Enum.IsDefined(answer)
                    || HasPayload(request) || HasPaging(request))
                {
                    throw InvalidFrame("AnswerPrompt requires exactly one ticket and one answer.");
                }
                break;
        }
    }

    private static void ValidateResponse(FirewallCommandResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        ValidateEnvelope(response.ProtocolVersion, response.RequestId);
        if (!Enum.IsDefined(response.Error)
            || (response.Error == FirewallProtocolError.SnapshotChanged
                && response.ProtocolVersion < SnapshotPagingVersion)
            || (response.Success && response.Error != FirewallProtocolError.None)
            || (!response.Success && response.Error == FirewallProtocolError.None)
            || (!response.Success
                && (response.Status is not null
                    || response.Policies is not null
                    || response.NextOffset is not null
                    || response.Pending is not null
                    || response.SnapshotVersion is not null
                    || response.SnapshotCount is not null
                    || response.Prompts is not null
                    || response.Temporary is not null)))
        {
            throw InvalidFrame("Protocol response status is inconsistent.");
        }
        if (response.Status is { } status
            && (!Enum.IsDefined(status.Mode)
                || !Enum.IsDefined(status.EffectiveState)
                || (status.Mode == OutboundFirewallMode.AuditOnly && status.EnforcementEnabled)
                || (status.EnforcementEnabled && (!status.EngineSupported
                    || status.EffectiveState != FirewallEnforcementState.Active))
                || (status.EffectiveState == FirewallEnforcementState.Active
                    && (status.Mode != OutboundFirewallMode.Enforcement
                        || !status.EnforcementEnabled))
                || status.UnrecordedApps < 0
                || !AskIsConsistent(status)))
        {
            throw InvalidFrame("Protocol service status is inconsistent.");
        }
        ValidatePrompts(response);
        if (response.Policies is { Length: > MaxPoliciesPerMessage }
            || response.Pending is { Length: > MaxPoliciesPerMessage })
        {
            throw InvalidFrame("Protocol response contains too many entries.");
        }
        // A page can carry policies or pending apps, never both: one offset cannot page two lists.
        if (response.Policies is not null && response.Pending is not null)
        {
            throw InvalidFrame("Protocol response mixes two paged lists.");
        }
        if (response.NextOffset is < 0
            || (response.NextOffset is not null && response.Policies is null && response.Pending is null))
        {
            throw InvalidFrame("Protocol response pagination is inconsistent.");
        }
        var hasList = response.Policies is not null || response.Pending is not null;
        if (response.ProtocolVersion >= SnapshotPagingVersion)
        {
            if (hasList
                && (!IsSnapshotVersion(response.SnapshotVersion)
                    || response.SnapshotCount is not >= 0
                    || response.SnapshotCount < (response.Policies?.Length ?? response.Pending?.Length ?? 0)
                    || response.NextOffset > response.SnapshotCount)
                || (!hasList && (response.SnapshotVersion is not null || response.SnapshotCount is not null)))
            {
                throw InvalidFrame("Protocol snapshot pagination is inconsistent.");
            }
        }
        else if (response.SnapshotVersion is not null
                 || response.SnapshotCount is not null
                 || response.NextOffset is not null)
        {
            throw InvalidFrame("Legacy protocol response contains unsupported pagination metadata.");
        }
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var totalPathBytes = 0;
        foreach (var policy in response.Policies ?? [])
        {
            var path = policy is null ? null : ValidatePolicy(policy);
            if (path is null || !paths.Add(path))
            {
                throw InvalidFrame("Protocol response contains an invalid or duplicate policy.");
            }
            totalPathBytes += Encoding.UTF8.GetByteCount(path);
            if (totalPathBytes > MaxPathUtf8BytesPerMessage)
            {
                throw InvalidFrame("Protocol response policy paths exceed the message budget.");
            }
        }

        var pendingPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pendingPathBytes = 0;
        foreach (var app in response.Pending ?? [])
        {
            var path = app is null ? null : ValidatePendingApp(app);
            if (path is null || !pendingPaths.Add(path))
            {
                throw InvalidFrame("Protocol response contains an invalid or duplicate pending app.");
            }
            pendingPathBytes += Encoding.UTF8.GetByteCount(path);
            if (pendingPathBytes > MaxPathUtf8BytesPerMessage)
            {
                throw InvalidFrame("Protocol response pending paths exceed the message budget.");
            }
        }
    }

    /// <summary>
    /// A service may not say that it is asking while nothing is filtered, nor pause without a reason.
    /// </summary>
    private static bool AskIsConsistent(FirewallServiceStatus status) =>
        Enum.IsDefined(status.Ask)
        && Enum.IsDefined(status.AskPause)
        && (status.Ask == FirewallAskState.Paused) == (status.AskPause != FirewallAskPause.None)
        && (status.Ask == FirewallAskState.Off || status.Mode == OutboundFirewallMode.Enforcement)
        && (status.Ask != FirewallAskState.Asking || status.EnforcementEnabled)
        && status.UnshownBlocks >= 0;

    private static void ValidatePrompts(FirewallCommandResponse response)
    {
        var hasPrompts = response.Prompts is not null || response.Temporary is not null;
        if (hasPrompts
            && (response.ProtocolVersion != CurrentVersion
                || response.Policies is not null
                || response.Pending is not null
                || response.Prompts is { Length: > AskMonitor.MaxPrompts }
                || response.Temporary is { Length: > MaxPoliciesPerMessage }))
        {
            throw InvalidFrame("Protocol prompts are inconsistent.");
        }
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var tickets = new HashSet<Guid>();
        var bytes = 0;
        foreach (var prompt in response.Prompts ?? [])
        {
            if (prompt is null || prompt.Ticket == Guid.Empty || prompt.Attempts <= 0
                || string.IsNullOrWhiteSpace(prompt.Remote)
                || !tickets.Add(prompt.Ticket) || !paths.Add(ValidatePath(prompt.ExecutablePath)))
            {
                throw InvalidFrame("Protocol response contains an invalid or duplicate prompt.");
            }
            bytes += Encoding.UTF8.GetByteCount(prompt.ExecutablePath);
        }
        var temporary = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var decision in response.Temporary ?? [])
        {
            if (decision is null || !temporary.Add(ValidatePolicy(decision)))
            {
                throw InvalidFrame("Protocol response contains an invalid or duplicate temporary answer.");
            }
            bytes += Encoding.UTF8.GetByteCount(decision.ExecutablePath);
        }
        if (bytes > MaxPathUtf8BytesPerMessage)
        {
            throw InvalidFrame("Protocol prompt paths exceed the message budget.");
        }
    }

    /// <summary>
    /// A pending app is evidence an operator acts on, so it is held to the same identity rule as a
    /// policy: the path must canonicalize, because that is what any decision will be keyed on.
    /// </summary>
    private static string ValidatePendingApp(PendingOutboundApp app)
    {
        if (string.IsNullOrWhiteSpace(app.LastRemote)
            || app.Observations <= 0
            || app.LastSeenUtc < app.FirstSeenUtc)
        {
            throw InvalidFrame("Protocol pending app is inconsistent.");
        }
        return ValidatePath(app.ExecutablePath);
    }

    private static void ValidateEnvelope(int version, Guid requestId)
    {
        if (version is < LegacyVersion or > CurrentVersion)
        {
            throw new FirewallProtocolException(
                FirewallProtocolError.UnsupportedVersion,
                $"Unsupported firewall protocol version {version}.");
        }
        if (requestId == Guid.Empty)
        {
            throw InvalidFrame("Protocol request id cannot be empty.");
        }
    }

    private static bool HasPayload(FirewallCommandRequest request) =>
        request.Policy is not null || request.ExecutablePath is not null;

    private static bool HasPaging(FirewallCommandRequest request) =>
        request.Offset is not null || request.Limit is not null || request.SnapshotVersion is not null;

    public static bool IsSnapshotVersion(string? value) =>
        value is { Length: 64 } && value.All(character =>
            character is >= '0' and <= '9' or >= 'A' and <= 'F');

    private static string ValidatePolicy(AppFirewallPolicy policy)
    {
        if (!Enum.IsDefined(policy.Action))
        {
            throw InvalidFrame("Protocol policy action is invalid.");
        }
        return ValidatePath(policy.ExecutablePath);
    }

    private static string ValidatePath(string path)
    {
        try
        {
            var canonical = OutboundPolicyEvaluator.CanonicalPath(path);
            if (canonical.Length > short.MaxValue)
            {
                throw InvalidFrame("Protocol executable path is too long.");
            }
            return canonical;
        }
        catch (FirewallProtocolException)
        {
            throw;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw InvalidFrame("Protocol executable path is invalid.", ex);
        }
    }

    private static FirewallProtocolException InvalidFrame(string message) =>
        new(FirewallProtocolError.InvalidRequest, message);

    private static FirewallProtocolException InvalidFrame(string message, Exception innerException) =>
        new(FirewallProtocolError.InvalidRequest, message, innerException);

    // Deliberately private wire DTOs: protocol v1 did not define effectiveState, and keeping it
    // absent is required for already-deployed strict v1 dashboards.
    private sealed record LegacyStatus(
        OutboundFirewallMode Mode,
        bool EngineSupported,
        bool EnforcementEnabled,
        int UnrecordedApps = 0);

    private sealed record LegacyResponse(
        int ProtocolVersion,
        Guid RequestId,
        bool Success,
        FirewallProtocolError Error = FirewallProtocolError.None,
        LegacyStatus? Status = null,
        AppFirewallPolicy[]? Policies = null,
        int? NextOffset = null,
        PendingOutboundApp[]? Pending = null)
    {
        public static LegacyResponse From(FirewallCommandResponse response)
        {
            var status = response.Status;
            var active = status?.EffectiveState == FirewallEnforcementState.Active;
            return new(response.ProtocolVersion, response.RequestId, response.Success, response.Error,
                status is not null
                    ? new LegacyStatus(
                        active ? OutboundFirewallMode.Enforcement : OutboundFirewallMode.AuditOnly,
                        status.EngineSupported,
                        EnforcementEnabled: active,
                        status.UnrecordedApps)
                    : null,
                response.Policies, response.NextOffset, response.Pending);
        }

        public static FirewallCommandResponse ToCurrent(LegacyResponse response) =>
            new(response.ProtocolVersion, response.RequestId, response.Success, response.Error,
                response.Status is { } status
                    // A v1 service only reported desired enforcement. Its reply is deliberately
                    // projected as degraded: a v2 presentation must not claim live filters
                    // without v2 runtime proof.
                    ? new FirewallServiceStatus(
                        status.Mode,
                        status.EngineSupported,
                        EnforcementEnabled: false,
                        UnrecordedApps: status.UnrecordedApps,
                        EffectiveState: status.Mode == OutboundFirewallMode.Enforcement
                            ? FirewallEnforcementState.Degraded
                            : FirewallEnforcementState.AuditOnly)
                    : null,
                response.Policies, response.NextOffset, response.Pending);
    }

    // What versions 2 and 3 know of a status. Ask is absent: an older dashboard refuses members it
    // does not know, and would otherwise lose the whole status.
    private sealed record RuntimeProofStatus(
        OutboundFirewallMode Mode,
        bool EngineSupported,
        bool EnforcementEnabled,
        int UnrecordedApps = 0,
        FirewallEnforcementState EffectiveState = FirewallEnforcementState.AuditOnly)
    {
        public static RuntimeProofStatus? From(FirewallServiceStatus? status) => status is null
            ? null
            : new(status.Mode, status.EngineSupported, status.EnforcementEnabled,
                status.UnrecordedApps, status.EffectiveState);

        public static FirewallServiceStatus? ToCurrent(RuntimeProofStatus? status) => status is null
            ? null
            : new(status.Mode, status.EngineSupported, status.EnforcementEnabled,
                status.UnrecordedApps, status.EffectiveState);
    }

    private sealed record SnapshotResponse(
        int ProtocolVersion,
        Guid RequestId,
        bool Success,
        FirewallProtocolError Error = FirewallProtocolError.None,
        RuntimeProofStatus? Status = null,
        AppFirewallPolicy[]? Policies = null,
        int? NextOffset = null,
        PendingOutboundApp[]? Pending = null,
        string? SnapshotVersion = null,
        int? SnapshotCount = null)
    {
        public static SnapshotResponse From(FirewallCommandResponse response) =>
            new(response.ProtocolVersion, response.RequestId, response.Success, response.Error,
                RuntimeProofStatus.From(response.Status), response.Policies, response.NextOffset,
                response.Pending, response.SnapshotVersion, response.SnapshotCount);

        public static FirewallCommandResponse ToCurrent(SnapshotResponse response) =>
            new(response.ProtocolVersion, response.RequestId, response.Success, response.Error,
                RuntimeProofStatus.ToCurrent(response.Status), response.Policies, response.NextOffset,
                response.Pending, response.SnapshotVersion, response.SnapshotCount);
    }

    // Protocol v2 carries effective runtime proof but predates snapshot-bound pagination. A
    // dedicated DTO keeps v3 members absent for strict independently upgraded v2 peers.
    private sealed record RuntimeProofResponse(
        int ProtocolVersion,
        Guid RequestId,
        bool Success,
        FirewallProtocolError Error = FirewallProtocolError.None,
        RuntimeProofStatus? Status = null,
        AppFirewallPolicy[]? Policies = null,
        int? NextOffset = null,
        PendingOutboundApp[]? Pending = null)
    {
        public static RuntimeProofResponse From(FirewallCommandResponse response) =>
            new(response.ProtocolVersion, response.RequestId, response.Success, response.Error,
                RuntimeProofStatus.From(response.Status), response.Policies, response.NextOffset,
                response.Pending);

        public static FirewallCommandResponse ToCurrent(RuntimeProofResponse response) =>
            new(response.ProtocolVersion, response.RequestId, response.Success, response.Error,
                RuntimeProofStatus.ToCurrent(response.Status), response.Policies, response.NextOffset,
                response.Pending);
    }
}
