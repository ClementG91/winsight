using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

using WinSight.Core;

namespace WinSight.Firewall;

/// <summary>The service operating mode persisted with outbound policies.</summary>
public enum OutboundFirewallMode
{
    AuditOnly,
    Enforcement,
}

/// <summary>
/// A validated snapshot of outbound policies. Persisting enforcement is guarded by
/// an explicit store option; a stored value never enables WFP by itself.
/// </summary>
/// <param name="AskUnknown">
/// Block applications without a rule until someone answers. Only meaningful with enforcement.
/// </param>
public sealed record OutboundFirewallConfiguration(
    OutboundFirewallMode Mode,
    IReadOnlyList<AppFirewallPolicy> Policies,
    bool AskUnknown = false)
{
    public static OutboundFirewallConfiguration Empty { get; } =
        new(OutboundFirewallMode.AuditOnly, []);
}

/// <summary>The result of loading policies without ever carrying enforcement through an error.</summary>
public sealed record FirewallPolicyLoadResult(
    OutboundFirewallConfiguration Configuration,
    bool RecoveredToAuditOnly,
    string? Diagnostic = null,
    bool StorageTrusted = true);

public sealed class FirewallStorageTrustException : IOException
{
    public FirewallStorageTrustException(string code)
        : base("Privileged firewall storage is not trusted.") => Code = code;

    public string Code { get; }
}

public sealed record FirewallStorageTrustLease(bool Trusted, string Code, object? Evidence = null);

public interface IFirewallStorageTrustGuard
{
    FirewallStorageTrustLease Inspect();
    FirewallStorageTrustLease Revalidate(FirewallStorageTrustLease lease);
}

/// <summary>
/// Durable JSON policy storage for the privileged firewall service. Writes use a
/// flushed temporary file in the destination directory followed by an atomic
/// same-volume replacement. The service must place this file in a service-owned,
/// ACL-protected directory; the dashboard must access it only through authenticated
/// IPC.
/// </summary>
[SuppressMessage(
    "Design",
    "CA1001:Types that own disposable fields should be disposable",
    Justification = "The process-lifetime async gate does not allocate a wait handle and must remain usable by in-flight operations.")]
public sealed class FirewallPolicyStore
{
    public const int CurrentSchemaVersion = 1;

    /// <summary>
    /// Written only while Ask is on. A version that does not know Ask refuses this schema instead of
    /// enforcing half of what it says, and reads the file again once Ask is turned off.
    /// </summary>
    public const int AskSchemaVersion = 2;
    public const int MaxPolicyCount = 4096;
    public const int MaxFileBytes = 1024 * 1024;
    public const int MaxTotalPathUtf8Bytes = 256 * 1024;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = 16,
        Converters =
        {
            new JsonStringEnumConverter<OutboundFirewallMode>(),
            new JsonStringEnumConverter<OutboundAction>(),
        },
    };

    private readonly string _path;
    private readonly bool _allowEnforcement;
    private readonly Func<(bool Trusted, string Code)>? _storageTrust;
    private readonly IFirewallStorageTrustGuard? _storageTrustGuard;
    private readonly SemaphoreSlim _access = new(1, 1);

    public FirewallPolicyStore(
        string path,
        bool allowEnforcement = false,
        Func<(bool Trusted, string Code)>? storageTrust = null,
        IFirewallStorageTrustGuard? storageTrustGuard = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("Firewall policy storage path must be absolute.", nameof(path));
        }

        _path = Path.GetFullPath(path);
        _allowEnforcement = allowEnforcement;
        _storageTrust = storageTrust;
        _storageTrustGuard = storageTrustGuard;
    }

    public async Task<OutboundFirewallConfiguration> LoadAsync(
        CancellationToken cancellationToken = default)
    {
        await _access.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            const int maximumIdentityChangeRetries = 2;
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    return await LoadCoreAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OpenedStorageIdentityChangedException) when (
                    attempt < maximumIdentityChangeRetries)
                {
                    // The path was atomically replaced after this attempt opened its
                    // trusted old handle. LoadCore has unwound and disposed that handle;
                    // retry from a fresh trust inspection and a newly opened handle.
                }
                catch (OpenedStorageIdentityChangedException ex)
                {
                    throw ex.StorageTrustException;
                }
            }
        }
        finally
        {
            _access.Release();
        }
    }

    private async Task<OutboundFirewallConfiguration> LoadCoreAsync(
        CancellationToken cancellationToken)
    {
        var trustLease = DemandTrustedStorage();
        using var lease = AutomaticFileAccess.TryAcquireReplaceableRead(_path);
        if (lease is null)
        {
            if (!AutomaticFileAccess.IsLocal(_path))
            {
                throw new IOException("The firewall policy path is not a stable ordinary local file.");
            }
            RevalidateTrustedStorage(trustLease);
            return OutboundFirewallConfiguration.Empty;
        }
        if (lease.IsDirectory)
        {
            throw new InvalidDataException("The firewall policy path names a directory.");
        }
        await using var stream = lease.OpenRead(FileOptions.SequentialScan);
        RevalidateOpenedStorage(trustLease);
        if (lease.Length is <= 0 or > MaxFileBytes)
        {
            throw new InvalidDataException(
                $"Firewall policy file size must be between 1 and {MaxFileBytes} bytes.");
        }

        try
        {
            var document = await JsonSerializer.DeserializeAsync<PolicyDocument>(
                stream,
                SerializerOptions,
                cancellationToken).ConfigureAwait(false);
            var configuration = Validate(
                document ?? throw new InvalidDataException("Firewall policy file is empty."));
            if (!lease.IsCurrent())
            {
                throw new OpenedStorageIdentityChangedException(
                    new FirewallStorageTrustException("IdentityChanged"));
            }
            return configuration;
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Firewall policy file is not valid strict JSON.", ex);
        }
    }

    /// <summary>
    /// Loads a snapshot and converts malformed, inaccessible or unsafe storage into
    /// an empty audit-only configuration. Cancellation still propagates.
    /// </summary>
    public async Task<FirewallPolicyLoadResult> LoadOrAuditAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            return new FirewallPolicyLoadResult(
                await LoadAsync(cancellationToken).ConfigureAwait(false),
                RecoveredToAuditOnly: false);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            var storageTrusted = ex is not FirewallStorageTrustException;
            return new FirewallPolicyLoadResult(
                OutboundFirewallConfiguration.Empty,
                RecoveredToAuditOnly: true,
                storageTrusted ? "PolicyContentInvalid" : ((FirewallStorageTrustException)ex).Code,
                storageTrusted);
        }
    }

    public async Task SaveAsync(
        OutboundFirewallConfiguration configuration,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        await _access.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await SaveCoreAsync(configuration, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _access.Release();
        }
    }

    private Task SaveCoreAsync(
        OutboundFirewallConfiguration configuration,
        CancellationToken cancellationToken)
    {
        var trustLease = DemandTrustedStorage();
        if (configuration.Policies is null)
        {
            throw new ArgumentException("Policies cannot be null.", nameof(configuration));
        }
        var document = ToDocument(Validate(ToDocument(configuration)));
        var payload = JsonSerializer.SerializeToUtf8Bytes(document, SerializerOptions);
        if (payload.Length > MaxFileBytes)
        {
            throw new InvalidDataException(
                $"Serialized firewall policy file exceeds {MaxFileBytes} bytes.");
        }

        var directory = Path.GetDirectoryName(_path)
            ?? throw new InvalidOperationException("Firewall policy path has no parent directory.");
        if (!AutomaticFileAccess.TryEnsureDirectory(directory))
        {
            throw new IOException("The firewall policy directory could not be acquired safely.");
        }
        cancellationToken.ThrowIfCancellationRequested();
        RevalidateTrustedStorage(trustLease);
        if (!AutomaticFileAccess.TryWriteAtomic(
                _path,
                payload,
                createParentDirectories: false))
        {
            throw new IOException("The firewall policy could not be replaced safely.");
        }
        _ = DemandTrustedStorage();
        return Task.CompletedTask;
    }

    private static PolicyDocument ToDocument(OutboundFirewallConfiguration configuration) => new(
        configuration.AskUnknown ? AskSchemaVersion : CurrentSchemaVersion,
        configuration.Mode,
        configuration.Policies.ToArray(),
        configuration.AskUnknown ? true : null);

    private FirewallStorageTrustLease DemandTrustedStorage()
    {
        if (_storageTrustGuard is not null)
        {
            var lease = _storageTrustGuard.Inspect();
            Demand(lease);
            return lease;
        }
        if (_storageTrust is null)
        {
            return new(true, "StorageTrustNotConfigured");
        }
        var decision = _storageTrust();
        if (!decision.Trusted)
        {
            throw new FirewallStorageTrustException(NormalizeCode(decision.Code));
        }
        return new(true, NormalizeCode(decision.Code));
    }

    private void RevalidateTrustedStorage(FirewallStorageTrustLease lease)
    {
        if (_storageTrustGuard is not null)
        {
            Demand(_storageTrustGuard.Revalidate(lease));
        }
    }

    private void RevalidateOpenedStorage(FirewallStorageTrustLease lease)
    {
        try
        {
            RevalidateTrustedStorage(lease);
        }
        catch (FirewallStorageTrustException ex) when (IsRetryableIdentityChange(ex.Code))
        {
            throw new OpenedStorageIdentityChangedException(ex);
        }
    }

    private static void Demand(FirewallStorageTrustLease lease)
    {
        if (!lease.Trusted) throw new FirewallStorageTrustException(NormalizeCode(lease.Code));
    }

    private static string NormalizeCode(string? code) =>
        string.IsNullOrWhiteSpace(code) ? "StorageInspectionFailed" : code;

    private static bool IsRetryableIdentityChange(string code) =>
        string.Equals(code, "IdentityChanged", StringComparison.Ordinal)
        || string.Equals(code, "StorageIdentityChanged", StringComparison.Ordinal);

    private OutboundFirewallConfiguration Validate(PolicyDocument document)
    {
        if (document.SchemaVersion is not CurrentSchemaVersion and not AskSchemaVersion)
        {
            throw new InvalidDataException(
                $"Unsupported firewall policy schema {document.SchemaVersion}.");
        }
        if (document.AskUnknown != (document.SchemaVersion == AskSchemaVersion ? true : null)
            || (document.AskUnknown == true && document.Mode != OutboundFirewallMode.Enforcement))
        {
            throw new InvalidDataException("Firewall policy Ask setting is inconsistent.");
        }
        if (!Enum.IsDefined(document.Mode))
        {
            throw new InvalidDataException("Firewall policy mode is invalid.");
        }
        if (document.Mode == OutboundFirewallMode.Enforcement && !_allowEnforcement)
        {
            throw new InvalidDataException(
                "Enforcement policy loading requires an explicitly enabled service gate.");
        }
        if (document.Policies is null || document.Policies.Length > MaxPolicyCount)
        {
            throw new InvalidDataException(
                $"Firewall policy count must not exceed {MaxPolicyCount}.");
        }

        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var policies = new List<AppFirewallPolicy>(document.Policies.Length);
        var totalPathBytes = 0;
        foreach (var policy in document.Policies)
        {
            if (policy is null || !Enum.IsDefined(policy.Action))
            {
                throw new InvalidDataException("Firewall policy entry is invalid.");
            }

            string path;
            try
            {
                path = OutboundPolicyEvaluator.CanonicalPath(policy.ExecutablePath);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                throw new InvalidDataException("Firewall policy executable path is invalid.", ex);
            }
            if (path.Length > short.MaxValue
                || path.Any(char.IsControl)
                || !paths.Add(path))
            {
                throw new InvalidDataException(
                    path.Length > short.MaxValue
                        ? "Firewall policy executable path is too long."
                        : path.Any(char.IsControl)
                            ? "Firewall policy executable path contains control characters."
                        : $"Duplicate firewall policy for '{path}'.");
            }
            totalPathBytes += Encoding.UTF8.GetByteCount(path);
            if (totalPathBytes > MaxTotalPathUtf8Bytes)
            {
                throw new InvalidDataException(
                    $"Firewall policy paths exceed the {MaxTotalPathUtf8Bytes}-byte budget.");
            }
            policies.Add(policy with { ExecutablePath = path });
        }

        return new OutboundFirewallConfiguration(
            document.Mode, policies.AsReadOnly(), document.AskUnknown == true);
    }

    private sealed record PolicyDocument(
        int SchemaVersion,
        OutboundFirewallMode Mode,
        AppFirewallPolicy[] Policies,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? AskUnknown = null);

    private sealed class OpenedStorageIdentityChangedException : Exception
    {
        internal OpenedStorageIdentityChangedException(
            FirewallStorageTrustException storageTrustException)
            : base("Firewall policy storage identity changed after opening.", storageTrustException) =>
            StorageTrustException = storageTrustException;

        internal FirewallStorageTrustException StorageTrustException { get; }
    }
}
