using WinSight.Core;
using WinSight.NetUsage;

namespace WinSight.Application;

/// <summary>What is known about the program behind some network traffic.</summary>
public enum NetworkAppTrust
{
    /// <summary>Signed by somebody this computer trusts.</summary>
    Signed,

    /// <summary>A Store or MSIX package.</summary>
    Package,

    /// <summary>Not signed, or by nobody but a root this user could have installed.</summary>
    Unsigned,

    /// <summary>Its file is gone, or could not be checked.</summary>
    Unverified,
}

/// <summary>An application that used the network, and what makes it the same one next time.</summary>
/// <param name="Key">The identity. See <see cref="NetworkAppIdentifier"/>.</param>
/// <param name="PathKey">The identity by place alone, for when the file can no longer be checked.</param>
/// <param name="App">The path or package family, as it is shown.</param>
/// <param name="Trust">What the signature said.</param>
/// <param name="Signer">Who signed it, when somebody did.</param>
public sealed record NetworkApp(string Key, string PathKey, string App, NetworkAppTrust Trust, string? Signer);

/// <summary>
/// Says which application a line of the usage history is, so that an update is not a new application.
/// </summary>
/// <remarks>
/// <b>Signed:</b> the signer, the name compiled into the file and the name of the file. Updates keep all
/// three while the folder changes with each version. The product alone would not do: <c>curl</c>,
/// <c>mshta</c> and PowerShell are all "Windows", and one of them being known must not cover the others.
/// <b>Unsigned:</b> the path, since nothing else in the file can be believed.
/// <b>Package:</b> the family, which carries the publisher.
/// </remarks>
public sealed class NetworkAppIdentifier(ISignatureVerifier verifier, Func<string, string?> compiledName)
{
    private readonly ISignatureVerifier _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    private readonly Func<string, string?> _compiledName =
        compiledName ?? throw new ArgumentNullException(nameof(compiledName));

    public static NetworkAppIdentifier CreateDefault() => new(new NativeSignatureVerifier(), CompiledName);

    public IReadOnlyList<NetworkApp> Identify(IReadOnlyList<AppUsage> apps, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(apps);
        var verdicts = _verifier.VerifyMany(
            apps.Select(app => app.Path).OfType<string>().ToList(), cancellationToken);
        return apps
            .Select(app => Identify(
                app, app.Path is { } path && verdicts.TryGetValue(path, out var known) ? known : SignatureVerdict.Unknown))
            .ToList();
    }

    private NetworkApp Identify(AppUsage app, SignatureVerdict verdict)
    {
        var name = NetworkUsageReports.AppKey(app);
        var place = $"path|{name}";
        if (app.Kind == UsageAppKind.Named && PackageNameResolver.IsPackageFamily(app.Id))
        {
            return new NetworkApp($"package|{app.Id}", place, name, NetworkAppTrust.Package, null);
        }
        return verdict switch
        {
            { State: SignatureState.SignedTrusted, RestsOnUserInstalledTrust: false } => new NetworkApp(
                $"signed|{verdict.Signer}|{_compiledName(app.Path!)}|{Path.GetFileName(app.Path)}",
                place, name, NetworkAppTrust.Signed, verdict.Signer),
            { State: SignatureState.Missing or SignatureState.Unknown } =>
                new NetworkApp(place, place, name, NetworkAppTrust.Unverified, null),
            _ => new NetworkApp($"unsigned|{name}", place, name, NetworkAppTrust.Unsigned, verdict.Signer),
        };
    }

    private static string? CompiledName(string path)
    {
        try
        {
            using var file = AutomaticFileAccess.TryAcquireReplaceableRead(path);
            return file is null ? null : VersionResource.ReadOriginalFileName(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
