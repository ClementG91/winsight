using WinSight.Core;
using WinSight.NetUsage;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>What makes an application the same one next time, so an update is not a new application.</summary>
public sealed class NetworkAppIdentifierTests
{
    private static readonly SignatureVerdict Contoso = new(SignatureState.SignedTrusted, "CN=Contoso");

    private static NetworkApp Identify(
        string path, SignatureVerdict verdict, string? compiledName = "app.exe") =>
        Assert.Single(new NetworkAppIdentifier(new Verifier(_ => verdict), _ => compiledName).Identify(
            [new AppUsage("id", UsageAppKind.Executable, path, default)], CancellationToken.None));

    [Fact]
    public void ASignedUpdateInAnotherFolderIsTheSameApplication()
    {
        var before = Identify(@"C:\app\1.0\app.exe", Contoso);
        var after = Identify(@"C:\app\1.1\app.exe", Contoso);

        Assert.Equal(before.Key, after.Key);
        Assert.NotEqual(before.PathKey, after.PathKey);
        Assert.Equal((NetworkAppTrust.Signed, "CN=Contoso", @"C:\app\1.1\app.exe"), (after.Trust, after.Signer, after.App));
    }

    [Fact]
    public void TwoProgramsOfOneSignerAreTwoApplications()
    {
        // curl, mshta and PowerShell are all "Windows".
        var curl = Identify(@"C:\Windows\System32\curl.exe", Contoso, "curl.exe");

        Assert.NotEqual(curl.Key, Identify(@"C:\Windows\System32\mshta.exe", Contoso, "mshta.exe").Key);
        Assert.NotEqual(curl.Key, Identify(@"C:\Windows\System32\curl.exe", Contoso, "mshta.exe").Key);
        Assert.NotEqual(curl.Key, Identify(@"C:\Users\a\update.exe", Contoso, "curl.exe").Key);
        Assert.NotEqual(
            curl.Key,
            Identify(@"C:\Windows\System32\curl.exe", new(SignatureState.SignedTrusted, "CN=Fabrikam"), "curl.exe").Key);
    }

    [Theory]
    [InlineData(SignatureState.Unsigned, SignatureTrustAnchor.Unspecified, NetworkAppTrust.Unsigned)]
    [InlineData(SignatureState.SignedUntrusted, SignatureTrustAnchor.Unspecified, NetworkAppTrust.Unsigned)]
    [InlineData(SignatureState.SignedTrusted, SignatureTrustAnchor.UserInstalledRoot, NetworkAppTrust.Unsigned)]
    [InlineData(SignatureState.Missing, SignatureTrustAnchor.Unspecified, NetworkAppTrust.Unverified)]
    [InlineData(SignatureState.Unknown, SignatureTrustAnchor.Unspecified, NetworkAppTrust.Unverified)]
    public void WithoutATrustedSignatureOnlyThePlaceCounts(
        SignatureState state, SignatureTrustAnchor anchor, NetworkAppTrust expected)
    {
        var verdict = new SignatureVerdict(state, null, anchor);

        Assert.Equal(expected, Identify(@"C:\a\app.exe", verdict).Trust);
        Assert.NotEqual(Identify(@"C:\a\app.exe", verdict).Key, Identify(@"C:\b\app.exe", verdict).Key);
    }

    [Fact]
    public void AStoreAppIsItsPackage_AndAnyOtherNameCannotBeChecked()
    {
        var apps = new NetworkAppIdentifier(new Verifier(_ => Contoso), _ => null).Identify(
            [
                new AppUsage("Claude_pzs8sxrjxfjjc", UsageAppKind.Named, null, default),
                new AppUsage("something else", UsageAppKind.Named, null, default),
                new AppUsage(@"\device\mup\server\x.exe", UsageAppKind.Executable, null, default),
            ],
            CancellationToken.None);

        Assert.Equal(
            [NetworkAppTrust.Package, NetworkAppTrust.Unverified, NetworkAppTrust.Unverified],
            apps.Select(app => app.Trust));
        Assert.Equal(@"\device\mup\server\x.exe", apps[2].App);
    }

    [Fact]
    public void ARealSignedFileOfWindowsIsRead()
    {
        var path = Path.Combine(Environment.SystemDirectory, "curl.exe");

        var app = Assert.Single(NetworkAppIdentifier.CreateDefault().Identify(
            [new AppUsage("id", UsageAppKind.Executable, path, default)], CancellationToken.None));

        Assert.Equal(NetworkAppTrust.Signed, app.Trust);
        Assert.EndsWith("|curl.exe|curl.exe", app.Key, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class Verifier(Func<string, SignatureVerdict> verdict) : ISignatureVerifier
    {
        public SignatureVerdict Verify(string path, CancellationToken cancellationToken = default) => verdict(path);

        public IReadOnlyDictionary<string, SignatureVerdict> VerifyMany(
            IReadOnlyCollection<string> paths, CancellationToken cancellationToken = default) =>
            paths.ToDictionary(path => path, verdict, StringComparer.OrdinalIgnoreCase);
    }
}
