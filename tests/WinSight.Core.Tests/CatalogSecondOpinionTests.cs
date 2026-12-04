using WinSight.Core;
using Xunit;

namespace WinSight.Core.Tests;

/// <summary>
/// A file whose embedded signature does not chain to a trusted root, while Windows vouches for the
/// same bytes through a signed system catalog.
/// </summary>
/// <remarks>
/// Found on a real Windows 11 desktop: <c>Microsoft.Web.WebView2.Core.dll</c> under
/// <c>C:\Windows\SystemApps</c> carries an embedded "Microsoft Azure Code Sign" signature whose chain
/// does not build offline, and is also a member of a catalog signed by Microsoft Windows. The
/// verifier stopped at the embedded signature and reported the file as signed but untrusted, which
/// the modules scan then flagged. The catalog is an independent signature over the file's hash, so
/// it may settle a chain that cannot be built. It must never settle a file whose content no longer
/// matches its signature, or a certificate that was revoked or explicitly distrusted.
/// </remarks>
public sealed class CatalogSecondOpinionTests
{
    [Theory]
    [InlineData(0x800B0109u)] // CERT_E_UNTRUSTEDROOT
    [InlineData(0x800B010Au)] // CERT_E_CHAINING
    [InlineData(0x800B0004u)] // TRUST_E_SUBJECT_NOT_TRUSTED
    [InlineData(0x800B0101u)] // CERT_E_EXPIRED
    public void AChainThatCannotBeBuiltMayBeSettledByTheCatalog(uint result) =>
        Assert.True(NativeSignatureVerifier.CatalogMaySettle(result));

    [Theory]
    [InlineData(0x80096010u)] // TRUST_E_BAD_DIGEST: the content was changed after signing
    [InlineData(0x800B0111u)] // TRUST_E_EXPLICIT_DISTRUST
    [InlineData(0x800B010Cu)] // CERT_E_REVOKED
    [InlineData(0x80096004u)] // TRUST_E_CERT_SIGNATURE
    [InlineData(0x00000000u)] // already trusted
    [InlineData(0x800B0100u)] // no embedded signature: the catalog is consulted anyway
    public void EvidenceAgainstTheFileIsNeverSettledByTheCatalog(uint result) =>
        Assert.False(NativeSignatureVerifier.CatalogMaySettle(result));

    [Fact]
    public void ATrustedCatalogReplacesAnUntrustedEmbeddedChain()
    {
        var embedded = new SignatureVerdict(SignatureState.SignedUntrusted, "CN=Microsoft Azure Code Sign");
        var catalog = new SignatureVerdict(SignatureState.SignedTrusted, "CN=Microsoft Windows");

        Assert.Equal(catalog, NativeSignatureVerifier.SecondOpinion(embedded, catalog));
    }

    [Theory]
    [InlineData(SignatureState.Unsigned)]
    [InlineData(SignatureState.Unknown)]
    [InlineData(SignatureState.SignedUntrusted)]
    [InlineData(SignatureState.Missing)]
    public void AnythingLessThanATrustedCatalogKeepsTheEmbeddedVerdict(SignatureState catalogState)
    {
        var embedded = new SignatureVerdict(SignatureState.SignedUntrusted, "CN=Someone");
        var catalog = new SignatureVerdict(catalogState, null);

        Assert.Equal(embedded, NativeSignatureVerifier.SecondOpinion(embedded, catalog));
    }
}
