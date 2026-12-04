using Xunit;

namespace WinSight.Certificates.Tests;

public sealed class CertStoreAuditorTests
{
    [Theory]
    [InlineData("md5RSA", true)]
    [InlineData("sha1RSA", true)]
    [InlineData("md2RSA", true)]
    [InlineData("sha256RSA", false)]
    [InlineData("sha384ECDSA", false)]
    public void WeakSignature_IsDetectedForBrokenAlgorithms(string algorithm, bool weak) =>
        Assert.Equal(weak, TrustedCertificate.IsWeakSignature(algorithm));

    [Fact]
    public void Risks_PrivateKeyOnTrustedRoot_IsFlagged()
    {
        var cert = Root(hasPrivateKey: true, sigAlg: "sha256RSA", keyBits: 4096, isRsa: true);
        Assert.True(cert.Notable);
        Assert.Contains(cert.Risks, r => r.Contains("private key"));
    }

    [Fact]
    public void Risks_UndersizedRsaKey_IsFlagged()
    {
        var cert = Root(hasPrivateKey: false, sigAlg: "sha256RSA", keyBits: 1024, isRsa: true);
        Assert.Contains(cert.Risks, r => r.Contains("1024-bit"));
    }

    /// <summary>
    /// The 1024-bit roots Windows itself keeps in the machine store, so that code timestamped long
    /// ago still verifies. Flagging them reported the same five roots on every Windows computer.
    /// </summary>
    [Theory]
    [InlineData("97817950D81C9670CC34D809CF794431367EF474")] // GTE CyberTrust Global Root
    [InlineData("BE36A4562FB2EE05DBB3D32323ADF445084ED656")] // Thawte Timestamping CA
    [InlineData("18F7C1FCC3090203FD5BAA2F861A754976C8DD25")] // VeriSign Time Stamping Service Root
    [InlineData("742C3192E607E424EB4549542BE1BBC53E6174E2")] // VeriSign Class 3 Public Primary CA
    [InlineData("245C97DF7514E7CF2DF8BE72AE957B9E04741E85")] // Microsoft Time Stamping Service Root
    public void Risks_LegacyRootWindowsShips_IsNotFlaggedForItsKeySize(string thumbprint)
    {
        var cert = Root(hasPrivateKey: false, sigAlg: "md5RSA", keyBits: 1024, isRsa: true) with { Thumbprint = thumbprint };

        Assert.True(cert.IsWindowsLegacyRoot);
        Assert.False(cert.Notable);
    }

    [Fact]
    public void Risks_LegacyRootThumbprint_InTheUserStore_IsStillFlagged()
    {
        var cert = Root(hasPrivateKey: false, sigAlg: "md5RSA", keyBits: 1024, isRsa: true)
            with
        { Thumbprint = "245C97DF7514E7CF2DF8BE72AE957B9E04741E85", IsUserInstalled = true };

        Assert.False(cert.IsWindowsLegacyRoot);
        Assert.Contains(cert.Risks, r => r.Contains("1024-bit"));
    }

    [Fact]
    public void Risks_LegacyRootThumbprint_WithAPrivateKey_IsStillFlagged()
    {
        var cert = Root(hasPrivateKey: true, sigAlg: "md5RSA", keyBits: 1024, isRsa: true)
            with
        { Thumbprint = "245C97DF7514E7CF2DF8BE72AE957B9E04741E85" };

        Assert.True(cert.Notable);
        Assert.Contains(cert.Risks, r => r.Contains("1024-bit"));
    }

    [Fact]
    public void Risks_SmallEccKey_IsNotFlaggedAsUndersized()
    {
        // 256-bit ECC is strong, the small-key rule is RSA-only.
        var cert = Root(hasPrivateKey: false, sigAlg: "sha256ECDSA", keyBits: 256, isRsa: false);
        Assert.False(cert.Notable);
    }

    [Fact]
    public void Risks_CleanModernRoot_HasNoRisks()
    {
        var cert = Root(hasPrivateKey: false, sigAlg: "sha256RSA", keyBits: 4096, isRsa: true);
        Assert.Empty(cert.Risks);
        Assert.False(cert.Notable);
    }

    [Fact]
    public void Risks_Sha1SelfSignedRoot_IsNotFlagged()
    {
        // The common, benign case: nearly every established public root (DigiCert,
        // Baltimore, Comodo…) is SHA-1 self-signed. A root's own signature is not a
        // trust input, so this must NOT be flagged, it was a mass false positive.
        var cert = Root(hasPrivateKey: false, sigAlg: "sha1RSA", keyBits: 2048, isRsa: true, isSelfSigned: true);
        Assert.False(cert.Notable);
        Assert.Empty(cert.Risks);
    }

    [Fact]
    public void Risks_Sha1NonSelfSignedCertInRootStore_IsFlagged()
    {
        // A weak-signature cert that is NOT self-signed sitting in the root store is
        // genuinely odd (an intermediate masquerading as a root), still flagged.
        var cert = Root(hasPrivateKey: false, sigAlg: "sha1RSA", keyBits: 2048, isRsa: true, isSelfSigned: false);
        Assert.True(cert.Notable);
        Assert.Contains(cert.Risks, r => r.Contains("weak signature"));
    }

    [Fact]
    public void Snapshot_ReadsTrustedRoots_WithValidShape()
    {
        // A real Windows host always ships trusted roots (Microsoft, DigiCert, …).
        var certs = new CertStoreAuditor().Snapshot();
        Assert.NotEmpty(certs);
        Assert.All(certs, c =>
        {
            Assert.False(string.IsNullOrWhiteSpace(c.Subject));
            Assert.False(string.IsNullOrWhiteSpace(c.Thumbprint));
        });
    }

    /// <summary>
    /// Windows merges the machine roots into the current user's view of Root, so each machine root
    /// used to be reported twice. It is now reported under the machine store only.
    /// </summary>
    [Fact]
    public void Snapshot_ReportsEachMachineRootOnce()
    {
        var certs = new CertStoreAuditor().Snapshot();

        var machine = certs.Where(c => c.Store == @"LocalMachine\Root")
            .Select(c => c.Thumbprint)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.NotEmpty(machine);
        Assert.DoesNotContain(certs, c => c.Store == @"CurrentUser\Root" && machine.Contains(c.Thumbprint));
        Assert.All(
            certs.Where(c => c.Store == @"CurrentUser\Root"),
            c => Assert.True(c.IsUserInstalled, c.Subject));
    }

    [Theory]
    [InlineData("ABCDEF", true)]
    [InlineData("abcdef", true)]
    [InlineData("123456", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void AUserViewEntryIsSkippedOnlyWhenTheMachineStoreHasIt(string? thumbprint, bool merged)
    {
        var machine = new HashSet<string>(["ABCDEF"], StringComparer.OrdinalIgnoreCase);

        Assert.Equal(merged, CertStoreAuditor.IsMergedMachineRoot(thumbprint, machine));
    }

    /// <summary>An unreadable machine store leaves nothing known to be merged: report the user view whole.</summary>
    [Fact]
    public void WithoutAMachineStoreNothingIsSkipped() =>
        Assert.False(CertStoreAuditor.IsMergedMachineRoot("ABCDEF", new HashSet<string>()));

    private static TrustedCertificate Root(
        bool hasPrivateKey, string sigAlg, int keyBits, bool isRsa, bool isSelfSigned = true) =>
        new(
            Store: "LocalMachine\\Root",
            Subject: "CN=Test Root",
            Issuer: isSelfSigned ? "CN=Test Root" : "CN=Some Other CA",
            Thumbprint: "0000000000000000000000000000000000000000",
            SignatureAlgorithm: sigAlg,
            KeyBits: keyBits,
            IsRsa: isRsa,
            HasPrivateKey: hasPrivateKey,
            IsSelfSigned: isSelfSigned,
            NotAfter: new DateTime(2040, 1, 1));
}
