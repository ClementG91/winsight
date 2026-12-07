using WinSight.Core;

using Xunit;

namespace WinSight.Persistence.Tests;

/// <summary>
/// An Active Setup StubPath that names no program Windows could start.
/// </summary>
/// <remarks>
/// A clean Windows 11 carries two of them: <c>{89820200-ECBD-11cf-8B85-00AA005B4340}</c> whose
/// StubPath is the single character <c>U</c>, and <c>{2C7339CF-2B09-4501-B3F3-F3508C9228ED}</c>
/// whose StubPath is <c>/UserInstall</c>. Both were reported "verification error" on every computer.
/// A switch is not a program, and a bare name found neither in the Windows folders nor on %PATH%
/// starts nothing; they are now listed as such, without counting as something unverified. A bare
/// name that does resolve - a <c>U.exe</c> dropped in a folder on %PATH% - is checked as before.
/// </remarks>
public sealed class ActiveSetupNoProgramTests
{
    [Theory]
    [InlineData("U")]
    [InlineData("/UserInstall")]
    [InlineData("-x")]
    [InlineData("WinSightNoSuchProgramAnywhere")]
    public void AStubThatNamesNoProgramIsInformational(string stub)
    {
        var entry = Scan(AutostartVector.ActiveSetup, stub);

        Assert.True(entry.NamesNoProgram);
        Assert.False(entry.IsUnverified);
        Assert.False(entry.IsSuspicious);
    }

    [Fact]
    public void AStubThatNamesAProgramPathIsStillCheckedAsBefore()
    {
        var entry = Scan(AutostartVector.ActiveSetup, @"C:\WinSightNoSuchFolder\setup.exe /x");

        Assert.False(entry.NamesNoProgram);
        Assert.True(entry.IsUnverified);
    }

    [Fact]
    public void AStubThatResolvesIsVerifiedAsBefore()
    {
        var entry = Scan(AutostartVector.ActiveSetup, "notepad");

        Assert.False(entry.NamesNoProgram);
        Assert.Equal(ImageResolutionStatus.Present, entry.ImageStatus);
    }

    [Fact]
    public void TheSameBareNameInARunKeyIsStillUnverified()
    {
        var entry = Scan(AutostartVector.RunKey, "U");

        Assert.False(entry.NamesNoProgram);
        Assert.True(entry.IsUnverified);
    }

    private static AutostartEntry Scan(AutostartVector vector, string command)
    {
        var scan = new PersistenceScanner(
            [new OneEntry(new RawAutostart(vector, "Entry", @"HKLM\SOFTWARE\x", command))],
            new TrustedVerifier()).ScanWithCoverage();
        return Assert.Single(scan.Entries);
    }

    private sealed class OneEntry(RawAutostart entry) : IAutostartEnumerator
    {
        public string Surface => "Active Setup";

        public IEnumerable<RawAutostart> Enumerate() => [entry];
    }

    private sealed class TrustedVerifier : ISignatureVerifier
    {
        public SignatureVerdict Verify(string path, CancellationToken cancellationToken = default) =>
            new(SignatureState.SignedTrusted, "CN=Microsoft Windows, O=Microsoft Corporation");

        public IReadOnlyDictionary<string, SignatureVerdict> VerifyMany(
            IReadOnlyCollection<string> paths, CancellationToken cancellationToken = default) =>
            paths.Distinct(StringComparer.OrdinalIgnoreCase).ToDictionary(
                path => path, path => Verify(path, cancellationToken), StringComparer.OrdinalIgnoreCase);
    }
}
