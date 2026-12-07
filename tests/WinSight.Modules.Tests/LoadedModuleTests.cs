using WinSight.Core;

using Xunit;

namespace WinSight.Modules.Tests;

/// <summary>
/// Which loaded modules the scan names. User-mode loading enforces no signature, so a DLL whose
/// chain validates only through a root the user could have installed is how an injected module
/// reads as validly signed; only the persistence scan used to say so.
/// </summary>
public sealed class LoadedModuleTests
{
    private static LoadedModule Module(SignatureVerdict signature, string? path = @"C:\Users\me\AppData\Local\x.dll") =>
        new(1234, "host.exe", "x.dll", path, signature);

    [Theory]
    [InlineData(SignatureState.Unsigned)]
    [InlineData(SignatureState.SignedUntrusted)]
    public void AnUnsignedOrUntrustedModuleIsFlagged(SignatureState state)
    {
        var module = Module(new SignatureVerdict(state, null));

        Assert.True(module.Unsigned);
        Assert.True(module.Flagged);
    }

    [Fact]
    public void AModuleTrustedOnlyThroughAUserInstalledRootIsFlaggedWithoutBeingCalledUnsigned()
    {
        var module = Module(new SignatureVerdict(
            SignatureState.SignedTrusted, "CN=Microsoft Windows", SignatureTrustAnchor.UserInstalledRoot));

        Assert.False(module.Unsigned);
        Assert.True(module.TrustedOnlyThroughUserRoot);
        Assert.True(module.Flagged);
    }

    [Theory]
    [InlineData(SignatureTrustAnchor.MachineRoot)]
    [InlineData(SignatureTrustAnchor.Unspecified)]
    public void AModuleTrustedThroughTheMachineIsNotFlagged(SignatureTrustAnchor anchor)
    {
        var module = Module(new SignatureVerdict(SignatureState.SignedTrusted, "CN=Vendor", anchor));

        Assert.False(module.Flagged);
    }

    private static readonly string NativeImages = System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.Windows), "assembly", "NativeImages_v4.0.30319_64");

    /// <summary>
    /// A .NET native image is compiled on this computer by Windows' own ngen service into a folder
    /// only administrators can write, and is never signed: the signed assembly it was compiled from
    /// is. On a real desktop they were 11 of the 31 "unsigned" modules.
    /// </summary>
    [Theory]
    [InlineData(@"System\b0b163125c5bf616e6095da6c682168d\System.ni.dll")]
    [InlineData(@"System.Runteb92aa12#\1e9ba244b2b6c22480efeeca94c7a99b\System.Runtime.Serialization.ni.dll")]
    public void AnUnsignedNativeImageCompiledByWindowsIsNotFlagged(string relative)
    {
        var module = Module(SignatureVerdict.Unsigned, System.IO.Path.Combine(NativeImages, relative));

        Assert.True(module.IsWindowsNativeImage);
        Assert.False(module.Unsigned);
        Assert.False(module.Flagged);
    }

    [Fact]
    public void ANativeImageWhoseSignatureFailsIsStillFlagged()
    {
        var module = Module(
            new SignatureVerdict(SignatureState.SignedUntrusted, "CN=Someone"),
            System.IO.Path.Combine(NativeImages, @"System\b0\System.ni.dll"));

        Assert.True(module.Flagged);
    }

    [Theory]
    [InlineData(@"C:\Users\me\AppData\Local\assembly\NativeImages_v4.0.30319_64\x\y\Evil.ni.dll")]
    [InlineData(@"C:\Temp\System.ni.dll")]
    public void ANativeImageNameOutsideTheWindowsFolderIsFlagged(string path)
    {
        var module = Module(SignatureVerdict.Unsigned, path);

        Assert.False(module.IsWindowsNativeImage);
        Assert.True(module.Flagged);
    }

    [Fact]
    public void AnOrdinaryDllInTheNativeImagesFolderIsFlagged()
    {
        var module = Module(SignatureVerdict.Unsigned, System.IO.Path.Combine(NativeImages, @"x\y\Evil.dll"));

        Assert.True(module.Flagged);
    }

    [Fact]
    public void APathThatClimbsOutOfTheNativeImagesFolderIsFlagged()
    {
        var module = Module(
            SignatureVerdict.Unsigned, System.IO.Path.Combine(NativeImages, @"..\..\..\Temp\Evil.ni.dll"));

        Assert.False(module.IsWindowsNativeImage);
        Assert.True(module.Flagged);
    }

    [Fact]
    public void AModuleWithNoResolvablePathIsNeverFlagged()
    {
        var module = Module(
            new SignatureVerdict(SignatureState.SignedTrusted, "CN=x", SignatureTrustAnchor.UserInstalledRoot),
            path: null);

        Assert.False(module.Flagged);
    }
}
