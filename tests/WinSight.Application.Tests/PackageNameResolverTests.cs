using WinSight.AvMonitor;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// A Store app's readable name is chosen by whoever published the package, so it can imitate another
/// app. It is a convenience beside the package family, never a replacement for it.
/// </summary>
public sealed class PackageNameResolverTests
{
    private const string CameraFamily = "Microsoft.WindowsCamera_8wekyb3d8bbwe";

    private static DeviceUsage Usage(string app, bool packaged = true) =>
        new(DeviceKind.Webcam, app, packaged, LastStart: null, LastStop: null, Active: true);

    private static string? Resolve(string? name, DeviceUsage? usage = null) =>
        new PackageNameResolver(new FakeNames(_ => name)).NameOf(usage ?? Usage(CameraFamily));

    [Fact]
    public void AStoreAppGetsItsReadableName() => Assert.Equal("Caméra Windows", Resolve("Caméra Windows"));

    [Fact]
    public void ADesktopAppIsNeverLookedUp()
    {
        var names = new FakeNames(_ => "Anything");

        Assert.Null(new PackageNameResolver(names).NameOf(Usage(@"C:\apps\spy.exe", packaged: false)));
        Assert.Empty(names.Asked);
    }

    /// <summary>The value comes from a registry key name: only a real family reaches Windows.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("NoPublisherPart")]
    [InlineData(@"..\..\Evil_8wekyb3d8bbwe")]
    [InlineData("Microsoft.WindowsCamera_TOOSHORT")]
    [InlineData("Microsoft.WindowsCamera_8wekyb3d8bbwe\n")]
    public void AValueThatIsNotAPackageFamilyIsNotLookedUp(string app)
    {
        var names = new FakeNames(_ => "Anything");

        Assert.Null(new PackageNameResolver(names).NameOf(Usage(app)));
        Assert.Empty(names.Asked);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  \t ")]
    [InlineData("ms-resource:AppStoreName")]
    [InlineData("MS-RESOURCE://Contoso/Resources/Name")]
    public void AnUnusableNameFallsBackToTheFamilyAlone(string? name) => Assert.Null(Resolve(name));

    /// <summary>A removed package, a refused call or a broken repository costs the name, nothing else.</summary>
    [Fact]
    public void ALookupThatThrowsCostsOnlyTheName()
    {
        const int packageNotFound = unchecked((int)0x80073CF1);
        var resolver = new PackageNameResolver(new FakeNames(
            _ => throw System.Runtime.InteropServices.Marshal.GetExceptionForHR(packageNotFound)!));

        Assert.Null(resolver.NameOf(Usage(CameraFamily)));
    }

    /// <summary>
    /// A name carrying another package's family would read as that package once both are shown
    /// together, so such a name is refused.
    /// </summary>
    [Theory]
    [InlineData("Windows Camera (Microsoft.WindowsCamera_8wekyb3d8bbwe)")]
    [InlineData("microsoft.windowscamera_8WEKYB3D8BBWE")]
    public void ANameThatCarriesAPackageFamilyIsRefused(string name) =>
        Assert.Null(Resolve(name, Usage("Evil.App_abcdefghjkmnp")));

    /// <summary>The alert journal separates its parts with a bar, and one name stays on one line.</summary>
    [Fact]
    public void SeparatorsAndLineBreaksAreNotKept() =>
        Assert.Equal("A / processes: pid 4 B", Resolve(" A | processes:\r\n pid\t4   B "));

    [Fact]
    public void AnEndlessNameCannotPushTheFamilyOutOfView()
    {
        var name = Resolve(new string('a', 5000));

        Assert.Equal(PackageNameResolver.MaxNameLength, name!.Length);
        Assert.EndsWith("…", name, StringComparison.Ordinal);
    }

    [Fact]
    public void ATruncatedNameNeverEndsOnHalfACharacter()
    {
        var name = Resolve(string.Concat(Enumerable.Repeat("a\U0001F4F7", 200)))!;

        Assert.DoesNotContain(name.EnumerateRunes(), rune => rune.Value == 0xFFFD);
    }

    /// <summary>One scan lists the same app for the camera and the microphone; Windows is asked once.</summary>
    [Fact]
    public void TheSameFamilyIsAskedOnceWithinOneScan()
    {
        var names = new FakeNames(_ => "Camera");
        var scan = new PackageNameResolver(names).ForOneScan();

        Assert.Equal("Camera", scan(Usage(CameraFamily)));
        Assert.Equal("Camera", scan(Usage("microsoft.windowscamera_8wekyb3d8bbwe")));
        Assert.Single(names.Asked);
    }

    [Fact]
    public void TheLabelAlwaysShowsTheFamilyBesideTheName()
    {
        Assert.Equal($"Caméra Windows ({CameraFamily})", AvPresenter.Label(CameraFamily, "Caméra Windows"));
        Assert.Equal(CameraFamily, AvPresenter.Label(CameraFamily, null));
        Assert.Equal(CameraFamily, AvPresenter.Label(CameraFamily, " "));
    }

    /// <summary>The real Windows source: an unknown family is an absent name, not an error.</summary>
    [Fact]
    public void WindowsAnswersNothingForAPackageThatIsNotInstalled() =>
        Assert.Null(new PackageNameResolver(new InstalledPackageNameSource())
            .NameOf(Usage("WinSight.NoSuchPackage_8wekyb3d8bbwe")));

    internal sealed class FakeNames(Func<string, string?> name) : IPackageNameSource
    {
        public List<string> Asked { get; } = [];

        public string? DisplayNameOf(string packageFamily)
        {
            Asked.Add(packageFamily);
            return name(packageFamily);
        }
    }
}
