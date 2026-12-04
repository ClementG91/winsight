using System.Text.Json;

using Xunit;

namespace WinSight.Browser.Tests;

/// <summary>
/// Firefox and its forks keep every add-on of a profile in <c>extensions.json</c>, with where it was
/// loaded from, whether it is signed and the permissions the user granted.
/// </summary>
public sealed class FirefoxExtensionTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("winsight-firefox-").FullName;

    private string Profile => Path.Combine(_root, "Profiles", "abcd.default-release");

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private static string Addon(
        string id,
        string location = "app-profile",
        string type = "extension",
        int? signedState = 2,
        string permissions = "\"storage\"",
        string origins = "",
        string? name = "\"Tab Helper\"") =>
        $$"""
        {
          "id": {{JsonSerializer.Serialize(id)}}, "type": "{{type}}", "location": "{{location}}", "version": "1.2",
          "active": true, "path": "C:\\p\\extensions\\{{id}}.xpi",
          {{(signedState is { } state ? $"\"signedState\": {state}," : "")}}
          "defaultLocale": { "name": {{name ?? "null"}} },
          "userPermissions": { "permissions": [{{permissions}}], "origins": [{{origins}}] },
          "optionalPermissions": { "permissions": [], "origins": [] }
        }
        """;

    private void Extensions(params string[] addons)
    {
        Directory.CreateDirectory(Profile);
        File.WriteAllText(
            Path.Combine(Profile, "extensions.json"),
            $$"""{ "schemaVersion": 36, "addons": [{{string.Join(",", addons)}}] }""");
    }

    private Core.AcquisitionSnapshot<BrowserExtension> Scan() =>
        new ExtensionScanner([ExtensionScanner.Root.Gecko("Firefox", Profile)]).SnapshotWithCoverage();

    [Fact]
    public void AnInstalledExtensionIsReadWithItsPermissions()
    {
        Extensions(Addon("helper@example.org", origins: "\"https://mail.example.org/*\""));

        var extension = Assert.Single(Scan().Items);

        Assert.Equal(
            ("Firefox", "helper@example.org", "Tab Helper", "1.2", ExtensionLocation.Profile, @"C:\p\extensions\helper@example.org.xpi"),
            (extension.Browser, extension.Id, extension.Name, extension.Version, extension.Location, extension.Path));
        Assert.Equal(["storage"], extension.Permissions);
        Assert.Equal(["https://mail.example.org/*"], extension.HostPermissions);
        Assert.False(extension.Notable);
    }

    [Theory]
    [InlineData("\"<all_urls>\"", "")]
    [InlineData("", "\"<all_urls>\"")]
    [InlineData("", "\"*://*/*\"")]
    [InlineData("\"nativeMessaging\"", "")]
    public void BroadReachIsFlaggedAsForChromium(string permissions, string origins)
    {
        Extensions(Addon("wide@example.org", permissions: permissions, origins: origins));

        Assert.True(Assert.Single(Scan().Items).HighRisk);
    }

    [Theory]
    [InlineData("app-temporary", ExtensionLocation.Temporary)]
    [InlineData("app-system-user", ExtensionLocation.Sideloaded)]
    [InlineData("app-system-local", ExtensionLocation.Sideloaded)]
    [InlineData("app-system-share", ExtensionLocation.Sideloaded)]
    [InlineData("app-global", ExtensionLocation.Sideloaded)]
    public void OneLoadedFromOutsideTheProfileIsFlagged(string location, ExtensionLocation expected)
    {
        Extensions(Addon("side@example.org", location: location));

        var extension = Assert.Single(Scan().Items);

        Assert.Equal(expected, extension.Location);
        Assert.True(extension.Notable);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-2)]
    public void AnUnsignedOrBrokenSignatureIsFlagged(int state)
    {
        Extensions(Addon("plain@example.org", signedState: state));

        var extension = Assert.Single(Scan().Items);

        Assert.True(extension.Unsigned);
        Assert.True(extension.Notable);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(null)]
    public void ASignatureFirefoxAcceptedOrDidNotRecordIsNotFlagged(int? state)
    {
        Extensions(Addon("signed@example.org", signedState: state));

        Assert.False(Assert.Single(Scan().Items).Unsigned);
    }

    [Fact]
    public void MozillasOwnAddonsThemesAndDictionariesAreLeftOut()
    {
        Extensions(
            Addon("builtin@mozilla.org", location: "app-builtin"),
            Addon("default@mozilla.org", location: "app-system-defaults"),
            Addon("update@mozilla.org", location: "app-system-addons"),
            Addon("theme@example.org", type: "theme"),
            Addon("fr@dictionaries.addons.mozilla.org", type: "dictionary"),
            Addon("kept@example.org"));

        Assert.Equal(["kept@example.org"], Scan().Items.Select(extension => extension.Id));
    }

    [Fact]
    public void WithoutANameTheIdIsShown()
    {
        Extensions(Addon("noname@example.org", name: null));

        Assert.Equal("noname@example.org", Assert.Single(Scan().Items).Name);
    }

    [Fact]
    public void OneMalformedAddonIsCountedAndTheOthersRead()
    {
        Extensions(Addon("good@example.org"), """{ "id": 7, "type": "extension", "location": "app-profile" }""",
            Addon("bad@example.org", permissions: "42"));

        var scan = Scan();

        Assert.Equal(["good@example.org"], scan.Items.Select(extension => extension.Id));
        Assert.Equal(2, scan.UnreadableItems);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{ "addons": 3 }""")]
    [InlineData("[]")]
    public void AnUnreadableFileIsCounted(string content)
    {
        Directory.CreateDirectory(Profile);
        File.WriteAllText(Path.Combine(Profile, "extensions.json"), content);

        var scan = Scan();

        Assert.Empty(scan.Items);
        Assert.Equal(1, scan.UnreadableSources);
    }

    [Fact]
    public void AFileTooLargeIsNotRead()
    {
        Extensions(Addon("big@example.org"));
        using (var file = new FileStream(Path.Combine(Profile, "extensions.json"), FileMode.Append))
        {
            file.Write(new byte[64 * 1024 * 1024]);
        }

        Assert.Equal(1, Scan().UnreadableSources);
    }

    [Fact]
    public void AProfileWithoutTheFileHasNoExtension()
    {
        Directory.CreateDirectory(Profile);

        var scan = Scan();

        Assert.Empty(scan.Items);
        Assert.True(scan.IsComplete);
    }

    [Fact]
    public void ProfilesAreFoundWhereProfilesIniSaysAndNeverOnAShare()
    {
        var elsewhere = Directory.CreateTempSubdirectory("winsight-firefox-elsewhere-").FullName;
        try
        {
            Directory.CreateDirectory(Profile);
            File.WriteAllText(Path.Combine(_root, "profiles.ini"), $"""
                [General]
                StartWithLastProfile=1

                [Profile0]
                Name=default-release
                IsRelative=1
                Path=Profiles/abcd.default-release

                [Profile1]
                Name=moved
                IsRelative=0
                Path={elsewhere}

                [Profile2]
                Name=share
                IsRelative=0
                Path=\\server\share\profile

                [Profile3]
                Name=gone
                IsRelative=1
                Path=Profiles/missing
                """);

            var profiles = ExtensionScanner.GeckoProfiles(_root);

            Assert.Equal(
                [Path.GetFullPath(Profile), Path.GetFullPath(elsewhere)],
                profiles.Items.Select(Path.GetFullPath));
            Assert.Equal(1, profiles.UnreadableSources);
        }
        finally
        {
            Directory.Delete(elsewhere, recursive: true);
        }
    }

    [Fact]
    public void WithoutProfilesIniEveryProfileFolderIsRead()
    {
        Directory.CreateDirectory(Profile);

        Assert.Equal([Profile], ExtensionScanner.GeckoProfiles(_root).Items);
    }
}
