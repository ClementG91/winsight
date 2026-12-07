using System.Text.Json;

using Xunit;

namespace WinSight.Browser.Tests;

/// <summary>
/// Broad reach is information on an extension from a browser's store, and a flag on one that is not.
/// </summary>
/// <remarks>
/// On a real Windows 11 desktop, 20 of 27 extensions were flagged for their permissions alone:
/// ChatGPT, Claude, MetaMask, Phantom, a screenshot tool. Every one came from the Chrome Web Store.
/// A flag on all of them hides the two that were loaded from a folder.
/// </remarks>
public sealed class StoreProvenanceTests : IDisposable
{
    private const string WebStore = "https://clients2.google.com/service/update2/crx";

    private readonly string _root = Directory.CreateTempSubdirectory("winsight-store-").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private BrowserExtension Installed(string? updateUrl, string permissions = "\"tabs\"")
    {
        var folder = Path.Combine(_root, "Extensions", "abcdefghijklmnopabcdefghijklmnop", "1.0_0");
        Directory.CreateDirectory(folder);
        var update = updateUrl is null ? "" : $"\"update_url\": {JsonSerializer.Serialize(updateUrl)},";
        File.WriteAllText(
            Path.Combine(folder, "manifest.json"),
            $$"""{ {{update}} "name": "Helper", "version": "1.0", "permissions": [{{permissions}}] }""");
        return Assert.Single(new ExtensionScanner([new ExtensionScanner.Root("Chrome", Path.Combine(_root, "Extensions"))]).Snapshot());
    }

    [Theory]
    [InlineData(WebStore)]
    [InlineData("https://edge.microsoft.com/extensionwebstorebase/v1/crx")]
    [InlineData("https://extension-updates.opera.com/api/omaha/update/")]
    public void BroadReachFromAStoreIsListedButNotFlagged(string updateUrl)
    {
        var extension = Installed(updateUrl);

        Assert.True(extension.HighRisk);
        Assert.True(extension.FromStore);
        Assert.False(extension.Notable);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("https://updates.example.com/crx")]
    [InlineData("http://clients2.google.com/service/update2/crx")]
    [InlineData("https://clients2.google.com.example.com/service/update2/crx")]
    [InlineData("https://clients2.google.com:8443/service/update2/crx")]
    [InlineData("https://user@clients2.google.com/service/update2/crx")]
    [InlineData("not a url")]
    public void BroadReachNotFromAStoreIsFlagged(string? updateUrl)
    {
        var extension = Installed(updateUrl);

        Assert.False(extension.FromStore);
        Assert.True(extension.Notable);
    }

    [Fact]
    public void NarrowReachNotFromAStoreIsNotFlagged()
    {
        var extension = Installed(null, "\"storage\"");

        Assert.False(extension.Notable);
    }

    [Theory]
    [InlineData(ExtensionLocation.Unpacked)]
    [InlineData(ExtensionLocation.CommandLine)]
    [InlineData(ExtensionLocation.Sideloaded)]
    [InlineData(ExtensionLocation.Temporary)]
    public void AStoreUpdateUrlDoesNotExcuseAFolder(ExtensionLocation location)
    {
        var extension = Installed(WebStore) with { Location = location };

        Assert.False(extension.FromStore);
        Assert.True(extension.Notable);
    }

    [Fact]
    public void AStoreUpdateUrlDoesNotExcuseAMissingSignature()
    {
        var extension = Installed(WebStore) with { Unsigned = true };

        Assert.False(extension.FromStore);
        Assert.True(extension.Notable);
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(2, true)]
    [InlineData(4, true)]
    [InlineData(0, false)]
    [InlineData(-1, false)]
    public void AFirefoxAddonIsFromTheStoreWhenMozillaSignedIt(int signedState, bool fromStore)
    {
        var profile = Path.Combine(_root, "ff");
        Directory.CreateDirectory(profile);
        File.WriteAllText(Path.Combine(profile, "extensions.json"), $$"""
            { "schemaVersion": 36, "addons": [ {
              "id": "wide@example.org", "type": "extension", "location": "app-profile", "version": "1",
              "path": "C:\\p\\wide.xpi", "signedState": {{signedState}}, "defaultLocale": { "name": "Wide" },
              "userPermissions": { "permissions": ["tabs"], "origins": ["<all_urls>"] } } ] }
            """);

        var extension = Assert.Single(new ExtensionScanner([ExtensionScanner.Root.Gecko("Firefox", profile)]).Snapshot());

        Assert.Equal(fromStore, extension.FromStore);
        Assert.Equal(!fromStore, extension.Notable);
    }
}
