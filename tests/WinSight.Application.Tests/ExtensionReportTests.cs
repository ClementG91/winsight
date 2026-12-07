using WinSight.Browser;
using WinSight.Core;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>What the extension report says about where an extension came from.</summary>
public sealed class ExtensionReportTests
{
    private static BrowserExtension Extension(
        string id, ExtensionLocation location = ExtensionLocation.Profile, bool unsigned = false) =>
        new("Firefox", id, id, "1.0", ["storage"], [], $@"C:\p\{id}.xpi") { Location = location, Unsigned = unsigned };

    private static ToolReport Report(params BrowserExtension[] extensions) =>
        Adapters.Extensions(new AcquisitionSnapshot<BrowserExtension>(extensions), flaggedOnly: false);

    [Theory]
    [InlineData(ExtensionLocation.Temporary, false, "loaded for this session from about:debugging, without a signature; storage")]
    [InlineData(ExtensionLocation.Sideloaded, false, "placed outside the profile by another program; storage")]
    [InlineData(ExtensionLocation.Profile, true, "its signature is missing or broken; storage")]
    [InlineData(ExtensionLocation.Unpacked, false, "loaded from a folder (Unpacked), not installed; storage")]
    [InlineData(ExtensionLocation.Profile, false, "storage")]
    public void TheDetailSaysWhyItIsFlagged(ExtensionLocation location, bool unsigned, string detail)
    {
        var item = Assert.Single(Report(Extension("a", location, unsigned)).Items);

        Assert.Equal(detail, item.Detail);
        Assert.Equal(unsigned.ToString(), item.Fields["unsigned"]);
        Assert.Equal(location == ExtensionLocation.Profile && !unsigned ? Severity.Info : Severity.Notable, item.Severity);
    }

    [Fact]
    public void TheSummaryCountsEachReason() =>
        Assert.Equal(
            "4 extension(s), 0 with broad reach, 1 loaded from a folder, 1 placed by another program, 1 unsigned",
            Report(
                Extension("a"),
                Extension("b", ExtensionLocation.Temporary),
                Extension("c", ExtensionLocation.Sideloaded),
                Extension("d", unsigned: true)).Summary);

    [Fact]
    public void AChromiumOnlySummaryIsUnchanged() =>
        Assert.Equal("1 extension(s), 0 with broad reach, 0 loaded from a folder", Report(Extension("a")).Summary);

    private static BrowserExtension Broad(string id, bool fromStore) =>
        new("Chrome", id, id, "1.0", ["tabs"], [], $@"C:\p\{id}") { StoreUpdated = fromStore };

    [Theory]
    [InlineData(true, "broad reach, installed from a browser store; tabs", Severity.Info)]
    [InlineData(false, "broad reach, not from a browser store; tabs", Severity.Notable)]
    public void BroadReachSaysWhereTheExtensionCameFrom(bool fromStore, string detail, Severity severity)
    {
        var item = Assert.Single(Report(Broad("a", fromStore)).Items);

        Assert.Equal(detail, item.Detail);
        Assert.Equal(severity, item.Severity);
        Assert.Equal(fromStore.ToString(), item.Fields["fromStore"]);
    }

    [Fact]
    public void TheSummarySaysHowManyBroadOnesCameFromAStore() =>
        Assert.Equal(
            "3 extension(s), 2 with broad reach (1 from a store), 0 loaded from a folder",
            Report(Broad("a", true), Broad("b", false), Extension("c")).Summary);
}
