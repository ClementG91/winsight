using System.Text.Json;

using WinSight.Application;
using WinSight.Reporting;

using Xunit;

namespace WinSight.Mcp.Tests;

/// <summary>
/// The accounts allowed in through Remote Desktop are named only under the sensitive authorization:
/// not in a field, not in a detail, not in what a comparison derives from them.
/// </summary>
public sealed class McpRemoteIdentityTests
{
    private static readonly string[] Names = ["zoe", "Help Desk", "Domain Users", "CONTOSO", "alice"];

    private static ToolReport Remote(string users, string? broadGroup = null, string nla = "required")
    {
        var group = broadGroup is null ? string.Empty : $"; broadGroup: {broadGroup}";
        var fields = new Dictionary<string, string?>
        {
            ["kind"] = "RemoteDesktop",
            ["state"] = "on",
            ["settings"] = $"nla: {nla}",
            ["nla"] = nla,
            ["users"] = users,
            ["concern"] = broadGroup is null ? null : "BroadRemoteDesktopGroup",
        };
        if (broadGroup is not null)
        {
            fields["broadGroup"] = broadGroup;
        }
        return new ToolReport("remote", "1 way(s) in, 1 on, 0 flagged",
            [new ReportItem(Severity.Info, "Remote Desktop: on", $"nla: {nla}; users: {users}{group}", fields)]);
    }

    private static McpScanResult Project(ToolReport report, bool sensitive = false, bool server = false) =>
        McpResultProjector.Project([report], includeEvidence: true, sensitive, server, maxItemsPerReport: 10);

    private static void AssertNamesNobody(McpScanResult result)
    {
        var json = JsonSerializer.Serialize(result);
        Assert.All(Names, name => Assert.DoesNotContain(name, json, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheMembersAreNotNamedUnlessTheCallAsks(bool server) =>
        AssertNamesNobody(Project(Remote(@"CONTOSO\Help Desk, PC\zoe", @"CONTOSO\Domain Users"), server: server));

    [Fact]
    public void AskingWithoutTheServerAuthorizationIsRefused() =>
        Assert.Throws<InvalidOperationException>(() => Project(Remote(@"PC\zoe"), sensitive: true, server: false));

    [Fact]
    public void BothAuthorizationsNameThem()
    {
        var item = Assert.Single(Assert.Single(
            Project(Remote(@"PC\zoe", "Everyone"), sensitive: true, server: true).Reports).Items);

        Assert.Equal(@"PC\zoe", item.Fields["users"]);
        Assert.Equal("Everyone", item.Fields["broadGroup"]);
        Assert.Contains(@"users: PC\zoe", item.Detail, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"PC\zoe", @"PC\alice, PC\zoe", "modified")]
    [InlineData(@"CONTOSO\Help Desk", "none", "modified")]
    public void AChangedMembershipIsSaidWithoutNames(string before, string after, string change)
    {
        var changes = ReportComparison.Compare([Remote(before)], DateTimeOffset.UnixEpoch, [Remote(after)]);

        var result = Project(changes);

        var item = Assert.Single(Assert.Single(result.Reports).Items);
        Assert.Equal(change, item.Fields["change"]);
        Assert.Equal("users", item.Fields["changedFields"]);
        AssertNamesNobody(result);
    }

    [Fact]
    public void AnAddedAndARemovedWayInNameNobody()
    {
        var empty = new ToolReport("remote", "0", []);
        var full = Remote(@"CONTOSO\Help Desk", @"CONTOSO\Domain Users");

        var added = Project(ReportComparison.Compare([empty], DateTimeOffset.UnixEpoch, [full]));
        var removed = Project(ReportComparison.Compare([full], DateTimeOffset.UnixEpoch, [empty]));

        Assert.Equal("added", Assert.Single(Assert.Single(added.Reports).Items).Fields["change"]);
        Assert.Equal("removed", Assert.Single(Assert.Single(removed.Reports).Items).Fields["change"]);
        AssertNamesNobody(added);
        AssertNamesNobody(removed);
    }

    /// <summary>Another setting changed: the membership is carried along, and stays withheld.</summary>
    [Fact]
    public void AnotherChangeDoesNotCarryTheNames()
    {
        var changes = ReportComparison.Compare(
            [Remote(@"PC\zoe")], DateTimeOffset.UnixEpoch, [Remote(@"PC\zoe", nla: "not required")]);

        var result = Project(changes);

        Assert.Equal("settings", Assert.Single(Assert.Single(result.Reports).Items).Fields["changedFields"]);
        AssertNamesNobody(result);
    }
}
