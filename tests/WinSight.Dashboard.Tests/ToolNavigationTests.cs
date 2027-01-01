using Xunit;

namespace WinSight.Dashboard.Tests;

[Collection(LocalizationCollection.Name)]
public sealed class ToolNavigationTests
{
    private static DashboardTool Tool(string command) => DashboardTools.ForCommand(command)!;

    [Fact]
    public void EveryCheckIsInExactlyOneNamedGroup()
    {
        var navigation = new ToolNavigation();

        Assert.Equal(Enum.GetValues<ToolCategory>(), navigation.Groups.Select(group => group.Category));
        Assert.Equal(
            DashboardTools.All.Select(tool => tool.Command).Order(),
            navigation.Groups.SelectMany(group => group.Tools).Select(entry => entry.Tool.Command).Order());
        Assert.All(navigation.Groups, group => Assert.DoesNotContain("ToolGroup", group.Label, StringComparison.Ordinal));
    }

    [Fact]
    public void ItStartsOnTheOverviewWithOnlyTheFirstGroupOpen()
    {
        var navigation = new ToolNavigation();

        Assert.Equal("all", navigation.Current.Tool.Command);
        Assert.Equal([ToolCategory.Essentials], navigation.Groups.Where(group => group.IsExpanded).Select(group => group.Category));
    }

    [Fact]
    public void SelectingACheckOpensItsGroupAndMovesTheCurrentMark()
    {
        var navigation = new ToolNavigation();
        var overview = navigation.Current;

        Assert.True(navigation.Select(Tool("dns")));
        Assert.False(navigation.Select(Tool("dns")));

        Assert.True(navigation.Groups.Single(group => group.Category == ToolCategory.Network).IsExpanded);
        Assert.Equal("dns", navigation.Current.Tool.Command);
        Assert.True(navigation.Current is { IsCurrent: true, IsSelected: true });
        Assert.False(overview.IsCurrent);
    }

    [Fact]
    public void WhatDeservesALookIsCountedOnTheCheckAndOnItsGroupAndSpoken()
    {
        var navigation = new ToolNavigation();
        var changed = new List<string?>();
        var programs = navigation.Groups.Single(group => group.Category == ToolCategory.Programs);
        programs.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        navigation.ShowAttention(tool => tool.Command switch { "persistence" => 2, "extensions" => 3, _ => 0 });

        Assert.Equal(5, programs.Attention);
        Assert.Contains("5", programs.AccessibleName, StringComparison.Ordinal);
        Assert.Contains(programs.Label, programs.AccessibleName, StringComparison.Ordinal);
        Assert.Contains(nameof(NavigationEntry.AccessibleName), changed);
        Assert.Equal(2, programs.Tools.Single(entry => entry.Tool.Command == "persistence").Attention);
        Assert.Equal(navigation.Current.Label, navigation.Current.AccessibleName);
    }

    [Fact]
    public void RebuildingItKeepsTheOpenGroupsAndThePage()
    {
        var before = new ToolNavigation();
        before.Select(Tool("drivers"));
        before.Groups[0].IsExpanded = false;

        var after = new ToolNavigation();
        after.Resume(before);

        Assert.Equal("drivers", after.Current.Tool.Command);
        Assert.Equal(before.Groups.Select(group => group.IsExpanded), after.Groups.Select(group => group.IsExpanded));
    }
}
