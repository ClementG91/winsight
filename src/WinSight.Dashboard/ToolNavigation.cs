using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace WinSight.Dashboard;

/// <summary>One line of the navigation: a group of checks, or a check.</summary>
public abstract class NavigationEntry : INotifyPropertyChanged
{
    private bool _isExpanded;
    private bool _isSelected;
    private int _attention;

    public event PropertyChangedEventHandler? PropertyChanged;

    public abstract string Label { get; }

    /// <summary>Whether the group shows its checks. Meaningless for a check.</summary>
    public bool IsExpanded
    {
        get => _isExpanded;
        set => Set(ref _isExpanded, value);
    }

    /// <summary>Where the keyboard is, which can be a group. <see cref="ToolEntry.IsCurrent"/> is the page shown.</summary>
    public bool IsSelected
    {
        get => _isSelected;
        set => Set(ref _isSelected, value);
    }

    /// <summary>Results worth a look, zero when there are none or nothing was read yet.</summary>
    public int Attention
    {
        get => _attention;
        internal set
        {
            if (Set(ref _attention, value))
            {
                Raise(nameof(AccessibleName));
            }
        }
    }

    /// <summary>The label and its count: a screen reader does not see the badge.</summary>
    public string AccessibleName => Attention == 0
        ? Label
        : LocalizationManager.Instance.Format("NavigationAttention", Label, Attention);

    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }
        field = value;
        Raise(name);
        return true;
    }

    private void Raise(string? name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>A check in the navigation.</summary>
public sealed class ToolEntry(DashboardTool tool) : NavigationEntry
{
    private bool _isCurrent;

    public DashboardTool Tool { get; } = tool;

    public override string Label => Tool.Label;

    /// <summary>Whether the page on the right is this one.</summary>
    public bool IsCurrent
    {
        get => _isCurrent;
        internal set => Set(ref _isCurrent, value);
    }
}

/// <summary>A group of related checks, folded until it is needed.</summary>
public sealed class ToolGroup(ToolCategory category, IReadOnlyList<ToolEntry> tools) : NavigationEntry
{
    public ToolCategory Category { get; } = category;

    public override string Label { get; } = LocalizationManager.Instance[$"ToolGroup{category}"];

    public IReadOnlyList<ToolEntry> Tools { get; } = tools;
}

/// <summary>The groups and checks on the left of the dashboard, and which page is shown.</summary>
public sealed class ToolNavigation
{
    public ToolNavigation()
    {
        Groups =
        [
            .. DashboardTools.All
                .GroupBy(tool => tool.Category)
                .OrderBy(group => group.Key)
                .Select(group => new ToolGroup(group.Key, [.. group.Select(tool => new ToolEntry(tool))])),
        ];
        Groups[0].IsExpanded = true;
        Current = Groups[0].Tools[0];
        Show(Current);
    }

    public IReadOnlyList<ToolGroup> Groups { get; }

    public ToolEntry Current { get; private set; }

    /// <summary>Makes a check the current one and unfolds its group. False when it already was.</summary>
    public bool Select(DashboardTool tool)
    {
        ArgumentNullException.ThrowIfNull(tool);
        var entry = Entries.First(candidate => candidate.Tool.Command == tool.Command);
        var changed = !ReferenceEquals(entry, Current);
        Current.IsCurrent = false;
        Current = entry;
        Show(entry);
        return changed;
    }

    /// <summary>Counts what deserves a look next to each check and on the group that holds it.</summary>
    public void ShowAttention(Func<DashboardTool, int> countOf)
    {
        ArgumentNullException.ThrowIfNull(countOf);
        foreach (var group in Groups)
        {
            foreach (var entry in group.Tools)
            {
                entry.Attention = countOf(entry.Tool);
            }
            group.Attention = group.Tools.Sum(entry => entry.Attention);
        }
    }

    /// <summary>Keeps what was open, after the labels were rebuilt in another language.</summary>
    public void Resume(ToolNavigation previous)
    {
        ArgumentNullException.ThrowIfNull(previous);
        foreach (var (group, before) in Groups.Zip(previous.Groups))
        {
            group.IsExpanded = before.IsExpanded;
        }
        _ = Select(previous.Current.Tool);
    }

    private IEnumerable<ToolEntry> Entries => Groups.SelectMany(group => group.Tools);

    private void Show(ToolEntry entry)
    {
        entry.IsCurrent = true;
        entry.IsSelected = true;
        Groups.First(group => group.Tools.Contains(entry)).IsExpanded = true;
    }
}
