using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// Which fields of two rows of the remote access check say something about each other.
/// </summary>
/// <remarks>
/// <b>Settings are compared, the moment is not.</b> Whether WinRM or OpenSSH runs changes by itself, and
/// with every start of Windows, so a service that starts or stops is never a change; the report itself
/// says what runs now. How it is set to start, its listeners and its policies are compared. Remote Desktop
/// and Remote Assistance are on or off by a setting, so theirs is.
///
/// <b>What could not be read contradicts nothing,</b> the rule signatures already follow: a reference taken
/// as administrator would otherwise show the WinRM listeners as changed on every ordinary run.
/// </remarks>
internal static class RemoteAccessComparison
{
    internal const string BroadGroupConcern = "BroadRemoteDesktopGroup";

    private const string Unknown = "unknown";
    private const string NotReadable = "not readable";

    public static bool IsComparable(string name, ReportItem before, ReportItem after)
    {
        var service = Both("startup");
        return name switch
        {
            "state" => !service && Known("state"),
            "configured" => Known("configured"),
            "settings" => ReadableSettingsDiffer(Field(before, "settings"), Field(after, "settings")),
            "users" => GroupWasRead(),
            // The flag of a service follows its settings since "configured" exists; an older reference
            // raised it only while the service answered.
            "concern" or ReportComparison.SeverityField when service =>
                Both("configured") && Unread(before, "listeners") == Unread(after, "listeners"),
            // A reference older than the reading of the group could not raise the flag the group earns.
            "concern" or ReportComparison.SeverityField =>
                Known("state") && (!IsBroad(before) && !IsBroad(after) || GroupWasRead()),
            _ => true,
        };

        bool Both(string field) => before.Fields.ContainsKey(field) && after.Fields.ContainsKey(field);

        bool Known(string field) => Field(before, field) != Unknown && Field(after, field) != Unknown;

        bool GroupWasRead() => Both("users") && !Unread(before, "users") && !Unread(after, "users");
    }

    private static bool ReadableSettingsDiffer(string? before, string? after)
    {
        var old = Split(before);
        var current = Split(after);
        var unread = old.Concat(current).Where(part => IsUnread(part.Value)).Select(part => part.Name).ToHashSet();
        return !old.Where(part => !unread.Contains(part.Name))
            .SequenceEqual(current.Where(part => !unread.Contains(part.Name)));
    }

    private static List<(string Name, string Value)> Split(string? settings) =>
        (settings ?? string.Empty).Split("; ")
            .Select(part => part.Split(": ", 2) is [var name, var value] ? (name, value) : (part, string.Empty))
            .ToList();

    private static bool IsBroad(ReportItem item) => Field(item, "concern") == BroadGroupConcern;

    private static bool Unread(ReportItem item, string name) => IsUnread(Field(item, name));

    private static bool IsUnread(string? value) => value?.StartsWith(NotReadable, StringComparison.Ordinal) == true;

    private static string? Field(ReportItem item, string name) => item.Fields.GetValueOrDefault(name);
}
