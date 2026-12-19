namespace WinSight.Application;

/// <summary>
/// The detail column of a camera/microphone journal entry: the application, then whatever was known
/// about it when the device turned on.
/// </summary>
/// <remarks>
/// The journal has four columns and earlier versions refuse a line with more, so the extra parts live
/// in the last one: <c>app | name: … | processes: …</c>. A bar cannot appear in a Windows path or a
/// package family, and it is replaced in every part on the way in, so no part can forge another. An
/// entry written before 0.16.0 is the application alone and reads back as such.
/// </remarks>
/// <param name="App">The recorded identifier: an image path or a package family.</param>
/// <param name="AppName">The Store app's readable name, when there was one.</param>
/// <param name="Processes">The processes behind it, when at least one was identified.</param>
/// <param name="NoProcess">Why no process was named, when the lookup ran and named none.</param>
/// <param name="AllowedBy">The Allow rule that kept the alert off the screen, when one did.</param>
public sealed record CameraMicJournalDetail(
    string App,
    string? AppName = null,
    string? Processes = null,
    string? NoProcess = null,
    string? AllowedBy = null)
{
    /// <summary>The journal source of every camera/microphone entry.</summary>
    public const string Source = "Camera/Mic";

    private const string Separator = " | ";
    private const string NamePrefix = "name: ";
    private const string ProcessesPrefix = "processes: ";
    private const string NoProcessPrefix = "no process: ";
    private const string AllowedByPrefix = "allowed by rule: ";

    public string Format()
    {
        var parts = new List<string> { Part(App) };
        AddWhenPresent(NamePrefix, AppName);
        AddWhenPresent(ProcessesPrefix, Processes);
        AddWhenPresent(NoProcessPrefix, NoProcess);
        AddWhenPresent(AllowedByPrefix, AllowedBy);
        return string.Join(Separator, parts);

        void AddWhenPresent(string prefix, string? value)
        {
            if (!string.IsNullOrWhiteSpace(value))
            {
                parts.Add(prefix + Part(value));
            }
        }
    }

    public static CameraMicJournalDetail Parse(string detail)
    {
        ArgumentNullException.ThrowIfNull(detail);
        var parts = detail.Split(Separator);
        return new CameraMicJournalDetail(
            parts[0], ValueOf(NamePrefix), ValueOf(ProcessesPrefix), ValueOf(NoProcessPrefix),
            ValueOf(AllowedByPrefix));

        string? ValueOf(string prefix) => parts
            .Skip(1)
            .FirstOrDefault(part => part.StartsWith(prefix, StringComparison.Ordinal))
            ?[prefix.Length..];
    }

    private static string Part(string value) => value.Replace('|', '/');
}
