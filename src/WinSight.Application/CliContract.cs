using System.Globalization;

using WinSight.NetUsage;
using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// The command line's exit codes and option vocabulary, in one place both the CLI and its
/// documentation read.
/// </summary>
/// <remarks>
/// <b>The two failures this fixes.</b> Exit code 1 meant both "something notable was found" and
/// "the scan could not run" - a live ETW pump that ended unexpectedly returned 1 exactly as a scan
/// that found a rogue Run key does. Anything invoking WinSight from a scheduled task, which the
/// README recommends, could not tell a finding from a broken observation. And no option was ever
/// validated: <c>--jsonn</c> silently produced human output, which in an automated pipeline is an
/// empty parse rather than an error.
///
/// <b>The split.</b> Findings stay in 0/1, so every existing caller keeps working. Failures move to
/// 10 and above, which no previous version returned, so a caller that only checks <c>!= 0</c> is
/// unaffected while one that wants the distinction can have it.
/// </remarks>
public static class CliContract
{
    /// <summary>Nothing notable was found.</summary>
    public const int Clean = 0;

    /// <summary>Something notable was found. The scan itself succeeded.</summary>
    public const int Notable = 1;

    /// <summary>The command line could not be understood: unknown verb, bad argument, bad option.</summary>
    public const int UsageError = 2;

    /// <summary>An observation could not be made - a live ETW session failed to run.</summary>
    public const int ObservationFailed = 10;

    /// <summary>The privileged firewall service could not be reached.</summary>
    public const int ServiceUnavailable = 11;

    /// <summary>The scan failed for a reason WinSight did not anticipate.</summary>
    public const int UnexpectedFailure = 12;

    /// <summary>A live observation ran, but the OS reported that events were lost.</summary>
    public const int ObservationIncomplete = 13;

    /// <summary>Options every command accepts.</summary>
    private static readonly HashSet<string> GlobalOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "--json", "--flagged", "--watch", "--help", "-h", "--version", "--no-network",
        "--unsigned", "--nonmicrosoft", "--confirm", "--history", DaysOption,
        SaveOption, HtmlOption, CsvOption,
    };

    /// <summary>
    /// The signature view-filter tokens present in the arguments (#unsigned, #nonMicrosoft), in a
    /// fixed order. Empty when none is asked for, which leaves the report unchanged.
    /// </summary>
    public static IReadOnlyList<ReportFilterToken> ViewFilterTokens(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var tokens = new List<ReportFilterToken>();
        if (HasOption(args, "--unsigned"))
        {
            tokens.Add(ReportFilterToken.Unsigned);
        }
        if (HasOption(args, "--nonmicrosoft"))
        {
            tokens.Add(ReportFilterToken.NonMicrosoft);
        }
        return tokens;
    }

    /// <summary>
    /// Whether an option is present, using the same case-insensitive contract as validation.
    /// </summary>
    public static bool HasOption(IReadOnlyList<string> args, string option)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentException.ThrowIfNullOrWhiteSpace(option);
        return args.Any(argument => argument.Equals(option, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// The first argument that is not a known option, or null when they are all recognised.
    /// </summary>
    /// <remarks>
    /// Only leading-dash tokens are checked. A bare word is a verb or a verb's argument, and those
    /// are validated by the dispatcher which knows the catalogue; rejecting them here would need a
    /// second, hand-maintained copy of that list - the drift this project already removed once.
    /// </remarks>
    public static string? FirstUnknownOption(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        foreach (var argument in args)
        {
            if (argument.StartsWith('-') && !GlobalOptions.Contains(argument))
            {
                return argument;
            }
        }
        return null;
    }

    /// <summary>
    /// The verbs that honour <c>--watch</c>. Every other verb is a one-shot scan.
    /// </summary>
    private static readonly HashSet<string> WatchableVerbs = new(StringComparer.OrdinalIgnoreCase)
    {
        "av", "avmonitor", "attribution", "dns", "input",
    };

    /// <summary>
    /// An option the named verb does not honour, or null when every option applies.
    /// </summary>
    /// <remarks>
    /// <b>The failure this closes.</b> <c>--watch</c> was accepted globally and honoured by four
    /// verbs. <c>winsight persistence --watch</c> therefore ran a one-shot persistence scan, printed
    /// it, and exited - the operator asked to be told when something changed and was handed a
    /// snapshot instead, with nothing saying so. Somebody leaving that in a scheduled task believes
    /// they have a live watch and has a report from the moment it ran.
    ///
    /// That is exactly the failure this class already documents fixing for a second verb and for a
    /// misspelled option: an argument that changes what the operator asked for must not be silently
    /// dropped. It was fixed for the two cases where the argument was wrong, and missed for the one
    /// where the argument is right and the verb cannot do it.
    ///
    /// The message names the verbs that do support it, because "unsupported" without "here is where
    /// it works" sends somebody back to the help text to find out.
    /// </remarks>
    public static string? FirstUnsupportedOption(IReadOnlyList<string> args, string verb)
    {
        ArgumentNullException.ThrowIfNull(args);

        return HasOption(args, "--watch") && !WatchableVerbs.Contains(verb)
            ? "--watch"
            : HasOption(args, "--history") && !HistoryVerbs.Contains(verb)
            ? "--history"
            : HasOption(args, DaysOption) && !UsageVerb.Equals(verb, StringComparison.OrdinalIgnoreCase)
            ? DaysOption
            : HasOption(args, SaveOption) && !ReferenceVerb.Equals(verb, StringComparison.OrdinalIgnoreCase)
            ? SaveOption
            : ExportOptions.FirstOrDefault(option => HasOption(args, option)
                && (HasOption(args, "--watch") || VerbsWithoutAReport.Contains(verb)));
    }

    /// <summary>The verbs that honour <c>--history</c>.</summary>
    private static readonly HashSet<string> HistoryVerbs = new(StringComparer.OrdinalIgnoreCase)
    {
        "av", "avmonitor",
    };

    /// <summary>The verbs an option works with, for the usage message that refuses it elsewhere.</summary>
    public static string VerbsSupporting(string option) =>
        "--history".Equals(option, StringComparison.OrdinalIgnoreCase) ? "av"
        : DaysOption.Equals(option, StringComparison.OrdinalIgnoreCase) ? UsageVerb
        : SaveOption.Equals(option, StringComparison.OrdinalIgnoreCase) ? ReferenceVerb
        : ExportOptions.Contains(option, StringComparer.OrdinalIgnoreCase)
        ? "every command that prints a report and ends"
        : WatchableVerbList;

    /// <summary>The verb that reports network usage, and the only one <c>--days</c> works with.</summary>
    public const string UsageVerb = "usage";

    /// <summary>The verb about the remembered state of this computer, and the only one that saves it.</summary>
    public const string ReferenceVerb = "reference";

    /// <summary>Keeps the state of this computer as the reference, replacing the previous one.</summary>
    public const string SaveOption = "--save";

    /// <summary>Writes the report as an HTML file instead of printing it.</summary>
    public const string HtmlOption = "--html";

    /// <summary>Writes the report as a CSV file instead of printing it.</summary>
    public const string CsvOption = "--csv";

    private const string DaysOption = "--days";

    private static readonly string[] ExportOptions = [HtmlOption, CsvOption];

    /// <summary>The verbs that act, serve or diagnose, and make no report that could be written.</summary>
    private static readonly HashSet<string> VerbsWithoutAReport = new(StringComparer.OrdinalIgnoreCase)
    {
        "mcp", "suspend", "resume", "terminate", "restore", "revoke", "register-signature-verb",
        "unregister-signature-verb", "remove-decoys", "firewall-ipc-selftest", "firewall-ipc-readonly",
    };

    /// <summary>
    /// Reads the value that follows an option, and returns the arguments without it: left in place, it
    /// would be taken for a command.
    /// </summary>
    /// <returns>
    /// No value when the option is absent, and not valid when it is there without one, or twice.
    /// </returns>
    public static (IReadOnlyList<string> Arguments, string? Value, bool Valid) ReadValue(
        IReadOnlyList<string> args, string option)
    {
        ArgumentNullException.ThrowIfNull(args);
        var at = args.ToList().FindIndex(argument => argument.Equals(option, StringComparison.OrdinalIgnoreCase));
        if (at < 0)
        {
            return (args, null, true);
        }
        var value = at + 1 < args.Count ? args[at + 1] : null;
        // `--html --json` forgot the file. The next option must stay an option.
        if (string.IsNullOrWhiteSpace(value) || value.StartsWith('-'))
        {
            return (args, null, false);
        }
        var rest = args.Where((_, index) => index != at + 1).ToList();
        var once = rest.Count(argument => argument.Equals(option, StringComparison.OrdinalIgnoreCase)) == 1;
        return (rest, once ? value : null, once);
    }

    /// <summary>Reads <c>--days N</c>, as <see cref="ReadValue"/> does.</summary>
    /// <returns>No days when the value is missing, repeated, not a number or outside the history.</returns>
    public static (IReadOnlyList<string> Arguments, int? Days) ReadDays(IReadOnlyList<string> args)
    {
        var (rest, value, valid) = ReadValue(args, DaysOption);
        return valid && value is null
            ? (rest, Adapters.DefaultUsageDays)
            : int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var days)
                && days is >= 1 and <= UsagePeriod.MaxDays
            ? (rest, days)
            : (rest, null);
    }

    /// <summary>
    /// Whether both the live watch and the recorded past are asked for. Either one winning would drop
    /// the other without a word, so the caller refuses.
    /// </summary>
    public static bool AsksForHistoryAndWatch(IReadOnlyList<string> args) =>
        HasOption(args, "--watch") && HasOption(args, "--history");

    /// <summary>The verbs <c>--watch</c> works with, for a usage message that helps.</summary>
    public static string WatchableVerbList =>
        string.Join(", ", WatchableVerbs.Where(verb => verb != "avmonitor").Order(StringComparer.Ordinal));

    /// <summary>
    /// The verbs after the first, which earlier versions silently ignored:
    /// <c>winsight persistence extensions</c> ran a persistence scan and said nothing about the
    /// second word, so an operator got a report for a tool they did not ask about.
    /// </summary>
    public static IReadOnlyList<string> ExtraVerbs(IReadOnlyList<string> args, string commandVerb)
    {
        ArgumentNullException.ThrowIfNull(args);
        var verbs = args.Where(argument => !argument.StartsWith('-')).ToList();
        var index = verbs.FindIndex(verb =>
            verb.Equals(commandVerb, StringComparison.OrdinalIgnoreCase));
        return index < 0 ? [] : verbs.Skip(index + 1).ToList();
    }

    /// <summary>
    /// The exit-code table, rendered for <c>--help</c> and the documentation.
    /// </summary>
    /// <remarks>
    /// <b>Code 11 is qualified rather than listed plainly.</b> Nothing a documented verb can do
    /// returns it: the producers are <c>firewall-ipc-selftest</c> and <c>firewall-ipc-readonly</c>, diagnostics deliberately
    /// absent from this catalogue. Listing it beside the codes a scan actually returns told a
    /// reader to handle a case they would never meet, which is the same kind of untrue documentation
    /// this table exists to replace - a help text describing behaviour the binary does not have.
    /// </remarks>
    public static string ExitCodeTable =>
        $"""
        Exit codes
          {Clean}   nothing notable found
          {Notable}   something notable was found (the scan succeeded)
          {UsageError}   usage error: unknown command, argument or option
          {ObservationFailed}  an observation could not be made (live ETW unavailable, no reference saved)
          {ServiceUnavailable}  the firewall service could not be reached
              (firewall-ipc-selftest / firewall-ipc-readonly only; no scanner returns this)
          {UnexpectedFailure}  the scan failed unexpectedly
          {ObservationIncomplete}  live observation completed with lost events

        Findings are 0 and 1; failures are 10 and above, so `if ($LASTEXITCODE -ge 10)`
        distinguishes "could not look" from "looked and found something".
        """;
}
