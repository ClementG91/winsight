using WinSight.Application;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The command line's contract with whatever is invoking it, which the README says is a scheduled
/// task.
/// </summary>
/// <remarks>
/// <b>Two ways it lied.</b> Exit code 1 meant both "something notable was found" and "the scan could
/// not run": a live ETW pump that ended unexpectedly returned 1 exactly as a scan that found a rogue
/// Run key does, so nothing automating WinSight could tell a finding from a broken observation. And
/// no option was ever validated - <c>--jsonn</c> silently produced human output, which downstream is
/// an empty parse rather than an error.
/// </remarks>
public sealed class CliContractTests
{
    /// <summary>
    /// Findings stay in 0/1 and failures start at 10, so a caller that only tests for non-zero is
    /// unaffected while one that wants the distinction can have it.
    /// </summary>
    [Fact]
    public void FindingsAndFailuresOccupySeparateRanges()
    {
        Assert.Equal(0, CliContract.Clean);
        Assert.Equal(1, CliContract.Notable);
        Assert.Equal(2, CliContract.UsageError);
        Assert.True(CliContract.ObservationFailed >= 10);
        Assert.True(CliContract.ServiceUnavailable >= 10);
        Assert.True(CliContract.UnexpectedFailure >= 10);
    }

    [Fact]
    public void EveryFailureCodeIsDistinct()
    {
        int[] codes =
        [
            CliContract.Clean, CliContract.Notable, CliContract.UsageError,
            CliContract.ObservationFailed, CliContract.ServiceUnavailable,
            CliContract.UnexpectedFailure,
        ];

        Assert.Equal(codes.Length, codes.Distinct().Count());
    }

    [Theory]
    [InlineData("--jsonn")]
    [InlineData("--flaged")]
    [InlineData("-j")]
    [InlineData("--verbose")]
    public void AMisspeltOptionIsRejectedRatherThanIgnored(string option) =>
        Assert.Equal(option, CliContract.FirstUnknownOption(["persistence", option]));

    [Theory]
    [InlineData("persistence --json")]
    [InlineData("--flagged --json")]
    [InlineData("av --watch")]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("--version")]
    [InlineData("")]
    public void EveryDocumentedOptionIsAccepted(string commandLine) =>
        Assert.Null(CliContract.FirstUnknownOption(
            commandLine.Split(' ', StringSplitOptions.RemoveEmptyEntries)));

    [Theory]
    [InlineData("--JSON", "--json")]
    [InlineData("--FLAGGED", "--flagged")]
    [InlineData("--WATCH", "--watch")]
    [InlineData("--HELP", "--help")]
    [InlineData("-H", "-h")]
    [InlineData("--VERSION", "--version")]
    [InlineData("--NO-NETWORK", "--no-network")]
    public void ValidatedOptionsAreAlsoAppliedCaseInsensitively(string supplied, string queried) =>
        Assert.True(CliContract.HasOption(["persistence", supplied], queried));

    /// <summary>The number after <c>--days</c> must never be read as a command, wherever it stands.</summary>
    [Theory]
    [InlineData("usage --days 30", 30, "usage --days")]
    [InlineData("--DAYS 1 usage --json", 1, "--DAYS usage --json")]
    [InlineData("usage", 7, "usage")]
    [InlineData("usage --days 60", 60, "usage --days")]
    public void DaysAreReadAndTheirValueIsNotACommand(string commandLine, int days, string rest)
    {
        var (arguments, read) = CliContract.ReadDays(commandLine.Split(' '));

        Assert.Equal(days, read);
        Assert.Equal(rest.Split(' '), arguments);
    }

    [Theory]
    [InlineData("usage --days")]
    [InlineData("usage --days 0")]
    [InlineData("usage --days 61")]
    [InlineData("usage --days -3")]
    [InlineData("usage --days week")]
    [InlineData("usage --days 7.5")]
    [InlineData("usage --days --json")]
    [InlineData("usage --days 7 --days 8")]
    [InlineData("usage --days 99999999999")]
    public void DaysThatMakeNoSenseAreRefused(string commandLine) =>
        Assert.Null(CliContract.ReadDays(commandLine.Split(' ')).Days);

    [Fact]
    public void DaysWorkWithUsageOnly()
    {
        Assert.Equal("--days", CliContract.FirstUnsupportedOption(["persistence", "--days"], "persistence"));
        Assert.Null(CliContract.FirstUnsupportedOption(["usage", "--days"], "usage"));
        Assert.Equal("usage", CliContract.VerbsSupporting("--days"));
    }

    [Theory]
    [InlineData("hosts --html a.html", "a.html", "hosts --html")]
    [InlineData("--HTML a.html hosts", "a.html", "--HTML hosts")]
    [InlineData("hosts", null, "hosts")]
    public void AnExportFileIsReadAndIsNotACommand(string commandLine, string? file, string rest)
    {
        var (arguments, value, valid) = CliContract.ReadValue(commandLine.Split(' '), CliContract.HtmlOption);

        Assert.True(valid);
        Assert.Equal(file, value);
        Assert.Equal(rest.Split(' '), arguments);
    }

    [Theory]
    [InlineData("hosts --html")]
    [InlineData("hosts --html --json")]
    [InlineData("hosts --html a --html b")]
    public void AnExportWithoutItsFileIsRefused(string commandLine) =>
        Assert.Equal((null, false), Read(commandLine));

    private static (string? Value, bool Valid) Read(string commandLine)
    {
        var (_, value, valid) = CliContract.ReadValue(commandLine.Split(' '), CliContract.HtmlOption);
        return (value, valid);
    }

    /// <summary>An option that would write nothing must not be accepted in silence.</summary>
    [Theory]
    [InlineData("--html", "hosts", null)]
    [InlineData("--csv", "diff", null)]
    [InlineData("--html", "mcp", "--html")]
    [InlineData("--csv", "terminate", "--csv")]
    [InlineData("--CSV", "remove-decoys", "--csv")]
    [InlineData("--save", "reference", null)]
    [InlineData("--save", "changes", "--save")]
    public void SavingAndExportingWorkOnlyWhereTheyMeanSomething(string option, string verb, string? refused)
    {
        Assert.Null(CliContract.FirstUnknownOption([verb, option]));
        Assert.Equal(refused, CliContract.FirstUnsupportedOption([verb, option], verb));
    }

    /// <summary>A live watch never ends, so there is no report to write.</summary>
    [Fact]
    public void ALiveWatchCannotBeExported()
    {
        Assert.Equal("--html", CliContract.FirstUnsupportedOption(["dns", "--watch", "--html"], "dns"));
        Assert.Equal("reference", CliContract.VerbsSupporting("--save"));
        Assert.Equal("every command that prints a report and ends", CliContract.VerbsSupporting("--html"));
    }

    /// <summary>A bare word is a verb, validated by the dispatcher that owns the catalogue.</summary>
    [Fact]
    public void BareWordsAreNotTreatedAsOptions() =>
        Assert.Null(CliContract.FirstUnknownOption(["process", "4242"]));

    /// <summary>
    /// <c>winsight persistence extensions</c> ran a persistence scan and said nothing about the
    /// second word, so the operator got a report for a tool they had not asked about.
    /// </summary>
    [Fact]
    public void ASecondVerbIsSurfacedRatherThanDropped() =>
        Assert.Equal(["extensions"], CliContract.ExtraVerbs(["persistence", "extensions"], "persistence"));

    [Fact]
    public void OneVerbWithOptionsLeavesNothingOver() =>
        Assert.Empty(CliContract.ExtraVerbs(["persistence", "--json", "--flagged"], "persistence"));

    [Fact]
    public void AVerbThatIsNotPresentClaimsNothing() =>
        Assert.Empty(CliContract.ExtraVerbs(["--json"], "all"));

    /// <summary>The published table must actually name every code, or it is documentation drift.</summary>
    [Fact]
    public void TheExitCodeTableNamesEveryCode()
    {
        var table = CliContract.ExitCodeTable;

        foreach (var code in new[]
        {
            CliContract.Clean, CliContract.Notable, CliContract.UsageError,
            CliContract.ObservationFailed, CliContract.ServiceUnavailable,
            CliContract.UnexpectedFailure,
        })
        {
            Assert.Contains(
                code.ToString(System.Globalization.CultureInfo.InvariantCulture),
                table,
                StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// The help text and the contract must agree, since the help text is what an operator reads.
    /// </summary>
    [Fact]
    public void TheHelpTextCarriesTheSameCodes()
    {
        Assert.Contains("Exit codes", CliHelp.Text, StringComparison.Ordinal);
        foreach (var code in new[]
        {
            CliContract.ObservationFailed, CliContract.ServiceUnavailable, CliContract.UnexpectedFailure,
        })
        {
            Assert.Contains(
                $"  {code.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
                CliHelp.Text,
                StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// An option the verb cannot honour is a usage error, not something to drop.
    /// </summary>
    /// <remarks>
    /// <c>--watch</c> was accepted globally and honoured by four verbs, so
    /// <c>winsight persistence --watch</c> ran a one-shot scan, printed it and exited. The operator
    /// asked to be told when something changed and was handed a snapshot, with nothing saying the
    /// word they typed had been dropped - and somebody who leaves that in a scheduled task believes
    /// they have a live watch.
    ///
    /// This class already refuses a second verb and a misspelled option for exactly that reason. It
    /// was fixed where the argument was wrong and missed where the argument is right and the verb
    /// cannot do it.
    /// </remarks>
    [Theory]
    [InlineData("persistence")]
    [InlineData("hosts")]
    [InlineData("processes")]
    [InlineData("firewall")]
    [InlineData("all")]
    public void WatchOnAVerbThatCannotWatchIsAUsageError(string verb) =>
        Assert.Equal("--watch", CliContract.FirstUnsupportedOption([verb, "--watch"], verb));

    [Theory]
    [InlineData("av")]
    [InlineData("avmonitor")]
    [InlineData("attribution")]
    [InlineData("dns")]
    public void WatchOnAVerbThatCanWatchIsAccepted(string verb) =>
        Assert.Null(CliContract.FirstUnsupportedOption([verb, "--watch"], verb));

    [Fact]
    public void AVerbWithoutWatchIsUnaffected() =>
        Assert.Null(CliContract.FirstUnsupportedOption(
            ["persistence", "--json", "--flagged", "--no-network"], "persistence"));

    [Theory]
    [InlineData("av")]
    [InlineData("AvMonitor")]
    public void HistoryIsAcceptedByTheCameraVerbOnly(string verb) =>
        Assert.Null(CliContract.FirstUnsupportedOption([verb, "--history"], verb));

    /// <summary>A verb that ignored the word would print a live scan to somebody who asked for the past.</summary>
    [Theory]
    [InlineData("alerts")]
    [InlineData("dns")]
    [InlineData("all")]
    public void HistoryElsewhereIsAUsageError(string verb)
    {
        Assert.Null(CliContract.FirstUnknownOption([verb, "--history"]));
        Assert.Equal("--history", CliContract.FirstUnsupportedOption([verb, "--HISTORY"], verb));
    }

    [Fact]
    public void EachOptionNamesItsOwnVerbs()
    {
        Assert.Equal("av", CliContract.VerbsSupporting("--history"));
        Assert.Equal(CliContract.WatchableVerbList, CliContract.VerbsSupporting("--watch"));
    }

    /// <summary>The past and the present are two answers; asking for both at once picks neither silently.</summary>
    [Fact]
    public void HistoryAndWatchCannotBeCombined()
    {
        Assert.True(CliContract.AsksForHistoryAndWatch(["av", "--watch", "--history"]));
        Assert.False(CliContract.AsksForHistoryAndWatch(["av", "--watch"]));
        Assert.False(CliContract.AsksForHistoryAndWatch(["av", "--history"]));
    }

    /// <summary>
    /// The message names where the option does work, because "unsupported" on its own sends
    /// somebody back to the help text to find out.
    /// </summary>
    [Fact]
    public void TheWatchableVerbsAreNamedForTheUsageMessage()
    {
        var verbs = CliContract.WatchableVerbList;

        Assert.Contains("av", verbs, StringComparison.Ordinal);
        Assert.Contains("dns", verbs, StringComparison.Ordinal);
        Assert.Contains("attribution", verbs, StringComparison.Ordinal);
        // The alias is not listed twice under two spellings.
        Assert.DoesNotContain("avmonitor", verbs, StringComparison.Ordinal);
    }
}
