using System.Text;

using WinSight.Reporting;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>The remembered state of a computer, saved reports and exported files.</summary>
public sealed class SystemReferenceTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("winsight-reference").FullName;
    private readonly List<string> _scanned = [];
    private ReportItem[] _hosts = [Host("a.example")];

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Fact]
    public void WithoutAReferenceNothingIsScannedAndThatIsSaid()
    {
        var changes = Reference().Changes();

        Assert.Empty(_scanned);
        Assert.True(SystemReference.IsUnavailable(changes));
        Assert.Equal("no reference saved yet; nothing was compared", changes.Summary);
        var line = Assert.Single(changes.Items);
        Assert.Equal((Severity.Unverified, "missing"), (line.Severity, line.Fields["reason"]));
        Assert.Equal("no reference saved yet", Reference().Describe().Summary);
    }

    [Fact]
    public void WhatWasSavedIsDescribedAndComparedWithTheComputerNow()
    {
        var saved = Reference().Save();

        Assert.NotNull(saved);
        Assert.Equal(SystemReference.Commands, _scanned);
        Assert.Contains($"{SystemReference.Commands.Count} check(s)", saved.Summary, StringComparison.Ordinal);
        Assert.Contains(saved.Items, item =>
            item.Title == "hosts" && item.Detail == "1 item(s), 0 flagged" && item.Fields["itemCount"] == "1");
        Assert.False(SystemReference.IsUnavailable(saved));
        Assert.Empty(Reference().Changes().Items);

        _hosts = [Host("a.example"), Host("b.example"), Host("c.example") with { Severity = Severity.Notable }];

        Assert.Equal(2, Reference().Changes().Items.Count);
        var flagged = Assert.Single(Reference().Changes(flaggedOnly: true).Items);
        Assert.Equal("added: hosts, c.example", flagged.Title);
        Assert.Contains("2 added", Reference().Changes(flaggedOnly: true).Summary, StringComparison.Ordinal);
    }

    /// <summary>Looking must never move the reference: the next look would find nothing.</summary>
    [Fact]
    public void ReadingChangesNeverWritesTheReference()
    {
        Reference().Save();
        var before = File.ReadAllBytes(ReferencePath);
        _hosts = [];

        Reference().Changes();
        Reference().Describe();

        Assert.Equal(before, File.ReadAllBytes(ReferencePath));
    }

    [Fact]
    public void AStoppedSaveKeepsThePreviousReference()
    {
        Reference().Save();
        var before = File.ReadAllBytes(ReferencePath);
        using var stop = new CancellationTokenSource();
        var stopping = new SystemReference(ReferencePath, (command, _) =>
        {
            stop.Cancel();
            return new ToolReport(command, "s", []);
        });

        Assert.Throws<OperationCanceledException>(() => stopping.Save(cancellationToken: stop.Token));

        Assert.Equal(before, File.ReadAllBytes(ReferencePath));
    }

    [Fact]
    public void ADamagedReferenceIsNotTakenForAnAbsentOne()
    {
        File.WriteAllText(ReferencePath, "{");

        var changes = Reference().Changes();

        Assert.True(SystemReference.IsUnavailable(changes));
        Assert.Equal("unreadable", changes.Items[0].Fields["reason"]);
        Assert.Empty(_scanned);
    }

    [Fact]
    public void ProgressGoesFromNothingToEverything()
    {
        var steps = new List<ScanProgress>();

        Reference().Save(new Immediate(steps.Add));

        Assert.Equal((0, "persistence"), (steps[0].Percent, steps[0].Command));
        Assert.Equal(100, steps[^1].Percent);
        Assert.Equal(steps.Select(step => step.Percent).Order(), steps.Select(step => step.Percent));
    }

    [Fact]
    public void EveryCheckOfTheReferenceCanBeCompared() =>
        Assert.Empty(SystemReference.Commands.Except(ReportComparison.Commands));

    [Fact]
    public void ASavedReportIsReadOnlyWhenItIsAnOrdinaryLocalFileOfAReasonableSize()
    {
        var report = Write("report.json", """{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[]}""");
        var huge = Path.Combine(_folder, "huge.json");
        using (var file = File.Create(huge))
        {
            file.SetLength(SavedReportFile.MaxBytes + 1);
        }

        Assert.NotNull(SavedReportFile.Read(report).Report);
        Assert.Contains("larger than 32 MB", SavedReportFile.Read(huge).Error, StringComparison.Ordinal);
        Assert.Contains("not a WinSight JSON report", SavedReportFile.Read(Write("b.json", "<evil>")).Error, StringComparison.Ordinal);
        Assert.Contains("not a readable file", SavedReportFile.Read(_folder).Error, StringComparison.Ordinal);
        Assert.Contains("not a readable file", SavedReportFile.Read(Path.Combine(_folder, "no.json")).Error, StringComparison.Ordinal);
        Assert.Contains("not a readable file", SavedReportFile.Read(@"\\localhost\c$\report.json").Error, StringComparison.Ordinal);
        Assert.Contains("not a readable file", SavedReportFile.Read(@"\\.\NUL").Error, StringComparison.Ordinal);
    }

    /// <summary>The content of a refused file is somebody else's text, and a parser quotes it.</summary>
    [Fact]
    public void ARefusedReportIsNotQuoted() =>
        Assert.DoesNotContain("evil", SavedReportFile.Read(Write("b.json", "{\"evil\":")).Error, StringComparison.Ordinal);

    [Fact]
    public void AnExportNeverReplacesAFile()
    {
        var existing = Write("existing.csv", "mine");
        var free = Path.Combine(_folder, "new.csv");

        Assert.Null(ReportExport.NewLocalFile(existing));
        Assert.Null(ReportExport.NewLocalFile(Path.Combine(_folder, "absent", "new.csv")));
        Assert.Null(ReportExport.NewLocalFile(@"\\localhost\c$\new.csv"));
        Assert.Equal(free, ReportExport.NewLocalFile(free));
        Assert.False(ReportExport.TryWrite(existing, [1]));
        Assert.True(ReportExport.TryWrite(free, ReportExport.Csv([])));
        Assert.Equal("mine", File.ReadAllText(existing));
    }

    /// <summary>Without the mark, a spreadsheet reads the accents of a path as something else.</summary>
    [Fact]
    public void ACsvFileSaysThatItIsUtf8()
    {
        var csv = ReportExport.Csv([new ToolReport("hosts", "s", [Host("é")])], ";");

        Assert.Equal([0xEF, 0xBB, 0xBF], csv[..3]);
        Assert.Contains("\"hosts\";\"info\";\"é\"", Encoding.UTF8.GetString(csv), StringComparison.Ordinal);
    }

    [Fact]
    public void AnHtmlFileIsAWholePage()
    {
        var html = Encoding.UTF8.GetString(ReportExport.Html([], DateTimeOffset.UtcNow));

        Assert.StartsWith("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.EndsWith("</html>\n", html, StringComparison.Ordinal);
    }

    /// <summary>The hosts file is the fastest check, and reading it twice in a row gives the same thing.</summary>
    [Fact]
    public void WithOneReportTheSameChecksRunAgain()
    {
        var hosts = Adapters.Run("hosts", allowNetworkLookups: false);
        var older = ReportEnvelope.For([hosts, new ToolReport("dns", "s", [])]);

        var changes = Adapters.Diff(older, newer: null, allowNetworkLookups: false);

        Assert.Equal("notComparable", Assert.Single(changes.Items).Fields["kind"]);
        Assert.Empty(Adapters.Diff(older, older, flaggedOnly: true).Items);
    }

    private string ReferencePath => Path.Combine(_folder, "reference.json");

    private SystemReference Reference() => new(ReferencePath, (command, _) =>
    {
        _scanned.Add(command);
        return new ToolReport(
            command switch { "av" => "camera-mic", "certs" => "certificates", _ => command },
            "s",
            command == "hosts" ? _hosts : []);
    });

    private string Write(string name, string content)
    {
        var path = Path.Combine(_folder, name);
        File.WriteAllText(path, content);
        return path;
    }

    private static ReportItem Host(string name) =>
        new(Severity.Info, name, "", new Dictionary<string, string?> { ["hostname"] = name, ["ip"] = "0.0.0.0" });

    private sealed class Immediate(Action<ScanProgress> report) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => report(value);
    }
}
