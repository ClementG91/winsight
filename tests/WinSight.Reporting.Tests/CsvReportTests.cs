using WinSight.Reporting;
using Xunit;

namespace WinSight.Reporting.Tests;

/// <summary>The table a spreadsheet opens, made of values an attacker may have chosen.</summary>
public sealed class CsvReportTests
{
    [Fact]
    public void EveryItemIsARowUnderTheUnionOfTheFields()
    {
        var csv = CsvReport.Render([
            Report("hosts", Item("a", ("ip", "1.1.1.1"), ("reason", null))),
            Report("dns", Item("b", ("type", "A"))),
        ]);

        Assert.Equal(
            "\"tool\",\"severity\",\"title\",\"detail\",\"ip\",\"reason\",\"type\"\r\n"
            + "\"hosts\",\"notable\",\"a\",\"d\",\"1.1.1.1\",\"\",\"\"\r\n"
            + "\"dns\",\"notable\",\"b\",\"d\",\"\",\"\",\"A\"\r\n",
            csv);
    }

    [Theory]
    [InlineData("=1+1")]
    [InlineData("+1")]
    [InlineData("-1")]
    [InlineData("@SUM(A1)")]
    [InlineData("  =1+1")]
    [InlineData("＝1")]
    [InlineData("＋1")]
    [InlineData("－1")]
    [InlineData("＠a")]
    public void ACellThatWouldStartAFormulaIsText(string value) =>
        Assert.Contains($",\"'{value}\",", CsvReport.Render([Report("t", Item(value))]), StringComparison.Ordinal);

    [Theory]
    [InlineData("\t=1", "\"\\t=1\"")]
    [InlineData("\r\n=1", "\"\\r\\n=1\"")]
    [InlineData("a\",=1", "\"a\"\",=1\"")]
    [InlineData("   ", "\"   \"")]
    [InlineData("", "\"\"")]
    public void NothingLeavesItsCell(string value, string cell) =>
        Assert.Contains($"\"notable\",{cell},\"d\"", CsvReport.Render([Report("t", Item(value))]), StringComparison.Ordinal);

    /// <summary><c>Import-Csv</c> refuses a table that has the same column twice.</summary>
    [Fact]
    public void AFieldNamedLikeAColumnGetsAnotherName() =>
        Assert.StartsWith(
            "\"tool\",\"severity\",\"title\",\"detail\",\"field:Detail\",\"field:tool\"\r\n",
            CsvReport.Render([Report("t", Item("a", ("tool", "x"), ("Detail", "y")))]),
            StringComparison.Ordinal);

    [Fact]
    public void TheSeparatorIsTheOneAskedFor() =>
        Assert.StartsWith("\"tool\";\"severity\";", CsvReport.Render([], ";"), StringComparison.Ordinal);

    private static ToolReport Report(string tool, params ReportItem[] items) => new(tool, "s", items);

    private static ReportItem Item(string title, params (string Name, string? Value)[] fields) =>
        new(Severity.Notable, title, "d", fields.ToDictionary(field => field.Name, field => field.Value));
}
