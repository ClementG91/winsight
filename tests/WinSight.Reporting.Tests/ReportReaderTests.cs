using System.Text;
using System.Text.Json;

using WinSight.Reporting;
using Xunit;

namespace WinSight.Reporting.Tests;

/// <summary>
/// Reading back a report that was saved to a file. The file may have been written by anyone.
/// </summary>
public sealed class ReportReaderTests
{
    [Fact]
    public void WhatWasWrittenIsReadBack()
    {
        var report = new ToolReport("hosts", "1 entry", [
            new ReportItem(Severity.Notable, "é → b", "detail", new Dictionary<string, string?>
            {
                ["hostname"] = "é",
                ["reason"] = null,
            }),
            new ReportItem(Severity.Unverified, "t", "", new Dictionary<string, string?>()),
        ]);
        using var writer = new StringWriter();
        ReportRenderer.RenderJson([report], writer);

        var read = Read(writer.ToString());

        Assert.InRange(read.GeneratedAt, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow);
        var back = Assert.Single(read.Reports);
        Assert.Equal(("hosts", "1 entry", 1, 1), (back.Tool, back.Summary, back.NotableCount, back.UnverifiedCount));
        Assert.Equal("é → b", back.Items[0].Title);
        Assert.Equal(report.Items[0].Fields, back.Items[0].Fields);
    }

    /// <summary><c>winsight … &gt; file</c> writes UTF-16 under Windows PowerShell 5.1.</summary>
    [Fact]
    public void AFileWrittenByWindowsPowerShellIsRead()
    {
        using var writer = new StringWriter();
        ReportRenderer.RenderJson([], writer);
        var bytes = Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(writer.ToString())).ToArray();

        Assert.Empty(ReportReader.Read(new MemoryStream(bytes)).Reports);
    }

    /// <summary>A property a later version adds is ignored, as the contract promises.</summary>
    [Fact]
    public void AnUnknownPropertyIsIgnored() =>
        Assert.Empty(Read("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[],"later":{}}""").Reports);

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"schemaVersion":2,"generatedAt":"2026-01-01T00:00:00Z","reports":[]}""")]
    [InlineData("""{"schemaVersion":1,"reports":[]}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z"}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[null]}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[{"tool":"a","summary":"b"}]}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[{"tool":null,"summary":"b","items":[]}]}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[{"tool":"a","summary":"b","items":[null]}]}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[{"tool":"a","summary":"b","items":[{"severity":"info","title":"t","detail":"d","fields":null}]}]}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[{"tool":"a","summary":"b","items":[{"severity":7,"title":"t","detail":"d","fields":{}}]}]}""")]
    [InlineData("""{"schemaVersion":1,"generatedAt":"2026-01-01T00:00:00Z","reports":[{"tool":"a","summary":"b","items":[{"severity":"info","title":"t","detail":"d","fields":{"a":{}}}]}]}""")]
    public void AnythingElseIsRefused(string content) =>
        Assert.ThrowsAny<JsonException>(() => Read(content));

    private static ReportEnvelope Read(string content) =>
        ReportReader.Read(new MemoryStream(Encoding.UTF8.GetBytes(content)));
}
