using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinSight.Reporting;

/// <summary>
/// Reads back what <see cref="ReportRenderer.RenderJson"/> wrote.
/// </summary>
/// <remarks>
/// The content is untrusted: a saved report can have been edited or written by anyone. Nothing here
/// runs or resolves what it says, and whoever displays it neutralises it as it does a fresh scan. The
/// caller bounds the size, which is also what bounds the number of items.
/// </remarks>
public static class ReportReader
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false) },
    };

    /// <exception cref="JsonException">This is not a report this version can read.</exception>
    public static ReportEnvelope Read(Stream content)
    {
        ArgumentNullException.ThrowIfNull(content);
        // A StreamReader rather than the stream itself: `winsight … > file` writes UTF-16 under
        // Windows PowerShell 5.1, and the byte order mark says so.
        using var reader = new StreamReader(content, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        var envelope = JsonSerializer.Deserialize<ReportEnvelope>(reader.ReadToEnd(), Options)
            ?? throw new JsonException("The file holds no report.");
        if (envelope.SchemaVersion != ReportEnvelope.CurrentSchemaVersion)
        {
            throw new JsonException($"This report uses schema version {envelope.SchemaVersion}, "
                + $"and this version of WinSight reads {ReportEnvelope.CurrentSchemaVersion}.");
        }
        // Nullable annotations are not enforced inside a collection.
        if (envelope.Reports.Any(report => report is null || report.Items.Any(item => item is null)))
        {
            throw new JsonException("The report has an empty entry.");
        }
        return envelope;
    }
}
