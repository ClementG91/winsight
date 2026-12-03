using System.Text.Json;

using WinSight.Core;
using WinSight.Reporting;

namespace WinSight.Application;

/// <summary>
/// Opens a report somebody saved. Its path and its content are both untrusted.
/// </summary>
public static class SavedReportFile
{
    /// <summary>The largest file read. Every check of a busy computer together is a few megabytes.</summary>
    internal const long MaxBytes = 32 * 1024 * 1024;

    /// <summary>
    /// Reads the report at <paramref name="path"/>: an ordinary file on a local drive, never through a
    /// link, a share or a device.
    /// </summary>
    /// <returns>No report, and why, in words for the operator.</returns>
    public static (ReportEnvelope? Report, string? Error) Read(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        using var file = AutomaticFileAccess.TryAcquireReplaceableRead(path);
        if (file is not { IsDirectory: false })
        {
            return (null, "it is not a readable file on a local drive");
        }
        if (file.Length > MaxBytes)
        {
            return (null, $"it is larger than {MaxBytes / 1024 / 1024} MB");
        }
        try
        {
            using var content = file.OpenRead();
            return (ReportReader.Read(content), null);
        }
        catch (JsonException)
        {
            // The parser's message quotes the content, which is somebody else's text.
            return (null, "it is not a WinSight JSON report this version can read");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"it could not be read ({ex.GetType().Name})");
        }
    }
}
