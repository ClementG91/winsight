using WinSight.Reporting;

namespace WinSight.Application;

public static partial class Adapters
{
    /// <summary>
    /// What changed from one saved report to another, or to this computer now when there is no other.
    /// </summary>
    /// <param name="older">The report to compare with.</param>
    /// <param name="newer">The report to compare, or null to run the checks of the older one again.</param>
    /// <param name="flaggedOnly">Keeps only the changes that need attention. Both sides are read in full.</param>
    /// <param name="allowNetworkLookups">Whether the checks run again may ask VirusTotal.</param>
    /// <param name="cancellationToken">Stops the checks.</param>
    public static ToolReport Diff(
        ReportEnvelope older,
        ReportEnvelope? newer,
        bool flaggedOnly = false,
        bool allowNetworkLookups = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(older);
        var current = newer?.Reports ?? older.Reports
            .Select(report => ReportComparison.CommandFor(report.Tool))
            .OfType<string>()
            .Distinct()
            .Select(command => Run(command, flaggedOnly: false, allowNetworkLookups, cancellationToken))
            .ToList();
        return ReportComparison.Filter(
            ReportComparison.Compare(older.Reports, older.GeneratedAt, current), flaggedOnly);
    }
}
