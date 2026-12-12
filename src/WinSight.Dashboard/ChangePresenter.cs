using WinSight.Application;
using WinSight.Reporting;

namespace WinSight.Dashboard;

/// <summary>
/// Puts a comparison in the language of the dashboard. What an item is called and says is left to the
/// presenter of the check it comes from.
/// </summary>
internal static class ChangePresenter
{
    public static FindingPresentation Present(ReportItem item, LocalizationManager text)
    {
        var tool = Field(item, "tool") ?? string.Empty;
        var label = DashboardTools.ForReport(tool)?.Label ?? tool;
        if (Field(item, "change") is not { } change)
        {
            return Note(item, label, text);
        }

        var presented = DashboardFindingPresenter.Present(
            tool, item with { Title = Field(item, "item") ?? item.Title }, text);
        return new FindingPresentation(
            text.Format("ChangeTitle", text.GetOrFallback($"Change{Pascal(change)}", change), label, presented.Title),
            change == "modified" ? Differences(item, tool, text) : presented.Detail);
    }

    private static FindingPresentation Note(ReportItem item, string label, LocalizationManager text) =>
        Field(item, "kind") switch
        {
            SystemReference.UnavailableKind => new FindingPresentation(
                text[Field(item, "reason") == "missing" ? "ReferenceNone" : "ReferenceUnusable"],
                text["ReferenceNeeded"]),
            ReportComparison.Coverage => new FindingPresentation(
                text.Format("ChangeIncompleteTitle", label),
                text[Field(item, "incomplete") switch
                {
                    "before" => "ChangeIncompleteBefore",
                    "after" => "ChangeIncompleteAfter",
                    _ => "ChangeIncompleteBoth",
                }]),
            _ => new FindingPresentation(label, text["ChangeNotCompared"]),
        };

    private static string Differences(ReportItem item, string tool, LocalizationManager text) => string.Join(
        "; ",
        (Field(item, "changedFields") ?? string.Empty).Split(", ", StringSplitOptions.RemoveEmptyEntries)
            .Select(name => text.Format(
                "ChangeValue",
                text.GetOrFallback($"ChangeField{Pascal(name)}", name),
                Value(tool, name, Field(item, ReportComparison.PreviousPrefix + Pascal(name)), text),
                name == "severity" ? Severity(item.Severity.ToString(), text) : Value(tool, name, Field(item, name), text))));

    private static string Value(string tool, string name, string? value, LocalizationManager text)
    {
        if (string.IsNullOrEmpty(value))
        {
            return text["ChangeNoValue"];
        }
        // The verdicts the other views already translate. Everything else is a value of the machine.
        var resource = (tool, name) switch
        {
            (_, "severity") => null,
            (_, "signature") => "SignatureState",
            (_, "status") => "PersistenceStatus",
            (_, "commandLineConcern") => "PersistenceAbuse",
            (_, "exposure") => "HijackExposure",
            ("input", "concern") => "InputConcern",
            ("drivers", "concern") => "DriverConcern",
            ("remote", "concern") => "RemoteAccessConcern",
            ("remote", "configured") => "RemoteConfigured_",
            ("remote", "state") => "RemoteState_",
            _ => string.Empty,
        };
        return resource switch
        {
            null => Severity(value, text),
            "" => value,
            _ => text.GetOrFallback(resource + value, value),
        };
    }

    private static string Severity(string severity, LocalizationManager text) =>
        text[Enum.TryParse<Severity>(severity, ignoreCase: true, out var parsed)
            ? parsed switch
            {
                Reporting.Severity.Notable => "NotableSeverity",
                Reporting.Severity.Unverified => "UnverifiedSeverity",
                _ => "InfoSeverity",
            }
            : "InfoSeverity"];

    private static string Pascal(string name) => char.ToUpperInvariant(name[0]) + name[1..];

    private static string? Field(ReportItem item, string name) => item.Fields.GetValueOrDefault(name);
}
