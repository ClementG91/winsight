using System.Text.RegularExpressions;

using WinSight.Application;
using WinSight.Attribution;
using WinSight.Core;
using WinSight.NetMonitor;
using WinSight.Persistence;
using WinSight.Ransomware;
using WinSight.Reporting;
using WinSight.Response;

using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>Recorded alerts, built by the code that writes them, then shown in each language.</summary>
[Collection(LocalizationCollection.Name)]
public sealed partial class AlertTextTests
{
    private const string Program = @"C:\Program Files\Contoso\updater.exe";
    private static readonly DateTimeOffset At = new(2026, 12, 17, 9, 0, 0, TimeSpan.Zero);

    private static readonly AttributionHealth Watching = new(true, 0, 0, 0, 0, Refused: false);

    public static TheoryData<string> Languages => ["en", "fr", "es"];

    [Theory]
    [InlineData("en", "Guardian/Service or driver", "[Signature valid] - program behind it unknown (identification off)")]
    [InlineData("fr", "Guardian/Service ou pilote", "[Signature valide] - programme à l’origine inconnu (identification inactive)")]
    [InlineData("es", "Guardian/Servicio o controlador", "[Firma válida] - programa de origen desconocido (identificación inactiva)")]
    public void AGuardianAlertReadsInTheLanguage(string language, string title, string end) => In(language, text =>
    {
        var shown = Show("Guardian", "Service", PersistenceMonitorPresenter.AlertDetail(Arrival()), text);

        Assert.Equal(title, shown.Title);
        Assert.Contains($"Contoso Updater — {Program}", shown.Detail);
        Assert.EndsWith(end, shown.Detail);
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void EveryReasonForAnUnknownAuthorIsTranslated(string language) => In(language, text =>
    {
        AttributionHealth?[] states =
        [
            null, Watching, Watching with { Running = false }, Watching with { Refused = true },
            .. Enum.GetValues<EtwFailureCode>().Where(code => code != EtwFailureCode.None).Select(code => Watching with { Failure = code }),
        ];
        Assert.All(states, state => NoEnglishLeft(
            Show("Guardian", "Service", PersistenceMonitorPresenter.AlertDetail(Arrival(), health: state), text), text));
        Assert.Equal(
            $"x - {text["AlertAuthorIncomplete"]}",
            AlertText.Detail("Guardian", "Service", "x — author unknown (attribution coverage incomplete (4 ETW event(s) lost))", text));
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void EveryVerdictAndEverySuspiciousCommandIsTranslated(string language) => In(language, text =>
    {
        foreach (var status in Enum.GetValues<PersistenceStatus>())
        {
            var recorded = PersistenceMonitorPresenter.StatusLabel(status);
            Assert.Equal($"a — b  [{text[$"PersistenceStatus{status}"]}]", AlertText.Detail("Guardian", "RunKey", $"a — b [{recorded}]", text));
            foreach (var abuse in Enum.GetValues<InterpreterAbuse>().Where(abuse => abuse != InterpreterAbuse.None))
            {
                Assert.Equal(
                    $"a — b  [{text[$"PersistenceStatus{status}"]}; {text[$"PersistenceAbuse{abuse}"]}]",
                    AlertText.Detail("Guardian", "RunKey", $"a — b [{recorded}; {InterpreterAbuseTriage.Describe(abuse)}]", text));
            }
        }
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void AnItemThatWasNotAnnouncedSaysWhy(string language) => In(language, text =>
    {
        var detail = PersistenceMonitorPresenter.AlertDetail(Arrival());
        var rule = Guid.NewGuid();

        var allowed = Show("Guardian", "RunKey", PersistenceMonitorPresenter.SuppressedDetail(detail, rule), text);
        Assert.EndsWith(text.Format("AlertAllowedByRule", rule), allowed.Detail);
        NoEnglishLeft(allowed, text);

        var own = Show("Guardian", "RunKey", PersistenceMonitorPresenter.OwnEntryDetail(detail), text);
        Assert.EndsWith(text["AlertOwnStart"], own.Detail);
        NoEnglishLeft(own, text);
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void TheProgramBehindAnAlertIsNamed(string language) => In(language, text =>
    {
        var writer = new WriteObservation(At, 4242, Program, "HKLM");
        Assert.Equal(
            $"x - {text.Format("AlertWrittenBy", Program, 4242)}",
            AlertText.Detail("Guardian", "RunKey", AttributionNote.Describe("x", writer, Watching), text));

        var nameOnly = writer with { ExecutablePath = "powershell.exe", PathIsExact = false };
        Assert.Equal(
            $"x - {text.Format("AlertWrittenByNameOnly", "powershell.exe", 4242)}",
            AlertText.Detail("Guardian", "RunKey", AttributionNote.Describe("x", nameOnly, Watching), text));
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void ItemsReadForTheFirstTimeAreExplainedAndNamed(string language) => In(language, text =>
    {
        var entries = Enumerable.Range(1, 22).Select(index => Entry($"Task {index}") with { Source = "Scheduled Tasks" }).ToArray();
        var alert = GuardianHost.CoverageGainAlert(new PersistenceCoverageGain(At, entries));

        var shown = Show(alert.Source, alert.Kind, alert.Detail, text);

        Assert.Contains(text.Format("AlertCoverageGain", 22, text["PersistenceVectorScheduledTask"]), shown.Detail);
        Assert.Contains($"{text["PersistenceVectorService"]}/Task 1 — {Program}", shown.Detail);
        Assert.EndsWith(text.Format("AlertMoreItems", 2), shown.Detail);
        Assert.Equal($"Guardian/{text["AlertKindCoverageGain"]}", shown.Title);
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void ARansomwareAlertReadsInTheLanguage(string language) => In(language, text =>
    {
        foreach (var kind in Enum.GetValues<RansomwareSignalKind>())
        {
            var shown = Show("Ransomware", kind.ToString(), RansomwarePresenter.AlertDetail(kind, @"C:\Users\x\Documents\a.docx"), text);
            Assert.EndsWith($@" - C:\Users\x\Documents\a.docx - {text["AlertAuthorOff"]}", shown.Detail);
            Assert.DoesNotContain(kind.ToString(), shown.Title);
        }

        var suspect = new RansomwareSuspect(new ProcessIdentity(77, 1, Program, new string('A', 64)), "updater.exe", SuspectEvidence.HoldsTheFile);
        var search = new RansomwareSearch([suspect], null);
        Assert.Equal(
            $"{Program} (pid 77) - {text["RansomwareEvidenceHoldsTheFile"]}",
            AlertText.Detail("Ransomware", "Suspects", search.JournalDetail!, text));
        Assert.Equal(
            text.Format("AlertAlreadyEnded", "a.exe"),
            AlertText.Detail("Ransomware", "Suspects", new RansomwareSearch([], "a.exe").JournalDetail!, text));
    });

    /// <summary>A name is data. Only the end of the line, which WinSight writes, is translated.</summary>
    [Fact]
    public void AProgramThatImitatesOurWordsKeepsItsName() => In("fr", text =>
    {
        const string name = "evil — author unknown (attribution not running) [signature valid]";
        var detail = PersistenceMonitorPresenter.AlertDetail(Arrival(name));

        Assert.StartsWith(name + " — ", AlertText.Detail("Guardian", "Service", detail, text));
        Assert.Equal("something else", AlertText.Detail("Guardian", "Service", "something else", text));
        Assert.Equal("", AlertText.Detail("Guardian", "Service", "", text));
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void EveryStartupLocationTheScanNamesIsTranslated(string language) => In(language, text =>
    {
        foreach (var surface in PersistenceScanner.DefaultEnumerators().Select(enumerator => enumerator.Surface).Distinct())
        {
            var shown = AlertText.StartupLocations(surface, text);
            Assert.True(
                shown == text["PersistenceOtherAccounts"]
                    || Enum.GetValues<AutostartVector>().Any(vector => shown == text[$"PersistenceVector{vector}"]),
                $"{surface} is shown as recorded.");
        }
    });

    [Theory]
    [MemberData(nameof(Languages))]
    public void EveryConnectionStateHasAPlainName(string language) => In(language, text =>
    {
        for (uint state = 1; state <= 12; state++)
        {
            Assert.NotEqual(text["UnknownValue"], AlertText.ConnectionState(NativeConnectionReader.TcpStateName(state), text));
        }
        Assert.Equal(text["UnknownValue"], AlertText.ConnectionState(NativeConnectionReader.TcpStateName(99), text));
    });

    private static FindingPresentation Show(string source, string kind, string detail, LocalizationManager text) =>
        DashboardFindingPresenter.Present(
            "alerts",
            new ReportItem(Severity.Notable, "", "", new Dictionary<string, string?>
            {
                ["source"] = source,
                ["kind"] = kind,
                ["detail"] = detail,
                ["time"] = "2026-12-17T09:00:00.0000000+00:00",
            }),
            text);

    private static void NoEnglishLeft(FindingPresentation shown, LocalizationManager text)
    {
        if (text.CurrentCode != "en")
        {
            Assert.DoesNotMatch(RecordedWords(), shown.Title + shown.Detail);
        }
    }

    [GeneratedRegex("unknown|attribution|announced|allowed by|signature valid\\b|winsight revoke|ETW", RegexOptions.IgnoreCase)]
    private static partial Regex RecordedWords();

    private static AutostartEntry Entry(string name) => new(
        AutostartVector.Service, name, "HKLM", Program, Program, Program, ImageResolutionStatus.Present,
        new SignatureVerdict(SignatureState.SignedTrusted, "CN=Contoso"));

    private static PersistenceEvent Arrival(string name = "Contoso Updater")
    {
        var entry = Entry(name);
        return new PersistenceEvent(PersistenceIdentity.FromEntry(entry), entry, At, At, 1);
    }

    private static void In(string language, Action<LocalizationManager> body)
    {
        var text = LocalizationManager.Instance;
        var before = text.CurrentCode;
        try
        {
            text.SetCulture(language);
            body(text);
        }
        finally
        {
            text.SetCulture(before);
        }
    }
}
