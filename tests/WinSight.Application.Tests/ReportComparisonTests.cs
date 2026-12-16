using WinSight.Reporting;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>What two reports taken at different times are said to differ in.</summary>
public sealed class ReportComparisonTests
{
    private const string Trusted = "SignedTrusted";
    private static readonly DateTimeOffset Earlier = new(2026, 11, 1, 8, 0, 0, TimeSpan.Zero);

    [Fact]
    public void TheSameReportTwiceHasNoChange()
    {
        var report = Persistence(Startup("Teams", @"C:\Apps\teams.exe"), Startup("Sync", @"C:\Apps\sync.exe"));

        var changes = Compare(report, report);

        Assert.Empty(changes.Items);
        Assert.Contains("0 added, 0 removed, 0 modified", changes.Summary, StringComparison.Ordinal);
        Assert.Contains("2026-11-01 08:00:00Z", changes.Summary, StringComparison.Ordinal);
    }

    /// <summary>Windows copies each per-user service at each sign-in, under another name.</summary>
    [Fact]
    public void ACopyOfAPerUserServiceIsNotAChangeAfterAnotherSignIn()
    {
        var before = Persistence(UserService("cbdhsvc"), UserService("cbdhsvc_a2ba2", "cbdhsvc"));

        Assert.Empty(Compare(before, Persistence(
            UserService("cbdhsvc"), UserService("cbdhsvc_c2f25", "cbdhsvc"))).Items);

        var impostor = Assert.Single(Compare(before, Persistence(
            UserService("cbdhsvc"), UserService("cbdhsvc_c2f25"))).Items);
        Assert.Equal("added", impostor.Fields["change"]);
    }

    private static ReportItem UserService(string name, string? template = null)
    {
        var item = Startup(name, @"C:\Windows\System32\svchost.exe");
        return item with
        {
            Fields = new Dictionary<string, string?>(item.Fields)
            {
                ["vector"] = "Service",
                ["location"] = @"HKLM\SYSTEM\CurrentControlSet\Services\" + name,
                ["userServiceTemplate"] = template,
            },
        };
    }

    [Fact]
    public void AnAddedItemKeepsItsSeverityItsFieldsAndItsTool()
    {
        var added = Startup("Evil", @"C:\Temp\evil.exe", signature: "Unsigned", severity: Severity.Notable);

        var change = Assert.Single(Compare(Persistence(), Persistence(added)).Items);

        Assert.Equal(Severity.Notable, change.Severity);
        Assert.Equal("added: persistence, RunKey/Evil", change.Title);
        Assert.Equal("added", change.Fields["change"]);
        Assert.Equal("persistence", change.Fields["tool"]);
        Assert.Equal("RunKey/Evil", change.Fields["item"]);
        Assert.Equal(@"C:\Temp\evil.exe", change.Fields["image"]);
        Assert.Equal(added.Detail, change.Detail);
    }

    /// <summary>Something that left is worth reading, and nothing to act on: it must not set the exit code.</summary>
    [Fact]
    public void ARemovedItemIsInformationalEvenWhenItWasFlagged()
    {
        var removed = Startup("Evil", @"C:\Temp\evil.exe", severity: Severity.Notable);

        var change = Assert.Single(Compare(Persistence(removed), Persistence()).Items);

        Assert.Equal(Severity.Info, change.Severity);
        Assert.Equal("removed", change.Fields["change"]);
        Assert.Equal(@"C:\Temp\evil.exe", change.Fields["image"]);
    }

    [Fact]
    public void AModifiedItemCarriesBothValuesOfEachChangedField()
    {
        var before = Startup("Sync", @"C:\Apps\sync.exe", signer: "CN=Good");
        var after = Startup("Sync", @"C:\Temp\sync.exe", signer: "CN=Other", severity: Severity.Notable);

        var change = Assert.Single(Compare(Persistence(before), Persistence(after)).Items);

        Assert.Equal(Severity.Notable, change.Severity);
        Assert.Equal("modified", change.Fields["change"]);
        Assert.Equal("command, image, severity, signer", change.Fields["changedFields"]);
        Assert.Equal(@"C:\Temp\sync.exe", change.Fields["image"]);
        Assert.Equal(@"C:\Apps\sync.exe", change.Fields["previousImage"]);
        Assert.Equal("CN=Good", change.Fields["previousSigner"]);
        Assert.Equal("info", change.Fields["previousSeverity"]);
        Assert.Contains("signer: CN=Good -> CN=Other", change.Detail, StringComparison.Ordinal);
    }

    /// <summary>
    /// The MCP server leaves the command line out of what it returns, and it cannot find one inside a
    /// sentence.
    /// </summary>
    [Fact]
    public void TheDetailSaysThatACommandChangedWithoutQuotingIt()
    {
        var before = Startup("Sync", @"C:\Apps\sync.exe", command: "sync.exe /token:first");
        var after = Startup("Sync", @"C:\Apps\sync.exe", command: "sync.exe /token:second");

        var change = Assert.Single(Compare(Persistence(before), Persistence(after)).Items);

        Assert.Equal("command changed", change.Detail);
        Assert.Equal("sync.exe /token:first", change.Fields["previousCommand"]);
    }

    /// <summary>A field this version added is absent from an older report. It did not change.</summary>
    [Fact]
    public void AFieldOnlyOneReportHasIsNotCompared()
    {
        var before = Startup("Sync", @"C:\Apps\sync.exe");
        before = before with
        {
            Fields = before.Fields.Where(field => field.Key != "commandLineConcern")
                .ToDictionary(field => field.Key, field => field.Value),
        };
        var after = Startup("Sync", @"C:\Apps\sync.exe", concern: "EncodedCommand");

        Assert.Empty(Compare(Persistence(before), Persistence(after)).Items);
    }

    /// <summary>A check that could not run says nothing, so it cannot contradict one that did.</summary>
    [Theory]
    [InlineData("Unknown", Trusted)]
    [InlineData(Trusted, "Unknown")]
    [InlineData(null, "Unsigned")]
    public void AnUnknownSignatureOnEitherSideIsNotAChange(string? first, string? second)
    {
        var before = Startup("Sync", @"C:\Apps\sync.exe", signature: first);
        var after = Startup("Sync", @"C:\Apps\sync.exe", signature: second, signer: "CN=Other", severity: Severity.Notable);

        Assert.Empty(Compare(Persistence(before), Persistence(after)).Items);
    }

    [Fact]
    public void AnItemThatBecomesFlaggedIsAChangeByItself()
    {
        var before = Startup("Sync", @"C:\Apps\sync.exe");
        var after = Startup("Sync", @"C:\Apps\sync.exe", severity: Severity.Notable);

        var change = Assert.Single(Compare(Persistence(before), Persistence(after)).Items);

        Assert.Equal(Severity.Notable, change.Severity);
        Assert.Equal("severity", change.Fields["changedFields"]);
    }

    /// <summary>
    /// An argument is read by the program it is given to, which often tells case apart: a token, a
    /// Base64 payload or a URL path that only changed case is another command.
    /// </summary>
    [Theory]
    [InlineData(@"C:\Apps\runner.exe --token abcDEF", @"C:\Apps\runner.exe --token abcdef")]
    [InlineData("powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AA==", "powershell.exe -enc sqbfafgaiaaoae4azqb3aa==")]
    public void ACommandThatOnlyChangesCaseIsAModification(string first, string second)
    {
        var before = Startup("Runner", @"C:\Apps\runner.exe", command: first);
        var after = Startup("Runner", @"C:\Apps\runner.exe", command: second);

        var change = Assert.Single(Compare(Persistence(before), Persistence(after)).Items);

        Assert.Equal("modified", change.Fields["change"]);
        Assert.Equal("command", change.Fields["changedFields"]);
        Assert.Equal("command changed", change.Detail); // still never quoted
    }

    [Fact]
    public void ANetworkSettingValueThatOnlyChangesCaseIsAModification()
    {
        var before = Setting("http://proxy.example/Script.pac");
        var after = Setting("http://proxy.example/script.pac");

        var change = Assert.Single(Compare(Report("netconfig", before), Report("netconfig", after)).Items);

        Assert.Equal("value", change.Fields["changedFields"]);

        static ReportItem Setting(string value) => new(Severity.Info, "proxy", value, new Dictionary<string, string?>
        {
            ["scope"] = "machine",
            ["kind"] = "AutoConfigUrl",
            ["subject"] = "*",
            ["value"] = value,
        });
    }

    /// <summary>An account name is a Windows identity: its case is not a change.</summary>
    [Fact]
    public void AnAccountNameThatOnlyChangesCaseIsNotAModification()
    {
        var before = RemoteDesktop(("users", @"CONTOSO\alice"));
        var after = RemoteDesktop(("users", @"contoso\ALICE"));

        Assert.Empty(Compare(before, after).Items);
    }

    /// <summary>Windows paths and registry names are not case sensitive. The command is the same text.</summary>
    [Fact]
    public void NamesAreMatchedWithoutCase()
    {
        var before = Startup("Sync", @"C:\Apps\sync.exe", command: "sync.exe /background");
        var after = Startup("SYNC", @"c:\apps\SYNC.EXE", command: "sync.exe /background");

        Assert.Empty(Compare(Persistence(before), Persistence(after)).Items);
    }

    [Fact]
    public void ItemsWithTheSameIdentityAreOneAndKeepTheMostSevere()
    {
        var calm = Connection("brave", @"C:\b.exe", "1.1.1.1:443");
        var flagged = calm with { Severity = Severity.Notable };

        var change = Assert.Single(Compare(
            Report("connections"), Report("connections", calm, flagged, calm)).Items);

        Assert.Equal(Severity.Notable, change.Severity);
    }

    /// <summary>The peers of a browser change every second. What matters is which program connects at all.</summary>
    [Fact]
    public void AnotherAddressFromTheSameProgramIsNotAChange() =>
        Assert.Empty(Compare(
            Report("connections", Connection("brave", @"C:\b.exe", "1.1.1.1:443")),
            Report("connections", Connection("brave", @"C:\b.exe", "8.8.8.8:443"))).Items);

    [Fact]
    public void AProcessGoneBeforeItWasNamedIsNotToldFromAnother()
    {
        static ReportItem Gone(string pid)
        {
            var item = Connection($"(pid {pid})", "", "1.1.1.1:443");
            return item with { Fields = new Dictionary<string, string?>(item.Fields) { ["image"] = null } };
        }

        Assert.Empty(Compare(Report("connections", Gone("12")), Report("connections", Gone("34"))).Items);
    }

    [Theory]
    [InlineData("TCP", "LISTENING", "0.0.0.0:3389", 1)]
    [InlineData("UDP", "", "[::]:53", 1)]
    // Windows hands these ports out by itself, and they differ after every restart.
    [InlineData("TCP", "LISTENING", "0.0.0.0:49664", 0)]
    [InlineData("UDP", "", "0.0.0.0:50001", 0)]
    public void AnOpenPortIsPartOfWhatIsCompared(string protocol, string state, string local, int changes)
    {
        var known = Socket(protocol, state, protocol == "TCP" ? "0.0.0.0:50000" : "0.0.0.0:60000");

        Assert.Equal(changes, Compare(
            Report("connections", known),
            Report("connections", known, Socket(protocol, state, local))).Items.Count);
    }

    /// <summary>An extension's folder carries its version, so every update would read as one gone and one new.</summary>
    [Fact]
    public void AnExtensionUpdateIsAModification()
    {
        var change = Assert.Single(Compare(
            Report("extensions", Extension(@"C:\P\Default\Extensions\abc\1.0_0", "1.0", "tabs")),
            Report("extensions", Extension(@"C:\P\Default\Extensions\abc\2.0_0", "2.0", "tabs debugger"))).Items);

        Assert.Equal("modified", change.Fields["change"]);
        Assert.Equal("permissions, version", change.Fields["changedFields"]);
    }

    [Fact]
    public void AReferenceSavedBeforeTheRemoteDesktopGroupWasReadSeesNoChange() =>
        Assert.Empty(Compare(RemoteDesktop(), RemoteDesktop(("users", "none"))).Items);

    [Fact]
    public void AnAccountAddedToTheRemoteDesktopGroupIsAModification()
    {
        var change = Assert.Single(Compare(
            RemoteDesktop(("users", "none")),
            RemoteDesktop(("users", @"PC\zoe"))).Items);

        Assert.Equal("modified", change.Fields["change"]);
        Assert.Equal("users", change.Fields["changedFields"]);
    }

    [Fact]
    public void AFirefoxExtensionThatLosesItsSignatureIsAModification()
    {
        const string Xpi = @"C:\U\Profiles\a.default\extensions\helper@example.org.xpi";
        var before = Extension(Xpi, "1.0", "storage", unsigned: "False");
        var after = Extension(Xpi, "1.1", "storage", unsigned: "True");

        var change = Assert.Single(Compare(Report("extensions", before), Report("extensions", after)).Items);

        Assert.Equal("unsigned, version", change.Fields["changedFields"]);
    }

    [Fact]
    public void AReferenceSavedBeforeSignaturesWereReadSeesNoChange()
    {
        var before = Extension(@"C:\P\Default\Extensions\abc\1.0_0", "1.0", "tabs");
        var after = Extension(@"C:\P\Default\Extensions\abc\1.0_0", "1.0", "tabs", unsigned: "False");

        Assert.Empty(Compare(Report("extensions", before), Report("extensions", after)).Items);
    }

    [Fact]
    public void AnUnpackedExtensionMovedToAnotherFolderIsAnotherExtension() =>
        Assert.Equal(2, Compare(
            Report("extensions", Extension(@"C:\Dev\one", "1.0", "tabs", "Unpacked")),
            Report("extensions", Extension(@"C:\Dev\two", "1.0", "tabs", "Unpacked"))).Items.Count);

    /// <summary>A microphone that happens to be in use now was already known.</summary>
    [Fact]
    public void ACameraInUseNowIsNotAChangeWhenTheApplicationWasKnown()
    {
        var before = Sensor("Zoom", active: false);
        var after = Sensor("Zoom", active: true) with { Severity = Severity.Notable };

        Assert.Empty(Compare(Report("camera-mic", before), Report("camera-mic", after)).Items);
        Assert.Single(Compare(Report("camera-mic"), Report("camera-mic", after)).Items);
    }

    /// <summary>An item that could not be read looks exactly like one that is gone.</summary>
    [Theory]
    [InlineData(true, false, "before")]
    [InlineData(false, true, "after")]
    [InlineData(true, true, "both")]
    public void AnIncompleteReadingIsSaidAndNeverCompared(bool old, bool now, string incomplete)
    {
        var known = Startup("Sync", @"C:\Apps\sync.exe");

        var line = Assert.Single(Compare(
            Persistence(old ? [known, Unread()] : [known]),
            Persistence(now ? [known, Unread()] : [known])).Items);

        Assert.Equal(Severity.Unverified, line.Severity);
        Assert.Equal("comparisonCoverage", line.Fields["kind"]);
        Assert.Equal("persistence", line.Fields["tool"]);
        Assert.Equal(incomplete, line.Fields["incomplete"]);
    }

    /// <summary>Every check but the startup one says it with this line.</summary>
    [Fact]
    public void TheLineOfAPartialAcquisitionMakesTheListIncomplete()
    {
        var partial = new ReportItem(Severity.Notable, "scan coverage incomplete", "1", new Dictionary<string, string?>
        {
            ["kind"] = "acquisitionCoverage",
            ["unreadableSources"] = "1",
        });

        var line = Assert.Single(Compare(Report("drivers"), Report("drivers", partial)).Items);

        Assert.Equal(("comparisonCoverage", "after"), (line.Fields["kind"], line.Fields["incomplete"]));
    }

    /// <summary>A saved report can carry any field, and must not pass an item off as WinSight's own line.</summary>
    [Theory]
    [InlineData("comparisonCoverage")]
    [InlineData(SystemReference.UnavailableKind)]
    public void AnItemCannotPassForALineAboutTheComparison(string kind)
    {
        var forged = Startup("Sync", @"C:\Apps\sync.exe");
        forged = forged with { Fields = new Dictionary<string, string?>(forged.Fields) { ["kind"] = kind } };

        var changes = Compare(Persistence(forged), Persistence());

        Assert.Equal("removed", Assert.Single(changes.Items).Fields["change"]);
        Assert.DoesNotContain("not read completely", changes.Summary, StringComparison.Ordinal);
        Assert.False(SystemReference.IsUnavailable(changes));
    }

    /// <summary>
    /// A signature that could not be checked hides no item, and is already left out of the comparison.
    /// </summary>
    [Fact]
    public void UncheckedSignaturesDoNotMakeTheListIncomplete()
    {
        var line = new ReportItem(Severity.Notable, "signature verification incomplete", "1 file", new Dictionary<string, string?>
        {
            ["kind"] = "signatureCoverage",
            ["unknownSignatures"] = "1",
        });

        Assert.Empty(Compare(Report("drivers", line), Report("drivers")).Items);
    }

    [Theory]
    [InlineData("dns")]
    [InlineData("presence")]
    [InlineData("network-usage")]
    [InlineData("alerts")]
    [InlineData("something-else")]
    public void AHistoryIsNotComparedAndThatIsSaid(string tool)
    {
        var line = Assert.Single(Compare(Report(tool), Report(tool)).Items);

        Assert.Equal("notComparable", line.Fields["kind"]);
        Assert.Equal(tool, line.Fields["tool"]);
        Assert.Equal(Severity.Info, line.Severity);
    }

    /// <summary>Otherwise every item of a check that one report never ran would read as added or removed.</summary>
    [Fact]
    public void ACheckOnlyOneReportRanIsNotCompared()
    {
        var changes = ReportComparison.Compare(
            [Report("hosts"), Report("input")], Earlier, [Persistence(Startup("a", @"C:\a.exe")), Report("hosts")]);

        Assert.Equal(
            [("missingAfter", "input"), ("missingBefore", "persistence")],
            changes.Items.Select(item => (item.Fields["kind"], item.Fields["tool"])).Order());
    }

    [Fact]
    public void ChangesComeWithTheMostSevereFirst()
    {
        var changes = Compare(
            Persistence(Startup("Gone", @"C:\g.exe")),
            Persistence(
                Startup("Calm", @"C:\c.exe"),
                Startup("Evil", @"C:\e.exe", severity: Severity.Notable),
                Unread()));

        Assert.Equal(
            [Severity.Notable, Severity.Unverified, Severity.Info, Severity.Info],
            changes.Items.Select(item => item.Severity));
        Assert.Contains("2 added, 1 removed, 0 modified, 1 flagged", changes.Summary, StringComparison.Ordinal);
        Assert.Contains("1 check(s) not read completely", changes.Summary, StringComparison.Ordinal);
    }

    /// <summary>
    /// Every check the suite runs is either compared or declared not to be, so a new one cannot be
    /// left out of a comparison by omission.
    /// </summary>
    [Fact]
    public void EveryScannerHasBeenDecidedOn() =>
        Assert.Equal(
            Adapters.SnapshotCommands.Order(),
            ReportComparison.Commands.Concat(["dns", "presence"]).Order());

    private static ToolReport Compare(ToolReport before, ToolReport after) =>
        ReportComparison.Compare([before], Earlier, [after]);

    private static ToolReport Persistence(params ReportItem[] items) => Report("persistence", items);

    private static ToolReport Report(string tool, params ReportItem[] items) => new(tool, "summary", items);

    /// <summary>The remote report of Remote Desktop, off, with Network Level Authentication and more.</summary>
    private static ToolReport RemoteDesktop(params (string Name, string Value)[] more) =>
        Adapters.RemoteAccess(
            new Core.AcquisitionSnapshot<NetConfig.RemoteAccess>(
            [
                new(
                    NetConfig.RemoteAccessKind.RemoteDesktop,
                    NetConfig.RemoteAccessState.Off,
                    new[] { ("nla", "required"), ("port", "3389") }.Concat(more).ToDictionary(s => s.Item1, s => s.Item2),
                    @"HKLM\x"),
            ]),
            flaggedOnly: false);

    private static ReportItem Startup(
        string name,
        string image,
        string? signature = Trusted,
        string signer = "CN=Good",
        string? command = null,
        string? concern = null,
        Severity severity = Severity.Info) =>
        new(severity, $"RunKey/{name}", image, new Dictionary<string, string?>
        {
            ["vector"] = "RunKey",
            ["name"] = name,
            ["location"] = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            ["command"] = command ?? image,
            ["image"] = image,
            ["signature"] = signature,
            ["status"] = signature,
            ["signer"] = signer,
            ["commandLineConcern"] = concern,
            ["vtMalicious"] = null,
        });

    private static ReportItem Unread() =>
        new(Severity.Unverified, "autostart surfaces not readable", "17", new Dictionary<string, string?>
        {
            ["unreadableLocations"] = "17",
        });

    private static ReportItem Connection(string process, string image, string remote) =>
        new(Severity.Info, $"TCP {remote}", process, new Dictionary<string, string?>
        {
            ["protocol"] = "TCP",
            ["local"] = "192.168.1.7:51000",
            ["remote"] = remote,
            ["state"] = "ESTABLISHED",
            ["process"] = process,
            ["image"] = image,
            ["signature"] = Trusted,
            ["signer"] = "CN=Good",
            ["external"] = "True",
        });

    private static ReportItem Socket(string protocol, string state, string local) =>
        new(Severity.Info, $"{protocol} {local}", "svchost", new Dictionary<string, string?>
        {
            ["protocol"] = protocol,
            ["local"] = local,
            ["remote"] = protocol == "TCP" ? "0.0.0.0:0" : "*:*",
            ["state"] = state,
            ["process"] = "svchost",
            ["image"] = @"C:\Windows\System32\svchost.exe",
            ["signature"] = Trusted,
            ["signer"] = "CN=Good",
            ["external"] = "False",
        });

    private static ReportItem Extension(
        string path, string version, string permissions, string location = "Profile", string? unsigned = null)
    {
        var fields = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["browser"] = "Brave",
            ["id"] = "abc",
            ["version"] = version,
            ["permissions"] = permissions,
            ["hostPermissions"] = null,
            ["highRisk"] = "False",
            ["location"] = location,
            ["path"] = path,
        };
        if (unsigned is not null)
        {
            fields["unsigned"] = unsigned;
        }
        return new(Severity.Info, "Brave/Sample", permissions, fields);
    }

    private static ReportItem Sensor(string app, bool active) =>
        new(Severity.Info, $"mic/{app}", "used", new Dictionary<string, string?>
        {
            ["kind"] = "mic",
            ["app"] = app,
            ["active"] = active.ToString(),
        });
}
