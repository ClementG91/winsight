using Microsoft.Win32;
using WinSight.Core;
using Xunit;

namespace WinSight.Persistence.Tests;

/// <summary>
/// Windows copies each per-user service at each sign-in under a new name, and Guardian announced every
/// copy as a new service. A plain copy is now its template; anything that differs is still announced.
/// </summary>
public sealed class PerUserServiceCopyTests
{
    private const string Raw = @"%SystemRoot%\system32\svchost.exe -k ClipboardSvcGroup -p";
    private const string Image = @"C:\WINDOWS\system32\svchost.exe -k ClipboardSvcGroup -p";
    private const string Root = @"HKLM\SYSTEM\CurrentControlSet\Services\";
    private static readonly DateTimeOffset T0 = new(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);

    // The values and subkeys of real ones, read on Windows 11 build 26300.
    private static readonly ServiceDefinition Template = new(
        0x60, 2, Raw, Image, ["ErrorControl", "ImagePath", "ObjectName", "Start", "Type", "UserServiceFlags"],
        ["Parameters", "Security"]);

    private static readonly ServiceDefinition Copy = new(
        0xE0, 2, Image, Image,
        ["Description", "DisplayName", "ErrorControl", "FailureActions", "ImagePath", "Start", "Type"],
        ["Security", "TriggerInfo"]);

    private static string? TemplateOf(string name, ServiceDefinition copy, ServiceDefinition? template = null) =>
        PerUserServiceCopy.TemplateOf(name, copy, n => n == "cbdhsvc" ? template ?? Template : null);

    [Theory]
    [InlineData("cbdhsvc_a2ba2")]
    [InlineData("cbdhsvc_e8b9317")]
    public void TheCopyWindowsMakesIsItsTemplate(string name) => Assert.Equal("cbdhsvc", TemplateOf(name, Copy));

    [Theory]
    [InlineData("cbdhsvc")]
    [InlineData("cbdhsvc_")]
    [InlineData("cbdhsvc_update")]   // not a sign-in number
    [InlineData("cbdhsvc_A2BA2")]    // Windows writes it in lower case
    [InlineData("cbdhsvc_a2ba2a2ba2a2ba2a2")]
    [InlineData("other_a2ba2")]      // no such template
    [InlineData("_a2ba2")]
    public void AnotherNameIsNotACopy(string name) => Assert.Null(TemplateOf(name, Copy));

    [Fact]
    public void ACopyThatCouldRunSomethingElseIsNotOne()
    {
        const string Evil = @"C:\Users\Public\evil.exe";
        ServiceDefinition[] suspects =
        [
            Copy with { RawImagePath = Evil, ImagePath = Evil },
            Copy with { RawImagePath = @"%Planted%\system32\svchost.exe -k ClipboardSvcGroup -p" },
            Copy with { SubKeys = ["Parameters", "Security"] },          // its own ServiceDll
            Copy with { Values = [.. Copy.Values, "ServiceDll"] },
            Copy with { Values = [.. Copy.Values, "FailureCommand"] },
            Copy with { Values = [.. Copy.Values, "Environment"] },
            Copy with { Type = 0x20 },                                   // an ordinary service with the name
            Copy with { Type = 0x60 },
            Copy with { Start = 1 },
        ];

        Assert.All(suspects, suspect => Assert.Null(TemplateOf("cbdhsvc_a2ba2", suspect)));
    }

    [Fact]
    public void ATemplateThatIsNotAPerUserServiceHasNoCopy()
    {
        Assert.Null(TemplateOf("cbdhsvc_a2ba2", Copy, Template with { Type = 0x20 }));
        Assert.Null(TemplateOf("cbdhsvc_a2ba2", Copy, Template with { Type = 0xE0 }));
    }

    [Fact]
    public void ANewSignInIsNotNewsAndAnImpostorIs()
    {
        var core = new PersistenceMonitorCore();
        core.SeedBaseline([Service("cbdhsvc"), Service("cbdhsvc_a2ba2", "cbdhsvc")]);

        Assert.Empty(core.Reconcile([Service("cbdhsvc"), Service("cbdhsvc_c2f25", "cbdhsvc")], T0));

        var impostor = Service("cbdhsvc_e8b93");
        var arrival = Assert.Single(core.Reconcile(
            [Service("cbdhsvc"), Service("cbdhsvc_c2f25", "cbdhsvc"), impostor], T0.AddMinutes(1)));
        Assert.Equal("cbdhsvc_e8b93", arrival.Entry.Name);
    }

    /// <summary>A baseline saved by an earlier version holds the template, so the upgrade announces nothing.</summary>
    [Fact]
    public void AnEarlierBaselineAlreadyKnowsTheCopy()
    {
        var saved = new HashSet<PersistenceIdentity>
        {
            PersistenceIdentity.FromEntry(Service("cbdhsvc")),
            PersistenceIdentity.FromEntry(Service("cbdhsvc_a2ba2")),
        };

        Assert.Empty(new PersistenceMonitorCore().ReconcileFromPersistedBaseline(
            saved, [Service("cbdhsvc_c2f25", "cbdhsvc"), Service("cbdhsvc")], T0));
    }

    /// <summary>Held against this machine: every copy Windows made is recognised, and shown under its own name.</summary>
    [Fact]
    public void EveryRealCopyIsRecognised()
    {
        var entries = new ServiceEnumerator().Enumerate().ToList();
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        var copies = entries.Where(e => !e.Name.Contains(' ', StringComparison.Ordinal)).Where(e =>
        {
            using var key = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + e.Name);
            return key?.GetValue("Type") is int type && (type & 0xC0) == 0xC0;
        }).ToList();

        Assert.All(copies, copy => Assert.Equal(copy.Name[..copy.Name.LastIndexOf('_')], copy.UserServiceTemplate));
        Assert.Equal(copies.Count, entries.Count(e => e.UserServiceTemplate is not null));
    }

    private static AutostartEntry Service(string name, string? template = null) =>
        Entries.Signed(AutostartVector.Service, name, Image) with
        {
            Location = Root + name,
            UserServiceTemplate = template,
        };
}
