using Microsoft.Win32;

using WinSight.Core;
using WinSight.Persistence;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// Starting with Windows, against a private registry key: the machine's real startup list is never read
/// or written here.
/// </summary>
public sealed class SignInStartupTests : IDisposable
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string Executable = @"C:\Program Files\WinSight\winsight-dashboard.exe";
    private const string Expected = "\"C:\\Program Files\\WinSight\\winsight-dashboard.exe\" --background";

    private readonly string _path = $@"Software\WinSight.Tests\{Guid.NewGuid():N}";
    private readonly RegistryKey _root;
    private readonly SignInStartup _startup;

    public SignInStartupTests()
    {
        _root = Registry.CurrentUser.CreateSubKey(_path);
        _startup = new SignInStartup(Executable, _root);
    }

    public void Dispose()
    {
        _root.Dispose();
        Registry.CurrentUser.DeleteSubKeyTree(_path, throwOnMissingSubKey: false);
    }

    private string? Registered
    {
        get
        {
            using var key = _root.OpenSubKey(RunKey);
            return key?.GetValue(SignInStartup.ValueName) as string;
        }
    }

    private void Register(string command)
    {
        using var key = _root.CreateSubKey(RunKey);
        key.SetValue(SignInStartup.ValueName, command);
    }

    private void Approve(params byte[] state)
    {
        using var key = _root.CreateSubKey(ApprovedKey);
        key.SetValue(SignInStartup.ValueName, state, RegistryValueKind.Binary);
    }

    [Fact]
    public void ItIsOffUntilTheUserAsks()
    {
        Assert.Equal(SignInStartupState.Off, _startup.Read());
        Assert.Null(Registered);
    }

    [Fact]
    public void EnablingRegistersAQuotedPathAndTheBackgroundArgument()
    {
        Assert.True(_startup.TryEnable());

        Assert.Equal(Expected, Registered);
        Assert.Equal(SignInStartupState.On, _startup.Read());
    }

    [Theory]
    [InlineData(0x02, SignInStartupState.On)]
    [InlineData(0x06, SignInStartupState.On)]
    [InlineData(0x03, SignInStartupState.DisabledByWindows)]
    [InlineData(0x07, SignInStartupState.DisabledByWindows)]
    public void AChoiceMadeInTaskManagerIsReported(byte state, SignInStartupState expected)
    {
        Register(Expected);
        Approve(state, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8);

        Assert.Equal(expected, _startup.Read());
    }

    [Fact]
    public void EnablingNeverOverridesAChoiceMadeInTaskManager()
    {
        Approve(0x03, 0, 0, 0);

        Assert.True(_startup.TryEnable());

        Assert.Equal(SignInStartupState.DisabledByWindows, _startup.Read());
        using var key = _root.OpenSubKey(ApprovedKey);
        Assert.Equal(new byte[] { 0x03, 0, 0, 0 }, key?.GetValue(SignInStartup.ValueName));
    }

    [Fact]
    public void AnotherInstallationIsReportedAndNotRemoved()
    {
        const string other = "\"D:\\Other\\winsight-dashboard.exe\" --background";
        Register(other);

        Assert.Equal(SignInStartupState.OtherCommand, _startup.Read());
        Assert.False(_startup.TryDisable());
        Assert.Equal(other, Registered);
    }

    [Fact]
    public void DisablingRemovesTheRegistration()
    {
        _startup.TryEnable();

        Assert.True(_startup.TryDisable());

        Assert.Null(Registered);
        Assert.Equal(SignInStartupState.Off, _startup.Read());
        Assert.True(_startup.TryDisable()); // already off
    }

    [Fact]
    public void GuardianRecognizesOnlyTheExactOwnEntry()
    {
        const string location = @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run [Registry64]";

        Assert.True(_startup.IsOwnEntry(Entry("WinSight", location, Expected)));

        Assert.False(_startup.IsOwnEntry(Entry("WinSight", location, "\"C:\\Temp\\winsight-dashboard.exe\" --background")));
        Assert.False(_startup.IsOwnEntry(Entry("WinSight", location, Expected + " --signature x")));
        Assert.False(_startup.IsOwnEntry(Entry("Updater", location, Expected)));
        Assert.False(_startup.IsOwnEntry(Entry("WinSight", location.Replace("HKCU", "HKLM", StringComparison.Ordinal), Expected)));
        Assert.False(_startup.IsOwnEntry(Entry("WinSight", location.Replace(@"\Run ", @"\RunOnce ", StringComparison.Ordinal), Expected)));
        Assert.False(_startup.IsOwnEntry(Entry("WinSight", location, Expected) with { Vector = AutostartVector.ScheduledTask }));
    }

    private static AutostartEntry Entry(string name, string location, string command) => new(
        AutostartVector.RunKey, name, location, command, Executable, Executable,
        ImageResolutionStatus.Present, SignatureVerdict.Unsigned);
}
