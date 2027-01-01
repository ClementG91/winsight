using Microsoft.Win32;
using Xunit;

namespace WinSight.Persistence.Tests;

/// <summary>
/// svchost also takes a service's DLL from the service key itself. Only the Parameters subkey was read, so a
/// DLL written beside ImagePath was in no report.
/// </summary>
public sealed class ServiceDllLocationTests
{
    private const string Key = @"HKLM\SYSTEM\CurrentControlSet\Services\Svc";
    private const string Good = @"C:\Windows\System32\good.dll";
    private const string Other = @"C:\Users\Public\other.dll";

    private static (string Name, string Location, string Command)[] Dlls(string? inParameters, string? inService) =>
        [.. ServiceEnumerator.ServiceDlls("Svc", inParameters, inService).Select(e => (e.Name, e.Location, e.Command))];

    [Theory]
    [InlineData(null)]
    [InlineData(" ")]
    public void ADllInTheServiceKeyIsReportedWhereItIs(string? inParameters) =>
        Assert.Equal([("Svc (ServiceDll)", Key + " [ServiceDll]", Other)], Dlls(inParameters, Other));

    [Fact]
    public void TheParametersDllKeepsItsPlace() =>
        Assert.Equal([("Svc (ServiceDll)", Key + @"\Parameters [ServiceDll]", Good)], Dlls(Good, null));

    /// <summary>Some Windows services write the same DLL twice: once is enough.</summary>
    [Fact]
    public void TheSameDllInBothPlacesIsReportedOnce() =>
        Assert.Equal(Key + @"\Parameters [ServiceDll]", Assert.Single(Dlls(Good, Good.ToUpperInvariant())).Location);

    [Fact]
    public void TwoDifferentDllsAreBothReported() =>
        Assert.Equal([Good, Other], Dlls(Good, Other).Select(dll => dll.Command));

    [Fact]
    public void NoDllIsNoEntry() => Assert.Empty(Dlls(null, " "));

    /// <summary>Held against this machine, where Windows itself uses the service key for some services.</summary>
    [Fact]
    public void EveryRealServiceDllIsReported()
    {
        var entries = new ServiceEnumerator().Enumerate().ToList();
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var services = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services")!;

        foreach (var service in entries.Where(e => !e.Name.EndsWith("(ServiceDll)", StringComparison.Ordinal)))
        {
            using var key = services.OpenSubKey(service.Name);
            if (key?.GetValue("ServiceDll") is string dll && dll.Trim().Length > 0)
            {
                Assert.Contains(entries, e => e.Name == $"{service.Name} (ServiceDll)"
                    && string.Equals(e.Command, dll, StringComparison.OrdinalIgnoreCase));
            }
        }
    }
}
