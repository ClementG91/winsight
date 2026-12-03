using System.Diagnostics;
using WinSight.Core;
using Xunit;

namespace WinSight.NetMonitor.Tests;

/// <summary>Naming a process Windows refuses a handle to, without ever naming the wrong one.</summary>
public sealed class ProtectedProcessImagesTests
{
    private const int Pid = 1234;
    private const string KernelPath = @"\Device\HarddiskVolume3\Windows\System32\svchost.exe";

    private static readonly Dictionary<string, string> Volumes = new(StringComparer.OrdinalIgnoreCase)
    {
        [@"\Device\HarddiskVolume3"] = "C:",
        [@"\Device\LanmanRedirector\;Z:0000\server\share"] = "Z:",
        [@"\??\C:\Users\me\fake"] = "X:",
    };

    private static IReadOnlyDictionary<int, string> Resolve(
        Dictionary<int, long> before, Dictionary<int, long> after, string? kernelPath = KernelPath)
    {
        var reads = new Queue<Dictionary<int, long>>([before, after]);
        return new ProtectedProcessImages(reads.Dequeue, _ => kernelPath, () => Volumes).Resolve([Pid]);
    }

    [Fact]
    public void TheSameProcessBeforeAndAfterIsNamed() =>
        Assert.Equal(@"C:\Windows\System32\svchost.exe", Resolve(new() { [Pid] = 7 }, new() { [Pid] = 7 })[Pid]);

    [Fact]
    public void AReusedProcessIdIsNotNamed() =>
        Assert.Empty(Resolve(new() { [Pid] = 7 }, new() { [Pid] = 8 }));

    [Fact]
    public void AProcessThatExitedIsNotNamed() =>
        Assert.Empty(Resolve(new() { [Pid] = 7 }, []));

    [Fact]
    public void AProcessThatStartedAfterTheFirstReadIsNotNamed() =>
        Assert.Empty(Resolve(new() { [99] = 1 }, new() { [Pid] = 7 }));

    [Fact]
    public void NothingIsNamedWhenCreationTimesCannotBeRead() =>
        Assert.Empty(Resolve([], []));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(@"\Device\HarddiskVolume30\Windows\System32\svchost.exe")]
    [InlineData(@"\Device\HarddiskVolume3")]
    [InlineData(@"\Device\HarddiskVolume3\")]
    [InlineData(@"\Device\LanmanRedirector\;Z:0000\server\share\svchost.exe")]
    [InlineData(@"\Device\Mup\server\share\svchost.exe")]
    [InlineData(@"\??\C:\Users\me\fake\svchost.exe")]
    [InlineData(@"C:\Windows\System32\svchost.exe")]
    public void APathThatIsNotOnALetteredLocalVolumeIsNotNamed(string? kernelPath) =>
        Assert.Empty(Resolve(new() { [Pid] = 7 }, new() { [Pid] = 7 }, kernelPath));

    [Fact]
    public void TheRealTableAgreesWithThisProcess()
    {
        using var self = Process.GetCurrentProcess();

        var startTimes = NativeProcessTable.ReadStartTimes();

        Assert.Equal(self.StartTime.ToUniversalTime().ToFileTimeUtc(), startTimes[self.Id]);
        Assert.Equal(
            Environment.ProcessPath,
            ProtectedProcessImages.Begin().Resolve([self.Id])[self.Id],
            ignoreCase: true);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(4)]          // System has no image.
    [InlineData(int.MaxValue)]
    public void AnIdWithoutAnImageHasNoPath(int pid) =>
        Assert.Null(ProtectedProcessImages.ToDrivePath(
            NativeProcessTable.ReadKernelImagePath(pid), VolumeMap.Current()));

    /// <summary>A path read from the kernel clears nothing by itself; only a checked signature does.</summary>
    [Theory]
    [InlineData(SignatureState.SignedTrusted, false)]
    [InlineData(SignatureState.Unknown, true)]
    [InlineData(SignatureState.Unsigned, true)]
    [InlineData(SignatureState.SignedUntrusted, true)]
    [InlineData(SignatureState.Missing, true)]
    public void AProtectedOwnerIsClearedOnlyByAVerifiedSignature(SignatureState state, bool noteworthy)
    {
        var connection = new Connection(
            "TCP", "192.168.1.10:50000", "93.184.216.34:443", "ESTABLISHED", Pid, "svchost",
            @"C:\Users\Public\svchost.exe", new SignatureVerdict(state, null))
        {
            ImagePathFromKernel = true,
        };

        Assert.Equal(noteworthy, connection.Noteworthy);
    }

    [Fact]
    public void AnOwnerWithoutAnyPathIsStillNoteworthy() =>
        Assert.True(new Connection(
            "TCP", "192.168.1.10:50000", "93.184.216.34:443", "ESTABLISHED", Pid, "svchost",
            null, SignatureVerdict.Unknown).Noteworthy);
}
