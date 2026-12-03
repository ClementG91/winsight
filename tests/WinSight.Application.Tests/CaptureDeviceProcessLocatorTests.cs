using WinSight.Application;
using WinSight.AvMonitor;
using WinSight.Response;

using Xunit;

namespace WinSight.Application.Tests;

public sealed class CaptureDeviceProcessLocatorTests
{
    private static DeviceUsage Desktop(string path) =>
        new(DeviceKind.Webcam, path, Packaged: false, DateTime.UtcNow, null, Active: true);

    [Fact]
    public void ADesktopAppWithOneRunningProcessResolves()
    {
        var source = new FakeSource((10, @"C:\apps\spy.exe"));
        var inspector = new FakeInspector();
        inspector.Add(10, new ProcessIdentity(10, 1, @"C:\apps\spy.exe", "H"));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Desktop(@"C:\apps\spy.exe"));

        Assert.Equal(DeviceProcessResolution.Resolved, match.Resolution);
        Assert.Equal(10, Assert.Single(match.Processes).Identity.Pid);
    }

    [Fact]
    public void TwoProcessesSharingTheImageAreAmbiguous()
    {
        var source = new FakeSource((10, @"C:\apps\spy.exe"), (11, @"C:\apps\spy.exe"));
        var inspector = new FakeInspector();
        inspector.Add(10, new ProcessIdentity(10, 1, @"C:\apps\spy.exe", null));
        inspector.Add(11, new ProcessIdentity(11, 2, @"C:\apps\spy.exe", null));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Desktop(@"C:\apps\spy.exe"));

        Assert.Equal(DeviceProcessResolution.Ambiguous, match.Resolution);
        Assert.Equal(2, match.Processes.Count);
    }

    [Fact]
    public void AnAppNoLongerRunningIsNotRunning()
    {
        var source = new FakeSource((10, @"C:\apps\other.exe"));
        var match = new CaptureDeviceProcessLocator(source, new FakeInspector())
            .Locate(Desktop(@"C:\apps\spy.exe"));

        Assert.Equal(DeviceProcessResolution.NotRunning, match.Resolution);
        Assert.Empty(match.Processes);
    }

    [Fact]
    public void APidRecycledToAnotherImageIsNotOfferedAsTheDeviceUser()
    {
        var source = new FakeSource((10, @"C:\apps\spy.exe"));
        var inspector = new FakeInspector();
        inspector.Add(10, new ProcessIdentity(10, 99, @"C:\apps\innocent.exe", "H"));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Desktop(@"C:\apps\spy.exe"));

        Assert.Equal(DeviceProcessResolution.NotRunning, match.Resolution);
        Assert.Empty(match.Processes);
    }

    private const string CameraFamily = "Microsoft.WindowsCamera_8wekyb3d8bbwe";
    private const string CameraImage = @"C:\Program Files\WindowsApps\Microsoft.WindowsCamera_2026.2.1.0_x64__8wekyb3d8bbwe\WindowsCamera.exe";

    private static DeviceUsage Packaged(string family) =>
        new(DeviceKind.Webcam, family, Packaged: true, DateTime.UtcNow, null, Active: true);

    [Fact]
    public void APackagedAppWithOneRunningProcessResolvesByPackageFamily()
    {
        var source = new FakeSource(
            new RunningImage(20, CameraImage, CameraFamily),
            new RunningImage(21, @"C:\apps\other.exe"));
        var inspector = new FakeInspector();
        inspector.Add(20, new ProcessIdentity(20, 1, CameraImage, "H"));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Packaged(CameraFamily));

        Assert.Equal(DeviceProcessResolution.Resolved, match.Resolution);
        var process = Assert.Single(match.Processes);
        Assert.Equal(20, process.Identity.Pid);
        Assert.Equal(CameraImage, process.ImagePath);
    }

    [Fact]
    public void ThePackageFamilyIsComparedWithoutRegardToCase()
    {
        var source = new FakeSource(new RunningImage(20, CameraImage, CameraFamily.ToUpperInvariant()));
        var inspector = new FakeInspector();
        inspector.Add(20, new ProcessIdentity(20, 1, CameraImage, null));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Packaged(CameraFamily));

        Assert.Equal(DeviceProcessResolution.Resolved, match.Resolution);
    }

    [Fact]
    public void TwoProcessesOfOnePackageAreAmbiguous()
    {
        const string helper = @"C:\Program Files\WindowsApps\Microsoft.WindowsCamera_2026.2.1.0_x64__8wekyb3d8bbwe\Helper.exe";
        var source = new FakeSource(
            new RunningImage(20, CameraImage, CameraFamily),
            new RunningImage(22, helper, CameraFamily));
        var inspector = new FakeInspector();
        inspector.Add(20, new ProcessIdentity(20, 1, CameraImage, null));
        inspector.Add(22, new ProcessIdentity(22, 2, helper, null));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Packaged(CameraFamily));

        Assert.Equal(DeviceProcessResolution.Ambiguous, match.Resolution);
        Assert.Equal([20, 22], match.Processes.Select(p => p.Identity.Pid).Order());
    }

    /// <summary>
    /// Windows starts a RuntimeBroker.exe with the package's identity beside a Store app. Seen
    /// with Sound Recorder: the app read as ambiguous beside its broker, and the broker alone was
    /// named as the app while no process of the app was listed.
    /// </summary>
    [Fact]
    public void TheWindowsRuntimeBrokerIsNeverTakenForThePackagedApp()
    {
        var broker = Path.Combine(Environment.SystemDirectory, "RuntimeBroker.exe");
        var inspector = new FakeInspector();
        inspector.Add(20, new ProcessIdentity(20, 1, CameraImage, null));
        inspector.Add(23, new ProcessIdentity(23, 2, broker, null));
        var brokerImage = new RunningImage(23, broker, CameraFamily);

        var open = new CaptureDeviceProcessLocator(
            new FakeSource(brokerImage, new RunningImage(20, CameraImage, CameraFamily)), inspector)
            .Locate(Packaged(CameraFamily));
        var absent = new CaptureDeviceProcessLocator(new FakeSource(brokerImage), inspector)
            .Locate(Packaged(CameraFamily));

        Assert.Equal(DeviceProcessResolution.Resolved, open.Resolution);
        Assert.Equal(20, Assert.Single(open.Processes).Identity.Pid);
        Assert.Equal(DeviceProcessResolution.NotRunning, absent.Resolution);
    }

    /// <summary>A packaged program that merely carries the broker's file name is still reported.</summary>
    [Fact]
    public void AnotherFileNamedRuntimeBrokerInThePackageIsStillReported()
    {
        const string lookalike = @"C:\Program Files\WindowsApps\Vendor.App_1.0.0.0_x64__8wekyb3d8bbwe\RuntimeBroker.exe";
        var inspector = new FakeInspector();
        inspector.Add(24, new ProcessIdentity(24, 1, lookalike, null));

        var match = new CaptureDeviceProcessLocator(
            new FakeSource(new RunningImage(24, lookalike, CameraFamily)), inspector).Locate(Packaged(CameraFamily));

        Assert.Equal(DeviceProcessResolution.Resolved, match.Resolution);
    }

    /// <summary>
    /// Naming a process needs no image hash. Hashing every process of one Electron package took
    /// twelve seconds, during which the live watch could not report the next event.
    /// </summary>
    [Fact]
    public void LocatingDoesNotHashTheImages()
    {
        var inspector = new FakeInspector();
        inspector.Add(20, new ProcessIdentity(20, 1, CameraImage, null));

        _ = new CaptureDeviceProcessLocator(
            new FakeSource(new RunningImage(20, CameraImage, CameraFamily)), inspector).Locate(Packaged(CameraFamily));

        Assert.Equal(0, inspector.HashedCaptures);
    }

    [Fact]
    public void AnUnpackagedProcessIsNeverTakenForAPackagedDeviceUser()
    {
        // Same file name, no package identity: a look-alike, not the app.
        var source = new FakeSource(new RunningImage(30, @"C:\Users\x\WindowsCamera.exe"));
        var inspector = new FakeInspector();
        inspector.Add(30, new ProcessIdentity(30, 1, @"C:\Users\x\WindowsCamera.exe", null));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Packaged(CameraFamily));

        Assert.Equal(DeviceProcessResolution.NotRunning, match.Resolution);
        Assert.Empty(match.Processes);
    }

    [Fact]
    public void ADesktopDeviceUserIsNotMatchedByPackageFamily()
    {
        // A desktop usage records an image path; a family name is never compared against a path.
        var source = new FakeSource(new RunningImage(20, CameraImage, CameraFamily));
        var inspector = new FakeInspector();
        inspector.Add(20, new ProcessIdentity(20, 1, CameraImage, null));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Desktop(CameraFamily));

        Assert.Equal(DeviceProcessResolution.NotRunning, match.Resolution);
    }

    [Fact]
    public void APackagedPidRecycledToAnotherImageIsNotOfferedAsTheDeviceUser()
    {
        var source = new FakeSource(new RunningImage(20, CameraImage, CameraFamily));
        var inspector = new FakeInspector();
        inspector.Add(20, new ProcessIdentity(20, 99, @"C:\apps\innocent.exe", "H"));

        var match = new CaptureDeviceProcessLocator(source, inspector).Locate(Packaged(CameraFamily));

        Assert.Equal(DeviceProcessResolution.NotRunning, match.Resolution);
        Assert.Empty(match.Processes);
    }

    [Fact]
    public void APackagedUsageWithoutAFamilyNameIsNotGuessed()
    {
        var source = new FakeSource(new RunningImage(20, CameraImage, CameraFamily));

        var match = new CaptureDeviceProcessLocator(source, new FakeInspector()).Locate(Packaged(" "));

        Assert.Equal(DeviceProcessResolution.NotRunning, match.Resolution);
        Assert.Empty(match.Processes);
    }

    [Fact]
    public void TheRealSourceLocatesARunningPackagedProcessByItsFamily()
    {
        // Desktop sessions run packaged shell processes (StartMenuExperienceHost, SearchHost and the
        // like); a runner without one has nothing to check, as the other real-source test does.
        var packaged = new RunningImageSource().All().FirstOrDefault(p => p.PackageFamily is not null
            && !p.ImagePath.EndsWith(@"\RuntimeBroker.exe", StringComparison.OrdinalIgnoreCase));
        if (packaged is null)
        {
            return;
        }
        Assert.Matches(@"^[^_\s]+_[a-z0-9]{13}$", packaged.PackageFamily!);

        var match = new CaptureDeviceProcessLocator(new RunningImageSource(), new Win32ProcessInspector())
            .Locate(Packaged(packaged.PackageFamily!));

        Assert.NotEqual(DeviceProcessResolution.NotRunning, match.Resolution);
        Assert.Contains(match.Processes, p => p.Identity.Pid == packaged.Pid);
    }

    [Fact]
    public void TheNativeReaderReportsNoPackageForAnUnpackagedOrMissingProcess()
    {
        // The test host is an ordinary desktop process, and no process can have id -1.
        Assert.Null(ProcessPackageFamily.Of(Environment.ProcessId));
        Assert.Null(ProcessPackageFamily.Of(-1));
    }

    [Fact]
    public void TheRealSourceLocatesTheCurrentProcessByItsImagePath()
    {
        var self = Environment.ProcessPath;
        if (string.IsNullOrEmpty(self))
        {
            return;
        }
        var match = new CaptureDeviceProcessLocator(new RunningImageSource(), new Win32ProcessInspector())
            .Locate(Desktop(self));

        Assert.NotEqual(DeviceProcessResolution.NotRunning, match.Resolution);
        Assert.Contains(match.Processes, p => p.Identity.Pid == Environment.ProcessId);
    }

    private sealed class FakeSource(params RunningImage[] items) : IRunningImageSource
    {
        public FakeSource(params (int Pid, string Path)[] items)
            : this(items.Select(i => new RunningImage(i.Pid, i.Path)).ToArray())
        {
        }

        public IReadOnlyList<RunningImage> All() => items;
    }

    private sealed class FakeInspector : IProcessInspector
    {
        private readonly Dictionary<int, ProcessIdentity?> _map = [];
        public void Add(int pid, ProcessIdentity id) => _map[pid] = id;
        public int HashedCaptures { get; private set; }
        public ProcessIdentity? Capture(int pid, bool hashImage = false)
        {
            HashedCaptures += hashImage ? 1 : 0;
            return _map.TryGetValue(pid, out var v) ? v : null;
        }
        public string? ImageFileName(int pid) => null;
    }
}
