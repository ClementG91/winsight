using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

using WinSight.Core;

using Xunit;
using Xunit.Abstractions;

namespace WinSight.Application.Tests;

/// <summary>
/// Reserve the bounded file-coordination fixture from unrelated test collections.
/// Its two owned workers still compete concurrently for the same quota state; this
/// does not qualify admission availability under unrelated machine load.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class QuotaFileCoordinationCollection
{
    public const string Name = "quota-file-coordination";
}

[Collection(QuotaFileCoordinationCollection.Name)]
public sealed class QuotaFileCoordinationTests(ITestOutputHelper testOutput) : IDisposable
{
    private static readonly string[] QuotaStatusTokens =
    [
        "Unknown", "Acquired", "QuotaExhausted", "LockTimeout", "UnsafePath", "StateUnavailable",
        "StateInvalidOrUnsupported", "StateOverBudget", "WriteFailed",
    ];
    private const string Legacy = """{"recentRequests":["2026-07-14T11:59:50+00:00"],"utcDay":"2026-07-14","dayCount":3,"utcMonth":"2026-07","monthCount":3}""";
    private static readonly DateTimeOffset Now = new(2026, 7, 14, 12, 0, 0, TimeSpan.Zero);
    private readonly string _root = Directory.CreateTempSubdirectory("winsight-quota-file-").FullName;
    private string StatePath => Path.Combine(_root, "quota.json");
    private VirusTotalQuotaLimiter Guard(Func<DateTimeOffset>? clock = null) => new(StatePath, clock ?? (() => Now), new(64, 64, 64));
    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void HeldPrivateSidecarPreventsAdmission()
    {
        using var gate = AutomaticFileAccess.TryAcquireExclusiveLockFile(StatePath + ".lock", out var status);
        Assert.NotNull(gate);
        Assert.Equal(LocalFileLockStatus.Acquired, status);
        var watch = Stopwatch.StartNew();
        Assert.False(Guard().TryAcquire(out var snapshot), "An occupied private quota sidecar must refuse admission.");
        Assert.False(snapshot.RequestAllowed);
        Assert.InRange(watch.Elapsed, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5));
        Assert.False(File.Exists(StatePath));
    }

    [Fact]
    public void EmptyObjectIsNotAnInitialState()
    {
        File.WriteAllText(StatePath, "{}");
        Assert.False(Guard().TryAcquire(out _), "An incomplete quota object must not reset accounting.");
        Assert.Equal("{}", File.ReadAllText(StatePath));
    }

    [Fact]
    public void LegacyKernelObjectCannotControlAccounting()
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(StatePath).ToUpperInvariant()));
        var name = $"Local\\WinSight.VirusTotalQuota.{Convert.ToHexString(hash.AsSpan(0, 8))}";
        using var foreignType = new EventWaitHandle(false, EventResetMode.ManualReset, name, out var created);
        Assert.True(created);
        var failure = Record.Exception(() =>
        {
            Assert.True(Guard().TryAcquire(out var snapshot));
            Assert.Equal(new VirusTotalQuotaSnapshot(1, 1, 1, true), snapshot);
            using var state = JsonDocument.Parse(File.ReadAllBytes(StatePath));
            Assert.Equal(1, state.RootElement.GetProperty("dayCount").GetInt32());
        });
        Assert.Null(failure);
    }

    [Fact]
    public void UnsupportedMinuteCapacityIsRejectedAtConstruction() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new VirusTotalQuotaLimiter(StatePath, limits: new(65, 500, 500)));

    [Fact]
    public void UnreadableStateIsNotReplacedByEmptyCounters()
    {
        var original = Encoding.UTF8.GetBytes(Legacy);
        var control = Path.Combine(_root, "replace-control.json");
        File.WriteAllBytes(StatePath, original);
        File.WriteAllBytes(control, original);
        using var identity = WindowsIdentity.GetCurrent();
        var sid = Assert.IsType<SecurityIdentifier>(identity.User);
        var directoryBytes = new DirectoryInfo(_root).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
        var directoryRestore = new DirectorySecurity();
        directoryRestore.SetSecurityDescriptorBinaryForm(directoryBytes, AccessControlSections.Access);
        var restore = new Dictionary<string, FileSecurity>();
        Exception? primary = null;
        var cleanup = new List<Exception>();
        try
        {
            using (var gate = AutomaticFileAccess.TryAcquireExclusiveLockFile(StatePath + ".lock", out var gateStatus))
            {
                Assert.NotNull(gate);
                Assert.Equal(LocalFileLockStatus.Acquired, gateStatus);
            }
            var deniedDirectory = new DirectorySecurity();
            deniedDirectory.SetSecurityDescriptorBinaryForm(directoryBytes, AccessControlSections.Access);
            deniedDirectory.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.ListDirectory, AccessControlType.Deny));
            new DirectoryInfo(_root).SetAccessControl(deniedDirectory);
            foreach (var path in new[] { StatePath, control })
            {
                var bytes = new FileInfo(path).GetAccessControl(AccessControlSections.Access).GetSecurityDescriptorBinaryForm();
                var saved = new FileSecurity();
                saved.SetSecurityDescriptorBinaryForm(bytes, AccessControlSections.Access);
                restore.Add(path, saved);
                var denied = new FileSecurity();
                denied.SetSecurityDescriptorBinaryForm(bytes, AccessControlSections.Access);
                denied.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.ReadAttributes, AccessControlType.Deny));
                new FileInfo(path).SetAccessControl(denied);
            }
            using (var lease = AutomaticFileAccess.TryAcquire(StatePath, out var missing))
            {
                Assert.Null(lease);
                Assert.False(missing);
            }
            Assert.True(AtomicFile.TryWrite(control, "CONTROL_REPLACED"u8), "Native replacement must actually be possible in this fixture.");
            Assert.False(Guard().TryAcquire(out _), "A real non-missing read refusal must never become zero counters.");
        }
        catch (Exception failure) { primary = failure; }
        finally
        {
            Attempt(() => new DirectoryInfo(_root).SetAccessControl(directoryRestore), cleanup);
            foreach (var (path, acl) in restore)
            {
                Attempt(() => new FileInfo(path).SetAccessControl(acl), cleanup);
            }
        }
        Rethrow(primary, cleanup);
        Assert.Equal(original, File.ReadAllBytes(StatePath));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CompleteLegacyWriterStateRetainsCounters(bool bom)
    {
        File.WriteAllBytes(StatePath, Payload(0, bom));
        Assert.True(Guard().TryAcquire(out var snapshot));
        Assert.Equal(new VirusTotalQuotaSnapshot(2, 4, 4, true), snapshot);
    }

    public static IEnumerable<object[]> UnrecognizedStates()
    {
        yield return ["null"];
        yield return ["[]"];
        yield return [Legacy.Replace("\"dayCount\":3", "\"dayCount\":3,\"dayCount\":0", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"dayCount\":3", "\"dayCount\":\"3\"", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"dayCount\":3,", "", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"dayCount\":3", "\"DayCount\":3", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"dayCount\":3", "\"dayCount\":3,\"DayCount\":0", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"dayCount\":3", "\"dayCount\":3,\"day\\u0043ount\":0", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"dayCount\":3", "\"dayCount\":-1", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"monthCount\":3", "\"monthCount\":-1", StringComparison.Ordinal)];
        yield return [Legacy.Replace("2026-07-14", "2026-02-30", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"utcMonth\":\"2026-07\"", "\"utcMonth\":\"2026-08\"", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"recentRequests\":[\"2026-07-14T11:59:50+00:00\"]", "\"recentRequests\":null", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"recentRequests\":[\"2026-07-14T11:59:50+00:00\"]", "\"recentRequests\":[null]", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"recentRequests\":[\"2026-07-14T11:59:50+00:00\"]", "\"recentRequests\":[123]", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"utcDay\":\"2026-07-14\"", "\"utcDay\":null", StringComparison.Ordinal)];
        yield return [Legacy.Replace("\"utcMonth\":\"2026-07\"", "\"utcMonth\":7", StringComparison.Ordinal)];
        yield return [Legacy[..^1] + ",\"version\":2}"];
        yield return [Legacy[..^1] + ",\"unrelated\":true}"];
        yield return ["{\"recentRequests\":[" + string.Join(',', Enumerable.Repeat("\"2026-07-14T11:59:50+00:00\"", 65)) + "],\"utcDay\":\"2026-07-14\",\"dayCount\":3,\"utcMonth\":\"2026-07\",\"monthCount\":3}"];
    }

    [Theory]
    [MemberData(nameof(UnrecognizedStates))]
    public void UnrecognizedStateIsPreserved(string json)
    {
        File.WriteAllText(StatePath, json, new UTF8Encoding(false));
        var result = AcquireWithStatus(Guard());
        Assert.False(result.Allowed);
        Assert.Equal("StateInvalidOrUnsupported", result.Status);
        Assert.False(result.Snapshot.RequestAllowed);
        Assert.Equal(json, File.ReadAllText(StatePath));
    }

    [Theory]
    [InlineData(65536, false, true)]
    [InlineData(65536, true, true)]
    [InlineData(65537, false, false)]
    [InlineData(65537, true, false)]
    public void PhysicalBytesIncludeTheSingleInitialBom(int bytes, bool bom, bool allowed)
    {
        var original = Payload(bytes, bom);
        File.WriteAllBytes(StatePath, original);
        var result = AcquireWithStatus(Guard());
        Assert.Equal(allowed, result.Allowed);
        Assert.Equal(allowed ? "Acquired" : "StateOverBudget", result.Status);
        if (!allowed) { Assert.Equal(original, File.ReadAllBytes(StatePath)); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AcquiredReaderRejectsSameObjectGrowth(bool bom)
    {
        var initial = Payload(0, bom);
        File.WriteAllBytes(StatePath, initial);
        using var lease = AutomaticFileAccess.TryAcquire(StatePath, out var missing);
        Assert.NotNull(lease);
        Assert.False(missing);
        File.AppendAllText(StatePath, new string(' ', 65537 - initial.Length), new UTF8Encoding(false));
        Assert.Equal(initial.Length, lease.Length);
        Assert.True(lease.IsCurrent());
        using (var data = lease.OpenRead()) { Assert.Equal(65537, data.Length); }
        var method = typeof(VirusTotalQuotaLimiter).GetMethod("ReadAcquiredState", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);
        object?[] args = [lease, null];
        Assert.Null(method.Invoke(null, args));
        Assert.Equal("StateOverBudget", args[1]?.ToString());
        Assert.Equal(65537, new FileInfo(StatePath).Length);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RepeatedOrNoninitialBomIsPreserved(bool repeated)
    {
        byte[] bom = [0xef, 0xbb, 0xbf];
        byte[] bytes = repeated ? [.. bom, .. bom, .. Encoding.UTF8.GetBytes(Legacy)] : [(byte)' ', .. bom, .. Encoding.UTF8.GetBytes(Legacy)];
        File.WriteAllBytes(StatePath, bytes);
        Assert.Equal("StateInvalidOrUnsupported", AcquireWithStatus(Guard()).Status);
        Assert.Equal(bytes, File.ReadAllBytes(StatePath));
    }

    [Fact]
    public void InvalidUtf8NeverBecomesRecognizedState()
    {
        var bytes = Encoding.UTF8.GetBytes(Legacy);
        bytes[Array.IndexOf(bytes, (byte)'2')] = 0xff;
        File.WriteAllBytes(StatePath, bytes);
        Assert.Equal("StateInvalidOrUnsupported", AcquireWithStatus(Guard()).Status);
        Assert.Equal(bytes, File.ReadAllBytes(StatePath));
    }

    [Fact]
    public void SixtyFourRecentAdmissionsRemainReadableAndExhausted()
    {
        var guard = Guard();
        for (var i = 0; i < 64; i++) { Assert.True(guard.TryAcquire(out _)); }
        var result = AcquireWithStatus(Guard());
        Assert.Equal("QuotaExhausted", result.Status);
        Assert.Equal(new VirusTotalQuotaSnapshot(64, 64, 64, false), result.Snapshot);
    }

    [Fact]
    public void MissingPublicationDoesNotReplaceANewlyAppearingFile()
    {
        var clocks = 0;
        var guard = Guard(() =>
        {
            clocks++;
            File.WriteAllText(StatePath, Legacy);
            return Now;
        });
        var result = AcquireWithStatus(guard);
        Assert.False(result.Allowed);
        Assert.Equal("WriteFailed", result.Status);
        Assert.Equal(1, clocks);
        Assert.Equal(Legacy, File.ReadAllText(StatePath));
    }

    [Fact]
    public void StatusSeparatesRealExhaustionFromInfrastructureRefusal()
    {
        var guard = new VirusTotalQuotaLimiter(StatePath, () => Now, new(1, 10, 10));
        Assert.Equal("Acquired", AcquireWithStatus(guard).Status);
        var exhausted = AcquireWithStatus(guard);
        Assert.Equal("QuotaExhausted", exhausted.Status);
        Assert.Equal(new VirusTotalQuotaSnapshot(1, 1, 1, false), exhausted.Snapshot);
        using var held = AutomaticFileAccess.TryAcquireExclusiveLockFile(StatePath + ".lock", out _);
        Assert.NotNull(held);
        var unavailable = AcquireWithStatus(guard);
        Assert.Equal("LockTimeout", unavailable.Status);
        Assert.Equal(new VirusTotalQuotaSnapshot(1, 10, 10, false), unavailable.Snapshot);
        Assert.False(unavailable.Allowed);
    }

    [Fact]
    public void ConstructorsDoNotCreateParentsAndOversizedLeafRefusesBeforeSidecarCreation()
    {
        var missing = Path.Combine(_root, "not-created", "quota.json");
        _ = new VirusTotalQuotaLimiter(missing);
        Assert.False(Directory.Exists(Path.GetDirectoryName(missing)));
        var tooLong = Path.Combine(_root, new string('q', 251) + ".json");
        Assert.Equal("UnsafePath", AcquireWithStatus(new VirusTotalQuotaLimiter(tooLong)).Status);
        Assert.Empty(Directory.GetFileSystemEntries(_root));
    }

    [Fact]
    public void ADirectoryStateOrSidecarIsPreserved()
    {
        Directory.CreateDirectory(StatePath);
        Assert.Equal("StateUnavailable", AcquireWithStatus(Guard()).Status);
        Directory.Delete(StatePath);
        File.Delete(StatePath + ".lock");
        Directory.CreateDirectory(StatePath + ".lock");
        Assert.Equal("UnsafePath", AcquireWithStatus(Guard()).Status);
        Assert.True(Directory.Exists(StatePath + ".lock"));
        Assert.False(File.Exists(StatePath));
    }

    [Fact]
    public void SnapshotKeepsFourFieldJsonAndDeconstruction()
    {
        var snapshot = new VirusTotalQuotaSnapshot(1, 2, 3, false);
        var (minute, day, month, allowed) = snapshot;
        Assert.Equal((1, 2, 3, false), (minute, day, month, allowed));
        Assert.Equal("{\"UsedLastMinute\":1,\"UsedToday\":2,\"UsedThisMonth\":3,\"RequestAllowed\":false}", JsonSerializer.Serialize(snapshot));
        Assert.Equal(new VirusTotalQuotaSnapshot(1, 2, 3, false), snapshot);
    }

    [Fact]
    public async Task TwoOwnedProcessesPreserveFortyAdmissions()
    {
        await WithChildren(async children =>
        {
            var first = Start(children, "quota", StatePath);
            var second = Start(children, "quota", StatePath);
            var watch = Stopwatch.StartNew();
            await first.Track(Task.WhenAll(Ready(first), Ready(second))).WaitAsync(Remaining(watch));
            await first.Track(Task.WhenAll(first.Track(first.Process.StandardInput.WriteLineAsync("go")), second.Track(second.Process.StandardInput.WriteLineAsync("go")))).WaitAsync(Remaining(watch));
            var output = await first.Track(Task.WhenAll(first.Track(first.Process.StandardOutput.ReadToEndAsync()), second.Track(second.Process.StandardOutput.ReadToEndAsync()))).WaitAsync(Remaining(watch));
            await first.Track(Task.WhenAll(first.Track(first.Process.WaitForExitAsync()), second.Track(second.Process.WaitForExitAsync()))).WaitAsync(Remaining(watch));
            Assert.Equal(0, first.Process.ExitCode);
            Assert.Equal(0, second.Process.ExitCode);
            Assert.All(output, value => Assert.Equal("20", value.Trim()));
            using var state = JsonDocument.Parse(File.ReadAllBytes(StatePath));
            Assert.Equal(40, state.RootElement.GetProperty("recentRequests").GetArrayLength());
            Assert.Equal(40, state.RootElement.GetProperty("dayCount").GetInt32());
            Assert.Equal(40, state.RootElement.GetProperty("monthCount").GetInt32());
            Assert.True(File.Exists(StatePath + ".lock"));
        });
    }

    // A waiter polls while the other limiter holds the gate for one admission; it should then win
    // the window that follows the release. A handful of polls covers a slow write on a loaded runner.
    private const int MaximumFairBusyPolls = 10;

    // One limiter re-entering the gate back to back must not lock out a second one. Before
    // re-acquiring right after its own release, a limiter now leaves a short window that a waiter
    // polling the sidecar can use. Without it, a waiter almost always misses the gap and runs out
    // its whole two-second wait, as the two-process test above did once on windows-2022.
    [Fact]
    public async Task AWaiterIsAdmittedWhileAnotherLimiterReentersTheGateBackToBack()
    {
        using var stop = new CancellationTokenSource();
        // Every admission must persist, as it did in the failing run: the clock advances a second per
        // reading so the minute window never fills, and the day and month budgets are out of reach.
        var seconds = 0L;
        DateTimeOffset Clock() => Now.AddSeconds(Interlocked.Increment(ref seconds));
        var limits = new VirusTotalQuotaLimits(64, 1_000_000, 1_000_000);
        var busy = new VirusTotalQuotaLimiter(StatePath, Clock, limits);
        var admissions = 0;
        var hammer = Task.Run(() =>
        {
            var deadline = Stopwatch.StartNew();
            while (!stop.IsCancellationRequested && deadline.Elapsed < TimeSpan.FromSeconds(20))
            {
                if (busy.TryAcquire(out _)) { Interlocked.Increment(ref admissions); }
            }
        });
        try
        {
            // Admission alone is not the property: a starved waiter is often admitted locally after
            // dozens of busy polls, and runs out of time only on a slower runner. Each waiter must
            // get in within a few polls of the other limiter's release.
            var busyPolls = new List<int>();
            for (var i = 0; i < 10; i++)
            {
                // Start each waiter only once the other limiter is back in its back-to-back rhythm.
                // Waiters started one after another would otherwise starve it in turn.
                var before = Volatile.Read(ref admissions);
                var settle = Stopwatch.StartNew();
                while (Volatile.Read(ref admissions) < before + 3)
                {
                    Assert.True(settle.Elapsed < TimeSpan.FromSeconds(10), "The back-to-back limiter stopped admitting.");
                    await Task.Delay(TimeSpan.FromMilliseconds(5));
                }
                var waiter = new VirusTotalQuotaLimiter(StatePath, Clock, limits);
                var (admitted, status, diagnostics) = await Task.Run(() =>
                {
                    var allowed = waiter.TryAcquire(out _, out var s, out var d);
                    return (allowed, s, d);
                });
                Assert.True(admitted, $"Waiter {i} was refused with {status} after {diagnostics.BusyCount} busy poll(s).");
                busyPolls.Add(diagnostics.BusyCount);
            }
            testOutput.WriteLine($"busy polls per waiter: {string.Join(", ", busyPolls)}");
            Assert.True(busyPolls.Max() <= MaximumFairBusyPolls,
                $"A waiter needed {busyPolls.Max()} busy polls (all: {string.Join(", ", busyPolls)}).");
        }
        finally
        {
            await stop.CancelAsync();
            await hammer.WaitAsync(TimeSpan.FromSeconds(15));
        }
    }

    [Fact]
    public async Task KilledSidecarHolderReleasesAdmissionWithoutDeletingTheFile()
    {
        await WithChildren(async children =>
        {
            var holder = Start(children, "hold", StatePath + ".lock");
            await Ready(holder).WaitAsync(TimeSpan.FromSeconds(15));
            Assert.Equal("LockTimeout", AcquireWithStatus(Guard()).Status);
            holder.Process.Kill(entireProcessTree: true);
            await holder.Track(holder.Process.WaitForExitAsync()).WaitAsync(TimeSpan.FromSeconds(15));
            Assert.True(File.Exists(StatePath + ".lock"));
            Assert.Equal("Acquired", AcquireWithStatus(Guard()).Status);
            Assert.True(File.Exists(StatePath + ".lock"));
        });
    }

    private static byte[] Payload(int count, bool bom)
    {
        byte[] json = bom ? [0xef, 0xbb, 0xbf, .. Encoding.UTF8.GetBytes(Legacy)] : Encoding.UTF8.GetBytes(Legacy);
        if (count == 0) { return json; }
        Assert.True(count >= json.Length);
        var result = new byte[count];
        json.CopyTo(result, 0);
        result.AsSpan(json.Length).Fill((byte)' ');
        return result;
    }

    // Only GREEN tests use this additive API. All five qualifying REDs call the old public API.
    private static (bool Allowed, VirusTotalQuotaSnapshot Snapshot, string Status) AcquireWithStatus(VirusTotalQuotaLimiter guard)
    {
        var method = typeof(VirusTotalQuotaLimiter).GetMethods().SingleOrDefault(value => value.Name == "TryAcquire" && value.GetParameters().Length == 2);
        Assert.NotNull(method);
        object?[] args = [null, null];
        var allowed = Assert.IsType<bool>(method.Invoke(guard, args));
        return (allowed, Assert.IsType<VirusTotalQuotaSnapshot>(args[0]), Assert.IsType<string>(args[1]?.ToString()));
    }

    private OwnedChild Start(List<OwnedChild> children, params string[] args)
    {
        var tests = typeof(QuotaFileCoordinationTests).Assembly.Location;
        var start = new ProcessStartInfo("dotnet")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in new[] { "exec", "--runtimeconfig", Path.ChangeExtension(tests, ".runtimeconfig.json"), "--depsfile",
                     Path.ChangeExtension(tests, ".deps.json"), typeof(WinSight.Response.LockProbe.Program).Assembly.Location }.Concat(args))
        {
            start.ArgumentList.Add(arg);
        }
        var child = new OwnedChild(Assert.IsType<Process>(Process.Start(start)));
        children.Add(child);
        _ = child.Track(ReadError(child.Process.StandardError));
        return child;
    }

    private static Task Ready(OwnedChild child) => child.Track(AssertReady(child.Track(child.Process.StandardOutput.ReadLineAsync())));
    private static async Task AssertReady(Task<string?> read) => Assert.Equal("ready", await read);
    private async Task ReadError(StreamReader reader)
    {
        var buffer = new char[1025];
        var count = 0;
        while (count < buffer.Length)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(count));
            if (read == 0) { break; }
            count += read;
        }
        if (count > 0) { ReportQuotaRefusal(buffer, count); }
        Assert.InRange(count, 0, 1024);
        Assert.Equal(0, count);
    }

    private void ReportQuotaRefusal(char[] buffer, int count)
    {
        // Diagnostics must not mask the existing zero-stderr or retained-output assertions.
        try
        {
            var prefix = new string(buffer, 0, count);
            var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(prefix)));
            var frame = ParseQuotaRefusal(prefix);
            testOutput.WriteLine(FormattableString.Invariant(
                $"quota-refusal stderr-characters={count};prefix-sha256={digest};recognized={frame is not null};{frame ?? "unobserved"}"));
        }
        catch (Exception) { /* A diagnostic callback cannot replace a fixture assertion failure. */ }
    }

    [Fact]
    public void GateDiagnosticsSurviveQuotaRefusalProjection()
    {
        const string prefix = "A serialized quota admission was refused.\r\n"
            + "WSQUOTA:0:LockTimeout:10:20:10\r\n"
            + "WSQGATE:1:True:3:3:3:True:SidecarOpen:32:SidecarOpen:32\r\n";
        var projected = Assert.IsType<string>(ParseQuotaRefusal(prefix));
        Assert.Contains("ordinal=0;status=LockTimeout", projected, StringComparison.Ordinal);
        Assert.Contains("gate-observed=True;gate-attempts=3;gate-completed=3;gate-busy=3", projected, StringComparison.Ordinal);
        Assert.Contains("gate-last-attempt=True;gate-no-attempt=False", projected, StringComparison.Ordinal);
        Assert.Contains("gate-first-busy-point=SidecarOpen;gate-first-native-error=32", projected, StringComparison.Ordinal);
        Assert.Contains("gate-last-busy-point=SidecarOpen;gate-last-native-error=32", projected, StringComparison.Ordinal);
    }

    [Fact]
    public void GateObservationDoesNotChangeTheOldAdmissionOverloads()
    {
        var guard = Guard();
        Assert.True(guard.TryAcquire(out var first));
        Assert.Equal(new VirusTotalQuotaSnapshot(1, 1, 1, true), first);
        Assert.True(guard.TryAcquire(out var second, out var secondStatus));
        Assert.Equal(VirusTotalQuotaStatus.Acquired, secondStatus);
        Assert.Equal(new VirusTotalQuotaSnapshot(2, 2, 2, true), second);
        Assert.True(guard.TryAcquire(out var third, out var thirdStatus, out var observation));
        Assert.Equal(VirusTotalQuotaStatus.Acquired, thirdStatus);
        Assert.Equal(new VirusTotalQuotaSnapshot(3, 3, 3, true), third);
        Assert.True(observation.Observed);
        Assert.True(observation.HasCompletedAttempt);
        Assert.False(observation.NoAttempt);
        Assert.InRange(observation.AttemptsCompleted, 1, observation.AttemptsStarted);
        Assert.InRange(observation.BusyCount, 0, observation.AttemptsCompleted);
    }

    [Fact]
    public void DefaultObservationAndAnObservedNoAttemptAreDistinct()
    {
        VirusTotalQuotaGateDiagnostics unobserved = default;
        Assert.False(unobserved.Observed);
        Assert.False(unobserved.NoAttempt);
        Assert.False(unobserved.HasCompletedAttempt);
        Assert.Equal(0, unobserved.AttemptsStarted);
        Assert.Equal(0, unobserved.AttemptsCompleted);
        Assert.Equal(0, unobserved.BusyCount);
        Assert.Equal(LocalFileLockBusyPoint.Unobserved, unobserved.FirstBusyPoint);
        Assert.Equal(LocalFileLockBusyPoint.Unobserved, unobserved.LastBusyPoint);
        Assert.Null(unobserved.FirstNativeError);
        Assert.Null(unobserved.LastNativeError);

        var tooLong = Path.Combine(_root, new string('q', 251) + ".json");
        var guard = new VirusTotalQuotaLimiter(tooLong);
        Assert.False(guard.TryAcquire(out var snapshot, out var status, out var observation));
        Assert.Equal(VirusTotalQuotaStatus.UnsafePath, status);
        Assert.False(snapshot.RequestAllowed);
        Assert.True(observation.Observed);
        Assert.True(observation.NoAttempt);
        Assert.False(observation.HasCompletedAttempt);
        Assert.Equal(0, observation.AttemptsStarted);
        Assert.Equal(0, observation.AttemptsCompleted);
        Assert.Equal(0, observation.BusyCount);
        Assert.Equal(LocalFileLockBusyPoint.Unobserved, observation.FirstBusyPoint);
        Assert.Equal(LocalFileLockBusyPoint.Unobserved, observation.LastBusyPoint);
        Assert.Null(observation.FirstNativeError);
        Assert.Null(observation.LastNativeError);
        Assert.Empty(Directory.GetFileSystemEntries(_root));
    }

    [Fact]
    public void ARealHeldSidecarReportsCompletedBusyCalls()
    {
        File.WriteAllText(StatePath + ".lock", string.Empty);
        using var held = new FileStream(StatePath + ".lock", FileMode.Open, FileAccess.Read, FileShare.None);
        Assert.False(Guard().TryAcquire(out var snapshot, out var status, out var observation));
        Assert.Equal(VirusTotalQuotaStatus.LockTimeout, status);
        Assert.Equal(new VirusTotalQuotaSnapshot(64, 64, 64, false), snapshot);
        Assert.True(observation.Observed);
        Assert.False(observation.NoAttempt);
        Assert.True(observation.HasCompletedAttempt);
        Assert.InRange(observation.AttemptsStarted, 1, int.MaxValue);
        Assert.Equal(observation.AttemptsStarted, observation.AttemptsCompleted);
        Assert.Equal(observation.AttemptsCompleted, observation.BusyCount);
        Assert.Equal(LocalFileLockBusyPoint.SidecarOpen, observation.FirstBusyPoint);
        Assert.Equal(LocalFileLockBusyPoint.SidecarOpen, observation.LastBusyPoint);
        Assert.True(observation.FirstNativeError is 32 or 33);
        Assert.True(observation.LastNativeError is 32 or 33);
        Assert.False(File.Exists(StatePath));
        Assert.True(File.Exists(StatePath + ".lock"));
    }

    [Theory]
    [InlineData("WSQGATE:1:True:0:0:0:False:Unobserved:-:Unobserved:-", true)]
    [InlineData("WSQGATE:1:True:1:0:0:False:Unobserved:-:Unobserved:-", false)]
    public void AClosedGateFrameSeparatesNoAttemptFromAnInterruptedAttempt(string frame, bool noAttempt)
    {
        var result = Assert.IsType<string>(ParseQuotaRefusal("WSQUOTA:0:StateUnavailable:10:20:10\n" + frame + "\n"));
        Assert.Contains("gate-observed=True", result, StringComparison.Ordinal);
        Assert.Contains("gate-last-attempt=False", result, StringComparison.Ordinal);
        Assert.Contains($"gate-no-attempt={noAttempt}", result, StringComparison.Ordinal);
    }

    [Fact]
    public void LegacyQuotaFramesNeverInventGateObservation()
    {
        var result = Assert.IsType<string>(ParseQuotaRefusal("WSQUOTA:0:LockTimeout:10:20:10\n"));
        Assert.Contains("ordinal=0;status=LockTimeout", result, StringComparison.Ordinal);
        Assert.Contains("gate-observed=False;gate-attempts=0;gate-completed=0;gate-busy=0", result, StringComparison.Ordinal);
        Assert.Contains("gate-last-attempt=False;gate-no-attempt=False", result, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("WSQGATE:2:True:3:3:3:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:true:3:3:3:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:03:3:3:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:-1:0:0:False:Unobserved:-:Unobserved:-")]
    [InlineData("WSQGATE:1:True:2147483648:3:3:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:9223372036854775808:3:3:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:1:2:1:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:3:1:1:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:3:3:4:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:False:3:3:3:True:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:3:3:3:False:SidecarOpen:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:0:0:0:True:Unobserved:-:Unobserved:-")]
    [InlineData("WSQGATE:1:True:3:3:0:True:SidecarOpen:32:Unobserved:-")]
    [InlineData("WSQGATE:1:True:3:3:3:True:PRIVATE_PAYLOAD:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:3:3:3:True:2:32:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:3:3:3:True:SidecarOpen:5:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:3:3:3:True:SidecarOpen:32:SidecarOpen:032")]
    [InlineData("WSQGATE:1:True:3:3:3:True:Unobserved:-:SidecarOpen:32")]
    [InlineData("WSQGATE:1:True:1:1:1:True:SidecarOpen:32:DirectoryBootstrap:33")]
    [InlineData("WSQGATE:1:True:3:3:3:True:SidecarOpen:32:SidecarOpen")]
    [InlineData("WSQGATE:1:True:3:3:3:True:SidecarOpen:32:SidecarOpen:32:PRIVATE_PAYLOAD")]
    [InlineData("WSQGATE:1:True:3:3:3:True:SidecarOpen:32:SidecarOpen:32\nWSQGATE:1:True:3:3:3:True:SidecarOpen:32:SidecarOpen:32")]
    public void MalformedGateFramesRetainOnlyTheClosedLegacyProjection(string frame)
    {
        var result = Assert.IsType<string>(ParseQuotaRefusal("PRIVATE_PAYLOAD\nWSQUOTA:0:LockTimeout:10:20:10\n" + frame + "\n"));
        Assert.Contains("ordinal=0;status=LockTimeout", result, StringComparison.Ordinal);
        Assert.Contains("gate-observed=False;gate-attempts=0;gate-completed=0;gate-busy=0", result, StringComparison.Ordinal);
        Assert.Contains("gate-last-attempt=False;gate-no-attempt=False", result, StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE_PAYLOAD", result, StringComparison.Ordinal);
    }

    [Fact]
    public void GateMetadataNeverRepairsAMalformedOrDuplicateQuotaFrame()
    {
        const string gate = "WSQGATE:1:True:3:3:3:True:SidecarOpen:32:SidecarOpen:32\n";
        Assert.Null(ParseQuotaRefusal("WSQUOTA:0:PRIVATE_PAYLOAD:10:20:10\n" + gate));
        Assert.Null(ParseQuotaRefusal("WSQUOTA:0:LockTimeout:10:20:10\nWSQUOTA:0:LockTimeout:10:20:10\n" + gate));
    }

    [Fact]
    public async Task DiagnosticCallbackFailureCannotMaskTheZeroStderrAssertion()
    {
        using var fixture = new QuotaFileCoordinationTests(new ThrowingQuotaOutput());
        using var stream = new MemoryStream("PRIVATE_PAYLOAD"u8.ToArray());
        using var reader = new StreamReader(stream);
        var failure = await Record.ExceptionAsync(() => fixture.ReadError(reader));
        Assert.IsType<Xunit.Sdk.EqualException>(failure);
    }

    [Theory]
    [InlineData(1024)]
    [InlineData(1025)]
    public async Task DiagnosticCallbackFailurePreservesBothStderrBoundaries(int characters)
    {
        using var fixture = new QuotaFileCoordinationTests(new ThrowingQuotaOutput());
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(new string('x', characters)));
        using var reader = new StreamReader(stream);
        var failure = await Record.ExceptionAsync(() => fixture.ReadError(reader));
        if (characters == 1024) { Assert.IsType<Xunit.Sdk.EqualException>(failure); }
        else { Assert.IsType<Xunit.Sdk.InRangeException>(failure); }
    }

    [Fact]
    public async Task AnActuallyRefusedWorkerReportsClosedGateEvidenceAndStillFailsTheZeroStderrOracle()
    {
        var recorder = new RecordingQuotaOutput();
        using var fixture = new QuotaFileCoordinationTests(recorder);
        File.WriteAllText(fixture.StatePath + ".lock", string.Empty);
        using var held = new FileStream(fixture.StatePath + ".lock", FileMode.Open, FileAccess.Read, FileShare.None);
        var observedRefusalExit = false;
        var failure = await Record.ExceptionAsync(() => WithChildren(async children =>
        {
            var worker = fixture.Start(children, "quota", fixture.StatePath);
            var watch = Stopwatch.StartNew();
            await Ready(worker).WaitAsync(Remaining(watch));
            await worker.Track(worker.Process.StandardInput.WriteLineAsync("go")).WaitAsync(Remaining(watch));
            var output = await worker.Track(worker.Process.StandardOutput.ReadToEndAsync()).WaitAsync(Remaining(watch));
            await worker.Track(worker.Process.WaitForExitAsync()).WaitAsync(Remaining(watch));
            Assert.Equal(5, worker.Process.ExitCode);
            Assert.Empty(output);
            observedRefusalExit = true;
        }));
        Assert.True(observedRefusalExit);
        var aggregate = Assert.IsType<AggregateException>(failure);
        Assert.IsType<Xunit.Sdk.EqualException>(Assert.Single(aggregate.InnerExceptions));
        var message = Assert.IsType<string>(recorder.Message);
        Assert.Contains("recognized=True;ordinal=0;status=LockTimeout", message, StringComparison.Ordinal);
        Assert.Contains("gate-observed=True", message, StringComparison.Ordinal);
        Assert.Contains("gate-last-attempt=True;gate-no-attempt=False", message, StringComparison.Ordinal);
        Assert.Contains("gate-first-busy-point=SidecarOpen", message, StringComparison.Ordinal);
        Assert.Contains("gate-last-busy-point=SidecarOpen", message, StringComparison.Ordinal);
        Assert.Matches("gate-first-native-error=3[23]", message);
        Assert.Matches("gate-last-native-error=3[23]", message);
        Assert.False(File.Exists(fixture.StatePath));
    }

    private sealed class RecordingQuotaOutput : ITestOutputHelper
    {
        public string? Message { get; private set; }
        public void WriteLine(string message) => Message = message;
        public void WriteLine(string format, params object[] args) => WriteLine(string.Format(CultureInfo.InvariantCulture, format, args));
    }

    private sealed class ThrowingQuotaOutput : ITestOutputHelper
    {
        public void WriteLine(string message) => throw new InvalidOperationException("PRIVATE_CALLBACK_PAYLOAD");
        public void WriteLine(string format, params object[] args) => throw new InvalidOperationException("PRIVATE_CALLBACK_PAYLOAD");
    }

    private static readonly string[] GateBusyPoints =
    [
        "ParentMetadataTraversal", "SidecarOpen", "DirectoryBootstrap", "SidecarRecheck",
        "SidecarInitialize", "ParentWriteProtectionRoot", "ParentWriteProtectionAncestor",
    ];

    private static string ParseQuotaGate(string prefix)
    {
        const string unobserved = "gate-observed=False;gate-attempts=0;gate-completed=0;gate-busy=0;gate-last-attempt=False;gate-no-attempt=False;gate-first-busy-point=Unobserved;gate-first-native-error=-;gate-last-busy-point=Unobserved;gate-last-native-error=-";
        var frames = prefix.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.TrimEnd('\r')).Where(line => line.StartsWith("WSQGATE:", StringComparison.Ordinal)).ToArray();
        if (frames.Length != 1) { return unobserved; }
        var fields = frames[0].Split(':');
        if (fields.Length != 11 || fields[1] != "1" || fields[2] is not ("True" or "False")
            || fields[6] is not ("True" or "False")
            || !QuotaCounter(fields[3], out var started) || started > int.MaxValue
            || !QuotaCounter(fields[4], out var completed) || completed > started || started - completed > 1
            || !QuotaCounter(fields[5], out var busy) || busy > completed) { return unobserved; }
        var observed = fields[2] == "True";
        // Wire field 6 means a completed call is available, not that the final started call returned.
        var hasCompleted = fields[6] == "True";
        if (hasCompleted != (completed > 0) || (!observed && started != 0)) { return unobserved; }
        if (busy == 0)
        {
            if (fields[7] != "Unobserved" || fields[8] != "-"
                || fields[9] != "Unobserved" || fields[10] != "-") { return unobserved; }
        }
        else if (!GateBusyPoints.Contains(fields[7], StringComparer.Ordinal)
                 || !GateBusyPoints.Contains(fields[9], StringComparer.Ordinal)
                 || fields[8] is not ("-" or "32" or "33") || fields[10] is not ("-" or "32" or "33")
                 || (busy == 1 && (fields[7] != fields[9] || fields[8] != fields[10]))) { return unobserved; }
        return FormattableString.Invariant($"gate-observed={observed};gate-attempts={started};gate-completed={completed};gate-busy={busy};gate-last-attempt={hasCompleted};gate-no-attempt={observed && started == 0};gate-first-busy-point={fields[7]};gate-first-native-error={fields[8]};gate-last-busy-point={fields[9]};gate-last-native-error={fields[10]}");
    }

    private static string? ParseQuotaRefusal(string prefix)
    {
        var frames = prefix.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.TrimEnd('\r')).Where(line => line.StartsWith("WSQUOTA:", StringComparison.Ordinal)).ToArray();
        if (frames.Length != 1) { return null; }
        var fields = frames[0].Split(':');
        if (fields.Length != 6 || !QuotaStatusTokens.Contains(fields[2], StringComparer.Ordinal)
            || !QuotaCounter(fields[1], out var ordinal) || ordinal > 19
            || !QuotaCounter(fields[3], out var begin) || !QuotaCounter(fields[4], out var end) || end < begin
            || !QuotaCounter(fields[5], out var frequency) || frequency == 0) { return null; }
        return FormattableString.Invariant($"ordinal={ordinal};status={fields[2]};begin={begin};end={end};frequency={frequency};elapsedMs={1000d * (end - begin) / frequency:F3};{ParseQuotaGate(prefix)}");
    }

    private static bool QuotaCounter(string value, out long parsed) =>
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed)
        && parsed >= 0 && parsed.ToString(CultureInfo.InvariantCulture) == value;

    private sealed class OwnedChild(Process process)
    {
        public Process Process { get; } = process;
        public List<Task> Operations { get; } = [];
        public Task Track(Task operation) { Operations.Add(operation); return operation; }
        public Task<T> Track<T>(Task<T> operation) { Operations.Add(operation); return operation; }
    }
    private static TimeSpan Remaining(Stopwatch watch)
    {
        var remaining = TimeSpan.FromSeconds(30) - watch.Elapsed;
        Assert.True(remaining > TimeSpan.Zero, "Owned child operation exceeded its single 30-second budget.");
        return remaining;
    }

    private static async Task WithChildren(Func<List<OwnedChild>, Task> body)
    {
        var children = new List<OwnedChild>();
        Exception? primary = null;
        var cleanup = new List<Exception>();
        try { await body(children); }
        catch (Exception failure) { primary = failure; }
        var watch = Stopwatch.StartNew();
        foreach (var child in children)
        {
            Attempt(() => { if (!child.Process.HasExited) { child.Process.Kill(entireProcessTree: true); } }, cleanup);
            Attempt(() => child.Track(child.Process.WaitForExitAsync()), cleanup);
        }
        foreach (var child in children)
        {
            foreach (var operation in child.Operations)
            {
                try
                {
                    var remaining = TimeSpan.FromSeconds(15) - watch.Elapsed;
                    Assert.True(remaining > TimeSpan.Zero || operation.IsCompleted, "Owned child cleanup exceeded its shared 15-second budget.");
                    if (operation.IsCompleted) { await operation; }
                    else { await operation.WaitAsync(remaining); }
                }
                catch (Exception failure) { cleanup.Add(failure); }
            }
            Attempt(child.Process.Dispose, cleanup);
        }
        Rethrow(primary, cleanup);
    }

    private static void Attempt(Action action, List<Exception> failures)
    {
        try { action(); }
        catch (Exception failure) { failures.Add(failure); }
    }

    private static void Rethrow(Exception? primary, List<Exception> cleanup)
    {
        if (cleanup.Count > 0)
        {
            if (primary is not null) { cleanup.Insert(0, primary); }
            throw new AggregateException("Quota fixture operation or cleanup failed.", cleanup);
        }
        if (primary is not null) { ExceptionDispatchInfo.Capture(primary).Throw(); }
    }
}
