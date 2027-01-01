using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;

using WinSight.Core;
using WinSight.Persistence;

using Xunit;

namespace WinSight.Persistence.Tests;

/// <summary>
/// The shipping scheduled-task source, as opposed to the scripted stub the enumerator tests drive.
/// </summary>
/// <remarks>
/// <b>Why these exist.</b> <c>ScheduledTaskEnumeratorTests</c> proves the enumerator propagates
/// <see cref="IScheduledTaskSource.Unreadable"/> — but it proves it against a stub that simply
/// returns <c>true</c>. Nothing covered whether <see cref="ComScheduledTaskSource"/>, the only
/// implementation that ships, can ever <i>set</i> that flag. It could not: late binding raises
/// every COM failure wrapped in a <see cref="TargetInvocationException"/>, which matched none of
/// the types the catch filter listed, so a stopped Task Scheduler service threw straight through
/// and took the whole persistence scan with it while <c>Unreadable</c> stayed <c>false</c>.
///
/// A green regression test guarding the seam instead of the component is the failure mode these
/// tests close: they drive the real classification with the exception shapes the runtime actually
/// produces, and they hold the real source to its own "never throws" contract.
/// </remarks>
public sealed class ComScheduledTaskSourceTests
{
    /// <summary>A managed stand-in for a COM member that fails: the wrapper is what matters here.</summary>
    /// <remarks>
    /// CA2201 is suppressed deliberately and narrowly. The rule exists to stop production code
    /// raising runtime-reserved types; here the whole point is to reproduce the exact shape COM
    /// interop hands back, and substituting a friendlier type would test something the runtime
    /// never produces.
    /// </remarks>
    public sealed class Thrower
    {
#pragma warning disable CA2201
        public void FailLikeCom() => throw new COMException("RPC server unavailable.", unchecked((int)0x800706BA));
#pragma warning restore CA2201

        public void FailLikeMissingFile() => throw new FileNotFoundException("No such folder.");

        // Not reserved, and genuinely how a late-binding defect in WinSight itself would surface.
        public void FailLikeABug() => throw new InvalidCastException("Unexpected member shape.");
    }

    private static Exception RaiseThroughLateBinding(string member) =>
        Assert.ThrowsAny<Exception>(() => typeof(Thrower).InvokeMember(
            member,
            BindingFlags.InvokeMethod,
            binder: null,
            new Thrower(),
            args: null,
            CultureInfo.InvariantCulture));

    // The bug, stated as a test: the runtime wraps, and the filter has to see past the wrapper.
    [Theory]
    [InlineData(nameof(Thrower.FailLikeCom))]
    [InlineData(nameof(Thrower.FailLikeMissingFile))]
    public void AFailureRaisedThroughLateBindingIsClassifiedAsRecoverable(string member)
    {
        var raised = RaiseThroughLateBinding(member);

        // Guard the premise: if reflection ever stopped wrapping, this test would still be honest
        // rather than silently asserting something easier than the real condition.
        Assert.IsType<TargetInvocationException>(raised);

        Assert.True(
            ComScheduledTaskSource.IsRecoverable(raised),
            $"{member} arrived as {raised.GetType().Name}/{raised.InnerException?.GetType().Name} " +
            "and must be read as 'could not look', not thrown at the caller.");
    }

    // Without this, a predicate that just returned true would pass everything above.
    [Fact]
    public void ADefectInWinSightIsNotDisguisedAsAnUnreadableSource()
    {
        var raised = RaiseThroughLateBinding(nameof(Thrower.FailLikeABug));

        Assert.False(ComScheduledTaskSource.IsRecoverable(raised));
    }

    [Fact]
    public void AnUnwrappedFailureIsStillClassified()
    {
        // Activator.CreateInstance and the CLR's own HRESULT mapping can both surface these
        // directly, so unwrapping must not become the only path that works.
#pragma warning disable CA2201
        Assert.True(ComScheduledTaskSource.IsRecoverable(new COMException()));
#pragma warning restore CA2201
        Assert.True(ComScheduledTaskSource.IsRecoverable(new UnauthorizedAccessException()));
        Assert.False(ComScheduledTaskSource.IsRecoverable(new InvalidCastException()));
    }

    /// <summary>
    /// The contract on <see cref="IScheduledTaskSource.Enumerate"/> is "never throws". This holds the
    /// shipping implementation to it against the live machine, whatever state its service is in.
    /// </summary>
    [Fact]
    public void TheRealSourceEitherSeesTasksOrSaysItCouldNotLook()
    {
        var source = new ComScheduledTaskSource();

        var tasks = source.Enumerate().ToList();

        // Never "empty and fine": an empty list is only ever allowed alongside an explicit
        // admission that the source was unreadable.
        Assert.True(
            tasks.Count > 0 || source.Unreadable,
            "The source returned no tasks without reporting itself unreadable, which is the exact "
            + "blind spot this component exists to remove.");
    }

    /// <summary>
    /// The service leaves out, without an error, the tasks the caller may not read: measured on Windows 11
    /// build 26300, 210 tasks unelevated and none of the protected ones, with no sign of a gap. Taken for
    /// the full list, that removed them from Guardian's baseline and announced them all as new at the next
    /// elevated launch.
    /// </summary>
    [Fact]
    public void AnUnelevatedListIsNeverTakenForEveryTask()
    {
        var source = new ComScheduledTaskSource(seesEveryTask: () => false);

        _ = source.Enumerate().ToList();

        Assert.True(source.Unreadable);
        Assert.Null(source.UnreadableFolders); // the service does not say where the hidden tasks are
    }

    [Fact]
    public void ProtectedTasksAreNotAnnouncedAgainByEachElevatedLaunch()
    {
        var elevated = true;
        var tasks = new FilteredSource(() => elevated);
        var scanner = new PersistenceScanner([new ScheduledTaskEnumerator(tasks)], new NoSignatures());
        var now = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
        var core = new PersistenceMonitorCore();
        core.SeedBaseline(scanner.ScanWithCoverage());

        elevated = false;
        Assert.Empty(core.Reconcile(scanner.ScanWithCoverage(), now));
        elevated = true;
        Assert.Empty(core.Reconcile(scanner.ScanWithCoverage(), now.AddMinutes(1)));

        // A protected task planted meanwhile is still announced: the location had been read in full.
        tasks.Planted = true;
        Assert.Equal("Planted", Assert.Single(core.Reconcile(scanner.ScanWithCoverage(), now.AddMinutes(2))).Entry.Name);
    }

    /// <summary>The real source's contract, over tasks that only an elevated caller sees.</summary>
    private sealed class FilteredSource(Func<bool> elevated) : IScheduledTaskSource
    {
        private readonly ComScheduledTaskSource _real = new(elevated);

        public bool Planted { get; set; }

        public bool Unreadable => !elevated() && _real.Unreadable;

        public IReadOnlyCollection<string>? UnreadableFolders => Unreadable ? _real.UnreadableFolders : [];

        public IEnumerable<ScheduledTaskDefinition> Enumerate()
        {
            _ = _real.Enumerate().Count();
            yield return Task("Visible");
            if (elevated())
            {
                yield return Task("Protected");
                if (Planted)
                {
                    yield return Task("Planted");
                }
            }
        }

        private static ScheduledTaskDefinition Task(string name) =>
            new($@"\{name}", $"<Task><Actions><Exec><Command>C:\\{name}.exe</Command></Exec></Actions></Task>");
    }

    private sealed class NoSignatures : ISignatureVerifier
    {
        public SignatureVerdict Verify(string path, CancellationToken cancellationToken = default) => SignatureVerdict.Missing;

        public IReadOnlyDictionary<string, SignatureVerdict> VerifyMany(
            IReadOnlyCollection<string> paths, CancellationToken cancellationToken = default) =>
            new Dictionary<string, SignatureVerdict>();
    }
}
