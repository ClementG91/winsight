using WinSight.Response;

using Xunit;

namespace WinSight.Application.Tests;

/// <summary>How a pid a live camera or microphone source names is turned into the app behind it.</summary>
public sealed class CaptureProcessResolverTests
{
    private const string Recorder = @"C:\Tools\recorder.exe";

    [Fact]
    public void TheIdentityCarriesWhenTheProcessStarted()
    {
        var inspector = new ScriptedInspector(new ProcessIdentity(42, 100, Recorder, null));

        var identity = new Win32CaptureProcessResolver(inspector).Resolve(42);

        Assert.NotNull(identity);
        Assert.Equal((Recorder, (long?)100), (identity.ImagePath, identity.StartTicks));
    }

    /// <summary>The pid was given to another process while it was being read: nothing is named.</summary>
    [Fact]
    public void APidThatChangesHandsWhileItIsReadIsNotResolved()
    {
        var inspector = new ScriptedInspector(
            new ProcessIdentity(42, 100, Recorder, null),
            new ProcessIdentity(42, 200, @"C:\Tools\other.exe", null));

        Assert.Null(new Win32CaptureProcessResolver(inspector).Resolve(42));
    }

    [Fact]
    public void AProcessThatExitsWhileItIsReadIsNotResolved()
    {
        var inspector = new ScriptedInspector(new ProcessIdentity(42, 100, Recorder, null), null);

        Assert.Null(new Win32CaptureProcessResolver(inspector).Resolve(42));
    }

    private sealed class ScriptedInspector(params ProcessIdentity?[] captures) : IProcessInspector
    {
        private int _next;

        public ProcessIdentity? Capture(int pid, bool hashImage = false) =>
            captures[Math.Min(_next++, captures.Length - 1)];
    }
}
