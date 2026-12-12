using Xunit;

namespace WinSight.Dashboard.Tests;

/// <summary>The dashboard's exit: every monitor is released, whatever one of them does.</summary>
/// <remarks>
/// In v0.16.4 the camera monitor threw while it was released, and the exit stopped there: the network
/// alerts were not stopped, the ETW attribution session was left running and the tray icon stayed.
/// </remarks>
public sealed class ShutdownSequenceTests
{
    [Fact]
    public void AStepThatThrowsDoesNotSkipTheStepsAfterIt()
    {
        var ran = new List<string>();
        var sequence = new ShutdownSequence();
        sequence.Add("camera and microphone", () => throw new InvalidCastException("E_NOINTERFACE"));
        sequence.Add("network alerts", () => ran.Add("network alerts"));
        sequence.Add("attribution session", () => ran.Add("attribution session"));

        var failures = sequence.Run();

        Assert.Equal(["network alerts", "attribution session"], ran);
        var failure = Assert.Single(failures);
        Assert.Equal("camera and microphone", failure.Step);
        Assert.IsType<InvalidCastException>(failure.Exception);
    }

    [Fact]
    public void StepsRunOnceInTheOrderTheyWereAdded()
    {
        var ran = new List<int>();
        var sequence = new ShutdownSequence();
        foreach (var i in Enumerable.Range(1, 4))
        {
            sequence.Add($"step {i}", () => ran.Add(i));
        }

        Assert.Empty(sequence.Run());
        Assert.Empty(sequence.Run());

        Assert.Equal([1, 2, 3, 4], ran);
    }

    [Fact]
    public void EveryFailureIsKept()
    {
        var sequence = new ShutdownSequence();
        sequence.Add("first", () => throw new InvalidOperationException("one"));
        sequence.Add("second", () => throw new IOException("two"));

        var failures = sequence.Run();

        Assert.Equal(["first", "second"], failures.Select(f => f.Step));
    }
}
