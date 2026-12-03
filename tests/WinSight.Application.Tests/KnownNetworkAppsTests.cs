using Xunit;

namespace WinSight.Application.Tests;

/// <summary>The file of known applications: bounded, and never trusted to be well formed.</summary>
public sealed class KnownNetworkAppsTests : IDisposable
{
    private static readonly DateTimeOffset At = new(2026, 12, 3, 14, 0, 0, TimeSpan.Zero);
    private readonly string _folder = Directory.CreateTempSubdirectory("winsight-known-").FullName;

    private string File => Path.Combine(_folder, "known.json");

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static NetworkApp App(string key, string? pathKey = null) =>
        new(key, pathKey ?? "path|" + key, key, NetworkAppTrust.Signed, null);

    [Fact]
    public void WhatIsSavedIsReadBack()
    {
        var known = KnownNetworkApps.Empty(At);
        Assert.True(known.Add(App("signed|a")));
        Assert.True(known.Save(File));

        var loaded = KnownNetworkApps.Load(File);

        Assert.NotNull(loaded);
        Assert.Equal(At, loaded.CheckedAt);
        Assert.True(loaded.Contains(App("SIGNED|A")));
        Assert.False(loaded.Contains(App("signed|b")));
        Assert.False(loaded.Add(App("signed|a")));
    }

    [Fact]
    public void AFileTooLargeIsNotRead()
    {
        var known = KnownNetworkApps.Empty(At);
        known.Add(App("signed|a"));
        Assert.True(known.Save(File));
        using (var file = new FileStream(File, FileMode.Append))
        {
            // Still valid JSON: only its size is wrong.
            file.Write(System.Text.Encoding.ASCII.GetBytes(new string(' ', 32 * 1024 * 1024)));
        }

        Assert.Null(KnownNetworkApps.Load(File));
    }

    [Fact]
    public void AnApplicationThatCanNoLongerBeCheckedIsKnownByItsPlace()
    {
        var known = KnownNetworkApps.Empty(At);
        known.Add(App("signed|a", "path|a"));

        Assert.True(known.Contains(new("path|a", "path|a", "a", NetworkAppTrust.Unverified, null)));
        // The other way would let an unsigned file take the place of a signed one unseen.
        Assert.False(known.Contains(new("unsigned|a", "path|a", "a", NetworkAppTrust.Unsigned, null)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("""{"schemaVersion":2,"checkedAt":"2026-12-03T14:00:00Z","apps":[]}""")]
    [InlineData("""{"schemaVersion":1,"apps":[]}""")]
    [InlineData("""{"schemaVersion":1,"checkedAt":"2026-12-03T14:00:00Z"}""")]
    [InlineData("""{"schemaVersion":1,"checkedAt":"2026-12-03T14:00:00Z","apps":null}""")]
    [InlineData("""{"schemaVersion":1,"checkedAt":"2026-12-03T14:00:00Z","apps":[null]}""")]
    public void AnUnusableFileIsNoFile(string content)
    {
        System.IO.File.WriteAllText(File, content);

        Assert.Null(KnownNetworkApps.Load(File));
    }

    [Fact]
    public void NoFileAndAFolderInItsPlaceAreNoFile()
    {
        Assert.Null(KnownNetworkApps.Load(File));
        Assert.Null(KnownNetworkApps.Load(_folder));
    }

    [Fact]
    public void PastTheLimitTheOldestAreForgotten()
    {
        var known = KnownNetworkApps.Empty(At);
        for (var i = 0; i <= KnownNetworkApps.MaxApps / 2; i++)
        {
            known.Add(App($"signed|{i}"));
        }

        Assert.Equal(KnownNetworkApps.MaxApps, known.Count);
        Assert.False(known.Contains(App("signed|0")));
        Assert.True(known.Contains(App("signed|1")));
    }

    [Fact]
    public void AVeryLongNameIsKeptShort()
    {
        var name = new string('a', 30_000);
        var known = KnownNetworkApps.Empty(At);
        known.Add(App(name + "1"));
        known.Save(File);

        Assert.True(new FileInfo(File).Length < 1000);
        Assert.True(known.Contains(App(name.ToUpperInvariant() + "1")));
        Assert.False(known.Contains(App(name + "2")));
    }
}
