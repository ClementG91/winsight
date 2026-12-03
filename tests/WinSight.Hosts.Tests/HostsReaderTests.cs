using Xunit;

namespace WinSight.Hosts.Tests;

public sealed class HostsReaderTests
{
    private static readonly string[] Sample =
    {
        "# Copyright header",
        "127.0.0.1       localhost",
        "0.0.0.0 ads.tracker.example      # benign adblock sink",
        "127.0.0.1   www.mcafee.com",           // AV blackhole
        "203.0.113.66  login.mybank.example",   // external hijack
        "   ",                                    // blank
        "203.0.113.66 a.example b.example",       // one IP, two names
    };

    [Fact]
    public void Parse_SkipsCommentsAndBlanks_ExpandsMultiNameLines()
    {
        var entries = HostsReader.Parse(Sample);

        Assert.Equal(6, entries.Count); // localhost, ads, mcafee, mybank, a, b
        Assert.Contains(entries, e => e is { IpAddress: "203.0.113.66", Hostname: "a.example" });
        Assert.Contains(entries, e => e is { IpAddress: "203.0.113.66", Hostname: "b.example" });
    }

    [Fact]
    public void MalformedActiveLinesAreCountedAndNeverBecomeFalseRedirects()
    {
        var parsed = HostsReader.ParseWithCoverage([
            "this-is-not-an-ip update.example",
            "127.0.0.1",
            "127.0.0.1 localhost",
        ]);

        Assert.Equal(2, parsed.MalformedLines);
        Assert.Single(parsed.Entries);
        Assert.Equal("localhost", parsed.Entries[0].Hostname);
    }

    [Fact]
    public void BenignAdblockSink_IsNotFlagged()
    {
        var e = new HostEntry("0.0.0.0", "ads.tracker.example");
        Assert.False(e.Notable);
    }

    [Fact]
    public void SinkingSecurityDomain_IsFlagged()
    {
        var e = new HostEntry("127.0.0.1", "www.mcafee.com");
        Assert.True(e.Notable);
        Assert.Contains("AV/Update", e.Reason);
    }

    [Fact]
    public void ExternalRedirect_IsFlagged()
    {
        var e = new HostEntry("203.0.113.66", "login.mybank.example");
        Assert.True(e.Notable);
        Assert.Contains("hijack", e.Reason);
    }

    [Fact]
    public void PlainLocalhost_IsNotFlagged()
    {
        var e = new HostEntry("127.0.0.1", "localhost");
        Assert.False(e.Notable);
    }

    /// <summary>
    /// Every spelling of "nowhere" is a sink. The four literal strings the check used to compare
    /// against reported each of these as a redirect to an external address.
    /// </summary>
    [Theory]
    [InlineData("127.1")]
    [InlineData("0")]
    [InlineData("127.0.0.2")]
    [InlineData("0.0.0.1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("0:0:0:0:0:0:0:1")]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    public void EverySpellingOfASinkAddressIsASink(string address)
    {
        var ads = new HostEntry(address, "ads.tracker.example");
        var update = new HostEntry(address, "update.microsoft.com");

        Assert.True(ads.IsSink);
        Assert.False(ads.Notable);
        Assert.True(update.Notable);
        Assert.Contains("AV/Update", update.Reason);
    }

    [Theory]
    [InlineData("203.0.113.66")]
    [InlineData("10.0.0.5")]
    [InlineData("192.168.1.1")]
    [InlineData("::ffff:203.0.113.66")]
    [InlineData("2001:db8::1")]
    public void AnyOtherAddressIsARedirect(string address)
    {
        var e = new HostEntry(address, "login.mybank.example");

        Assert.False(e.IsSink);
        Assert.True(e.Notable);
    }

    /// <summary>
    /// Docker Desktop writes its own names to the hosts file, under a domain reserved for private use.
    /// Pointing such a name at the local network is what the domain is for.
    /// </summary>
    [Theory]
    [InlineData("192.168.1.20", "host.docker.internal")]
    [InlineData("10.0.0.5", "nas.local")]
    [InlineData("172.16.0.1", "router.home.arpa")]
    [InlineData("172.31.255.254", "app.test")]
    [InlineData("169.254.10.1", "printer.local")]
    [InlineData("::ffff:192.168.1.20", "host.docker.internal")]
    [InlineData("fd12:3456::1", "nas.internal")]
    [InlineData("fe80::1", "printer.local")]
    public void APrivateNameOnThePrivateNetworkIsNotFlagged(string address, string hostname)
    {
        var e = new HostEntry(address, hostname);

        Assert.False(e.IsSink);
        Assert.False(e.Notable);
        Assert.Null(e.Reason);
    }

    /// <summary>A public name sent to the local network stays visible, and is not called external.</summary>
    [Theory]
    [InlineData("192.168.1.66", "login.mybank.example.com")]
    [InlineData("10.0.0.5", "login.mybank.com")]
    [InlineData("fd12:3456::1", "login.mybank.com")]
    [InlineData("fe80::1", "login.mybank.com")]
    [InlineData("192.168.1.66", "internal.mybank.com")]
    [InlineData("192.168.1.66", "docker.internal.evil.com")]
    [InlineData("192.168.1.66", "nas")]
    [InlineData("192.168.1.66", "wpad")]
    [InlineData("192.168.1.66", "wpad.local")]
    [InlineData("192.168.1.66", "windowsupdate.internal")]
    public void AnyOtherNameOnThePrivateNetworkIsFlaggedAsPrivateNotExternal(string address, string hostname)
    {
        var e = new HostEntry(address, hostname);

        Assert.True(e.Notable);
        Assert.Contains("private network address", e.Reason, StringComparison.Ordinal);
        Assert.DoesNotContain("external", e.Reason, StringComparison.Ordinal);
    }

    /// <summary>The neighbours of the private ranges are public, whatever the name.</summary>
    [Theory]
    [InlineData("172.15.0.1")]
    [InlineData("172.32.0.1")]
    [InlineData("192.169.0.1")]
    [InlineData("11.0.0.1")]
    [InlineData("169.253.0.1")]
    [InlineData("100.64.0.1")]
    [InlineData("2001:db8::1")]
    public void APrivateNameOnAPublicAddressIsStillAnExternalRedirect(string address)
    {
        var e = new HostEntry(address, "host.docker.internal");

        Assert.True(e.Notable);
        Assert.Contains("external address", e.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Snapshot_OnRealHostsFile_DoesNotThrow()
    {
        var entries = new HostsReader().Snapshot();
        Assert.NotNull(entries);
    }
}
