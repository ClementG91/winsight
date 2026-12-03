using Xunit;

namespace WinSight.NetConfig.Tests;

/// <summary>What a proxy address points at, and what of it may be shown.</summary>
public sealed class ProxyAddressTests
{
    [Theory]
    [InlineData("proxy.corp:8080", "proxy.corp:8080")]
    [InlineData("http://bob:s3cret@proxy.corp:8080", "http://***@proxy.corp:8080")]
    [InlineData("bob:s3cret@proxy.corp:8080", "***@proxy.corp:8080")]
    [InlineData("http=bob:s3cret@a:1;https=eve:other@b:2", "http=***@a:1;https=***@b:2")]
    [InlineData("http=http://bob:s3cret@a:1 socks=eve:other@b:2", "http=http://***@a:1 socks=***@b:2")]
    [InlineData("http://a/x.pac?mail=b@c", "http://a/x.pac?mail=***@c")]
    [InlineData("http://bob:p@s3cret@proxy.corp:8080", "http://***@proxy.corp:8080")]
    [InlineData("https=bob:x=s3cret@a:1", "https=***@a:1")]
    [InlineData("bob:x=s3cret@a:1", "***@a:1")]
    [InlineData("http://127.0.0.1:9/a@b.pac", "http://127.0.0.1:9/a@b.pac")]
    public void APasswordIsNeverShown(string value, string shown)
    {
        Assert.Equal(shown, ProxyAddress.WithoutCredentials(value));
        Assert.DoesNotContain("s3cret", ProxyAddress.WithoutCredentials(value), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("127.0.0.1:8080", new[] { 8080 })]
    [InlineData("localhost:8080", new[] { 8080 })]
    [InlineData("127.9.9.9:1", new[] { 1 })]
    [InlineData("[::1]:8080", new[] { 8080 })]
    [InlineData("[::ffff:127.0.0.1]:8080", new[] { 8080 })]
    [InlineData("0.0.0.0:8080", new[] { 8080 })]
    [InlineData("http=127.0.0.1:80;https=127.0.0.1:443;socks=127.0.0.1:80", new[] { 80, 443 })]
    [InlineData("http=proxy.corp:80;https=localhost:8443", new[] { 8443 })]
    [InlineData("http://127.0.0.1:9000/proxy.pac", new[] { 9000 })]
    [InlineData("http://***@127.0.0.1:9000", new[] { 9000 })]
    [InlineData("http://localhost/proxy.pac", new[] { 80 })]
    [InlineData("proxy.corp:8080", new int[0])]
    [InlineData("127.0.0.1.evil.example:8080", new int[0])]
    [InlineData("file://C:/proxy.pac", new int[0])]
    [InlineData("not an address at all ::::", new int[0])]
    [InlineData("", new int[0])]
    public void OnlyAnAddressOfThisComputerHasALocalPort(string value, int[] ports) =>
        Assert.Equal(ports, ProxyAddress.LocalPorts(value));

    [Theory]
    [InlineData("http://wpad/wpad.dat", true)]
    [InlineData(" HTTP://wpad/wpad.dat", true)]
    [InlineData("https://corp/proxy.pac", false)]
    [InlineData("file:///C:/proxy.pac", false)]
    public void OnlyPlainHttpCanBeRewrittenOnTheWay(string value, bool plain) =>
        Assert.Equal(plain, ProxyAddress.IsPlainHttp(value));
}
