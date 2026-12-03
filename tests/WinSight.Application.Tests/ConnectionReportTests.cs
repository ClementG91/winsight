using System.Globalization;
using System.Net;
using System.Net.Sockets;
using WinSight.Reporting;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>What a row of the connections report names when the socket has no peer.</summary>
public sealed class ConnectionReportTests
{
    /// <summary>
    /// A listening socket has no remote endpoint: its row used to read <c>TCP 0.0.0.0:0</c> and every
    /// UDP row read <c>UDP *:*</c>, which hid the one thing worth knowing, the open port.
    /// </summary>
    [Fact]
    public void SocketsWithoutAPeerAreTitledByTheirLocalEndpoint()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var tcpEndpoint = listener.LocalEndpoint.ToString();
        var udpEndpoint = udp.Client.LocalEndPoint!.ToString();

        var report = Adapters.Connections(flaggedOnly: false, allowNetworkLookups: false);

        Assert.Equal($"TCP {tcpEndpoint}", OwnRow(report, "TCP", tcpEndpoint).Title);
        var udpRow = OwnRow(report, "UDP", udpEndpoint);
        Assert.Equal($"UDP {udpEndpoint}", udpRow.Title);
        // UDP has no state: the detail used to end with "(pid N), " and nothing after it.
        Assert.EndsWith($"(pid {Environment.ProcessId})", udpRow.Detail, StringComparison.Ordinal);
        Assert.EndsWith(", LISTENING", OwnRow(report, "TCP", tcpEndpoint).Detail, StringComparison.Ordinal);
    }

    private static ReportItem OwnRow(ToolReport report, string protocol, string? local) =>
        Assert.Single(report.Items, item =>
            item.Fields.TryGetValue("local", out var value) && value == local
            && item.Fields["protocol"] == protocol
            && item.Fields["pid"] == Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
}
