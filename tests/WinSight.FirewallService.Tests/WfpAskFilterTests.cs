using System.Runtime.InteropServices;
using System.Text;
using WinSight.Firewall;
using Xunit;

namespace WinSight.FirewallService.Tests;

/// <summary>
/// The filter set Ask installs, checked without creating a filter: what is wanted, what changes
/// between two sets, and what the verification refuses.
/// </summary>
public sealed class WfpAskFilterTests
{
    private static readonly AppFirewallPolicy[] Rules =
    [
        new(@"C:\apps\blocked.exe", OutboundAction.Block),
        new(@"C:\apps\allowed.exe", OutboundAction.Allow),
    ];

    /// <summary>The set as Windows would return it after a clean install.</summary>
    private static List<WfpProvisioning.OwnedFilter> Installed(IReadOnlyList<WfpProvisioning.DesiredFilter> desired) =>
        [.. WfpProvisioning.Expected(desired).Select(pair => new WfpProvisioning.OwnedFilter(
            pair.Key,
            WfpProvisioning.ProviderKey,
            pair.Value.LayerKey,
            WfpProvisioning.SublayerKey,
            Flags: 0,
            new OutboundFilter(pair.Value.Role).Permits ? 0x1002u : 0x1001u,
            ConditionCount: 1,
            WfpProvisioning.ConditionFor(pair.Value.Role, pair.Value.AppId),
            (byte)pair.Value.Role))];

    private static List<WfpProvisioning.OwnedFilter> Altered(
        OutboundFilterRole role, Func<WfpProvisioning.OwnedFilter, WfpProvisioning.OwnedFilter> change)
    {
        var desired = WfpProvisioning.DesiredFilters(Rules, blockUnknown: true);
        var key = desired.First(filter => filter.Role == role).KeyV4;
        return [.. Installed(desired).Select(filter => filter.FilterKey == key ? change(filter) : filter)];
    }

    private static bool Verified(IReadOnlyList<WfpProvisioning.OwnedFilter> installed) =>
        WfpProvisioning.InventoryIsExact(installed,
            WfpProvisioning.Expected(WfpProvisioning.DesiredFilters(Rules, blockUnknown: true)));

    [Fact]
    public void TheWholeSet_IsAcceptedAsInstalled()
    {
        var desired = WfpProvisioning.DesiredFilters(Rules, blockUnknown: true);

        Assert.Equal(6, desired.Count);
        Assert.Equal(12, desired.SelectMany(filter => new[] { filter.KeyV4, filter.KeyV6 }).Distinct().Count());
        Assert.True(Verified(Installed(desired)));
    }

    [Fact]
    public void TheKernelIsNamedTheWayWindowsNamesIt()
    {
        var kernel = WfpProvisioning.DesiredFilters([], blockUnknown: true)
            .Single(filter => filter.Application == AskPolicy.WindowsKernel);

        Assert.Equal("System\0", Encoding.Unicode.GetString(kernel.AppId));
    }

    [Fact]
    public void TheDefaultBlock_SparesLocalTrafficAndOpenConnectionsInOneCondition()
    {
        var condition = WfpProvisioning.ConditionFor(OutboundFilterRole.BlockUnknown, []);

        Assert.Equal(WfpProvisioning.FlagsCondition, condition.FieldKey);
        Assert.Equal(WfpProvisioning.FwpMatchFlagsNoneSet, condition.MatchType);
        Assert.Equal(5u, BitConverter.ToUInt32(condition.Value));
    }

    [Fact]
    public void Verify_RejectsAWrongWeight()
    {
        Assert.False(Verified(Altered(OutboundFilterRole.PermitLoopback, filter => filter with { Weight = 1 })));
        Assert.False(Verified(Altered(OutboundFilterRole.BlockApplication, filter => filter with { Weight = null })));
    }

    [Fact]
    public void Verify_RejectsAMissingLoopbackCondition()
    {
        Assert.False(Verified(Altered(OutboundFilterRole.BlockUnknown, filter => filter with
        {
            Condition = filter.Condition! with { Value = BitConverter.GetBytes(4u) },
        })));
        Assert.False(Verified(Altered(OutboundFilterRole.BlockUnknown, filter => filter with
        {
            Condition = null,
            ConditionCount = 0,
        })));
    }

    [Fact]
    public void Verify_RejectsAPermitTurnedIntoABlockAndAnExtraFilter()
    {
        Assert.False(Verified(Altered(
            OutboundFilterRole.PermitApplication, filter => filter with { ActionType = 0x1001 })));

        var installed = Installed(WfpProvisioning.DesiredFilters(Rules, blockUnknown: true));
        installed.Add(installed[0] with { FilterKey = Guid.NewGuid() });
        Assert.False(Verified(installed));
    }

    [Fact]
    public void OneDecision_ChangesOneApplicationOnly()
    {
        var before = Installed(WfpProvisioning.DesiredFilters(Rules, blockUnknown: true));
        var after = WfpProvisioning.DesiredFilters(
            [.. Rules, new AppFirewallPolicy(@"C:\apps\new.exe", OutboundAction.Allow)], blockUnknown: true);

        var (remove, add) = WfpProvisioning.Changes(before, after);

        Assert.Empty(remove);
        Assert.Equal(@"C:\apps\new.exe", Assert.Single(add).Application);
    }

    [Fact]
    public void Pausing_RemovesTheDefaultBlockAndKeepsTheUsersBlock()
    {
        var before = WfpProvisioning.DesiredFilters(Rules, blockUnknown: true);
        var after = WfpProvisioning.DesiredFilters(Rules, blockUnknown: false);

        var (remove, add) = WfpProvisioning.Changes(Installed(before), after);

        Assert.Empty(add);
        Assert.Equal(10, remove.Count);
        Assert.DoesNotContain(Assert.Single(after).KeyV4, remove);
        Assert.Contains(before.Single(filter => filter.Role == OutboundFilterRole.BlockUnknown).KeyV6, remove);
    }

    [Fact]
    public void ADamagedFilter_IsReplacedOnBothIpVersions()
    {
        var damaged = Altered(OutboundFilterRole.BlockUnknown, filter => filter with { Weight = 3 });

        var (remove, add) = WfpProvisioning.Changes(
            damaged, WfpProvisioning.DesiredFilters(Rules, blockUnknown: true));

        Assert.Equal(OutboundFilterRole.BlockUnknown, Assert.Single(add).Role);
        Assert.Equal([add[0].KeyV4, add[0].KeyV6], remove);
    }

    [Theory]
    [InlineData(false, "192.0.2.7:443")]
    [InlineData(true, "[2001:db8::7]:443")]
    public void ABlockedConnection_IsReadWithItsFilterApplicationAndAddress(bool ipv6, string remote)
    {
        using var memory = new NativeEvent(ipv6);

        var blocked = WfpProvisioning.ReadBlockedConnection(memory.Event);

        Assert.NotNull(blocked);
        Assert.Equal(77UL, blocked.FilterId);
        Assert.Equal("app\0", Encoding.Unicode.GetString(blocked.ApplicationId!));
        Assert.Equal(remote, blocked.Remote);
    }

    [Fact]
    public void OtherEvents_AndMissingFields_AreNotInvented()
    {
        using var memory = new NativeEvent(ipv6: false);
        Marshal.WriteInt32(memory.Event, 8, 0);
        var bare = WfpProvisioning.ReadBlockedConnection(memory.Event);
        Assert.Null(bare!.ApplicationId);
        Assert.Equal("?", bare.Remote);

        Marshal.WriteInt32(memory.Event, 104, 0);
        Assert.Null(WfpProvisioning.ReadBlockedConnection(memory.Event));
        Assert.Null(WfpProvisioning.ReadBlockedConnection(IntPtr.Zero));
    }

    private sealed class NativeEvent : IDisposable
    {
        private readonly IntPtr _drop = Marshal.AllocHGlobal(64);
        private readonly IntPtr _application;

        internal NativeEvent(bool ipv6)
        {
            var application = Encoding.Unicode.GetBytes("app\0");
            _application = Marshal.AllocHGlobal(application.Length);
            Marshal.Copy(application, 0, _application, application.Length);
            Marshal.Copy(new byte[128], 0, Event, 128);
            Marshal.WriteInt32(Event, 8, 0x100 | 0x20 | 0x10 | 0x04);
            Marshal.WriteInt32(Event, 12, ipv6 ? 1 : 0);
            if (ipv6)
            {
                Marshal.Copy(System.Net.IPAddress.Parse("2001:db8::7").GetAddressBytes(), 0, Event + 36, 16);
            }
            else
            {
                Marshal.WriteInt32(Event, 36, unchecked((int)0xC0000207));
            }
            Marshal.WriteInt16(Event, 54, 443);
            Marshal.WriteInt32(Event, 64, application.Length);
            Marshal.WriteIntPtr(Event, 72, _application);
            Marshal.WriteInt32(Event, 104, 3);
            Marshal.WriteIntPtr(Event, 112, _drop);
            Marshal.WriteInt64(_drop, 77);
        }

        internal IntPtr Event { get; } = Marshal.AllocHGlobal(128);

        public void Dispose()
        {
            Marshal.FreeHGlobal(Event);
            Marshal.FreeHGlobal(_drop);
            Marshal.FreeHGlobal(_application);
        }
    }
}
