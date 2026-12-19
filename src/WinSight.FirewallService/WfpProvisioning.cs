using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

using WinSight.Firewall;

namespace WinSight.FirewallService;

/// <summary>
/// Creates and removes the WinSight-owned Windows Filtering Platform provider and
/// sublayer. These are namespace CONTAINERS only: a provider and a sublayer filter no
/// traffic by themselves, so provisioning them cannot block or affect any connection.
/// They are the ownership scope under which WinSight audit and enforcement filters live.
///
/// Everything runs inside a WFP transaction so it is all-or-nothing. Production enforcement
/// creates these non-persistent objects through one service-owned dynamic session: BFE therefore
/// removes them when the service closes its session or dies, including an ungraceful crash. The
/// short-lived static entry points remain for read-only diagnostics and isolated native probes.
/// All mutation is idempotent (already-exists / not-found are treated as success).
/// </summary>
public static partial class WfpProvisioning
{
    /// <summary>Stable identity of the WinSight WFP provider.</summary>
    public static readonly Guid ProviderKey = new("d7a9b1e0-5c3a-4b8e-9f21-6c0a7e2d1f34");

    /// <summary>Stable identity of the WinSight WFP sublayer.</summary>
    public static readonly Guid SublayerKey = new("d7a9b1e1-5c3a-4b8e-9f21-6c0a7e2d1f34");

    /// <summary>Stable identity of the WinSight non-blocking PERMIT audit filter (IPv4).</summary>
    public static readonly Guid PermitFilterKeyV4 = new("d7a9b1e2-5c3a-4b8e-9f21-6c0a7e2d1f34");

    /// <summary>Stable identity of the WinSight non-blocking PERMIT audit filter (IPv6).</summary>
    public static readonly Guid PermitFilterKeyV6 = new("d7a9b1e4-5c3a-4b8e-9f21-6c0a7e2d1f34");

    // The outbound-connect authorization layers. A real outbound firewall MUST cover both
    // IP versions: an app that reaches the network over IPv6 would otherwise bypass an
    // IPv4-only filter. Every filter below is installed at both.
    private static readonly Guid AleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid AleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    // FWPM_CONDITION_ALE_APP_ID: matches the connecting application's binary.
    internal static readonly Guid AleAppIdCondition = new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    // FWPM_CONDITION_FLAGS: whether the traffic is local, or a connection that was already open.
    internal static readonly Guid FlagsCondition = new("632ce23b-5167-435c-86d7-e903684aa80c");

    // Two properties of an application block that the UI states outright, because neither is
    // obvious and both change what an operator should expect:
    //
    //   Blocking is at ALE_AUTH_CONNECT only. Nothing is posted on ALE_FLOW_ESTABLISHED or
    //   ALE_ENDPOINT_CLOSURE, so the block takes effect at the application's next connect.
    //
    //   Its only condition is ALE_APP_ID, with nothing on FLAG_IS_LOOPBACK, so the application's
    //   own local traffic is filtered too. That can break communication between components of one
    //   application, which is a surprising way for a "block outbound" rule to behave.
    //
    // The block Ask puts on unknown applications is different: nobody chose it for one program, so
    // it spares local traffic and connections that were already open.

    private const string ProviderName = "WinSight";
    private const string ProviderDescription = "WinSight-owned outbound firewall provider.";
    private const string SublayerName = "WinSight outbound";
    private const string SublayerDescription =
        "WinSight-owned outbound firewall filter sublayer.";

    private const string PermitFilterName = "WinSight audit permit";
    private const string PermitFilterDescription =
        "Non-blocking PERMIT filter (proves WFP filter interop; blocks nothing).";

    /// <summary>
    /// Arbitration weight of the WinSight sublayer.
    /// </summary>
    /// <remarks>
    /// <b>It was 0, the minimum.</b> WFP arbitrates between sublayers by weight, and a filter in a
    /// heavier sublayer that carries <c>FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT</c> can veto a decision
    /// made in a lighter one. Sitting at the very bottom put WinSight's BLOCK below anything that
    /// cared to outrank it, on the one function of the product that actually stops traffic. There is
    /// no benefit to the minimum: a sublayer's weight does not affect what it matches, only who wins
    /// when two sublayers disagree.
    ///
    /// A high value rather than <c>0xFFFF</c>, which is conventionally left to the platform, and a
    /// deliberate choice not to attempt to outrank the Windows Firewall's own sublayer: WinSight
    /// blocks what the operator asked to block and has no business overruling the system firewall.
    ///
    /// BFE does not promise to preserve the requested value verbatim. Microsoft's provider sample
    /// uses <c>0x8000</c> specifically as a middle weight and documents that BFE assigns the closest
    /// available value. Native VM qualification observed the expected adjacent value
    /// <c>0x8001</c>. Exact-shape verification therefore accepts a bounded neighbourhood around the
    /// request while still rejecting the old floor weight and any materially different arbitration
    /// position.
    /// </remarks>
    private const ushort SublayerWeight = 0x8000;
    private const ushort SublayerWeightMaximumDrift = 0x1000;

    private const uint RpcCAuthnWinNt = 10;
    private const uint FwpmSessionFlagDynamic = 0x00000001;
    private const uint DynamicSessionTransactionWaitMilliseconds = 5_000;
    private const uint FwpEFilterNotFound = 0x80320003;
    private const uint FwpEProviderNotFound = 0x80320005;
    private const uint FwpESublayerNotFound = 0x80320007;
    private const uint FwpEAlreadyExists = 0x80320009;

    // FWP_ACTION_PERMIT = FWP_ACTION_FLAG_TERMINATING (0x1000) | 0x02. A PERMIT does not
    // block: it authorizes the connection, which is already the default, so adding it
    // changes no observable behaviour.
    private const uint FwpActionPermit = 0x00001002;

    // FWP_ACTION_BLOCK = FWP_ACTION_FLAG_TERMINATING (0x1000) | 0x01. This one blocks,
    // but only the connections that match the filter's conditions (a single application).
    internal const uint FwpActionBlock = 0x00001001;
    private const uint FwpEmpty = 0;

    // FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE = 12 (10 is FWP_DOUBLE). The app-id condition
    // value is a byte blob, so this must be 12 or WFP rejects the condition.
    internal const uint FwpByteBlobType = 12;
    internal const uint FwpMatchEqual = 0;

    internal const uint FwpUint8 = 1;
    internal const uint FwpUint32 = 3;
    internal const uint FwpMatchFlagsAnySet = 7;
    internal const uint FwpMatchFlagsNoneSet = 8;
    internal const uint FlagIsLoopback = 0x00000001;
    internal const uint FlagIsReauthorize = 0x00000004;

    // FWPM_FILTER_FLAG_INDEXED = 0x40. WFP sets this itself, not the caller, on any filter it
    // decides to index for fast matching — which it always does for an app-id condition. A block
    // filter therefore reads back with Flags = 0x40, never 0. Confirmed on a live machine: the
    // filters apply and block correctly, yet a "Flags == 0" check would reject them, so the exact
    // check must mask this flag or it turns every real enforcement into a false "degraded".
    private const uint FwpmFilterFlagIndexed = 0x00000040;

    private const uint InventoryBatchSize = 256;
    private const int MaxInventoryFilters = 65_536;

    internal static uint ProductionSessionFlags => FwpmSessionFlagDynamic;
    internal static uint ProductionTransactionWaitMilliseconds => DynamicSessionTransactionWaitMilliseconds;

    /// <summary>Creates the provider and sublayer (idempotent). Installs no filter.</summary>
    public static void Provision()
    {
        var engine = OpenEngine();
        try
        {
            Provision(engine);
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    internal static void Provision(IntPtr engine) =>
        InTransaction(engine, () =>
        {
            AddProvider(engine);
            AddSublayer(engine);
        });

    /// <summary>
    /// Opens the one session that owns production WFP policy. Objects created with this handle are
    /// tied to it by BFE and disappear on close or RPC rundown, so a dead service cannot leave a
    /// live block behind. A bounded transaction wait turns WFP contention into a visible degraded
    /// state instead of hanging the SYSTEM service indefinitely.
    /// </summary>
    internal static SafeWfpEngineSession OpenDynamicSession()
    {
        var session = new FwpmSession0
        {
            Flags = FwpmSessionFlagDynamic,
            TransactionWaitTimeoutMilliseconds = DynamicSessionTransactionWaitMilliseconds,
        };
        var sessionPointer = Marshal.AllocHGlobal(Marshal.SizeOf<FwpmSession0>());
        try
        {
            Marshal.StructureToPtr(session, sessionPointer, false);
            var result = NativeMethods.FwpmEngineOpen0(
                null, RpcCAuthnWinNt, IntPtr.Zero, sessionPointer, out var engine);
            if (result != 0)
            {
                throw new Win32Exception((int)result);
            }
            return new SafeWfpEngineSession(engine);
        }
        finally
        {
            Marshal.FreeHGlobal(sessionPointer);
        }
    }

    /// <summary>Removes the sublayer then the provider (idempotent).</summary>
    public static void Deprovision()
    {
        var engine = OpenEngine();
        try
        {
            InTransaction(engine, () =>
            {
                var sublayerKey = SublayerKey;
                var removeSublayer = NativeMethods.FwpmSubLayerDeleteByKey0(engine, ref sublayerKey);
                if (removeSublayer is not 0 and not FwpESublayerNotFound)
                {
                    throw new Win32Exception((int)removeSublayer);
                }

                var providerKey = ProviderKey;
                var removeProvider = NativeMethods.FwpmProviderDeleteByKey0(engine, ref providerKey);
                if (removeProvider is not 0 and not FwpEProviderNotFound)
                {
                    throw new Win32Exception((int)removeProvider);
                }
            });
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    /// <summary>
    /// Adds a single non-blocking PERMIT filter to the WinSight sublayer at the outbound
    /// connect layer. A PERMIT authorizes the connection (already the default), so this
    /// blocks nothing; it proves the filter interop works. Requires the sublayer to exist
    /// (run <see cref="Provision"/> first). Idempotent.
    /// </summary>
    public static void AddPermitFilter()
    {
        var engine = OpenEngine();
        try
        {
            InTransaction(engine, () =>
            {
                AddFilter(engine, PermitFilterKeyV4, AleAuthConnectV4, FwpActionPermit,
                    IntPtr.Zero, 0, PermitFilterName, PermitFilterDescription);
                AddFilter(engine, PermitFilterKeyV6, AleAuthConnectV6, FwpActionPermit,
                    IntPtr.Zero, 0, PermitFilterName, PermitFilterDescription);
            });
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    /// <summary>Removes the PERMIT filter from both IP layers (idempotent).</summary>
    public static void RemovePermitFilter()
    {
        var engine = OpenEngine();
        try
        {
            DeleteFilter(engine, PermitFilterKeyV4);
            DeleteFilter(engine, PermitFilterKeyV6);
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    /// <summary>
    /// Blocks outbound connections for one application, matched by its WFP app id (derived
    /// from the executable path). Only that binary is affected; every other application
    /// keeps connecting normally. The filter is installed at BOTH the IPv4 and IPv6 connect
    /// layers so the app cannot bypass it over IPv6. Multiple applications can be blocked at
    /// once, each keyed by a stable per-path GUID, so adding one never disturbs another.
    /// Idempotent per app, runs in one transaction, and requires the sublayer to exist
    /// (run <see cref="Provision"/> first).
    /// </summary>
    public static void AddBlockFilter(string executablePath)
    {
        var engine = OpenEngine();
        try
        {
            AddBlockFilter(engine, executablePath);
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    internal static void AddBlockFilter(IntPtr engine, string executablePath)
    {
        // Canonicalize once so the app id and the derived filter keys are computed from the
        // exact same path the store persists — otherwise a filter can be installed under a
        // key the next boot's re-apply cannot reproduce, orphaning it.
        var path = OutboundPolicyEvaluator.CanonicalPath(executablePath);
        var (keyV4, keyV6) = BlockFilterKeys(path);
        // Adding one application's block on request is the only place where an unusable path is a
        // caller error rather than a fact about a stored policy: the operator asked for this
        // specific application, so refusing loudly beats silently installing nothing.
        if (!TryGetAppIdBytes(path, out var appId))
        {
            throw new InvalidDataException(
                "The application path cannot be expressed as a Windows Filtering Platform application identifier.");
        }
        InTransaction(engine, () =>
        {
            // Replace only THIS app's filters, leaving other blocked apps intact.
            DeleteFilter(engine, keyV4);
            DeleteFilter(engine, keyV6);
            AddFilterPair(engine, new DesiredFilter(
                OutboundFilterRole.BlockApplication, path, appId, keyV4, keyV6));
        });
    }

    /// <summary>
    /// Replaces the complete WinSight WFP namespace in one transaction. Inventory is
    /// obtained by enumerating the whole engine and selecting objects linked to either
    /// WinSight's provider or sublayer; policy-store paths are never used for cleanup.
    /// </summary>
    internal static void ReconcileExact(
        IntPtr engine, IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown) =>
        Rebuild(engine, DesiredFilters(policies, blockUnknown));

    private static void Rebuild(IntPtr engine, IReadOnlyList<DesiredFilter> desired) =>
        InTransaction(engine, () =>
        {
            // This also migrates objects left by pre-dynamic WinSight versions: static objects are
            // removed before the replacement provider, sublayer and filters are created in this
            // dynamic session, all in one atomic transaction.
            DeleteAllOwnedFilters(engine);
            DeleteSublayer(engine);
            DeleteProvider(engine);
            AddProvider(engine);
            AddSublayer(engine);
            foreach (var filter in desired)
            {
                AddFilterPair(engine, filter);
            }
        });

    /// <summary>
    /// Moves from the set this session already installed to the wanted one, touching only the
    /// filters that differ: one answer adds one application's filters and leaves every other
    /// application alone. The transaction is all or nothing, so a failed add keeps the old set.
    /// </summary>
    /// <remarks>
    /// Only valid once this dynamic session has rebuilt the namespace itself. Before that, an
    /// object with the right shape could belong to an older version and outlive the service.
    /// </remarks>
    internal static void UpdateExact(
        IntPtr engine, IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown)
    {
        var desired = DesiredFilters(policies, blockUnknown);
        if (!ProviderHasExactShape(engine) || !SublayerHasExactShape(engine))
        {
            Rebuild(engine, desired);
            return;
        }
        InTransaction(engine, () =>
        {
            var (remove, add) = Changes(EnumerateOwnedFilters(engine), desired);
            foreach (var key in remove)
            {
                DeleteFilter(engine, key);
            }
            foreach (var filter in add)
            {
                AddFilterPair(engine, filter);
            }
        });
    }

    /// <summary>
    /// What separates the installed filters from the wanted ones. A filter with the right key and
    /// the wrong shape is replaced, and an IPv4/IPv6 pair is always replaced as a pair.
    /// </summary>
    internal static (IReadOnlyList<Guid> Remove, IReadOnlyList<DesiredFilter> Add) Changes(
        IReadOnlyList<OwnedFilter> installed, IReadOnlyList<DesiredFilter> desired)
    {
        var exact = new HashSet<Guid>();
        var expected = Expected(desired);
        foreach (var filter in installed)
        {
            if (expected.TryGetValue(filter.FilterKey, out var wanted) && FilterHasExactShape(filter, wanted))
            {
                exact.Add(filter.FilterKey);
            }
        }
        var add = desired.Where(filter => !exact.Contains(filter.KeyV4) || !exact.Contains(filter.KeyV6)).ToList();
        var kept = desired.Except(add).SelectMany(filter => new[] { filter.KeyV4, filter.KeyV6 }).ToHashSet();
        return ([.. installed.Select(filter => filter.FilterKey).Where(key => !kept.Contains(key))], add);
    }

    /// <summary>
    /// Reads the actual provider, sublayer and every filter, and accepts only the exact set and
    /// shape produced by <see cref="ReconcileExact"/>. Missing, extra, malformed or unreadable
    /// native state fails closed.
    /// </summary>
    internal static bool VerifyExact(IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown)
    {
        var expected = Expected(DesiredFilters(policies, blockUnknown));
        var engine = OpenEngine();
        try
        {
            return ProviderHasExactShape(engine)
                && SublayerHasExactShape(engine)
                && InventoryIsExact(EnumerateOwnedFilters(engine), expected);
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    internal static bool InventoryIsExact(
        IReadOnlyList<OwnedFilter> owned, IReadOnlyDictionary<Guid, ExpectedFilter> expected) =>
        owned.Count == expected.Count
        && owned.All(filter => expected.TryGetValue(filter.FilterKey, out var wanted)
            && FilterHasExactShape(filter, wanted));

    internal static Dictionary<Guid, ExpectedFilter> Expected(IReadOnlyList<DesiredFilter> desired)
    {
        var expected = new Dictionary<Guid, ExpectedFilter>();
        foreach (var filter in desired)
        {
            expected.Add(filter.KeyV4, new ExpectedFilter(AleAuthConnectV4, filter.AppId, filter.Role));
            expected.Add(filter.KeyV6, new ExpectedFilter(AleAuthConnectV6, filter.AppId, filter.Role));
        }
        return expected;
    }

    /// <summary>Removes every WinSight-owned filter and container in one transaction.</summary>
    public static void CleanupAll()
    {
        var engine = OpenEngine();
        try
        {
            CleanupAll(engine);
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    internal static void CleanupAll(IntPtr engine) =>
        InTransaction(engine, () =>
        {
            DeleteAllOwnedFilters(engine);
            DeleteSublayer(engine);
            DeleteProvider(engine);
        });

    /// <summary>Removes one application's BLOCK filters from both IP layers (idempotent).</summary>
    public static void RemoveBlockFilter(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        var engine = OpenEngine();
        try
        {
            RemoveBlockFilter(engine, executablePath);
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    internal static void RemoveBlockFilter(IntPtr engine, string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        var (keyV4, keyV6) = BlockFilterKeys(executablePath);
        InTransaction(engine, () =>
        {
            DeleteFilter(engine, keyV4);
            DeleteFilter(engine, keyV6);
        });
    }

    /// <summary>True when the given application currently has a WinSight block filter.</summary>
    public static bool IsBlocked(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        var (keyV4, keyV6) = BlockFilterKeys(executablePath);

        var engine = OpenEngine();
        try
        {
            return RequireConsistentIpPair(
                FilterExists(engine, keyV4),
                FilterExists(engine, keyV6),
                "application block");
        }
        finally
        {
            _ = NativeMethods.FwpmEngineClose0(engine);
        }
    }

    /// <summary>
    /// Deterministic, per-application filter keys (IPv4 and IPv6) derived from the
    /// canonical executable path. Stable across runs so a block can be found and removed,
    /// and distinct per app so blocking one never collides with another.
    /// </summary>
    public static (Guid V4, Guid V6) BlockFilterKeys(string executablePath)
    {
        // Same canonical form as the policy store (quote-stripped, absolute, normalized),
        // then lower-cased because Windows paths are case-insensitive, so a query and the
        // stored policy always derive the same key.
        var seed = OutboundPolicyEvaluator.CanonicalPath(executablePath).ToLowerInvariant();
        return (DeriveGuid("winsight-block-v4|" + seed), DeriveGuid("winsight-block-v6|" + seed));
    }

    private static Guid DeriveGuid(string seed)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return new Guid(hash.AsSpan(0, 16));
    }

    /// <summary>
    /// How many enabled blocks currently have no expressible application id, so an operator can be
    /// told what enforcement does not cover instead of it being silently absent.
    /// </summary>
    public static int InapplicableBlockCount(IReadOnlyList<AppFirewallPolicy> policies)
    {
        ArgumentNullException.ThrowIfNull(policies);
        var count = 0;
        foreach (var block in DesiredBlocks(policies))
        {
            if (!TryGetAppIdBytes(block.Path, out _))
            {
                count++;
            }
        }
        return count;
    }

    internal static List<DesiredBlock> DesiredBlocks(IReadOnlyList<AppFirewallPolicy> policies) =>
        [.. AskPolicy.Plan(policies, blockUnknown: false).Select(filter =>
        {
            var (keyV4, keyV6) = BlockFilterKeys(filter.Application!);
            return new DesiredBlock(filter.Application!, keyV4, keyV6);
        })];

    /// <summary>
    /// The wanted filters with the application ids Windows compares.
    /// </summary>
    /// <remarks>
    /// An application whose path cannot be expressed as an id is skipped, not fatal. Failing the
    /// transaction is what turned one unresolvable entry into a rollback of the entire policy. The
    /// installed and the expected set both come from here, so they stay in exact agreement.
    /// </remarks>
    internal static List<DesiredFilter> DesiredFilters(
        IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown)
    {
        var result = new List<DesiredFilter>();
        foreach (var filter in AskPolicy.Plan(policies, blockUnknown))
        {
            byte[] appId = [];
            if (filter.Application == AskPolicy.WindowsKernel)
            {
                appId = Encoding.Unicode.GetBytes(AskPolicy.WindowsKernel + '\0');
            }
            else if (filter.Application is { } path && !TryGetAppIdBytes(path, out appId))
            {
                continue;
            }
            var (keyV4, keyV6) = FilterKeys(filter);
            result.Add(new DesiredFilter(filter.Role, filter.Application, appId, keyV4, keyV6));
        }
        return result;
    }

    internal static (Guid V4, Guid V6) FilterKeys(OutboundFilter filter)
    {
        if (filter is { Role: OutboundFilterRole.BlockApplication, Application: { } path })
        {
            return BlockFilterKeys(path);
        }
        var seed = $"{filter.Role}|{filter.Application}".ToLowerInvariant();
        return (DeriveGuid("winsight-v4|" + seed), DeriveGuid("winsight-v6|" + seed));
    }

    /// <summary>The single condition a filter of this role carries.</summary>
    internal static FilterCondition ConditionFor(OutboundFilterRole role, byte[] appId) => role switch
    {
        OutboundFilterRole.PermitLoopback => new FilterCondition(
            FlagsCondition, FwpMatchFlagsAnySet, FwpUint32, BitConverter.GetBytes(FlagIsLoopback)),
        // One condition for both exemptions. Windows joins two conditions on the same field with
        // OR, so writing them separately would let each one defeat the other.
        OutboundFilterRole.BlockUnknown => new FilterCondition(
            FlagsCondition, FwpMatchFlagsNoneSet, FwpUint32,
            BitConverter.GetBytes(FlagIsLoopback | FlagIsReauthorize)),
        _ => new FilterCondition(AleAppIdCondition, FwpMatchEqual, FwpByteBlobType, appId),
    };

    /// <summary>Installs one filter on both IP versions.</summary>
    /// <remarks>
    /// The condition is built here from bytes rather than passing WFP's own allocation straight
    /// through, so the add path and <see cref="VerifyExact"/> consume one identical value.
    /// </remarks>
    private static void AddFilterPair(IntPtr engine, DesiredFilter filter)
    {
        var condition = ConditionFor(filter.Role, filter.AppId);
        var data = condition.Value!;
        var dataPtr = Marshal.AllocHGlobal(data.Length);
        var blobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FwpByteBlob>());
        var conditionPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FwpmFilterCondition0>());
        try
        {
            Marshal.Copy(data, 0, dataPtr, data.Length);
            Marshal.StructureToPtr(
                new FwpByteBlob { Size = (uint)data.Length, Data = dataPtr }, blobPtr, false);
            var native = new FwpmFilterCondition0
            {
                FieldKey = condition.FieldKey,
                MatchType = condition.MatchType,
                ConditionValue = new FwpConditionValue0
                {
                    Type = condition.Type,
                    Value = condition.Type == FwpUint32 ? (IntPtr)BitConverter.ToUInt32(data) : blobPtr,
                },
            };
            Marshal.StructureToPtr(native, conditionPtr, false);
            AddFilter(engine, filter.KeyV4, AleAuthConnectV4, ActionFor(filter.Role),
                conditionPtr, 1, NameFor(filter.Role), FilterDescription, (byte)filter.Role);
            AddFilter(engine, filter.KeyV6, AleAuthConnectV6, ActionFor(filter.Role),
                conditionPtr, 1, NameFor(filter.Role), FilterDescription, (byte)filter.Role);
        }
        finally
        {
            Marshal.FreeHGlobal(conditionPtr);
            Marshal.FreeHGlobal(blobPtr);
            Marshal.FreeHGlobal(dataPtr);
        }
    }

    private const string FilterDescription = "Outbound connections, IPv4 and IPv6.";

    private static uint ActionFor(OutboundFilterRole role) =>
        new OutboundFilter(role).Permits ? FwpActionPermit : FwpActionBlock;

    private static string NameFor(OutboundFilterRole role) => role switch
    {
        OutboundFilterRole.BlockApplication => "WinSight block",
        OutboundFilterRole.PermitLoopback => "WinSight permit local traffic",
        OutboundFilterRole.PermitWindows => "WinSight permit Windows",
        OutboundFilterRole.PermitApplication => "WinSight permit",
        _ => "WinSight block until answered",
    };

    /// <summary>
    /// The application id for a blocked path, or <see langword="false"/> when the path cannot be
    /// expressed as one at all.
    /// </summary>
    /// <remarks>
    /// <b>This used to throw, and the throw was the whole defect.</b>
    /// <c>FwpmGetAppIdFromFileName0</c> opens the target to learn its volume, so it fails whenever
    /// the binary is absent — deleted, on an unplugged volume, on an offline share. The resulting
    /// <see cref="Win32Exception"/> is classified by the coordinator as a failed transition, which
    /// rolls the entire policy back to audit-only, deletes every filter and returns the service to
    /// demand-start. One unresolvable entry disarmed the machine's whole outbound policy,
    /// persistently, and an attacker could cause it by deleting their own blocked binary.
    ///
    /// The id is a path, not a handle, so <see cref="WfpApplicationId"/> rebuilds the same bytes
    /// from the volume mapping and the filter outlives the file. Only a path with no volume at all
    /// — a UNC share, a mapped drive that is gone — yields false, and that entry is reported as
    /// inapplicable rather than taking the policy down with it.
    /// </remarks>
    internal static bool TryGetAppIdBytes(string path, out byte[] appId)
    {
        appId = [];
        var result = NativeMethods.FwpmGetAppIdFromFileName0(path, out var native);
        if (result == 0)
        {
            try
            {
                var blob = Marshal.PtrToStructure<FwpByteBlob>(native);
                if (blob.Size != 0 && blob.Data != IntPtr.Zero
                    && blob.Size <= WfpApplicationId.MaxAppIdBytes)
                {
                    var bytes = new byte[checked((int)blob.Size)];
                    Marshal.Copy(blob.Data, bytes, 0, bytes.Length);
                    appId = bytes;
                    return true;
                }
            }
            finally
            {
                NativeMethods.FwpmFreeMemory0(ref native);
            }
        }

        return WfpApplicationId.TryDerive(path, out appId);
    }
}
