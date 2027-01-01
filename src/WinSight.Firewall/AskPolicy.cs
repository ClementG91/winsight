namespace WinSight.Firewall;

/// <summary>
/// The filters WinSight can install, by priority: the value is the weight Windows compares, and
/// the highest matching filter decides.
/// </summary>
public enum OutboundFilterRole : byte
{
    /// <summary>Blocks everything no other filter decided. Present only while WinSight can ask.</summary>
    BlockUnknown = 1,
    PermitApplication = 12,
    PermitWindows = 13,
    PermitLoopback = 14,

    /// <summary>An application the user blocked. Always first, even for a Windows component.</summary>
    BlockApplication = 15,
}

/// <summary>One filter of the wanted set, before any native type is involved.</summary>
/// <param name="Application">The executable it applies to, or null for a rule about all traffic.</param>
public sealed record OutboundFilter(OutboundFilterRole Role, string? Application = null)
{
    public byte Weight => (byte)Role;

    public bool Permits => Role is not (OutboundFilterRole.BlockApplication or OutboundFilterRole.BlockUnknown);

    /// <summary>What Windows will compare, stated once so the tests and the native code agree.</summary>
    public bool Matches(string application, bool loopback, bool alreadyOpen) => Role switch
    {
        OutboundFilterRole.PermitLoopback => loopback,
        OutboundFilterRole.BlockUnknown => !loopback && !alreadyOpen,
        _ => string.Equals(Application, application, StringComparison.OrdinalIgnoreCase),
    };
}

/// <summary>
/// Decides which filters the machine should carry. Without Ask, only the applications the user
/// blocked. With Ask, everything unknown is blocked too, except local traffic, connections already
/// open, and the two Windows components the network itself depends on.
/// </summary>
public static class AskPolicy
{
    /// <summary>The name Windows gives to traffic from the kernel, which has no executable file.</summary>
    public const string WindowsKernel = "System";

    /// <summary>
    /// Hosts name resolution, address renewal, time and Windows Update. Blocking it by default would
    /// take the machine offline. A malicious service hosted here is therefore not asked about.
    /// </summary>
    public static string WindowsServiceHost { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "svchost.exe");

    /// <summary>The complete set of filters for these rules, highest priority first.</summary>
    /// <exception cref="InvalidDataException">Two rules name the same application.</exception>
    public static IReadOnlyList<OutboundFilter> Plan(IReadOnlyList<AppFirewallPolicy> policies, bool blockUnknown)
    {
        ArgumentNullException.ThrowIfNull(policies);
        var blocked = new List<OutboundFilter>();
        var allowed = new List<OutboundFilter>();
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var policy in policies)
        {
            ArgumentNullException.ThrowIfNull(policy);
            if (!policy.Enabled || policy.Action == OutboundAction.Ask)
            {
                continue;
            }
            var path = OutboundPolicyEvaluator.CanonicalPath(policy.ExecutablePath);
            if (!paths.Add(path))
            {
                throw new InvalidDataException("The desired WFP policy set contains a duplicate path.");
            }
            if (policy.Action == OutboundAction.Block)
            {
                blocked.Add(new OutboundFilter(OutboundFilterRole.BlockApplication, path));
            }
            else
            {
                allowed.Add(new OutboundFilter(OutboundFilterRole.PermitApplication, path));
            }
        }

        return blockUnknown
            ?
            [
                .. blocked,
                new OutboundFilter(OutboundFilterRole.PermitLoopback),
                new OutboundFilter(OutboundFilterRole.PermitWindows, WindowsServiceHost),
                new OutboundFilter(OutboundFilterRole.PermitWindows, WindowsKernel),
                .. allowed,
                new OutboundFilter(OutboundFilterRole.BlockUnknown),
            ]
            : blocked;
    }
}
