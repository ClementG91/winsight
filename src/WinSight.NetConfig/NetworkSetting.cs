namespace WinSight.NetConfig;

/// <summary>What a setting decides.</summary>
public enum NetworkSettingKind
{
    /// <summary>DNS servers somebody typed for one adapter.</summary>
    ManualDns,

    /// <summary>DNS servers the network handed out for one adapter.</summary>
    DhcpDns,

    /// <summary>DNS servers set by policy, for every adapter.</summary>
    PolicyDns,

    /// <summary>A rule sending some names to their own DNS servers (NRPT). VPNs and companies use it.</summary>
    NameRule,

    /// <summary>The proxy of Windows and of most browsers.</summary>
    Proxy,

    /// <summary>The address of a script that chooses the proxy for each site.</summary>
    AutoConfig,

    /// <summary>The proxy of Windows services (WinHTTP).</summary>
    ServiceProxy,

    /// <summary>A proxy variable, read by command-line tools.</summary>
    ProxyVariable,
}

/// <summary>One setting that decides where this computer's names and traffic go.</summary>
/// <param name="Kind">What it decides.</param>
/// <param name="Scope">Who it applies to: "user", "machine" or "policy".</param>
/// <param name="Subject">The adapter, the names, the connection or the variable it is about.</param>
/// <param name="Value">The servers or the address, without any password.</param>
/// <param name="Location">Where in the registry it is.</param>
public sealed record NetworkSetting(
    NetworkSettingKind Kind, string Scope, string Subject, string Value, string Location);
