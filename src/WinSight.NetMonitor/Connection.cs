using WinSight.Core;

namespace WinSight.NetMonitor;

/// <summary>
/// A live network connection attributed to its owning process and that process's
/// signature, the Netiquette-class "who is talking to whom" unit.
/// </summary>
/// <param name="Protocol">TCP or UDP.</param>
/// <param name="Local">Local endpoint.</param>
/// <param name="Remote">Remote endpoint.</param>
/// <param name="State">TCP state (empty for UDP).</param>
/// <param name="Pid">Owning process id.</param>
/// <param name="Process">Owning process name (or a placeholder when unresolved).</param>
/// <param name="ImagePath">Owning process executable, when resolvable.</param>
/// <param name="Signature">Authenticode verdict of the owning executable.</param>
public sealed record Connection(
    string Protocol,
    string Local,
    string Remote,
    string State,
    int Pid,
    string Process,
    string? ImagePath,
    SignatureVerdict Signature)
{
    /// <summary>UTC creation time of the process observed while enriching this connection row.</summary>
    public long? ProcessStartTimestampUtcTicks { get; init; }

    /// <summary>
    /// True when Windows refused a handle to the process and the kernel named its image instead.
    /// </summary>
    public bool ImagePathFromKernel { get; init; }

    /// <summary>True when the remote is an off-box, routable destination.</summary>
    public bool External => NetstatParser.IsExternal(NetstatParser.RemoteAddress(Remote));

    /// <summary>
    /// The endpoint that identifies this socket to a reader: the peer when there is one, otherwise
    /// the local address and port. A listener's remote is always <c>0.0.0.0:0</c> or <c>[::]:0</c>
    /// and a UDP row's always <c>*:*</c>, so showing it would hide which port is open.
    /// </summary>
    public string DisplayEndpoint =>
        Remote == "*:*" || State.Equals("LISTENING", StringComparison.OrdinalIgnoreCase) ? Local : Remote;

    /// <summary>
    /// A triage hint: an ESTABLISHED connection to the outside world owned by a
    /// process whose executable is unsigned, untrusted, unresolved, or trusted only through a
    /// root an unprivileged account can install.
    /// </summary>
    /// <remarks>
    /// Knowing the path of a process that refuses a handle only clears it once its signature was
    /// actually checked: an image that could not be verified stays flagged, as it was without a path.
    /// </remarks>
    public bool Noteworthy =>
        External &&
        State.Equals("ESTABLISHED", StringComparison.OrdinalIgnoreCase) &&
        (ImagePath is null ||
         (ImagePathFromKernel && Signature.State is SignatureState.Unknown) ||
         Signature.RestsOnUserInstalledTrust ||
         Signature.State is SignatureState.Unsigned
             or SignatureState.SignedUntrusted
             or SignatureState.Missing);
}
