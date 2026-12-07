using WinSight.Core;

namespace WinSight.Modules;

/// <summary>
/// A DLL currently loaded into a running process, with its on-disk path and
/// Authenticode verdict. An unsigned or untrusted module loaded into an otherwise
/// signed process is the classic DLL-injection / search-order-hijack signal.
/// </summary>
/// <param name="Pid">Host process id.</param>
/// <param name="ProcessName">Host process image name.</param>
/// <param name="ModuleName">Module file name (e.g. ntdll.dll).</param>
/// <param name="Path">Full module path, when resolvable.</param>
/// <param name="Signature">Authenticode verdict of the module file.</param>
public sealed record LoadedModule(
    int Pid,
    string ProcessName,
    string ModuleName,
    string? Path,
    SignatureVerdict Signature)
{
    /// <summary>UTC creation time of the host process observed during module enumeration.</summary>
    public long? ProcessStartTimestampUtcTicks { get; init; }

    /// <summary>
    /// A loaded module whose file is unsigned or untrusted, worth a look. Modules
    /// with no resolvable path are not flagged.
    /// </summary>
    public bool Unsigned =>
        Path is not null &&
        (Signature.State is SignatureState.SignedUntrusted
         || (Signature.State is SignatureState.Unsigned && !IsWindowsNativeImage));

    /// <summary>
    /// A .NET native image (<c>*.ni.dll</c> or <c>*.ni.exe</c>) in
    /// <c>%windir%\assembly\NativeImages_*</c>. Windows' ngen service compiles these on this
    /// computer from signed assemblies, into a folder only administrators can write, and never signs
    /// them; an unsigned one there is expected rather than a sign of injection. The same name
    /// anywhere else, or a path that climbs out of that folder, is not one.
    /// </summary>
    public bool IsWindowsNativeImage => Path is not null && IsNativeImagePath(
        Path, Environment.GetFolderPath(Environment.SpecialFolder.Windows));

    internal static bool IsNativeImagePath(string path, string windowsDirectory)
    {
        if (string.IsNullOrWhiteSpace(windowsDirectory)
            || !(path.EndsWith(".ni.dll", StringComparison.OrdinalIgnoreCase)
                 || path.EndsWith(".ni.exe", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }
        string full, assembly;
        try
        {
            full = System.IO.Path.GetFullPath(path);
            assembly = System.IO.Path.TrimEndingDirectorySeparator(
                System.IO.Path.GetFullPath(System.IO.Path.Combine(windowsDirectory, "assembly")));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or System.IO.PathTooLongException)
        {
            return false;
        }
        var prefix = assembly + System.IO.Path.DirectorySeparatorChar;
        if (!full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        var firstSegment = full[prefix.Length..].Split(System.IO.Path.DirectorySeparatorChar)[0];
        return firstSegment.StartsWith("NativeImages_", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// A loaded module trusted only through a root an unprivileged account can install. User-mode
    /// code loading enforces no signature at all, so this is how an injected DLL reads as validly
    /// signed; a triage hint, since an enterprise root looks like this too.
    /// </summary>
    public bool TrustedOnlyThroughUserRoot => Path is not null && Signature.RestsOnUserInstalledTrust;

    /// <summary>Worth a look: <see cref="Unsigned"/> or <see cref="TrustedOnlyThroughUserRoot"/>.</summary>
    public bool Flagged => Unsigned || TrustedOnlyThroughUserRoot;
}
