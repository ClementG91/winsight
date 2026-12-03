using System.IO;

using WinSight.Core;

namespace WinSight.Dashboard;

/// <summary>
/// Remembers which optional protections the operator turned on.
/// </summary>
/// <remarks>
/// <b>What was broken.</b> Nothing read or wrote the checkbox's state, so every launch started with
/// protection off and said nothing about it. Combined with the decoy sweep running only from
/// <c>Start</c>, that produced a complete failure chain: turn protection on, reboot Windows - no
/// SessionEnding handler, so <c>Dispose</c> never runs - and the decoys stay in Documents, Desktop
/// and Pictures while protection comes back off, so the orphan sweep never runs either. The README
/// and the tooltip both promise the decoys are removed when you turn it off.
///
/// <b>Why a plain text file.</b> It matches how the UI language is already stored, holds no secret,
/// and a value it cannot parse means off - the safe answer for the one feature that writes to the
/// operator's own folders.
/// </remarks>
public sealed class ProtectionSettingsStore
{
    private const string RansomwareMarker = "ransomware=on";
    private const string NetworkAppsMarker = "networkapps=on";
    private static readonly string[] Markers = [RansomwareMarker, NetworkAppsMarker];
    private const int MaximumBytes = 4 * 1024;

    private readonly string _path;

    public ProtectionSettingsStore(string? path = null) =>
        _path = path ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinSight",
            "protection.txt");

    public static ProtectionSettingsStore Default { get; } = new();

    /// <summary>Whether ransomware protection was on when WinSight last ran. False if unknown.</summary>
    public bool RansomwareProtectionEnabled => Read().Contains(RansomwareMarker);

    /// <summary>Whether new network applications were announced when WinSight last ran. False if unknown.</summary>
    public bool NetworkAppAlertsEnabled => Read().Contains(NetworkAppsMarker);

    /// <summary>Records the operator's choice. Best-effort: a failure never blocks the toggle.</summary>
    public void SetRansomwareProtectionEnabled(bool enabled) => Set(RansomwareMarker, enabled);

    /// <inheritdoc cref="SetRansomwareProtectionEnabled"/>
    public void SetNetworkAppAlertsEnabled(bool enabled) => Set(NetworkAppsMarker, enabled);

    /// <summary>The settings that are on. Unreadable state means off, which plants nothing.</summary>
    private HashSet<string> Read()
    {
        var enabled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var lease = AutomaticFileAccess.TryAcquire(_path);
            if (lease is null || lease.IsDirectory || lease.Length > MaximumBytes)
            {
                return enabled;
            }
            using var stream = lease.OpenRead(FileOptions.SequentialScan);
            using var reader = new StreamReader(stream);
            while (reader.ReadLine() is { } line)
            {
                if (Markers.FirstOrDefault(
                    known => known.Equals(line.Trim(), StringComparison.OrdinalIgnoreCase)) is { } marker)
                {
                    enabled.Add(marker);
                }
            }
            if (lease.IsCurrent())
            {
                return enabled;
            }
        }
        catch (Exception ex) when (ex is IOException
                                     or UnauthorizedAccessException
                                     or System.Security.SecurityException)
        {
            // Off, as above.
        }
        return [];
    }

    /// <summary>Changes one setting and keeps the other.</summary>
    private void Set(string marker, bool enabled)
    {
        try
        {
            var lines = Read().Where(known => known != marker).Concat(enabled ? [marker] : Array.Empty<string>());
            // Replaced atomically: a torn write read back as "off" and silently left ransomware
            // protection disabled after the next launch.
            _ = AtomicFile.TryWrite(
                _path,
                System.Text.Encoding.UTF8.GetBytes(string.Concat(lines.Select(line => line + Environment.NewLine))));
        }
        catch (Exception ex) when (ex is IOException
                                     or UnauthorizedAccessException
                                     or System.Security.SecurityException)
        {
            // The protection still works this session; only the memory of it is lost.
        }
    }
}
