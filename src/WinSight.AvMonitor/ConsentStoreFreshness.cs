namespace WinSight.AvMonitor;

/// <summary>Whether the Windows consent store recorded what the live sources see.</summary>
/// <remarks>
/// On Windows 11 builds 26200 and 26300, since the October 2026 cumulative updates, the consent store is
/// no longer written: its history stops at the last use recorded before the update. A live use with no
/// consent-store record since Windows started is the sign of it, and what the report says so the user
/// does not take a frozen history for a complete one.
/// </remarks>
public static class ConsentStoreFreshness
{
    /// <summary>
    /// The live uses the consent store has no record of since Windows started.
    /// </summary>
    public static IReadOnlyList<DeviceUsage> Unrecorded(IReadOnlyList<DeviceUsage> usages, DateTime bootUtc)
    {
        ArgumentNullException.ThrowIfNull(usages);
        var recorded = usages
            .Where(u => u.Store is { } store && store.IsConsentStore() && u.LastStart >= bootUtc)
            .Select(u => (u.Kind, App: u.App.ToUpperInvariant()))
            .ToHashSet();
        return usages
            .Where(u => u.Active && u.Store is { } store && !store.IsConsentStore()
                && !recorded.Contains((u.Kind, u.App.ToUpperInvariant())))
            .ToList();
    }
}
