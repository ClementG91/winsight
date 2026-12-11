using WinSight.Core;

namespace WinSight.AvMonitor;

/// <summary>
/// Several readers read as one: the consent store for history, the live sources for what is capturing now.
/// </summary>
/// <remarks>
/// One reader failing must not take the others with it: a reader that throws an acquisition failure
/// becomes an unattributed gap, which the monitor treats as possibly hiding anything, and the other
/// readers' observations still count.
/// </remarks>
public sealed class CompositeCapabilityAccessReader : ICapabilityAccessReader
{
    private readonly ICapabilityAccessReader[] _readers;

    public CompositeCapabilityAccessReader(params ICapabilityAccessReader[] readers)
    {
        ArgumentNullException.ThrowIfNull(readers);
        _readers = readers;
    }

    public AcquisitionSnapshot<DeviceUsage> ReadWithCoverage() => ReadWithProvenance().ToCoverage();

    public CapabilityAccessSnapshot ReadWithProvenance()
    {
        var items = new List<DeviceUsage>();
        var gaps = new List<CapabilityGap>();
        var provenanceKnown = true;
        var unattributedSources = 0;
        var unattributedItems = 0;
        foreach (var reader in _readers)
        {
            CapabilityAccessSnapshot read;
            try
            {
                read = reader.ReadWithProvenance();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                         or System.Security.SecurityException
                                         or System.Runtime.InteropServices.COMException)
            {
                provenanceKnown = false;
                unattributedSources++;
                continue;
            }
            items.AddRange(read.Items);
            gaps.AddRange(read.Gaps);
            provenanceKnown &= read.ProvenanceKnown;
            unattributedSources += read.UnattributedSources;
            unattributedItems += read.UnattributedItems;
        }
        return new CapabilityAccessSnapshot(items, gaps, provenanceKnown, unattributedSources, unattributedItems);
    }
}
