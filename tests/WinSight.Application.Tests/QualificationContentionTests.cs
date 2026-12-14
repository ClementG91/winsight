using Xunit;

namespace WinSight.Application.Tests;

public sealed partial class NetworkQualificationLifecycleRegressionTests
{
    [Theory]
    [InlineData("ok")]
    [InlineData("wrong-label")]
    [InlineData("wrong-image")]
    [InlineData("detached")]
    [InlineData("wrong-filesystem")]
    [InlineData("ambiguous")]
    [InlineData("missing-number")]
    [InlineData("wrong-disk")]
    [InlineData("two-basic")]
    [InlineData("reserved-only")]
    [InlineData("no-volume")]
    [InlineData("flush")]
    [InlineData("detach")]
    [InlineData("both")]
    [InlineData("busy")]
    [InlineData("warning")]
    [InlineData("still-attached")]
    public async Task DataVolumeIsFlushedBeforeDetachAndFailuresRemainVisible(string fault)
    {
        await Run($$"""
            $fault='{{fault}}'
            $path='X:\synthetic\data.vhdx'
            $script:events=@()
            $image=[pscustomobject]@{ImagePath=$path;Attached=$true;Number=7}
            $basic=[pscustomobject]@{Type='Basic';DiskNumber=7;PartitionNumber=2}
            if ($fault -eq 'missing-number') {$image.Number=$null}
            if ($fault -eq 'wrong-disk') {$basic.DiskNumber=9}
            $volume=[pscustomobject]@{FileSystemLabel='WINSIGHTQ';FileSystem='NTFS'}
            if ($fault -eq 'wrong-label') {$volume.FileSystemLabel='system'}
            if ($fault -eq 'wrong-filesystem') {$volume.FileSystem='FAT32'}
            if ($fault -eq 'wrong-image') {$image.ImagePath='X:\synthetic\wrong.vhdx'}
            if ($fault -eq 'detached') {$image.Attached=$false}
            function Get-DiskImage($ImagePath) {
                if ($ImagePath -ne $path) {throw 'ASSERT: unexpected image'}
                $image
            }
            function Get-Partition($DiskNumber) {
                if ($DiskNumber -ne 7) {throw 'ASSERT: partition query lost image binding'}
                [pscustomobject]@{Type='Reserved';DiskNumber=7;PartitionNumber=1}
                if ($fault -ne 'reserved-only') {$basic}
                if ($fault -eq 'two-basic') { [pscustomobject]@{Type='Basic';DiskNumber=7;PartitionNumber=3} }
            }
            function Get-Volume($DiskImage,$Partition) {
                # The direct image association can return no volume on a mounted VHDX.
                if ($DiskImage) {return}
                if (![object]::ReferenceEquals($Partition,$basic)) {throw 'ASSERT: wrong partition queried'}
                if ($fault -eq 'no-volume') {return}
                $volume
                if ($fault -eq 'ambiguous') {$volume}
            }
            function Write-VolumeCache($InputObject) {
                if (![object]::ReferenceEquals($InputObject,$volume)) {throw 'ASSERT: wrong flush target'}
                $script:events+='flush'
                if ($fault -in 'flush','both') {throw 'flush failed'}
            }
            function Lock-WinSightTransportVolume($Volume) {
                if (![object]::ReferenceEquals($Volume,$expectedVolume)) {throw 'ASSERT: wrong lock target'}
                $script:events+='lock'
                if ($fault -eq 'busy') {throw 'volume busy'}
                $script:lease = [IO.MemoryStream]::new()
                return $script:lease
            }
            $expectedVolume=$volume
            $script:lease=$null
            function Assert-WinSightTransportDetached($Path,$Since) {
                if ($Path -ne 'X:\synthetic\data.vhdx' -or $Since -isnot [datetime]) {throw 'ASSERT: verification lost binding'}
                if ($script:lease.CanRead) {throw 'ASSERT: lock leaked'}
                $script:events+='verify'
                if ($fault -in 'warning','still-attached') {throw $fault}
            }
            function Dismount-VHD($Path) {
                if ($Path -ne 'X:\synthetic\data.vhdx') {throw 'ASSERT: wrong detach target'}
                $script:events+='detach'
                if ($script:lease -and !$script:lease.CanRead) {throw 'ASSERT: early unlock'}
                if ($fault -in 'detach','both') {throw 'detach failed'}
            }
            $caught=$null
            try {Dismount-WinSightData $path} catch {$caught=$_.Exception.Message}
            if ($fault -in 'wrong-label','ambiguous','wrong-image','detached','wrong-filesystem','missing-number','wrong-disk','two-basic','reserved-only','no-volume') {
                if ($caught -notmatch 'WINSIGHTQ' -or ($script:events -join ',') -ne 'detach') {throw 'ASSERT: unverified volume was accepted or not released'}
            } elseif ($fault -in 'flush','both') {
                if (($script:events -join ',') -ne 'flush,detach' -or $caught -ne 'flush failed') {throw 'ASSERT: lost flush failure or cleanup'}
            } elseif ($fault -eq 'busy') {
                if (($script:events -join ',') -ne 'flush,lock' -or $caught -ne 'volume busy') {throw 'ASSERT: detached a busy volume'}
            } else {
                $expected=if ($fault -eq 'detach') {'flush,lock,detach'} else {'flush,lock,detach,verify'}
                if (($script:events -join ',') -ne $expected -or !$script:lease -or $script:lease.CanRead) {throw 'ASSERT: missing exclusive lock through detach or verification'}
                if ($fault -in 'warning','still-attached' -and $caught -ne $fault) {throw 'ASSERT: handoff despite storage failure'}
                if ($fault -eq 'detach' -and $caught -ne 'detach failed') {throw 'ASSERT: lost detach failure'}
                if ($fault -eq 'ok' -and $caught) {throw $caught}
            }
            """);
    }

    [Fact]
    public async Task TransportLockRejectsDriveLettersAndCompilesOnWindowsPowerShell()
    {
        await Run("""
            $caught=$null
            try {Lock-WinSightTransportVolume ([pscustomobject]@{Path='X:\'})} catch {$caught=$_.Exception.Message}
            if ($caught -notmatch 'GUID path') {throw 'ASSERT: accepted a drive letter'}
            $caught=$null
            $absent='\\?\Volume{00000000-0000-0000-0000-000000000000}\'
            try {Lock-WinSightTransportVolume ([pscustomobject]@{Path=$absent})} catch {$caught=$_.Exception.GetBaseException()}
            if ($caught -isnot [ComponentModel.Win32Exception] -or $caught.Message -notmatch 'Cannot lock WINSIGHTQ') {
                throw "ASSERT: missing native lock error ($caught)"
            }
            """);
    }

    [Theory]
    [InlineData("clean")]
    [InlineData("read-error")]
    [InlineData("storage-warning")]
    [InlineData("attached")]
    [InlineData("other-image")]
    public async Task DetachChecksTheExactImageAndNewSystemEvents(string fault)
    {
        await Run($$"""
            $fault='{{fault}}'
            $path='X:\synthetic\data.vhdx'
            $start=Get-Date
            function Start-Sleep($Seconds) {}
            function Get-DiskImage($ImagePath) {
                if ($fault -eq 'other-image') {$ImagePath='X:\different.vhdx'}
                [pscustomobject]@{ImagePath=$ImagePath;Attached=($fault -eq 'attached')}
            }
            function Get-WinEvent($FilterHashtable) {
                if ($FilterHashtable.StartTime -ne $start -or $FilterHashtable.LogName -ne 'System' -or
                    3 -notin $FilterHashtable.Level) {throw 'ASSERT: wrong log filter'}
                if ($fault -eq 'read-error') {throw 'log unavailable'}
                [pscustomobject]@{ProviderName='unrelated';RecordId=1}
                if ($fault -eq 'storage-warning') { [pscustomobject]@{ProviderName='disk';RecordId=42} }
            }
            $caught=$null
            try {Assert-WinSightTransportDetached -Path $path -Since $start} catch {$caught=$_.Exception.Message}
            if ($fault -eq 'clean' -and $caught) {throw $caught}
            if ($fault -eq 'read-error' -and $caught -ne 'log unavailable') {throw 'ASSERT: log read failed open'}
            if ($fault -eq 'storage-warning' -and $caught -notmatch 'record 42') {throw 'ASSERT: ignored storage warning'}
            if ($fault -in 'attached','other-image' -and $caught -notmatch 'detachment') {throw 'ASSERT: detach not confirmed'}
            """);
    }

    [Fact]
    public async Task FullVolumeProbeWaitsForItsOwnWindowWhenThreeOthersArriveLate()
    {
        await Run("""
            if (!(Get-Command Find-Rb02LiveWindow -ErrorAction SilentlyContinue)) {throw 'ASSERT: no live-window contention handling'}
            $script:polls=0;$script:actions=@();$script:records=@()
            $Rb02=@{Live='WinSightRb02Live'}
            $Evidence='mock'
            function Get-Rb02DecisionWindows($ProcessId) {
                if ($ProcessId -ne 37) {throw 'ASSERT: wrong dashboard'}
                $script:polls++
                [pscustomobject]@{Window=1;Item='';Location=''}
                [pscustomobject]@{Window=2;Item='Service/other';Location='WinSightRb02Live'}
                if ($script:polls -eq 1) {[pscustomobject]@{Window=3;Item='RunKey/other';Location='x'}}
                else {[pscustomobject]@{Window=4;Item='RunKey/WinSightRb02Live';Location='HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run [Registry64]'}}
            }
            function Get-Rb02Health {
                $line='Guardian: callbacks=8, UI=6, batched=0, waiting=1, shown=3, window failures=0, queue overflow=0'
                [pscustomobject]@{Details="private-string`r`n$line`r`n$line private-string"}
            }
            function Add-Content($LiteralPath,$Value) {$script:records+=$Value}
            function Invoke-UiButton($Parent,$AutomationId) {$script:actions+="$Parent/$AutomationId"}
            function Start-Sleep {}
            $window=Find-Rb02LiveWindow 37 2
            if ($window -ne 4 -or ($script:actions -join ',') -ne '2/LaterButton') {throw 'ASSERT: wrong window deferred or false probe accepted'}
            if (!$script:records.Count -or $script:records -match 'private-string|Service/other' -or !($script:records -match 'waiting=1')) {throw 'ASSERT: missing or unsanitized queue diagnostics'}
            if ([regex]::Matches($ast.Extent.Text,'Find-Rb02LiveWindow \$dashboard.Id 420').Count -ne 2) {throw 'ASSERT: both full-volume waits must use contention handling'}
            """, @"guest\qualify.ps1");
    }

    [Fact]
    public async Task AnUnrelatedOrMisplacedAlertCannotPassTheFullVolumeProbe()
    {
        await Run("""
            if (!(Get-Command Find-Rb02LiveWindow -ErrorAction SilentlyContinue)) {throw 'ASSERT: no exact live-window selector'}
            $Rb02=@{Live='WinSightRb02Live'}
            $Evidence='mock';$script:records=@()
            function Get-Rb02DecisionWindows {
                [pscustomobject]@{Window=1;Item='RunKey/WinSightRb02Live';Location='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run [Registry64]'}
                [pscustomobject]@{Window=2;Item='RunKey/WinSightRb02LiveExtra';Location='HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run [Registry64]'}
            }
            function Invoke-UiButton {throw 'ASSERT: unnecessary interaction'}
            function Get-Rb02Health {$null}
            function Add-Content($LiteralPath,$Value) {$script:records+=$Value}
            function Start-Sleep {}
            if ($null -ne (Find-Rb02LiveWindow 37 0)) {throw 'ASSERT: wrong window produced a pass'}
            if (!($script:records -match 'timeout')) {throw 'ASSERT: missing timeout diagnostic'}
            """, @"guest\qualify.ps1");
    }
}
