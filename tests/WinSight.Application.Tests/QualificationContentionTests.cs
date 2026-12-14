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
            function Dismount-VHD($Path) {
                if ($Path -ne 'X:\synthetic\data.vhdx') {throw 'ASSERT: wrong detach target'}
                $script:events+='detach'
                if ($fault -in 'detach','both') {throw 'detach failed'}
            }
            $caught=$null
            try {Dismount-WinSightData $path} catch {$caught=$_.Exception.Message}
            if ($fault -in 'wrong-label','ambiguous','wrong-image','detached','wrong-filesystem','missing-number','wrong-disk','two-basic','reserved-only','no-volume') {
                if ($caught -notmatch 'WINSIGHTQ' -or ($script:events -join ',') -ne 'detach') {throw 'ASSERT: unverified volume was accepted or not released'}
            } else {
                if (($script:events -join ',') -ne 'flush,detach') {throw 'ASSERT: missing flush before detach'}
                if ($fault -in 'flush','both' -and $caught -ne 'flush failed') {throw 'ASSERT: lost flush failure'}
                if ($fault -eq 'detach' -and $caught -ne 'detach failed') {throw 'ASSERT: lost detach failure'}
                if ($fault -eq 'ok' -and $caught) {throw $caught}
            }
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
