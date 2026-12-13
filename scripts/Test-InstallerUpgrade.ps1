[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$PreviousInstallerPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$')]
    [string]$PreviousVersion,

    [Parameter(Mandatory)]
    [string]$InstallerPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$')]
    [string]$Version,

    # Optional private directory in the disposable guest. Raw logs can contain user paths.
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$PrivateLogDirectory
)

# Upgrade in place from a published release, per user, the way most people get a new version: the
# previous installation is replaced, not duplicated, the new version runs, no file of the old one is
# left behind that a fresh install of the new one would not have, and the uninstall removes it all.
#
# It installs WinSight for the current user under the same AppId as a real installation, so it
# replaces that installation's registration: run it in a disposable VM, never on a machine where
# WinSight is installed.

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$UninstallKey = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{8D72DC5E-7BBE-4CF4-9D8B-A76F06C2A614}_is1"
foreach ($path in $PreviousInstallerPath, $InstallerPath)
{
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Not found: $path" }
}
if (Test-Path -LiteralPath $UninstallKey) { throw "WinSight is already installed for this user; this needs a clean machine." }

$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$upgraded = Join-Path $tempRoot "winsight-upgrade-test-$([Guid]::NewGuid().ToString('N'))"
$fresh = Join-Path $tempRoot "winsight-upgrade-fresh-$([Guid]::NewGuid().ToString('N'))"

$script:setupLogs = if ($PrivateLogDirectory) { (Resolve-Path -LiteralPath $PrivateLogDirectory).Path } else { $tempRoot }

function Get-SetupDiagnostic([string]$Log)
{
    # Inno logs are free-form and localized. Extract only bounded categories and numeric
    # codes. An unrecognized log must never turn a failed setup into a passing test.
    if (-not [IO.File]::Exists($Log)) { return 'log missing' }
    $stage = 'unknown'
    $lineNumber = 0
    $reader = [IO.File]::OpenText($Log)
    try
    {
        while ($null -ne ($line = $reader.ReadLine()))
        {
            $lineNumber++
            if ($line -match 'Destination filename:') { $stage = 'copy' }
            elseif ($line -match 'Creating (shortcut|icon)') { $stage = 'shortcut' }
            elseif ($line -match 'Registry (entry|key)') { $stage = 'registry' }
            elseif ($line -match 'Restart Manager') { $stage = 'restart-manager' }
            if ($line -match '(?:\b(?:error|erreur|code)\b[.: ]*|\$)([0-9]{1,10})\b')
            {
                return "stage=$stage line=$lineNumber first-reported-code=$($Matches[1])"
            }
        }
    }
    finally { $reader.Dispose() }
    return "last-stage=$stage lines=$lineNumber no numeric diagnostic"
}

function Install-WinSight([string]$Installer, [string]$Directory, [ValidateSet('fresh','previous','upgrade')][string]$Phase)
{
    $log = Join-Path $script:setupLogs "winsight-$Phase-$([guid]::NewGuid().ToString('N')).log"
    Write-Output "Setup phase=$Phase started"
    try
    {
        $install = Start-Process -FilePath $Installer -ArgumentList @(
            "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CURRENTUSER", "/DIR=`"$Directory`"", "/LOG=`"$log`""
        ) -Wait -PassThru
        $code = $install.ExitCode
        Write-Output "Setup phase=$Phase exit=$code"
        if ($code -ne 0)
        {
            try { $diagnostic = Get-SetupDiagnostic $log }
            catch { $diagnostic = 'log unreadable' }
            Write-Output "Setup phase=$Phase $diagnostic"
            throw "Setup $Phase failed with exit code $code ($diagnostic)."
        }
    }
    finally
    {
        if (-not $PrivateLogDirectory) { Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue }
    }
}

function Get-UpgradeState
{
    # Only compare state. Do not copy preferences, paths or service details into evidence.
    $language = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'WinSight\ui-language.txt'
    $preference = if (Test-Path -LiteralPath $language -PathType Leaf) {
        (Get-FileHash -LiteralPath $language -Algorithm SHA256).Hash
    } else { 'absent' }
    $registered = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\WinSightFirewall'
    return "$preference/$registered"
}

function Invoke-WinSightUpgrade([string]$Installer, [string]$Directory)
{
    $before = Get-UpgradeState
    $previous = Get-InstalledContent $Directory
    try { Install-WinSight $Installer $Directory 'upgrade' }
    catch
    {
        $original = $_
        # Inspect the directory before cleanup, without executing a possibly partial install.
        try {
            Assert-InstalledContent $Directory $previous
            Write-Output 'After abort: previous payload intact'
        }
        catch { Write-Output 'After abort: previous payload changed or unreadable' }
        try { Write-Output "After abort: preference and service registration unchanged=$((Get-UpgradeState) -eq $before)" }
        catch { Write-Output 'After abort: preference or service state unreadable' }
        throw $original
    }
    if ((Get-UpgradeState) -ne $before) { throw 'Upgrade changed the language preference or service registration.' }
}

function Uninstall-WinSight([string]$Directory)
{
    $uninstaller = Join-Path $Directory "unins000.exe"
    if (-not (Test-Path -LiteralPath $uninstaller)) { return }
    $uninstall = Start-Process -FilePath $uninstaller -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART" -Wait -PassThru
    if ($uninstall.ExitCode -ne 0) { throw "Uninstaller failed with exit code $($uninstall.ExitCode)." }
    $deadline = (Get-Date).AddSeconds(60)
    while ((Test-Path -LiteralPath $UninstallKey) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    if (Test-Path -LiteralPath $UninstallKey) { throw "The uninstall did not complete within 60 seconds." }
}

function Assert-Version([string]$Directory, [string]$Expected)
{
    $actual = & (Join-Path $Directory "winsight.exe") --version
    if ($LASTEXITCODE -ne 0 -or $actual -ne "winsight $Expected") { throw "Expected winsight $Expected in $Directory, got '$actual'." }
    $registered = (Get-ItemProperty -LiteralPath $UninstallKey -Name DisplayVersion).DisplayVersion
    if ($registered -ne $Expected) { throw "The uninstall entry says $registered, not $Expected." }
}

function Get-RelativeFiles([string]$Directory)
{
    $prefix = $Directory.TrimEnd('\').Length + 1
    return @(Get-ChildItem -LiteralPath $Directory -Recurse -File |
        ForEach-Object { $_.FullName.Substring($prefix) } |
        Where-Object { $_ -notlike 'unins*' } | Sort-Object)
}

function Get-InstalledContent([string]$Directory)
{
    $content = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($relative in (Get-RelativeFiles $Directory))
    {
        $content.Add($relative, (Get-FileHash -LiteralPath (Join-Path $Directory $relative) -Algorithm SHA256).Hash)
    }
    return ,$content
}

function Assert-InstalledContent([string]$Directory, $Expected)
{
    $actual = Get-InstalledContent $Directory
    $changed = @($Expected.Keys | Where-Object { -not $actual.ContainsKey($_) -or $actual[$_] -ne $Expected[$_] } | Sort-Object)
    if ($actual.Count -ne $Expected.Count -or $changed.Count -gt 0)
    {
        $sample = @($changed | Select-Object -First 5) -join ', '
        throw "Installed content does not match the fresh candidate ($($changed.Count) missing/changed files): $sample"
    }
}

function Remove-TestDirectory([string]$Directory)
{
    if (-not (Test-Path -LiteralPath $Directory)) { return }
    if (-not ([IO.Path]::GetFullPath($Directory)).StartsWith((Join-Path $tempRoot 'winsight-upgrade-'), [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to clean unexpected path: $Directory"
    }
    for ($attempt = 1; $attempt -le 20 -and (Test-Path -LiteralPath $Directory); $attempt++)
    {
        Remove-Item -LiteralPath $Directory -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $Directory) { Start-Sleep -Milliseconds 500 }
    }
    if (Test-Path -LiteralPath $Directory) { throw "Locked files remain in $Directory." }
}

try
{
    $upgradeComplete = $false
    # The file set a fresh install of the new version has, to tell a leftover from a new file.
    Install-WinSight $InstallerPath $fresh 'fresh'
    Assert-Version $fresh $Version
    $expectedFiles = Get-RelativeFiles $fresh
    $expectedContent = Get-InstalledContent $fresh
    Uninstall-WinSight $fresh
    Remove-TestDirectory $fresh

    Install-WinSight $PreviousInstallerPath $upgraded 'previous'
    Assert-Version $upgraded $PreviousVersion
    $previousFiles = Get-RelativeFiles $upgraded
    "installed $PreviousVersion ($($previousFiles.Count) files)"

    Invoke-WinSightUpgrade $InstallerPath $upgraded
    Assert-Version $upgraded $Version
    $entries = @(Get-ChildItem "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" |
        Where-Object { $_.PSChildName -like '{8D72DC5E-7BBE-4CF4-9D8B-A76F06C2A614}*' })
    if ($entries.Count -ne 1) { throw "The upgrade left $($entries.Count) uninstall entries." }
    $upgradedFiles = Get-RelativeFiles $upgraded
    $stale = @($upgradedFiles | Where-Object { $expectedFiles -notcontains $_ })
    $missing = @($expectedFiles | Where-Object { $upgradedFiles -notcontains $_ })
    if ($missing.Count -gt 0) { throw "The upgrade is missing files a fresh install has: $($missing -join ', ')" }
    if ($stale.Count -gt 0) { throw "The upgrade left files of $PreviousVersion that $Version does not ship: $($stale -join ', ')" }
    Assert-InstalledContent $upgraded $expectedContent
    "upgraded in place to ${Version}: one uninstall entry, $($upgradedFiles.Count) files, content matches fresh candidate"

    Uninstall-WinSight $upgraded
    # @() around the whole statement: an empty result of an if statement is $null, not an empty array.
    $left = @(if (Test-Path -LiteralPath $upgraded) { Get-ChildItem -LiteralPath $upgraded -Recurse -File })
    if ($left.Count -gt 0) { throw "The uninstall after the upgrade left files: $($left.FullName -join ', ')" }
    "uninstalled: registration and files removed"
    $upgradeComplete = $true
}
finally
{
    foreach ($directory in $upgraded, $fresh)
    {
        if (Test-Path -LiteralPath (Join-Path $directory "unins000.exe")) { try { Uninstall-WinSight $directory } catch { Write-Warning 'Secondary uninstall failure.' -WarningAction Continue } }
        try { Remove-TestDirectory $directory }
        catch {
            if ($upgradeComplete) { throw }
            Write-Warning "Secondary cleanup failure: $($_.Exception.GetType().Name)" -WarningAction Continue
        }
    }
}
