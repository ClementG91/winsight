<#
.SYNOPSIS
Puts the documents of a release package in place, with links that work there.

.DESCRIPTION
What somebody needs on a computer without a network travels in the package: installing, recovering,
administering, what is detected, MCP, privacy, reporting a vulnerability, and the validation protocol
with its scripts. A link to one of them points at the copy beside it. A link to any other file of the
repository points at that file online, at the commit the package was built from, so it shows the text
that matches the binaries. A link to a file the repository does not have stops the build.

Runs before the install manifest, the SBOM and every checksum, which then describe the final bytes.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$Commit,

    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$')]
    [string]$Version,

    [string]$RepositoryRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# Not a parameter default: Windows PowerShell 5.1 leaves $PSScriptRoot empty there under -File.
if ([string]::IsNullOrWhiteSpace($RepositoryRoot)) { $RepositoryRoot = Split-Path -Parent $PSScriptRoot }
. (Join-Path $PSScriptRoot 'DocumentLinks.ps1')

# In the repository, and in the package.
$packaged = [ordered]@{
    'README.md'                           = 'README.md'
    'LICENSE'                             = 'LICENSE'
    'PRIVACY.md'                          = 'PRIVACY.md'
    'SECURITY.md'                         = 'SECURITY.md'
    'docs/INSTALLATION.md'                = 'INSTALLATION.md'
    'docs/ADMINISTRATION.md'              = 'ADMINISTRATION.md'
    'docs/RECOVERY.md'                    = 'RECOVERY.md'
    'docs/DETECTIONS.md'                  = 'DETECTIONS.md'
    'docs/MCP.md'                         = 'MCP.md'
    # The runtime validation protocol travels with the build it validates. Shipping the artifact
    # without it meant a validator had to clone the repository to exercise the one thing CI cannot
    # cover -- and a clean VM, which is exactly where this belongs, has neither git nor gh.
    'docs/ARM64_VALIDATION.md'            = 'ARM64_VALIDATION.md'
    'scripts/Test-WfpValidation.ps1'      = 'Test-WfpValidation.ps1'
    'scripts/Test-TrustBoundary.ps1'      = 'Test-TrustBoundary.ps1'
    'scripts/Test-IpcBoundary.ps1'        = 'Test-IpcBoundary.ps1'
    'scripts/Test-IpcNetworkObserver.ps1' = 'Test-IpcNetworkObserver.ps1'
}
foreach ($asset in Get-ChildItem -LiteralPath (Join-Path $RepositoryRoot 'assets\branding') -File) {
    $packaged["assets/branding/$($asset.Name)"] = "assets/branding/$($asset.Name)"
}

# Seen first by somebody who unpacked the archive: what is here, and what needs a network.
$entry = @"
> **This is the copy packaged with WinSight $Version.** These documents are beside it and need no
> network: [installing](docs/INSTALLATION.md), [recovering](docs/RECOVERY.md),
> [administering the firewall service](docs/ADMINISTRATION.md), [what is detected](docs/DETECTIONS.md),
> [MCP](docs/MCP.md), [privacy](PRIVACY.md), [reporting a vulnerability](SECURITY.md) and
> [the license](LICENSE). Every other link opens the project online, at the commit this version was
> built from (``$Commit``).


"@.Replace("`r`n", "`n")

foreach ($source in $packaged.Keys) {
    $from = Join-Path $RepositoryRoot $source
    $to = Join-Path $PackageRoot $packaged[$source]
    New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force | Out-Null
    if ([IO.Path]::GetExtension($source) -ne '.md') {
        Copy-Item -LiteralPath $from -Destination $to
        continue
    }

    $depth = @($packaged[$source] -split '/').Count - 1
    $text = Read-Document -Path $from
    if ($source -eq 'README.md') { $text = $entry + $text }
    $text = Edit-DocumentLink -Text $text -Replace {
        param($target, $isImage)
        if (-not (Test-RelativeLink -Target $target)) { return $target }
        $link = Split-LinkTarget -Target $target
        $file = Resolve-RepositoryLink -RepositoryRoot $RepositoryRoot -Document $source -LinkPath $link.Path
        if ($packaged.Contains($file)) { return ('../' * $depth) + $packaged[$file] + $link.Suffix }
        (Get-OnlineLink -RepositoryRoot $RepositoryRoot -File $file -Commit $Commit -IsImage $isImage) + $link.Suffix
    }
    Write-Document -Path $to -Text $text
}
