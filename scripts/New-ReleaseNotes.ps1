<#
.SYNOPSIS
Writes the text of a GitHub release page from the changelog.

.DESCRIPTION
The page GitHub generates names the merged pull request and nothing else: the v0.16.4 and v0.16.5 pages
do not say what was fixed, how to check the files, or what the version is qualified for. This takes the
section of CHANGELOG.md for -Version, with its links made absolute at the released commit, and adds which
file to take and how to verify it. It refuses a version the changelog does not describe.

It states no qualification result: a campaign runs on the published files, so it cannot have happened
yet. The page points to the document that says what it found.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$')]
    [string]$Version,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$Commit,

    [Parameter(Mandatory)][string]$OutputPath,

    [switch]$Signed,

    [string]$RepositoryRoot
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
# Not a parameter default: Windows PowerShell 5.1 leaves $PSScriptRoot empty there under -File.
if ([string]::IsNullOrWhiteSpace($RepositoryRoot)) { $RepositoryRoot = Split-Path -Parent $PSScriptRoot }
. (Join-Path $PSScriptRoot 'DocumentLinks.ps1')

$changelog = (Read-Document -Path (Join-Path $RepositoryRoot 'CHANGELOG.md')).Replace("`r`n", "`n")
$section = [regex]::Match($changelog, "(?ms)^## $([regex]::Escape($Version))(?: [^\n]*)?\n(?<text>.*?)(?=^## |\z)")
$text = $section.Groups['text'].Value.Trim()
if (-not $section.Success -or $text.Length -eq 0) { throw "CHANGELOG.md does not describe $Version." }

$text = Edit-DocumentLink -Text $text -Replace {
    param($target, $isImage)
    if (-not (Test-RelativeLink -Target $target)) { return $target }
    $link = Split-LinkTarget -Target $target
    $file = Resolve-RepositoryLink -RepositoryRoot $RepositoryRoot -Document 'CHANGELOG.md' -LinkPath $link.Path
    (Get-OnlineLink -RepositoryRoot $RepositoryRoot -File $file -Commit $Commit -IsImage $isImage) + $link.Suffix
}

$signature = if ($Signed) {
    'The files carry an Authenticode signature: Windows names their publisher.'
}
else {
    'The files are **not Authenticode-signed**: Windows warns about an unknown publisher on first run.'
}

$notes = @"
$text

### Which file

| Computer | Installer | Portable |
|---|---|---|
| Intel or AMD, 64-bit | ``winsight-v$Version-win-x64-setup.exe`` | ``winsight-v$Version-win-x64.zip`` |
| Windows on Arm | ``winsight-v$Version-win-arm64-setup.exe`` | ``winsight-v$Version-win-arm64.zip`` |

### Check it before you run it

``````powershell
Get-FileHash .\winsight-v$Version-win-x64-setup.exe -Algorithm SHA256
gh attestation verify .\winsight-v$Version-win-x64-setup.exe --repo ClementG91/winsight
``````

Compare the hash with the ``.sha256`` file beside it. The attestation says this repository's release
workflow built that file from commit ``$Commit``. $signature

What this version is qualified for, and what is not yet tested on these files:
[production readiness](https://github.com/ClementG91/winsight/blob/main/docs/PRODUCTION_READINESS.md).
"@.Replace("`r`n", "`n")

Write-Document -Path $OutputPath -Text ($notes + "`n")
Write-Host "Release notes of $Version written."
