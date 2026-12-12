<#
.SYNOPSIS
Refuses a package whose documents link to a file the package does not have.

.DESCRIPTION
Reads every Markdown and HTML file under -PackageRoot and follows each relative link and image. The
published v0.16.5 archives had 53 that led nowhere, because the documents were copied as written for
the repository. Exit 0: every one of them leads to a file of the package. Exit 1: the others are listed.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'DocumentLinks.ps1')

$root = (Resolve-Path -LiteralPath $PackageRoot).ProviderPath.TrimEnd('\') + '\'
$documents = @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Extension -in '.md', '.html', '.htm' })
if ($documents.Count -eq 0) {
    Write-Host "No document under $root."
    exit 1
}

$state = @{ Checked = 0 }
$missing = New-Object System.Collections.Generic.List[string]
foreach ($document in $documents) {
    $name = $document.FullName.Substring($root.Length)
    [void](Edit-DocumentLink -Text (Read-Document -Path $document.FullName) -Replace {
            param($target, $isImage)
            if (Test-RelativeLink -Target $target) {
                $state.Checked++
                $path = (Split-LinkTarget -Target $target).Path
                $full = [IO.Path]::GetFullPath((Join-Path $document.DirectoryName $path))
                if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $full)) {
                    $missing.Add("${name}: $target")
                }
            }
            $target
        })
}

foreach ($link in $missing) { Write-Host "Missing: $link" }
Write-Host "$($documents.Count) documents, $($state.Checked) local links, $($missing.Count) missing."
exit [int]($missing.Count -gt 0)
