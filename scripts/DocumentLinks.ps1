<#
.SYNOPSIS
Finds and rewrites the links of the Markdown files that leave the repository: in a package, in a
release page.

.DESCRIPTION
Dot-source it. The files are written for the repository, so their relative links point at files a
package or a release page does not have. Links inside fenced code are text and are left alone.
#>

$DocumentLinkPattern = [regex]'(?<before>\]\(\s*|\b(?:src|href)=")(?<target>[^)"\s]+)(?<after>(?:\s+"[^"]*")?\s*\)|")'

# Calls $Replace (target, isImage) for each link outside fenced code and puts its answer in place.
function Edit-DocumentLink {
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory)][scriptblock]$Replace
    )

    $fence = $null
    $lines = foreach ($line in ($Text -split "`n")) {
        $opening = [regex]::Match($line, '^\s*(?:>\s*)*(?<fence>`{3,}|~{3,})')
        if ($null -ne $fence) {
            if ($opening.Success -and $opening.Groups['fence'].Value.StartsWith($fence)) { $fence = $null }
            $line
            continue
        }
        if ($opening.Success) {
            $fence = $opening.Groups['fence'].Value
            $line
            continue
        }
        $result = New-Object System.Text.StringBuilder
        $position = 0
        foreach ($match in $DocumentLinkPattern.Matches($line)) {
            $target = $match.Groups['target']
            $before = $line.Substring(0, $target.Index)
            $isImage = $match.Groups['before'].Value.StartsWith('src') -or $before -match '!\[[^\]]*\]\(\s*$'
            [void]$result.Append($line.Substring($position, $target.Index - $position))
            [void]$result.Append([string](& $Replace $target.Value $isImage))
            $position = $target.Index + $target.Length
        }
        [void]$result.Append($line.Substring($position))
        $result.ToString()
    }
    $lines -join "`n"
}

# A link to a place in the same page, or to another site, is the same wherever the file is.
function Test-RelativeLink {
    param([Parameter(Mandatory)][string]$Target)
    $Target -notmatch '^(?:#|//|[A-Za-z][A-Za-z0-9+.-]*:)'
}

function Split-LinkTarget {
    param([Parameter(Mandatory)][string]$Target)
    $match = [regex]::Match($Target, '^(?<path>[^?#]*)(?<suffix>.*)$')
    [pscustomobject]@{
        Path   = [Uri]::UnescapeDataString($match.Groups['path'].Value)
        Suffix = $match.Groups['suffix'].Value
    }
}

# The file a link names, relative to the repository, with '/' between its parts.
function Resolve-RepositoryLink {
    param(
        [Parameter(Mandatory)][string]$RepositoryRoot,
        [Parameter(Mandatory)][string]$Document,
        [Parameter(Mandatory)][string]$LinkPath
    )

    $root = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\') + '\'
    $folder = Split-Path -Parent (Join-Path $root $Document)
    $full = [IO.Path]::GetFullPath((Join-Path $folder $LinkPath))
    if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $full)) {
        throw "$Document links to $LinkPath, which the repository does not have."
    }
    $full.Substring($root.Length).TrimEnd('\').Replace('\', '/')
}

# Where a file of the repository can be read online, at the exact commit.
function Get-OnlineLink {
    param(
        [Parameter(Mandatory)][string]$RepositoryRoot,
        [Parameter(Mandatory)][string]$File,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Commit,
        [bool]$IsImage
    )

    $path = (($File -split '/') | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/'
    if ($IsImage) { return "https://raw.githubusercontent.com/ClementG91/winsight/$Commit/$path" }
    $kind = if (Test-Path -LiteralPath (Join-Path $RepositoryRoot $File) -PathType Container) { 'tree' } else { 'blob' }
    "https://github.com/ClementG91/winsight/$kind/$Commit/$path"
}

function Read-Document {
    param([Parameter(Mandatory)][string]$Path)
    [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
}

function Write-Document {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Text)
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}
