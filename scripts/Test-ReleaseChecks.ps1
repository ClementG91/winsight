<#
.SYNOPSIS
Refuses a release until the required checks passed on the exact commit the tag names.

.DESCRIPTION
The release workflow builds from the tag, but building is not the same as having passed CI: a tag
pushed right after a merge names a commit whose own CI on main may still be running, or may fail
after the pull request was green. This reads the check runs GitHub recorded for that commit, read
only, and succeeds only when every required check's latest run completed with "success".

Anything else refuses: a failed, cancelled, skipped, neutral or timed-out run, a run still going when
the deadline passes, a required check that never appeared, or a check list that cannot be read. A
run for another commit never counts. When a check was rerun, its latest run (the highest id) decides.

Nor does a run another app reported under a required name. Any app that may write checks on the
repository can choose that name, so branch protection on main ties each of the three to GitHub Actions
(app id 15368), and this reads the app of each run as well. A run ignored for that reason is named.

A list that is not whole (fewer runs than the total GitHub gives, a run without its id, name, commit,
state or app) is not judged.

With -CheckRunsPath it judges one recorded check-run list once, as at the deadline; the tests use
that. Without it, it reads GitHub through `gh api` every -PollSeconds until every required check has
finished or -TimeoutMinutes has passed. A read that fails is tried again until then, and refuses the
release at the deadline.

.NOTES
Exit 0: every required check passed on the commit. Exit 1: refused.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$Sha,

    [string]$Repository,

    [string]$CheckRunsPath,

    [ValidateRange(0, 180)]
    [int]$TimeoutMinutes = 60,

    [ValidateRange(5, 600)]
    [int]$PollSeconds = 60
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The checks branch protection requires on main. A required check renamed in ci.yml or codeql.yml
# must be renamed here too, or every release is refused as "missing".
$Required = @('build-test', 'Analyze (csharp)', 'Analyze (actions)')
# GitHub Actions, the only app branch protection accepts them from.
$RequiredAppId = 15368

function Get-CheckRunVerdict {
    param([object[]]$Runs)

    $lines = New-Object System.Collections.Generic.List[string]
    $passed = $true
    $settled = $true
    foreach ($name in $Required) {
        $named = @($Runs | Where-Object { [string]$_.name -ceq $name -and [string]$_.head_sha -ceq $Sha })
        foreach ($other in @($named | Where-Object { [long]$_.app.id -ne $RequiredAppId })) {
            $lines.Add("${name}: run $($other.id) ignored, reported by app $($other.app.id) and not GitHub Actions")
        }
        $latest = @($named | Where-Object { [long]$_.app.id -eq $RequiredAppId } |
                Sort-Object -Property { [long]$_.id } -Descending | Select-Object -First 1)
        if ($latest.Count -eq 0) {
            $lines.Add("${name}: missing")
            $passed = $false
            $settled = $false
        }
        elseif ([string]$latest[0].status -cne 'completed') {
            $lines.Add("${name}: $($latest[0].status)")
            $passed = $false
            $settled = $false
        }
        else {
            $conclusion = [string]$latest[0].conclusion
            $lines.Add("${name}: $conclusion")
            if ($conclusion -cne 'success') { $passed = $false }
        }
    }
    [pscustomobject]@{ Passed = $passed; Settled = $settled; Lines = $lines.ToArray() }
}

# The runs of one answer, refused when a property the verdict depends on is absent: read as empty, it
# would look like a check that is missing, or worse, like one that is somebody else's.
function ConvertFrom-CheckRunDocument {
    param([string]$Json)
    $document = $Json | ConvertFrom-Json
    foreach ($property in 'total_count', 'check_runs') {
        if ($null -eq $document -or $null -eq $document.PSObject.Properties[$property]) {
            throw "The check-run list has no $property."
        }
    }
    $runs = @($document.check_runs | Where-Object { $null -ne $_ })
    foreach ($run in $runs) {
        foreach ($property in 'id', 'name', 'head_sha', 'status', 'conclusion', 'app') {
            if ($null -eq $run.PSObject.Properties[$property]) { throw "A check run has no $property." }
        }
        if ($null -eq $run.app -or $null -eq $run.app.PSObject.Properties['id']) {
            throw "Check run $($run.id) does not say which app reported it."
        }
    }
    [pscustomobject]@{ Total = [int]$document.total_count; Runs = $runs }
}

function Assert-WholeList {
    param([object[]]$Runs, [int]$Total)
    $read = @($Runs | ForEach-Object { [long]$_.id } | Sort-Object -Unique).Count
    if ($read -ne $Total) { throw "The check-run list is not whole: $read of $Total runs." }
}

function Read-CheckRunFile {
    param([string]$Path)
    $document = ConvertFrom-CheckRunDocument -Json (Get-Content -LiteralPath $Path -Raw)
    Assert-WholeList -Runs $document.Runs -Total $document.Total
    $document.Runs
}

function Read-CheckRunsFromGitHub {
    if ([string]::IsNullOrWhiteSpace($Repository)) {
        throw 'Repository is required when reading GitHub.'
    }
    $runs = New-Object System.Collections.Generic.List[object]
    for ($page = 1; $page -le 10; $page++) {
        $json = & gh api "repos/$Repository/commits/$Sha/check-runs?filter=all&per_page=100&page=$page"
        if ($LASTEXITCODE -ne 0) { throw "Reading the check runs of $Sha failed." }
        $document = ConvertFrom-CheckRunDocument -Json ($json -join "`n")
        foreach ($run in $document.Runs) { $runs.Add($run) }
        if ($document.Runs.Count -lt 100) {
            Assert-WholeList -Runs $runs.ToArray() -Total $document.Total
            return $runs.ToArray()
        }
    }
    throw 'More check runs than this gate reads; refusing rather than judging a partial list.'
}

try {
    if ($CheckRunsPath) {
        $verdict = Get-CheckRunVerdict -Runs (Read-CheckRunFile -Path $CheckRunsPath)
    }
    else {
        $deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
        while ($true) {
            $waiting = $null
            try {
                $verdict = Get-CheckRunVerdict -Runs (Read-CheckRunsFromGitHub)
                if ($verdict.Settled) { break }
                $waiting = $verdict.Lines -join '; '
            }
            catch {
                if ([DateTime]::UtcNow -ge $deadline) { throw }
                $waiting = "not read, will try again. $($_.Exception.Message)"
            }
            if ([DateTime]::UtcNow -ge $deadline) { break }
            Write-Host "Waiting for checks on ${Sha}: $waiting"
            Start-Sleep -Seconds $PollSeconds
        }
    }
}
catch {
    Write-Host "Release refused: the check runs of $Sha could not be read. $($_.Exception.Message)"
    exit 1
}

foreach ($line in $verdict.Lines) { Write-Host $line }
if (-not $verdict.Passed) {
    Write-Host "Release refused: the required checks did not all pass on $Sha."
    exit 1
}
Write-Host "Required checks passed on $Sha."
exit 0
