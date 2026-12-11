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

With -CheckRunsPath it judges one recorded check-run list once, as at the deadline; the tests use
that. Without it, it reads GitHub through `gh api` every -PollSeconds until every required check has
finished or -TimeoutMinutes has passed.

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

function Get-CheckRunVerdict {
    param([object[]]$Runs)

    $lines = New-Object System.Collections.Generic.List[string]
    $passed = $true
    $settled = $true
    foreach ($name in $Required) {
        $latest = @($Runs | Where-Object {
                $null -ne $_ -and [string]$_.name -ceq $name -and [string]$_.head_sha -ceq $Sha
            } | Sort-Object -Property { [long]$_.id } -Descending | Select-Object -First 1)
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

function Read-CheckRunFile {
    param([string]$Path)
    $document = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ($null -eq $document -or $null -eq $document.PSObject.Properties['check_runs']) {
        throw 'The check-run list has no check_runs.'
    }
    @($document.check_runs)
}

function Read-CheckRunsFromGitHub {
    if ([string]::IsNullOrWhiteSpace($Repository)) {
        throw 'Repository is required when reading GitHub.'
    }
    $runs = New-Object System.Collections.Generic.List[object]
    for ($page = 1; $page -le 10; $page++) {
        $json = & gh api "repos/$Repository/commits/$Sha/check-runs?filter=all&per_page=100&page=$page"
        if ($LASTEXITCODE -ne 0) { throw "Reading the check runs of $Sha failed." }
        $batch = @((($json -join "`n") | ConvertFrom-Json).check_runs)
        foreach ($run in $batch) { $runs.Add($run) }
        if ($batch.Count -lt 100) { return $runs.ToArray() }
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
            $verdict = Get-CheckRunVerdict -Runs (Read-CheckRunsFromGitHub)
            if ($verdict.Settled -or [DateTime]::UtcNow -ge $deadline) { break }
            Write-Host "Waiting for checks on ${Sha}: $($verdict.Lines -join '; ')"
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
