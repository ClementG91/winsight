<#
.SYNOPSIS
    Measures whether Windows can support an "ask before connecting" firewall mode.

.DESCRIPTION
    Runs inside an isolated Hyper-V guest only. It compiles a small program, runs it as SYSTEM with
    exactly the privileges of the WinSight firewall service, and records seven measurements. Every
    filter belongs to a dynamic session: Windows removes it when the program ends, however it ends.

    -SelfTest checks the program without opening the filtering engine. -Rehearse runs the
    measurements without any filter; each one that depends on blocking then has to fail. Both are
    safe on any computer.

    Exit code: 0 passed, 1 failed, 2 a measurement could not be made.
#>
[CmdletBinding(DefaultParameterSetName = 'Measure')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Measure')]
    [Parameter(Mandatory, ParameterSetName = 'Rehearse')]
    [string]$OutputPath,
    [Parameter(Mandatory, ParameterSetName = 'SelfTest')][switch]$SelfTest,
    [Parameter(Mandatory, ParameterSetName = 'Rehearse')][switch]$Rehearse,
    [Parameter(ParameterSetName = 'Measure')][ValidateRange(5, 120)][int]$TimeoutMinutes = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$sources = Join-Path $PSScriptRoot 'validation\ask-firewall'
$framework = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
$measuring = $PSCmdlet.ParameterSetName -eq 'Measure'

if ($measuring) {
    $system = Get-CimInstance Win32_ComputerSystem
    if ($system.Manufacturer -ne 'Microsoft Corporation' -or $system.Model -ne 'Virtual Machine') {
        throw 'Refused: the measurement adds firewall filters and only runs inside a Hyper-V guest.'
    }
    $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run from an elevated console.' }
}

# SYSTEM runs what is compiled here, so the measurement uses a folder only administrators can write.
$parent = if ($measuring) { $env:ProgramFiles } else { [IO.Path]::GetTempPath() }
$work = Join-Path $parent ('WinSight-AskFirewall-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $work)
$taskName = Split-Path -Leaf $work
try {
    $program = Join-Path $work 'measure.exe'
    $target = Join-Path $work 'target.exe'
    $files = @(Get-ChildItem -LiteralPath $sources -Filter '*.cs' | Sort-Object Name | ForEach-Object FullName)
    # Full paths and no default list: csc would otherwise take a library of the same name from the current folder.
    $references = 'System.dll', 'System.Core.dll', 'System.Management.dll', 'System.Web.Extensions.dll' | ForEach-Object { "/reference:$framework\$_" }
    $compilation = & $compiler /noconfig /nologo /optimize+ /warnaserror+ /platform:anycpu "/out:$program" $references $files
    if ($LASTEXITCODE -ne 0) { throw "Compilation failed: $($compilation | Out-String)" }
    # Same program, different file: Windows identifies an application by its path.
    Copy-Item -LiteralPath $program -Destination $target

    if ($SelfTest) { & $program selftest; exit $LASTEXITCODE }

    $report = Join-Path $work 'report.json'
    if ($Rehearse) {
        & $program rehearse $target $report
        $code = $LASTEXITCODE
    }
    else {
        # Task Scheduler refuses a privilege list for SYSTEM ("unexpected node Privilege"): the thread
        # that drives the filtering engine drops every privilege the firewall service lacks, then checks.
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $console = Join-Path $work 'console.txt'
        # cmd keeps the program's own messages; its exit code is the program's.
        $action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\cmd.exe') `
            -Argument "/d /c `"`"$program`" measure `"$target`" `"$report`" > `"$console`" 2>&1`""
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 4 `
            -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes)
        [void](Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings)
        Start-ScheduledTask -TaskName $taskName
        $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
        do {
            Start-Sleep -Seconds 2
            $state = (Get-ScheduledTask -TaskName $taskName).State
            $code = (Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
            # 0x41303: registered but not started yet. 0x41301: running.
        } while (($state -ne 'Ready' -or $code -in 0x41303, 0x41301) -and (Get-Date) -lt $deadline)
        if (Test-Path -LiteralPath $console) { Get-Content -LiteralPath $console }
        if ($state -ne 'Ready') { throw "The measurement did not finish in $TimeoutMinutes minutes." }
    }
    if (-not (Test-Path -LiteralPath $report)) { throw "No report was written (exit $code)." }
    Copy-Item -LiteralPath $report -Destination $OutputPath -Force
    exit $code
}
finally {
    if ($measuring) {
        Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        # Ending the processes also ends their dynamic sessions, and with them every filter.
        Get-Process -Name 'measure', 'target' -ErrorAction SilentlyContinue |
            Where-Object { $_.Path -like "$work\*" } | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
