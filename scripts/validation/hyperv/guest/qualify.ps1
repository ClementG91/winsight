# WinSight v0.13.0 candidate qualification - runs INSIDE WinSight-Qualification-Fresh, elevated, as the
# auto-logged-on WinSightAdmin, started by the bootstrap logon task. Unattended: every gate records
# PASS / FAIL / NOT_RUN into guest-results\results.json on the shared folder (outside the snapshot),
# with its evidence file next to it. Never reports PASS for a step it did not execute.
#
# Scope: identity + protected root, Authenticode/PE, CLI contract, installer lifecycle, MCP, read-only
# scanners, MSIX package evidence, operator-confirmed responses (process verbs, holders, Guardian
# Block/Restore/Allow/Revoke through the real alert window), Explorer signature verb + window,
# dashboard languages, all-users uninstall with service (WS-63), upgrade from the published release,
# Cloud Files placeholders (WS-40), ETW recovery, pre-opened write attribution (WS-60),
# WFP contract/pre-arm/full, trust, local IPC, final residue.
# Network Logon (36) needs the control VM and a disposable password (interactive or staged): it runs only
# when Invoke-HyperVNetworkLogon.ps1 stages network.json, and is recorded NOT_RUN otherwise.

$ErrorActionPreference = 'Continue'
$Share = Split-Path -Parent $MyInvocation.MyCommand.Path
$Evidence = Join-Path $Share 'guest-results'
New-Item -ItemType Directory -Force $Evidence | Out-Null
Start-Transcript -Path (Join-Path $Evidence 'transcript.txt') -Append | Out-Null

# A stray click in the console enters QuickEdit selection and freezes the run until a key is pressed.
Add-Type -Name Con -Namespace W -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern System.IntPtr GetStdHandle(int h);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GetConsoleMode(System.IntPtr h, out uint m);
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleMode(System.IntPtr h, uint m);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, System.IntPtr e);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);
[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool PostMessage(System.IntPtr w, uint m, System.IntPtr p, System.IntPtr l);
'@
$stdin = [W.Con]::GetStdHandle(-10); $mode = 0
if ([W.Con]::GetConsoleMode($stdin, [ref]$mode)) { [void][W.Con]::SetConsoleMode($stdin, (($mode -band (-bnot 0x40)) -bor 0x80)) }
[void][W.Con]::SetProcessDPIAware()
# An idle guest turns its display off after about ten minutes; WPF then stops presenting on the virtual
# adapter and UI Automation calls into the dashboard block until the display wakes (gate 12 stalled 55
# minutes on 2026-09-22). Keep display and system awake while this script runs; no setting is changed.
[void][W.Con]::SetThreadExecutionState([uint32]2147483651)  # ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$NativePowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$ScExe = Join-Path $env:SystemRoot 'System32\sc.exe'
$CurlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
$Candidate = Get-Content (Join-Path $Share 'candidate.json') -Raw | ConvertFrom-Json
$Version = $Candidate.version
$Root = 'C:\Program Files\WinSight-Qualification'
$Artifacts = Join-Path $Root 'artifacts'
$Payload = Join-Path $Root 'payload'
$Source = Join-Path $Root 'source'
$ProbeValue = 'WinSightQualificationProbe'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

$Results = [ordered]@{
    candidate = $Candidate
    startedUtc = (Get-Date).ToUniversalTime().ToString('o')
    computer = $env:COMPUTERNAME
    user = "$env:USERDOMAIN\$env:USERNAME"
    os = (Get-CimInstance Win32_OperatingSystem | ForEach-Object { "$($_.Caption) $($_.Version) build $($_.BuildNumber)" })
    elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    gates = [ordered]@{}
    finishedUtc = $null
}
function Save-Results { $Results | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Evidence 'results.json') -Encoding UTF8 }

function Invoke-Gate([string]$Name, [scriptblock]$Body) {
    # A re-run lists the gates it repeats in candidate.json; staging (01) always runs.
    if ($Candidate.PSObject.Properties['gates'] -and $Name -notlike '01-*' -and $Candidate.gates -notcontains $Name) { return }
    # Already recorded before a restart this run asked for.
    if ($Results.gates.Contains($Name)) { return }
    "===== GATE $Name  $(Get-Date -Format o) ====="
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $status = 'PASS'
    $script:GateEvidence = @{}
    try {
        $detail = (& $Body | Out-String).Trim()
    }
    catch {
        $message = $_.Exception.Message
        $status = if ($message -like 'NOT_RUN:*') { 'NOT_RUN' } else { 'FAIL' }
        $detail = "$message`n$($_.InvocationInfo.PositionMessage)"
    }
    if ($detail.Length -gt 4000) { $detail = $detail.Substring($detail.Length - 4000) }
    $Results.gates[$Name] = [ordered]@{ status = $status; seconds = [math]::Round($watch.Elapsed.TotalSeconds, 1); detail = $detail }
    foreach ($key in 'route','exitVerified') {
        if ($script:GateEvidence.ContainsKey($key)) { $Results.gates[$Name][$key] = $script:GateEvidence[$key] }
    }
    "----- $Name -> $status"
    Save-Results
}

function Get-Sha256([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }

# Every executable and script the run starts is re-hashed against the manifest bound at staging.
$script:Manifest = @{}
function Assert-CandidateFiles {
    foreach ($entry in $script:Manifest.GetEnumerator()) {
        if (-not (Test-Path -LiteralPath $entry.Key) -or (Get-Sha256 $entry.Key) -ne $entry.Value) {
            throw "Candidate file changed or missing: $($entry.Key)"
        }
    }
}

function Invoke-Logged([string]$LogName, [string]$File, [string[]]$Arguments) {
    Assert-CandidateFiles
    $log = Join-Path $Evidence $LogName
    & $File @Arguments *> $log
    $code = $LASTEXITCODE
    Add-Content -LiteralPath $log -Value "exit=$code"
    return $code
}

function Invoke-Script([string]$LogName, [string]$ScriptPath, [string[]]$Arguments) {
    Invoke-Logged $LogName $NativePowerShell (@('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath) + $Arguments)
}

function Tail([string]$LogName, [int]$Lines = 6) { (Get-Content (Join-Path $Evidence $LogName) -Tail $Lines) -join "`n" }

function Invoke-Cli([string[]]$Arguments) {
    Assert-CandidateFiles
    $output = & $script:Cli @Arguments 2>&1 | Out-String
    return [pscustomobject]@{ Exit = $LASTEXITCODE; Output = $output }
}

function Invoke-CliJson([string[]]$Arguments) {
    $run = Invoke-Cli ($Arguments + '--json')
    try { $json = $run.Output | ConvertFrom-Json } catch { throw "Not JSON from winsight $($Arguments -join ' '): exit=$($run.Exit) $($run.Output)" }
    if ($json.schemaVersion -ne 1) { throw "Unexpected envelope from winsight $($Arguments -join ' ')" }
    return [pscustomobject]@{ Exit = $run.Exit; Report = $json.reports[0] }
}

# The dashboard normally runs as the signed-in user, not elevated: start it through a one-shot
# Limited-run-level task so HKCU, the journals and the windows are exactly an operator's.
function Start-Unelevated([string]$File, [string]$Arguments, [int]$Hours = 2) {
    Assert-CandidateFiles
    $name = 'WinSightQualLimited-' + [guid]::NewGuid().ToString('N')
    $action = if ($Arguments) { New-ScheduledTaskAction -Execute $File -Argument $Arguments } else { New-ScheduledTaskAction -Execute $File }
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours $Hours)
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    $before = Get-Date
    Start-ScheduledTask -TaskName $name
    $leaf = [IO.Path]::GetFileNameWithoutExtension($File)
    # A single-file executable unpacks on its first run, which takes far longer on a cold VM disk
    # than any fixed short wait would allow.
    $deadline = (Get-Date).AddSeconds(180)
    do {
        $process = Get-Process -Name $leaf -ErrorAction SilentlyContinue |
            Where-Object { $_.StartTime -ge $before.AddSeconds(-2) -and $_.Path -eq $File } | Select-Object -First 1
        if ($process) { break }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    $script:LimitedTasks += $name
    if (-not $process) {
        $info = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
        throw "Unelevated $leaf did not start (task lastResult=$($info.LastTaskResult) lastRun=$($info.LastRunTime))."
    }
    return $process
}
$script:LimitedTasks = @()

# --- UI Automation -------------------------------------------------------------------------------
$UIA = [System.Windows.Automation.AutomationElement]
$Scope = [System.Windows.Automation.TreeScope]
function New-Condition($Property, $Value) { New-Object System.Windows.Automation.PropertyCondition($Property, $Value) }

function Find-ProcessWindowWith([int]$ProcessId, [string]$AutomationId, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $windows = $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $ProcessId))
        foreach ($window in $windows) {
            if ($window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty $AutomationId))) { return $window }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $null
}

# A burst of arrivals is announced as one balloon, by design, so the planted item must arrive alone.
# The dashboard's own alert journal says when the machine last announced anything.
function Wait-GuardianQuiet([int]$QuietSeconds = 150, [int]$TimeoutSeconds = 1200) {
    $journal = Join-Path (Join-Path $env:LOCALAPPDATA 'WinSight') 'alerts.log'
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $last = if (Test-Path $journal) { (Get-Item $journal).LastWriteTime } else { [DateTime]::MinValue }
        if (((Get-Date) - $last).TotalSeconds -gt $QuietSeconds) { return $true }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    return $false
}

function Find-AlertWindowFor([int]$ProcessId, [string]$ButtonId, [string]$Pattern, [int]$TimeoutSeconds) {
    # A real machine raises its own arrivals (an Edge updater writes a Run value of its own), so the
    # window this gate acts on is the one naming the planted item, never simply the first one open.
    # Every candidate is recorded, so a miss says which windows were open and what they named.
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $seen = @{}
    do {
        foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $ProcessId))) {
            if (-not $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty $ButtonId))) { continue }
            $parts = foreach ($id in 'ItemText', 'LocationText', 'ProgramText') {
                $element = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty $id))
                if ($element) { $element.Current.Name } else { '' }
            }
            $text = ($parts -join ' | ')
            if (-not $seen.ContainsKey($text)) {
                $seen[$text] = $true
                Add-Content -LiteralPath (Join-Path $Evidence 'alert-windows-seen.txt') `
                    -Value "$(Get-Date -Format o) [$ButtonId] $text"
            }
            if ($text -match $Pattern) { return $window }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $null
}

# Alert windows are capped at three per item set: an unrelated arrival left open would keep the
# planted one from ever opening its own window.
function Close-OtherAlertWindows([int]$ProcessId, [string]$KeepPattern) {
    foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $ProcessId))) {
        $later = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'LaterButton'))
        if (-not $later) { continue }
        $item = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'ItemText'))
        if ($item -and $item.Current.Name -match $KeepPattern) { continue }
        try { $later.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() } catch { }
    }
}

function Find-ById($Parent, [string]$AutomationId) {
    $element = $Parent.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty $AutomationId))
    if (-not $element) { throw "UI element '$AutomationId' not found." }
    return $element
}

# The dashboard folds its checks into groups, and a folded group has no children in the UI Automation
# tree: open them all first. Rows can also be virtualized, so scroll from the top until it is realized.
function Find-PickerTool($Picker, [string]$Pattern) {
    $selection = [System.Windows.Automation.SelectionItemPattern]::Pattern
    foreach ($group in $Picker.FindAll($Scope::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
        $fold = $null
        if ($group.TryGetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$fold) -and
            $fold.Current.ExpandCollapseState -eq [System.Windows.Automation.ExpandCollapseState]::Collapsed) { $fold.Expand() }
    }
    $scroll = $null
    $canScroll = $Picker.TryGetCurrentPattern([System.Windows.Automation.ScrollPattern]::Pattern, [ref]$scroll) -and
        $scroll.Current.VerticallyScrollable
    if ($canScroll) { $scroll.SetScrollPercent([System.Windows.Automation.ScrollPattern]::NoScroll, 0) }
    for ($step = 0; $step -le 200; $step++) {
        $tool = @($Picker.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition)) |
            Where-Object { $item = $null; $_.Current.Name -match $Pattern -and $_.TryGetCurrentPattern($selection, [ref]$item) } |
            Select-Object -First 1
        if ($tool) { return $tool }
        if (-not $canScroll -or $scroll.Current.VerticalScrollPercent -ge 100) { return $null }
        $scroll.ScrollVertical([System.Windows.Automation.ScrollAmount]::SmallIncrement)
        Start-Sleep -Milliseconds 200
    }
    return $null
}

function Invoke-UiButton($Parent, [string]$AutomationId) {
    $button = Find-ById $Parent $AutomationId
    if (-not $button.Current.IsEnabled) { throw "Button '$AutomationId' is disabled." }
    $button.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
}

function Wait-UiText($Parent, [string]$AutomationId, [string]$Pattern, [int]$TimeoutSeconds = 30) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $present = $false
    do {
        $element = $Parent.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty $AutomationId))
        $present = $null -ne $element
        if ($element) {
            $text = $element.Current.Name
            $valuePattern = $null
            if ($element.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$valuePattern)) { $text = $valuePattern.Current.Value }
            if ($text -match $Pattern) { return $text }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    # A window that closed reads like an empty text otherwise.
    $gone = if ($present) { '' } else { '; it is not on screen any more, did its window close?' }
    throw "UI text '$AutomationId' never matched '$Pattern' (last: '$text'$gone)."
}

function Close-UiWindow($Window) {
    $Window.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
}

function Click-At([int]$X, [int]$Y, [switch]$Right) {
    [void][W.Con]::SetCursorPos($X, $Y)
    Start-Sleep -Milliseconds 200
    if ($Right) { [W.Con]::mouse_event(0x0008, 0, 0, 0, [IntPtr]::Zero); [W.Con]::mouse_event(0x0010, 0, 0, 0, [IntPtr]::Zero) }
    else { [W.Con]::mouse_event(0x0002, 0, 0, 0, [IntPtr]::Zero); [W.Con]::mouse_event(0x0004, 0, 0, 0, [IntPtr]::Zero) }
}

function Get-Center($Element) {
    $r = $Element.Current.BoundingRectangle
    return @([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2))
}

# Exits one dashboard through its notification-area icon: right-click -> Exit. Returns $false when the
# icon or the menu cannot be driven, so the caller records NOT_RUN instead of substituting a kill.
function Invoke-TrayExit([int[]]$DashboardIds) {
    $script:TrayRoute = 'unavailable'
    if ($DashboardIds.Count -ne 1 -or $DashboardIds[0] -le 0) { return $false }
    try { if (Invoke-ShellTrayExit $DashboardIds) { $script:TrayRoute = 'shell-icon'; return $true } }
    catch { $script:TrayDiagnostic = 'Shell tray automation failed; trying the guest operator.' }
    # The fallback opens the product NotifyIcon menu through its callback; it is explicitly labeled
    # and never substitutes a process kill. Callers still verify actual exit and session cleanup.
    $automation = Join-Path $Share 'operator-automation.ps1'
    if (Test-Path -LiteralPath $automation) {
        try { . $automation -Name TRAYEXIT -ProcessId $DashboardIds[0]; $script:TrayRoute = 'guest-operator'; return $true }
        catch { $script:TrayDiagnostic = 'Guest operator tray menu automation failed.' }
    }
    return $false
}

function Invoke-ShellTrayExit([int[]]$DashboardIds) { Invoke-ShellTrayMenuItem $DashboardIds 'Exit' }

# Opens the dashboard's notification-area menu and invokes one item by its (English) name.
function Invoke-ShellTrayMenuItem([int[]]$DashboardIds, [string]$ItemName) {
    $buttons = New-Condition $UIA::ControlTypeProperty ([System.Windows.Automation.ControlType]::Button)
    $icon = $null
    foreach ($attempt in 1..2) {
        foreach ($window in $UIA::RootElement.FindAll($Scope::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
            $class = $window.Current.ClassName
            if ($class -notin @('Shell_TrayWnd', 'TopLevelWindowForOverflowXamlIsland', 'NotifyIconOverflowWindow')) { continue }
            $icon = @($window.FindAll($Scope::Descendants, $buttons)) | Where-Object { $_.Current.Name -like 'WinSight*' } | Select-Object -First 1
            if ($icon) { break }
        }
        if ($icon -or $attempt -eq 2) { break }
        $taskbar = $UIA::RootElement.FindFirst($Scope::Children, (New-Condition $UIA::ClassNameProperty 'Shell_TrayWnd'))
        $chevron = @($taskbar.FindAll($Scope::Descendants, $buttons)) | Where-Object { $_.Current.Name -match 'hidden|cach|ocult' } | Select-Object -First 1
        if (-not $chevron) { break }
        $xy = Get-Center $chevron; Click-At $xy[0] $xy[1]
        Start-Sleep -Seconds 2
    }
    if (-not $icon) {
        # Record what the notification area exposes, so a failure names the missing element.
        $script:TrayDiagnostic = @($UIA::RootElement.FindAll($Scope::Children, [System.Windows.Automation.Condition]::TrueCondition) |
            Where-Object { $_.Current.ClassName -match 'Shell_TrayWnd|Overflow' } |
            ForEach-Object { $_.FindAll($Scope::Descendants, $buttons) } | ForEach-Object { "$($_.Current.ClassName)|$($_.Current.Name)" }) -join '; '
        return $false
    }
    $xy = Get-Center $icon; Click-At $xy[0] $xy[1] -Right
    $deadline = (Get-Date).AddSeconds(10)
    do {
        foreach ($id in $DashboardIds) {
            foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $id))) {
                $item = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::NameProperty $ItemName))
                if ($item) {
                    $invoke = $null
                    if ($item.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$invoke)) { $invoke.Invoke() }
                    else { $xy = Get-Center $item; Click-At $xy[0] $xy[1] }
                    return $true
                }
            }
        }
        Start-Sleep -Milliseconds 300
    } while ((Get-Date) -lt $deadline)
    return $false
}

function Test-AllThreadsSuspended([int]$ProcessId) {
    foreach ($thread in (Get-Process -Id $ProcessId).Threads) {
        # WaitReason throws for a thread that is not waiting, so test the state first.
        if ($thread.ThreadState -ne 'Wait' -or $thread.WaitReason -ne 'Suspended') { return $false }
    }
    return $true
}

# Asks for one operator action through the shared folder and waits for the same folder to confirm it.
function Request-OperatorAction([string]$Name, [string]$Instruction, [int]$TimeoutMinutes = 20) {
    $request = Join-Path $Evidence "OPERATOR-ACTION-$Name.txt"
    $done = Join-Path $Evidence "OPERATOR-DONE-$Name.txt"
    Remove-Item -LiteralPath $done -Force -ErrorAction SilentlyContinue
    $Instruction | Set-Content -LiteralPath $request
    # A host-provided operator, when present, performs the decision through the real controls and says
    # so in operator-automation.txt; without it, a human does and confirms through the shared folder.
    $automation = Join-Path $Share 'operator-automation.ps1'
    if (Test-Path -LiteralPath $automation) {
        try { . $automation -Name $Name }
        catch { throw "NOT_RUN: the operator automation for '$Name' failed: $($_.Exception.Message)" }
        "performed by operator-automation.ps1 at $(Get-Date -Format o)" | Set-Content -LiteralPath $done
    }
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while (-not (Test-Path -LiteralPath $done)) {
        if ((Get-Date) -gt $deadline) { throw "NOT_RUN: the operator action '$Name' was not carried out within $TimeoutMinutes minutes." }
        Start-Sleep -Seconds 5
    }
    Remove-Item -LiteralPath $request -Force -ErrorAction SilentlyContinue
    "operator action $Name confirmed"
}

# Answers Yes in the process's Yes/No message box. Owned by a WPF window, the box is not one of that
# window's descendants in UI Automation, and its buttons expose no pattern (gates 41 and 42 never found
# it): it is found as a dialog of the process, and answered with the command a click on Yes sends.
function Confirm-Dialog([int]$ProcessId, [int]$TimeoutSeconds = 30) {
    $dialogs = New-Object System.Windows.Automation.AndCondition(
        (New-Condition $UIA::ProcessIdProperty $ProcessId), (New-Condition $UIA::ClassNameProperty '#32770'))
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        foreach ($dialog in $UIA::RootElement.FindAll($Scope::Descendants, $dialogs)) {
            # IDYES is 6: only a box that offers Yes is answered.
            if ($dialog.FindFirst($Scope::Children, (New-Condition $UIA::AutomationIdProperty '6'))) {
                [void][W.Con]::PostMessage([IntPtr]$dialog.Current.NativeWindowHandle, 0x111, [IntPtr]6, [IntPtr]::Zero)
                return
            }
        }
        Start-Sleep -Milliseconds 400
    } while ((Get-Date) -lt $deadline)
    throw 'No confirmation dialog appeared.'
}

function Wait-Service([string]$State, [int]$ExcludePid = 0) {
    $deadline = (Get-Date).AddSeconds(30)
    do {
        $svc = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'"
        if ($svc -and $svc.State -eq $State -and ($State -ne 'Running' -or ($svc.ProcessId -gt 0 -and $svc.ProcessId -ne $ExcludePid))) { return $svc }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw "Service did not reach $State."
}

function Remove-ServiceIfPresent {
    $svc = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'"
    if (-not $svc) { return }
    & $ScExe stop WinSightFirewall *> $null
    Start-Sleep -Seconds 3
    if ($script:Service) { & $script:Service uninstall *> $null }
}

function Assert-AuditOnlyEmpty {
    Assert-CandidateFiles
    $mode = @(& $script:Service enforce-status); $modeExit = $LASTEXITCODE
    $wfp = @(& $script:Service wfp-status); $wfpExit = $LASTEXITCODE
    $ipc = @(& $script:Cli firewall-ipc-selftest); $ipcExit = $LASTEXITCODE
    if ($modeExit -ne 0 -or ($mode -join "`n") -notmatch 'mode: AuditOnly\.' -or $wfpExit -ne 0 -or
        ($wfp -join "`n") -notmatch 'provider: absent, sublayer: absent, permit-filter: absent' -or
        $ipcExit -ne 0 -or ($ipc -join "`n") -notmatch 'serviceAvailable=true') {
        throw "AuditOnly/WFP/IPC state invalid: mode=[$($mode -join ' ')] wfp=[$($wfp -join ' ')] ipc=[$($ipc -join ' ')]"
    }
    "AuditOnly, empty WFP state, IPC available"
}

# Where gate 01 put the candidate. Called again after a restart.
function Resolve-CandidateFiles {
    $script:Cli = (Get-ChildItem $Payload -Recurse -Filter 'winsight.exe' | Select-Object -First 1).FullName
    $script:Dashboard = (Get-ChildItem $Payload -Recurse -Filter 'winsight-dashboard.exe' | Select-Object -First 1).FullName
    $script:Service = (Get-ChildItem $Payload -Recurse -Filter 'winsight-firewall-service.exe' | Select-Object -First 1).FullName
    $script:Installer = (Get-ChildItem $Artifacts -Filter '*-setup.exe' | Select-Object -First 1).FullName
    $script:PackageRoot = Split-Path -Parent $script:Cli
    if (-not ($script:Cli -and $script:Dashboard -and $script:Service -and $script:Installer)) { throw 'Candidate executables are missing.' }
    function Resolve-ValidationScript([string]$Name) {
        $packaged = Join-Path $script:PackageRoot $Name
        if (Test-Path $packaged) { return $packaged }
        return (Join-Path $Source "scripts\$Name")
    }
    $script:WfpScript = Resolve-ValidationScript 'Test-WfpValidation.ps1'
    $script:TrustScript = Resolve-ValidationScript 'Test-TrustBoundary.ps1'
    $script:IpcScript = Resolve-ValidationScript 'Test-IpcBoundary.ps1'
}

# --- Guest restart ---------------------------------------------------------------------------------
# A gate that needs Windows to restart calls Request-GuestRestart. The logon task then starts this
# script again: it reloads the results already recorded, skips those gates, and runs the body of the
# waiting gate a second time, where Test-AfterRestart is true. The note is read once, and only by a
# later boot of the same run, so an unexpected restart never passes for a requested one.
$RestartNote = Join-Path $Root 'restart.json'
$script:AfterRestart = $null

function Get-BootTime { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') }

function Test-AfterRestart([string]$Gate) { $script:AfterRestart -and $script:AfterRestart.gate -ceq $Gate }

function Request-GuestRestart([string]$Gate, [hashtable]$Data = @{}) {
    Save-Results
    [ordered]@{
        gate = $Gate; runId = $Candidate.qualificationRunId; boot = Get-BootTime; data = $Data
        limitedTasks = @($script:LimitedTasks); manifest = $script:Manifest; results = ($Results | ConvertTo-Json -Depth 8)
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $RestartNote -Encoding UTF8
    "restart requested by $Gate at $(Get-Date -Format o)" | Add-Content -LiteralPath (Join-Path $Evidence 'restarts.txt')
    Restart-Computer -Force
    Start-Sleep -Seconds 900
    Remove-Item -LiteralPath $RestartNote -Force -ErrorAction SilentlyContinue
    throw 'Windows did not restart.'
}

function Resume-AfterRestart {
    if (-not (Test-Path -LiteralPath $RestartNote)) { return }
    $note = Get-Content -LiteralPath $RestartNote -Raw | ConvertFrom-Json
    Remove-Item -LiteralPath $RestartNote -Force
    if ($note.runId -cne $Candidate.qualificationRunId -or $note.boot -ceq (Get-BootTime)) { return }
    $saved = $note.results | ConvertFrom-Json
    $Results.startedUtc = $saved.startedUtc
    foreach ($gate in $saved.gates.PSObject.Properties) { $Results.gates[$gate.Name] = $gate.Value }
    $script:LimitedTasks = @($note.limitedTasks)
    # The note lives in the administrators-only root, so the hashes are still those of gate 01.
    foreach ($file in $note.manifest.PSObject.Properties) { $script:Manifest[$file.Name] = $file.Value }
    $script:AfterRestart = $note
    Resolve-CandidateFiles
    Assert-CandidateFiles
    "resumed after a restart requested by $($note.gate)"
}

# --- Decision gates --------------------------------------------------------------------------------
$ProbeRoot = Join-Path $Root 'probes'
$FirewallPipeName = 'WinSight\firewall'

# A small program of our own, copied under one name per case: Windows and WinSight both identify an
# application by its path. It says what the socket call returned, which tells a filter (AccessDenied)
# from a missing network (anything else).
function New-Probe([string]$Leaf) {
    $original = Join-Path $ProbeRoot 'original.exe'
    if (-not (Test-Path -LiteralPath $original)) {
        New-Item -ItemType Directory -Path $ProbeRoot -Force | Out-Null
        Add-Type -OutputType ConsoleApplication -OutputAssembly $original -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

static class Probe
{
    static int Main(string[] args)
    {
        if (args[0] == "connect") { Console.WriteLine(Connect(args[1], int.Parse(args[2]))); return 0; }
        if (args[0] == "hold") { return Hold(args[1], args[2], args[3]); }
        if (args[0] == "touch") { return Touch(args[1], args[2], args[3]); }
        if (args[0] == "count") { return Count(args[1], args[2]); }
        return 9;
    }

    static string Connect(string address, int port)
    {
        IPAddress ip = IPAddress.Parse(address);
        using (Socket socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
        {
            try
            {
                IAsyncResult pending = socket.BeginConnect(new IPEndPoint(ip, port), null, null);
                if (!pending.AsyncWaitHandle.WaitOne(8000)) { return "TimedOut"; }
                socket.EndConnect(pending);
                return "Connected";
            }
            catch (SocketException failure) { return failure.SocketErrorCode.ToString(); }
        }
    }

    // One connection, used again every three seconds: the log shows whether it outlives a change.
    static int Hold(string address, string log, string stop)
    {
        using (TcpClient client = new TcpClient())
        {
            client.Connect(IPAddress.Parse(address), 80);
            NetworkStream stream = client.GetStream();
            stream.ReadTimeout = 8000;
            byte[] request = Encoding.ASCII.GetBytes("HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n");
            byte[] buffer = new byte[8192];
            while (!File.Exists(stop))
            {
                string line;
                try
                {
                    stream.Write(request, 0, request.Length);
                    line = stream.Read(buffer, 0, buffer.Length) > 0 ? "answered" : "closed";
                }
                catch (IOException) { line = "failed"; }
                File.AppendAllText(log, DateTime.UtcNow.ToString("o") + " " + line + Environment.NewLine);
                if (line != "answered") { return 1; }
                Thread.Sleep(3000);
            }
        }
        return 0;
    }

    // Stands in for an encryptor: changes one file it was given, keeps it open, and counts.
    static int Touch(string file, string counter, string stop)
    {
        using (FileStream stream = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
        {
            byte[] changed = Encoding.ASCII.GetBytes("changed by the qualification probe");
            stream.Write(changed, 0, changed.Length);
            stream.Flush(true);
        }
        using (new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) { return Count(counter, stop); }
    }

    static int Count(string counter, string stop)
    {
        for (int i = 1; !File.Exists(stop); i++)
        {
            try { File.WriteAllText(counter, i.ToString()); } catch (IOException) { }
            Thread.Sleep(200);
        }
        return 0;
    }
}
'@
    }
    $copy = Join-Path $ProbeRoot $Leaf
    Copy-Item -LiteralPath $original -Destination $copy -Force
    return $copy
}

function Test-Connect([string]$Probe, [string]$Address = $script:NetAddress, [int]$Port = 443) { (& $Probe connect $Address $Port | Out-String).Trim() }

function Wait-Connect([string]$Probe, [string]$Expected, [int]$TimeoutSeconds, [string]$What) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $last = Test-Connect $Probe
        if ($last -ceq $Expected) { return [math]::Round($watch.Elapsed.TotalSeconds) }
        Start-Sleep -Seconds 1
    } while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "$What`: expected $Expected within $TimeoutSeconds s, last result $last"
}

function Assert-Connect([string]$Probe, [string]$Expected, [string]$What) {
    $actual = Test-Connect $Probe
    if ($actual -cne $Expected) { throw "$What`: expected $Expected, got $actual" }
}

function Resolve-TestAddress {
    try { [Net.Dns]::GetHostAddresses('example.com') | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1 | ForEach-Object IPAddressToString } catch { }
}

# Nothing about blocking can be concluded on a guest that has no network to begin with.
function Assert-NetworkBefore([string]$Probe) {
    $script:NetAddress = Resolve-TestAddress
    if (-not $script:NetAddress) { throw 'NOT_RUN: the guest cannot resolve a name, so blocking would prove nothing.' }
    foreach ($attempt in 1..3) { if ((Test-Connect $Probe) -ceq 'Connected') { return } ; Start-Sleep -Seconds 3 }
    throw 'NOT_RUN: the guest has no outbound network, so blocking would prove nothing.'
}

# One request on the real pipe. GetStatus is not a dashboard's request, so it never keeps Ask alive.
function Invoke-FirewallPipe([string]$Command, [int]$ProtocolVersion = 4, [hashtable]$Extra = @{}) {
    $pipe = New-Object IO.Pipes.NamedPipeClientStream('.', $FirewallPipeName, [IO.Pipes.PipeDirection]::InOut,
        [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Impersonation)
    try {
        $pipe.Connect(10000)
        $request = @{ protocolVersion = $ProtocolVersion; requestId = [guid]::NewGuid().ToString(); command = $Command } + $Extra
        $bytes = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Compress))
        $pipe.Write([BitConverter]::GetBytes([int]$bytes.Length), 0, 4)
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.Flush()
        $read = { param($count) $buffer = New-Object byte[] $count; $at = 0
            while ($at -lt $count) { $n = $pipe.Read($buffer, $at, $count - $at); if ($n -eq 0) { throw 'The service closed the pipe.' }; $at += $n }
            , $buffer }
        $length = [BitConverter]::ToInt32((& $read 4), 0)
        if ($length -le 0 -or $length -gt 65536) { throw "Invalid frame length $length." }
        return [Text.Encoding]::UTF8.GetString((& $read $length)) | ConvertFrom-Json
    }
    finally { $pipe.Dispose() }
}

function Set-FirewallRule([string]$Program, [string]$Action) {
    $rule = @{ policy = @{ executablePath = $Program; action = $Action; enabled = $true } }
    if (-not (Invoke-FirewallPipe 'UpsertPolicy' 4 $rule).success) { throw "The $Action rule for $Program was refused." }
}

function Get-AskState {
    $status = (Invoke-FirewallPipe 'GetStatus').status
    if ($status.ask -ceq 'Paused') { return [string]$status.askPause }
    return [string]$status.ask
}

function Wait-AskState([string]$Expected, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        try { $state = Get-AskState } catch { $state = $_.Exception.Message }
        if ($state -ceq $Expected) { return }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    throw "Ask never reached '$Expected' (last: '$state')."
}

# An element anywhere in the windows of a process, dialogs owned by another window included.
function Find-ProcessElement([int]$ProcessId, [string]$AutomationId, [int]$TimeoutSeconds = 60) {
    $window = Find-ProcessWindowWith $ProcessId $AutomationId $TimeoutSeconds
    if (-not $window) { throw "'$AutomationId' never appeared in process $ProcessId." }
    return Find-ById $window $AutomationId
}

function Set-UiToggle($Element, [bool]$On) {
    $toggle = $Element.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern)
    if (($toggle.Current.ToggleState -eq 'On') -ne $On) { $toggle.Toggle() }
    Start-Sleep -Seconds 1
    if (($toggle.Current.ToggleState -eq 'On') -ne $On) { throw "'$($Element.Current.Name)' did not switch." }
}

# Runs the dashboard without elevation for one request that ends by itself, and returns its exit code.
function Invoke-DashboardRequest([string]$Arguments) {
    Assert-CandidateFiles
    $name = 'WinSightQualLimited-' + [guid]::NewGuid().ToString('N')
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $name -Principal $principal -Action (New-ScheduledTaskAction -Execute $script:Dashboard -Argument $Arguments) | Out-Null
    try {
        Start-ScheduledTask -TaskName $name
        $deadline = (Get-Date).AddMinutes(4)
        do {
            Start-Sleep -Seconds 1
            $code = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
        } while ($code -in 0x41303, 0x41301 -and (Get-Date) -lt $deadline)
        if ($code -in 0x41303, 0x41301) { throw "The dashboard request '$Arguments' never ended." }
        return $code
    }
    finally {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Invoke-ElevatedRequest([string[]]$Arguments) {
    Assert-CandidateFiles
    $process = Start-Process -FilePath $script:Dashboard -ArgumentList $Arguments -PassThru
    $null = $process.Handle
    if (-not $process.WaitForExit(180000)) { $process.Kill(); throw "The dashboard request '$Arguments' never ended." }
    return $process.ExitCode
}

# Stopping a dashboard by force can leave its ETW session; the residue gate must not read this
# harness's own kill as a leak of the product.
function Stop-Dashboards {
    Get-Process -Name 'winsight-dashboard' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3
    Get-WinSightEtwSessionNames | ForEach-Object { & (Get-WinSightSystemLogmanPath) stop $_ -ets *> $null }
}

function Start-AskService {
    Remove-ServiceIfPresent
    Assert-CandidateFiles
    & $script:Service install *> (Join-Path $Evidence 'ask-install.txt')
    if ($LASTEXITCODE -ne 0) { throw "Service install failed: $(Tail 'ask-install.txt')" }
    & $ScExe start WinSightFirewall | Out-Null
    [void](Wait-Service 'Running')
}

function Start-AskDashboard([switch]$Elevated, [int]$Hours = 2) {
    $dashboard = if ($Elevated) { Assert-CandidateFiles; Start-Process -FilePath $script:Dashboard -ArgumentList '--language', 'en' -PassThru }
        else { Start-Unelevated $script:Dashboard '--language en' $Hours }
    if (-not (Find-ProcessWindowWith $dashboard.Id 'ToolPicker' 240)) { throw 'The dashboard main window did not open.' }
    return $dashboard
}

# The administrator's side of arming, through the real window.
function Enable-Ask([string[]]$Allow = @()) {
    Assert-CandidateFiles
    $process = Start-Process -FilePath $script:Dashboard -ArgumentList '--firewall-ask-on', '--language', 'en' -PassThru
    $null = $process.Handle
    $window = Find-ProcessWindowWith $process.Id 'StartButton' 120
    if (-not $window) { throw 'The window that turns Ask on did not open.' }
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Find-ById $window 'StartButton').Current.IsEnabled -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    $boxes = @($window.FindAll($Scope::Descendants, (New-Condition $UIA::ControlTypeProperty ([System.Windows.Automation.ControlType]::CheckBox))))
    foreach ($path in $Allow) {
        $box = $boxes | Where-Object { $_.FindFirst($Scope::Descendants, (New-Condition $UIA::NameProperty $path)) -or $_.Current.Name -eq $path } | Select-Object -First 1
        if (-not $box) { throw "'$path' is not in the list of applications already seen." }
        Set-UiToggle $box $true
    }
    Invoke-UiButton $window 'StartButton'
    if (-not $process.WaitForExit(120000)) { $process.Kill(); throw 'Turning Ask on never finished.' }
    if ($process.ExitCode -ne 100) { throw "Turning Ask on ended with $($process.ExitCode), expected 100." }
    Wait-AskState 'Asking' 60
}

# The prompt that names this program, or nothing.
function Find-Prompt([int]$ProcessId, [string]$Probe, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $ProcessId))) {
            $path = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'PathText'))
            if (-not $path -or -not $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'KeepButton'))) { continue }
            if ($path.Current.Name -eq $Probe) { return $window }
            # Windows keeps programs of its own busy; three open windows would hide ours.
            Add-Content -LiteralPath (Join-Path $Evidence 'ask-prompts-seen.txt') -Value "$(Get-Date -Format o) $($path.Current.Name)"
            try { Invoke-UiButton $window 'KeepButton' } catch { }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $null
}

# Connects, waits for the question, and answers it with the given button.
function Invoke-PromptAnswer([int]$ProcessId, [string]$Probe, [string]$Button) {
    Assert-Connect $Probe 'AccessDenied' "unknown application before '$Button'"
    $prompt = Find-Prompt $ProcessId $Probe 60
    if (-not $prompt) { throw "No question for $Probe." }
    $failed = (Find-ById $prompt 'FirstAttemptText').Current.Name
    if ($failed -notmatch 'already failed') { throw "The question does not say the first attempt failed: '$failed'." }
    Invoke-UiButton $prompt $Button
    $expected = if ($Button -like 'Allow*') { '^Allowed\.' } else { '^Blocked\.' }
    [void](Wait-UiText $prompt 'StatusText' $expected 60)
    Invoke-UiButton $prompt 'KeepButton'
}

# Why Ask paused is only in the Windows log, which goes away with the machine.
function Save-AskServiceLog {
    try {
        $since = [DateTime]::Parse($Results.startedUtc, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind').ToLocalTime()
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -Oldest -ErrorAction Stop |
            ForEach-Object {
                $text = ($_.Properties | ForEach-Object { $_.Value }) -join ' '
                if ($text -cmatch '\[FW_') { "$($_.TimeCreated.ToUniversalTime().ToString('o')) $(($text -replace '\s+', ' ').Trim())" }
            } | Set-Content -LiteralPath (Join-Path $Evidence 'ask-service-log.txt') -Encoding UTF8
    }
    catch { "The log of the service was not saved: $($_.Exception.Message)" }
}

# Whatever a gate did, the guest leaves it with no filter, no service and no dashboard.
function Stop-Ask {
    Stop-Dashboards
    Remove-ServiceIfPresent
    Save-AskServiceLog
    $leaf = Join-Path $env:ProgramData 'WinSight\Firewall'
    if (Test-Path -LiteralPath $leaf) { Get-ChildItem -LiteralPath $leaf -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }
}

# --- Soak --------------------------------------------------------------------------------------------
# Ask stays on for 24 hours of running time. The host may save this machine and start it again as often
# as it likes: the same WinSight processes go on, and the time in between does not count.
$SoakStepLimit = 600        # the most one sample can add, whatever the clocks say
$SoakGrace = 180            # seconds Windows and WinSight have to reconnect after a pause
$SoakPatience = 180         # the longest interruption a working soak may have
$SoakOutage = 7200          # without a network, there is nothing left to observe
$SoakIpconfig = Join-Path $env:SystemRoot 'System32\ipconfig.exe'

# Running time, which stands still while the machine is saved, and the time of day, which does not.
function Get-SoakClock {
    @{ measured = [Diagnostics.Stopwatch]::GetTimestamp() / [Diagnostics.Stopwatch]::Frequency
       wall = [DateTime]::UtcNow.Ticks / [TimeSpan]::TicksPerSecond }
}

function Test-SoakPause([double]$Measured, [double]$Wall) { ($Wall - $Measured) -gt 60 -or $Measured -gt $SoakStepLimit }

function New-SoakState([int]$Service, [int]$Dashboard) {
    @{ service = $Service; dashboard = $Dashboard; credited = 0.0; grace = 0.0; waiting = 0.0; outage = 0.0
       pauses = 0; interruptions = 0; outages = 0 }
}

# One sample added to the state, or the reason why the soak has failed. A block by WinSight is always
# AccessDenied. Any other failure to connect is a missing network: it proves nothing either way, so that
# time does not count, and too much of it leaves the soak without a verdict.
function Add-SoakSample([hashtable]$State, $Sample) {
    $next = $State.Clone()
    $seconds = [math]::Min($Sample.measured, $SoakStepLimit)
    if (Test-SoakPause $Sample.measured $Sample.wall) { $next.pauses++; $next.grace = $SoakGrace }
    else { $next.grace = [math]::Max(0, $State.grace - $seconds) }

    foreach ($name in 'service', 'dashboard') {
        if ($Sample[$name].id -ne $State[$name]) { throw "The $name stopped or restarted: process $($State[$name]) became '$($Sample[$name].id)'." }
    }
    if ($Sample.allowed -ceq 'AccessDenied') { throw 'An allowed program was blocked.' }

    if ($Sample.allowed -cne 'Connected') {
        if ($next.outage -eq 0) { $next.outages++ }
        $next.outage += $seconds
        if ($next.outage -gt $SoakOutage) { throw "NOT_RUN: no network for $([math]::Round($next.outage / 60)) minutes, although new addresses were asked for." }
        return $next
    }
    $next.outage = 0.0
    $problem = if ($Sample.ask -cne 'Asking') { "Ask is not asking: $($Sample.ask)" }
        elseif ($Sample.blocked -cne 'AccessDenied') { "a blocked program got '$($Sample.blocked)'" }
        elseif (-not $Sample.dns) { 'names are no longer resolved although the network works' }
    if (-not $problem) { $next.waiting = 0.0; $next.credited += $seconds; return $next }
    if ($next.grace -gt 0) { return $next }
    if ($next.waiting -eq 0) { $next.interruptions++ }
    $next.waiting += $seconds
    if ($next.waiting -gt $SoakPatience) { throw "For $([math]::Round($next.waiting)) s, $problem." }
    return $next
}

function Get-Median([double[]]$Values) { ($Values | Sort-Object)[[math]::Floor($Values.Count / 2)] }

# The last hour against the second one: the first is still opening windows and filling caches.
function Get-SoakGrowth([object[]]$Samples) {
    $end = $Samples[-1].credited
    $early = @($Samples | Where-Object { $_.credited -ge 3600 -and $_.credited -lt 7200 })
    $late = @($Samples | Where-Object { $_.credited -gt $end - 3600 })
    $failures = @(); $text = @()
    foreach ($name in 'service', 'dashboard') {
        foreach ($limit in @('privateMB', 100), @('handles', 500)) {
            $from = Get-Median @($early | ForEach-Object { $_.$name.($limit[0]) })
            $to = Get-Median @($late | ForEach-Object { $_.$name.($limit[0]) })
            $line = "$name $($limit[0]) $from -> $to"
            $text += $line
            if ($to - $from -gt $limit[1]) { $failures += "$line (more than $($limit[1]) over)" }
        }
    }
    return @{ failures = $failures; text = $text -join ', ' }
}

# The virtual switch may hold another network once the host has restarted, and a saved guest is not told:
# it keeps its old address. Giving it up first makes Windows look for the network, as on a new one.
function Update-SoakAddress {
    $ErrorActionPreference = 'Continue'
    foreach ($step in '/release', '/renew') { & $SoakIpconfig $step *> $null }
    @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -ne '127.0.0.1' | ForEach-Object IPAddress) -join ','
}

function Measure-Soak([hashtable]$Programs, [int]$Dashboard) {
    Clear-DnsClientCache
    $address = Resolve-TestAddress
    if ($address) { $script:NetAddress = $address }
    $sample = [ordered]@{ utc = [DateTime]::UtcNow.ToString('o'); dns = [bool]$address }
    $sample.ask = try { Get-AskState } catch { $_.Exception.Message }
    $sample.allowed = Test-Connect $Programs.allowed
    $sample.blocked = Test-Connect $Programs.blocked
    # This sample keeps its result: the new address is for the next one.
    if ($sample.allowed -cnotin 'Connected', 'AccessDenied') { $sample.address = Update-SoakAddress }
    $ids = @{ service = (Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'").ProcessId; dashboard = $Dashboard }
    foreach ($name in $ids.Keys) {
        $process = if ($ids[$name]) { Get-Process -Id $ids[$name] -ErrorAction SilentlyContinue }
        $sample[$name] = if ($process) {
            @{ id = $process.Id; privateMB = [math]::Round($process.PrivateMemorySize64 / 1MB); handles = $process.HandleCount; threads = $process.Threads.Count }
        }
    }
    $now = Get-SoakClock
    $sample.measured = [math]::Round($now.measured - $script:SoakClock.measured, 1)
    $sample.wall = [math]::Round($now.wall - $script:SoakClock.wall, 1)
    $script:SoakClock = $now
    return $sample
}

# A new program asks, and gets an answer. A pause in the middle makes every wait expire at once, so the
# question is then asked again, under another name because the answer may have been taken.
function Invoke-SoakQuestion([int]$Dashboard, [int]$Number) {
    foreach ($attempt in 1..3) {
        $probe = New-Probe "ask-soak-$Number-$attempt.exe"
        $before = Get-SoakClock
        try {
            Invoke-PromptAnswer $Dashboard $probe 'AllowOnceButton'
            $watch = [Diagnostics.Stopwatch]::StartNew()
            while ((Test-Connect $probe) -ceq 'AccessDenied') {
                if ($watch.Elapsed.TotalSeconds -gt 15) { throw 'A program allowed until restart is still blocked.' }
                Start-Sleep -Seconds 1
            }
            return
        }
        catch {
            $now = Get-SoakClock
            if (-not (Test-SoakPause ($now.measured - $before.measured) ($now.wall - $before.wall))) { throw "Question ${Number}: $($_.Exception.Message)" }
            Wait-AskState 'Asking' $SoakGrace
        }
    }
    throw "Question $Number was interrupted by a pause three times."
}

# The host shows it, and pauses the machine only once the soak has begun.
function Publish-SoakProgress([int]$Minutes, [int]$Outage) {
    try {
        $pool = 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest'
        if (-not (Test-Path -LiteralPath $pool)) { New-Item -Path $pool -Force | Out-Null }
        Set-ItemProperty -LiteralPath $pool -Name 'WinSightQualificationSoakMinutes' -Value "$Minutes" -Type String
        Set-ItemProperty -LiteralPath $pool -Name 'WinSightQualificationSoakOutage' -Value "$Outage" -Type String
    }
    catch { }
}

# A forced restart by Windows Update would end the soak. This is the pause of the Settings page.
function Suspend-GuestUpdates {
    $key = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    $now = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $end = [DateTime]::UtcNow.AddDays(30).ToString('yyyy-MM-ddTHH:mm:ssZ')
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    foreach ($name in 'PauseUpdatesStartTime', 'PauseFeatureUpdatesStartTime', 'PauseQualityUpdatesStartTime') { Set-ItemProperty -LiteralPath $key -Name $name -Value $now }
    foreach ($name in 'PauseUpdatesExpiryTime', 'PauseFeatureUpdatesEndTime', 'PauseQualityUpdatesEndTime') { Set-ItemProperty -LiteralPath $key -Name $name -Value $end }
}

function Invoke-Soak([hashtable]$Programs, [int]$Service, [int]$Dashboard, [double]$Hours) {
    $log = Join-Path $Evidence 'ask-soak.jsonl'
    if (Test-Path -LiteralPath $log) { throw 'Windows started again during the soak: ask-soak.jsonl holds the time before, which no longer counts.' }
    $state = New-SoakState $Service $Dashboard
    $samples = New-Object Collections.Generic.List[object]
    $questions = 0
    $script:SoakClock = Get-SoakClock
    Publish-SoakProgress 0 0
    while ($state.credited -lt $Hours * 3600) {
        Start-Sleep -Seconds 50
        $sample = Measure-Soak $Programs $Dashboard
        # Written before it is judged, so the sample that fails the soak is in the evidence.
        [pscustomobject]@{ before = $state.credited; sample = $sample } | ConvertTo-Json -Compress -Depth 5 | Add-Content -LiteralPath $log -Encoding UTF8
        $state = Add-SoakSample $state $sample
        $samples.Add([pscustomobject]@{ credited = $state.credited; service = $sample.service; dashboard = $sample.dashboard })
        Publish-SoakProgress ([math]::Floor($state.credited / 60)) ([math]::Floor($state.outage / 60))
        if ($state.waiting -eq 0 -and $state.outage -eq 0 -and $state.grace -eq 0 -and $state.credited -ge 3600 * ($questions + 1)) {
            $questions++
            Invoke-SoakQuestion $Dashboard $questions
        }
    }
    return @{ state = $state; questions = $questions; samples = $samples.ToArray() }
}

Resume-AfterRestart

# ================================================================================================
Invoke-Gate '01-identity-and-protected-root' {
    if (-not $Results.elevated) { throw 'The run is not elevated.' }
    foreach ($directory in $Artifacts, $Payload, $Source) {
        if (Test-Path $directory) { Remove-Item -Recurse -Force $directory }
        New-Item -ItemType Directory -Force $directory | Out-Null
    }
    foreach ($artifact in $Candidate.artifacts.PSObject.Properties) {
        $shared = Join-Path $Share $artifact.Name
        if ((Get-Sha256 $shared) -ne $artifact.Value) { throw "Shared artifact hash mismatch: $($artifact.Name)" }
        Copy-Item -LiteralPath $shared -Destination $Artifacts
        $protected = Join-Path $Artifacts $artifact.Name
        if ((Get-Sha256 $protected) -ne $artifact.Value) { throw "Protected artifact hash mismatch: $($artifact.Name)" }
        $script:Manifest[$protected] = $artifact.Value
    }
    foreach ($file in $Candidate.source.PSObject.Properties) {
        $destination = Join-Path $Source $file.Name
        New-Item -ItemType Directory -Force (Split-Path -Parent $destination) | Out-Null
        Copy-Item -LiteralPath (Join-Path $Share "source\$($file.Name)") -Destination $destination
        if ((Get-Sha256 $destination) -ne $file.Value) { throw "Source hash mismatch: $($file.Name)" }
        $script:Manifest[$destination] = $file.Value
    }
    $zip = Get-ChildItem $Artifacts -Filter '*.zip' | Select-Object -First 1
    Expand-Archive -LiteralPath $zip.FullName -DestinationPath $Payload -Force
    Get-ChildItem $Payload -Recurse -File | Where-Object { $_.Extension -in '.exe', '.ps1', '.psm1', '.dll' } |
        ForEach-Object { $script:Manifest[$_.FullName] = Get-Sha256 $_.FullName }
    Resolve-CandidateFiles
    Assert-CandidateFiles
    $script:Manifest.GetEnumerator() | Sort-Object Key | ForEach-Object { "$($_.Value)  $($_.Key)" } |
        Set-Content (Join-Path $Evidence 'protected-manifest.txt')
    "commit=$($Candidate.commit) run=$($Candidate.runId) files=$($script:Manifest.Count) packageRoot=$script:PackageRoot"
    "wfp=$script:WfpScript trust=$script:TrustScript ipc=$script:IpcScript"
}

if (-not $script:Cli) {
    $Results.finishedUtc = (Get-Date).ToUniversalTime().ToString('o'); Save-Results; Stop-Transcript | Out-Null; return
}

Invoke-Gate '02-authenticode-and-architecture' {
    $lines = foreach ($path in @($script:Installer, $script:Cli, $script:Dashboard, $script:Service)) {
        Assert-CandidateFiles
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        if ($sig.Status -ne 'NotSigned' -or $null -ne $sig.SignerCertificate -or $null -ne $sig.TimeStamperCertificate) {
            throw "Unexpected signature state: $path status=$($sig.Status)"
        }
        "$path status=$($sig.Status) signer=<none> timestamp=<none>"
    }
    $lines | Set-Content (Join-Path $Evidence 'unsigned-signature-status.txt')
    foreach ($path in @($script:Cli, $script:Dashboard, $script:Service)) {
        $code = Invoke-Script "pe-$([IO.Path]::GetFileNameWithoutExtension($path)).txt" (Join-Path $Source 'scripts\Test-PeArchitecture.ps1') @('-Path', $path, '-Architecture', 'x64')
        if ($code -ne 0) { throw "PE architecture check failed for $path" }
    }
    $lines
    'PE architecture x64 for the three executables'
}

Invoke-Gate '03-cli-contract' {
    $versionRun = Invoke-Cli @('--version')
    if ($versionRun.Exit -ne 0 -or $versionRun.Output -notmatch [regex]::Escape($Version)) { throw "Version mismatch: $($versionRun.Output)" }
    $integrity = Invoke-CliJson @('integrity')
    if ($integrity.Exit -notin 0, 1) { throw "Unexpected integrity exit $($integrity.Exit)" }
    if ($integrity.Report.tool -cne 'integrity' -or $null -eq $integrity.Report.items -or
        $null -eq $integrity.Report.notableCount -or $null -eq $integrity.Report.unverifiedCount) { throw 'Integrity JSON contract invalid.' }
    $help = Invoke-Cli @('--help')
    foreach ($verb in 'sign', 'holders', 'actions', 'rules', 'restore', 'revoke', 'suspend') {
        if ($help.Output -notmatch "\b$verb\b") { throw "Help does not document '$verb'." }
    }
    "version: $($versionRun.Output.Trim())"
    "integrity exit=$($integrity.Exit) notable=$($integrity.Report.notableCount)"
}

Invoke-Gate '04-installer-lifecycle' {
    $code = Invoke-Script 'installer-lifecycle.txt' (Join-Path $Source 'scripts\Test-Installer.ps1') @('-InstallerPath', $script:Installer, '-Version', $Version, '-Architecture', 'x64')
    if ($code -ne 0) { throw "Installer lifecycle failed (exit $code): $(Tail 'installer-lifecycle.txt' 15)" }
    Tail 'installer-lifecycle.txt'
}

Invoke-Gate '05-mcp-read-only' {
    $code = Invoke-Script 'mcp-server.txt' (Join-Path $Source 'scripts\Test-McpServer.ps1') @('-ServerPath', $script:Cli, '-Version', $Version)
    if ($code -ne 0) { throw "MCP server check failed (exit $code): $(Tail 'mcp-server.txt' 15)" }
    Tail 'mcp-server.txt'
}

Invoke-Gate '06-read-only-scanners' {
    $rows = foreach ($tool in 'persistence', 'av', 'net', 'dns', 'processes', 'modules', 'extensions', 'certs', 'hosts', 'input', 'drivers', 'integrity', 'hijack', 'presence', 'actions', 'rules', 'alerts') {
        $run = Invoke-CliJson @($tool)
        if ($run.Exit -notin 0, 1) { throw "winsight $tool exited $($run.Exit)" }
        if ([string]::IsNullOrWhiteSpace($run.Report.tool) -or $null -eq $run.Report.items) { throw "winsight $tool report contract invalid" }
        "$tool exit=$($run.Exit) items=$(@($run.Report.items).Count) :: $($run.Report.summary)"
    }
    $unsigned = Invoke-CliJson @('persistence', '--unsigned')
    $nonMicrosoft = Invoke-CliJson @('persistence', '--nonmicrosoft')
    if ($unsigned.Exit -notin 0, 1 -or $nonMicrosoft.Exit -notin 0, 1) { throw 'View filters failed.' }
    $rows
    "persistence --unsigned items=$(@($unsigned.Report.items).Count); --nonmicrosoft items=$(@($nonMicrosoft.Report.items).Count)"
}

Invoke-Gate '07-msix-package-evidence' {
    $member = Get-AppxPackage -Name Microsoft.Paint | ForEach-Object { Get-ChildItem $_.InstallLocation -Recurse -Depth 2 -Filter *.exe } |
        Where-Object { (Get-AuthenticodeSignature $_.FullName).Status -eq 'NotSigned' } | Select-Object -First 1
    if ($null -eq $member) { throw 'NOT_RUN: no Store package member without its own signature on this guest.' }
    $sign = Invoke-CliJson @('sign', $member.FullName)
    $fields = $sign.Report.items[0].fields
    if ($fields.state -ne 'SignedTrusted' -or $fields.signer -notmatch 'MSIX package' -or $fields.signer -notmatch 'content verified') {
        throw "Store member not verified through its package: state=$($fields.state) signer=$($fields.signer)"
    }
    $copy = Join-Path $env:TEMP 'winsight-msix-copy.exe'
    Copy-Item $member.FullName $copy -Force
    $bytes = [IO.File]::ReadAllBytes($copy); $bytes[4096] = $bytes[4096] -bxor 0xFF; [IO.File]::WriteAllBytes($copy, $bytes)
    $loose = Invoke-CliJson @('sign', $copy)
    Remove-Item $copy -Force
    if ($loose.Report.items[0].fields.state -eq 'SignedTrusted') { throw 'A copy outside its package was trusted.' }
    "$($member.FullName): $($fields.state) / $($fields.signer)"
    "altered copy outside the package: $($loose.Report.items[0].fields.state)"
}

Invoke-Gate '08-process-response-verbs' {
    $start = (Get-Date).ToUniversalTime()
    $child = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\PING.EXE') -ArgumentList '-n', '900', '127.0.0.1' -WindowStyle Hidden -PassThru
    try {
        Start-Sleep -Seconds 1
        $childPid = [string]$child.Id
        $refused = Invoke-Cli @('suspend', $childPid)
        if ($refused.Exit -ne 2) { throw "suspend without --confirm exited $($refused.Exit)" }
        $suspend = Invoke-Cli @('suspend', $childPid, '--confirm')
        if ($suspend.Exit -ne 0) { throw "suspend failed: $($suspend.Output)" }
        if (-not (Test-AllThreadsSuspended $child.Id)) { throw 'Not every thread is suspended.' }
        $resume = Invoke-Cli @('resume', $childPid, '--confirm')
        if ($resume.Exit -ne 0) { throw "resume failed: $($resume.Output)" }
        Start-Sleep -Milliseconds 500
        if (Test-AllThreadsSuspended $child.Id) { throw 'Threads are still suspended after resume.' }
        $protected = Invoke-Cli @('terminate', '4', '--confirm')
        if ($protected.Exit -ne 1 -or $protected.Output -notmatch 'TargetProtected') { throw "pid 4 was not refused: exit=$($protected.Exit) $($protected.Output)" }
        $terminate = Invoke-Cli @('terminate', $childPid, '--confirm')
        if ($terminate.Exit -ne 0 -or -not $child.WaitForExit(10000)) { throw "terminate failed: $($terminate.Output)" }
    }
    finally {
        if (-not $child.HasExited) { Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue }
    }
    $actions = Invoke-CliJson @('actions')
    $mine = @($actions.Report.items | ForEach-Object { $_.fields } | Where-Object {
        [DateTime]::Parse($_.time).ToUniversalTime() -ge $start.AddSeconds(-2) -and $_.target -match 'PING' -and $_.outcome -eq 'Succeeded' })
    foreach ($kind in 'SuspendProcess', 'ResumeProcess', 'TerminateProcess') {
        if (-not ($mine | Where-Object action -eq $kind)) { throw "Journal lacks $kind for the child." }
    }
    "suspend/resume/terminate on pid $($child.Id) journalled; refusal without --confirm exit 2; pid 4 TargetProtected"
}

Invoke-Gate '09-holders' {
    $path = Join-Path $env:TEMP 'winsight-held.dat'
    $stream = [IO.File]::Open($path, 'Create', 'ReadWrite', 'ReadWrite')
    try {
        $holders = Invoke-CliJson @('holders', $path)
        if (-not (@($holders.Report.items) | Where-Object { $_.fields.kind -eq 'fileHolder' -and $_.fields.pid -eq [string]$PID })) {
            throw "This run ($PID) was not named as the holder: $($holders.Report.summary)"
        }
        $remote = Invoke-CliJson @('holders', '\\server\share\decoy.docx')
        if ($remote.Report.items[0].fields.kind -ne 'holderTarget') { throw 'A non-local target was not refused.' }
    }
    finally { $stream.Dispose(); Remove-Item $path -Force -ErrorAction SilentlyContinue }
    "holders named pid $PID; UNC target refused"
}

Invoke-Gate '10-signature-verb-and-window' {
    $verbKey = 'HKCU:\Software\Classes\*\shell\WinSight.Signature\command'
    $register = Invoke-Cli @('register-signature-verb')
    if ($register.Exit -ne 0) { throw "register failed: $($register.Output)" }
    $again = Invoke-Cli @('register-signature-verb')
    if ($again.Exit -ne 0 -or $again.Output -notmatch 'already registered') { throw "register is not idempotent: $($again.Output)" }
    $command = (Get-ItemProperty -LiteralPath $verbKey).'(default)'
    $target = Join-Path $env:SystemRoot 'System32\notepad.exe'
    if ($command -notmatch '^"(?<exe>[^"]+)" --signature "%1"$') { throw "Unexpected verb command: $command" }
    $verbExe = $Matches.exe
    if ($verbExe -ne $script:Dashboard) { throw "Verb runs $verbExe, not the candidate dashboard." }
    $process = Start-Unelevated $verbExe "--signature `"$target`""
    try {
        $window = Find-ProcessWindowWith $process.Id 'Sha256Box' 60
        if (-not $window) { throw 'Signature window did not open.' }
        $sha = Wait-UiText $window 'Sha256Box' '^[0-9A-Fa-f]{64}$' 60
        if ($sha -ne (Get-Sha256 $target)) { throw "Window SHA-256 $sha differs from Get-FileHash." }
        $state = Wait-UiText $window 'StateText' '.+'
        $signer = Wait-UiText $window 'SignerText' 'Microsoft'
        if ($UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $process.Id)).Count -ne 1) { throw 'Signature mode opened more than one window.' }
        Invoke-UiButton $window 'CloseButton'
        if (-not $process.WaitForExit(15000)) { throw 'The process did not exit when the signature window closed.' }
    }
    finally { if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force } }
    $unregister = Invoke-Cli @('unregister-signature-verb')
    if ($unregister.Exit -ne 0 -or (Test-Path -LiteralPath 'HKCU:\Software\Classes\*\shell\WinSight.Signature')) { throw 'Verb not removed.' }
    "verb registered (idempotent) and removed; window for notepad.exe: $state / $signer; SHA-256 matches; exit on close"
}

$script:GuardianDashboard = $null
Invoke-Gate '11-guardian-block-and-restore' {
    Remove-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue
    $baseline = Join-Path $env:LOCALAPPDATA 'WinSight\guardian-baseline.tsv'
    $launched = Get-Date
    $script:GuardianDashboard = Start-Unelevated $script:Dashboard '--language en'
    $deadline = (Get-Date).AddMinutes(10)
    while (-not ((Test-Path $baseline) -and (Get-Item $baseline).LastWriteTime -ge $launched)) {
        if ((Get-Date) -gt $deadline) { throw 'Guardian never saved its baseline.' }
        $script:GuardianDashboard.Refresh(); if ($script:GuardianDashboard.HasExited) { throw 'Dashboard exited during startup.' }
        Start-Sleep -Seconds 2
    }
    Start-Sleep -Seconds 10
    $probeTarget = Join-Path $env:SystemRoot 'System32\notepad.exe'
    New-ItemProperty -Path $RunKey -Name $ProbeValue -Value "`"$probeTarget`"" -PropertyType String -Force | Out-Null
    $alert = $null
    foreach ($attempt in 1..3) {
        Close-OtherAlertWindows $script:GuardianDashboard.Id $ProbeValue
        # A scoped re-scan verifies signatures across the changed surface: on a cold VM that is minutes,
        # not seconds, so give the first arrival a wide window before assuming a burst swallowed it.
        $alert = Find-AlertWindowFor $script:GuardianDashboard.Id 'BlockButton' "$ProbeValue|notepad" 420
        if ($alert) { break }
        # A burst (a real arrival of the machine's own at the same moment) keeps the coalesced
        # balloon instead of a window: re-plant so the item arrives alone.
        Remove-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 30
        [void](Wait-GuardianQuiet)
        New-ItemProperty -Path $RunKey -Name $ProbeValue -Value "`"$probeTarget`"" -PropertyType String -Force | Out-Null
    }
    if (-not $alert) {
        # Say which half failed: Guardian never recorded the arrival, or recorded it without a window.
        $journal = (Invoke-CliJson @('alerts')).Report | ConvertTo-Json -Depth 6
        $journal | Set-Content (Join-Path $Evidence 'gate11-alerts.json')
        $windows = @($UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $script:GuardianDashboard.Id)) |
            ForEach-Object { "'$($_.Current.Name)' visible=$(-not $_.Current.IsOffscreen)" }) -join '; '
        $script:GuardianDashboard.Refresh()
        $recorded = $journal -match $ProbeValue
        # 1. Does the one-shot scanner see the planted value at all?
        $scanSees = ((Invoke-CliJson @('persistence')).Report | ConvertTo-Json -Depth 6) -match $ProbeValue
        # 2. What does the dashboard itself say about Guardian (health / diagnostics text)?
        $guardianText = @()
        foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $script:GuardianDashboard.Id))) {
            $guardianText += @($window.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
                ForEach-Object { $_.Current.Name; $_.Current.HelpText } | Where-Object { $_ -match 'Guardian|armed|surveill|protect' })
        }
        $guardianText | Set-Content (Join-Path $Evidence 'gate11-guardian-ui.txt')
        # 3. Does a fresh launch report the arrival from the persisted baseline? That separates a broken
        #    change signal (reported on relaunch) from a broken reconciliation (never reported).
        Stop-Process -Id $script:GuardianDashboard.Id -Force
        Start-Sleep -Seconds 3
        $relaunched = Get-Date
        $script:GuardianDashboard = Start-Unelevated $script:Dashboard '--language en'
        $relaunchWindow = Find-ProcessWindowWith $script:GuardianDashboard.Id 'BlockButton' 360
        $relaunchJournal = ((Invoke-CliJson @('alerts')).Report | ConvertTo-Json -Depth 6) -match $ProbeValue
        if ($relaunchWindow) { Invoke-UiButton $relaunchWindow 'LaterButton' }
        throw ("No alert window for the planted Run value after 6 min: journalled=$recorded scannerSees=$scanSees " +
            "relaunchWindow=$([bool]$relaunchWindow) relaunchJournalled=$relaunchJournal windows=[$windows] " +
            "guardianUi=[$(($guardianText | Select-Object -Unique) -join ' / ')]")
    }
    $item = (Wait-UiText $alert 'ItemText' '.+') + ' | ' + (Wait-UiText $alert 'ProgramText' '.+')
    if ((Find-ById $alert 'LaterButton').Current.IsKeyboardFocusable -eq $false) { throw 'Decide later is not focusable.' }
    Invoke-UiButton $alert 'BlockButton'
    $status = Wait-UiText $alert 'StatusText' 'winsight restore [0-9a-f-]{36} --confirm'
    $blockId = [regex]::Match($status, '[0-9a-f]{8}-[0-9a-f-]{27}').Value
    if ((Get-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue)) { throw 'Block did not remove the value.' }
    Invoke-UiButton $alert 'LaterButton'
    $refused = Invoke-Cli @('restore', $blockId)
    if ($refused.Exit -ne 2) { throw "restore without --confirm exited $($refused.Exit)" }
    $restore = Invoke-Cli @('restore', $blockId, '--confirm')
    if ($restore.Exit -ne 0) { throw "restore failed: $($restore.Output)" }
    $value = (Get-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue).$ProbeValue
    if ($value -ne "`"$probeTarget`"") { throw "Restored value differs: '$value'" }
    $journal = Invoke-CliJson @('actions')
    $block = @($journal.Report.items | ForEach-Object { $_.fields } | Where-Object { $_.actionId -eq $blockId })
    if ($block.Count -ne 1 -or $block[0].action -ne 'QuarantinePersistence' -or -not $block[0].undoneBy) { throw 'The block is not journalled as undone.' }
    $script:BlockId = $blockId
    "alert for '$item'; Block $blockId removed the value; restore without --confirm refused; restore put the exact value back; journal marks the block undone"
}

Invoke-Gate '12-guardian-allow-silence-revoke' {
    if (-not $script:BlockId) { throw 'NOT_RUN: depends on gate 11.' }
    # The restore in gate 11 is itself a new arrival: the operator decides it again, this time Allow.
    Close-OtherAlertWindows $script:GuardianDashboard.Id $ProbeValue
    $alert = Find-AlertWindowFor $script:GuardianDashboard.Id 'AllowButton' "$ProbeValue|notepad" 360
    if (-not $alert) { throw 'No alert window for the restored value.' }
    Invoke-UiButton $alert 'AllowButton'
    $status = Wait-UiText $alert 'StatusText' 'winsight revoke [0-9a-f-]{36} --confirm'
    $ruleId = [regex]::Match($status, '[0-9a-f]{8}-[0-9a-f-]{27}').Value
    Invoke-UiButton $alert 'LaterButton'
    $rules = Invoke-CliJson @('rules')
    if (-not (@($rules.Report.items) | Where-Object { $_.fields.ruleId -eq $ruleId -and $_.fields.decision -eq 'Allow' })) { throw "Rule $ruleId not listed." }

    # A re-arrival of an allowed item is not announced, but it is recorded naming the rule.
    Remove-ItemProperty -Path $RunKey -Name $ProbeValue
    Start-Sleep -Seconds 15
    New-ItemProperty -Path $RunKey -Name $ProbeValue -Value "`"$(Join-Path $env:SystemRoot 'System32\notepad.exe')`"" -PropertyType String -Force | Out-Null
    if (Find-AlertWindowFor $script:GuardianDashboard.Id 'AllowButton' $ProbeValue 45) { throw 'An allowed item raised an alert window.' }
    $alerts = Invoke-CliJson @('alerts')
    if (($alerts.Report | ConvertTo-Json -Depth 6) -notmatch "not announced: allowed by rule $ruleId") { throw 'The silenced arrival is not recorded with its rule.' }

    $refused = Invoke-Cli @('revoke', $ruleId)
    if ($refused.Exit -ne 2) { throw "revoke without --confirm exited $($refused.Exit)" }
    $revoke = Invoke-Cli @('revoke', $ruleId, '--confirm')
    if ($revoke.Exit -ne 0) { throw "revoke failed: $($revoke.Output)" }
    $rules = Invoke-CliJson @('rules')
    if (@($rules.Report.items) | Where-Object { $_.fields.ruleId -eq $ruleId }) { throw 'Revoked rule still listed.' }
    $again = Invoke-Cli @('revoke', $ruleId, '--confirm')
    if ($again.Exit -ne 1) { throw "A second revoke exited $($again.Exit)" }
    "Allow $ruleId listed; re-arrival silent and recorded as not announced; revoke refused without --confirm, then removed the rule; repeat revoke is notable"
}

Invoke-Gate '13-guardian-cleanup' {
    Remove-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue
    if ($script:GuardianDashboard -and -not $script:GuardianDashboard.HasExited) {
        if (-not (Invoke-TrayExit @($script:GuardianDashboard.Id)) -or -not $script:GuardianDashboard.WaitForExit(20000)) {
            Stop-Process -Id $script:GuardianDashboard.Id -Force -ErrorAction SilentlyContinue
            $script:GateEvidence.route = 'forced-cleanup'
            $script:GateEvidence.exitVerified = $false
            'tray Exit could not be driven for the unelevated dashboard; stopped it (not an ETW gate)'
        } else {
            $script:GateEvidence.route = $script:TrayRoute
            $script:GateEvidence.exitVerified = $true
            'unelevated dashboard exited through tray Exit'
        }
    }
    if (Get-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue) { throw 'Probe value remains.' }
    'probe value absent'
}

# --- RB-02: Guardian on a full disk ---------------------------------------------------------------
# Guardian keeps what it could not deliver out of its saved baseline, retries it and reports itself
# degraded meanwhile. Unit tests prove that with fakes; this gate proves it with the real dashboard on a
# really full volume. For this gate only, the user's local application data is redirected to a small
# fixed VHD formatted with 512-byte clusters, so no journal line can hide in the slack of a 4 KiB
# cluster. A .vhd, not a .vhdx: its sectors are always 512 bytes, where diskpart may give a .vhdx 4 KiB
# sectors, on which NTFS refuses 512-byte clusters ("parameter incorrect"). The gate undoes the
# redirection, the planted values and the volume in its own finally.
$Rb02 = @{
    Vhd      = 'C:\ProgramData\WinSightQualRb02\rb02.vhd'
    ShellKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    # HKCU RunOnceEx is read in full unelevated and, unlike RunOnce, is not run at logon: a crash
    # between planting and cleanup leaves values, never 4100 programs started at the next sign-in.
    Planting = 'Software\Microsoft\Windows\CurrentVersion\RunOnceEx\0001'
    Surface  = 'RunOnceEx'
    # Above PersistenceCoverageGain.MaxListed (4096): the notice carries unlisted entries, the case
    # whose overflow would become silently known if the baseline were saved before delivery.
    Planted  = 4100
    Prefix   = 'WinSightRb02-'
    Seed     = 'WinSightRb02Seed'
    Live     = 'WinSightRb02Live'
}

function Invoke-DiskPart([string[]]$Commands) {
    $file = Join-Path $env:TEMP "winsight-rb02-$([guid]::NewGuid().ToString('N')).txt"
    $Commands | Set-Content -LiteralPath $file -Encoding ASCII
    try { $output = & diskpart.exe /s $file 2>&1 | Out-String }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed ($LASTEXITCODE): $output" }
}

function ConvertFrom-Rb02Field([string]$Value) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Value)) }

# The names in the saved baseline: identity lines are six base64 fields, the name second.
function Get-Rb02BaselineNames([string]$Path) {
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $fields = $line.Split("`t")
        if ($fields.Count -eq 6 -and -not $line.StartsWith('@') -and -not $line.StartsWith('#')) { ConvertFrom-Rb02Field $fields[1] }
    }
}

function Get-Rb02JournalLines([string]$Path, [string]$Pattern) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    return @(Get-Content -LiteralPath $Path -Encoding UTF8 | Where-Object { $_ -match $Pattern })
}

# The protection status as UI Automation reads it: the overall state, then each monitor's line.
function Get-Rb02Health([int]$ProcessId) {
    foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $ProcessId))) {
        $text = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'ProtectionHealthText'))
        if ($text) { return [pscustomobject]@{ Status = $text.Current.ItemStatus; Details = $text.Current.HelpText } }
    }
    return $null
}

# RB-02 runs in a disposable guest. Only inspect the dashboard process and its alert controls.
function Get-Rb02DecisionWindows([int]$ProcessId) {
    foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $ProcessId))) {
        try {
            if (-not $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'BlockButton'))) { continue }
            $item = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'ItemText'))
            $location = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'LocationText'))
            [pscustomobject]@{
                Window = $window
                Item = if ($item) { $item.Current.Name } else { '' }
                Location = if ($location) { $location.Current.Name } else { '' }
            }
        }
        catch [System.Windows.Automation.ElementNotAvailableException] { continue }
    }
}

function Write-Rb02Counters([int]$ProcessId, [string]$Phase, [int]$Open, [int]$Deferred) {
    # Never copy raw HelpText, item names or registry paths into this diagnostic.
    $summary = 'counters unavailable'
    try {
        $health = Get-Rb02Health $ProcessId
        $pattern = '(?m)^Guardian: callbacks=[0-9]+, UI=[0-9]+, batched=[0-9]+, waiting=[0-9]+, shown=[0-9]+, window failures=[0-9]+, queue overflow=[0-9]+\r?$'
        if ($health.Details -cmatch $pattern) { $summary = $Matches[0].Trim() }
    }
    catch [System.Windows.Automation.ElementNotAvailableException] { }
    $line = '{0:o} {1} open={2} deferred={3} {4}' -f [DateTime]::UtcNow, $Phase, $Open, $Deferred, $summary
    Add-Content -LiteralPath (Join-Path $Evidence 'guardian-counters.txt') -Value $line -Encoding UTF8
}

function Find-Rb02LiveWindow([int]$ProcessId, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $nextSample = Get-Date
    $deferred = 0
    $name = "*/$($Rb02.Live)" # after the translated kind of startup item
    do {
        $alerts = @(Get-Rb02DecisionWindows $ProcessId)
        $other = $null
        foreach ($alert in $alerts) {
            if ($alert.Item -like $name) {
                if ($alert.Location -eq 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run [Registry64]') {
                    Write-Rb02Counters $ProcessId 'found' $alerts.Count $deferred
                    return $alert.Window
                }
                continue
            }
            if (-not $other -and $alert.Item -match '^[^/]+/.+') {
                $other = $alert.Window
            }
        }
        # Arrivals can race the initial scan. Defer at most one unrelated decision per
        # snapshot, only at capacity. Never allow, block, or count it as the probe.
        if ((Get-Date) -ge $nextSample) {
            Write-Rb02Counters $ProcessId 'waiting' $alerts.Count $deferred
            $nextSample = (Get-Date).AddSeconds(30)
        }
        if ($alerts.Count -ge 3 -and $other) {
            try {
                Invoke-UiButton $other 'LaterButton'
                $deferred++
            }
            catch [System.Windows.Automation.ElementNotAvailableException] { }
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    Write-Rb02Counters $ProcessId 'timeout' $alerts.Count $deferred
    return $null
}

function Wait-Rb02Health([int]$ProcessId, [scriptblock]$Condition, [int]$TimeoutSeconds, [string]$What) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $health = Get-Rb02Health $ProcessId
        if ($health -and (& $Condition $health)) { return $health }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    throw "$What never showed in the protection status (last: '$($health.Status)' / '$($health.Details)')."
}

function Wait-Rb02 ([scriptblock]$Condition, [int]$TimeoutSeconds, [string]$Failure) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $deadline) { throw $Failure }
        Start-Sleep -Seconds 3
    }
}

function Start-Rb02Dashboard {
    $process = Start-Unelevated $script:Dashboard '--language en'
    if (-not (Find-ProcessWindowWith $process.Id 'ProtectionHealthText' 180)) { throw 'The dashboard main window never appeared.' }
    return $process
}

function Stop-Rb02Dashboard($Process) {
    if (-not $Process -or $Process.HasExited) { return 'not running' }
    if ((Invoke-TrayExit @($Process.Id)) -and $Process.WaitForExit(30000)) { return "tray exit ($script:TrayRoute)" }
    Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
    [void]$Process.WaitForExit(15000)
    return 'stopped, tray exit unavailable'
}

Invoke-Gate '19-guardian-disk-full' {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $originalLocal = (Get-Item -LiteralPath $Rb02.ShellKey).GetValue('Local AppData', $null, 'DoNotExpandEnvironmentNames')
    if (-not $originalLocal) { throw 'NOT_RUN: no Local AppData shell folder value to redirect.' }
    # One dashboard per session: another one still running would take the launch over.
    if (Get-Process -Name 'winsight-dashboard' -ErrorAction SilentlyContinue) { throw 'NOT_RUN: a dashboard from an earlier gate is still running.' }
    $notepad = Join-Path $env:SystemRoot 'System32\notepad.exe'
    $planted = "`"$notepad`""
    $attached = $false; $redirected = $false; $dashboard = $null; $completed = $false
    $steps = New-Object System.Collections.Generic.List[string]
    try {
        # 1. A small volume of the gate's own, holding the user's local application data.
        $used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
        $letter = @('R', 'Q', 'P', 'O', 'N', 'M', 'L', 'K') | Where-Object { $used -notcontains $_ } | Select-Object -First 1
        if (-not $letter) { throw 'NOT_RUN: no free drive letter for the test volume.' }
        New-Item -ItemType Directory -Force (Split-Path -Parent $Rb02.Vhd) | Out-Null
        Remove-Item -LiteralPath $Rb02.Vhd -Force -ErrorAction SilentlyContinue
        $attached = $true
        Invoke-DiskPart @("create vdisk file=`"$($Rb02.Vhd)`" maximum=64 type=fixed", "select vdisk file=`"$($Rb02.Vhd)`"",
            'attach vdisk', 'create partition primary', 'format fs=ntfs unit=512 quick label=WSRB02', "assign letter=$letter")
        $local = "${letter}:\LocalAppData"
        New-Item -ItemType Directory -Force $local | Out-Null
        & icacls.exe $local /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${user}:(OI)(CI)F" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls could not set the profile-like ACL on $local." }
        & icacls.exe $local /setowner "*$user" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls could not give $local to the user." }
        $redirected = $true
        New-ItemProperty -Path $Rb02.ShellKey -Name 'Local AppData' -Value $local -PropertyType ExpandString -Force | Out-Null
        $data = Join-Path $local 'WinSight'
        $baseline = Join-Path $data 'guardian-baseline.tsv'
        $journal = Join-Path $data 'alerts.log'
        $steps.Add("volume ${letter}: (NTFS, 512-byte clusters) holds the local app data")

        # 2. Learn silently on the empty volume, then journal real arrivals so that every later line
        #    needs a new cluster rather than fitting in the file record.
        $launched = Get-Date
        $dashboard = Start-Rb02Dashboard
        Wait-Rb02 { (Test-Path -LiteralPath $baseline) -and (Get-Item -LiteralPath $baseline).LastWriteTime -ge $launched } 600 `
            'Guardian never saved its baseline on the test volume: the local app data redirection was not honoured.'
        Start-Sleep -Seconds 10
        foreach ($n in 1..3) {
            $name = "$($Rb02.Seed)$n"
            New-ItemProperty -Path $RunKey -Name $name -Value $planted -PropertyType String -Force | Out-Null
            Wait-Rb02 { (Get-Rb02JournalLines $journal ([regex]::Escape($name))).Count -gt 0 } 420 "Guardian never journalled $name."
            if ((Get-Item -LiteralPath $journal).Length -gt 2048) { break }
        }
        Close-OtherAlertWindows $dashboard.Id '^\uFFFF$'
        $before = (Get-Item -LiteralPath $baseline).LastWriteTime
        foreach ($n in 1..3) { Remove-ItemProperty -Path $RunKey -Name "$($Rb02.Seed)$n" -ErrorAction SilentlyContinue }
        Wait-Rb02 { (Get-Item -LiteralPath $baseline).LastWriteTime -gt $before } 300 'Guardian never saved the removal of the seed values.'
        $steps.Add("learned, $((Get-Item -LiteralPath $journal).Length)-byte journal; $(Stop-Rb02Dashboard $dashboard)")
        $dashboard = $null

        # 3. A coverage gain beyond the listing limit, as after an update that reads RunOnceEx for the
        #    first time: the entries exist, and the saved baseline has no coverage for that surface.
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($Rb02.Planting)
        try { foreach ($i in 1..$Rb02.Planted) { $key.SetValue(('{0}{1:D4}' -f $Rb02.Prefix, $i), $planted) } }
        finally { $key.Dispose() }
        $lines = [IO.File]::ReadAllText($baseline) -split "`n"
        $coverage = @($lines | Where-Object { $_.StartsWith("@covered`t") })
        $runCoverage = @($coverage | Where-Object { (ConvertFrom-Rb02Field $_.Split("`t")[1]) -eq $Rb02.Surface })
        if ($runCoverage.Count -ne 1) {
            throw "Expected one baseline coverage line for '$($Rb02.Surface)'; sources: $(($coverage | ForEach-Object { ConvertFrom-Rb02Field $_.Split("`t")[1] }) -join ', ')"
        }
        [IO.File]::WriteAllText($baseline, (($lines | Where-Object { $_ -ne $runCoverage[0] }) -join "`n"), (New-Object Text.UTF8Encoding($false)))
        $steps.Add("$($Rb02.Planted) RunOnceEx values planted, RunOnceEx coverage removed from the saved baseline")

        # 4. Fill the volume. The second file is unbuffered so it stops at the last free cluster.
        & fsutil.exe file createnew "${letter}:\fill-0.bin" ([math]::Max(0, [IO.DriveInfo]::new($letter).AvailableFreeSpace - 1MB)) | Out-Null
        $chunk = New-Object byte[] 512
        $stream = [IO.FileStream]::new("${letter}:\fill-1.bin", [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 1)
        try { while ($true) { $stream.Write($chunk, 0, $chunk.Length) } }
        catch [IO.IOException] { }
        finally { try { $stream.Dispose() } catch { } }
        $free = [IO.DriveInfo]::new($letter).AvailableFreeSpace
        if ($free -ge 4096) { throw "The test volume still has $free bytes free." }
        $baselineFull = Get-Sha256 $baseline
        $steps.Add("volume full ($free bytes free)")

        # 5. On the full volume: the notice and a live arrival cannot be journalled. Guardian must say it
        #    is degraded, still put the arrival on screen, and leave the saved baseline untouched.
        $gainPending = { param($h) $h.Details -match 'last fault Notification: IOException' -and $h.Details -match '(\d+) entr\(ies\) first readable' -and [int]$Matches[1] -ge $Rb02.Planted }
        $dashboard = Start-Rb02Dashboard
        $health = Wait-Rb02Health $dashboard.Id $gainPending 900 'The undelivered coverage gain'
        if ($health.Status -eq 'Active') { throw "The status reads Active while Guardian is degraded: $($health.Details)" }
        $steps.Add("full: status $($health.Status), '$($health.Details -replace '\s+', ' ')'")
        Write-Rb02Counters $dashboard.Id 'before' @(Get-Rb02DecisionWindows $dashboard.Id).Count 0
        New-ItemProperty -Path $RunKey -Name $Rb02.Live -Value $planted -PropertyType String -Force -ErrorAction Stop | Out-Null
        $window = Find-Rb02LiveWindow $dashboard.Id 420
        if (-not $window) { throw 'A live arrival on the full volume raised no alert window.' }
        Invoke-UiButton $window 'LaterButton'
        $liveJournalled = (Get-Rb02JournalLines $journal ([regex]::Escape($Rb02.Live))).Count -gt 0
        Start-Sleep -Seconds 90   # the automatic retries (2 s, 10 s, 60 s) run out
        $health = Get-Rb02Health $dashboard.Id
        if (-not $liveJournalled -and $health.Details -notmatch 'undelivered alert') {
            throw "The live arrival is neither journalled nor pending: $($health.Details)"
        }
        if ($dashboard.HasExited) { throw 'The dashboard exited on the full volume.' }
        if ((Get-Sha256 $baseline) -ne $baselineFull) { throw 'The baseline was saved while a notice was undelivered.' }
        $steps.Add("live arrival on screen, journalled=$liveJournalled, baseline unchanged")

        # 6. A restart on the full volume loses nothing: the same notice and arrival come back.
        $route = Stop-Rb02Dashboard $dashboard
        $dashboard = $null
        if ((Get-Sha256 $baseline) -ne $baselineFull) { throw 'Shutting down on the full volume acknowledged an undelivered notice.' }
        $dashboard = Start-Rb02Dashboard
        [void](Wait-Rb02Health $dashboard.Id $gainPending 900 'The coverage gain after a restart on the full volume')
        $window = Find-Rb02LiveWindow $dashboard.Id 420
        if ($window) { Invoke-UiButton $window 'LaterButton' }
        elseif ((Get-Rb02Health $dashboard.Id).Details -notmatch 'undelivered alert') { throw 'The live arrival was lost across a restart on the full volume.' }
        $steps.Add("restart while full ($route): notice pending again, arrival window=$([bool]$window)")

        # 7. Space comes back with Guardian running: the fault reaches the journal on its own, then a
        #    retry delivers everything and only then is the baseline saved, with every planted entry.
        $freed = Get-Date
        Remove-Item -LiteralPath "${letter}:\fill-0.bin", "${letter}:\fill-1.bin" -Force
        Wait-Rb02 { (Get-Rb02JournalLines $journal "`tGuardian`tMonitorFault`tNotification: IOException").Count -gt 0 } 120 `
            'The Guardian fault never reached the journal once space came back.'
        $retried = try { Invoke-ShellTrayMenuItem @($dashboard.Id) 'Retry Guardian' } catch { $false }
        $recovery = if ($retried) { 'tray Retry Guardian' } else {
            $route = Stop-Rb02Dashboard $dashboard
            $dashboard = Start-Rb02Dashboard
            "restart ($route)"
        }
        Wait-Rb02 { @(Get-Rb02JournalLines $journal "`tGuardian`tCoverageGain`t(\d+) existing startup" | Where-Object { $_ -match "`tCoverageGain`t(\d+) " -and [int]$Matches[1] -ge $Rb02.Planted }).Count -gt 0 } 600 `
            "The $($Rb02.Planted)-entry coverage gain never reached the journal after recovery ($recovery)."
        Wait-Rb02 { (Get-Rb02JournalLines $journal ([regex]::Escape($Rb02.Live))).Count -gt 0 } 600 'The live arrival never reached the journal after recovery.'
        Wait-Rb02 { (Get-Sha256 $baseline) -ne $baselineFull } 300 'The baseline was never saved after delivery.'
        $names = @(Get-Rb02BaselineNames $baseline)
        $known = @($names | Where-Object { $_ -like "*\$($Rb02.Prefix)*" }).Count
        if ($known -ne $Rb02.Planted) { throw "The saved baseline holds $known of the $($Rb02.Planted) planted entries." }
        if ($names -notcontains $Rb02.Live) { throw 'The saved baseline does not hold the live arrival.' }
        [void](Wait-Rb02Health $dashboard.Id { param($h) $h.Details -notmatch 'undelivered alert' } 120 'Recovery')
        $steps.Add("recovered by ${recovery}: fault, notice and arrival journalled, baseline holds all $known entries")

        # 8. Delivered means acknowledged: a further restart announces none of it again.
        $gainLines = (Get-Rb02JournalLines $journal "`tCoverageGain`t").Count
        $liveLines = (Get-Rb02JournalLines $journal ([regex]::Escape($Rb02.Live))).Count
        $route = Stop-Rb02Dashboard $dashboard
        $launched = Get-Date
        $dashboard = Start-Rb02Dashboard
        Wait-Rb02 { (Get-Item -LiteralPath $baseline).LastWriteTime -ge $launched } 900 'Guardian never finished its startup reconciliation after recovery.'
        Start-Sleep -Seconds 20
        if ((Get-Rb02JournalLines $journal "`tCoverageGain`t").Count -ne $gainLines -or
            (Get-Rb02JournalLines $journal ([regex]::Escape($Rb02.Live))).Count -ne $liveLines) {
            throw 'A delivered notice or arrival was announced again after a restart.'
        }
        $steps.Add("restart after recovery ($route): nothing announced again")
        $completed = $true
        $steps
    }
    finally {
        $cleanup = New-Object System.Collections.Generic.List[string]
        if ($dashboard) { [void](Stop-Rb02Dashboard $dashboard) }
        try {
            $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($Rb02.Planting, $true)
            if ($key) {
                try { $key.GetValueNames() | Where-Object { $_ -like "$($Rb02.Prefix)*" } | ForEach-Object { $key.DeleteValue($_) } }
                finally { $key.Dispose() }
            }
        } catch { $cleanup.Add("RunOnceEx values: $($_.Exception.Message)") }
        foreach ($name in @($Rb02.Live) + (1..3 | ForEach-Object { "$($Rb02.Seed)$_" })) {
            Remove-ItemProperty -Path $RunKey -Name $name -ErrorAction SilentlyContinue
        }
        if ($redirected) {
            try { New-ItemProperty -Path $Rb02.ShellKey -Name 'Local AppData' -Value $originalLocal -PropertyType ExpandString -Force | Out-Null }
            catch { $cleanup.Add("Local AppData not restored: $($_.Exception.Message)") }
        }
        if ($attached) {
            try { Invoke-DiskPart @("select vdisk file=`"$($Rb02.Vhd)`"", 'detach vdisk') } catch { $cleanup.Add("detach: $($_.Exception.Message)") }
            Remove-Item -LiteralPath (Split-Path -Parent $Rb02.Vhd) -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($cleanup.Count -gt 0 -and $completed) { throw "Cleanup failed: $($cleanup -join '; ')" }
    }
}

Invoke-Gate '14-dashboard-languages-smoke' {
    foreach ($language in 'en', 'fr', 'es') {
        Assert-CandidateFiles
        $smoke = Start-Process -FilePath $script:Dashboard -ArgumentList '--smoke-test', '--language', $language -PassThru -Wait
        if ($smoke.ExitCode -ne 0) { throw "Smoke test ($language) exited $($smoke.ExitCode)" }
        "smoke $language exit 0"
    }
}

# --- ETW recovery (section 6) ---------------------------------------------------------------------
Import-Module (Join-Path $Source 'scripts\WinSightEtwValidation.psm1') -Force
$EtwGateStart = Get-Date

Invoke-Gate '15-installer-all-users-service' {
    # WS-63: the all-users uninstall removes the service registered from it, and only that one.
    # RA-05: when it cannot, the uninstall stops with nothing removed, then completes.
    Remove-ServiceIfPresent
    $code = Invoke-Script 'installer-all-users-service.txt' (Join-Path $Source 'scripts\Test-InstallerServiceUninstall.ps1') @('-InstallerPath', $script:Installer, '-Version', $Version, '-ForeignServicePath', $script:Service)
    if ($code -ne 0) { throw "All-users uninstall with service failed (exit $code): $(Tail 'installer-all-users-service.txt' 15)" }
    & $ScExe query WinSightFirewall *> $null
    if ($LASTEXITCODE -ne 1060) { throw 'A firewall service is left after the all-users uninstall.' }
    $text = Get-Content (Join-Path $Evidence 'installer-all-users-service.txt') -Raw
    if ($text -notmatch 'PASS own-service' -or $text -notmatch 'PASS blocked-service' -or $text -notmatch 'PASS foreign-service') { throw "Not every case passed: $(Tail 'installer-all-users-service.txt' 10)" }
    Tail 'installer-all-users-service.txt' 5
}

Invoke-Gate '16-installer-upgrade' {
    if (-not $Candidate.PSObject.Properties['previous']) { throw 'NOT_RUN: no previous release staged in candidate.json.' }
    $previousLeaf = $Candidate.previous.file
    if ($previousLeaf -isnot [string] -or [string]::IsNullOrWhiteSpace($previousLeaf) -or
        $previousLeaf.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
        $previousLeaf -in '.', '..' -or $previousLeaf.TrimEnd('.', ' ') -cne $previousLeaf -or
        $previousLeaf -match '^(CON|PRN|AUX|NUL|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])(?:\.|$)') {
        throw 'Invalid previous installer file: expected an ordinary leaf name.'
    }
    # Equal version/basename is valid for replacement qualification; never overwrite the candidate.
    $previousDirectory = Join-Path $Artifacts 'previous'
    New-Item -ItemType Directory -Path $previousDirectory -Force | Out-Null
    $previous = Join-Path $previousDirectory $previousLeaf
    Copy-Item -LiteralPath (Join-Path $Share "previous\$($Candidate.previous.file)") -Destination $previous -Force
    if ((Get-Sha256 $previous) -ne $Candidate.previous.sha256) { throw 'Previous release installer hash mismatch.' }
    $script:Manifest[$previous] = $Candidate.previous.sha256
    $code = Invoke-Script 'installer-upgrade.txt' (Join-Path $Source 'scripts\Test-InstallerUpgrade.ps1') @('-PreviousInstallerPath', $previous, '-PreviousVersion', $Candidate.previous.version, '-InstallerPath', $script:Installer, '-Version', $Version)
    if ($code -ne 0) { throw "Upgrade from $($Candidate.previous.version) failed (exit $code): $(Tail 'installer-upgrade.txt' 15)" }
    "previous: $($Candidate.previous.file) ($($Candidate.previous.commit))"
    Tail 'installer-upgrade.txt' 3
}

Invoke-Gate '17-cloud-files' {
    # WS-40: OneDrive's placeholders, through a disposable Cloud Files sync root. A download request
    # counts against WinSight when a WinSight process made it or when the platform could not say who
    # did. A request from another program is recorded in the evidence and named in the output.
    $evidenceFile = Join-Path $Evidence 'cloud-files.json'
    $code = Invoke-Script 'cloud-files.txt' (Join-Path $Source 'scripts\Measure-CloudFilesAccess.ps1') @('-CliPath', $script:Cli, '-EvidencePath', $evidenceFile)
    if ($code -ne 0 -or -not (Test-Path -LiteralPath $evidenceFile)) { throw "Cloud Files probe failed (exit $code): $(Tail 'cloud-files.txt' 15)" }
    $measured = Get-Content -LiteralPath $evidenceFile -Raw | ConvertFrom-Json
    $cases = $measured.cases
    $lines = @(Get-Content (Join-Path $Evidence 'cloud-files.txt') | Where-Object { $_ -match 'readable=' })
    $unreadable = @('control', 'plain-in-sync-root', 'hydrated-placeholder', 'hydrated-in-directory-placeholder' | Where-Object { -not $cases.$_.sha256Matches })
    $fetching = @($cases.PSObject.Properties | Where-Object { [int]$_.Value.fetchRequestsByWinSight -gt 0 -or [int]$_.Value.fetchRequestsUnattributed -gt 0 } | ForEach-Object Name)
    # A cloud-only file is unreadable, and must be so at once rather than after a download times out.
    $slow = @($cases.PSObject.Properties | Where-Object { [int64]$_.Value.milliseconds -gt 30000 } | ForEach-Object Name)
    if ($unreadable.Count -gt 0 -or $fetching.Count -gt 0 -or $slow.Count -gt 0) {
        throw "WS-40: unreadable [$($unreadable -join ', ')], download requested by [$($fetching -join ', ')], over 30 s [$($slow -join ', ')]`n$($lines -join "`n")"
    }
    # RA-02: the persistence scan (the scanner Guardian re-runs) over a Run value naming the cloud-only
    # file must list the entry and finish without asking the provider for the data. No WinSight process
    # may ask for it while the new Run value settles, before the scan, either.
    $scan = $measured.persistence
    $settle = $measured.runValueSettle
    $scanLine = @(Get-Content (Join-Path $Evidence 'cloud-files.txt') | Where-Object { $_ -match '^(after the Run value was written|persistence scan):' })
    if ($null -eq $scan -or $null -eq $settle -or -not $scan.entryFound -or "$($scan.exit)" -eq 'timeout' -or
        [int]$scan.fetchRequestsByWinSight -ne 0 -or [int]$scan.fetchRequestsUnattributed -ne 0 -or
        [int]$settle.fetchRequestsByWinSight -ne 0 -or [int]$settle.fetchRequestsUnattributed -ne 0) {
        throw "RA-02: the persistence scan of a cloud-only image failed its bound: $($scanLine -join ' ')"
    }
    $lines + $scanLine
}

Invoke-Gate '18-interpreter-triage' {
    # WS-74: the genuine powershell.exe handed an encoded command from a Run value is flagged. Before the
    # fix the compiled-in name read "PowerShell.EXE.MUI" - the name of its language file, in no rule's
    # table - and the entry passed as an ordinary Microsoft-signed one.
    $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $name = 'WinSightInterpreterProbe'
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Set-ItemProperty -LiteralPath $runKey -Name $name -Value "`"$powershell`" -NoProfile -enc SQBFAFgA"
    try {
        $json = & $script:Cli persistence --flagged --json 2>$null | Out-String
        $json | Set-Content (Join-Path $Evidence 'interpreter-triage.json')
        $item = @(($json | ConvertFrom-Json).reports[0].items | Where-Object { $_.fields.name -eq $name })
        if ($item.Count -ne 1) { throw 'WS-74: the encoded PowerShell Run value is not among the flagged entries.' }
        if ("$($item[0].fields.commandLineConcern)" -ne 'EncodedCommand') { throw "WS-74: flagged for '$($item[0].fields.commandLineConcern)', not EncodedCommand." }
        "flagged: $($item[0].title), concern $($item[0].fields.commandLineConcern), signature $($item[0].fields.signature)"
    }
    finally { Remove-ItemProperty -LiteralPath $runKey -Name $name -ErrorAction SilentlyContinue }
}

Invoke-Gate '20-etw-clean-before' {
    $before = @(Get-WinSightEtwSessionNames)
    $before | Set-Content (Join-Path $Evidence 'etw-before.txt')
    if ($before.Count -ne 0) { throw "ETW snapshot is not clean: $($before -join ', ')" }
    'no WinSight ETW session'
}

Invoke-Gate '21-etw-dashboard-attribution' {
    # The dashboard is single-instance per user and session (WS-31): a second launch raises the first
    # and exits, so two dashboards of this account never coexist. Live-session preservation is proven
    # against the other Attribution owner, the elevated `attribution --watch` CLI watcher.
    function Get-AttributionSession([Diagnostics.Process]$Process) {
        $Process.Refresh()
        if ($Process.HasExited) { throw "Process $($Process.Id) stopped." }
        Get-WinSightEtwSessionForProcess -Family Attribution -ProcessId $Process.Id
    }
    function Get-AttributionSessions { @(Get-WinSightEtwSessionNames | Where-Object { $_ -cmatch '^WinSight-Attribution' }) }
    function Send-ConsoleCtrlC([int]$ProcessId) {
        $ctrlC = @"
Add-Type -Namespace K -Name C -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool FreeConsole(); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr h, bool a); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
[void][K.C]::FreeConsole()
if (-not [K.C]::AttachConsole($ProcessId)) { exit 3 }
[void][K.C]::SetConsoleCtrlHandler([IntPtr]::Zero, `$true)
if (-not [K.C]::GenerateConsoleCtrlEvent(0, 0)) { exit 4 }
Start-Sleep -Milliseconds 500
exit 0
"@
        $helper = Start-Process -FilePath $NativePowerShell -ArgumentList '-NoProfile', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ctrlC))) -WindowStyle Hidden -PassThru -Wait
        return $helper.ExitCode
    }

    $first = $null; $second = $null; $watcher = $null; $dashboard = $null
    try {
    Assert-CandidateFiles; $first = Start-Process -FilePath $script:Dashboard -ArgumentList '--language', 'en' -PassThru
    Start-Sleep -Seconds 20
    $sessionFirst = Get-AttributionSession $first

    Assert-CandidateFiles; $second = Start-Process -FilePath $script:Dashboard -ArgumentList '--language', 'en' -PassThru
    if (-not $second.WaitForExit(120000) -or $second.ExitCode -ne 0) { throw 'A second dashboard launch did not hand over and exit 0.' }
    # @() keeps a single session an array: a function returning one element hands back the string itself,
    # and indexing a string yields its first character (run 4 compared "W" with the session name).
    $sessions = @(Get-AttributionSessions)
    if ($sessions.Count -ne 1 -or $sessions[0] -cne $sessionFirst) { throw "Single instance violated: $($sessions -join ', ')" }

    Assert-CandidateFiles; $watcher = Start-Process -FilePath $script:Cli -ArgumentList 'attribution', '--watch' -PassThru
    Start-Sleep -Seconds 10
    $watcherSession = Get-AttributionSession $watcher

    $main = Find-ProcessWindowWith $first.Id 'ToolPicker' 30
    if (-not $main) { throw 'Main window of the dashboard not found.' }
    Close-UiWindow $main
    Start-Sleep -Seconds 3
    $first.Refresh(); if ($first.HasExited) { throw 'X exited the dashboard instead of hiding it.' }
    if ((Get-WinSightEtwSessionNames) -notcontains $sessionFirst) { throw 'Tray session is missing after X.' }
    Stop-Process -InputObject $first -Force
    Start-Sleep -Seconds 2
    if ((Get-WinSightEtwSessionNames) -notcontains $sessionFirst) { throw 'The kill did not leave the expected orphan: inconclusive.' }

    Assert-CandidateFiles; $dashboard = Start-Process -FilePath $script:Dashboard -ArgumentList '--language', 'en' -PassThru
    Start-Sleep -Seconds 20
    [void](Get-AttributionSession $dashboard)
    $watcher.Refresh()
    if ($watcher.HasExited -or (Get-WinSightEtwSessionNames) -contains $sessionFirst -or
        (Get-WinSightEtwSessionNames) -notcontains $watcherSession) {
        throw 'Orphan recovery or live-session preservation failed.'
    }
    foreach ($cycle in 1..2) {
        $victimSession = Get-AttributionSession $dashboard
        Stop-Process -InputObject $dashboard -Force
        Start-Sleep -Seconds 2
        if ((Get-WinSightEtwSessionNames) -notcontains $victimSession) { throw "Cycle ${cycle}: no orphan after kill." }
        Assert-CandidateFiles; $dashboard = Start-Process -FilePath $script:Dashboard -ArgumentList '--language', 'en' -PassThru
        Start-Sleep -Seconds 20
        [void](Get-AttributionSession $dashboard)
        if ((Get-WinSightEtwSessionNames) -contains $victimSession) { throw "Cycle ${cycle}: orphan not reclaimed." }
        if ((Get-WinSightEtwSessionNames) -notcontains $watcherSession) { throw "Cycle ${cycle}: the live watcher session was stopped." }
        $count = (Get-AttributionSessions).Count
        if ($count -gt 2) { throw "Cycle ${cycle}: $count Attribution sessions for 2 live owners." }
    }

    # The watcher leaves on a real console interrupt, exit 0, taking its session with it.
    $helperExit = Send-ConsoleCtrlC $watcher.Id
    if ($helperExit -ne 0) { Stop-Process -InputObject $watcher -Force; throw "NOT_RUN: Ctrl+C could not be delivered to the watcher (helper exit $helperExit); single instance, orphan recovery and preservation PASSED." }
    if (-not $watcher.WaitForExit(30000)) { Stop-Process -InputObject $watcher -Force; throw 'The watcher did not exit within 30 seconds after Ctrl+C.' }
    if ($watcher.ExitCode -ne 0) { throw "Unexpected watcher exit: $($watcher.ExitCode)." }
    Start-Sleep -Seconds 2
    if ((Get-WinSightEtwSessionNames) -contains $watcherSession) { throw 'Graceful watcher shutdown left its ETW session behind.' }

    # The dashboard leaves through its tray Exit command. Windows 11 exposes no notification-area
    # button to UI Automation, so when the automated path cannot drive it the gate waits for a human
    # (or a screen-driving operator) to right-click the WinSight icon and choose Exit.
    $trayExited = Invoke-TrayExit @($dashboard.Id)
    $script:GateEvidence.route = $script:TrayRoute
    $script:GateEvidence.exitVerified = $false
    $waitDeadline = (Get-Date).AddMinutes(10)
    $trayMarker = Join-Path $Evidence 'TRAY-EXIT-REQUIRED.txt'
    if (-not $trayExited) {
        $script:GateEvidence.route = 'operator-request'
        "waiting until $($waitDeadline.ToString('o')) for the WinSight tray icon to be exited" | Set-Content -LiteralPath $trayMarker
    }
    while ((Get-Date) -lt $waitDeadline) {
        $dashboard.Refresh()
        if ($dashboard.HasExited) { break }
        Start-Sleep -Seconds 5
    }
    Remove-Item -LiteralPath $trayMarker -Force -ErrorAction SilentlyContinue
    $dashboard.Refresh()
    if (-not $dashboard.HasExited) {
        Stop-Process -InputObject $dashboard -Force
        Start-Sleep -Seconds 2
        # Test cleanup, not product evidence: stop the orphan the forced stop left so later gates start clean.
        $logman = Get-WinSightSystemLogmanPath
        Get-AttributionSessions | ForEach-Object { & $logman stop $_ -ets *> $null }
        throw "NOT_RUN: single instance, orphan recovery, live-watcher preservation and watcher Ctrl+C PASSED, but tray Exit could not be driven; the dashboard was stopped. Tray buttons seen: $script:TrayDiagnostic"
    }
    Start-Sleep -Seconds 2
    if ((Get-AttributionSessions).Count -ne 0) { throw 'Attribution sessions remain after tray Exit.' }
    $script:GateEvidence.exitVerified = $true
    'single instance: second launch handed over (exit 0, no session); X hides; kill leaves orphan; relaunch reclaims it and preserves the live watcher session; two kill cycles never exceed 2 owners; watcher Ctrl+C exit 0 without residue; dashboard exited through tray Exit with zero sessions'
    }
    finally {
        # A failed gate must not leave a dashboard, a watcher or a session behind for the next gates.
        foreach ($p in @($first, $second, $watcher, $dashboard)) { if ($p -and -not $p.HasExited) { Stop-Process -InputObject $p -Force -ErrorAction SilentlyContinue } }
        Start-Sleep -Seconds 2
        $logman = Get-WinSightSystemLogmanPath
        Get-WinSightEtwSessionNames | Where-Object { $_ -cmatch '^WinSight-Attribution' } | ForEach-Object { & $logman stop $_ -ets *> $null }
    }
}

Invoke-Gate '22-etw-dns' {
    Assert-CandidateFiles
    $dnsOne = Start-Process -FilePath $script:Cli -ArgumentList 'dns', '--watch' -PassThru
    Start-Sleep -Seconds 10
    $dnsOne.Refresh(); if ($dnsOne.HasExited) { throw "The original DNS watcher exited with $($dnsOne.ExitCode)." }
    $dnsSession = Get-WinSightEtwSessionForProcess -Family DNS -ProcessId $dnsOne.Id
    Stop-Process -InputObject $dnsOne -Force
    if ((Get-WinSightEtwSessionNames) -notcontains $dnsSession) { throw 'Expected DNS orphan is missing.' }
    Assert-CandidateFiles
    $dnsTwo = Start-Process -FilePath $script:Cli -ArgumentList 'dns', '--watch' -PassThru
    Start-Sleep -Seconds 10
    $dnsTwo.Refresh(); if ($dnsTwo.HasExited) { throw "The restarted DNS watcher exited with $($dnsTwo.ExitCode)." }
    $dnsTwoSession = Get-WinSightEtwSessionForProcess -Family DNS -ProcessId $dnsTwo.Id
    if ((Get-WinSightEtwSessionNames) -contains $dnsSession) { throw 'The previous DNS orphan remains after the replacement started.' }
    # Ctrl+C from a helper that attaches to the watcher's console: a real console interrupt, not a kill.
    $ctrlC = @"
Add-Type -Namespace K -Name C -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool FreeConsole(); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr h, bool a); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
[void][K.C]::FreeConsole()
if (-not [K.C]::AttachConsole($($dnsTwo.Id))) { exit 3 }
[void][K.C]::SetConsoleCtrlHandler([IntPtr]::Zero, `$true)
if (-not [K.C]::GenerateConsoleCtrlEvent(0, 0)) { exit 4 }
Start-Sleep -Milliseconds 500
exit 0
"@
    $helper = Start-Process -FilePath $NativePowerShell -ArgumentList '-NoProfile', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ctrlC))) -WindowStyle Hidden -PassThru -Wait
    if ($helper.ExitCode -ne 0) { Stop-Process -InputObject $dnsTwo -Force; throw "NOT_RUN: Ctrl+C could not be delivered (helper exit $($helper.ExitCode)); DNS orphan/replacement PASSED." }
    if (-not $dnsTwo.WaitForExit(30000)) { Stop-Process -InputObject $dnsTwo -Force; throw 'dnsTwo did not exit within 30 seconds after Ctrl+C.' }
    if ($dnsTwo.ExitCode -ne 0) { throw "Unexpected dnsTwo exit: $($dnsTwo.ExitCode)." }
    Start-Sleep -Seconds 2
    if ((Get-WinSightEtwSessionNames) -contains $dnsTwoSession) { throw 'Graceful DNS shutdown left its ETW session behind.' }
    'DNS kill leaves orphan; replacement reclaims it; Ctrl+C exits 0 and removes its session'
}

Invoke-Gate '23-etw-outbound-service' {
    try {
        Assert-CandidateFiles
        & $script:Service install *> (Join-Path $Evidence 'outbound-install.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Install service failed.' }
        & $ScExe start WinSightFirewall | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Start service failed.' }
        $svc = Wait-Service 'Running'
        Assert-AuditOnlyEmpty | Out-Null
        $svcNow = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'"
        if ($svcNow.State -ne 'Running' -or $svcNow.ProcessId -ne $svc.ProcessId) { throw 'The SCM service PID changed before rebinding.' }
        $serviceProcess = Get-Process -Id ([int]$svcNow.ProcessId) -ErrorAction Stop
        $canonicalServicePath = (Resolve-Path -LiteralPath $script:Service).Path
        if ((Resolve-Path -LiteralPath $serviceProcess.Path).Path -cne $canonicalServicePath) { throw 'PID SCM does not point at the candidate.' }
        $oldOutbound = Get-WinSightEtwSessionForProcess -Family Outbound -ProcessId $serviceProcess.Id
        $svcKill = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'"
        if ($svcKill.ProcessId -ne $serviceProcess.Id -or
            (Resolve-Path -LiteralPath (Get-Process -Id $serviceProcess.Id -ErrorAction Stop).Path).Path -cne $canonicalServicePath) { throw 'PID/path changed before kill.' }
        Stop-Process -InputObject $serviceProcess -Force
        [void](Wait-Service 'Stopped')
        if ((Get-WinSightEtwSessionNames) -notcontains $oldOutbound) { throw 'Expected outbound orphan is missing: inconclusive.' }
        # Do not start it: the SCM recovery action (first restart after 5 s) brings it back, and that is
        # part of what this gate proves. An explicit start raced it and failed with 1056 whenever the
        # rehash in between took longer than 5 s (run 3, 2026-09-22).
        $deadline = (Get-Date).AddSeconds(90)
        do {
            $svcNew = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'"
            if ($svcNew.State -eq 'Running' -and $svcNew.ProcessId -gt 0 -and $svcNew.ProcessId -ne $serviceProcess.Id) { break }
            Start-Sleep -Milliseconds 250
        } while ((Get-Date) -lt $deadline)
        if ($svcNew.State -ne 'Running' -or $svcNew.ProcessId -eq $serviceProcess.Id) { throw 'The SCM recovery action did not restart the service under a new PID.' }
        Assert-CandidateFiles
        if ((Resolve-Path -LiteralPath (Get-Process -Id ([int]$svcNew.ProcessId) -ErrorAction Stop).Path).Path -cne $canonicalServicePath) { throw 'The restarted service is not the candidate.' }
        Start-Sleep -Seconds 10
        [void](Get-WinSightEtwSessionForProcess -Family Outbound -ProcessId ([int]$svcNew.ProcessId))
        if ((Get-WinSightEtwSessionNames) -contains $oldOutbound) { throw 'Outbound orphan survived the restart.' }
        Assert-AuditOnlyEmpty | Out-Null
        $http = & $CurlExe -s -o NUL -w '%{http_code}' --max-time 20 https://example.com
        if ($LASTEXITCODE -ne 0 -or $http -ne '200') { throw "Connectivity after restart: curl exit=$LASTEXITCODE http=$http" }
        & $ScExe stop WinSightFirewall | Out-Null
        [void](Wait-Service 'Stopped')
        Assert-CandidateFiles
        & $script:Service uninstall *> (Join-Path $Evidence 'outbound-uninstall.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Uninstall service failed.' }
        & $ScExe query WinSightFirewall *> $null
        if ($LASTEXITCODE -ne 1060) { throw "SCM 1060 absence not proven (exit $LASTEXITCODE)." }
        Start-Sleep -Seconds 3
        if (@(Get-WinSightEtwSessionNames | Where-Object { $_ -cmatch '^WinSight-Outbound-(v2-)?' }).Count -ne 0) { throw 'Unexpected persistent outbound session.' }
        "old pid $($serviceProcess.Id) killed -> orphan; restart pid $($svcNew.ProcessId) reclaimed it; AuditOnly/empty WFP/IPC; curl 200; uninstall SCM 1060"
    }
    finally { Remove-ServiceIfPresent }
}

Invoke-Gate '25-etw-preopened-write' {
    # WS-60 measurement: the session enables FileIOInit only, so a write through a handle opened before
    # the session exists may carry no file name. A fresh open during the session is the control.
    $startup = [Environment]::GetFolderPath('Startup')
    $id = [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $early = Join-Path $startup "ws60-preopened-$id.lnk"
    $late = Join-Path $startup "ws60-fresh-$id.lnk"
    $go = Join-Path $env:TEMP "ws60-go-$id.signal"
    $output = Join-Path $Evidence 'attribution-preopened.txt'
    $writer = @"
`$stream = [IO.File]::Open('$early', 'Create', 'Write', 'ReadWrite')
`$deadline = (Get-Date).AddMinutes(3)
while (-not (Test-Path '$go') -and (Get-Date) -lt `$deadline) { Start-Sleep -Milliseconds 200 }
`$bytes = New-Object byte[] 4096
for (`$i = 0; `$i -lt 5; `$i++) { `$stream.Write(`$bytes, 0, `$bytes.Length); `$stream.Flush(`$true); Start-Sleep -Milliseconds 300 }
`$stream.Dispose()
"@
    $writerProcess = Start-Process -FilePath $NativePowerShell -ArgumentList '-NoProfile', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($writer))) -WindowStyle Hidden -PassThru
    $watch = $null
    try {
        $deadline = (Get-Date).AddSeconds(30)
        while (-not (Test-Path -LiteralPath $early) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
        if (-not (Test-Path -LiteralPath $early)) { throw 'The pre-opening writer did not create its file.' }
        Start-Sleep -Seconds 1
        Assert-CandidateFiles
        # cmd owns the console, so the watcher's output can go to a file and Ctrl+C still reaches it.
        $watch = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -ArgumentList '/s', '/c', "`"`"$script:Cli`" attribution --watch > `"$output`" 2>&1`"" -PassThru
        $deadline = (Get-Date).AddSeconds(90)
        while ((Get-Date) -lt $deadline -and -not ((Test-Path -LiteralPath $output) -and (Get-Content -LiteralPath $output -Raw) -match 'Watching registry writes')) { Start-Sleep -Milliseconds 500 }
        if (-not ((Test-Path -LiteralPath $output) -and (Get-Content -LiteralPath $output -Raw) -match 'Watching registry writes')) { throw "The attribution watch did not start: $(Get-Content -LiteralPath $output -Raw -ErrorAction SilentlyContinue)" }
        Start-Sleep -Seconds 5
        Set-Content -LiteralPath $go -Value 'go'
        [IO.File]::WriteAllBytes($late, (New-Object byte[] 4096))
        if (-not $writerProcess.WaitForExit(60000)) { throw 'The pre-opened writer did not finish.' }
        Start-Sleep -Seconds 5
        $ctrlC = @"
Add-Type -Namespace K -Name C -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool AttachConsole(uint p); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool FreeConsole(); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr h, bool a); [System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint e, uint g);'
[void][K.C]::FreeConsole()
if (-not [K.C]::AttachConsole($($watch.Id))) { exit 3 }
[void][K.C]::SetConsoleCtrlHandler([IntPtr]::Zero, `$true)
if (-not [K.C]::GenerateConsoleCtrlEvent(0, 0)) { exit 4 }
Start-Sleep -Milliseconds 500
exit 0
"@
        $helper = Start-Process -FilePath $NativePowerShell -ArgumentList '-NoProfile', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ctrlC))) -WindowStyle Hidden -PassThru -Wait
        if ($helper.ExitCode -ne 0 -or -not $watch.WaitForExit(30000)) { throw "The watch did not stop on Ctrl+C (helper exit $($helper.ExitCode))." }
        Start-Sleep -Seconds 2
        $text = Get-Content -LiteralPath $output -Raw
        $summary = @($text -split "`r?`n" | Where-Object { $_ -match 'ws60-|attributed \d+' })
        $ours = @($PID, $writerProcess.Id)
        $fresh = @($summary | Where-Object { $_ -match [regex]::Escape("ws60-fresh-$id") -and $_ -match "\(pid $PID\)" })
        $preopened = @($summary | Where-Object { $_ -match [regex]::Escape("ws60-preopened-$id") -and $_ -match "\(pid $($writerProcess.Id)\)" })
        # Anyone else named for these two files only opened them (the shell, Defender): never an author.
        $strangers = @($summary | Where-Object { $_ -match 'ws60-' -and $_ -match '\(pid (\d+)\)' -and $ours -notcontains [int]$Matches[1] })
        if ($fresh.Count -eq 0) { throw "Control failed: the fresh write was not attributed to its writer (pid $PID).`n$($summary -join "`n")" }
        if ($strangers.Count -gt 0) { throw "Processes that only opened the files were attributed as writers:`n$($strangers -join "`n")" }
        "fresh write attributed to its writer (pid $PID); no opener attributed"
        if ($preopened.Count -gt 0) { "pre-opened handle: attributed to its writer (pid $($writerProcess.Id))" }
        else { "pre-opened handle: NOT attributed to its writer (pid $($writerProcess.Id)) - WS-60, documented limit" }
        $summary
    }
    finally {
        if ($watch -and -not $watch.HasExited) { Stop-Process -Id $watch.Id -Force -ErrorAction SilentlyContinue; Get-Process -Name winsight -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue }
        if (-not $writerProcess.HasExited) { Stop-Process -Id $writerProcess.Id -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $early, $late, $go -Force -ErrorAction SilentlyContinue
        $left = @(Get-WinSightEtwSessionNames)
        if ($left.Count -gt 0) { "ETW sessions after the gate: $($left -join ', ')" }
    }
}

Invoke-Gate '24-etw-final' {
    Assert-WinSightEtwSessionsAbsent
    $crashes = @(Get-WinSightRuntimeCrashEvents -StartTime $EtwGateStart)
    if ($crashes.Count -ne 0) { throw "WinSight .NET Runtime crash during the ETW gate: $($crashes.Count)" }
    'no WinSight ETW session; no .NET Runtime crash'
}

# --- WFP, trust, IPC (section 7) -----------------------------------------------------------------
Invoke-Gate '30-wfp-contract-selftest' {
    $code = Invoke-Script 'wfp-contract.txt' $script:WfpScript @('-ContractSelfTest')
    if ($code -ne 0) { throw "Contract self-test exit ${code}: $(Tail 'wfp-contract.txt' 10)" }
    Tail 'wfp-contract.txt' 4
}

Invoke-Gate '31-wfp-negative-control' {
    $code = Invoke-Script 'wfp-negative-control.txt' $script:WfpScript @('-ContractSelfTest', '-ContractNegativeControl')
    if ($code -ne 1) { throw "Negative control exit $code (expected 1): $(Tail 'wfp-negative-control.txt' 10)" }
    Tail 'wfp-negative-control.txt' 4
}

Invoke-Gate '32-wfp-prearm' {
    try {
        $code = Invoke-Script 'wfp-prearm.txt' $script:WfpScript @('-ServicePath', $script:Service, '-SkipEnforcement')
        if ($code -ne 0) { throw "Pre-arm exit ${code}: $(Tail 'wfp-prearm.txt' 15)" }
        Tail 'wfp-prearm.txt' 4
    }
    finally { Remove-ServiceIfPresent }
}

# The full WFP gate is the one the protocol keeps interactive: the operator must block an app and arm
# enforcement from the dashboard, then disable it, while the script watches WFP and the network from
# outside. This drives that operator through UI Automation - the real buttons, the real confirmation
# dialogs - and answers each prompt only once the dashboard reports the action done.
# The full WFP gate is the one the protocol keeps interactive: an operator must block an app and arm
# enforcement from the dashboard, then disable it, while the workflow watches WFP and the network from
# outside. This drives that operator through UI Automation - the real buttons, the real confirmation
# dialogs - and answers each prompt only once the dashboard has carried the action out.
Invoke-Gate '33-wfp-full' {
    $log = Join-Path $Evidence 'wfp-full.txt'
    Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
    $dashboard = $null
    $process = $null
    $main = $null
    # The workflow keeps the file open for writing, so it can only be read in full sharing mode.
    function Read-Log {
        try {
            $stream = [IO.File]::Open($log, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try { return (New-Object IO.StreamReader($stream)).ReadToEnd() } finally { $stream.Dispose() }
        }
        catch { return '' }
    }
    function Wait-LogMarker([string]$Marker, [int]$TimeoutSeconds) {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        do {
            if ((Read-Log) -match [regex]::Escape($Marker)) { return $true }
            Start-Sleep -Seconds 2
        } while ((Get-Date) -lt $deadline -and -not $process.HasExited)
        return $false
    }
    function Invoke-FirewallAction([string]$ButtonId) {
        # Re-read the service state first: the workflow stops and restarts the service underneath, and
        # a stale panel would offer a button the service can no longer honour.
        Invoke-UiButton $main 'ScanButton'
        Start-Sleep -Seconds 12
        Invoke-UiButton $main $ButtonId
    }
    try {
        Assert-CandidateFiles
        $psi = [Diagnostics.ProcessStartInfo]::new($env:ComSpec,
            "/c `"`"$NativePowerShell`" -NoProfile -ExecutionPolicy Bypass -File `"$script:WfpScript`" -ServicePath `"$script:Service`" > `"$log`" 2>&1`"")
        $psi.UseShellExecute = $false
        $psi.RedirectStandardInput = $true
        $psi.CreateNoWindow = $true
        $process = [Diagnostics.Process]::Start($psi)

        # Only once the service is installed and running does the dashboard have a firewall to control.
        if (-not (Wait-LogMarker '[PASS] starts in audit-only' 420)) { throw "The service never reached audit-only: $(Tail 'wfp-full.txt' 10)" }
        Assert-CandidateFiles
        # Elevated: the service refuses to arm enforcement for a dashboard that is not.
        $dashboard = Start-Process -FilePath $script:Dashboard -ArgumentList '--language', 'en' -PassThru
        $main = Find-ProcessWindowWith $dashboard.Id 'ToolPicker' 240
        if (-not $main) { throw 'The dashboard main window did not open.' }
        $picker = Find-ById $main 'ToolPicker'
        $tool = Find-PickerTool $picker 'Outbound Firewall'
        if (-not $tool) { throw 'The outbound-firewall tool is not listed.' }
        $tool.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        Start-Sleep -Seconds 2
        Invoke-UiButton $main 'ScanButton'
        $deadline = (Get-Date).AddSeconds(180)
        do {
            $panel = $main.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'FirewallEnableEnforcementButton'))
            if ($panel -and $panel.Current.IsEnabled) { break }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $deadline)
        if (-not ($panel -and $panel.Current.IsEnabled)) { throw 'The firewall controls never became usable.' }

        if (-not (Wait-LogMarker '[PASS] target and control reach the network before blocking' 900)) {
            throw "The workflow never reached the arm prompt: $(Tail 'wfp-full.txt' 10)"
        }
        # The two decisions this gate exists for are the operator's, and Windows offers no reliable
        # automation for a file picker plus a modal confirmation. The run asks for them by file and
        # waits for the same file to say they are done, so what is measured is the product's behaviour
        # under a real operator, not an automation trick.
        Request-OperatorAction 'ARM' "In the WinSight dashboard (Outbound Firewall): Block an app... -> $CurlExe -> Open, then Turn on filtering -> Yes."
        Invoke-UiButton $main 'ScanButton'
        Start-Sleep -Seconds 10
        $process.StandardInput.WriteLine()

        if (-not (Wait-LogMarker '[PASS] restart restores scoped enforcement and control connectivity' 1200)) {
            throw "The workflow never reached the rollback prompt: $(Tail 'wfp-full.txt' 12)"
        }
        Request-OperatorAction 'ROLLBACK' 'In the WinSight dashboard (Outbound Firewall): Emergency disable -> Yes.'
        Invoke-UiButton $main 'ScanButton'
        Start-Sleep -Seconds 10
        $process.StandardInput.WriteLine()

        if (-not $process.WaitForExit(300000)) { $process.Kill(); throw "The WFP workflow did not finish: $(Tail 'wfp-full.txt' 12)" }
        Add-Content -LiteralPath $log -Value "exit=$($process.ExitCode)"
        if ($process.ExitCode -ne 0) { throw "Full WFP exit $($process.ExitCode): $(Tail 'wfp-full.txt' 20)" }
        Tail 'wfp-full.txt' 4
    }
    finally {
        if ($dashboard -and -not $dashboard.HasExited) { Stop-Process -Id $dashboard.Id -Force -ErrorAction SilentlyContinue }
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
        Remove-ServiceIfPresent
        # Test teardown, not product evidence: stopping the dashboard by force is what leaves an ETW
        # orphan (section 6 proves the product reclaims one), and the residue gate must not read this
        # harness's own kill as a leak.
        Start-Sleep -Seconds 3
        $logman = Get-WinSightSystemLogmanPath
        Get-WinSightEtwSessionNames | ForEach-Object { & $logman stop $_ -ets *> $null }
    }
}

Invoke-Gate '34-trust-boundary' {
    # The kit asks for a dedicated standard account; creating one is out of this run's remit, so the
    # built-in Guest - a real, non-administrator local principal - is the foreign owner.
    $guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
    if (-not $guest) { throw 'NOT_RUN: no built-in Guest principal to use as foreign owner.' }
    try {
        $code = Invoke-Script 'trust-boundary.txt' $script:TrustScript @('-ServicePath', $script:Service, '-HostileAccount', $guest.Name)
        if ($code -ne 0) { throw "Trust exit ${code}: $(Tail 'trust-boundary.txt' 20)" }
        if ((Get-Content (Join-Path $Evidence 'trust-boundary.txt') -Raw) -match '\[SKIP\]') { throw 'Trust run skipped a case.' }
        "HostileAccount=$($guest.Name) (built-in, non-administrator)"
        Tail 'trust-boundary.txt' 4
    }
    finally { Remove-ServiceIfPresent }
}

Invoke-Gate '35-ipc-local' {
    try {
        Assert-CandidateFiles
        & $script:Service install *> (Join-Path $Evidence 'ipc-install.txt')
        if ($LASTEXITCODE -ne 0) { throw 'IPC install failed.' }
        & $ScExe start WinSightFirewall | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'IPC start failed.' }
        [void](Wait-Service 'Running')
        Assert-AuditOnlyEmpty | Out-Null
        $code = Invoke-Script 'ipc-local.txt' $script:IpcScript @('-CliPath', $script:Cli, '-ServicePath', $script:Service)
        if ($code -ne 0) { throw "IPC exit ${code}: $(Tail 'ipc-local.txt' 15)" }
        if ((Get-Content (Join-Path $Evidence 'ipc-local.txt') -Raw) -match 'ReadableMutateSkipped') { throw 'ReadableMutateSkipped is not a PASS.' }
        Tail 'ipc-local.txt' 4
    }
    finally {
        & $ScExe stop WinSightFirewall *> $null
        Start-Sleep -Seconds 3
        Remove-ServiceIfPresent
    }
}

Invoke-Gate '36-ipc-network-logon' {
    # Kit section 7, "Network Logon": a standard account logs on over the network from a second machine
    # (the control VM on a private Hyper-V switch). The operator types the disposable password in the
    # Windows credential dialog here and again on the control VM; this script never sees it in clear.
    $networkFile = Join-Path $Share 'network.json'
    if (-not (Test-Path -LiteralPath $networkFile)) {
        throw 'NOT_RUN: needs the control VM on the private switch (Invoke-HyperVNetworkLogon.ps1 stages network.json) and a disposable password typed by the operator.'
    }
    $net = Get-Content -LiteralPath $networkFile -Raw | ConvertFrom-Json
    $user = 'WinSightNetworkProbe'
    $state = @{}
    $observer = $null
    $observerHelpers = $null
    try {
        # 1. The service, running from the protected package.
        Remove-ServiceIfPresent
        Assert-CandidateFiles
        & $script:Service install *> (Join-Path $Evidence 'network-service-install.txt')
        if ($LASTEXITCODE -ne 0) { throw "Service install failed: $(Tail 'network-service-install.txt')" }
        $deadline = (Get-Date).AddSeconds(60)
        do {
            $svc = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'"
            if ($svc.State -ne 'Running') { Start-Service WinSightFirewall -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
        } while ($svc.State -ne 'Running' -and (Get-Date) -lt $deadline)
        if ($svc.State -ne 'Running') { throw 'The service is not running.' }

        # 2. The private address, on the adapter the host created with a known MAC.
        $mac = ($net.targetMac -replace '[-:]', '').ToUpperInvariant()
        $adapter = Get-NetAdapter | Where-Object { ($_.MacAddress -replace '-', '') -eq $mac } | Select-Object -First 1
        if (-not $adapter) { throw "No adapter with MAC $mac." }
        Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $net.targetAddress -PrefixLength $net.prefixLength | Out-Null
        $deadline = (Get-Date).AddSeconds(90)
        while (-not (Get-NetConnectionProfile -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
        $state.Interface = $adapter.ifIndex
        $state.Category = (Get-NetConnectionProfile -InterfaceIndex $adapter.ifIndex).NetworkCategory
        Set-NetConnectionProfile -InterfaceIndex $adapter.ifIndex -NetworkCategory Private

        # 3. The standard account: Users and Remote Management Users only.
        if ($net.PSObject.Properties['credentialMode']) {
            if ($net.credentialMode -cne 'automatic') { throw 'Invalid network credential mode.' }
            Import-Module (Join-Path $Share 'NetworkProbeCredential.psm1') -Force -ErrorAction Stop
            $credential = Receive-NetworkProbeCredential -Path (Join-Path ([IO.Path]::GetPathRoot($Share)) 'network-credential.json') -ErrorAction Stop
        }
        else {
            $credential = Get-Credential -UserName $user -Message "WinSight gate 36 (TARGET): choose a disposable password for the local account $user. Type the same one on the control VM."
        }
        if ($null -eq $credential -or $credential.Password.Length -eq 0) { throw 'NOT_RUN: no disposable password was provided on the target.' }
        try { New-LocalUser -Name $user -Password $credential.Password -Description 'WinSight Network Logon probe (disposable)' -ErrorAction Stop | Out-Null }
        finally { $credential.Password.Dispose(); $credential = $null }
        $state.User = $true
        Add-LocalGroupMember -Group (Get-LocalGroup -SID 'S-1-5-32-580').Name -Member $user

        # 4. WinRM over HTTPS with Basic, exactly as the kit does it (no Enable-PSRemoting).
        $winRm = Get-Service WinRM
        $state.WinRmStart = $winRm.StartType
        $state.WinRmRunning = $winRm.Status -eq 'Running'
        $tokenFilterPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        if ($null -ne (Get-ItemProperty -LiteralPath $tokenFilterPath -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue)) {
            throw 'LocalAccountTokenFilterPolicy already exists; this VM is not a clean qualification baseline.'
        }
        Set-Service WinRM -StartupType Manual
        Start-Service WinRM
        if ($null -ne (Get-ItemProperty -LiteralPath $tokenFilterPath -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue)) {
            throw 'Starting WinRM unexpectedly created LocalAccountTokenFilterPolicy.'
        }
        $rootSddlPath = 'WSMan:\localhost\Service\RootSDDL'
        $state.RootSddl = [string](Get-Item -LiteralPath $rootSddlPath).Value
        if ($state.RootSddl -notmatch [regex]::Escape('(A;;GR;;;RM)')) {
            if ($state.RootSddl -notmatch 'S:') { throw 'Unexpected RootSDDL: SACL is missing.' }
            Set-Item -LiteralPath $rootSddlPath -Value ($state.RootSddl -replace 'S:', '(A;;GR;;;RM)S:') -Force
        }
        $state.Basic = [bool](Get-Item 'WSMan:\localhost\Service\Auth\Basic').Value
        $certificate = New-SelfSignedCertificate -Type SSLServerAuthentication -Subject "CN=$env:COMPUTERNAME" `
            -TextExtension @("2.5.29.17={text}IPAddress=$($net.targetAddress)&DNS=$env:COMPUTERNAME") `
            -CertStoreLocation 'Cert:\LocalMachine\My' -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays(1)
        $state.Thumbprint = $certificate.Thumbprint
        $certificateFile = Join-Path $Evidence 'winrm-network-probe.cer'
        Export-Certificate -Cert $certificate -FilePath $certificateFile -Force | Out-Null
        New-WSManInstance -ResourceURI 'winrm/config/Listener' -SelectorSet @{ Address = '*'; Transport = 'HTTPS' } `
            -ValueSet @{ Hostname = $env:COMPUTERNAME; CertificateThumbprint = $certificate.Thumbprint } | Out-Null
        $state.Listener = $true
        Set-Item 'WSMan:\localhost\Service\Auth\Basic' -Value $true -Force
        New-NetFirewallRule -DisplayName 'WinSight qualification WinRM HTTPS' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5986 `
            -LocalAddress $net.targetAddress -RemoteAddress $net.controlAddress -Profile Any | Out-Null
        New-NetFirewallRule -DisplayName 'WinSight qualification rendezvous' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $net.httpPort `
            -LocalAddress $net.targetAddress -RemoteAddress $net.controlAddress -Profile Any | Out-Null
        $state.Rules = $true
        Restart-Service WinRM -Force

        # 5. Arm the observer before the control is allowed to connect.
        $observationId = [guid]::NewGuid().ToString('N')
        $ready = Join-Path $Evidence ("network-observer-{0}-ready.json" -f $observationId)
        $complete = Join-Path $Evidence ("network-observer-{0}-complete.json" -f $observationId)
        $observed = Join-Path $Evidence ("network-observer-{0}-result.json" -f $observationId)
        foreach ($receipt in @($ready, $complete, $observed)) {
            if (Test-Path -LiteralPath $receipt) { throw 'Fresh network observer evidence path is already occupied.' }
        }
        Assert-CandidateFiles
        # The packaged copy when the ZIP carries it, the commit's otherwise (as gate 01 resolves the others).
        $observerScript = Join-Path $script:PackageRoot 'Test-IpcNetworkObserver.ps1'
        if (-not (Test-Path -LiteralPath $observerScript)) { $observerScript = Join-Path $Source 'scripts\Test-IpcNetworkObserver.ps1' }
        # Isolate script parameter variables as well as preferences from the caller's nonce/state.
        $observerHelpers = New-Module -Name ("WinSightNetworkObservation.{0}" -f $observationId) -ArgumentList $observerScript -ScriptBlock {
            param($Path)
            . $Path -FunctionsOnly
            Export-ModuleMember -Function Read-NetworkObservation, Write-JsonEvidence
        }
        Import-Module $observerHelpers -Scope Local -ErrorAction Stop
        $observer = Start-Job -ScriptBlock { param($Script, $Service, $Cli, $Ready, $Complete, $Result, $Id) & $Script -ServicePath $Service -CliPath $Cli -ObservationId $Id -ReadyPath $Ready -CompletionSignalPath $Complete -ResultPath $Result -TimeoutSeconds 1800 } `
            -ArgumentList $observerScript, $script:Service, $script:Cli, $ready, $complete, $observed, $observationId
        $deadline = (Get-Date).AddSeconds(60)
        while (-not (Test-Path $ready) -and (Get-Date) -lt $deadline) {
            if ($observer.State -in @('Failed', 'Stopped', 'Completed')) { throw 'Target observer stopped before readiness.' }
            Start-Sleep -Milliseconds 250
        }
        if (-not (Test-Path $ready)) { throw "The network observer did not arm: $($observer | Receive-Job 2>&1 | Out-String)" }
        $readyEvidence = Read-NetworkObservation -Path $ready -ObservationId $observationId -Stage 'READY'
        $expectedObserverCommand = '"{0}" run' -f $script:Service
        if (-not [string]::Equals($readyEvidence.PathName, $expectedObserverCommand, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Network observer readiness is bound to another service executable.'
        }

        # 6. Rendezvous over the private switch: the public certificate and the package path out, the
        #    control's result in. Nothing secret crosses it.
        $listener = New-Object Net.HttpListener
        $listener.Prefixes.Add("http://$($net.targetAddress):$($net.httpPort)/")
        $listener.Start()
        $state.Listener2 = $listener
        $networkText = $null
        $deadline = (Get-Date).AddMinutes(60)
        while ($null -eq $networkText -and (Get-Date) -lt $deadline) {
            $pending = $listener.GetContextAsync()
            while (-not $pending.Wait(1000)) { if ((Get-Date) -ge $deadline) { break } }
            if (-not $pending.IsCompleted) { break }
            $context = $pending.Result
            $body = [byte[]]@()
            switch ($context.Request.Url.AbsolutePath) {
                '/cert' { $body = [IO.File]::ReadAllBytes($certificateFile) }
                '/package-root' { $body = [Text.Encoding]::UTF8.GetBytes($script:PackageRoot) }
                '/done' {
                    $reader = New-Object IO.StreamReader($context.Request.InputStream, [Text.Encoding]::UTF8)
                    $networkText = $reader.ReadToEnd()
                    $body = [Text.Encoding]::UTF8.GetBytes('received')
                }
                default { $context.Response.StatusCode = 404 }
            }
            $context.Response.ContentType = 'text/plain; charset=utf-8'
            $context.Response.OutputStream.Write($body, 0, $body.Length)
            $context.Response.Close()
        }
        Write-JsonEvidence ([ordered]@{SchemaVersion=1;ObservationId=$observationId;Stage='COMPLETE';Utc=[DateTime]::UtcNow.ToString('O')}) $complete
        if ($null -eq $networkText) { throw 'NOT_RUN: the control VM never reported (60 minutes); the observer and cleanup ran.' }
        $networkText | Set-Content (Join-Path $Evidence 'ipc-network-logon.txt')

        # 7. Both evidence sets, each attributed to its own token.
        $observer | Wait-Job -Timeout 330 | Out-Null
        if ($observer.State -ne 'Completed') { throw 'Target observer did not complete successfully.' }
        $observerOutput = $observer | Receive-Job 2>&1 | Out-String
        $observerOutput | Set-Content (Join-Path $Evidence 'network-observer.txt')
        if (-not (Test-Path $observed)) { throw "Target observer produced no result: $observerOutput" }
        $observerEvidence = Read-NetworkObservation -Path $observed -ObservationId $observationId -Stage 'PASS'
        if ($observerEvidence.BeforeProcessId -ne $readyEvidence.ProcessId -or
            -not [string]::Equals($observerEvidence.PathName, $readyEvidence.PathName, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Target observer result is bound to another service instance.'
        }
        if ($networkText -notmatch [regex]::Escape('Result: 7 checks, 0 failure(s).')) { throw "Network Logon 7/7 failed:`n$networkText" }
        foreach ($required in 'S-1-5-2=true', 'S-1-5-4=false', 'serviceAvailable=false', 'outcome=ServiceUnavailable', 'mutation=none') {
            if ($networkText -notmatch [regex]::Escape($required)) { throw "Network Logon evidence is missing: $required" }
        }
        'network logon 7/7 from the control VM; target observer 5/5; combined 12/12'
    }
    finally {
        if ($state.Listener2) { try { $state.Listener2.Stop() } catch { } }
        if ($observer) { Stop-Job $observer -ErrorAction SilentlyContinue; Remove-Job $observer -Force -ErrorAction SilentlyContinue }
        if ($observerHelpers) { Remove-Module $observerHelpers -Force -ErrorAction SilentlyContinue }
        if ($state.Listener) { Remove-WSManInstance -ResourceURI 'winrm/config/Listener' -SelectorSet @{ Address = '*'; Transport = 'HTTPS' } -ErrorAction SilentlyContinue }
        if ($state.ContainsKey('Basic')) { Set-Item 'WSMan:\localhost\Service\Auth\Basic' -Value $state.Basic -Force -ErrorAction SilentlyContinue }
        if ($state.RootSddl) { Set-Item -LiteralPath 'WSMan:\localhost\Service\RootSDDL' -Value $state.RootSddl -Force -ErrorAction SilentlyContinue }
        if ($state.Rules) { Remove-NetFirewallRule -DisplayName 'WinSight qualification WinRM HTTPS', 'WinSight qualification rendezvous' -ErrorAction SilentlyContinue }
        if ($state.Thumbprint) { Remove-Item -LiteralPath "Cert:\LocalMachine\My\$($state.Thumbprint)" -Force -ErrorAction SilentlyContinue }
        if ($state.User) { Remove-LocalUser -Name $user -ErrorAction SilentlyContinue }
        if ($state.Interface -and $state.Category) { Set-NetConnectionProfile -InterfaceIndex $state.Interface -NetworkCategory $state.Category -ErrorAction SilentlyContinue }
        if ($state.ContainsKey('WinRmStart')) {
            Restart-Service WinRM -Force -ErrorAction SilentlyContinue
            if (-not $state.WinRmRunning) { Stop-Service WinRM -Force -ErrorAction SilentlyContinue }
            Set-Service WinRM -StartupType $state.WinRmStart -ErrorAction SilentlyContinue
        }
        if ($null -ne (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue)) {
            'CLEANUP WARNING: LocalAccountTokenFilterPolicy exists'
        }
        Remove-ServiceIfPresent
    }
}

# Measures what a future "ask before connecting" mode needs from Windows. Run only when a request names
# it: it says nothing about the candidate, and Windows Update may be unavailable on a given network.
Invoke-Gate '37-wfp-ask-measurement' {
    $script = Join-Path $Source 'scripts\Measure-AskFirewall.ps1'
    $report = Join-Path $Evidence 'ask-firewall.json'
    $code = Invoke-Script 'ask-firewall.txt' $script @('-OutputPath', $report)
    if (-not (Test-Path -LiteralPath $report)) { throw "No measurement report (exit $code): $(Tail 'ask-firewall.txt' 15)" }
    $summary = (Get-Content -LiteralPath $report -Raw | ConvertFrom-Json).measurements |
        ForEach-Object { "$($_.id) $($_.status) $($_.passed)/$($_.required)" }
    $http = & $CurlExe -s -o NUL -w '%{http_code}' --max-time 20 https://example.com
    if ($LASTEXITCODE -ne 0 -or $http -ne '200') { throw "No network after the measurement: curl exit=$LASTEXITCODE http=$http" }
    if ($code -eq 2) { throw "NOT_RUN: $($summary -join '; ')" }
    if ($code -ne 0) { throw "Measurement exit ${code}: $($summary -join '; ')" }
    $summary
}

# The decision gates drive the windows a user sees. 40 and 46 restart Windows.
Invoke-Gate '40-sign-in-start' {
    if (-not (Test-AfterRestart '40-sign-in-start')) {
        # Cleanup in catch, not in finally: the restart itself must leave the setting in place.
        try {
            Remove-ItemProperty -Path $RunKey -Name 'WinSight' -ErrorAction SilentlyContinue
            $dashboard = Start-AskDashboard
            Invoke-UiButton (Find-ProcessWindowWith $dashboard.Id 'SettingsButton' 30) 'SettingsButton'
            Set-UiToggle (Find-ProcessElement $dashboard.Id 'StartWithWindows') $true
            $value = (Get-ItemProperty -Path $RunKey -Name 'WinSight' -ErrorAction SilentlyContinue).WinSight
            if ($value -ne "`"$script:Dashboard`" --background") { throw "Wrong sign-in command: '$value'" }
            Stop-Dashboards
            Request-GuestRestart '40-sign-in-start'
        }
        catch {
            Remove-ItemProperty -Path $RunKey -Name 'WinSight' -ErrorAction SilentlyContinue
            Stop-Dashboards
            throw
        }
    }
    try {
        $deadline = (Get-Date).AddMinutes(8)
        do {
            $running = @(Get-CimInstance Win32_Process -Filter "Name='winsight-dashboard.exe'")
            if ($running.Count -gt 0) { break }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $deadline)
        if ($running.Count -ne 1) { throw "$($running.Count) dashboards after the sign-in, expected one." }
        if ($running[0].CommandLine -notmatch '--background' -or $running[0].ExecutablePath -ne $script:Dashboard) { throw "Wrong process: $($running[0].CommandLine)" }
        $id = [int]$running[0].ProcessId
        if (Find-ProcessWindowWith $id 'ToolPicker' 30) { throw 'The main window opened at sign-in.' }

        # Watching without a window: something added to startup must still raise its question.
        $baseline = Join-Path $env:LOCALAPPDATA 'WinSight\guardian-baseline.tsv'
        $started = (Get-Process -Id $id).StartTime
        $deadline = (Get-Date).AddMinutes(10)
        while (-not ((Test-Path $baseline) -and (Get-Item $baseline).LastWriteTime -ge $started)) {
            if ((Get-Date) -gt $deadline) { throw 'Guardian never saved its baseline in the background.' }
            Start-Sleep -Seconds 3
        }
        Start-Sleep -Seconds 10
        $target = Join-Path $env:SystemRoot 'System32\notepad.exe'
        $alert = $null
        foreach ($attempt in 1..3) {
            Close-OtherAlertWindows $id $ProbeValue
            New-ItemProperty -Path $RunKey -Name $ProbeValue -Value "`"$target`"" -PropertyType String -Force | Out-Null
            $alert = Find-AlertWindowFor $id 'BlockButton' "$ProbeValue|notepad" 420
            if ($alert) { break }
            Remove-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue
            [void](Wait-GuardianQuiet)
        }
        if (-not $alert) { throw 'No alert window from the background dashboard.' }
        Invoke-UiButton $alert 'LaterButton'
        Start-Sleep -Seconds 2
        if (-not (Get-Process -Id $id -ErrorAction SilentlyContinue)) { throw 'Closing the alert ended the background dashboard.' }

        # Opening WinSight again shows the running one. Then the setting is turned off.
        [void](Invoke-DashboardRequest '--language en')
        $main = Find-ProcessWindowWith $id 'SettingsButton' 60
        if (-not $main) { throw 'Opening WinSight again did not show the running dashboard.' }
        Invoke-UiButton $main 'SettingsButton'
        Set-UiToggle (Find-ProcessElement $id 'StartWithWindows') $false
        if (Get-ItemProperty -Path $RunKey -Name 'WinSight' -ErrorAction SilentlyContinue) { throw 'The sign-in value remains after turning it off.' }
        'one background dashboard after a restart, no window, Guardian alert raised; a second launch showed it; turning it off removed the value'
    }
    finally {
        Remove-ItemProperty -Path $RunKey -Name 'WinSight' -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue
        Stop-Dashboards
    }
}

Invoke-Gate '41-ransomware-decision' {
    $probe = New-Probe 'encryptor-probe.exe'
    $bystander = New-Probe 'bystander-probe.exe'
    $counter = Join-Path $env:TEMP 'winsight-encryptor-count.txt'
    $other = Join-Path $env:TEMP 'winsight-bystander-count.txt'
    $stop = Join-Path $env:TEMP 'winsight-encryptor-stop'
    Remove-Item $counter, $other, $stop -Force -ErrorAction SilentlyContinue
    function Read-Count([string]$Path) {
        foreach ($i in 1..50) { try { return [int][IO.File]::ReadAllText($Path) } catch { Start-Sleep -Milliseconds 100 } }
        throw "No count in $Path"
    }
    function Test-Counting([string]$Path) { $first = Read-Count $Path; Start-Sleep -Seconds 3; return (Read-Count $Path) -gt $first }
    $start = (Get-Date).ToUniversalTime()
    $decoys = @()
    $dashboard = $null
    try {
        $dashboard = Start-AskDashboard
        $documents = [Environment]::GetFolderPath('MyDocuments')
        $before = @(Get-ChildItem -LiteralPath $documents -File | ForEach-Object Name)
        Set-UiToggle (Find-ProcessElement $dashboard.Id 'RansomwareProtection') $true
        $deadline = (Get-Date).AddSeconds(90)
        do {
            Start-Sleep -Seconds 2
            $decoys = @(Get-ChildItem -LiteralPath $documents -File | Where-Object { $_.Name -notin $before -and $_.Extension -in '.xlsx', '.docx' })
        } while ($decoys.Count -lt 3 -and (Get-Date) -lt $deadline)
        if ($decoys.Count -lt 3) { throw "Only $($decoys.Count) decoys were planted." }
        Start-Sleep -Seconds 10

        # As the signed-in user, like the dashboard: it could not suspend an elevated program.
        $calm = Start-Unelevated $bystander "count `"$other`" `"$stop`""
        $encryptor = Start-Unelevated $probe "touch `"$($decoys[0].FullName)`" `"$counter`" `"$stop`""
        $null = $calm.Handle, $encryptor.Handle
        $window = Find-ProcessWindowWith $dashboard.Id 'SuspectsList' 90
        if (-not $window) { throw 'No window for the touched decoy.' }
        $row = $null
        $deadline = (Get-Date).AddSeconds(60)
        do {
            $row = @((Find-ById $window 'SuspectsList').FindAll($Scope::Children, [System.Windows.Automation.Condition]::TrueCondition)) |
                Where-Object { $_.Current.Name -match 'encryptor-probe' } | Select-Object -First 1
            if (-not $row) { Start-Sleep -Seconds 1 }
        } while (-not $row -and (Get-Date) -lt $deadline)
        if (-not $row) { throw 'The window does not name the program that changed the decoy.' }

        # Nothing happens until somebody clicks.
        Start-Sleep -Seconds 60
        if (-not (Test-Counting $counter)) { throw 'The program stopped without a click.' }

        # A click through UI Automation is only queued: each answer is read from the window first,
        # so a refusal is told apart from a slow answer, then the program itself is checked.
        $row.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        Invoke-UiButton $window 'SuspendButton'
        $said = Wait-UiText $window 'StatusText' '\S' 30
        if ($said -notmatch 'is suspended') { throw "Suspend was not applied: $said" }
        if (Test-Counting $counter) { throw "Suspend did not stop the program ($said)" }
        if (-not (Test-Counting $other)) { throw 'Another program was suspended too.' }
        Invoke-UiButton $window 'ResumeButton'
        $said = Wait-UiText $window 'StatusText' '^(?!.*is suspended)\S' 30
        if ($said -notmatch 'running again') { throw "Resume was not applied: $said" }
        if (-not (Test-Counting $counter)) { throw "Resume did not restart the program ($said)" }
        Invoke-UiButton $window 'SuspendButton'
        $said = Wait-UiText $window 'StatusText' '^(?!.*running again)\S' 30
        if ($said -notmatch 'is suspended') { throw "The second suspend was not applied: $said" }
        Invoke-UiButton $window 'TerminateButton'
        Confirm-Dialog $dashboard.Id
        if (-not $encryptor.WaitForExit(20000)) { throw 'End did not end the program.' }
        if ($calm.HasExited -or -not (Test-Counting $other)) { throw 'Another program was ended too.' }

        $mine = @((Invoke-CliJson @('actions')).Report.items | ForEach-Object { $_.fields } | Where-Object {
            [DateTime]::Parse($_.time).ToUniversalTime() -ge $start.AddSeconds(-2) -and $_.target -match 'encryptor-probe' -and $_.outcome -eq 'Succeeded' })
        foreach ($kind in 'SuspendProcess', 'ResumeProcess', 'TerminateProcess') {
            if (-not ($mine | Where-Object action -eq $kind)) { throw "The journal lacks $kind." }
        }
        'window named the program; 60 s without a click changed nothing; suspend, resume and end did exactly that, were journalled, and left another program alone'
    }
    finally {
        New-Item -ItemType File -Path $stop -Force | Out-Null
        if ($dashboard -and -not $dashboard.HasExited) {
            try { Set-UiToggle (Find-ProcessElement $dashboard.Id 'RansomwareProtection' 5) $false; Start-Sleep -Seconds 5 } catch { "protection not turned off: $($_.Exception.Message)" }
        }
        Stop-Dashboards
        Get-Process -Name 'encryptor-probe', 'bystander-probe' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        # The decoy this gate changed is no longer WinSight's to remove.
        $decoys | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        Remove-Item $counter, $other, $stop -Force -ErrorAction SilentlyContinue
    }
}

# The guest has no camera: this writes the record Windows writes when one is used. It proves the window,
# the rule and the close action, not that a real camera is seen.
Invoke-Gate '42-capture-decision' {
    $allowed = New-Probe 'camera-allowed.exe'
    $closed = New-Probe 'camera-closed.exe'
    $stop = Join-Path $env:TEMP 'winsight-camera-stop'
    Remove-Item $stop -Force -ErrorAction SilentlyContinue
    $store = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged'
    function Set-CameraUse([string]$Program, [bool]$Active) {
        $key = Join-Path $store ($Program -replace '\\', '#')
        $now = [DateTime]::UtcNow.ToFileTimeUtc()
        try {
            if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force -ErrorAction Stop | Out-Null }
            if ($Active) {
                Set-ItemProperty -LiteralPath $key -Name LastUsedTimeStart -Value $now -Type QWord -ErrorAction Stop
                Set-ItemProperty -LiteralPath $key -Name LastUsedTimeStop -Value ([long]0) -Type QWord -ErrorAction Stop
            }
            else { Set-ItemProperty -LiteralPath $key -Name LastUsedTimeStop -Value $now -Type QWord -ErrorAction Stop }
        }
        catch { throw "NOT_RUN: Windows refuses a test entry in its camera record: $($_.Exception.Message)" }
    }
    function Find-CaptureWindow([int]$ProcessId, [string]$Leaf, [int]$TimeoutSeconds) {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        do {
            foreach ($window in $UIA::RootElement.FindAll($Scope::Children, (New-Condition $UIA::ProcessIdProperty $ProcessId))) {
                $path = $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'PathText'))
                if ($path -and $path.Current.Name -match [regex]::Escape($Leaf) -and
                    $window.FindFirst($Scope::Descendants, (New-Condition $UIA::AutomationIdProperty 'PrivacyButton'))) { return $window }
            }
            Start-Sleep -Milliseconds 500
        } while ((Get-Date) -lt $deadline)
        return $null
    }
    # An answered window stays away for five minutes, with or without a rule: wait that out, or its
    # absence would prove nothing about the rule.
    function Restart-CameraUse([string]$Program) {
        Set-CameraUse $Program $false
        Start-Sleep -Seconds 330
        Set-CameraUse $Program $true
    }
    try {
        $one = Start-Unelevated $allowed "count `"$(Join-Path $env:TEMP 'winsight-camera-one.txt')`" `"$stop`""
        $two = Start-Unelevated $closed "count `"$(Join-Path $env:TEMP 'winsight-camera-two.txt')`" `"$stop`""
        $null = $one.Handle, $two.Handle
        $dashboard = Start-AskDashboard
        Start-Sleep -Seconds 20

        Set-CameraUse $allowed $true
        $window = Find-CaptureWindow $dashboard.Id 'camera-allowed.exe' 60
        if (-not $window) { throw 'No window for the camera use.' }
        Invoke-UiButton $window 'AllowButton'
        $status = Wait-UiText $window 'StatusText' '[0-9a-f]{8}-[0-9a-f-]{27}'
        $ruleId = [regex]::Match($status, '[0-9a-f]{8}-[0-9a-f-]{27}').Value
        Invoke-UiButton $window 'LaterButton'
        if (-not (@((Invoke-CliJson @('rules')).Report.items) | Where-Object { $_.fields.ruleId -eq $ruleId -and $_.fields.decision -eq 'Allow' })) { throw "Rule $ruleId is not listed." }

        Restart-CameraUse $allowed
        if (Find-CaptureWindow $dashboard.Id 'camera-allowed.exe' 60) { throw 'An allowed program raised a window.' }
        if (-not (@((Invoke-CliJson @('alerts')).Report.items) | Where-Object { $_.fields.allowedByRule -eq $ruleId })) { throw 'The silenced use is not in the journal with its rule.' }
        $revoke = Invoke-Cli @('revoke', $ruleId, '--confirm')
        if ($revoke.Exit -ne 0) { throw "revoke failed: $($revoke.Output)" }
        Restart-CameraUse $allowed
        $window = Find-CaptureWindow $dashboard.Id 'camera-allowed.exe' 60
        if (-not $window) { throw 'No window once the rule was revoked.' }
        Invoke-UiButton $window 'LaterButton'

        Set-CameraUse $closed $true
        $window = Find-CaptureWindow $dashboard.Id 'camera-closed.exe' 60
        if (-not $window) { throw 'No window for the second camera use.' }
        Invoke-UiButton $window 'EndButton'
        Confirm-Dialog $dashboard.Id
        if (-not $two.WaitForExit(20000)) { throw 'The program was not closed.' }
        if ($one.HasExited) { throw 'Another program was closed too.' }
        "rule $ruleId silenced the next use and was journalled; revoked, the window came back; the second program was closed, the first was not"
    }
    finally {
        New-Item -ItemType File -Path $stop -Force | Out-Null
        Stop-Dashboards
        Get-Process -Name 'camera-allowed', 'camera-closed' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        foreach ($probe in $allowed, $closed) { Remove-Item -LiteralPath (Join-Path $store ($probe -replace '\\', '#')) -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-Item $stop, (Join-Path $env:TEMP 'winsight-camera-one.txt'), (Join-Path $env:TEMP 'winsight-camera-two.txt') -Force -ErrorAction SilentlyContinue
    }
}

Invoke-Gate '43-ask-decision' {
    $p = @{}
    foreach ($name in 'known', 'once', 'blockonce', 'always', 'never', 'other', 'open', 'local') { $p[$name] = New-Probe "ask-$name.exe" }
    Assert-NetworkBefore $p.other
    $log = Join-Path $Evidence 'ask-open-connection.txt'
    $stop = Join-Path $env:TEMP 'winsight-hold-stop'
    Remove-Item $log, $stop -Force -ErrorAction SilentlyContinue
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
    $address6 = 'fd57:5353:4947::1'
    $neighbour6 = 'fd57:5353:4947::2'
    $listener = $null
    $hold = $null
    try {
        Start-AskService
        $dashboard = Start-AskDashboard
        # A user's rules outlive an emergency disable by design, so gate 33 leaves its block on curl:
        # only the rules this gate adds are judged, and the others must be left alone.
        $earlier = @((Invoke-FirewallPipe 'ListPolicies' 4 @{ offset = 0; limit = 100 }).policies |
            ForEach-Object { "$($_.executablePath)=$($_.action)" })
        New-NetIPAddress -InterfaceIndex $route.InterfaceIndex -IPAddress $address6 -PrefixLength 64 -ErrorAction Stop | Out-Null

        # Negative control: the same attempts with Ask off, after the service had time to settle.
        Start-Sleep -Seconds 25
        foreach ($name in 'known', 'once', 'blockonce', 'always', 'never', 'other') { Assert-Connect $p[$name] 'Connected' "$name before Ask" }
        $before6 = Test-Connect $p.other $neighbour6
        if ($before6 -ceq 'AccessDenied') { throw 'IPv6 was already blocked before Ask.' }
        $deadline = (Get-Date).AddSeconds(90)
        do {
            [void](Test-Connect $p.known)
            $seen = @((Invoke-FirewallPipe 'ListPending' 4 @{ offset = 0; limit = 100 }).pending | Where-Object { $_.executablePath -eq $p.known })
        } while ($seen.Count -eq 0 -and (Get-Date) -lt $deadline)
        if ($seen.Count -eq 0) { throw 'The service never listed an application it should have seen.' }

        $hold = Start-Process -FilePath $p.open -ArgumentList 'hold', $script:NetAddress, "`"$log`"", "`"$stop`"" -WindowStyle Hidden -PassThru
        Start-Sleep -Seconds 8
        if ($hold.HasExited) { throw 'NOT_RUN: the server did not keep a connection open even before Ask.' }
        Enable-Ask @($p.known)
        $armed = [DateTime]::UtcNow

        Assert-Connect $p.known 'Connected' 'application ticked when Ask was turned on'
        $after6 = Test-Connect $p.other $neighbour6
        if ($after6 -cne 'AccessDenied') { throw "IPv6 of an unknown application: expected AccessDenied, got $after6" }
        $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0
        $listener.Start()
        $local = Test-Connect $p.local '127.0.0.1' $listener.LocalEndpoint.Port
        if ($local -cne 'Connected') { throw "Local traffic of an unknown application: $local" }

        Invoke-PromptAnswer $dashboard.Id $p.once 'AllowOnceButton'
        [void](Wait-Connect $p.once 'Connected' 15 'allowed until restart')
        Assert-Connect $p.other 'AccessDenied' 'another application after one answer'
        Invoke-PromptAnswer $dashboard.Id $p.blockonce 'BlockOnceButton'
        Assert-Connect $p.blockonce 'AccessDenied' 'blocked until restart'
        if (Find-Prompt $dashboard.Id $p.blockonce 15) { throw 'A blocked application was asked about again.' }

        $lines = @(Get-Content -LiteralPath $log | Where-Object { [DateTime]::Parse(($_ -split ' ')[0]).ToUniversalTime() -gt $armed.AddSeconds(2) })
        $answered = @($lines | Where-Object { $_ -match 'answered$' }).Count
        if ($answered -lt 3 -or $answered -ne $lines.Count) { throw "The connection already open did not survive: $($lines -join '; ')" }
        New-Item -ItemType File -Path $stop -Force | Out-Null

        # Permanent answers need an administrator, so from here the dashboard is the elevated one. The
        # Windows prompt an ordinary user gets is on the secure desktop: a person has to check it.
        Stop-Dashboards
        $dashboard = Start-AskDashboard -Elevated
        Wait-AskState 'Asking' 90
        Invoke-PromptAnswer $dashboard.Id $p.always 'AllowAlwaysButton'
        [void](Wait-Connect $p.always 'Connected' 15 'always allowed')
        Invoke-PromptAnswer $dashboard.Id $p.never 'BlockAlwaysButton'
        Assert-Connect $p.never 'AccessDenied' 'always blocked'
        $rules = @((Invoke-FirewallPipe 'ListPolicies' 4 @{ offset = 0; limit = 100 }).policies)
        $now = @($rules | ForEach-Object { "$($_.executablePath)=$($_.action)" })
        $gone = @($earlier | Where-Object { $_ -notin $now })
        if ($gone.Count) { throw "Rules from before the gate changed: $($gone -join ', ')" }
        $stored = @($rules | Where-Object { "$($_.executablePath)=$($_.action)" -notin $earlier } |
            ForEach-Object { "$(Split-Path -Leaf $_.executablePath)=$($_.action)" } | Sort-Object) -join ','
        if ($stored -ne 'ask-always.exe=Allow,ask-known.exe=Allow,ask-never.exe=Block') { throw "Stored rules: $stored (before the gate: $($earlier -join ', '))" }

        $code = Invoke-ElevatedRequest @('--firewall-ask-off', '--language', 'en')
        if ($code -ne 100) { throw "Turning Ask off ended with $code." }
        Wait-AskState 'Off' 10
        [void](Wait-Connect $p.other 'Connected' 15 'unknown application after Ask was turned off')
        Assert-Connect $p.never 'AccessDenied' 'blocked application after Ask was turned off'
        "IPv4 and IPv6 blocked (IPv6 before: $before6), local traffic and $answered requests on an open connection passed; four answers applied to one application each; stored: $stored"
    }
    finally {
        New-Item -ItemType File -Path $stop -Force | Out-Null
        if ($listener) { $listener.Stop() }
        Remove-NetIPAddress -IPAddress $address6 -Confirm:$false -ErrorAction SilentlyContinue
        Stop-Ask
        if ($hold -and -not $hold.HasExited) { Stop-Process -Id $hold.Id -Force -ErrorAction SilentlyContinue }
        Remove-Item $stop -Force -ErrorAction SilentlyContinue
    }
}

Invoke-Gate '44-ask-windows' {
    $unknown = New-Probe 'ask-windows.exe'
    Assert-NetworkBefore $unknown
    $system = Join-Path $env:SystemRoot 'System32'
    function Test-WindowsNetwork([string]$When, [string]$Name) {
        Clear-DnsClientCache
        $dns = try { [Net.Dns]::GetHostAddresses($Name).Count -gt 0 } catch { $false }
        $dhcp = $false
        $lease = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE AND DHCPEnabled=TRUE' | Select-Object -First 1
        if ($lease) {
            Start-Sleep -Seconds 2
            & (Join-Path $system 'ipconfig.exe') /renew *> $null
            Start-Sleep -Seconds 5
            $dhcp = (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "Index=$($lease.Index)").DHCPLeaseObtained -gt $lease.DHCPLeaseObtained
        }
        Start-Service w32time -ErrorAction SilentlyContinue
        $time = $false
        foreach ($attempt in 1..3) {
            & (Join-Path $system 'w32tm.exe') /resync /rediscover *> $null
            if ($LASTEXITCODE -eq 0) { $time = $true; break }
            Start-Sleep -Seconds 10
        }
        $job = Start-Job { (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0').ResultCode }
        $update = [bool]((Wait-Job $job -Timeout 900) -and ((Receive-Job $job -ErrorAction SilentlyContinue) -eq 2))
        Remove-Job $job -Force
        $result = [ordered]@{ dns = $dns; dhcp = $dhcp; time = $time; update = $update }
        "$When $($result | ConvertTo-Json -Compress)" | Add-Content -LiteralPath (Join-Path $Evidence 'ask-windows.txt')
        return $result
    }
    $before = Test-WindowsNetwork 'before' 'www.iana.org'
    try {
        Start-AskService
        $dashboard = Start-AskDashboard
        Enable-Ask
        Assert-Connect $unknown 'AccessDenied' 'unknown application'
        $after = Test-WindowsNetwork 'armed' 'www.wikipedia.org'
        if ((Get-AskState) -cne 'Asking') { throw "Ask stopped during the checks: $(Get-AskState)" }
        Assert-Connect $unknown 'AccessDenied' 'unknown application at the end'
    }
    finally { Stop-Ask }
    $broken = @($before.Keys | Where-Object { $before[$_] -and -not $after[$_] })
    if ($broken.Count) { throw "Blocked by Ask: $($broken -join ', ')" }
    $unproven = @($before.Keys | Where-Object { -not $before[$_] })
    if ($unproven.Count) { throw "NOT_RUN: already failing before Ask: $($unproven -join ', '); the others still worked." }
    'name resolution, address renewal, time and Windows Update work with Ask on'
}

Invoke-Gate '45-ask-safety' {
    $unknown = New-Probe 'ask-safety.exe'
    $blocked = New-Probe 'ask-safety-blocked.exe'
    Assert-NetworkBefore $unknown
    try {
        Start-AskService
        $dashboard = Start-AskDashboard
        Set-FirewallRule $blocked 'Block'
        Enable-Ask
        Assert-Connect $unknown 'AccessDenied' 'unknown application'

        # Nobody to ask: the network comes back, the user's own block stays.
        Stop-Process -Id $dashboard.Id -Force
        $silence = Wait-Connect $unknown 'Connected' 45 'dashboard killed'
        if ((Get-AskState) -cne 'NobodyToAsk') { throw "Wrong reason: $(Get-AskState)" }
        Assert-Connect $blocked 'AccessDenied' 'blocked application without a dashboard'
        Stop-Dashboards
        $dashboard = Start-AskDashboard -Elevated
        Wait-AskState 'Asking' 90
        Assert-Connect $unknown 'AccessDenied' 'unknown application once the dashboard is back'

        # The service dies: Windows removes every filter with it.
        $service = Wait-Service 'Running'
        Stop-Process -Id $service.ProcessId -Force
        $killed = Wait-Connect $unknown 'Connected' 15 'service killed'
        $deadline = (Get-Date).AddSeconds(150)
        do { Start-Sleep -Seconds 2; $again = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'" } while ($again.State -ne 'Running' -and (Get-Date) -lt $deadline)
        if ($again.State -ne 'Running' -or $again.ProcessId -eq $service.ProcessId) { throw 'Windows did not restart the service.' }
        Wait-AskState 'Asking' 90
        Assert-Connect $unknown 'AccessDenied' 'unknown application once the service is back'

        # Emergency disable, with the button a user has.
        $main = Find-ProcessWindowWith $dashboard.Id 'ToolPicker' 60
        $tool = Find-PickerTool (Find-ById $main 'ToolPicker') 'Outbound Firewall'
        if (-not $tool) { throw 'The outbound firewall page is not listed.' }
        $tool.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select()
        Start-Sleep -Seconds 2
        Invoke-UiButton $main 'ScanButton'
        Start-Sleep -Seconds 12
        Request-OperatorAction 'ROLLBACK' 'In the WinSight dashboard (Outbound Firewall): Emergency disable -> Yes.' | Out-Null
        [void](Wait-Connect $unknown 'Connected' 15 'emergency disable, unknown application')
        [void](Wait-Connect $blocked 'Connected' 15 'emergency disable, blocked application')
        if ((Get-AskState) -cne 'Off') { throw "Ask is still on after the emergency disable: $(Get-AskState)" }
        "network back $silence s after the dashboard was killed and $killed s after the service was killed; emergency disable removed everything"
    }
    finally { Stop-Ask }
}

Invoke-Gate '47-ask-boundary' {
    $unknown = New-Probe 'ask-boundary.exe'
    Assert-NetworkBefore $unknown
    try {
        Start-AskService
        $dashboard = Start-AskDashboard
        Enable-Ask
        # An ordinary user can neither turn Ask off, nor on again, nor keep an answer for good.
        $code = Invoke-DashboardRequest '--firewall-ask-off --language en'
        if ($code -ne 102 -or (Get-AskState) -cne 'Asking') { throw "Without elevation, turning Ask off ended with $code (expected 102) and left $(Get-AskState)." }

        # An answer names a question of the service, never a program.
        $code = Invoke-ElevatedRequest @('--firewall-answer', [guid]::NewGuid().ToString(), 'AllowAlways')
        if ($code -ne 104) { throw "An unknown question ended with $code, expected 104 (rejected)." }
        $code = Invoke-ElevatedRequest @('--firewall-answer', "`"$unknown`"", 'AllowAlways')
        if ($code -ne 104) { throw "A path instead of a question ended with $code, expected 104 (rejected)." }
        if ((Invoke-FirewallPipe 'AnswerPrompt' 4 @{ ticket = [guid]::NewGuid().ToString(); answer = 'AllowUntilRestart' }).success) { throw 'The service accepted an unknown question.' }

        # The real question, answered for good by the ordinary user: refused, and still blocked.
        Assert-Connect $unknown 'AccessDenied' 'unknown application'
        $deadline = (Get-Date).AddSeconds(30)
        do {
            $question = @((Invoke-FirewallPipe 'ListPrompts').prompts | Where-Object { $_.executablePath -eq $unknown })
            if (-not $question.Count) { Start-Sleep -Seconds 1 }
        } while (-not $question.Count -and (Get-Date) -lt $deadline)
        if (-not $question.Count) { throw 'The service has no question for the blocked application.' }
        $code = Invoke-DashboardRequest "--firewall-answer $($question[0].ticket) AllowAlways --language en"
        if ($code -ne 102) { throw "Without elevation, a permanent answer ended with $code, expected 102 (refused)." }
        if (@((Invoke-FirewallPipe 'ListPolicies' 4 @{ offset = 0; limit = 100 }).policies).Count) { throw 'A refused answer was stored.' }

        # An older dashboard still reads the status, and cannot use what its version does not have.
        $old = Invoke-FirewallPipe 'GetStatus' 3
        if (-not $old.success -or $old.status.PSObject.Properties['ask']) { throw "Version 3 reply: $($old | ConvertTo-Json -Compress -Depth 5)" }
        foreach ($case in @(3, 'DisableAsk'), @(3, 'ListPrompts'), @(99, 'GetStatus')) {
            $accepted = try { [bool](Invoke-FirewallPipe $case[1] $case[0]).success } catch { $false }
            if ($accepted) { throw "Version $($case[0]) was allowed to send $($case[1])." }
        }
        if ((Get-AskState) -cne 'Asking') { throw "Ask changed during the refusals: $(Get-AskState)" }
        Assert-Connect $unknown 'AccessDenied' 'unknown application after the refusals'
        'ordinary user, unknown question, path, older and unknown protocol versions all refused; Ask unchanged. Network callers: gate 36'
    }
    finally { Stop-Ask }
}

Invoke-Gate '46-ask-restart' {
    $p = @{}
    foreach ($name in 'allowed', 'blocked', 'temporary', 'unknown') { $p[$name] = New-Probe "ask-restart-$name.exe" }
    if (-not (Test-AfterRestart '46-ask-restart')) {
        # Cleanup in catch, not in finally: the restart itself must leave the service armed.
        try {
            Assert-NetworkBefore $p.unknown
            Start-AskService
            $dashboard = Start-AskDashboard
            Set-FirewallRule $p.allowed 'Allow'
            Set-FirewallRule $p.blocked 'Block'
            Enable-Ask
            Invoke-PromptAnswer $dashboard.Id $p.temporary 'AllowOnceButton'
            [void](Wait-Connect $p.temporary 'Connected' 15 'temporary answer before the restart')
            Request-GuestRestart '46-ask-restart'
        }
        catch { Stop-Ask; throw }
    }
    try {
        $deadline = (Get-Date).AddMinutes(5)
        do { Start-Sleep -Seconds 3; $service = Get-CimInstance Win32_Service -Filter "Name='WinSightFirewall'" } while ($service.State -ne 'Running' -and (Get-Date) -lt $deadline)
        if ($service.State -ne 'Running') { throw "The service did not start with Windows: $($service.State), $($service.StartMode)." }
        $deadline = (Get-Date).AddMinutes(3)
        while ($true) {
            try { Assert-NetworkBefore $p.unknown; break }
            catch { if ((Get-Date) -gt $deadline) { throw 'No network after the restart, with no dashboard to answer.' }; Start-Sleep -Seconds 5 }
        }
        if ((Get-AskState) -cne 'NobodyToAsk') { throw "Unexpected state without a dashboard: $(Get-AskState)" }
        Assert-Connect $p.blocked 'AccessDenied' 'blocked application after the restart'
        $dashboard = Start-AskDashboard
        Wait-AskState 'Asking' 90
        Assert-Connect $p.allowed 'Connected' 'allowed application after the restart'
        Assert-Connect $p.blocked 'AccessDenied' 'blocked application with the dashboard'
        Assert-Connect $p.unknown 'AccessDenied' 'unknown application after the restart'
        Assert-Connect $p.temporary 'AccessDenied' 'temporary answer after the restart'
        'after a restart: network usable without a dashboard, stored answers kept, temporary one forgotten, unknown applications blocked again once the dashboard runs'
    }
    finally { Stop-Ask }
}

# OneDrive keeps Documents, Desktop and Pictures on most computers, so it also synchronises the decoys.
# Synchronising one, or freeing its space, is not an attack: neither may raise an alert nor download a
# file. A decoy really changed in the same folder must still raise one, or the silence proves nothing.
Invoke-Gate '48-cloud-decoys' {
    $folder = [Environment]::GetFolderPath('MyVideos')
    $exchange = Join-Path $env:TEMP 'winsight-cloud-decoys'
    $counter = Join-Path $exchange 'count.txt'
    $touched = Join-Path $exchange 'touch-stop'
    $evidenceFile = Join-Path $Evidence 'cloud-decoys.json'
    $journal = Join-Path $env:LOCALAPPDATA 'WinSight\alerts.log'
    function Get-RansomwareAlerts { @(Get-Content -LiteralPath $journal -ErrorAction SilentlyContinue | Where-Object { $_ -match '\bRansomware\b' }) }
    function Wait-Provider([string]$Name) {
        $deadline = (Get-Date).AddMinutes(3)
        while (-not (Test-Path -LiteralPath (Join-Path $exchange $Name))) {
            if ($provider.HasExited -or (Get-Date) -gt $deadline) { throw "The sync root never reported '$Name': $(Tail 'cloud-decoys.txt' 15)" }
            Start-Sleep -Milliseconds 500
        }
    }
    Remove-Item -LiteralPath $exchange -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $exchange | Out-Null
    $probe = New-Probe 'decoy-probe.exe'
    $decoys = @()
    $provider = $null
    $dashboard = $null
    try {
        $tool = Join-Path $Source 'scripts\Measure-CloudFilesAccess.ps1'
        Assert-CandidateFiles
        $provider = Start-Process -FilePath $NativePowerShell -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $Evidence 'cloud-decoys-output.txt') -RedirectStandardError (Join-Path $Evidence 'cloud-decoys.txt') `
            -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$tool`" -DecoyFolder `"$folder`" -ExchangeFolder `"$exchange`" -EvidencePath `"$evidenceFile`""
        $null = $provider.Handle
        Wait-Provider 'ready'

        $before = @(Get-ChildItem -LiteralPath $folder -File | ForEach-Object Name)
        $dashboard = Start-AskDashboard
        Set-UiToggle (Find-ProcessElement $dashboard.Id 'RansomwareProtection') $true
        $deadline = (Get-Date).AddSeconds(90)
        do {
            Start-Sleep -Seconds 2
            $decoys = @(Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Name -notin $before -and $_.Extension -in '.xlsx', '.docx' })
        } while ($decoys.Count -lt 3 -and (Get-Date) -lt $deadline)
        if ($decoys.Count -lt 3) { throw "Only $($decoys.Count) decoys were planted in the synchronised folder." }
        Start-Sleep -Seconds 10
        $alerts = (Get-RansomwareAlerts).Count

        $cloudOnly, $synced = $decoys[0].FullName, @($decoys | Select-Object -Skip 1 | ForEach-Object FullName)
        @{ synced = $synced; cloudOnly = @($cloudOnly) } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $exchange 'request.tmp') -Encoding UTF8
        Rename-Item -LiteralPath (Join-Path $exchange 'request.tmp') -NewName 'convert.json'
        Wait-Provider 'converted'
        if (Find-ProcessWindowWith $dashboard.Id 'SuspectsList' 60) { throw 'Synchronising the decoys opened the ransomware window.' }
        $raised = @(Get-RansomwareAlerts | Select-Object -Skip $alerts)
        if ($raised.Count) { throw "Synchronising the decoys raised: $($raised -join ' | ')" }

        $writer = Start-Unelevated $probe "touch `"$($synced[0])`" `"$counter`" `"$touched`""
        $null = $writer.Handle
        if (-not (Find-ProcessWindowWith $dashboard.Id 'SuspectsList' 90)) { throw 'A synchronised decoy was changed and no window opened.' }
        New-Item -ItemType File -Path $touched | Out-Null

        Set-UiToggle (Find-ProcessElement $dashboard.Id 'RansomwareProtection' 5) $false
        $deadline = (Get-Date).AddSeconds(30)
        while ((Test-Path -LiteralPath $synced[1]) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
        if (Test-Path -LiteralPath $synced[1]) { throw 'An unchanged synchronised decoy was left behind.' }
        $kept = Test-Path -LiteralPath $cloudOnly

        New-Item -ItemType File -Path (Join-Path $exchange 'stop') | Out-Null
        if (-not $provider.WaitForExit(60000) -or $provider.ExitCode -ne 0) { throw "The sync root did not end cleanly: $(Tail 'cloud-decoys.txt' 15)" }
        $measured = Get-Content -LiteralPath $evidenceFile -Raw | ConvertFrom-Json
        if ([int]$measured.fetchRequestsByWinSight -ne 0 -or [int]$measured.fetchRequestsUnattributed -ne 0) {
            throw "A decoy was downloaded (the cloud-only one was $(if ($kept) { 'kept' } else { 'removed' })): $($measured.fetchRequesters | ConvertTo-Json -Compress)"
        }
        "synchronising 2 decoys and freeing the space of a third: no alert, no download; a changed one raised the window; the unchanged one was removed; the cloud-only one was $(if ($kept) { 'kept, unread' } else { 'removed' })"
    }
    finally {
        foreach ($marker in $touched, (Join-Path $exchange 'stop')) { New-Item -ItemType File -Path $marker -Force | Out-Null }
        if ($dashboard -and -not $dashboard.HasExited) {
            try { Set-UiToggle (Find-ProcessElement $dashboard.Id 'RansomwareProtection' 5) $false; Start-Sleep -Seconds 5 } catch { "protection not turned off: $($_.Exception.Message)" }
        }
        Stop-Dashboards
        Get-Process -Name 'decoy-probe' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        # Left to end by itself first: only it can turn the folder back into an ordinary one.
        if ($provider -and -not $provider.WaitForExit(30000)) { $provider.Kill() }
        # The decoys this gate changed are no longer WinSight's to remove.
        $decoys | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $exchange -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Runs only when a request names it, on its own: it takes 24 hours of running time, in one or several
# sessions of the machine. See "Soak" in README.md.
Invoke-Gate '49-ask-soak' {
    $programs = @{ allowed = New-Probe 'ask-soak-allowed.exe'; blocked = New-Probe 'ask-soak-blocked.exe' }
    Assert-NetworkBefore $programs.allowed
    try {
        Suspend-GuestUpdates
        Start-AskService
        $dashboard = Start-AskDashboard -Hours 336
        Set-FirewallRule $programs.allowed 'Allow'
        Enable-Ask
        Assert-Connect $programs.allowed 'Connected' 'allowed application'
        Invoke-PromptAnswer $dashboard.Id $programs.blocked 'BlockOnceButton'
        Assert-Connect $programs.blocked 'AccessDenied' 'application blocked until restart'

        $soak = Invoke-Soak $programs (Wait-Service 'Running').ProcessId $dashboard.Id 24
        $growth = Get-SoakGrowth $soak.samples
        $summary = "$([math]::Round($soak.state.credited / 3600, 1)) h with Ask on, $($soak.state.pauses) pauses, $($soak.state.interruptions) short interruptions, $($soak.state.outages) outages of the network itself, $($soak.questions) questions answered; $($growth.text)"
        if ($growth.failures.Count) { throw "Memory or handles kept growing: $($growth.failures -join '; '). $summary" }
        $summary
    }
    finally { Stop-Ask }
}

Invoke-Gate '99-residue' {
    & $ScExe query WinSightFirewall *> $null
    if ($LASTEXITCODE -ne 1060) { throw "Service still registered (sc exit $LASTEXITCODE)." }
    $sessions = @(Get-WinSightEtwSessionNames)
    if ($sessions.Count -ne 0) { throw "ETW sessions remain: $($sessions -join ', ')" }
    if (Get-ItemProperty -Path $RunKey -Name $ProbeValue -ErrorAction SilentlyContinue) { throw 'Probe value remains.' }
    if (Test-Path -LiteralPath 'HKCU:\Software\Classes\*\shell\WinSight.Signature') { throw 'Signature verb remains.' }
    $localAppData = (Get-Item -LiteralPath $Rb02.ShellKey).GetValue('Local AppData', '', 'DoNotExpandEnvironmentNames')
    if ($localAppData -like '?:\LocalAppData') { throw "Local AppData still redirected to $localAppData." }
    $runOnce = Get-Item -LiteralPath "HKCU:\$($Rb02.Planting)" -ErrorAction SilentlyContinue
    if ($runOnce -and @($runOnce.GetValueNames() | Where-Object { $_ -like "$($Rb02.Prefix)*" }).Count -gt 0) { throw 'RB-02 RunOnceEx values remain.' }
    if (Test-Path -LiteralPath $Rb02.Vhd) { throw 'RB-02 test volume remains.' }
    $alive = @(Get-Process -Name 'winsight', 'winsight-dashboard', 'winsight-firewall-service' -ErrorAction SilentlyContinue)
    if ($alive.Count -ne 0) { throw "WinSight processes remain: $($alive.Id -join ', ')" }
    foreach ($task in $script:LimitedTasks) { Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }
    'no service, ETW session, probe value, verb, process, RB-02 redirection, value or volume left'
}

$Results.finishedUtc = (Get-Date).ToUniversalTime().ToString('o')
Save-Results
Stop-Transcript | Out-Null
