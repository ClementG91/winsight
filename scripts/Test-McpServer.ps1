[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ServerPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$')]
    [string]$Version
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$server = (Resolve-Path -LiteralPath $ServerPath).Path
$reportedVersion = & $server --version
if ($LASTEXITCODE -ne 0 -or $reportedVersion -ne "winsight $Version")
{
    throw "Expected winsight $Version, got '$reportedVersion'."
}

function Start-McpServer
{
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $server
    # .Arguments, not .ArgumentList: the collection form only exists on .NET (Core), so ArgumentList
    # throws under Windows PowerShell 5.1, which runs on .NET Framework. CI uses pwsh and never sees it,
    # but a maintainer building a release in the console Windows opens by default would. One token with
    # no spaces makes the two forms equivalent.
    $start.Arguments = "mcp"
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $started = [Diagnostics.Process]::new()
    $started.StartInfo = $start
    $script:startClock = [Diagnostics.Stopwatch]::StartNew()
    $null = $started.Start()
    # Drain stderr concurrently so a full diagnostic pipe cannot stall the server.
    $script:stderrTask = $started.StandardError.ReadToEndAsync()
    $script:legComplete = $false
    return $started
}

function Stop-McpServer
{
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $failure = $null
    try
    {
        try { $script:process.StandardInput.Close() }
        catch [IO.IOException] { $failure = "failed to close stdin" }
        if (-not $script:process.WaitForExit(5000))
        {
            $failure = "timed out after 5000 ms waiting for EOF shutdown"
            # Only the process we started. Windows PowerShell 5.1 has no Kill(bool).
            if (-not $script:process.HasExited) { $script:process.Kill() }
            if (-not $script:process.WaitForExit(5000)) { $failure += " (cleanup incomplete)" }
        }
        elseif ($script:process.ExitCode -ne 0)
        {
            $failure = "returned exit code $($script:process.ExitCode)"
        }
        # Never copy untrusted machine data or command lines into qualification logs.
        $diagnostic = "pending"
        if ($script:stderrTask.Wait(1000))
        {
            $stderr = $script:stderrTask.Result
            $diagnostic = "$($stderr.Length) chars"
            if ($stderr -match '\b(IOException|TimeoutException|OperationCanceledException|InvalidOperationException)\b') { $diagnostic += " ($($Matches[1]))" }
        }
        Write-Output "MCP shutdown: $($clock.ElapsedMilliseconds) ms, stderr: $diagnostic."
    }
    catch
    {
        $failure = "$failure cleanup error: $($_.Exception.GetType().Name)"
    }
    finally { $script:process.Dispose() }

    if ($failure)
    {
        # A protocol assertion already in flight must survive this finally block.
        if ($script:legComplete) { throw "MCP server $failure." }
        Write-Warning "Secondary MCP failure: $failure." -WarningAction Continue
    }
}

function Send-McpMessage([hashtable]$Message)
{
    $script:process.StandardInput.WriteLine(($Message | ConvertTo-Json -Depth 12 -Compress))
    $script:process.StandardInput.Flush()
}

# The budget is per response, not per script, and it is tight on purpose: a handshake or a listing
# that has not answered in ten seconds has hung, and failing fast is the point of a smoke test.
#
# One call legitimately costs far more. The per-process pivot takes a full process snapshot and
# verifies a signature for every entry -- measured at about four seconds on a warm desktop, and it
# overran ten on a cold CI runner whose Authenticode cache is empty, which is exactly how this
# surfaced. Its budget is the server's own 90-second scan limit plus margin, so a genuinely stuck
# scan is still caught while the server's own timeout error gets the chance to arrive and be read as
# a response rather than as silence.
#
# The first response of each server process carries the process start as well. On a fresh install
# every runtime file is new to the machine and is scanned on first load: in VM qualification the first
# server/discover of a just-installed copy overran ten seconds, while the same call on an already-run
# copy answered at once. That first budget is wider so cold start is measured and printed rather than
# reported as a hang; every later response keeps the tight budget.
$script:FirstResponseTimeoutMs = 60000
function Receive-McpResponse([int]$ExpectedId, [int]$TimeoutMs = 10000)
{
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($true)
    {
        $remaining = $TimeoutMs - [int]$deadline.ElapsedMilliseconds
        if ($remaining -le 0)
        {
            throw "MCP response $ExpectedId timed out after $TimeoutMs ms."
        }
        $read = $script:process.StandardOutput.ReadLineAsync()
        if (-not $read.Wait($remaining))
        {
            throw "MCP response $ExpectedId timed out after $TimeoutMs ms."
        }
        if ($null -eq $read.Result)
        {
            throw "MCP server closed stdout before response $ExpectedId."
        }
        $message = $read.Result | ConvertFrom-Json
        $id = $message.PSObject.Properties['id']
        if ($null -eq $id)
        {
            if ($null -ne $message.PSObject.Properties['method'] -and
                $message.method -like 'notifications/*')
            {
                continue
            }
            throw "Unexpected MCP message without an id before response $ExpectedId."
        }
        if ([int]$message.id -ne $ExpectedId)
        {
            throw "Unexpected id while waiting for MCP response $ExpectedId."
        }
        if ($null -ne $message.PSObject.Properties['error'])
        {
            throw "MCP response $ExpectedId returned a protocol error."
        }
        if ($null -eq $message.PSObject.Properties['result'])
        {
            throw "MCP response $ExpectedId has no result."
        }
        Write-Host "MCP response $ExpectedId received in $($deadline.ElapsedMilliseconds) ms."
        return $message
    }
}

# The server must be reachable both ways, and only exercising one hides a real break. Pinning a
# single revision into the server options once made it answer every handshake-based client with
# "Protocol version '2026-07-28' is not available through the initialize handshake", which the
# handshake leg below catches and a stateless-only contract would not.
#
# Each leg runs on its own server process, as a real client would connect. From
# ModelContextProtocol 2.4.0 a connection that has spoken the stateless 2026-07-28 revision refuses a
# later `initialize` ("Use 'server/discover' and per-request metadata instead"), so one shared
# connection would test a mix no client sends rather than either path.
$script:process = Start-McpServer
try
{
    # server/discover is a 2026-07-28 method, so it carries the per-request metadata that revision
    # requires: the protocol version, the client capabilities and the client identity all travel in
    # `_meta` because there is no handshake left to carry them.
    $statelessMeta = @{
        "io.modelcontextprotocol/protocolVersion" = "2026-07-28"
        "io.modelcontextprotocol/clientCapabilities" = @{}
        "io.modelcontextprotocol/clientInfo" = @{ name = "winsight-package-smoke"; version = "1.0" }
    }
    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 100
        method = "server/discover"
        params = @{ _meta = $statelessMeta }
    }
    $discover = Receive-McpResponse -ExpectedId 100 -TimeoutMs $script:FirstResponseTimeoutMs
    Write-Output "MCP stateless server answered its first request $([int]$script:startClock.ElapsedMilliseconds) ms after start."
    if (@($discover.result.supportedVersions) -notcontains "2026-07-28")
    {
        throw "server/discover does not advertise the 2026-07-28 protocol revision."
    }
    if ($discover.result._meta."io.modelcontextprotocol/serverInfo".name -ne "winsight" -or
        $discover.result._meta."io.modelcontextprotocol/serverInfo".version -ne $Version)
    {
        throw "server/discover identity does not match the packaged build."
    }

    # The same tool surface must be reachable without a handshake, or the stateless path advertises a
    # server that cannot actually be used.
    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 101
        method = "tools/list"
        params = @{ _meta = $statelessMeta }
    }
    $statelessTools = @((Receive-McpResponse -ExpectedId 101).result.tools | ForEach-Object { $_.name })
    foreach ($expected in @("winsight_get_capabilities", "winsight_overview", "winsight_scan", "winsight_process", "winsight_network_usage", "winsight_changes", "winsight_alerts", "winsight_outbound_firewall"))
    {
        if ($statelessTools -notcontains $expected)
        {
            throw "Stateless tools/list is missing $expected."
        }
    }
    $script:legComplete = $true
}
finally
{
    Stop-McpServer
}

$script:process = Start-McpServer
try
{
    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 1
        method = "initialize"
        params = @{
            protocolVersion = "2025-11-25"
            capabilities = @{}
            clientInfo = @{ name = "winsight-package-smoke"; version = "1.0" }
        }
    }
    $initialize = Receive-McpResponse -ExpectedId 1 -TimeoutMs $script:FirstResponseTimeoutMs
    Write-Output "MCP handshake server answered its first request $([int]$script:startClock.ElapsedMilliseconds) ms after start."
    if ($initialize.result.protocolVersion -ne "2025-11-25" -or
        $initialize.result.serverInfo.name -ne "winsight" -or
        $initialize.result.serverInfo.version -ne $Version)
    {
        throw "MCP initialization response is inconsistent."
    }

    Send-McpMessage @{ jsonrpc = "2.0"; method = "notifications/initialized" }
    Send-McpMessage @{ jsonrpc = "2.0"; id = 2; method = "tools/list"; params = @{} }
    $toolList = Receive-McpResponse -ExpectedId 2
    $tools = @($toolList.result.tools)
    $expectedTools = @("winsight_get_capabilities", "winsight_overview", "winsight_scan", "winsight_process", "winsight_network_usage", "winsight_changes", "winsight_alerts", "winsight_outbound_firewall")
    if ($tools.Count -ne $expectedTools.Count)
    {
        throw "Expected $($expectedTools.Count) MCP tools, got $($tools.Count)."
    }
    foreach ($expected in $expectedTools)
    {
        $tool = $tools | Where-Object name -EQ $expected
        if ($null -eq $tool -or -not $tool.annotations.readOnlyHint -or
            $tool.annotations.destructiveHint -or $tool.annotations.openWorldHint)
        {
            throw "MCP tool '$expected' does not preserve the read-only security contract."
        }
    }

    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 3
        method = "tools/call"
        params = @{ name = "winsight_get_capabilities"; arguments = @{} }
    }
    $capabilities = Receive-McpResponse -ExpectedId 3
    if (-not $capabilities.result.structuredContent.readOnly -or
        $capabilities.result.structuredContent.networkListener -or
        $capabilities.result.structuredContent.networkReputationLookups -or
        @($capabilities.result.structuredContent.scanners).Count -ne 17)
    {
        throw "MCP capability result violates the local read-only contract."
    }
    # The firewall pipe is the one channel this process opens, and the capability document is where
    # an operator reads that. Undeclaring it would make the document understate the process.
    if (-not $capabilities.result.structuredContent.firewallServiceIpc)
    {
        throw "MCP capability result does not declare the firewall service channel."
    }

    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 4
        method = "tools/call"
        params = @{ name = "winsight_scan"; arguments = @{ scanner = "hosts" } }
    }
    $scan = Receive-McpResponse -ExpectedId 4
    $reports = @($scan.result.structuredContent.reports)
    if ($scan.result.structuredContent.evidenceIncluded -or
        $reports.Count -ne 1 -or $reports[0].tool -ne "hosts" -or
        $reports[0].returnedItemCount -ne 0 -or @($reports[0].items).Count -ne 0)
    {
        throw "MCP default scan did not preserve the summary-only disclosure contract."
    }

    # The scanner names must travel in the published schema, because that is what a model reads to
    # decide what it may ask for. They were once prose that listed ten of the fifteen, leaving five
    # scanners reachable and undiscoverable, so the packaged surface pins the enumeration itself.
    $scannerSchema = ($tools | Where-Object name -EQ "winsight_scan").inputSchema.properties.scanner
    $offeredScanners = @($scannerSchema.enum)
    if ($offeredScanners.Count -ne 17)
    {
        throw "winsight_scan publishes $($offeredScanners.Count) scanners in its schema, expected 17."
    }
    foreach ($required in @("hijack", "integrity", "drivers", "input", "presence", "netconfig", "remote"))
    {
        if ($offeredScanners -notcontains $required)
        {
            throw "winsight_scan schema does not offer '$required'."
        }
    }

    # A pid that cannot be running must answer "not running" rather than describing an absent
    # process as one with nothing wrong.
    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 7
        method = "tools/call"
        params = @{ name = "winsight_process"; arguments = @{ pid = 999999 } }
    }
    $drillDown = Receive-McpResponse -ExpectedId 7 -TimeoutMs 100000
    $processReports = @($drillDown.result.structuredContent.reports)
    if ($drillDown.result.structuredContent.evidenceIncluded -or
        $processReports.Count -ne 1 -or $processReports[0].tool -ne "process" -or
        $processReports[0].summary -notmatch "not running")
    {
        throw "MCP process tool did not report an absent pid honestly."
    }

    # Two reports, whatever the machine has recorded: the applications, then the hours of today.
    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 10
        method = "tools/call"
        params = @{ name = "winsight_network_usage"; arguments = @{ days = 1 } }
    }
    $usage = Receive-McpResponse -ExpectedId 10 -TimeoutMs 100000
    $usageTools = @($usage.result.structuredContent.reports | ForEach-Object { $_.tool }) -join ","
    if ($usage.result.structuredContent.evidenceIncluded -or $usageTools -ne "network-usage,network-usage-timeline")
    {
        throw "MCP network usage tool did not return its two summary-only reports."
    }

    # One report whether or not this machine has a reference, and no way for a client to save one.
    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 11
        method = "tools/call"
        params = @{ name = "winsight_changes"; arguments = @{} }
    }
    $changes = Receive-McpResponse -ExpectedId 11 -TimeoutMs 100000
    $changeReports = @($changes.result.structuredContent.reports)
    if ($changes.result.structuredContent.evidenceIncluded -or
        $changeReports.Count -ne 1 -or $changeReports[0].tool -ne "changes")
    {
        throw "MCP changes tool did not return its single summary-only report."
    }

    # Prompts carry the two interpretation rules whose wrong answer reads as a confident one, so an
    # empty prompt surface is a regression even though every tool still works.
    Send-McpMessage @{ jsonrpc = "2.0"; id = 8; method = "prompts/list"; params = @{} }
    $promptNames = @((Receive-McpResponse -ExpectedId 8).result.prompts | ForEach-Object { $_.name })
    foreach ($expected in @("winsight_triage_machine", "winsight_explain_alert"))
    {
        if ($promptNames -notcontains $expected)
        {
            throw "MCP prompt '$expected' is not published by the packaged server."
        }
    }

    Send-McpMessage @{ jsonrpc = "2.0"; id = 9; method = "resources/list"; params = @{} }
    $resourceUris = @((Receive-McpResponse -ExpectedId 9).result.resources | ForEach-Object { $_.uri })
    foreach ($expected in @("winsight://capabilities", "winsight://security-model", "winsight://verdict-model"))
    {
        if ($resourceUris -notcontains $expected)
        {
            throw "MCP resource '$expected' is not published by the packaged server."
        }
    }

    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 5
        method = "tools/call"
        params = @{ name = "winsight_alerts"; arguments = @{} }
    }
    $alerts = Receive-McpResponse -ExpectedId 5
    $alertReports = @($alerts.result.structuredContent.reports)
    if ($alerts.result.structuredContent.evidenceIncluded -or
        $alertReports.Count -ne 1 -or $alertReports[0].tool -ne "alerts")
    {
        throw "MCP alerts tool did not preserve the summary-only disclosure contract."
    }

    # Posture must answer on a machine where the privileged firewall service is not installed, which
    # is the packaging runner and most first launches. The summary vocabulary is pinned because the
    # difference between "Unavailable" and "AuditOnly" is the difference between "WinSight could not
    # see the service" and "the service is up and blocking nothing", and a client will repeat it.
    Send-McpMessage @{
        jsonrpc = "2.0"
        id = 6
        method = "tools/call"
        params = @{ name = "winsight_outbound_firewall"; arguments = @{} }
    }
    $posture = Receive-McpResponse -ExpectedId 6
    $postureReports = @($posture.result.structuredContent.reports)
    if ($posture.result.structuredContent.evidenceIncluded -or
        $postureReports.Count -ne 1 -or $postureReports[0].tool -ne "outbound-firewall" -or
        @("Unavailable", "AuditOnly", "Active", "Degraded") -notcontains $postureReports[0].summary)
    {
        throw "MCP outbound firewall tool did not report a bounded read-only posture."
    }
    $script:legComplete = $true
}
finally
{
    Stop-McpServer
}

Write-Output "MCP $Version stdio negotiation and read-only tool contract passed."
