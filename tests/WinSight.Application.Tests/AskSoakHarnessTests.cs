using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// Gate 49 keeps Ask on for 24 hours of running time, over as many sessions as it takes. These are the
/// parts that decide without a virtual machine: what counts, what fails, and how a run is paused.
/// </summary>
public sealed partial class NetworkQualificationLifecycleRegressionTests
{
    private const string SoakLimits = """
        foreach ($assignment in $ast.FindAll({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -clike '$Soak*'},$false)) {Invoke-Expression $assignment.Extent.Text}
        if (-not $SoakStepLimit) {throw 'ASSERT: the limits of the soak were not found'}

        """;

    private const string Soak = SoakLimits + """
        function New-Sample([hashtable]$Change=@{}) {
            $sample=@{measured=60;wall=60;service=@{id=10;privateMB=50;handles=400};dashboard=@{id=20;privateMB=200;handles=900};ask='Asking';allowed='Connected';blocked='AccessDenied';dns=$true}
            foreach ($key in $Change.Keys) {$sample[$key]=$Change[$key]}
            return $sample
        }
        function Fails($State,$Sample) {try {[void](Add-SoakSample $State $Sample)} catch {return $_.Exception.Message}; return ''}
        $start=New-SoakState 10 20

        """;

    [Theory]
    [InlineData("", false)]
    [InlineData("49-ask-soak", true)]
    public async Task TheSoakRunsOnlyWhenARequestNamesIt(string requested, bool expected)
    {
        await Run("$Gates=@('" + requested + "'|Where-Object {$_});$expected=$" + expected + ";" + """
            $guestAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $env:WINSIGHT_LIFECYCLE_HARNESS 'guest\qualify.ps1'),[ref]$null,[ref]$null)
            foreach ($name in 'knownGates','expectedGates') {
                $assignment=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq "`$$name"},$true)
                Invoke-Expression $assignment.Extent.Text
            }
            if ('49-ask-soak' -cnotin $knownGates) {throw 'ASSERT: the soak gate is unknown'}
            if (('49-ask-soak' -cin $expectedGates) -ne $expected) {throw 'ASSERT: wrong soak gate selection'}
            """, "Invoke-HyperVQualification.ps1");
    }

    [Fact]
    public async Task OnlyRunningTimeWithAWorkingNetworkCounts()
    {
        await Run(Soak + """
            $state=Add-SoakSample $start (New-Sample)
            if ($state.credited -ne 60 -or $start.credited -ne 0) {throw 'ASSERT: one good minute'}

            $state=Add-SoakSample $state (New-Sample @{wall=30000})
            if ($state.credited -ne 120 -or $state.pauses -ne 1) {throw "ASSERT: the hours spent paused counted: $($state.credited)"}
            $state=Add-SoakSample $state (New-Sample @{measured=30000;wall=30000})
            if ($state.credited -gt 900 -or $state.pauses -ne 2) {throw "ASSERT: a clock that ran through a pause counted: $($state.credited)"}

            $before=$state.credited
            $state=Add-SoakSample $state (New-Sample @{allowed='TimedOut';dns=$false})
            if ($state.credited -ne $before) {throw 'ASSERT: time without a network counted'}
            """, GuestScript);
    }

    [Fact]
    public async Task TheSoakFailsOnWhatWinSightBreaksAndNotOnTheOutsideNetwork()
    {
        await Run(Soak + """
            if ((Fails $start (New-Sample @{allowed='AccessDenied'})) -cnotmatch 'allowed program was blocked') {throw 'ASSERT: an allowed program blocked once'}
            if ((Fails $start (New-Sample @{service=@{id=11}})) -cnotmatch 'service') {throw 'ASSERT: restarted service'}
            if ((Fails $start (New-Sample @{dashboard=$null})) -cnotmatch 'dashboard') {throw 'ASSERT: missing dashboard'}

            foreach ($case in @{ask='NobodyToAsk'},@{blocked='Connected'},@{dns=$false}) {
                $state=$start; $message=''
                foreach ($minute in 1..10) {
                    $message=Fails $state (New-Sample $case)
                    if ($message) {break}
                    $state=Add-SoakSample $state (New-Sample $case)
                }
                if (-not $message -or $message -clike 'NOT_RUN:*' -or $minute -lt 2) {throw "ASSERT: $($case.Keys) ended with '$message' after $minute minutes"}
                $back=Add-SoakSample (Add-SoakSample $start (New-Sample $case)) (New-Sample)
                if ($back.waiting -ne 0 -or $back.interruptions -ne 1 -or $back.credited -ne 60) {throw "ASSERT: a short interruption of $($case.Keys) was not recorded"}
            }

            $state=$start; $message=''
            foreach ($minute in 1..200) {
                $message=Fails $state (New-Sample @{allowed='HostUnreachable';dns=$false})
                if ($message) {break}
                $state=Add-SoakSample $state (New-Sample @{allowed='HostUnreachable';dns=$false})
            }
            if ($message -cnotlike 'NOT_RUN:*' -or $minute -lt 60) {throw "ASSERT: an outside outage ended with '$message' after $minute minutes"}
            if ($message -clike '*outside WinSight*') {throw 'ASSERT: the cause of the outage is claimed without a proof'}
            """, GuestScript);
    }

    [Fact]
    public async Task WindowsHasAMomentToReconnectAfterAPause()
    {
        await Run(Soak + """
            $state=Add-SoakSample $start (New-Sample @{wall=30000;ask='NobodyToAsk';blocked='Connected'})
            foreach ($minute in 1..2) {$state=Add-SoakSample $state (New-Sample @{ask='NobodyToAsk';blocked='Connected'})}
            if ($state.interruptions -ne 0 -or $state.credited -ne 0) {throw 'ASSERT: coming back from a pause was held against WinSight'}
            $message=''
            foreach ($minute in 1..10) {
                $message=Fails $state (New-Sample @{ask='NobodyToAsk';blocked='Connected'})
                if ($message) {break}
                $state=Add-SoakSample $state (New-Sample @{ask='NobodyToAsk';blocked='Connected'})
            }
            if (-not $message) {throw 'ASSERT: Ask never came back after a pause and nothing failed'}
            if (-not (Fails $start (New-Sample @{wall=30000;allowed='AccessDenied'}))) {throw 'ASSERT: a pause excuses blocking an allowed program'}
            """, GuestScript);
    }

    /// <summary>A soak once ended because Ask had paused, and nothing in its evidence said why.</summary>
    [Fact]
    public async Task TheReasonWhyAskPausedIsKept()
    {
        await Run("""
            $Evidence=$env:TEMP; $file=Join-Path $Evidence 'ask-service-log.txt'
            $Results=[ordered]@{startedUtc='2026-12-19T10:00:00.0000000Z'}
            function New-Event([string]$Text) {[pscustomobject]@{TimeCreated=[DateTime]::new(2026,12,19,11,0,0,0,'Utc').ToLocalTime();Properties=@([pscustomobject]@{Value=$Text})}}
            $script:events=@((New-Event "Category: Ask`r`n`r`n[FW_ASK_PAUSED] FiltersNotExact."),(New-Event 'Another program'))
            function Get-WinEvent {param($FilterHashtable,[switch]$Oldest)
                if ($FilterHashtable.StartTime -ne [DateTime]::new(2026,12,19,10,0,0,0,'Utc').ToLocalTime()) {throw 'ASSERT: the log is not read from the start of the run'}
                if (-not $script:events) {throw 'No events were found'}
                $script:events}
            try {
                $said=Save-AskServiceLog
                if ($said) {throw "ASSERT: $said"}
                $kept=@(Get-Content -LiteralPath $file)
                if ($kept.Count -ne 1 -or $kept[0] -cne '2026-12-19T11:00:00.0000000Z Category: Ask [FW_ASK_PAUSED] FiltersNotExact.') {throw "ASSERT: kept '$kept'"}
                $script:events=$null
                if ((Save-AskServiceLog) -cnotlike '*not saved*') {throw 'ASSERT: a log that cannot be read stops the cleanup or says nothing'}
            }
            finally {Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue}
            """, GuestScript);
    }

    /// <summary>A question that closed under the click was reported as an empty text.</summary>
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task AWindowThatClosedIsNotReportedAsAnEmptyText(bool onScreen, bool saysItClosed)
    {
        await Run("$onScreen=$" + onScreen + ";$saysItClosed=$" + saysItClosed + ";" + """
            Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
            $UIA=[System.Windows.Automation.AutomationElement]; $Scope=[System.Windows.Automation.TreeScope]
            $element=[pscustomobject]@{Current=[pscustomobject]@{Name=''}}
            $element|Add-Member ScriptMethod TryGetCurrentPattern {$false}
            $window=[pscustomobject]@{}
            $window|Add-Member ScriptMethod FindFirst {if ($onScreen) {$element}}
            try {[void](Wait-UiText $window 'StatusText' '^Blocked\.' 1); $said='nothing'} catch {$said=$_.Exception.Message}
            if ($said -cnotlike "UI text 'StatusText' never matched*") {throw "ASSERT: $said"}
            if (($said -clike '*did its window close?*') -ne $saysItClosed) {throw "ASSERT: $said"}
            """, GuestScript);
    }

    /// <summary>
    /// The virtual switch of the host may hold another network after a restart. The saved guest still has
    /// its old address, and nothing tells Windows to ask for a new one.
    /// </summary>
    [Theory]
    [InlineData("TimedOut", 1)]
    [InlineData("HostUnreachable", 1)]
    [InlineData("Connected", 0)]
    [InlineData("AccessDenied", 0)]
    public async Task AGuestWithoutNetworkAsksForANewAddress(string allowed, int expected)
    {
        await Run("$allowed='" + allowed + "'; $expected=" + expected + ";" + SoakLimits + """
            $script:renewed=0; $script:SoakClock=Get-SoakClock
            function Clear-DnsClientCache {}
            function Resolve-TestAddress {}
            function Get-AskState {'Asking'}
            function Get-CimInstance {[pscustomobject]@{ProcessId=$PID}}
            function Test-Connect([string]$Probe) {if ($Probe -ceq 'allowed') {$allowed} else {'AccessDenied'}}
            function Update-SoakAddress {$script:renewed++; '172.20.0.2'}
            $sample=Measure-Soak @{allowed='allowed';blocked='blocked'} $PID
            if ($script:renewed -ne $expected) {throw "ASSERT: $allowed asked for $script:renewed new addresses"}
            if ($sample.allowed -cne $allowed) {throw 'ASSERT: the minute without a network is not recorded as it was'}
            if ([bool]$sample.address -ne [bool]$expected) {throw 'ASSERT: the new address is not in the evidence'}
            """, GuestScript);
    }

    [Fact]
    public async Task ANewAddressIsAskedForOnlyOnceTheOldOneIsGivenUp()
    {
        await Run(SoakLimits + """
            $script:calls=@()
            function Invoke-Recorder {$script:calls+="$args"}
            $SoakIpconfig='Invoke-Recorder'
            function Get-NetIPAddress {[pscustomobject]@{IPAddress='127.0.0.1'},[pscustomobject]@{IPAddress='172.20.0.2'}}
            $address=Update-SoakAddress
            if (($script:calls -join ',') -cne '/release,/renew') {throw "ASSERT: $($script:calls -join ',')"}
            if ($address -cne '172.20.0.2') {throw "ASSERT: address '$address'"}
            """, GuestScript);
    }

    [Theory]
    [InlineData("1118", "0", "soak: 18 h 38 of 24 h")]
    [InlineData("18", "47", "soak: 0 h 18 of 24 h, no network in the guest for 47 min")]
    public async Task TheLogSaysWhenTheGuestHasNoNetwork(string minutes, string outage, string expected)
    {
        await Run("$text=Get-WinSightSoakText " + minutes + " " + outage + "; if ($text -cne '" + expected + "') {throw \"ASSERT: $text\"}",
            "Invoke-HyperVQualification.ps1");
    }

    [Fact]
    public async Task ASlowLeakFailsTheSoak()
    {
        await Run("""
            function New-Run([double]$PerHour,[int]$HandlesPerHour) {
                foreach ($minute in 0..1439) {
                    $hour=$minute/60
                    [pscustomobject]@{credited=$minute*60;dashboard=@{privateMB=200+$PerHour*$hour;handles=900+$HandlesPerHour*$hour};service=@{privateMB=50;handles=400}}
                }
            }
            $steady=Get-SoakGrowth @(New-Run 1 5)
            if ($steady.failures.Count) {throw "ASSERT: normal variation failed: $($steady.failures)"}
            if (@((Get-SoakGrowth @(New-Run 10 5)).failures).Count -ne 1) {throw 'ASSERT: a memory leak passed'}
            if (@((Get-SoakGrowth @(New-Run 1 60)).failures).Count -ne 1) {throw 'ASSERT: a handle leak passed'}
            """, GuestScript);
    }

    [Fact]
    public async Task TheSoakRunsToItsTargetAndAsksAQuestionEveryHour()
    {
        await Run(Soak + """
            $Evidence=Join-Path ([IO.Path]::GetTempPath()) ('winsight-soak-'+[guid]::NewGuid().ToString('N'))
            [void](New-Item -ItemType Directory $Evidence)
            $script:questions=0; $script:published=@()
            function Start-Sleep {}
            function Measure-Soak {New-Sample}
            function Invoke-SoakQuestion([int]$Dashboard,[int]$Number) {$script:questions++}
            function Publish-SoakProgress([int]$Minutes) {$script:published+=$Minutes}
            try {
                $result=Invoke-Soak @{} 10 20 3
                if ($result.state.credited -ne 10800 -or $script:questions -ne 3) {throw "ASSERT: $($result.state.credited) s, $script:questions questions"}
                if ($script:published[-1] -ne 180) {throw 'ASSERT: progress not published'}
                $log=Join-Path $Evidence 'ask-soak.jsonl'
                if (@(Get-Content $log).Count -ne 180) {throw 'ASSERT: not one line a minute'}
                $caught=$null; try {[void](Invoke-Soak @{} 10 20 3)} catch {$caught=$_.Exception.Message}
                if ($caught -cnotmatch 'started again') {throw 'ASSERT: a guest that restarted began a second soak'}
            }
            finally {Remove-Item -LiteralPath $Evidence -Recurse -Force}
            """, GuestScript);
    }

    [Fact]
    public async Task AQuestionInterruptedByAPauseIsAskedAgain()
    {
        await Run(SoakLimits + """
            $ProbeRoot=$null; $script:asked=0; $script:clock=@{measured=0;wall=0}
            function New-Probe([string]$Leaf) {"C:\Probes\$Leaf"}
            function Get-SoakClock {@{measured=$script:clock.measured;wall=$script:clock.wall}}
            function Test-Connect {'Connected'}
            function Wait-AskState {}
            function Invoke-PromptAnswer {$script:asked++; if ($script:asked -eq 1) {$script:clock.wall+=$script:gap; throw 'No question'}}
            $script:gap=30000; Invoke-SoakQuestion 20 1
            if ($script:asked -ne 2) {throw 'ASSERT: not asked again after a pause'}
            $script:asked=0; $script:gap=5; $caught=$null
            try {Invoke-SoakQuestion 20 2} catch {$caught=$_}
            if (-not $caught) {throw 'ASSERT: a question that never came passed'}
            """, GuestScript);
    }

    [Fact]
    public async Task OnlyARunningMachineIsPausedAndASavedOneIsStartedAgain()
    {
        await Run("""
            $marker=[IO.Path]::GetTempFileName()
            function Save-VM($Name) {$script:saved++; $script:state='Saved'}
            function Start-VM($Name) {$script:started++; $script:state='Running'}
            function Get-WinSightVmState($Name) {$script:state}
            function Get-VMMemory($VMName) {[pscustomobject]@{Startup=4GB}}
            function Assert-WinSightHostMemory($Bytes,$Advice) {$script:memory=$Bytes}
            try {
                $script:saved=0; $script:started=0; $script:state='Running'
                if (Suspend-WinSightVm 'vm' "$marker-absent") {throw 'ASSERT: paused without a request'}
                if (-not (Suspend-WinSightVm 'vm' $marker) -or $script:saved -ne 1) {throw 'ASSERT: not paused'}
                if (-not (Suspend-WinSightVm 'vm' "$marker-absent") -or $script:saved -ne 1) {throw 'ASSERT: a machine saved by Windows or by hand is not seen as paused'}
                if (-not (Resume-WinSightVm 'vm') -or $script:started -ne 1 -or $script:memory -le 4GB) {throw 'ASSERT: not started again after the memory check'}
                if (Resume-WinSightVm 'vm') {throw 'ASSERT: a running machine was started'}
                $script:state='Off'
                if ((Suspend-WinSightVm 'vm' $marker) -or (Resume-WinSightVm 'vm')) {throw 'ASSERT: a finished run was paused or started'}
            }
            finally {[IO.File]::Delete($marker)}
            """, "Invoke-HyperVQualification.ps1");
    }

    [Fact]
    public async Task ThePauseRequestNamesTheRunItStops()
    {
        await Run("""
            $Requests=Join-Path ([IO.Path]::GetTempPath()) ('winsight-pause-'+[guid]::NewGuid().ToString('N'))
            [void](New-Item -ItemType Directory $Requests)
            $processed=New-Object 'System.Collections.Generic.HashSet[string]'; $processedPath=Join-Path $Requests 'processed.txt'
            try {
                [IO.File]::WriteAllText((Join-Path $Requests '1.json'),'{"action":"stop"}')
                [IO.File]::WriteAllText((Join-Path $Requests '2.json'),'{"action":"pause","runName":"other"}')
                [IO.File]::WriteAllText((Join-Path $Requests '3.json'),'not json')
                if (Receive-PauseRequest 'soak') {throw 'ASSERT: paused by another request'}
                if ($processed.Count) {throw 'ASSERT: consumed a request that is not its own'}
                [IO.File]::WriteAllText((Join-Path $Requests '4.json'),'{"action":"pause","runName":"soak"}')
                if (-not (Receive-PauseRequest 'soak')) {throw 'ASSERT: the pause was not seen'}
                if (Receive-PauseRequest 'soak') {throw 'ASSERT: the same pause worked twice'}
            }
            finally {Remove-Item -LiteralPath $Requests -Recurse -Force}

            $soak=Get-Arguments ([pscustomobject]@{action='qualify';runName='soak';gates=@('49-ask-soak')})
            if ($soak[[array]::IndexOf($soak,'-TimeoutMinutes')+1] -ne 20160) {throw 'ASSERT: the soak has no time for its pauses'}
            if ('-TimeoutMinutes' -in (Get-Arguments ([pscustomobject]@{action='qualify';runName='full'}))) {throw 'ASSERT: the deadline of an ordinary run changed'}
            """, "WinSightQualRunner.ps1");
    }

    [Fact]
    public async Task TheHostReadsOnlyAPlausibleProgress()
    {
        await Run("""
            foreach ($case in @('125',125),@('0',0),@('-1',$null),@('1e3',$null),@('999999',$null),@($null,$null)) {
                if ((ConvertTo-WinSightSoakMinutes $case[0]) -ne $case[1]) {throw "ASSERT: '$($case[0])'"}
            }
            """, "Invoke-HyperVQualification.ps1");
    }
}
