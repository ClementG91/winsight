using System.IO.Pipes;
using WinSight.Firewall;
using Xunit;

namespace WinSight.Application.Tests;

/// <summary>
/// The parts of gates 40 to 47 that run without a virtual machine: the test program they connect with,
/// the requests they send to the service, and the note that carries a run across a restart.
/// </summary>
public sealed partial class NetworkQualificationLifecycleRegressionTests
{
    private const string GuestScript = @"guest\qualify.ps1";

    [Fact]
    public async Task TheDecisionGatesRunByDefault()
    {
        await Run("""
            $Gates=@()
            $guestAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $env:WINSIGHT_LIFECYCLE_HARNESS 'guest\qualify.ps1'),[ref]$null,[ref]$null)
            foreach ($name in 'knownGates','expectedGates') {
                $assignment=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq "`$$name"},$true)
                Invoke-Expression $assignment.Extent.Text
            }
            foreach ($number in 40..47) {
                if (@($expectedGates | Where-Object {$_ -like "$number-*"}).Count -ne 1) {throw "ASSERT: gate $number is not expected by default"}
            }
            if ($knownGates[-1] -cne '99-residue') {throw 'ASSERT: the residue gate is no longer last'}
            """, "Invoke-HyperVQualification.ps1");
    }

    [Fact]
    public async Task TheProbeReportsWhatTheSocketReturned()
    {
        await Run("""
            $ProbeRoot=Join-Path ([IO.Path]::GetTempPath()) ('winsight-probe-'+[guid]::NewGuid().ToString('N'))
            $listener=New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback),0
            try {
                $probe=New-Probe 'first.exe'
                $second=New-Probe 'second.exe'
                if ((Get-FileHash $probe).Hash -cne (Get-FileHash $second).Hash -or $probe -ceq $second) {throw 'ASSERT: not two copies of one program'}
                $listener.Start(); $port=$listener.LocalEndpoint.Port
                if ((Test-Connect $probe '127.0.0.1' $port) -cne 'Connected') {throw 'ASSERT: open port'}
                $listener.Stop()
                if ((Test-Connect $probe '127.0.0.1' $port) -cne 'ConnectionRefused') {throw 'ASSERT: closed port'}
                $decoy=Join-Path $ProbeRoot 'decoy.docx'; $counter=Join-Path $ProbeRoot 'count.txt'; $stop=Join-Path $ProbeRoot 'stop'
                [IO.File]::WriteAllText($decoy,'original')
                $process=Start-Process $probe -ArgumentList 'touch',"`"$decoy`"","`"$counter`"","`"$stop`"" -WindowStyle Hidden -PassThru
                $null=$process.Handle
                $deadline=(Get-Date).AddSeconds(10)
                while (-not (Test-Path $counter) -and (Get-Date) -lt $deadline) {Start-Sleep -Milliseconds 100}
                [IO.File]::WriteAllText($stop,'')
                if (-not $process.WaitForExit(5000) -or $process.ExitCode -ne 0) {throw 'ASSERT: the probe did not stop by itself'}
                if ([IO.File]::ReadAllText($decoy) -cnotmatch '^changed by') {throw 'ASSERT: the file was not changed'}
            }
            finally {
                $listener.Stop()
                Get-ChildItem -LiteralPath $ProbeRoot -File | Remove-Item -Force
                [IO.Directory]::Delete($ProbeRoot)
            }
            """, GuestScript);
    }

    [Fact]
    public async Task TheGateRequestsAreUnderstoodByTheRealProtocol()
    {
        var name = $"WinSight-gate-{Guid.NewGuid():N}";
        var received = new List<FirewallCommandRequest>();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var server = ServeAsync(name, received, 5, stop.Token);

        await Run("$FirewallPipeName='" + name + "';" + """
            if ((Get-AskState) -cne 'NobodyToAsk') {throw 'ASSERT: paused state'}
            $old=Invoke-FirewallPipe 'GetStatus' 3
            if (-not $old.success -or $old.status.PSObject.Properties['ask']) {throw 'ASSERT: version 3 shows Ask'}
            Set-FirewallRule 'C:\Probes\app.exe' 'Block'
            [void](Invoke-FirewallPipe 'ListPending' 4 @{offset=0;limit=100})
            [void](Invoke-FirewallPipe 'AnswerPrompt' 4 @{ticket=[guid]::NewGuid().ToString();answer='AllowAlways'})
            """, GuestScript);
        await server;

        Assert.Equal(
            [FirewallCommand.GetStatus, FirewallCommand.GetStatus, FirewallCommand.UpsertPolicy,
                FirewallCommand.ListPending, FirewallCommand.AnswerPrompt],
            received.Select(request => request.Command));
        Assert.Equal([4, 3, 4, 4, 4], received.Select(request => request.ProtocolVersion));
        Assert.Equal(new AppFirewallPolicy(@"C:\Probes\app.exe", OutboundAction.Block), received[2].Policy);
        Assert.Equal(FirewallAnswer.AllowAlways, received[4].Answer);
    }

    [Fact]
    public async Task ARunContinuesOnlyAfterTheRestartItAskedFor()
    {
        await Run("""
            $Root=Join-Path ([IO.Path]::GetTempPath()) ('winsight-restart-'+[guid]::NewGuid().ToString('N'))
            $Evidence=$Root; $RestartNote=Join-Path $Root 'restart.json'
            [void](New-Item -ItemType Directory $Root)
            function New-Results {[ordered]@{startedUtc='fresh';gates=[ordered]@{}}}
            function Get-BootTime {$script:boot}
            function Restart-Computer([switch]$Force) {throw 'restarting'}
            function Resolve-CandidateFiles {$script:resolved=$true}
            function Assert-CandidateFiles {}
            function Request {
                $script:Results=New-Results; $Results.startedUtc='original'; $script:Manifest=@{'C:\a b\x.exe'='AB'}; $script:LimitedTasks=@('task')
                $Results.gates['10-done']=[ordered]@{status='PASS';seconds=1;detail='first time'}
                try {Request-GuestRestart '40-sign-in-start'} catch {if ($_.Exception.Message -cne 'restarting') {throw}}
                $script:Results=New-Results; $script:Manifest=@{}; $script:LimitedTasks=@(); $script:AfterRestart=$null
            }
            try {
                $Candidate=[pscustomobject]@{qualificationRunId='run-1'}
                $script:boot='monday'; Request; [void](Resume-AfterRestart)
                if ($AfterRestart -or $Results.gates.Count) {throw 'ASSERT: resumed without a restart'}
                if (Test-Path $RestartNote) {throw 'ASSERT: the note can be read twice'}

                Request; $script:boot='tuesday'; $Candidate=[pscustomobject]@{qualificationRunId='run-2'}; [void](Resume-AfterRestart)
                if ($AfterRestart -or $Results.gates.Count) {throw 'ASSERT: resumed another run'}

                $Candidate=[pscustomobject]@{qualificationRunId='run-1'}; Request; $script:boot='wednesday'; [void](Resume-AfterRestart)
                if (-not (Test-AfterRestart '40-sign-in-start') -or (Test-AfterRestart '46-ask-restart')) {throw 'ASSERT: wrong waiting gate'}
                if (-not $resolved -or $Manifest['C:\a b\x.exe'] -cne 'AB' -or $LimitedTasks[0] -cne 'task') {throw 'ASSERT: state lost'}
                [void](Invoke-Gate '10-done' {throw 'ran again'})
                [void](Invoke-Gate '40-sign-in-start' {'second half'})
                $saved=Get-Content (Join-Path $Evidence 'results.json') -Raw|ConvertFrom-Json
                if ($saved.startedUtc -cne 'original' -or $saved.gates.'10-done'.detail -cne 'first time' -or $saved.gates.'40-sign-in-start'.detail -cne 'second half') {throw 'ASSERT: results not continued'}
            }
            finally {
                Get-ChildItem -LiteralPath $Root -File | Remove-Item -Force
                [IO.Directory]::Delete($Root)
            }
            """, GuestScript);
    }

    private static async Task ServeAsync(
        string name, List<FirewallCommandRequest> received, int count, CancellationToken cancellationToken)
    {
        for (var i = 0; i < count; i++)
        {
            await using var pipe = new NamedPipeServerStream(
                name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            await pipe.WaitForConnectionAsync(cancellationToken);
            var request = await FirewallProtocolCodec.ReadRequestAsync(pipe, cancellationToken);
            received.Add(request);
            var response = new FirewallCommandResponse(request.ProtocolVersion, request.RequestId, Success: true);
            await FirewallProtocolCodec.WriteResponseAsync(pipe, request.Command switch
            {
                FirewallCommand.GetStatus => response with
                {
                    Status = new FirewallServiceStatus(
                        OutboundFirewallMode.Enforcement, EngineSupported: true, EnforcementEnabled: true,
                        EffectiveState: FirewallEnforcementState.Active,
                        Ask: FirewallAskState.Paused, AskPause: FirewallAskPause.NobodyToAsk),
                },
                FirewallCommand.ListPending => response with
                {
                    Pending = [],
                    SnapshotVersion = new string('A', 64),
                    SnapshotCount = 0,
                },
                _ => response,
            }, cancellationToken);
            pipe.WaitForPipeDrain();
        }
    }
}
