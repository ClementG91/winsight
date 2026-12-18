using Xunit;

namespace WinSight.Application.Tests;

public sealed partial class NetworkQualificationLifecycleRegressionTests
{
    [Theory]
    [InlineData("", false)]
    [InlineData("33-wfp-full", false)]
    [InlineData("37-wfp-ask-measurement", true)]
    public async Task TheAskFirewallMeasurementRunsOnlyWhenARequestNamesIt(string requested, bool expected)
    {
        await Run("$Gates=@('" + requested + "'|Where-Object {$_});$expected=$" + expected + ";" + """
            $guestAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $env:WINSIGHT_LIFECYCLE_HARNESS 'guest\qualify.ps1'),[ref]$null,[ref]$null)
            foreach ($name in 'knownGates','expectedGates') {
                $assignment=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq "`$$name"},$true)
                if (-not $assignment) {throw "ASSERT: $name is no longer assigned"}
                Invoke-Expression $assignment.Extent.Text
            }
            if ('37-wfp-ask-measurement' -cnotin $knownGates) {throw 'ASSERT: the measurement gate is unknown'}
            if (('37-wfp-ask-measurement' -cin $expectedGates) -ne $expected) {throw 'ASSERT: wrong measurement gate selection'}
            if ('99-residue' -cnotin $expectedGates) {throw 'ASSERT: a mandatory gate is missing'}
            """, "Invoke-HyperVQualification.ps1");
    }

    // Compiles the measurement with the compiler Windows ships and checks it without opening WFP.
    [Fact]
    public async Task TheAskFirewallMeasurementPassesItsSelfTest()
    {
        await Run("""
            $script=[IO.Path]::GetFullPath([IO.Path]::Combine($env:WINSIGHT_LIFECYCLE_HARNESS,'..','..','Measure-AskFirewall.ps1'))
            $output=& $script -SelfTest
            if ($LASTEXITCODE -ne 0 -or $output -cnotcontains 'selftest PASS') {throw "ASSERT: self-test exit $LASTEXITCODE $output"}
            # The self-test drops its thread's extra privileges like the measurement does: only the
            # service's remain, whatever this account had.
            $kept=@($output | Where-Object {$_ -clike 'privileges kept:*'})
            if ($kept.Count -ne 1) {throw "ASSERT: no privilege drop reported: $output"}
            $names=@(($kept[0] -replace '^privileges kept:\s*','') -split ',\s*' | Where-Object {$_})
            foreach ($name in $names) { if ($name -cnotin 'SeChangeNotifyPrivilege','SeImpersonatePrivilege','SeSystemProfilePrivilege') {throw "ASSERT: kept $name"} }
            """, "Invoke-HyperVQualification.ps1");
    }

    /// <summary>
    /// Task Scheduler refuses a privilege list for a task that runs as SYSTEM (measured: "unexpected
    /// node Privilege"), so gate 37 never started. The thread that drives the filtering engine drops
    /// the extra privileges itself, in the measurement and in the armed child: the Windows tools the
    /// measurement starts keep the task's rights (gate 37 then found time "already failing": access
    /// denied to a tool that had inherited the reduced rights).
    /// </summary>
    [Fact]
    public void TheMeasurementTaskAsksTaskSchedulerOnlyForWhatItAccepts()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var script = File.ReadAllText(Path.Combine(root, "scripts", "Measure-AskFirewall.ps1"));
        Assert.Contains("New-ScheduledTaskPrincipal -UserId 'S-1-5-18'", script, StringComparison.Ordinal);
        Assert.DoesNotContain("-RequiredPrivilege", script, StringComparison.Ordinal);
        var program = File.ReadAllText(Path.Combine(root, "scripts", "validation", "ask-firewall", "Program.cs"));
        var measure = program[program.IndexOf("private static int Measure(", StringComparison.Ordinal)..];
        var drop = measure.IndexOf("ServiceToken.ActAs(ServicePrivileges)", StringComparison.Ordinal);
        var check = measure.IndexOf("var privileges = ServiceToken.Privileges();", StringComparison.Ordinal);
        Assert.True(drop > 0 && drop < check, $"{drop}, {check}");
        var hold = program[program.IndexOf("private static int Hold(", StringComparison.Ordinal)..];
        Assert.True(hold.IndexOf("ServiceToken.ActAs(ServicePrivileges)", StringComparison.Ordinal)
            is > 0 and var act && act < hold.IndexOf("firewall.Add(", StringComparison.Ordinal));
        Assert.DoesNotContain("KeepOnly", program, StringComparison.Ordinal);
        Assert.DoesNotContain("whoami", program, StringComparison.Ordinal);
    }
}
