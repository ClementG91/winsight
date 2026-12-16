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
            """, "Invoke-HyperVQualification.ps1");
    }
}
