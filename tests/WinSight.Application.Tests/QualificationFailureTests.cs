using Xunit;

namespace WinSight.Application.Tests;

[Collection(QualificationPowerShellCollection.Name)]
public sealed class QualificationFailureTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task McpShutdownRequiresSuccessfulExitAndPreservesPrimaryError(bool core)
    {
        await Run("Test-McpServer.ps1", core, """
            function Start-Fixture([string]$body) {
                $info = [Diagnostics.ProcessStartInfo]::new()
                $info.FileName = (Get-Process -Id $PID).Path
                $info.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
                $info.UseShellExecute = $false
                $info.CreateNoWindow = $true
                $info.RedirectStandardInput = $true
                $info.RedirectStandardOutput = $true
                $info.RedirectStandardError = $true
                $script:process = [Diagnostics.Process]::Start($info)
                $script:stderrTask = $script:process.StandardError.ReadToEndAsync()
                $script:legComplete = $true
                if ($script:process.StandardOutput.ReadLine() -ne 'ready') { throw 'Fixture did not start' }
            }
            Start-Fixture "[Console]::WriteLine('ready'); [void][Console]::In.ReadToEnd(); exit 0"
            Stop-McpServer
            Start-Fixture "[Console]::WriteLine('ready'); [Console]::Error.WriteLine('private-fixture'); exit 17"
            $errorText = ''
            try { Stop-McpServer } catch { $errorText = $_.Exception.Message }
            if ($errorText -notmatch 'exit code 17' -or $errorText -match 'private-fixture') { throw 'ASSERT: bad exit ignored or raw stderr leaked' }
            Start-Fixture "[Console]::WriteLine('ready'); [Console]::Error.WriteLine('private-fixture'); exit 1"
            $script:legComplete = $false
            $errorText = ''
            try {
                try { Receive-McpResponse -ExpectedId 73 }
                finally { Stop-McpServer }
            } catch { $errorText = $_.Exception.Message }
            if ($errorText -notmatch 'closed stdout before response 73' -or $errorText -match 'private-fixture') {
                throw 'ASSERT: early EOF was replaced by cleanup or leaked stderr'
            }
            foreach ($primary in $false,$true) {
                Start-Fixture "[Console]::WriteLine('ready'); Start-Sleep -Seconds 16"
                $child = $script:process.Id
                $script:legComplete = -not $primary
                $errorText = ''
                try {
                    try { if ($primary) { throw 'primary assertion' } }
                    finally { Stop-McpServer }
                } catch { $errorText = $_.Exception.Message }
                if ($primary -and $errorText -ne 'primary assertion') { throw 'ASSERT: cleanup masked the failure' }
                if (-not $primary -and $errorText -notmatch 'timed out') { throw 'ASSERT: forced cleanup counted as success' }
                if (Get-Process -Id $child -ErrorAction SilentlyContinue) { throw 'ASSERT: fixture still running' }
            }
            """);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UpgradeUsesDistinctPhaseLogsAndReportsFirstFailureWithoutPaths(bool core)
    {
        await Run("Test-InstallerUpgrade.ps1", core, """
            $tempRoot = [IO.Path]::GetTempPath()
            $script:setupLogs = $tempRoot
            $PrivateLogDirectory = $null
            $script:logs = @()
            function Start-Process($FilePath,$ArgumentList,[switch]$Wait,[switch]$PassThru) {
                $arg = @($ArgumentList | Where-Object { $_ -like '/LOG=*' })
                if ($arg.Count -ne 1) { throw 'ASSERT: no dedicated Inno log' }
                $log = $arg[0].Substring(5).Trim('"')
                if ($script:logs -contains $log) { throw 'ASSERT: log overwritten' }
                $script:logs += $log
                [IO.File]::WriteAllLines($log, [string[]]@('Destination filename: C:\Users\private-fixture\app.dll','Error 32: private-fixture','Error 5: private-fixture'), [Text.Encoding]::Unicode)
                return [pscustomobject]@{ ExitCode = if ($script:logs.Count -eq 3) { 5 } else { 0 } }
            }
            try {
                Install-WinSight 'new' 'fresh install' 'fresh'
                Install-WinSight 'old' 'old install' 'previous'
                $errorText = ''
                try { Install-WinSight 'new' 'old install' 'upgrade' } catch { $errorText = $_.Exception.Message }
                if ($script:logs.Count -ne 3 -or $errorText -notmatch 'upgrade.*exit code 5.*32' -or $errorText -match 'private-fixture') {
                    throw 'ASSERT: failure lost phase, first error code or privacy'
                }
            } finally {
                foreach ($log in $script:logs) { [IO.File]::Delete($log) }
            }
            """);
    }

    [Fact]
    public async Task UpgradeChecksProfileAndServiceAndPreservesASetupAbort()
    {
        await Run("Test-InstallerUpgrade.ps1", false, """
            function Start-Process { throw 'ASSERT: no real installer' }
            $script:state = 'old'
            function Get-UpgradeState { return $script:state }
            function Get-InstalledContent { return ,@{ 'fixture.dll' = 'old' } }
            function Assert-InstalledContent { $script:rollbackChecked = $true; throw 'secondary inventory failure' }
            function Install-WinSight($Installer,$Directory,$Phase) {
                if ($Phase -ne 'upgrade') { throw 'ASSERT: wrong phase' }
                if ($script:abort) { throw 'original exit code 5' }
                $script:state = 'changed'
            }
            $script:abort = $true
            $script:rollbackChecked = $false
            $failure = ''
            try { Invoke-WinSightUpgrade 'candidate' 'fixture' } catch { $failure = $_.Exception.Message }
            if ($failure -ne 'original exit code 5' -or -not $script:rollbackChecked) { throw 'ASSERT: missing rollback check or original abort' }
            $script:abort = $false
            $failure = ''
            try { Invoke-WinSightUpgrade 'candidate' 'fixture' } catch { $failure = $_.Exception.Message }
            if ($failure -notmatch 'language preference or service') { throw 'ASSERT: ignored unexpected profile or service change' }
            """);
    }

    private static async Task Run(string script, bool core, string body)
    {
        var start = PowerShellProcessEvidence.StartInfo();
        if (core)
        {
            start.FileName = "pwsh.exe";
            start.Environment.Remove("PSModulePath");
        }
        start.Environment["WS_TEST_SCRIPT"] = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "..", "scripts", script));
        PowerShellProcessEvidence.EncodedCommand(start, """
            $ErrorActionPreference = 'Stop'
            Set-StrictMode -Version Latest
            $errors = $null
            $ast = [Management.Automation.Language.Parser]::ParseFile($env:WS_TEST_SCRIPT,[ref]$null,[ref]$errors)
            if ($errors.Count) { throw 'Script parse error' }
            foreach ($fn in $ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] }) {
                . ([scriptblock]::Create($fn.Extent.Text))
            }
            """ + "\n" + body + "\nexit 0");
        var result = await PowerShellProcessEvidence.Run(start, TimeSpan.FromSeconds(60), _ => { });
        Assert.True(result.ExitCode == 0, $"{result.Stdout}\n{result.Stderr}");
    }
}
