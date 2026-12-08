[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^\d+\.\d+\.\d+([-.][0-9A-Za-z.-]+)?$')]
    [string]$Version,

    [ValidateSet("x64", "arm64")]
    [string[]]$Architectures = @("x64", "arm64"),

    [string]$OutputPath = "out\release",
    [string]$InnoCompiler,
    [switch]$SkipInstaller,
    [switch]$SkipSbom,

    # Fail the build if no signing certificate is configured.
    [switch]$RequireSignature,

    # Force unsigned output even if signing credentials exist in the caller's environment.
    [switch]$DisableSignature
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
if ($RequireSignature -and $DisableSignature)
{
    throw "RequireSignature and DisableSignature are mutually exclusive."
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$outputRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $OutputPath))
if (-not $outputRoot.StartsWith($repoRoot + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase))
{
    throw "OutputPath must stay inside the repository: $outputRoot"
}

if (Test-Path -LiteralPath $outputRoot)
{
    Remove-Item -LiteralPath $outputRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $outputRoot | Out-Null

$nativeArchitecture = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString())
{
    "X64" { "x64" }
    "Arm64" { "arm64" }
    default { $null }
}

if (-not $SkipSbom)
{
    dotnet tool restore
    if ($LASTEXITCODE -ne 0) { throw "dotnet tool restore failed." }
}

if (-not $SkipInstaller)
{
    if ([string]::IsNullOrWhiteSpace($InnoCompiler))
    {
        # Validate what we depend on, not $LASTEXITCODE. Install-InnoSetup.ps1 is a PowerShell
        # script, so it never sets an exit code of its own -- the check here read whichever native
        # command ran last, anywhere. On a clean shell with -SkipSbom nothing had run at all and
        # StrictMode failed on the unset variable, which is how this surfaced. The script stops on
        # error by itself; what matters afterwards is whether it handed back a usable path.
        $InnoCompiler = & (Join-Path $PSScriptRoot "Install-InnoSetup.ps1") | Select-Object -Last 1
        if ([string]::IsNullOrWhiteSpace($InnoCompiler))
        {
            throw "Unable to install or locate Inno Setup."
        }
    }
    $InnoCompiler = (Resolve-Path -LiteralPath $InnoCompiler).Path
}

# WS-53. Each executable used to be published self-contained *and* single-file, so the package
# carried three complete copies of the .NET runtime (431 MB installed for x64). They are now
# published self-contained into separate directories and merged into one: the runtime, and every
# assembly the three have in common, is present once. That only works if two publishes never put
# different bytes under the same name - one program would then load the other's build of an
# assembly - so the merge refuses any such collision instead of letting the last copy win.
function Merge-PublishOutput
{
    param(
        [Parameter(Mandatory)][string]$Source,
        [Parameter(Mandatory)][string]$Destination,
        [Parameter(Mandatory)][string]$Label
    )

    $sourceRoot = (Resolve-Path -LiteralPath $Source).Path.TrimEnd('\')
    foreach ($file in Get-ChildItem -LiteralPath $sourceRoot -Recurse -File -Force)
    {
        # Debug symbols were never shipped; the single-file publish left them beside the executable.
        if ($file.Extension -eq '.pdb') { continue }
        $relative = $file.FullName.Substring($sourceRoot.Length + 1)
        $target = Join-Path $Destination $relative
        if (Test-Path -LiteralPath $target)
        {
            $existing = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
            $incoming = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
            if ($existing -ne $incoming)
            {
                throw "The $Label publish has a different $relative from an earlier publish. The executables share one directory, so every file they have in common must be identical: align the dependency (Directory.Packages.props) instead of shipping two builds under one name."
            }
            continue
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
        Copy-Item -LiteralPath $file.FullName -Destination $target
    }
}

foreach ($architecture in $Architectures)
{
    $rid = "win-$architecture"
    $workRoot = Join-Path $outputRoot "work\$rid"
    $packageRoot = Join-Path $outputRoot "package\$rid"
    New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null

    $applications = @(
        @{ Label = "CLI"; Project = "src\WinSight.Cli\WinSight.Cli.csproj"; Output = "cli" },
        @{ Label = "Dashboard"; Project = "src\WinSight.Dashboard\WinSight.Dashboard.csproj"; Output = "dashboard" },
        @{ Label = "Firewall service"; Project = "src\WinSight.FirewallService\WinSight.FirewallService.csproj"; Output = "service" }
    )
    foreach ($application in $applications)
    {
        $publishRoot = Join-Path $workRoot $application.Output
        New-Item -ItemType Directory -Path $publishRoot -Force | Out-Null
        dotnet publish (Join-Path $repoRoot $application.Project) `
            -c Release -r $rid --self-contained true `
            -p:Version=$Version -p:PublishSingleFile=false -o $publishRoot
        if ($LASTEXITCODE -ne 0) { throw "$($application.Label) publish failed for $rid." }
        Merge-PublishOutput -Source $publishRoot -Destination $packageRoot -Label $application.Label
    }

    Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $repoRoot "LICENSE") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $repoRoot "docs\INSTALLATION.md") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $repoRoot "docs\DETECTIONS.md") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $repoRoot "docs\MCP.md") -Destination $packageRoot
    # The runtime validation protocol travels with the build it validates. Shipping the artifact
    # without it meant a validator had to clone the repository to exercise the one thing CI cannot
    # cover -- and a clean VM, which is exactly where this belongs, has neither git nor gh.
    Copy-Item -LiteralPath (Join-Path $repoRoot "docs\ARM64_VALIDATION.md") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Test-WfpValidation.ps1") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Test-TrustBoundary.ps1") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Test-IpcBoundary.ps1") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "Test-IpcNetworkObserver.ps1") -Destination $packageRoot
    Copy-Item -LiteralPath (Join-Path $repoRoot "assets\branding") `
        -Destination (Join-Path $packageRoot "assets\branding") -Recurse

    & (Join-Path $PSScriptRoot "Test-PeArchitecture.ps1") `
        -Path (Join-Path $packageRoot "winsight.exe") -Architecture $architecture
    & (Join-Path $PSScriptRoot "Test-PeArchitecture.ps1") `
        -Path (Join-Path $packageRoot "winsight-dashboard.exe") -Architecture $architecture
    & (Join-Path $PSScriptRoot "Test-PeArchitecture.ps1") `
        -Path (Join-Path $packageRoot "winsight-firewall-service.exe") -Architecture $architecture
    # The shared runtime is loaded by all three; a runtime of the wrong architecture would fail
    # every one of them at start, before any of their own checks could run.
    foreach ($runtimeFile in @("hostfxr.dll", "hostpolicy.dll", "coreclr.dll"))
    {
        & (Join-Path $PSScriptRoot "Test-PeArchitecture.ps1") `
            -Path (Join-Path $packageRoot $runtimeFile) -Architecture $architecture
    }
    & (Join-Path $PSScriptRoot "Test-Branding.ps1") `
        -BrandingPath (Join-Path $packageRoot "assets\branding") `
        -ExecutablePaths @(
            (Join-Path $packageRoot "winsight.exe"),
            (Join-Path $packageRoot "winsight-dashboard.exe"))
    if ($architecture -eq $nativeArchitecture)
    {
        & (Join-Path $PSScriptRoot "Test-McpServer.ps1") `
            -ServerPath (Join-Path $packageRoot "winsight.exe") -Version $Version
    }
    else
    {
        Write-Output "Skipping the $architecture MCP execution test on this $nativeArchitecture host; native CI runs it."
    }

    # Finalize signatures before the SBOM records executable hashes. The inventory embedded in
    # the archive and attested for the installer must describe the same final payload bytes.
    # Only WinSight's own binaries. The package now also holds the .NET runtime (createdump.exe
    # among it) and NuGet dependencies, which carry their publisher's signature; re-signing them
    # would put WinSight's name on code WinSight did not write.
    # -Recurse: WinSight's satellite resource assemblies live in per-language subfolders.
    $signTargets = @(Get-ChildItem -LiteralPath $packageRoot -File -Recurse |
        Where-Object { $_.Name -like 'winsight*.exe' -or $_.Name -like 'winsight*.dll' -or $_.Name -like 'WinSight.*.dll' } |
        ForEach-Object { $_.FullName })
    if ($signTargets.Count -eq 0)
    {
        throw "No executables found to sign under $packageRoot."
    }
    if ($DisableSignature)
    {
        & (Join-Path $PSScriptRoot "Sign-Artifacts.ps1") `
            -Path $signTargets -CertificateBase64 "" -CertificatePassword ""
    }
    else
    {
        & (Join-Path $PSScriptRoot "Sign-Artifacts.ps1") `
            -Path $signTargets -RequireSignature:$RequireSignature
    }
    if ($LASTEXITCODE -ne 0)
    {
        throw "Signing stage failed for $rid."
    }

    # The list of what this version installs, read by the next version's setup: a file this list
    # names and the next one does not is removed on upgrade, so a runtime file dropped by a later
    # .NET servicing release does not stay beside the executables. Written before the SBOM so the
    # SBOM covers it; the SBOM's own _manifest files ship in every version and are never stale.
    $installManifest = Join-Path $packageRoot "install-manifest.txt"
    $packagePrefix = $packageRoot.TrimEnd('\').Length + 1
    $installedFiles = @(Get-ChildItem -LiteralPath $packageRoot -Recurse -File -Force |
        ForEach-Object { $_.FullName.Substring($packagePrefix) }) + @("install-manifest.txt")
    Set-Content -LiteralPath $installManifest -Encoding ascii `
        -Value ($installedFiles | Sort-Object -Unique)

    if (-not $SkipSbom)
    {
        $namespace = "https://github.com/ClementG91/winsight/releases/tag/v$Version/$rid"
        dotnet tool run sbom-tool generate `
            -b $packageRoot -bc (Join-Path $repoRoot "src") -pn WinSight -pv $Version `
            -ps "WinSight contributors" -nsb $namespace -D true `
            -cd "--DirectoryExclusionList **/bin/**"
        if ($LASTEXITCODE -ne 0) { throw "SBOM generation failed for $rid." }

        $sbomName = "winsight-v$Version-$rid.spdx.json"
        $sbomPath = Join-Path $outputRoot $sbomName
        $packageSbomPath = Join-Path $packageRoot "_manifest\spdx_2.2\manifest.spdx.json"
        $sbom = Get-Content -LiteralPath $packageSbomPath -Raw | ConvertFrom-Json
        $sbomPackageNames = @($sbom.packages | ForEach-Object name)
        if ($sbomPackageNames -notcontains "WinSight")
        {
            throw "SBOM does not identify the WinSight package."
        }
        if ($sbomPackageNames -notcontains "Microsoft.NETCore.App.Runtime.$rid")
        {
            throw "SBOM does not contain the expected $rid .NET runtime pack."
        }
        if ($sbomPackageNames | Where-Object { $_ -match '^(xunit|Microsoft\.NET\.Test\.Sdk)' })
        {
            throw "SBOM unexpectedly contains test-only packages."
        }

        Copy-Item -LiteralPath $packageSbomPath -Destination $sbomPath
        if ((Get-Item -LiteralPath $sbomPath).Length -gt 16MB)
        {
            throw "SBOM exceeds GitHub's 16 MB attestation limit."
        }
        $sbomHash = (Get-FileHash -LiteralPath $sbomPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Set-Content -LiteralPath "$sbomPath.sha256" -Value "$sbomHash  $sbomName" -Encoding ascii
    }

    $archiveName = "winsight-v$Version-$rid.zip"
    $archivePath = Join-Path $outputRoot $archiveName
    Compress-Archive -Path (Join-Path $packageRoot "*") -DestinationPath $archivePath -CompressionLevel Optimal
    $archive = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
    try
    {
        $archiveEntries = @($archive.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
        $requiredEntries = @(
            "winsight.exe",
            "winsight-dashboard.exe",
            "winsight-firewall-service.exe",
            "hostfxr.dll",
            "coreclr.dll",
            "install-manifest.txt",
            "README.md",
            "LICENSE",
            "INSTALLATION.md",
            "DETECTIONS.md",
            "MCP.md",
            "ARM64_VALIDATION.md",
            "Test-WfpValidation.ps1",
            "Test-TrustBoundary.ps1",
            "Test-IpcBoundary.ps1",
            "Test-IpcNetworkObserver.ps1",
            "assets/branding/winsight-logo.png",
            "assets/branding/winsight-logo-256.png",
            "assets/branding/winsight.ico",
            "assets/branding/README.md"
        )
        if (-not $SkipSbom)
        {
            $requiredEntries += "_manifest/spdx_2.2/manifest.spdx.json"
        }
        foreach ($requiredEntry in $requiredEntries)
        {
            if ($archiveEntries -notcontains $requiredEntry)
            {
                throw "$archiveName is missing required entry $requiredEntry."
            }
        }
    }
    finally
    {
        $archive.Dispose()
    }
    $archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath "$archivePath.sha256" -Value "$archiveHash  $archiveName" -Encoding ascii

    if (-not $SkipInstaller)
    {
        & $InnoCompiler (Join-Path $repoRoot "installer\WinSight.iss") `
            "/DMyAppVersion=$Version" `
            "/DMyArchitecture=$architecture" `
            "/DMySourceDir=$packageRoot" `
            "/DMyOutputDir=$outputRoot" `
            "/DMyRepoRoot=$repoRoot"
        if ($LASTEXITCODE -ne 0) { throw "Installer build failed for $rid." }

        $installerName = "winsight-v$Version-$rid-setup.exe"
        $installerPath = Join-Path $outputRoot $installerName
        & (Join-Path $PSScriptRoot "Test-Branding.ps1") `
            -BrandingPath (Join-Path $packageRoot "assets\branding") `
            -ExecutablePaths @($installerPath)

        # The installer is produced after the archive, so it needs its own signing pass - again
        # before its checksum, for the same reason.
        if ($DisableSignature)
        {
            & (Join-Path $PSScriptRoot "Sign-Artifacts.ps1") `
                -Path @($installerPath) -CertificateBase64 "" -CertificatePassword ""
        }
        else
        {
            & (Join-Path $PSScriptRoot "Sign-Artifacts.ps1") `
                -Path @($installerPath) -RequireSignature:$RequireSignature
        }
        if ($LASTEXITCODE -ne 0)
        {
            throw "Signing stage failed for the $rid installer."
        }

        $installerHash = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Set-Content -LiteralPath "$installerPath.sha256" -Value "$installerHash  $installerName" -Encoding ascii
    }
}

Write-Output "Release artifacts created in $outputRoot"
