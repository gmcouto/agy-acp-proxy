<#
.SYNOPSIS
    Install the latest agy-acp-proxy release binary from GitHub and add it to your User PATH.

.DESCRIPTION
    Downloads the matching Windows release archive (x86_64 or aarch64) from GitHub Releases,
    verifies its SHA-256 checksum against SHA256SUMS, installs agy-acp-proxy.exe into a
    per-user bin directory (default: %LOCALAPPDATA%\Programs\agy-acp-proxy\bin), adds
    that directory to the User PATH (and the current PowerShell session), and automatically
    registers the Antigravity Proxy provider in T3 Code when T3 Code is detected.

.PARAMETER Version
    Install a specific release tag (e.g. v0.1.0). Defaults to $env:AGY_ACP_PROXY_VERSION or latest.

.PARAMETER InstallDir
    Target bin directory. Defaults to $env:AGY_ACP_PROXY_INSTALL_DIR or %LOCALAPPDATA%\Programs\agy-acp-proxy\bin.

.PARAMETER Repo
    GitHub repository in owner/name format. Defaults to $env:AGY_ACP_PROXY_REPO or gmcouto/agy-acp-proxy.

.PARAMETER NoModifyPath
    Skip modifying the User PATH environment variable (also via $env:AGY_ACP_PROXY_NO_MODIFY_PATH = '1').

.PARAMETER NoT3Setup
    Skip automatic T3 Code provider registration (also via $env:AGY_ACP_PROXY_NO_T3_SETUP = '1').

.EXAMPLE
    irm https://raw.githubusercontent.com/gmcouto/agy-acp-proxy/master/scripts/install.ps1 | iex

.EXAMPLE
    .\scripts\install.ps1 -Version v0.1.0 -InstallDir "$env:USERPROFILE\.local\bin" -NoT3Setup
#>
[CmdletBinding()]
param(
    [string]$Version = $env:AGY_ACP_PROXY_VERSION,
    [string]$InstallDir = $env:AGY_ACP_PROXY_INSTALL_DIR,
    [string]$Repo = $(if ($env:AGY_ACP_PROXY_REPO) { $env:AGY_ACP_PROXY_REPO } else { 'gmcouto/agy-acp-proxy' }),
    [switch]$NoModifyPath,
    [switch]$NoT3Setup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $NoModifyPath -and $env:AGY_ACP_PROXY_NO_MODIFY_PATH -eq '1') {
    $NoModifyPath = $true
}

if (-not $NoT3Setup -and $env:AGY_ACP_PROXY_NO_T3_SETUP -eq '1') {
    $NoT3Setup = $true
}

if (-not $InstallDir) {
    if ($env:LOCALAPPDATA) {
        $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\agy-acp-proxy\bin'
    } else {
        $InstallDir = Join-Path $env:USERPROFILE '.local\bin'
    }
}

$BinName = 'agy-acp-proxy.exe'

# Ensure TLS 1.2+ on Windows PowerShell 5.1.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on runtimes where ServicePointManager security protocol is managed automatically.
}

function Get-WindowsTarget {
    $arch = $null
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = $null
    }

    if (-not $arch) {
        if ($env:PROCESSOR_ARCHITEW6432) {
            $arch = $env:PROCESSOR_ARCHITEW6432
        } else {
            $arch = $env:PROCESSOR_ARCHITECTURE
        }
    }

    switch -Regex ($arch) {
        '^(Arm64|ARM64|aarch64)$' { return 'aarch64-pc-windows-msvc' }
        '^(X64|AMD64|x86_64)$'    { return 'x86_64-pc-windows-msvc' }
        default {
            throw "Unsupported Windows architecture: '$arch'. Supported architectures: x86_64, aarch64."
        }
    }
}

function Resolve-LatestVersion {
    param([string]$Repository)

    $latestUrl = "https://github.com/$Repository/releases/latest"
    $tag = $null

    # 1. Resolve via redirect first to avoid unauthenticated GitHub REST API rate limits.
    try {
        $request = [System.Net.HttpWebRequest]::Create($latestUrl)
        $request.Method = 'HEAD'
        $request.AllowAutoRedirect = $false
        $request.UserAgent = 'agy-acp-proxy-installer'
        $request.Timeout = 15000
        try {
            $response = $request.GetResponse()
        } catch [System.Net.WebException] {
            $response = $_.Exception.Response
        }
        if ($null -ne $response) {
            try {
                $location = $response.Headers['Location']
                if ($location -and $location -match '/releases/tag/([^/?#]+)') {
                    $tag = $Matches[1]
                }
            } finally {
                $response.Dispose()
            }
        }
    } catch {
        $tag = $null
    }

    # 2. Fall back to the GitHub Releases API if redirect inspection did not return a tag.
    if (-not $tag) {
        $apiUrl = "https://api.github.com/repos/$Repository/releases/latest"
        $release = Invoke-RestMethod -Uri $apiUrl -Headers @{ 'User-Agent' = 'agy-acp-proxy-installer' }
        if ($release -and $release.tag_name) {
            $tag = [string]$release.tag_name
        }
    }

    if (-not $tag) {
        throw "Could not determine the latest release version from $latestUrl. Set `$env:AGY_ACP_PROXY_VERSION = 'vX.Y.Z' and retry."
    }

    return $tag
}

function Format-VersionTag {
    param([string]$RawVersion)
    if ($RawVersion.StartsWith('v')) {
        return $RawVersion
    }
    return "v$RawVersion"
}

function Normalize-PathEntry {
    param([string]$Entry)
    return $Entry.Trim().TrimEnd('\', '/')
}

function Add-ToUserPath {
    param([string]$Directory)

    $normalizedTarget = Normalize-PathEntry $Directory

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if ($userPath) {
        $entries = @($userPath -split ';' | Where-Object { $_.Trim() -ne '' })
    }

    $alreadyInUserPath = $false
    foreach ($entry in $entries) {
        if ((Normalize-PathEntry $entry).Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyInUserPath = $true
            break
        }
    }

    if (-not $alreadyInUserPath) {
        $newUserPath = if ($entries.Count -gt 0) {
            ($entries + $Directory) -join ';'
        } else {
            $Directory
        }
        [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
        Write-Host "Added $Directory to your User PATH."
    } else {
        Write-Host "$Directory is already in your User PATH."
    }

    # Also update the current PowerShell session so agy-acp-proxy is immediately runnable.
    $sessionEntries = @($env:Path -split ';' | Where-Object { $_.Trim() -ne '' })
    $inSession = $false
    foreach ($entry in $sessionEntries) {
        if ((Normalize-PathEntry $entry).Equals($normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:Path = "$Directory;$env:Path"
    }
}

function Stop-RunningProxy {
    param(
        [string]$CandidateBin,
        [string]$ExistingBin,
        [string]$TempDir
    )

    if ($env:AGY_ACP_PROXY_ACTIVE) {
        return
    }

    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $helpErrPath = Join-Path $TempDir 'stop_help.err'
        $stopErrPath = Join-Path $TempDir 'stop.err'

        $stopOut = ''
        $stopExit = 0
        $ranStop = $false

        $helpExit = 1
        $helpOutput = ''
        try {
            $global:LASTEXITCODE = 0
            $helpOutput = (& $CandidateBin daemon stop --help 2>$helpErrPath | Out-String)
            $helpExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
        } catch {
            $helpExit = 1
        }
        $global:LASTEXITCODE = 0

        $usedCandidateDrain = $false
        if ($helpExit -eq 0 -and $helpOutput -match '--drain-clients') {
            try {
                $global:LASTEXITCODE = 0
                $stopOut = (& $CandidateBin daemon stop --drain-clients --force 2>$stopErrPath | Out-String).Trim()
                $stopExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
                $ranStop = $true
                $usedCandidateDrain = $true
            } catch {
                $stopExit = 1
                $ranStop = $true
                $usedCandidateDrain = $true
            }
            $global:LASTEXITCODE = 0
        }

        if ((-not $ranStop -or ($usedCandidateDrain -and $stopExit -ne 0)) -and (Test-Path -LiteralPath $ExistingBin)) {
            $oldHelpExit = 1
            $oldHelpOutput = ''
            try {
                $global:LASTEXITCODE = 0
                $oldHelpOutput = (& $ExistingBin daemon stop --help 2>$helpErrPath | Out-String)
                $oldHelpExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
            } catch {
                $oldHelpExit = 1
            }
            $global:LASTEXITCODE = 0

            $global:LASTEXITCODE = 0
            if (-not $usedCandidateDrain -and $oldHelpExit -eq 0 -and $oldHelpOutput -match '--drain-clients') {
                $stopOut = (& $ExistingBin daemon stop --drain-clients --force 2>$stopErrPath | Out-String).Trim()
                $stopExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
                $ranStop = $true
            } else {
                $stopOut = (& $ExistingBin daemon stop 2>$stopErrPath | Out-String).Trim()
                $stopExit = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }
                $ranStop = $true
            }
            $global:LASTEXITCODE = 0
        }

        if ($ranStop) {
            if ($stopOut) {
                Write-Host $stopOut
            }
            if (Test-Path -LiteralPath $stopErrPath) {
                $rawErr = Get-Content -LiteralPath $stopErrPath -Raw -ErrorAction SilentlyContinue
                if ($null -ne $rawErr) {
                    $trimmedErr = ([string]$rawErr).Trim()
                    if ($trimmedErr) {
                        Write-Warning $trimmedErr
                    }
                }
            }
            if ($stopExit -ne 0) {
                Write-Warning "Best-effort stop of running agy-acp-proxy exited with code $stopExit; continuing installation."
            }
        }
    } catch {
        Write-Warning "Best-effort stop of running agy-acp-proxy failed: $($_.Exception.Message)"
    } finally {
        $ErrorActionPreference = $prevEap
        $global:LASTEXITCODE = 0
    }
}

$prevProgressPreference = $ProgressPreference
$ProgressPreference = 'SilentlyContinue'
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-acp-proxy-install-" + [Guid]::NewGuid().ToString('N'))

try {
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

    $target = Get-WindowsTarget
    $resolvedVersion = if ($Version) {
        Format-VersionTag $Version
    } else {
        Write-Host "Resolving latest release for $Repo..."
        Resolve-LatestVersion -Repository $Repo
    }

    $pkgDir = "agy-acp-proxy-$resolvedVersion-$target"
    $archiveName = "$pkgDir.zip"
    $baseUrl = "https://github.com/$Repo/releases/download/$resolvedVersion"
    $archiveUrl = "$baseUrl/$archiveName"
    $checksumsUrl = "$baseUrl/SHA256SUMS"

    $archivePath = Join-Path $tmpDir $archiveName
    $checksumsPath = Join-Path $tmpDir 'SHA256SUMS'

    Write-Host "Installing agy-acp-proxy $resolvedVersion ($target)..."
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing -Headers @{ 'User-Agent' = 'agy-acp-proxy-installer' }
    Invoke-WebRequest -Uri $checksumsUrl -OutFile $checksumsPath -UseBasicParsing -Headers @{ 'User-Agent' = 'agy-acp-proxy-installer' }

    Write-Host 'Verifying SHA-256 checksum...'
    $expectedHash = $null
    foreach ($line in Get-Content -Path $checksumsPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $archiveName) {
                $expectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }

    if (-not $expectedHash) {
        throw "Checksum entry for $archiveName not found in SHA256SUMS."
    }

    $actualHash = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 checksum mismatch for $archiveName!`n  Expected: $expectedHash`n  Actual:   $actualHash"
    }

    $extractDir = Join-Path $tmpDir 'extracted'
    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    $extractedBin = Join-Path (Join-Path $extractDir $pkgDir) $BinName
    if (-not (Test-Path -LiteralPath $extractedBin)) {
        throw "Expected binary not found in archive: $pkgDir\$BinName"
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $destPath = Join-Path $InstallDir $BinName

    Stop-RunningProxy -CandidateBin $extractedBin -ExistingBin $destPath -TempDir $tmpDir

    foreach ($oldFile in @(Get-ChildItem -LiteralPath $InstallDir -Filter '.agy-acp-proxy.exe.old-*' -File -Force -ErrorAction SilentlyContinue)) {
        if (-not ($oldFile.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            Remove-Item -LiteralPath $oldFile.FullName -Force -ErrorAction SilentlyContinue
        }
    }

    $copied = $false
    $lastCopyErr = $null
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            Copy-Item -LiteralPath $extractedBin -Destination $destPath -Force
            $copied = $true
            break
        } catch {
            $lastCopyErr = $_
            if ($attempt -lt 5) {
                Start-Sleep -Milliseconds 200
            }
        }
    }

    if (-not $copied) {
        if (Test-Path -LiteralPath $destPath) {
            $retiredPath = Join-Path $InstallDir (".agy-acp-proxy.exe.old-" + [Guid]::NewGuid().ToString('N'))
            $movedAside = $false
            try {
                Move-Item -LiteralPath $destPath -Destination $retiredPath -Force
                $movedAside = $true
                Copy-Item -LiteralPath $extractedBin -Destination $destPath -Force
                $copied = $true
                Write-Warning "Replaced a locked agy-acp-proxy.exe by retiring the previous binary aside; restart any pre-existing T3 Code threads if needed."
            } catch {
                $fallbackErr = $_
                if ($movedAside -and -not (Test-Path -LiteralPath $destPath) -and (Test-Path -LiteralPath $retiredPath)) {
                    try {
                        Move-Item -LiteralPath $retiredPath -Destination $destPath -Force
                    } catch {
                        Write-Warning "Could not restore previous binary from $retiredPath after copy failure: $($_.Exception.Message)"
                    }
                }
                throw "Failed to write $destPath. If agy-acp-proxy is currently running, stop it with 'agy-acp-proxy daemon stop --drain-clients --force' and re-run the installer.`nOriginal error: $($lastCopyErr.Exception.Message)`nFallback error: $($fallbackErr.Exception.Message)"
            }
        } else {
            throw "Failed to write $destPath.`nOriginal error: $($lastCopyErr.Exception.Message)"
        }
    }

    Write-Host "Installed agy-acp-proxy to $destPath"
    if (-not $env:AGY_ACP_PROXY_ACTIVE) {
        & $destPath --version
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Binary installed, but '$destPath --version' exited with code $LASTEXITCODE."
            $global:LASTEXITCODE = 0
        }
    }

    Write-Host ''
    if ($NoModifyPath) {
        Write-Host 'Skipped PATH modification (-NoModifyPath / AGY_ACP_PROXY_NO_MODIFY_PATH=1).'
        Write-Host "Add $InstallDir to your PATH manually."
    } else {
        Add-ToUserPath -Directory $InstallDir
    }

    $t3Status = 'skipped'
    $t3DisplayName = 'Antigravity Proxy'

    if (-not $env:AGY_ACP_PROXY_ACTIVE) {
        if ($NoT3Setup) {
            Write-Host ''
            Write-Host 'Skipped automatic T3 Code registration (-NoT3Setup / AGY_ACP_PROXY_NO_T3_SETUP=1).'
        } else {
            $prevEap = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $helpErrPath = Join-Path $tmpDir 't3_help.err'
                $helpOutput = (& $destPath install-shim --help 2>$helpErrPath | Out-String)
                $helpExitCode = $LASTEXITCODE
                $global:LASTEXITCODE = 0

                if ($helpExitCode -eq 0 -and $helpOutput -match '--register-t3') {
                    Write-Host ''
                    $t3ErrPath = Join-Path $tmpDir 't3_register.err'
                    $t3Stdout = (& $destPath install-shim --register-t3 --if-t3-present --json 2>$t3ErrPath | Out-String)
                    $t3ExitCode = $LASTEXITCODE

                    if ($t3ExitCode -eq 0) {
                        $parsed = $null
                        try {
                            $parsed = $t3Stdout | ConvertFrom-Json
                        } catch {
                            $parsed = $null
                        }

                        if ($null -ne $parsed) {
                            $action = if ($parsed.PSObject.Properties['t3_registration_action']) { [string]$parsed.t3_registration_action } else { '' }
                            $isRegistered = if ($parsed.PSObject.Properties['t3_registered']) { [bool]$parsed.t3_registered } else { $false }
                            if ($parsed.PSObject.Properties['t3_display_name'] -and $parsed.t3_display_name) {
                                $t3DisplayName = [string]$parsed.t3_display_name
                            }
                            $instanceId = if ($parsed.PSObject.Properties['t3_instance_id'] -and $parsed.t3_instance_id) { [string]$parsed.t3_instance_id } else { 'antigravity-proxy' }
                            $settingsPath = if ($parsed.PSObject.Properties['t3_settings_path']) { [string]$parsed.t3_settings_path } else { '' }

                            if ($isRegistered -or $action -in @('created', 'updated', 'already_current')) {
                                $t3Status = 'registered'
                                switch ($action) {
                                    'created'         { Write-Host "Registered '$t3DisplayName' ($instanceId) in T3 Code ($settingsPath)." }
                                    'updated'         { Write-Host "Updated '$t3DisplayName' ($instanceId) in T3 Code ($settingsPath)." }
                                    'already_current' { Write-Host "T3 Code provider '$t3DisplayName' ($instanceId) is already up to date ($settingsPath)." }
                                    default           { Write-Host "Configured '$t3DisplayName' ($instanceId) in T3 Code ($settingsPath)." }
                                }
                            } elseif ($action -eq 'skipped_not_detected') {
                                $t3Status = 'skipped'
                                Write-Host 'T3 Code installation not detected; installed agy shim only (skipped automatic T3 registration).'
                            } else {
                                $t3Status = 'failed'
                                Write-Warning "Automatic T3 Code registration returned an unexpected response. Run 'agy-acp-proxy install-shim --register-t3' manually."
                            }
                        } else {
                            $t3Status = 'failed'
                            Write-Warning "Could not parse T3 Code registration output. Run 'agy-acp-proxy install-shim --register-t3' manually."
                        }
                    } else {
                        $t3Status = 'failed'
                        $global:LASTEXITCODE = 0
                        $errLine = ''
                        if (Test-Path -LiteralPath $t3ErrPath) {
                            $errLine = (Get-Content -LiteralPath $t3ErrPath -ErrorAction SilentlyContinue | Select-Object -First 1)
                        }
                        if ($errLine) {
                            Write-Warning "Automatic T3 Code registration failed: $errLine"
                        } else {
                            Write-Warning "Automatic T3 Code registration failed (exit code $t3ExitCode). Run 'agy-acp-proxy install-shim --register-t3' manually."
                        }
                    }
                } else {
                    # Older release without --register-t3 (e.g. v0.1.0): silently skip auto-registration.
                    $t3Status = 'legacy'
                }
            } catch {
                $t3Status = 'failed'
                $global:LASTEXITCODE = 0
                Write-Warning "Automatic T3 Code registration failed: $($_.Exception.Message). Run 'agy-acp-proxy install-shim --register-t3' manually."
            } finally {
                $ErrorActionPreference = $prevEap
            }
        }
    }

    Write-Host ''
    Write-Host 'Next steps:'
    switch ($t3Status) {
        'registered' {
            Write-Host '  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui'
            Write-Host "  2. Open T3 Code — '$t3DisplayName' is already configured."
        }
        'legacy' {
            Write-Host '  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui'
            Write-Host '  2. Install the T3 Code shim:                       agy-acp-proxy install-shim --t3-profile auto'
        }
        'failed' {
            Write-Host '  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui'
            Write-Host '  2. Register the T3 Code provider manually:         agy-acp-proxy install-shim --register-t3'
        }
        default {
            Write-Host '  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui'
            Write-Host '  2. When using T3 Code, register the provider:      agy-acp-proxy install-shim --register-t3'
        }
    }
} finally {
    $ProgressPreference = $prevProgressPreference
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
