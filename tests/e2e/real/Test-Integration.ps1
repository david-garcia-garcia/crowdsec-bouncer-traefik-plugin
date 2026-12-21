#!/usr/bin/env pwsh

<#
.SYNOPSIS
    Runs integration tests for the CrowdSec Bouncer Traefik Plugin

.DESCRIPTION
    This script starts the Docker Compose services, waits for them to be ready,
    runs the Pester integration tests covering different bouncer modes and scenarios,
    and then cleans up the services.

.PARAMETER SkipDockerCleanup
    Skip stopping Docker services after tests complete (useful for debugging and CI log collection)

.PARAMETER SkipWait
    Skip waiting for services to be ready (assumes they're already running)

.PARAMETER TestPath
    Path to the Pester test files (defaults to this suite folder so tests/e2e/mock is not included)


.PARAMETER HttpTimeoutSeconds
    HTTP timeout for bouncer testing (defaults to 30)

.EXAMPLE
    ./tests/e2e/real/Test-Integration.ps1
    Runs the full integration test suite

.EXAMPLE
    ./tests/e2e/real/Test-Integration.ps1 -TestPath "./tests/e2e/real/mode_stream.Tests.ps1" -HttpTimeoutSeconds 60
    Tests only stream mode with 60 second timeout

.EXAMPLE
    ./tests/e2e/real/Test-Integration.ps1 -SkipDockerCleanup
    Runs tests but leaves Docker services running for debugging
#>

[CmdletBinding()]
param(
    [switch]$SkipDockerCleanup,
    [switch]$SkipWait,
    [string[]]$TestPath = @("$PSScriptRoot/*.Tests.ps1"),
    [int]$HttpTimeoutSeconds = 30
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
$exitCode = 1
$ComposeFile = Join-Path $PSScriptRoot "config/docker-compose.test.yml"
$runnerLog = Join-Path $PSScriptRoot "runner.log"
. "$PSScriptRoot/TestUtils.ps1"

# Checkout persist-credentials writes an Authorization extraheader on this
# worktree. git clone of another GitHub repo can inherit it and 403.
function Copy-GeoblockSource {
    param([string]$Dest, [string]$Tag)
    $plugin = Join-Path $Dest "plugin.go"
    if (Test-Path $plugin) {
        return
    }
    if (Test-Path $Dest) {
        Remove-Item -Recurse -Force $Dest
    }
    $url = "https://github.com/david-garcia-garcia/traefik-geoblock.git"
    foreach ($attempt in 1..3) {
        Write-Step "Cloning traefik-geoblock $Tag (attempt $attempt)..."
        git -c "http.https://github.com/.extraheader=" -c advice.detachedHead=false clone --depth 1 --branch $Tag $url $Dest
        if ($LASTEXITCODE -eq 0 -and (Test-Path $plugin)) {
            Write-Success "traefik-geoblock $Tag cloned"
            return
        }
        Start-Sleep -Seconds (2 * $attempt)
        if (Test-Path $Dest) {
            Remove-Item -Recurse -Force $Dest
        }
    }
    throw "Failed to clone traefik-geoblock $Tag"
}

# Colors for output
$Colors = @{
    Info = "Cyan"
    Success = "Green"
    Warning = "Yellow"
    Error = "Red"
}

# Print a numbered runner step to the console.
function Write-Step {
    param([string]$Message, [string]$Color = "Cyan")
    Write-Host "🔄 $Message" -ForegroundColor $Color
}

# Print a success line to the console.
function Write-Success {
    param([string]$Message)
    Write-Host "✅ $Message" -ForegroundColor $Colors.Success
}

# Print a warning line to the console.
function Write-ConsoleWarning {
    param([string]$Message)
    Write-Host "⚠️  $Message" -ForegroundColor $Colors.Warning
}

# Print a failure line to the console without calling the Write-Error cmdlet.
function Write-StepError {
    param([string]$Message)
    Write-Host "❌ $Message" -ForegroundColor $Colors.Error
}

# Return docker info OSType (linux / windows), or empty when docker is not ready.
function Get-DockerOsType {
    $osType = docker info --format "{{.OSType}}" 2>$null
    if ($LASTEXITCODE -ne 0) {
        return ""
    }
    return "$osType".Trim()
}

# Select Docker Desktop's Linux engine when the current context is not linux.
function Switch-DockerLinuxContext {
    Write-Step "Switching Docker context to Desktop-Linux..."
    docker context use Desktop-Linux
    if ($LASTEXITCODE -ne 0) {
        Write-ConsoleWarning "Could not switch Docker context to Desktop-Linux"
        return
    }
    Write-Success "Docker context is Desktop-Linux"
}

# Main execution
try {
    Start-Transcript -Path $runnerLog -Force | Out-Null
    Write-Host ""
    Write-Host "🚀 CrowdSec Bouncer Traefik Plugin Integration Test Runner" -ForegroundColor $Colors.Info
    Write-Host "=========================================================" -ForegroundColor $Colors.Info
    Write-Host "Test Path: $TestPath" -ForegroundColor $Colors.Info
    Write-Host "HTTP Timeout: $HttpTimeoutSeconds seconds" -ForegroundColor $Colors.Info
    Write-Host ""

    # Check if Pester is available
    Write-Step "Checking Pester availability..."
    try {
        Import-Module Pester -Force -ErrorAction Stop
        $pesterVersion = (Get-Module Pester).Version
        if ($pesterVersion.Major -lt 5) {
            Write-ConsoleWarning "Pester version $pesterVersion detected. Upgrading to v5+..."
            Install-Module -Name Pester -Force -Scope CurrentUser -SkipPublisherCheck
            Import-Module Pester -Force
        }
        Write-Success "Pester $pesterVersion is available"
    }
    catch {
        Write-StepError "Pester module not found. Installing Pester..."
        try {
            Install-Module -Name Pester -Force -Scope CurrentUser -SkipPublisherCheck
            Import-Module Pester -Force
            Write-Success "Pester installed and imported successfully"
        }
        catch {
            Write-StepError "Failed to install Pester: $($_.Exception.Message)"
            exit 1
        }
    }

    # Ensure we are using Linux containers
    Write-Step "Ensuring Linux containers are enabled..."
    $dockerOsType = Get-DockerOsType
    if ($dockerOsType -ne "linux") {
        Switch-DockerLinuxContext
        $dockerOsType = Get-DockerOsType
    }
    if ($dockerOsType -eq "linux") {
        Write-Success "Docker is using Linux containers"
    } elseif ($dockerOsType) {
        Write-ConsoleWarning "Docker OSType is $dockerOsType; Linux containers are required. Some tests may fail."
    } else {
        Write-ConsoleWarning "Could not verify Docker container type"
    }

    # Check if Docker Compose is available
    Write-Step "Checking Docker Compose availability..."
    try {
        $dockerComposeVersion = docker compose version 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Success "Docker Compose is available"
        } else {
            throw "Docker Compose not found"
        }
    }
    catch {
        Write-StepError "Docker Compose is not available. Please install Docker Desktop or Docker Compose."
        exit 1
    }

    # Set environment variables for testing
    $env:HTTP_TIMEOUT_SECONDS = $HttpTimeoutSeconds
    $env:BOUNCER_API_KEY = "40796d93c2958f9e58345514e67740e5"

    # Clean up any existing services
    Write-Step "Cleaning up any existing services..."
    docker compose -f $ComposeFile down -v --remove-orphans 2>$null

    # Pin traefik-geoblock for Country e2e (enrich writes X-IPCountry). Not committed.
    $geoblockDir = Join-Path $PSScriptRoot "config/.geoblock"
    Copy-GeoblockSource -Dest $geoblockDir -Tag "v1.2.0"

    # Start Docker services
    Write-Step "Starting Docker Compose services for testing..."
    try {
        docker compose -f $ComposeFile up -d
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to start Docker services"
        }
        Write-Success "Docker services started successfully"
    }
    catch {
        Write-StepError "Failed to start Docker services: $($_.Exception.Message)"
        exit 1
    }

    if (-not $SkipWait) {
        # Wait for services to be ready
        Write-Step "Waiting for services to become ready..."
        
        $servicesReady = @(
            (Wait-ForCondition -Description "CrowdSec LAPI" -TimeoutSeconds 180 -RetryIntervalSeconds 3 -Condition {
                Invoke-CrowdSecAPI -Endpoint "/v1/decisions?limit=1" -TimeoutSec 5 -ApiKey $env:BOUNCER_API_KEY
                return $true
            }).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8080/api/rawdata" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/whoami" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/redis-cache" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/hold-redis" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/scope-none" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/scope-stream" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/appsec" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/header-none" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/lapi-fail-pass" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/lapi-fail-ban" -ExpectedStatusCodes @(403) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/waf-only" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/waf-fail-pass" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/waf-fail-ban" -ExpectedStatusCodes @(403) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/status-429" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/short-captcha" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/captcha-appsec" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/trace-id-appsec" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/bypass-captcha" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success,
            (Wait-ForHttpStatus -Url "http://localhost:8000/bypass-captcha-paths" -ExpectedStatusCodes @(200) -TimeoutSeconds 180).Success
        )
        
        if ($servicesReady -contains $false) {
            Write-StepError "One or more services failed to start properly"
            Write-Host "=== docker ps -a ===" -ForegroundColor Yellow
            docker ps -a
            Write-Host "=== traefik-test logs ===" -ForegroundColor Yellow
            docker logs traefik-test 2>&1 | Select-Object -Last 80
            if (-not $SkipDockerCleanup) {
                Write-Step "Cleaning up Docker services..."
                docker compose -f $ComposeFile down -v
            }
            exit 1
        }
        
        Write-Success "All services are ready!"
        
        # Give CrowdSec a moment to fully initialize
        Write-Step "Allowing CrowdSec to complete initialization..."
        Start-Sleep 10
        
    } else {
        Write-ConsoleWarning "Skipping service readiness check (assuming services are already running)"
    }

    # Run Pester tests
    Write-Step "Running Pester integration tests..."
    Write-Host ""
    
    $resolvedTests = @(Get-ChildItem -Path $TestPath -ErrorAction SilentlyContinue)
    if ($resolvedTests.Count -eq 0) {
        Write-StepError "Test path not found: $TestPath"
        throw "Test path not found: $TestPath"
    }

    try {
        $pesterConfig = New-PesterConfiguration
        $pesterConfig.Run.Path = $TestPath
        $pesterConfig.Output.Verbosity = 'Detailed'
        $pesterConfig.Run.Exit = $false
        $pesterConfig.Run.PassThru = $true
        $pesterConfig.TestResult.Enabled = $true
        $pesterConfig.TestResult.OutputPath = Join-Path $PSScriptRoot "test-results.xml"
        
        
        $result = Invoke-Pester -Configuration $pesterConfig
        
        Write-Host ""
        if ($result -and $result.FailedCount -eq 0) {
            Write-Success "All integration tests passed! 🎉"
            Write-Host "  Total: $($result.TotalCount)" -ForegroundColor Gray
            Write-Host "  Passed: $($result.PassedCount)" -ForegroundColor $Colors.Success
            Write-Host "  Duration: $($result.Duration)" -ForegroundColor Gray
            $exitCode = 0
        } elseif ($result) {
            Write-StepError "$($result.FailedCount) test(s) failed out of $($result.TotalCount) total tests"
            Write-Host "  Passed: $($result.PassedCount)" -ForegroundColor $Colors.Success
            Write-Host "  Failed: $($result.FailedCount)" -ForegroundColor $Colors.Error
            Write-Host "  Skipped: $($result.SkippedCount)" -ForegroundColor $Colors.Warning
            Write-Host "  Duration: $($result.Duration)" -ForegroundColor Gray
            foreach ($failed in $result.Failed) {
                Write-Host "  FAIL: $($failed.ExpandedPath)" -ForegroundColor $Colors.Error
                if ($failed.ErrorRecord) {
                    Write-Host "        $($failed.ErrorRecord.Exception.Message)" -ForegroundColor Yellow
                }
            }
            $exitCode = 1
        } else {
            Write-ConsoleWarning "Could not determine test results"
            $exitCode = 1
        }
    }
    catch {
        Write-StepError "Failed to run Pester tests: $($_.Exception.Message)"
        $exitCode = 1
    }
}
catch {
    Write-StepError "Unexpected error: $($_.Exception.Message)"
    $exitCode = 1
}
finally {
    # Cleanup Docker services
    if (-not $SkipDockerCleanup) {
        Write-Step "Cleaning up Docker services..."
        try {
            docker compose -f $ComposeFile down -v --remove-orphans 2>$null
            Write-Success "Docker services stopped and cleaned up"
        }
        catch {
            Write-ConsoleWarning "Failed to clean up Docker services: $($_.Exception.Message)"
        }
    } else {
        Write-ConsoleWarning "Skipping Docker cleanup (services left running for debugging)"
        Write-Host "To manually stop services, run: docker compose -f tests/e2e/real/config/docker-compose.test.yml down -v" -ForegroundColor Gray
        Write-Host "Services available at:" -ForegroundColor Gray
        Write-Host "  - Traefik Dashboard: http://localhost:8080" -ForegroundColor Gray
        Write-Host "  - Test Service: http://localhost:8000/whoami" -ForegroundColor Gray
        Write-Host "  - CrowdSec LAPI: http://localhost:8081/v1/decisions" -ForegroundColor Gray
    }
    
    Write-Host ""
    Write-Host "=========================================================" -ForegroundColor $Colors.Info
    if ($exitCode -eq 0) {
        Write-Host "🏁 Integration tests completed successfully!" -ForegroundColor $Colors.Success
    } else {
        Write-Host "🏁 Integration tests completed with failures!" -ForegroundColor $Colors.Error
    }
    Write-Host ""
    try { Stop-Transcript | Out-Null } catch {}
}

exit $exitCode 
