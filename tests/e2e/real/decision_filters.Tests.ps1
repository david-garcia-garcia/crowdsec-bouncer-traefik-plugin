#!/usr/bin/env pwsh

# lapiOrigins and lapiScenariosNotContaining against a live LAPI, in stream and in live mode.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    $script:TraefikUrl = "http://localhost:8000"
    $script:CrowdSecApiUrl = "http://localhost:8081"
    $script:ApiKey = "40796d93c2958f9e58345514e67740e5"

    # A none-mode route without filters: it asks LAPI on every request, so it shows what LAPI holds.
    $script:UnfilteredEndpoint = "/scope-none"

    # Status of one request to Endpoint from the client address IP.
    function script:Get-RouteStatus {
        param([string]$Endpoint, [string]$IP)
        return (Test-HttpRequest -Endpoint $Endpoint -IP $IP -TraefikUrl $script:TraefikUrl).StatusCode
    }

    $result = Wait-ForCondition -Description "CrowdSec LAPI to be ready" -TimeoutSeconds 60 -RetryIntervalSeconds 2 -Condition {
        Invoke-CrowdSecAPI -Endpoint "/v1/decisions?limit=1" -TimeoutSec 5 -ApiKey $script:ApiKey -CrowdSecApiUrl $script:CrowdSecApiUrl
        return $true
    }
    if (-not $result.Success) {
        throw "CrowdSec LAPI failed to become ready"
    }
}

Describe "LAPI decision filters in <Mode> mode" -Tag "decision-filters" -ForEach @(
    @{ Mode = "stream"; Endpoint = "/decision-filter-stream"; Clean = "10.91.0.1"; Selected = "10.91.0.2"; OtherOrigin = "10.91.0.3"; ExcludedScenario = "10.91.0.4" }
    @{ Mode = "live"; Endpoint = "/decision-filter-live"; Clean = "10.92.0.1"; Selected = "10.92.0.2"; OtherOrigin = "10.92.0.3"; ExcludedScenario = "10.92.0.4" }
) {
    BeforeAll {
        Remove-AllTestDecisions

        # The filtered-out decisions go first: once the selected one blocks, the route has seen all three.
        Add-TestOriginDecision -IP $OtherOrigin -Origin "cscli" -Scenario "e2e-selected" -CrowdSecApiUrl $script:CrowdSecApiUrl
        Add-TestOriginDecision -IP $ExcludedScenario -Origin "console" -Scenario "crowdsecurity/E2E-excluded-probe" -CrowdSecApiUrl $script:CrowdSecApiUrl
        Add-TestOriginDecision -IP $Selected -Origin "console" -Scenario "e2e-selected" -CrowdSecApiUrl $script:CrowdSecApiUrl

        $script:SelectedBlocked = Wait-ForCondition -Description "$Endpoint to block the console decision" -TimeoutSeconds 20 -RetryIntervalSeconds 0.5 -Condition {
            return ((Get-RouteStatus -Endpoint $Endpoint -IP $Selected) -eq 403)
        }
    }

    AfterAll {
        Remove-AllTestDecisions
    }

    It "Should let a client without decisions through" {
        Get-RouteStatus -Endpoint $Endpoint -IP $Clean | Should -Be 200
    }

    It "Should block a ban of a selected origin" {
        $script:SelectedBlocked.Success | Should -Be $true -Because "lapiOrigins has console ($($script:SelectedBlocked.Error))"
    }

    It "Should not block a ban of another origin" {
        $script:SelectedBlocked.Success | Should -Be $true -Because "the route must have seen the decisions first"
        Get-RouteStatus -Endpoint $script:UnfilteredEndpoint -IP $OtherOrigin | Should -Be 403 -Because "LAPI holds the cscli ban"
        Get-RouteStatus -Endpoint $Endpoint -IP $OtherOrigin | Should -Be 200 -Because "lapiOrigins does not have cscli"
    }

    It "Should not block a ban of an excluded scenario" {
        $script:SelectedBlocked.Success | Should -Be $true -Because "the route must have seen the decisions first"
        Get-RouteStatus -Endpoint $script:UnfilteredEndpoint -IP $ExcludedScenario | Should -Be 403 -Because "LAPI holds the console ban"
        Get-RouteStatus -Endpoint $Endpoint -IP $ExcludedScenario | Should -Be 200 -Because "the scenario contains e2e-excluded"
    }
}
