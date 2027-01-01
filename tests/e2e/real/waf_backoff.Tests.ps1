#!/usr/bin/env pwsh

# Admission gates (backoff) of both WAF legs against real outages (dynamic/waf-backoff.yml).
#
# A gate trips after 5 failures in a row. Until then each failure applies the leg's failure
# action. After the trip the leg is skipped for the cooldown: no call, and each router answers
# with its own backoff action (default passthrough), never the failure action. The gate is
# shared by every router on the connection. The next request after the cooldown is a probe;
# a successful probe reopens the leg.
# Each transition is logged once per outage: "crowdsec <leg> backoff started" (WARN) and
# "crowdsec <leg> backoff ended" (INFO).
#
# The cycle tests stop and start a container (appsec-flaky-test, waf-flaky-test) that no other
# test file uses, and AfterAll always starts it again. The leg-states context stops each of them
# in turn and reads the state of every leg in the verdict header.

BeforeAll {
    . "$PSScriptRoot/TestUtils.ps1"

    $script:TraefikUrl = "http://localhost:8000"
    $script:Header = "X-Crowdsec-Remediation"
    $script:TripFailures = 5
    $script:SqlInjection = "?id=1%27%20OR%20%271%27%3D%271"

    function script:Invoke-Cycle {
        param([string]$Endpoint, [string]$IP)
        return Test-HttpRequest -Endpoint $Endpoint -IP $IP -TraefikUrl $script:TraefikUrl -TimeoutSec 8
    }

    # Plugin log lines with $Message for one middleware since $Since.
    function script:Get-GateLines {
        param([string]$Since, [string]$Message, [string]$Middleware)
        return Get-ContainerLogLines -Container "traefik-test" -Since $Since -Contains @($Message, $Middleware)
    }

    function script:Start-Container {
        param([string]$Name)
        docker start $Name 2>&1 | Out-Null
    }

    function script:Stop-Container {
        param([string]$Name)
        docker stop -t 5 $Name 2>&1 | Out-Null
        $state = (docker inspect -f '{{.State.Running}}' $Name 2>&1 | Out-String).Trim()
        if ($state -ne "false") {
            throw "container $Name is still running after docker stop (state=$state)"
        }
    }
}

Describe "WAF admission gates" {
    Context "AppSec gate with the shipped defaults" -Tag "modsec" {
        It "Should let every request through with the default actions, and stop calling AppSec after the trip" {
            $ip = "10.82.0.10"
            $since = Get-LogSince
            $responses = foreach ($i in 1..8) {
                Invoke-Cycle -Endpoint "/waf-backoff-default" -IP $ip
            }
            $codes = @($responses | ForEach-Object { $_.StatusCode })

            $listenerHits = @(Get-ContainerLogLines -Container "waf-5xx-test" -Since $since -Contains @("GET /waf-backoff-default")).Count

            # A fresh stack sees 5 listener calls (the default budget) then 3 skips. A rerun within
            # the 10 s cooldown starts already tripped, so it sees fewer listener calls, never more.
            $listenerHits | Should -BeLessOrEqual $script:TripFailures -Because "the default budget trips the gate after 5 failures"
            @($codes | Where-Object { $_ -ne 200 }).Count | Should -Be 0 -Because "the default failure action and the default backoff action are both passthrough"
            $headers = @($responses | ForEach-Object { Get-ResponseHeader $_ $script:Header })
            @($headers | Where-Object { $_ -notmatch "^a=pass,l=off,rl=off,as=(fail,as-r=http-503|backoff),ms=off$" }).Count | Should -Be 0 -Because "a passthrough is a pass that names the leg that gave no verdict (headers: $($headers -join ' '))"
            $headers[-1] | Should -Be "a=pass,l=off,rl=off,as=backoff,ms=off" -Because "the gate skips AppSec after the trip"
            $responses[-1].Content | Should -Match "Hostname:"

            if ($listenerHits -eq $script:TripFailures) {
                $wait = Wait-ForCondition -Description "appsec backoff started log" -TimeoutSeconds 10 -Silent -Condition {
                    $script:Lines = Get-GateLines -Since $since -Message "crowdsec appsec backoff started" -Middleware "bouncer-waf-backoff-default"
                    return ($script:Lines.Count -ge 1)
                }
                $wait.Success | Should -Be $true
                $script:Lines.Count | Should -Be 1 -Because "skipped requests must not log one line each"
            }
        }
    }

    Context "AppSec outage and recovery, with ModSec on the same router" -Tag "modsec" {
        BeforeAll {
            $script:Container = "appsec-flaky-test"
            $script:IP = "10.82.0.20"
            Start-Container $script:Container
            $ready = Wait-ForCondition -Description "appsec-cycle route with AppSec healthy" -TimeoutSeconds 90 -RetryIntervalSeconds 2 -Condition {
                $clean = Invoke-Cycle -Endpoint "/appsec-cycle/ready" -IP $script:IP
                $sqli = Invoke-Cycle -Endpoint "/appsec-cycle/ready$($script:SqlInjection)" -IP $script:IP
                return ($clean.StatusCode -eq 200 -and (Get-Verdict (Get-ResponseHeader $sqli $script:Header)) -eq "a=ban,r=appsec")
            }
            if (-not $ready.Success) {
                throw "appsec-cycle route never reached a healthy AppSec through appsec-flaky"
            }
        }

        AfterAll {
            Start-Container $script:Container
        }

        It "Should ban until the trip, skip AppSec while ModSec keeps blocking, and recover after the cooldown" {
            $since = Get-LogSince
            Stop-Container $script:Container

            # 1. Each admitted failure applies bouncerAppsecFailureAction: ban, until the budget is spent.
            foreach ($i in 1..$script:TripFailures) {
                $response = Invoke-Cycle -Endpoint "/appsec-cycle/clean" -IP $script:IP
                $response.StatusCode | Should -Be 403 -Because "failure $i of $($script:TripFailures) applies the failure action"
                Get-Verdict (Get-ResponseHeader $response $script:Header) | Should -Be "a=ban,r=appsec-failure"
            }

            # 2. Tripped: AppSec is skipped without the failure action, and this router's default
            #    backoff action passthrough lets the request through. ModSec on the same router still runs.
            $clean = Invoke-Cycle -Endpoint "/appsec-cycle/clean" -IP $script:IP
            $clean.StatusCode | Should -Be 200 -Because "the default backoff action passthrough does not ban"
            Get-ResponseHeader $clean $script:Header | Should -Be "a=pass,l=off,rl=off,as=backoff,ms=ok"
            # The second router on the same AppSec instance shares the tripped gate and answers with
            # its own bouncerAppsecBackOffAction: ban. a=ban,r=appsec-backoff only comes from a gate skip.
            $strict = Invoke-Cycle -Endpoint "/appsec-backoff-ban/clean" -IP $script:IP
            $strict.StatusCode | Should -Be 403 -Because "the subscriber's backoff action is ban"
            Get-Verdict (Get-ResponseHeader $strict $script:Header) | Should -Be "a=ban,r=appsec-backoff" -Because "the shared gate skipped AppSec for the subscriber too"
            $sqli = Invoke-Cycle -Endpoint "/appsec-cycle/skip$($script:SqlInjection)" -IP $script:IP
            $sqli.StatusCode | Should -Be 403
            Get-Verdict (Get-ResponseHeader $sqli $script:Header) | Should -Be "a=ban,r=modsec" -Because "ModSec keeps protecting while AppSec is skipped"

            # 3. Recovery: once AppSec is back and the cooldown ends, a probe reopens AppSec.
            Start-Container $script:Container
            $recovered = Wait-ForCondition -Description "AppSec verdict after the cooldown" -TimeoutSeconds 60 -RetryIntervalSeconds 1 -Condition {
                $probe = Invoke-Cycle -Endpoint "/appsec-cycle/probe$($script:SqlInjection)" -IP $script:IP
                return ((Get-Verdict (Get-ResponseHeader $probe $script:Header)) -eq "a=ban,r=appsec")
            }
            $recovered.Success | Should -Be $true -Because "AppSec must decide again after a successful probe"
            (Invoke-Cycle -Endpoint "/appsec-cycle/clean" -IP $script:IP).StatusCode | Should -Be 200

            # 4. One line per transition for this outage.
            $wait = Wait-ForCondition -Description "appsec backoff ended log" -TimeoutSeconds 10 -Silent -Condition {
                (Get-GateLines -Since $since -Message "crowdsec appsec backoff ended" -Middleware "bouncer-appsec-cycle").Count -ge 1
            }
            $wait.Success | Should -Be $true
            @(Get-GateLines -Since $since -Message "crowdsec appsec backoff started" -Middleware "bouncer-appsec-cycle").Count | Should -Be 1
            @(Get-GateLines -Since $since -Message "crowdsec appsec backoff ended" -Middleware "bouncer-appsec-cycle").Count | Should -Be 1
        }
    }

    Context "ModSec outage and recovery, with AppSec on the same router" -Tag "modsec" {
        BeforeAll {
            $script:Container = "waf-flaky-test"
            $script:IP = "10.82.0.30"
            Start-Container $script:Container
            $ready = Wait-ForCondition -Description "modsec-cycle route with the sidecar healthy" -TimeoutSeconds 90 -RetryIntervalSeconds 2 -Condition {
                $clean = Invoke-Cycle -Endpoint "/modsec-cycle/ready" -IP $script:IP
                $crs = Invoke-Cycle -Endpoint "/modsec-cycle/ready?test=../etc" -IP $script:IP
                return ($clean.StatusCode -eq 200 -and (Get-Verdict (Get-ResponseHeader $crs $script:Header)) -eq "a=ban,r=modsec")
            }
            if (-not $ready.Success) {
                throw "modsec-cycle route never reached a healthy waf-flaky sidecar"
            }
        }

        AfterAll {
            Start-Container $script:Container
        }

        It "Should ban until the trip, skip ModSec while AppSec keeps blocking, and recover after the cooldown" {
            $since = Get-LogSince
            Stop-Container $script:Container

            # 1. Each admitted failure applies bouncerModsecFailureAction: ban, until the budget is spent.
            foreach ($i in 1..$script:TripFailures) {
                $response = Invoke-Cycle -Endpoint "/modsec-cycle/clean" -IP $script:IP
                $response.StatusCode | Should -Be 403 -Because "failure $i of $($script:TripFailures) applies the failure action"
                Get-Verdict (Get-ResponseHeader $response $script:Header) | Should -Be "a=ban,r=modsec-failure"
            }

            # 2. Tripped: ModSec is skipped without the failure action. The AppSec listener on this
            #    route runs no CRS, so the CRS payload now reaches the origin: the skip is real.
            $clean = Invoke-Cycle -Endpoint "/modsec-cycle/clean" -IP $script:IP
            $clean.StatusCode | Should -Be 200 -Because "a skipped ModSec does not ban"
            Get-ResponseHeader $clean $script:Header | Should -Be "a=pass,l=off,rl=off,as=ok,ms=backoff"
            $crs = Invoke-Cycle -Endpoint "/modsec-cycle/skip?test=../etc" -IP $script:IP
            $crs.StatusCode | Should -Be 200 -Because "the sidecar is not called while the gate skips it"
            $drop = Invoke-Cycle -Endpoint "/modsec-cycle/appsec-drop" -IP $script:IP
            $drop.StatusCode | Should -Be 403
            Get-Verdict (Get-ResponseHeader $drop $script:Header) | Should -Be "a=ban,r=appsec" -Because "AppSec keeps protecting while ModSec is skipped"

            # 3. Recovery: once the sidecar is back and the cooldown ends, a probe reopens ModSec.
            Start-Container $script:Container
            $recovered = Wait-ForCondition -Description "CRS verdict after the cooldown" -TimeoutSeconds 90 -RetryIntervalSeconds 1 -Condition {
                $probe = Invoke-Cycle -Endpoint "/modsec-cycle/probe?test=../etc" -IP $script:IP
                return ((Get-Verdict (Get-ResponseHeader $probe $script:Header)) -eq "a=ban,r=modsec")
            }
            $recovered.Success | Should -Be $true -Because "ModSec must decide again after a successful probe"
            (Invoke-Cycle -Endpoint "/modsec-cycle/clean" -IP $script:IP).StatusCode | Should -Be 200

            # 4. One line per transition for this outage.
            $wait = Wait-ForCondition -Description "modsec backoff ended log" -TimeoutSeconds 10 -Silent -Condition {
                (Get-GateLines -Since $since -Message "crowdsec modsec backoff ended" -Middleware "bouncer-modsec-cycle").Count -ge 1
            }
            $wait.Success | Should -Be $true
            @(Get-GateLines -Since $since -Message "crowdsec modsec backoff started" -Middleware "bouncer-modsec-cycle").Count | Should -Be 1
            @(Get-GateLines -Since $since -Message "crowdsec modsec backoff ended" -Middleware "bouncer-modsec-cycle").Count | Should -Be 1
        }
    }

    Context "Leg states in the verdict header" -Tag "modsec" {
        BeforeAll {
            $script:AppsecContainer = "appsec-flaky-test"
            $script:ModsecContainer = "waf-flaky-test"
            $script:IP = "10.82.0.40"
            $script:Healthy = "a=pass,l=ok,rl=ok,as=ok,ms=ok"

            function script:Start-LegContainersAndWaitHealthy {
                Start-Container $script:AppsecContainer
                Start-Container $script:ModsecContainer
                $ready = Wait-ForCondition -Description "leg-states route with every leg ok" -TimeoutSeconds 90 -RetryIntervalSeconds 2 -Condition {
                    $clean = Invoke-Cycle -Endpoint "/leg-states/ready" -IP $script:IP
                    return ((Get-ResponseHeader $clean $script:Header) -eq $script:Healthy)
                }
                if (-not $ready.Success) {
                    throw "leg-states route never reported every leg ok"
                }
            }

            # Sends clean requests until the leg's gate skips it. Each one before that reports $Failure.
            function script:Assert-FailureThenBackoff {
                param([string]$Failure, [string]$Backoff, [int]$SpentFailures)
                foreach ($i in ($SpentFailures + 1)..$script:TripFailures) {
                    $response = Invoke-Cycle -Endpoint "/leg-states/clean" -IP $script:IP
                    $response.StatusCode | Should -Be 200 -Because "the default failure action is passthrough"
                    Get-ResponseHeader $response $script:Header | Should -Be $Failure -Because "failure $i of $($script:TripFailures) is an admitted call"
                }
                $skipped = Invoke-Cycle -Endpoint "/leg-states/clean" -IP $script:IP
                $skipped.StatusCode | Should -Be 200 -Because "the default backoff action is passthrough"
                Get-ResponseHeader $skipped $script:Header | Should -Be $Backoff -Because "the gate tripped"
            }
        }

        BeforeEach {
            Start-LegContainersAndWaitHealthy
        }

        AfterAll {
            Start-Container $script:AppsecContainer
            Start-Container $script:ModsecContainer
        }

        It "Should report every leg ok on a request that passes, in the response and in the access log" {
            $path = "/leg-states/healthy-$([guid]::NewGuid().ToString('N'))"
            $response = Invoke-Cycle -Endpoint $path -IP $script:IP
            $response.StatusCode | Should -Be 200
            Get-ResponseHeader $response $script:Header | Should -Be $script:Healthy

            $logged = Wait-ForCondition -Description "leg-states access log line" -TimeoutSeconds 10 -Silent -Condition {
                $script:LogLine = @(docker exec traefik-test grep -F $path /var/log/traefik/access.log)
                return ($script:LogLine.Count -ge 1)
            }
            $logged.Success | Should -Be $true
            ($script:LogLine[0] | ConvertFrom-Json)."downstream_X-Crowdsec-Remediation" | Should -Be $script:Healthy
        }

        It "Should name the action rule that matched, on a bypass and on a ban" {
            $value = "a=pass,rules=e2e-no-modsec,l=ok,rl=ok,as=ok,ms=bypass"
            $path = "/leg-states/no-modsec-$([guid]::NewGuid().ToString('N'))"
            $bypassed = Invoke-Cycle -Endpoint $path -IP $script:IP
            $bypassed.StatusCode | Should -Be 200
            Get-ResponseHeader $bypassed $script:Header | Should -Be $value

            $logged = Wait-ForCondition -Description "rule access log line" -TimeoutSeconds 10 -Silent -Condition {
                $script:LogLine = @(docker exec traefik-test grep -F $path /var/log/traefik/access.log)
                return ($script:LogLine.Count -ge 1)
            }
            $logged.Success | Should -Be $true
            ($script:LogLine[0] | ConvertFrom-Json)."downstream_X-Crowdsec-Remediation" | Should -Be $value

            $banned = Invoke-Cycle -Endpoint "/leg-states/deny" -IP $script:IP
            $banned.StatusCode | Should -Be 403
            Get-ResponseHeader $banned $script:Header | Should -Be "a=ban,r=rules,rules=e2e-deny"
        }

        It "Should report a trusted client as such, not as a bypass of each leg" {
            $trusted = Invoke-Cycle -Endpoint "/leg-states/deny" -IP "10.82.0.41"
            $trusted.StatusCode | Should -Be 200 -Because "a trusted client skips the ban rule too"
            Get-ResponseHeader $trusted $script:Header | Should -Be "a=pass,r=trusted"
        }

        It "Should report an AppSec outage as failure and then backoff, on passed and on blocked requests" {
            Stop-Container $script:AppsecContainer

            # Before the trip: a block by ModSec still says that AppSec gave no verdict.
            $crs = Invoke-Cycle -Endpoint "/leg-states/crs$($script:SqlInjection)" -IP $script:IP
            $crs.StatusCode | Should -Be 403
            Get-ResponseHeader $crs $script:Header | Should -Be "a=ban,r=modsec,l=ok,rl=ok,as=fail,as-r=down,ms=block"

            Assert-FailureThenBackoff -SpentFailures 1 `
                -Failure "a=pass,l=ok,rl=ok,as=fail,as-r=down,ms=ok" `
                -Backoff "a=pass,l=ok,rl=ok,as=backoff,ms=ok"
        }

        It "Should report a ModSec outage as failure and then backoff" {
            Stop-Container $script:ModsecContainer

            Assert-FailureThenBackoff -SpentFailures 0 `
                -Failure "a=pass,l=ok,rl=ok,as=ok,ms=fail,ms-r=down" `
                -Backoff "a=pass,l=ok,rl=ok,as=ok,ms=backoff"
        }
    }
}
