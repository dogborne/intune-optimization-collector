#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

$repository = Split-Path -Parent $PSScriptRoot
$collector = Join-Path $repository 'Collect-IntuneEvidence.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($collector, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'The collector contains PowerShell parse errors.' }
$converter = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'ConvertTo-MgGraphUri'
}, $true)
. ([scriptblock]::Create($converter.Extent.Text))
$continuationPath = '/v1.0/groups?$skiptoken=A%2fb%2B%3D&$select=id,displayName'
foreach ($authority in @('https://graph.microsoft.com','https://graph.microsoft.com:443')) {
    if ((ConvertTo-MgGraphUri -Uri "$authority$continuationPath") -cne $continuationPath) {
        throw 'Converting a Graph continuation URL changed its API path or opaque query.'
    }
}
foreach ($unsafeUri in @(
    'https://other.example.invalid/beta/groups',
    'http://graph.microsoft.com/beta/groups',
    'https://graph.microsoft.com:444/beta/groups',
    'https://user@graph.microsoft.com/beta/groups',
    'https://graph.microsoft.com/beta/groups#fragment',
    'https://graph.microsoft.com?next=/beta/groups',
    '/beta/groups'
)) {
    $rejected = $false
    try { $null = ConvertTo-MgGraphUri -Uri $unsafeUri } catch { $rejected = $true }
    if (-not $rejected) { throw "An unsafe Graph continuation URL was accepted: $unsafeUri" }
}
$workRoot = Join-Path $env:TEMP ('intune-collector-contract-' + [Guid]::NewGuid().ToString('N'))
$outputDirectory = Join-Path $workRoot 'evidence'
$driverPath = Join-Path $workRoot 'Invoke-Collector.ps1'
$groupId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
$roleScopeId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
$resourceScopeId = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
$userId = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
$tenantId = '11111111-1111-1111-1111-111111111111'
$uriJournalPath = Join-Path $workRoot 'mock-requests.txt'
$sleepJournalPath = Join-Path $workRoot 'mock-sleeps.txt'

$driver = @'
param([switch]$ThrottleAllGraphRequests, [switch]$SdkExhaustion)
$ErrorActionPreference = 'Stop'
$global:mockThrottleAllGraphRequests = $ThrottleAllGraphRequests.IsPresent
$global:mockSdkExhaustion = $SdkExhaustion.IsPresent
$global:mockRequestContext = [pscustomobject]@{ MaxRetry = 3 }

function Get-MgRequestContext { $global:mockRequestContext }

function Set-MgRequestContext {
    [CmdletBinding()]
    param([int]$MaxRetry)
    $global:mockRequestContext.MaxRetry = $MaxRetry
}

function Get-MgContext {
    [pscustomobject]@{
        TenantId = '__TENANT__'
        Account = 'collector-test@example.invalid'
        Scopes = @('DeviceManagementScripts.Read.All')
    }
}

function Start-Sleep {
    param([int]$Seconds, [int]$Milliseconds)
    if ($PSBoundParameters.ContainsKey('Milliseconds')) {
        if ($Milliseconds -ne 250) { throw 'Unexpected request pacing delay.' }
        return
    }
    [System.IO.File]::AppendAllText('__SLEEPS__', "$Seconds$([Environment]::NewLine)")
}

function Get-Random { param([int]$Minimum,[int]$Maximum) return 1 }

function Invoke-MgGraphRequest {
    [CmdletBinding()]
    param(
        $Method, $Uri, $OutputType, $StatusCodeVariable, $ResponseHeadersVariable,
        [switch]$SkipHttpErrorCheck
    )
    if ($Method -ne 'GET' -or $OutputType -ne 'PSObject' -or -not $SkipHttpErrorCheck) {
        throw 'Unexpected Graph request options.'
    }
    if ($global:mockRequestContext.MaxRetry -ne 0) { throw 'SDK retries were not disabled during configuration collection.' }
    if ($Uri -notmatch '^/(?:beta|v1\.0)/') { throw 'Expected an SDK-relative Graph GET URI.' }
    $Uri = "https://graph.microsoft.com$Uri"
    [System.IO.File]::AppendAllText('__URIS__', "$Uri$([Environment]::NewLine)")
    if ($global:mockThrottleAllGraphRequests) {
        $exception = [System.InvalidOperationException]::new("Too many retries performed. More than 3 retries encountered. HTTP 429 Too Many Requests.")
        $exception.Data['GraphRequestId'] = 'request-throttle-exhausted'
        throw $exception
    }
    if ($global:mockSdkExhaustion -and $Uri -match '/deviceConfigurations/[^/]+/deviceStatuses$') {
        throw [System.InvalidOperationException]::new('Too many retries performed. More than 3 retries encountered while sending the request.')
    }
    $status = 200
    $headers = @{ 'request-id' = 'request-200' }
    $response = [pscustomobject]@{ value = @() }

    if ($global:mockSdkExhaustion -and $Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations') {
        $response = [pscustomobject]@{ value = @(1..4 | ForEach-Object { [pscustomobject]@{ id = "legacy$_"; displayName = "Legacy policy $_" } }) }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/configurationPolicies') {
        $response = [pscustomobject]@{ value = @([pscustomobject]@{ id = 'policyA'; displayName = 'Test policy' }) }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/configurationPolicies/policyA') {
        $response = [pscustomobject]@{ id = 'policyA'; displayName = 'Test policy'; roleScopeTagIds = @() }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/configurationPolicies/policyA/assignments') {
        $response = [pscustomobject]@{
            value = @(
                [pscustomobject]@{
                    id = 'group-assignment'
                    target = [pscustomobject]@{
                        '@odata.type' = '#microsoft.graph.groupAssignmentTarget'
                        groupId = '__GROUP__'
                    }
                },
                [pscustomobject]@{
                    id = 'user-assignment'
                    target = [pscustomobject]@{
                        '@odata.type' = '#microsoft.graph.userAssignmentTarget'
                        entraObjectId = '__USER__'
                    }
                }
            )
        }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/roleDefinitions') {
        $response = [pscustomobject]@{ value = @([pscustomobject]@{ id = 'roleA'; displayName = 'Test role' }) }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/roleDefinitions/roleA') {
        $response = [pscustomobject]@{ id = 'roleA'; displayName = 'Test role' }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/roleDefinitions/roleA/roleAssignments') {
        $response = [pscustomobject]@{
            value = @([pscustomobject]@{
                id = 'role-assignment'
                scopeMembers = @('__ROLE_SCOPE__')
                resourceScopes = @('__RESOURCE_SCOPE__')
            })
        }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps') {
        $response = [pscustomobject]@{
            '@odata.count' = 0
            value = @([pscustomobject]@{ id = 'appA'; displayName = 'Test app' })
        }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/appA') {
        $response = [pscustomobject]@{ id = 'appA'; displayName = 'Test app' }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceAppManagement/mobileApps/appA/assignments') {
        $response = [pscustomobject]@{ value = @() }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/assignmentFilters') {
        $filterRequests = @(Get-Content -LiteralPath '__URIS__' | Where-Object { $_ -eq 'https://graph.microsoft.com/beta/deviceManagement/assignmentFilters' })
        if ($filterRequests.Count -eq 1) {
            $status = 429
            $headers['Retry-After'] = '7'
            $headers['request-id'] = 'request-throttled'
            $response = [pscustomobject]@{ error = [pscustomobject]@{ code = 'TooManyRequests'; message = 'Synthetic throttling' } }
        }
    } elseif ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts') {
        $status = 403
        $headers['request-id'] = 'request-forbidden'
        $response = [pscustomobject]@{ error = [pscustomobject]@{ code = 'Forbidden'; message = 'Synthetic missing permission' } }
    } elseif ($Uri -eq 'https://graph.microsoft.com/v1.0/groups/__RESOURCE_SCOPE__') {
        $status = 404
        $headers['request-id'] = 'request-not-found'
        $response = [pscustomobject]@{ error = [pscustomobject]@{ code = 'Request_ResourceNotFound'; message = 'Synthetic unavailable group' } }
    } elseif ($Uri -match '^https://graph\.microsoft\.com/v1\.0/groups/([^/?]+)$') {
        $response = [pscustomobject]@{ id = $Matches[1]; displayName = 'Test group' }
    }

    Set-Variable -Name $StatusCodeVariable -Value $status -Scope 1
    Set-Variable -Name $ResponseHeadersVariable -Value $headers -Scope 1
    return $response
}

& '__COLLECTOR__' -TenantId '__TENANT__' -OutputDirectory '__OUTPUT__'
if ($global:mockRequestContext.MaxRetry -ne 3) { throw 'The original SDK retry setting was not restored.' }
exit $LASTEXITCODE
'@
$driver = $driver.Replace('__TENANT__', $tenantId).
    Replace('__GROUP__', $groupId).
    Replace('__ROLE_SCOPE__', $roleScopeId).
    Replace('__RESOURCE_SCOPE__', $resourceScopeId).
    Replace('__USER__', $userId).
    Replace('__URIS__', $uriJournalPath).
    Replace('__SLEEPS__', $sleepJournalPath).
    Replace('__COLLECTOR__', $collector).
    Replace('__OUTPUT__', $outputDirectory)

try {
    $null = New-Item -ItemType Directory -Path $workRoot -ErrorAction Stop
    [System.IO.File]::WriteAllText($driverPath, $driver, [System.Text.UTF8Encoding]::new($false))
    $powershell = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $result = @(& $powershell -NoProfile -File $driverPath 2>&1)
    $exitCode = $LASTEXITCODE
    if ($exitCode -notin @(0,2)) { throw "Collector behavior test process failed with exit code $exitCode. Output: $($result -join [Environment]::NewLine)" }

    $manifestPath = Join-Path $outputDirectory 'coverage.json'
    if (-not (Test-Path -LiteralPath $manifestPath)) { throw 'Coverage checkpoint/final manifest was not written.' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $journal = @(Get-Content -LiteralPath (Join-Path $outputDirectory 'requests.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
    if ($manifest.runStatus -ne 'incomplete') { throw 'Partial collection was not marked incomplete in the manifest.' }

    $scriptRequest = @($manifest.requests | Where-Object { $_.name -eq 'deviceManagementScripts' })
    if ($scriptRequest.Count -ne 1 -or $scriptRequest[0].httpStatusOnFailure -ne 403 -or
        $scriptRequest[0].graphRequestId -ne 'request-forbidden' -or
        $scriptRequest[0].error -notmatch 'Forbidden: Synthetic missing permission') {
        throw "HTTP 403 status, Graph error, or request ID was not recorded accurately. Count=$($scriptRequest.Count); Status=$($scriptRequest[0].httpStatusOnFailure); RequestId=$($scriptRequest[0].graphRequestId); Error=$($scriptRequest[0].error)"
    }
    $missingGroup = @($manifest.requests | Where-Object { $_.name -eq "groups/$resourceScopeId/detail" })
    if ($missingGroup.Count -ne 1 -or $missingGroup[0].httpStatusOnFailure -ne 404 -or
        $missingGroup[0].graphRequestId -ne 'request-not-found') {
        throw 'HTTP 404 for an unresolved group was not captured accurately.'
    }
    $mobileApps = @($manifest.requests | Where-Object { $_.name -eq 'mobileApps' })
    if ($mobileApps.Count -ne 1 -or $mobileApps[0].status -ne 'complete' -or $null -ne $mobileApps[0].serverCount) {
        throw 'An unsolicited @odata.count caused a false collection-count failure.'
    }
    $assignmentFilters = @($manifest.requests | Where-Object { $_.name -eq 'assignmentFilters' })
    if ($assignmentFilters.Count -ne 1 -or $assignmentFilters[0].status -ne 'complete') {
        throw 'A throttled request did not recover and complete.'
    }
    if ($manifest.throttleFailures -ne 0 -or $manifest.retryCircuitOpen) {
        throw 'A recovered 429 response was incorrectly counted as a terminal failure.'
    }
    $requestedUris = @(Get-Content -LiteralPath $uriJournalPath)
    $dependentGroupCalls = @($requestedUris | Where-Object { $_ -match "/$resourceScopeId/(?:members|transitiveMembers)" })
    $dependentGroupRecords = @($manifest.requests | Where-Object { $_.name -match "^groups/$resourceScopeId/(?:members|transitiveMembers)$" })
    if ($dependentGroupCalls.Count -or $dependentGroupRecords.Count -ne 2 -or
        @($dependentGroupRecords | Where-Object { $_.status -ne 'skipped' -or $null -ne $_.file }).Count -or
        $manifest.membershipWarnings -ne 1) {
        throw 'An unresolved group did not retain its warning and skip only dependent membership requests.'
    }
    $missingGroupUris = @($requestedUris | Where-Object { $_ -match [regex]::Escape($userId) })
    if ($missingGroupUris.Count) { throw 'A user entraObjectId was incorrectly enumerated as a group.' }
    if ($manifest.referencedGroupCount -ne 3 -or $manifest.enumeratedGroupCount -ne 3) {
        throw 'Assignment and role-scope group IDs were not classified and enumerated as expected.'
    }
    $throttledRequests = @($requestedUris | Where-Object { $_ -eq 'https://graph.microsoft.com/beta/deviceManagement/assignmentFilters' })
    $sleepSeconds = @(Get-Content -LiteralPath $sleepJournalPath | ForEach-Object { [int]$_ })
    if ($throttledRequests.Count -ne 2 -or $sleepSeconds.Count -ne 1 -or $sleepSeconds[0] -ne 8) {
        throw 'Retry-After was not honored for the retry.'
    }
    if ($journal.Count -ne $manifest.requests.Count) { throw 'The request journal and coverage manifest do not reconcile.' }

    $throttledOutputDirectory = Join-Path $workRoot 'throttled-evidence'
    $throttledDriverPath = Join-Path $workRoot 'Invoke-ThrottledCollector.ps1'
    $throttledDriver = $driver.Replace($outputDirectory, $throttledOutputDirectory).
        Replace($uriJournalPath, (Join-Path $workRoot 'throttled-requests.txt')).
        Replace($sleepJournalPath, (Join-Path $workRoot 'throttled-sleeps.txt'))
    [System.IO.File]::WriteAllText($throttledDriverPath, $throttledDriver, [System.Text.UTF8Encoding]::new($false))
    $throttledResult = @(& $powershell -NoProfile -File $throttledDriverPath -ThrottleAllGraphRequests 2>&1)
    if ($LASTEXITCODE -ne 2) { throw "Sustained throttling did not stop with exit code 2 (actual: $LASTEXITCODE). Output: $($throttledResult -join [Environment]::NewLine)" }
    $throttledManifest = Get-Content -LiteralPath (Join-Path $throttledOutputDirectory 'coverage.json') -Raw | ConvertFrom-Json
    $throttledJournal = @(Get-Content -LiteralPath (Join-Path $throttledOutputDirectory 'requests.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
    $throttledUris = @(Get-Content -LiteralPath (Join-Path $workRoot 'throttled-requests.txt'))
    if (-not $throttledManifest.throttleCircuitOpen -or $throttledManifest.runStatus -ne 'incomplete' -or
        $throttledManifest.requests.Count -ne 3 -or $throttledJournal.Count -ne 3 -or $throttledUris.Count -ne 3) {
        throw 'Sustained throttling did not preserve exactly three failed requests and an open-circuit manifest.'
    }
    if (@($throttledManifest.requests | Where-Object { $_.httpStatusOnFailure -ne 429 }).Count -ne 0) {
        throw "The throttling circuit did not preserve HTTP 429 for every failed request: $(($throttledManifest.requests | ForEach-Object { "$($_.name)=$($_.httpStatusOnFailure)" }) -join ', ')."
    }
    if (Test-Path -LiteralPath (Join-Path $workRoot 'throttled-sleeps.txt')) {
        throw 'The collector added retry delays after the Graph SDK reported exhausted retries.'
    }

    $sdkOutputDirectory = Join-Path $workRoot 'sdk-exhaustion-evidence'
    $sdkDriverPath = Join-Path $workRoot 'Invoke-SdkExhaustionCollector.ps1'
    $sdkDriver = $driver.Replace($outputDirectory, $sdkOutputDirectory).
        Replace($uriJournalPath, (Join-Path $workRoot 'sdk-requests.txt')).
        Replace($sleepJournalPath, (Join-Path $workRoot 'sdk-sleeps.txt'))
    [System.IO.File]::WriteAllText($sdkDriverPath, $sdkDriver, [System.Text.UTF8Encoding]::new($false))
    $sdkResult = @(& $powershell -NoProfile -File $sdkDriverPath -SdkExhaustion 2>&1)
    if ($LASTEXITCODE -ne 2) { throw "SDK exhaustion did not return exit code 2. Output: $($sdkResult -join [Environment]::NewLine)" }
    $sdkManifest = Get-Content -LiteralPath (Join-Path $sdkOutputDirectory 'coverage.json') -Raw | ConvertFrom-Json
    $sdkJournal = @(Get-Content -LiteralPath (Join-Path $sdkOutputDirectory 'requests.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
    $sdkUris = @(Get-Content -LiteralPath (Join-Path $workRoot 'sdk-requests.txt'))
    $sdkFailures = @($sdkManifest.requests | Where-Object { $_.error -like 'Too many retries performed*' })
    if (-not $sdkManifest.retryCircuitOpen -or $sdkManifest.throttleCircuitOpen -or $sdkManifest.runStatus -ne 'incomplete' -or
        $sdkFailures.Count -ne 3 -or $sdkManifest.sdkRetryExhaustionFailures -ne 3 -or
        $sdkManifest.stopReason -notmatch 'SDK' -or $sdkManifest.stopReason -match '429') {
        throw 'Status-less SDK exhaustion did not stop after three failures interleaved with successful requests.'
    }
    if (@($sdkFailures | Where-Object { $null -ne $_.httpStatusOnFailure -or -not $_.sdkRetriesExhausted }).Count) {
        throw 'Status-less SDK exhaustion was mislabeled as an HTTP error or not identified.'
    }
    if ($sdkJournal.Count -ne $sdkManifest.requests.Count -or
        $sdkUris[-1] -ne 'https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations/legacy3/deviceStatuses' -or
        (Test-Path -LiteralPath (Join-Path $workRoot 'sdk-sleeps.txt'))) {
        throw 'SDK exhaustion did not preserve the request journal or stop further requests/retries.'
    }
    Write-Output 'PASS collector URI conversion, HTTP status, retry, count, group classification, 404, journal, and throttling circuit'
} finally {
    if (Test-Path -LiteralPath $workRoot) { Remove-Item -LiteralPath $workRoot -Recurse -Force }
}
