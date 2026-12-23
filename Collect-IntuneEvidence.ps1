#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputDirectory,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TenantId,
    [switch]$SkipLegacyDeviceStatuses,
    [switch]$SkipDeviceConfigurationStates,
    [switch]$SkipComplianceSettingStates,
    [ValidateRange(0,60000)][int]$RequestIntervalMilliseconds = 250,
    [string]$ResumeFrom
)

$ErrorActionPreference = 'Stop'
$context = Get-MgContext
if (-not $context -or $context.TenantId -ine $TenantId) {
    throw "Connect to the intended tenant with Microsoft.Graph.Authentication before running. Expected tenant: $TenantId."
}
if (Test-Path -LiteralPath $OutputDirectory) {
    throw 'OutputDirectory must be a new directory; existing evidence will not be overwritten.'
}
$resumeRecords = @{}
$resumeDirectory = $null
if ($ResumeFrom) {
    $prior = & (Join-Path $PSScriptRoot 'Read-IntuneEvidenceResume.ps1') -Directory $ResumeFrom -TenantId $TenantId
    if (-not $prior.manifest.PSObject.Properties['requests']) { throw 'ResumeFrom must contain configuration coverage, not report coverage.' }
    $resumeDirectory = $prior.directory
    foreach ($record in $prior.records) {
        if ($record.name) { $resumeRecords[[string]$record.name] = $record }
    }
}
$root = New-Item -ItemType Directory -Path $OutputDirectory -ErrorAction Stop
$coverage = [System.Collections.Generic.List[object]]::new()
$referencedGroups = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$assignmentTargets = [System.Collections.Generic.List[object]]::new()
$membershipWarnings = [System.Collections.Generic.List[object]]::new()
$enumeratedGroups = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$started = [DateTime]::UtcNow.ToString('o')
$manifestPath = Join-Path $root.FullName 'coverage.json'
$script:graphThrottleFailures = 0
$script:graphThrottleCircuitOpen = $false
$script:graphThrottleFailureLimit = 3
$script:sdkRetryExhaustionFailures = 0
$script:graphRetryCircuitOpen = $false
$script:collectionStopReason = $null
$script:deviceStatusReportLimited = $false

function Save-Json {
    param([string]$Path, $Value)
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $json = ConvertTo-Json -InputObject $Value -Depth 100 -WarningAction Stop
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
}

function Get-HeaderValue {
    param([object]$Headers, [string]$Name)
    if ($null -eq $Headers) { return $null }
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($key in $Headers.Keys) {
            if ([string]$key -ieq $Name) { return [string](@($Headers[$key])[0]) }
        }
    }
    if ($Headers.PSObject.Methods['TryGetValues']) {
        $values = $null
        if ($Headers.TryGetValues($Name, [ref]$values)) { return [string](@($values)[0]) }
    }
    $property = $Headers.PSObject.Properties[$Name]
    if ($property) { return [string]$property.Value }
    return $null
}

function ConvertTo-MgGraphUri {
    param([Parameter(Mandatory)][string]$Uri)
    $trimmed = $Uri.Trim()
    $absolute = $null
    if (-not [Uri]::TryCreate($trimmed, [UriKind]::Absolute, [ref]$absolute)) {
        throw "Invalid Microsoft Graph URI: $trimmed"
    }
    if ($absolute.Scheme -ne 'https' -or $absolute.Host -ne 'graph.microsoft.com' -or
        $absolute.Port -ne 443 -or $absolute.UserInfo -or $absolute.Fragment) {
        throw "Refusing non-canonical Microsoft Graph URI: $trimmed"
    }
    if ($trimmed -notmatch '^https://graph\.microsoft\.com(?::443)?(?<GraphPath>/(?:beta|v1\.0)/.*)$') {
        throw "Invalid Microsoft Graph API path: $trimmed"
    }
    return $Matches.GraphPath
}

function Get-GraphErrorDetails {
    param(
        [System.Management.Automation.ErrorRecord]$ErrorRecord,
        [object]$Response,
        [object]$Headers,
        [int]$StatusCode = 0
    )
    $code = $StatusCode
    $retryAfter = Get-HeaderValue -Headers $Headers -Name 'Retry-After'
    $requestId = Get-HeaderValue -Headers $Headers -Name 'request-id'
    $exception = if ($ErrorRecord) { $ErrorRecord.Exception } else { $null }
    for ($depth = 0; $exception -and $depth -lt 8; $depth++) {
        if ($exception.Data -and $exception.Data.Contains('GraphHttpStatus')) {
            $parsedCode = 0
            if ([int]::TryParse([string]$exception.Data['GraphHttpStatus'], [ref]$parsedCode)) { $code = $parsedCode }
        }
        if (-not $retryAfter -and $exception.Data -and $exception.Data.Contains('GraphRetryAfter')) {
            $retryAfter = [string]$exception.Data['GraphRetryAfter']
        }
        if (-not $requestId -and $exception.Data -and $exception.Data.Contains('GraphRequestId')) {
            $requestId = [string]$exception.Data['GraphRequestId']
        }
        foreach ($propertyName in @('ResponseStatusCode','StatusCode')) {
            $property = $exception.PSObject.Properties[$propertyName]
            if ($property -and $code -eq 0) {
                $parsedCode = 0
                if ([int]::TryParse([string]$property.Value, [ref]$parsedCode)) { $code = $parsedCode }
                elseif ($property.Value -is [Enum]) { $code = [int]$property.Value }
            }
        }
        $responseProperty = $exception.PSObject.Properties['Response']
        if ($responseProperty -and $responseProperty.Value) {
            $statusProperty = $responseProperty.Value.PSObject.Properties['StatusCode']
            if ($statusProperty -and $code -eq 0) {
                $parsedCode = 0
                if ([int]::TryParse([string]$statusProperty.Value, [ref]$parsedCode)) { $code = $parsedCode }
                elseif ($statusProperty.Value -is [Enum]) { $code = [int]$statusProperty.Value }
            }
            if (-not $retryAfter) { $retryAfter = Get-HeaderValue -Headers $responseProperty.Value.Headers -Name 'Retry-After' }
            if (-not $requestId) { $requestId = Get-HeaderValue -Headers $responseProperty.Value.Headers -Name 'request-id' }
        }
        $exception = $exception.InnerException
    }
    if ($code -eq 0 -and $ErrorRecord) {
        $exceptionText = $ErrorRecord.Exception.ToString()
        if ($exceptionText -match '(?i)(?:HTTP(?:/\d(?:\.\d)?)?\s*|status code(?:\s+of)?\s*)(408|429|500|502|503|504)\b') {
            $code = [int]$Matches[1]
        }
    }
    $graphError = $null
    if ($Response -is [System.Collections.IDictionary]) { $graphError = $Response['error'] }
    elseif ($Response -and $Response.PSObject.Properties['error']) { $graphError = $Response.error }
    $graphCode = $null
    $graphMessage = $null
    if ($graphError -is [System.Collections.IDictionary]) {
        $graphCode = [string]$graphError['code']
        $graphMessage = [string]$graphError['message']
    } elseif ($graphError) {
        if ($graphError.PSObject.Properties['code']) { $graphCode = [string]$graphError.code }
        if ($graphError.PSObject.Properties['message']) { $graphMessage = [string]$graphError.message }
    }
    [pscustomobject]@{
        statusCode = $code
        retryAfter = $retryAfter
        requestId = $requestId
        graphCode = $graphCode
        graphMessage = $graphMessage
        sdkRetriesExhausted = ($ErrorRecord -and $ErrorRecord.Exception.ToString() -match '(?i)too many retries performed|more than \d+ retries encountered')
    }
}

function Save-CoverageManifest {
    param([ValidateSet('in-progress','complete','incomplete','failed')][string]$RunStatus)
    $incompleteRequests = @($coverage | Where-Object { $_.status -ne 'complete' }).Count
    Save-Json -Path $manifestPath -Value ([ordered]@{
        tenantId = $TenantId
        startedUtc = $started
        completedUtc = if ($RunStatus -eq 'in-progress') { $null } else { [DateTime]::UtcNow.ToString('o') }
        runStatus = $RunStatus
        throttleCircuitOpen = $script:graphThrottleCircuitOpen
        retryCircuitOpen = $script:graphRetryCircuitOpen
        throttleFailures = $script:graphThrottleFailures
        sdkRetryExhaustionFailures = $script:sdkRetryExhaustionFailures
        stopReason = $script:collectionStopReason
        deviceStatusReportLimited = $script:deviceStatusReportLimited
        legacyDeviceStatusesSkippedByRequest = $SkipLegacyDeviceStatuses.IsPresent
        deviceConfigurationStatesSkippedByRequest = $SkipDeviceConfigurationStates.IsPresent
        complianceSettingStatesSkippedByRequest = $SkipComplianceSettingStates.IsPresent
        requestIntervalMilliseconds = $RequestIntervalMilliseconds
        resumedFrom = $resumeDirectory
        reusedRequests = @($coverage | Where-Object retrieval -eq 'reused').Count
        authenticatedAccount = $context.Account
        grantedScopes = @($context.Scopes)
        apiStatus = if ($incompleteRequests -or $membershipWarnings.Count) { 'incomplete' } else { 'listed-requests-completed' }
        incompleteRequests = $incompleteRequests
        failedRequests = @($coverage | Where-Object status -eq 'failed').Count
        partialRequests = @($coverage | Where-Object status -eq 'partial').Count
        skippedRequests = @($coverage | Where-Object status -eq 'skipped').Count
        membershipWarnings = $membershipWarnings.Count
        referencedGroupCount = $referencedGroups.Count
        enumeratedGroupCount = $enumeratedGroups.Count
        limitations = @(
            'Completion covers only requests listed in this manifest, not all Intune portal data.',
            '200 responses can omit fields or objects because of permissions, scope tags, reporting availability or Graph behavior.',
            'Collected assignment targets, RBAC group scopes and nested groups are enumerated. Unknown reference shapes require review.',
            'Filter evaluation, assignment precedence, effective targeting and conflict analysis are not performed.',
            'Graph collections are not a transactional snapshot and beta APIs may change.',
            'Resumed files retain their original collection timestamps. Hashes are verified where the prior collector recorded one; older configuration files receive their first file hash at reuse.',
            'Run the separate report exporter for supported exportJobs reports. No script guarantees every Intune portal feature has an accessible Graph representation.',
            'Recovery passwords, decrypted policy secrets, app binaries, endpoint event logs and crash dumps are not retrieved.',
            'Empty groups, missing membership details and hidden membership must be reconciled with directory permissions and the customer.'
        )
        requests = @($coverage.ToArray())
    })
}

function Register-GraphThrottleFailure {
    $script:graphThrottleFailures++
    if ($script:graphThrottleFailures -ge $script:graphThrottleFailureLimit) {
        $script:graphThrottleCircuitOpen = $true
        $script:graphRetryCircuitOpen = $true
        $script:collectionStopReason = 'Three Microsoft Graph requests failed with HTTP 429 after bounded retry handling during this run.'
    }
}

function Invoke-GraphRead {
    param([string]$Uri)
    $graphUri = ConvertTo-MgGraphUri -Uri $Uri
    $maxRetries = 3
    for ($attempt = 0; ; $attempt++) {
        $statusCode = 0
        $responseStatusCode = $null
        $responseHeaders = $null
        $response = $null
        try {
            if ($RequestIntervalMilliseconds) { Start-Sleep -Milliseconds $RequestIntervalMilliseconds }
            $response = Invoke-MgGraphRequest -Method GET -Uri $graphUri -OutputType PSObject `
                -StatusCodeVariable 'responseStatusCode' -ResponseHeadersVariable 'responseHeaders' `
                -SkipHttpErrorCheck -ErrorAction Stop
            if ($responseStatusCode -is [Enum]) { $statusCode = [int]$responseStatusCode }
            else { [void][int]::TryParse([string]$responseStatusCode, [ref]$statusCode) }
            if ($statusCode -ge 200 -and $statusCode -lt 300) {
                return $response
            }
            $details = Get-GraphErrorDetails -Response $response -Headers $responseHeaders -StatusCode $statusCode
            $message = if ($details.graphMessage) { $details.graphMessage } else { 'The HTTP response was not successful.' }
            if ($details.graphCode) { $message = "$($details.graphCode): $message" }
            $failure = [System.InvalidOperationException]::new("Microsoft Graph HTTP $($details.statusCode): $message")
            $failure.Data['GraphHttpStatus'] = $details.statusCode
            if ($details.retryAfter) { $failure.Data['GraphRetryAfter'] = $details.retryAfter }
            if ($details.requestId) { $failure.Data['GraphRequestId'] = $details.requestId }
            throw $failure
        } catch {
            $errorRecord = $_
            $details = Get-GraphErrorDetails -ErrorRecord $errorRecord -Response $response -Headers $responseHeaders -StatusCode $statusCode
            $retryable = $details.statusCode -in @(408,429,500,502,503,504)
            if ($details.sdkRetriesExhausted) {
                if ($details.statusCode -eq 429) { Register-GraphThrottleFailure }
                $script:sdkRetryExhaustionFailures++
                if ($script:sdkRetryExhaustionFailures -ge 3 -and -not $script:graphRetryCircuitOpen) {
                    $script:graphRetryCircuitOpen = $true
                    $script:collectionStopReason = 'The Graph SDK exhausted its retries on three requests during this run. The underlying HTTP status is recorded only when available.'
                }
                throw
            }
            $exception = $errorRecord.Exception
            for ($depth = 0; $exception -and $depth -lt 8; $depth++) {
                if ($exception -is [System.UriFormatException]) {
                    $script:graphRetryCircuitOpen = $true
                    $script:collectionStopReason = 'The Graph SDK could not construct a request or authentication URI. Collection stopped after the first URI-format error. Start a fresh PowerShell process before retrying.'
                    throw
                }
                if ($exception -is [System.TimeoutException] -or
                    $exception -is [System.Threading.Tasks.TaskCanceledException] -or
                    $exception.GetType().FullName -eq 'System.Net.Http.HttpRequestException') {
                    $retryable = $true
                    break
                }
                $exception = $exception.InnerException
            }
            if (-not $retryable) {
                if ($details.statusCode -eq 429) { Register-GraphThrottleFailure }
                throw
            }
            $delay = [int][Math]::Min(60, [Math]::Pow(2, $attempt + 1))
            if ($details.retryAfter) {
                $retrySeconds = 0
                $retryDate = [DateTimeOffset]::MinValue
                if ([int]::TryParse($details.retryAfter, [ref]$retrySeconds)) {
                    if ($retrySeconds -gt 120) {
                        if ($details.statusCode -eq 429) { Register-GraphThrottleFailure }
                        $script:graphRetryCircuitOpen = $true
                        $script:collectionStopReason = "Microsoft Graph requested a retry delay of $retrySeconds seconds, exceeding the 120-second automatic wait limit."
                        $failure = [System.InvalidOperationException]::new("Microsoft Graph requested a Retry-After of $retrySeconds seconds; automatic waits are limited to 120 seconds. Retry this collection later.")
                        $failure.Data['GraphHttpStatus'] = $details.statusCode
                        $failure.Data['GraphRetryAfter'] = $details.retryAfter
                        if ($details.requestId) { $failure.Data['GraphRequestId'] = $details.requestId }
                        throw $failure
                    }
                    if ($retrySeconds -gt 0) { $delay = [Math]::Max($delay, $retrySeconds) }
                } elseif ([DateTimeOffset]::TryParse($details.retryAfter, [ref]$retryDate)) {
                    $retrySeconds = [int][Math]::Ceiling(($retryDate - [DateTimeOffset]::UtcNow).TotalSeconds)
                    if ($retrySeconds -gt 120) {
                        if ($details.statusCode -eq 429) { Register-GraphThrottleFailure }
                        $script:graphRetryCircuitOpen = $true
                        $script:collectionStopReason = "Microsoft Graph requested a retry delay of $retrySeconds seconds, exceeding the 120-second automatic wait limit."
                        $failure = [System.InvalidOperationException]::new("Microsoft Graph requested a Retry-After of $retrySeconds seconds; automatic waits are limited to 120 seconds. Retry this collection later.")
                        $failure.Data['GraphHttpStatus'] = $details.statusCode
                        $failure.Data['GraphRetryAfter'] = $details.retryAfter
                        if ($details.requestId) { $failure.Data['GraphRequestId'] = $details.requestId }
                        throw $failure
                    }
                    if ($retrySeconds -gt 0) { $delay = [Math]::Max($delay, $retrySeconds) }
                }
            }
            if ($attempt -ge $maxRetries) {
                if ($details.statusCode -eq 429) { Register-GraphThrottleFailure }
                throw
            }
            if ($details.statusCode -eq 429) {
                $delay = [Math]::Min(120, $delay + (Get-Random -Minimum 1 -Maximum 4))
            }
            $statusText = if ($details.statusCode) { "HTTP $($details.statusCode)" } else { 'transient transport error' }
            Write-Warning "Graph $statusText; retrying the same GET in $delay seconds (retry $($attempt + 1)/$maxRetries)."
            Start-Sleep -Seconds $delay
        }
    }
}

function Add-CoverageRecord {
    param([object]$Record)
    $coverage.Add($Record)
    [System.IO.File]::AppendAllText((Join-Path $root.FullName 'requests.jsonl'),
        ((ConvertTo-Json -InputObject $Record -Compress -Depth 10) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))
    if ($coverage.Count % 25 -eq 0) { Save-CoverageManifest -RunStatus 'in-progress' }
}

function Get-Collection {
    param(
        [string]$Name, [string]$Uri, [string]$File, [bool]$IsCollection = $true,
        [string]$CollectionProperty, [object]$SourceResponse
    )
    $cached = $resumeRecords[$Name]
    if ($cached -and $cached.status -eq 'complete' -and $cached.request -ceq $Uri -and
        $cached.file -ceq $File -and [string]$cached.collectionProperty -ceq $CollectionProperty) {
        $sourcePath = Join-Path $resumeDirectory $File
        $hash = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
        if ($cached.sha256 -and $cached.sha256 -ine $hash) { throw "Completed resume data failed its SHA-256 check: $File" }
        $destination = Join-Path $root.FullName $File
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force
        Copy-Item -LiteralPath $sourcePath -Destination $destination -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ine $hash) {
            throw "Resume data changed while being copied: $File"
        }
        $json = [IO.File]::ReadAllText($destination)
        if (-not $json.TrimStart().StartsWith('[')) { throw "Completed resume data is not an array: $File" }
        $cachedItems = @((ConvertFrom-Json -InputObject ('{"items":' + $json + '}') -ErrorAction Stop).items)
        if ($cachedItems.Count -ne $cached.count) { throw "Completed resume data has a different item count: $File" }
        $record = $cached.PSObject.Copy()
        $record | Add-Member -NotePropertyName retrieval -NotePropertyValue 'reused' -Force
        $record | Add-Member -NotePropertyName reusedAtUtc -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force
        $record | Add-Member -NotePropertyName sha256 -NotePropertyValue $hash -Force
        Add-CoverageRecord -Record $record
        return ,$cachedItems
    }
    $hasSourceResponse = $PSBoundParameters.ContainsKey('SourceResponse')
    $items = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $next = $Uri
    $pages = 0
    $failure = $null
    $code = $null
    $requestId = $null
    $retryAfter = $null
    $sdkRetriesExhausted = $false
    $expectedCount = $null
    $countRequested = $Uri -match '(?i)(?:\?|&)(?:%24|\$)count=true(?:&|$)'
    $requestStarted = [DateTime]::UtcNow.ToString('o')
    try {
        while ($next) {
            if (-not $seen.Add($next)) { throw 'Repeated continuation URL; paging stopped.' }
            $response = if ($pages -eq 0 -and $hasSourceResponse) { $SourceResponse } else { Invoke-GraphRead -Uri $next }
            if ($IsCollection) {
                $propertyName = if ($pages -eq 0 -and $CollectionProperty) { $CollectionProperty } else { 'value' }
                if (-not $response -or -not $response.PSObject.Properties[$propertyName] -or
                    ($CollectionProperty -and $pages -eq 0 -and $response.$propertyName -isnot [System.Array])) {
                    throw "Collection response did not contain the requested '$propertyName' collection."
                }
                foreach ($item in @($response.$propertyName)) {
                    if ($null -ne $item) { $items.Add($item) }
                }
                if ($pages -eq 0 -and $countRequested -and $response.PSObject.Properties['@odata.count']) {
                    $expectedCount = $response.'@odata.count'
                }
                $nextPropertyName = if ($pages -eq 0 -and $CollectionProperty) { "$CollectionProperty@odata.nextLink" } else { '@odata.nextLink' }
                $nextProperty = $response.PSObject.Properties[$nextPropertyName]
                $next = if ($nextProperty) { [string]$nextProperty.Value } else { $null }
            } else {
                if ($null -eq $response) { throw 'The detail response was empty.' }
                $items.Add($response)
                $next = $null
            }
            $pages++
        }
    } catch {
        $failure = $_.Exception.Message
        $details = Get-GraphErrorDetails -ErrorRecord $_
        if ($details.statusCode) { $code = $details.statusCode }
        $requestId = $details.requestId
        $retryAfter = $details.retryAfter
        $sdkRetriesExhausted = $details.sdkRetriesExhausted
        Write-Warning ("Collection failed for {0}: {1}" -f $Name, $failure)
    }
    if (-not $failure -and $null -ne $expectedCount -and $items.Count -ne $expectedCount) {
        $failure = "Returned item count $($items.Count) differs from server count $expectedCount; the directory may have changed during collection."
        Write-Warning "$Name : $failure"
    }
    $dataPath = Join-Path $root.FullName $File
    Save-Json -Path $dataPath -Value @($items.ToArray())
    $record = [pscustomobject]@{
        name = $Name
        request = $Uri
        file = $File
        collectionProperty = $CollectionProperty
        retrieval = if ($hasSourceResponse) { 'expanded-response' } else { 'graph' }
        sha256 = (Get-FileHash -LiteralPath $dataPath -Algorithm SHA256).Hash
        status = if ($failure) { if ($pages -gt 0) { 'partial' } else { 'failed' } } else { 'complete' }
        pages = $pages
        count = $items.Count
        serverCount = $expectedCount
        httpStatusOnFailure = $code
        graphRequestId = $requestId
        retryAfterOnFailure = $retryAfter
        sdkRetriesExhausted = $sdkRetriesExhausted
        startedUtc = $requestStarted
        completedUtc = [DateTime]::UtcNow.ToString('o')
        error = $failure
    }
    Add-CoverageRecord -Record $record
    if ($code -eq 429 -and $Name -match '^deviceConfigurations/[^/]+/deviceStatuses$' -and
        $failure -match '(?i)you have reached the tenant limit for this report') {
        $script:deviceStatusReportLimited = $true
        $waitSeconds = 8
        $seconds = 0
        $date = [DateTimeOffset]::MinValue
        if ($retryAfter -and [int]::TryParse($retryAfter, [ref]$seconds)) {
            $waitSeconds = [Math]::Max($waitSeconds, $seconds)
        } elseif ($retryAfter -and [DateTimeOffset]::TryParse($retryAfter, [ref]$date)) {
            $waitSeconds = [Math]::Max($waitSeconds, [int][Math]::Ceiling(($date - [DateTimeOffset]::UtcNow).TotalSeconds))
        }
        Write-Warning 'The device configuration device-status report reached its tenant limit. Remaining requests for this report will be marked skipped; the remaining evidence may be incomplete.'
        if ($waitSeconds -gt 120) {
            $script:graphRetryCircuitOpen = $true
            $script:collectionStopReason = "Microsoft Graph requested a retry delay of $waitSeconds seconds, exceeding the 120-second automatic wait limit."
        } elseif (-not $script:graphRetryCircuitOpen) {
            Write-Warning "Waiting $waitSeconds seconds before continuing other collection."
            Start-Sleep -Seconds $waitSeconds
        }
    }
    if ($script:graphRetryCircuitOpen) {
        Save-Json -Path (Join-Path $root.FullName 'assignment-targets.json') -Value @($assignmentTargets.ToArray())
        Save-Json -Path (Join-Path $root.FullName 'membership-warnings.json') -Value @($membershipWarnings.ToArray())
        Save-CoverageManifest -RunStatus 'incomplete'
        Write-Warning "$($script:collectionStopReason) Stopping collection; partial evidence and the request journal have been preserved."
        $stop = [System.InvalidOperationException]::new($script:collectionStopReason)
        $stop.Data['GraphRetryCircuitOpen'] = $true
        throw $stop
    }
    return ,@($items.ToArray())
}

function Add-CoverageFailure {
    param([string]$Name, [string]$Uri, [string]$Message)
    Write-Warning "$Name : $Message"
    $record = [pscustomobject]@{
        name=$Name; request=$Uri; file=$null; status='failed'; pages=0; count=0; error=$Message
    }
    Add-CoverageRecord -Record $record
}

function Add-SkippedReport {
    param([string]$Name, [string]$Uri, [string]$Reason)
    $record = [pscustomobject]@{
        name=$Name; request=$Uri; file=$null; status='skipped'; pages=0; count=$null
        error=$Reason
    }
    Add-CoverageRecord -Record $record
}

function Add-AssignmentGroup {
    param([object[]]$Assignments, [string]$PolicyPath, [string]$PolicyName, [object[]]$ScopeTags)
    foreach ($assignment in $Assignments) {
        $target = $assignment.target
        $targetType = [string]$target.'@odata.type'
        $isGroupTarget = $targetType -match '(?:exclusionGroupAssignmentTarget|groupAssignmentTarget)$'
        $id = if ($isGroupTarget -and $target.groupId) { [string]$target.groupId } else { '' }
        if ($id) {
            $parsedId = [Guid]::Empty
            if ([Guid]::TryParse($id, [ref]$parsedId)) { [void]$referencedGroups.Add($parsedId.ToString()) }
            else {
                $membershipWarnings.Add([pscustomobject]@{ policyPath=$PolicyPath; groupId=$id; issue='Invalid assignment group ID; membership was not enumerated.' })
                Write-Warning "Invalid assignment group ID: $id"
            }
        } elseif ($target.'@odata.type' -match '(exclusionGroupAssignmentTarget|groupAssignmentTarget|scopeTagGroupAssignmentTarget)$') {
            $membershipWarnings.Add([pscustomobject]@{ policyPath=$PolicyPath; issue='A group assignment target has no group ID; membership was not enumerated.' })
        }
        $assignmentTargets.Add([pscustomobject]@{
            policyPath = $PolicyPath
            policyName = $PolicyName
            roleScopeTagIds = @($ScopeTags)
            assignmentId = $assignment.id
            targetType = $targetType
            groupId = $id
            filterId = $target.deviceAndAppManagementAssignmentFilterId
            filterType = $target.deviceAndAppManagementAssignmentFilterType
            intent = $assignment.intent
            source = $assignment.source
            target = $target
            assignmentSettings = $assignment.settings
        })
    }
}

Save-CoverageManifest -RunStatus 'in-progress'
# Each family records only documented or explicitly probed GET relationships.
$families = @(
    @{ name='configurationPolicies'; path='deviceManagement/configurationPolicies'; children=@('settings','assignments') },
    @{ name='deviceConfigurations'; path='deviceManagement/deviceConfigurations'; children=@('assignments','deviceStatuses','userStatuses','deviceSettingStateSummaries') },
    @{ name='compliancePolicies'; path='deviceManagement/deviceCompliancePolicies'; children=@('assignments','deviceStatuses','userStatuses','scheduledActionsForRule') },
    @{ name='groupPolicyConfigurations'; path='deviceManagement/groupPolicyConfigurations'; children=@('assignments','definitionValues') },
    @{ name='intents'; path='deviceManagement/intents'; children=@('assignments','settings') },
    @{ name='deviceManagementScripts'; path='deviceManagement/deviceManagementScripts'; children=@('assignments','deviceRunStates') },
    @{ name='deviceHealthScripts'; path='deviceManagement/deviceHealthScripts'; children=@('assignments','deviceRunStates') },
    @{ name='deviceShellScripts'; path='deviceManagement/deviceShellScripts'; children=@('assignments','deviceRunStates','userRunStates') },
    @{ name='customAttributeScripts'; path='deviceManagement/deviceCustomAttributeShellScripts'; children=@('assignments','deviceRunStates') },
    @{ name='complianceScripts'; path='deviceManagement/deviceComplianceScripts'; children=@() },
    @{ name='mobileApps'; path='deviceAppManagement/mobileApps'; children=@('assignments') },
    @{ name='managedAppPolicies'; path='deviceAppManagement/managedAppPolicies'; children=@() },
    @{ name='androidAppProtection'; path='deviceAppManagement/androidManagedAppProtections'; children=@('assignments','apps') },
    @{ name='iosAppProtection'; path='deviceAppManagement/iosManagedAppProtections'; children=@('assignments','apps') },
    @{ name='windowsAppProtection'; path='deviceAppManagement/windowsManagedAppProtections'; children=@('assignments','apps') },
    @{ name='targetedAppConfigurations'; path='deviceAppManagement/targetedManagedAppConfigurations'; children=@('assignments','apps') },
    @{ name='managedDeviceAppConfigurations'; path='deviceAppManagement/mobileAppConfigurations'; children=@('assignments') },
    @{ name='policySets'; path='deviceAppManagement/policySets'; children=@('assignments','items') },
    @{ name='windowsFeatureUpdates'; path='deviceManagement/windowsFeatureUpdateProfiles'; children=@('assignments') },
    @{ name='windowsQualityUpdates'; path='deviceManagement/windowsQualityUpdateProfiles'; children=@('assignments') },
    @{ name='windowsDriverUpdates'; path='deviceManagement/windowsDriverUpdateProfiles'; children=@('assignments','driverInventories') },
    @{ name='autopilotProfiles'; path='deviceManagement/windowsAutopilotDeploymentProfiles'; children=@('assignments') },
    @{ name='enrollmentConfigurations'; path='deviceManagement/deviceEnrollmentConfigurations'; children=@('assignments') },
    @{ name='roleScopeTags'; path='deviceManagement/roleScopeTags'; children=@('assignments') },
    @{ name='roleDefinitions'; path='deviceManagement/roleDefinitions'; children=@('roleAssignments') },
    @{ name='notificationTemplates'; path='deviceManagement/notificationMessageTemplates'; children=@('localizedNotificationMessages') },
    @{ name='termsAndConditions'; path='deviceManagement/termsAndConditions'; children=@('assignments') },
    @{ name='conditionalAccessPolicies'; path='identity/conditionalAccess/policies'; children=@() }
)

$previousMaxRetry = [int](Get-MgRequestContext).MaxRetry
try {
Set-MgRequestContext -MaxRetry 0 -ErrorAction Stop | Out-Null
Write-Host 'Using collector-managed Graph retries; SDK retries are disabled during configuration collection.' -ForegroundColor Cyan -InformationAction Continue
foreach ($family in $families) {
    Write-Host "Collecting $($family.name)" -ForegroundColor Green -InformationAction Continue
    $base = "https://graph.microsoft.com/beta/$($family.path)"
    $parents = Get-Collection -Name $family.name -Uri $base -File "families\$($family.name)\index.json"
    foreach ($parent in $parents) {
        $id = [string]$parent.id
        if ($id -notmatch '^[A-Za-z0-9_-]+$') {
            Add-CoverageFailure -Name "$($family.name)/invalid-id" -Uri $base -Message "Unsafe or missing object ID: $id"
            continue
        }
        $detail = Get-Collection -Name "$($family.name)/$id/detail" -Uri "$base/$id" -File "families\$($family.name)\$id\detail.json" -IsCollection $false
        $policy = if ($detail.Count) { $detail[0] } else { $parent }
        if ($family.name -eq 'conditionalAccessPolicies') {
            foreach ($value in @($policy.conditions.users.includeGroups) + @($policy.conditions.users.excludeGroups)) {
                $groupGuid = [Guid]::Empty
                if ([Guid]::TryParse([string]$value, [ref]$groupGuid)) { [void]$referencedGroups.Add($groupGuid.ToString()) }
            }
        }
        foreach ($child in $family.children) {
            if ($family.name -eq 'deviceConfigurations' -and $child -eq 'deviceStatuses' -and
                ($SkipLegacyDeviceStatuses -or $script:deviceStatusReportLimited)) {
                $reason = if ($SkipLegacyDeviceStatuses) {
                    'Omitted by request (SkipLegacyDeviceStatuses). Any bulk export is not verified equivalent to this endpoint.'
                } else {
                    'Not requested because the device configuration device-status report returned a tenant report limit.'
                }
                Add-SkippedReport -Name "$($family.name)/$id/$child" -Uri "$base/$id/$child" -Reason $reason
                continue
            }
            $childUri = "$base/$id/$child"
            $childArguments = @{}
            if ($family.name -eq 'compliancePolicies' -and $child -eq 'scheduledActionsForRule') {
                $childUri = "https://graph.microsoft.com/v1.0/deviceManagement/deviceCompliancePolicies/$id`?`$expand=scheduledActionsForRule(`$expand=scheduledActionConfigurations)"
                $childArguments.CollectionProperty = 'scheduledActionsForRule'
            }
            $result = Get-Collection -Name "$($family.name)/$id/$child" -Uri $childUri -File "families\$($family.name)\$id\$child.json" @childArguments
            if ($child -eq 'assignments') {
                $scopeTagIds = @(
                    @(
                        foreach ($tag in @($policy.roleScopeTagIds) + @($policy.roleScopeTags)) {
                            if ($tag -is [string]) { $tag }
                            elseif ($tag.id) { [string]$tag.id }
                        }
                    ) | Select-Object -Unique
                )
                Add-AssignmentGroup -Assignments $result -PolicyPath "$base/$id" -PolicyName "$($policy.displayName)$($policy.name)" -ScopeTags @($scopeTagIds)
            }
            if ($family.name -eq 'roleDefinitions' -and $child -eq 'roleAssignments') {
                foreach ($roleAssignment in $result) {
                    foreach ($value in @($roleAssignment.scopeMembers) + @($roleAssignment.resourceScopes)) {
                        $groupGuid = [Guid]::Empty
                        if ([Guid]::TryParse([string]$value, [ref]$groupGuid)) {
                            [void]$referencedGroups.Add($groupGuid.ToString())
                        } elseif ($value) {
                            $membershipWarnings.Add([pscustomobject]@{
                                roleDefinitionId = $id
                                roleAssignmentId = [string]$roleAssignment.id
                                groupId = [string]$value
                                issue = 'Invalid Intune RBAC group ID; membership was not enumerated.'
                            })
                        }
                    }
                }
            }
            if ($family.name -eq 'groupPolicyConfigurations' -and $child -eq 'definitionValues') {
                foreach ($definitionValue in $result) {
                    $valueId = [string]$definitionValue.id
                    if ($valueId -notmatch '^[A-Za-z0-9_-]+$') {
                        Add-CoverageFailure -Name "$($family.name)/$id/definitionValues/invalid-id" -Uri "$base/$id/definitionValues" -Message 'Unsafe or missing ADMX definition value ID.'
                        continue
                    }
                    $null = Get-Collection -Name "$($family.name)/$id/definitionValues/$valueId/definition" -Uri "$base/$id/definitionValues/$valueId/definition" -File "families\$($family.name)\$id\definitionValues\$valueId\definition.json" -IsCollection $false
                    $null = Get-Collection -Name "$($family.name)/$id/definitionValues/$valueId/presentationValues" -Uri "$base/$id/definitionValues/$valueId/presentationValues" -File "families\$($family.name)\$id\definitionValues\$valueId\presentationValues.json"
                }
            }
            if ($family.name -eq 'compliancePolicies' -and $child -eq 'scheduledActionsForRule') {
                foreach ($actionRule in $result) {
                    $ruleId = [string]$actionRule.id
                    if ($ruleId -notmatch '^[A-Za-z0-9_-]+$') {
                        Add-CoverageFailure -Name "$($family.name)/$id/scheduledActionsForRule/invalid-id" -Uri "$base/$id/scheduledActionsForRule" -Message 'Unsafe or missing compliance action-rule ID.'
                        continue
                    }
                    $null = Get-Collection -Name "$($family.name)/$id/scheduledActionsForRule/$ruleId/scheduledActionConfigurations" `
                        -Uri $childUri -SourceResponse $actionRule -CollectionProperty 'scheduledActionConfigurations' `
                        -File "families\$($family.name)\$id\scheduledActionsForRule\$ruleId\scheduledActionConfigurations.json"
                }
            }
        }
    }
}

$standalone = @(
    @{ name='assignmentFilters'; path='deviceManagement/assignmentFilters' },
    @{ name='groups'; path='groups?$select=id,displayName,groupTypes,membershipRule,membershipRuleProcessingState,securityEnabled,mailEnabled,isAssignableToRole,visibility,onPremisesSyncEnabled' },
    @{ name='users'; path='users?$select=id,displayName,userPrincipalName,userType,accountEnabled,assignedLicenses,onPremisesSyncEnabled' },
    @{ name='directoryDevices'; path='devices?$select=id,deviceId,displayName,accountEnabled,operatingSystem,operatingSystemVersion,trustType,isManaged,isCompliant,registrationDateTime,approximateLastSignInDateTime,deviceOwnership,profileType,physicalIds,systemLabels' },
    @{ name='managedDevices'; path='deviceManagement/managedDevices' },
    @{ name='autopilotDevices'; path='deviceManagement/windowsAutopilotDeviceIdentities' },
    @{ name='endpointAnalyticsDevicePerformance'; path='deviceManagement/userExperienceAnalyticsDevicePerformance' },
    @{ name='endpointAnalyticsBatteryHealth'; path='deviceManagement/userExperienceAnalyticsBatteryHealthDevicePerformance' },
    @{ name='endpointAnalyticsResourcePerformance'; path='deviceManagement/userExperienceAnalyticsResourcePerformance' },
    @{ name='endpointAnalyticsAnomalies'; path='deviceManagement/userExperienceAnalyticsAnomaly' },
    @{ name='endpointAnalyticsAppPerformance'; path='deviceManagement/userExperienceAnalyticsAppHealthApplicationPerformance' },
    @{ name='endpointAnalyticsDeviceAppHealth'; path='deviceManagement/userExperienceAnalyticsAppHealthDevicePerformance' },
    @{ name='endpointAnalyticsStartupHistory'; path='deviceManagement/userExperienceAnalyticsDeviceStartupHistory' },
    @{ name='complianceSettingSummaries'; path='deviceManagement/deviceCompliancePolicySettingStateSummaries' },
    @{ name='deviceCategories'; path='deviceManagement/deviceCategories' },
    @{ name='threatDefenseConnectors'; path='deviceManagement/mobileThreatDefenseConnectors' },
    @{ name='remoteAssistancePartners'; path='deviceManagement/remoteAssistancePartners' },
    @{ name='conditionalAccessNamedLocations'; path='identity/conditionalAccess/namedLocations' },
    @{ name='subscribedSkus'; path='subscribedSkus' }
)
$managedDevices = @()
foreach ($entry in $standalone) {
    Write-Host "Collecting $($entry.name)" -ForegroundColor Green -InformationAction Continue
    $data = Get-Collection -Name $entry.name -Uri "https://graph.microsoft.com/beta/$($entry.path)" -File "inventory\$($entry.name).json"
    if ($entry.name -eq 'managedDevices') { $managedDevices = $data }
}

$null = Get-Collection -Name 'deviceManagement/tenantSettings' -Uri 'https://graph.microsoft.com/beta/deviceManagement' -File 'inventory\tenantSettings.json' -IsCollection $false
Write-Host "Collecting referenced group memberships ($($referencedGroups.Count) initial groups; nested groups may add more)..." -ForegroundColor Cyan -InformationAction Continue
$queue = [System.Collections.Generic.Queue[string]]::new()
foreach ($groupId in @($referencedGroups | Sort-Object)) { $queue.Enqueue($groupId) }
while ($queue.Count) {
    $groupId = $queue.Dequeue()
    if (-not $enumeratedGroups.Add($groupId)) { continue }
    $null = Get-Collection -Name "groups/$groupId/detail" -Uri "https://graph.microsoft.com/v1.0/groups/$groupId" -File "groups\$groupId\detail.json" -IsCollection $false
    if ($coverage[$coverage.Count - 1].httpStatusOnFailure -eq 404) {
        $membershipWarnings.Add([pscustomobject]@{
            groupId=$groupId
            issue='The referenced group lookup returned HTTP 404. Existence and visibility are unresolved; this does not prove deletion.'
        })
        foreach ($relationship in @('members','transitiveMembers')) {
            Add-SkippedReport -Name "groups/$groupId/$relationship" `
                -Uri "https://graph.microsoft.com/v1.0/groups/$groupId/$relationship`?`$select=id,displayName" `
                -Reason 'Not requested because the referenced group detail returned HTTP 404; membership remains unresolved.'
        }
        continue
    }
    foreach ($relationship in @('members','transitiveMembers')) {
        $members = Get-Collection -Name "groups/$groupId/$relationship" -Uri "https://graph.microsoft.com/v1.0/groups/$groupId/$relationship`?`$select=id,displayName" -File "groups\$groupId\$relationship.json"
        foreach ($member in $members) {
            if (-not $member.displayName) {
                $membershipWarnings.Add([pscustomobject]@{ groupId=$groupId; relationship=$relationship; memberId=$member.id; issue='Missing displayName; possible limited-information member. Verify permissions and resolve identity.' })
            }
            if ($relationship -eq 'members' -and $member.'@odata.type' -eq '#microsoft.graph.group') {
                $nestedId = [Guid]::Empty
                if ([Guid]::TryParse([string]$member.id, [ref]$nestedId)) { $queue.Enqueue($nestedId.ToString()) }
            }
        }
    }
}

Write-Host "Collecting per-device evidence for $($managedDevices.Count) managed devices..." -ForegroundColor Cyan -InformationAction Continue
foreach ($device in $managedDevices) {
    $id = [string]$device.id
    if ($id -notmatch '^[A-Za-z0-9_-]+$') {
        Add-CoverageFailure -Name 'managedDevices/invalid-id' -Uri 'https://graph.microsoft.com/beta/deviceManagement/managedDevices' -Message "Unsafe or missing device ID: $id"
        continue
    }
    $deviceUri = "https://graph.microsoft.com/beta/deviceManagement/managedDevices/$id"
    $null = Get-Collection -Name "managedDevices/$id/detail" -Uri $deviceUri -File "devices\$id\detail.json" -IsCollection $false
    $null = Get-Collection -Name "managedDevices/$id/hardwareInformation" -Uri "$deviceUri`?`$select=id,hardwareInformation,deviceHealthAttestationState" -File "devices\$id\hardwareAndAttestation.json" -IsCollection $false
    foreach ($relationship in @('deviceCompliancePolicyStates','deviceConfigurationStates','users','detectedApps')) {
        if ($relationship -eq 'deviceConfigurationStates' -and $SkipDeviceConfigurationStates) {
            Add-SkippedReport -Name "managedDevices/$id/$relationship" -Uri "$deviceUri/$relationship" `
                -Reason 'Omitted by request (SkipDeviceConfigurationStates). Any bulk export is not verified equivalent to per-device configuration and setting states.'
            continue
        }
        $states = Get-Collection -Name "managedDevices/$id/$relationship" -Uri "$deviceUri/$relationship" -File "devices\$id\$relationship.json"
        if ($relationship -in @('deviceCompliancePolicyStates','deviceConfigurationStates')) {
            foreach ($state in $states) {
                $stateId = [string]$state.id
                if ($stateId -notmatch '^[A-Za-z0-9_-]+$') {
                    Add-CoverageFailure -Name "managedDevices/$id/$relationship/invalid-id" -Uri "$deviceUri/$relationship" -Message 'Unsafe or missing device policy-state ID.'
                    continue
                }
                $stateName = "managedDevices/$id/$relationship/$stateId/settingStates"
                $stateUri = "$deviceUri/$relationship/$stateId/settingStates"
                $stateFile = "devices\$id\$relationship\$stateId\settingStates.json"
                $cachedState = $resumeRecords[$stateName]
                $reusable = $cachedState -and $cachedState.status -eq 'complete' -and
                    $cachedState.request -ceq $stateUri -and $cachedState.file -ceq $stateFile -and
                    -not $cachedState.collectionProperty
                if ($relationship -eq 'deviceCompliancePolicyStates' -and $SkipComplianceSettingStates -and -not $reusable) {
                    Add-SkippedReport -Name $stateName -Uri $stateUri `
                        -Reason 'Omitted by request (SkipComplianceSettingStates); per-device compliance setting-state evidence remains unavailable.'
                    continue
                }
                $null = Get-Collection -Name $stateName -Uri $stateUri -File $stateFile
            }
        }
    }
}
} catch {
    if (-not ($_.Exception.Data -and $_.Exception.Data.Contains('GraphRetryCircuitOpen'))) {
        $script:collectionStopReason = $_.Exception.Message
        Save-CoverageManifest -RunStatus 'failed'
        throw
    }
} finally {
    Set-MgRequestContext -MaxRetry $previousMaxRetry -ErrorAction Stop | Out-Null
}

$incomplete = @($coverage | Where-Object { $_.status -ne 'complete' }).Count
Save-Json -Path (Join-Path $root.FullName 'assignment-targets.json') -Value @($assignmentTargets.ToArray())
Save-Json -Path (Join-Path $root.FullName 'membership-warnings.json') -Value @($membershipWarnings.ToArray())
Save-CoverageManifest -RunStatus $(if ($incomplete -or $membershipWarnings.Count) { 'incomplete' } else { 'complete' })
$summaryColor = if ($incomplete -or $membershipWarnings.Count) { 'Yellow' } else { 'Green' }
$failed = @($coverage | Where-Object status -eq 'failed').Count
$partial = @($coverage | Where-Object status -eq 'partial').Count
$skipped = @($coverage | Where-Object status -eq 'skipped').Count
Write-Host "Evidence written to $($root.FullName). Failed: $failed; partial: $partial; skipped: $skipped logical requests. Read coverage.json." -ForegroundColor $summaryColor -InformationAction Continue
if ($incomplete -or $membershipWarnings.Count) { exit 2 }
