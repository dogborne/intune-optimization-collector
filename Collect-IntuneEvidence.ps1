#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputDirectory,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TenantId
)

$ErrorActionPreference = 'Stop'
$context = Get-MgContext
if (-not $context -or $context.TenantId -ine $TenantId) {
    throw "Connect to the intended tenant with Microsoft.Graph.Authentication before running. Expected tenant: $TenantId."
}
if (Test-Path -LiteralPath $OutputDirectory) {
    throw 'OutputDirectory must be a new directory; existing evidence will not be overwritten.'
}
$root = New-Item -ItemType Directory -Path $OutputDirectory -ErrorAction Stop
$coverage = [System.Collections.Generic.List[object]]::new()
$referencedGroups = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$assignmentTargets = [System.Collections.Generic.List[object]]::new()
$membershipWarnings = [System.Collections.Generic.List[object]]::new()

function Save-Json {
    param([string]$Path, $Value)
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $json = ConvertTo-Json -InputObject $Value -Depth 100 -WarningAction Stop
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
}

function Invoke-GraphRead {
    param([string]$Uri)
    for ($attempt = 0; ; $attempt++) {
        try {
            return Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject -ErrorAction Stop
        } catch {
            $code = 0
            if ($_.Exception.ResponseStatusCode) { $code = [int]$_.Exception.ResponseStatusCode }
            elseif ($_.Exception.Response -and $_.Exception.Response.StatusCode) { $code = [int]$_.Exception.Response.StatusCode }
            if ($code -notin @(429,500,502,503,504) -or $attempt -ge 5) { throw }
            $delay = [int][Math]::Min(60, [Math]::Pow(2, $attempt + 1))
            $responseHeaders = $_.Exception.Response.Headers
            if ($responseHeaders) {
                $retryAfter = ''
                if ($responseHeaders.PSObject.Methods['TryGetValues']) {
                    $values = $null
                    if ($responseHeaders.TryGetValues('Retry-After', [ref]$values)) { $retryAfter = [string](@($values)[0]) }
                } else {
                    $retryAfter = [string]$responseHeaders['Retry-After']
                }
                $seconds = 0
                $retryDate = [DateTimeOffset]::MinValue
                if ([int]::TryParse($retryAfter, [ref]$seconds) -and $seconds -gt 0) { $delay = $seconds }
                elseif ([DateTimeOffset]::TryParse($retryAfter, [ref]$retryDate)) {
                    $delay = [int][Math]::Max(1, [Math]::Ceiling(($retryDate - [DateTimeOffset]::UtcNow).TotalSeconds))
                }
            }
            Write-Warning "Graph HTTP $code; retrying the same GET in $delay seconds (retry $($attempt + 1)/5)."
            Start-Sleep -Seconds $delay
        }
    }
}

function Get-Collection {
    param([string]$Name, [string]$Uri, [string]$File, [bool]$IsCollection = $true)
    $items = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $next = $Uri
    $pages = 0
    $failure = $null
    $code = $null
    $expectedCount = $null
    $requestStarted = [DateTime]::UtcNow.ToString('o')
    try {
        while ($next) {
            $parsed = [Uri]$next
            if ($parsed.Scheme -ne 'https' -or $parsed.Host -ne 'graph.microsoft.com' -or $parsed.Port -ne 443 -or $parsed.UserInfo) {
                throw 'Refusing a continuation URL outside the expected Microsoft Graph endpoint.'
            }
            if (-not $seen.Add($next)) { throw 'Repeated continuation URL; paging stopped.' }
            $response = Invoke-GraphRead -Uri $next
            if ($IsCollection) {
                if (-not $response -or -not $response.PSObject.Properties['value']) {
                    throw 'Collection response did not contain a value property.'
                }
                foreach ($item in @($response.value)) {
                    if ($null -ne $item) { $items.Add($item) }
                }
                if ($pages -eq 0 -and $response.PSObject.Properties['@odata.count']) {
                    $expectedCount = $response.'@odata.count'
                }
                $nextProperty = $response.PSObject.Properties['@odata.nextLink']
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
        if ($_.Exception.ResponseStatusCode) { $code = [int]$_.Exception.ResponseStatusCode }
        elseif ($_.Exception.Response -and $_.Exception.Response.StatusCode) { $code = [int]$_.Exception.Response.StatusCode }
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
        status = if ($failure) { if ($pages -gt 0) { 'partial' } else { 'failed' } } else { 'complete' }
        pages = $pages
        count = $items.Count
        serverCount = $expectedCount
        httpStatusOnFailure = $code
        startedUtc = $requestStarted
        completedUtc = [DateTime]::UtcNow.ToString('o')
        error = $failure
    }
    $coverage.Add($record)
    [System.IO.File]::AppendAllText((Join-Path $root.FullName 'requests.jsonl'),
        ((ConvertTo-Json -InputObject $record -Compress -Depth 10) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))
    return ,@($items.ToArray())
}

function Add-CoverageFailure {
    param([string]$Name, [string]$Uri, [string]$Message)
    Write-Warning "$Name : $Message"
    $record = [pscustomobject]@{
        name=$Name; request=$Uri; file=$null; status='failed'; pages=0; count=0; error=$Message
    }
    $coverage.Add($record)
    [System.IO.File]::AppendAllText((Join-Path $root.FullName 'requests.jsonl'),
        ((ConvertTo-Json $record -Compress -Depth 10) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))
}

function Add-AssignmentGroup {
    param([object[]]$Assignments, [string]$PolicyPath, [string]$PolicyName, [object[]]$ScopeTags)
    foreach ($assignment in $Assignments) {
        $target = $assignment.target
        $id = if ($target.groupId) { [string]$target.groupId } elseif ($target.entraObjectId) { [string]$target.entraObjectId } else { '' }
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
            targetType = $target.'@odata.type'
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

$started = [DateTime]::UtcNow.ToString('o')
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
    @{ name='roleAssignments'; path='deviceManagement/roleAssignments'; children=@() },
    @{ name='roleDefinitions'; path='deviceManagement/roleDefinitions'; children=@() },
    @{ name='notificationTemplates'; path='deviceManagement/notificationMessageTemplates'; children=@('localizedNotificationMessages') },
    @{ name='termsAndConditions'; path='deviceManagement/termsAndConditions'; children=@('assignments') },
    @{ name='conditionalAccessPolicies'; path='identity/conditionalAccess/policies'; children=@() }
)

foreach ($family in $families) {
    Write-Information "Collecting $($family.name)" -InformationAction Continue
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
        if ($family.name -eq 'roleAssignments') {
            foreach ($value in @($policy.members) + @($policy.scopeMembers) + @($policy.resourceScopes)) {
                $groupGuid = [Guid]::Empty
                if ([Guid]::TryParse([string]$value, [ref]$groupGuid)) { [void]$referencedGroups.Add($groupGuid.ToString()) }
            }
        }
        if ($family.name -eq 'conditionalAccessPolicies') {
            foreach ($value in @($policy.conditions.users.includeGroups) + @($policy.conditions.users.excludeGroups)) {
                $groupGuid = [Guid]::Empty
                if ([Guid]::TryParse([string]$value, [ref]$groupGuid)) { [void]$referencedGroups.Add($groupGuid.ToString()) }
            }
        }
        foreach ($child in $family.children) {
            $result = Get-Collection -Name "$($family.name)/$id/$child" -Uri "$base/$id/$child" -File "families\$($family.name)\$id\$child.json"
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
                    $null = Get-Collection -Name "$($family.name)/$id/scheduledActionsForRule/$ruleId/scheduledActionConfigurations" -Uri "$base/$id/scheduledActionsForRule/$ruleId/scheduledActionConfigurations" -File "families\$($family.name)\$id\scheduledActionsForRule\$ruleId\scheduledActionConfigurations.json"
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
    Write-Information "Collecting $($entry.name)" -InformationAction Continue
    $data = Get-Collection -Name $entry.name -Uri "https://graph.microsoft.com/beta/$($entry.path)" -File "inventory\$($entry.name).json"
    if ($entry.name -eq 'managedDevices') { $managedDevices = $data }
}

$null = Get-Collection -Name 'deviceManagement/tenantSettings' -Uri 'https://graph.microsoft.com/beta/deviceManagement' -File 'inventory\tenantSettings.json' -IsCollection $false
$queue = [System.Collections.Generic.Queue[string]]::new()
$enumeratedGroups = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($groupId in @($referencedGroups | Sort-Object)) { $queue.Enqueue($groupId) }
while ($queue.Count) {
    $groupId = $queue.Dequeue()
    if (-not $enumeratedGroups.Add($groupId)) { continue }
    $null = Get-Collection -Name "groups/$groupId/detail" -Uri "https://graph.microsoft.com/v1.0/groups/$groupId" -File "groups\$groupId\detail.json" -IsCollection $false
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
        $states = Get-Collection -Name "managedDevices/$id/$relationship" -Uri "$deviceUri/$relationship" -File "devices\$id\$relationship.json"
        if ($relationship -in @('deviceCompliancePolicyStates','deviceConfigurationStates')) {
            foreach ($state in $states) {
                $stateId = [string]$state.id
                if ($stateId -notmatch '^[A-Za-z0-9_-]+$') {
                    Add-CoverageFailure -Name "managedDevices/$id/$relationship/invalid-id" -Uri "$deviceUri/$relationship" -Message 'Unsafe or missing device policy-state ID.'
                    continue
                }
                $null = Get-Collection -Name "managedDevices/$id/$relationship/$stateId/settingStates" -Uri "$deviceUri/$relationship/$stateId/settingStates" -File "devices\$id\$relationship\$stateId\settingStates.json"
            }
        }
    }
}

$incomplete = @($coverage | Where-Object { $_.status -ne 'complete' }).Count
Save-Json -Path (Join-Path $root.FullName 'assignment-targets.json') -Value @($assignmentTargets.ToArray())
Save-Json -Path (Join-Path $root.FullName 'membership-warnings.json') -Value @($membershipWarnings.ToArray())
Save-Json -Path (Join-Path $root.FullName 'coverage.json') -Value ([ordered]@{
    tenantId = $TenantId
    startedUtc = $started
    completedUtc = [DateTime]::UtcNow.ToString('o')
    authenticatedAccount = $context.Account
    grantedScopes = @($context.Scopes)
    apiStatus = if ($incomplete -or $membershipWarnings.Count) { 'incomplete' } else { 'listed-requests-completed' }
    incompleteRequests = $incomplete
    membershipWarnings = $membershipWarnings.Count
    referencedGroupCount = $referencedGroups.Count
    enumeratedGroupCount = $enumeratedGroups.Count
    limitations = @(
        'Completion covers only requests listed in this manifest, not all Intune portal data.',
        '200 responses can omit fields or objects because of permissions, scope tags, reporting availability or Graph behavior.',
        'Collected assignment targets, RBAC group scopes and nested groups are enumerated. Unknown reference shapes require review.',
        'Filter evaluation, assignment precedence, effective targeting and conflict analysis are not performed.',
        'Graph collections are not a transactional snapshot and beta APIs may change.',
        'Run the separate report exporter for supported exportJobs reports. No script guarantees every Intune portal feature has an accessible Graph representation.',
        'Recovery passwords, decrypted policy secrets, app binaries, endpoint event logs and crash dumps are not retrieved.',
        'Empty groups, missing membership details and hidden membership must be reconciled with directory permissions and the customer.'
    )
    requests = @($coverage.ToArray())
})
Write-Information "Evidence written to $($root.FullName). Failed or partial requests: $incomplete. Read coverage.json." -InformationAction Continue
if ($incomplete -or $membershipWarnings.Count) { exit 2 }
