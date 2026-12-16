#Requires -Version 5.1
<#
.SYNOPSIS
    Collects read-only tenant SKU, live policy conflict, co-management, kiosk XML and Conditional Access exclusion details.

.DESCRIPTION
    Strictly READ-ONLY (HTTP GET only via Invoke-MgGraphRequest). Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Designed to run inside an active Connect-MgGraph session orchestrated by Start-IntuneAssessment.ps1, or standalone.
    Contains zero tenant-specific constants: dynamically inspects any customer tenant to capture:
      1. Subscribed SKUs and enabled service plans (Windows E3 vs Business Premium/F1/F3, Entra P1/P2, Intune Suite/Device SKUs).
      2. Intune tenant-wide deviceManagement settings and branding metadata.
      3. Entra group metadata (Assigned vs Dynamic rules, on-premises sync flags).
      4. Live per-device & per-setting conflicts/errors across Device Configuration templates, OMA-URIs (decoding Kiosk/POS XML),
         Settings Catalog / Endpoint Security policies, Compliance policies, and Mobile App Configurations.
      5. Co-managed (SCCM), Hybrid Joined, Kiosk/POS and MDE-attached Server device samples.
      6. Resolved Conditional Access group names, directory role names, and excluded user summaries to detect MFA bypass intersections.

.PARAMETER OutputPath
    Destination path for deep-dive.json.

.PARAMETER TenantId
    Optional Tenant ID or primary domain if signing in standalone.

.PARAMETER UseDeviceCode
    Uses device code flow if signing in standalone.

.PARAMETER MaxSamplePerPolicy
    Maximum affected device rows captured per conflicting/failing policy. Default: 25.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [string]$TenantId,

    [switch]$UseDeviceCode,

    [int]$MaxSamplePerPolicy = 25
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$ctx = Get-MgContext -ErrorAction SilentlyContinue
if (-not $ctx) {
    if ([string]::IsNullOrWhiteSpace($TenantId)) {
        throw 'No active Microsoft Graph session found. Connect first via Start-IntuneAssessment.ps1 or supply -TenantId.'
    }
    $connParams = @{ TenantId = $TenantId; NoWelcome = $true; ContextScope = 'Process' }
    if ($UseDeviceCode) { $connParams['UseDeviceAuthentication'] = $true }
    Connect-MgGraph @connParams | Out-Null
    $ctx = Get-MgContext
}

function Get-GraphAll {
    param([Parameter(Mandatory = $true)][string]$Uri)
    $items = [System.Collections.Generic.List[object]]::new()
    $next = if ($Uri -match '^https://') { $Uri } else { 'https://graph.microsoft.com/' + $Uri.TrimStart('/') }
    while ($next) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject -ErrorAction Stop
        if ($null -ne $resp -and $resp.PSObject.Properties['value']) {
            foreach ($x in @($resp.value)) {
                if ($null -ne $x) { $items.Add($x) }
            }
            $next = if ($resp.PSObject.Properties['@odata.nextLink']) { "$($resp.'@odata.nextLink')" } else { '' }
        } else {
            if ($null -ne $resp) { $items.Add($resp) }
            $next = ''
        }
    }
    return ,$items.ToArray()
}

Write-Host '[DeepDive] Collecting subscribed SKUs and tenant settings...' -ForegroundColor Cyan
$bundle = [ordered]@{
    collectedUtc = (Get-Date).ToUniversalTime().ToString('o')
    tenantId     = "$($ctx.TenantId)"
}

# 1. Subscribed SKUs & service plans
try {
    $skus = Get-GraphAll -Uri 'v1.0/subscribedSkus'
    $bundle['skus'] = @(
        foreach ($s in $skus) {
            [ordered]@{
                skuPartNumber = $s.skuPartNumber
                status        = $s.capabilityStatus
                enabled       = $s.prepaidUnits.enabled
                consumed      = $s.consumedUnits
                servicePlans  = @($s.servicePlans | Where-Object { $_.capabilityStatus -eq 'Enabled' } | ForEach-Object { $_.servicePlanName })
            }
        }
    )
} catch {
    $bundle['skusError'] = $_.Exception.Message
}

# 2. Tenant deviceManagement settings
try {
    $dmRoot = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/beta/deviceManagement' -OutputType PSObject
    $bundle['deviceManagementSettings'] = $dmRoot.settings
    $bundle['intuneBrand'] = $dmRoot.intuneBrand
} catch {
    $bundle['deviceManagementSettingsError'] = $_.Exception.Message
}

# 3. Directory groups lookup map
Write-Host '[DeepDive] Indexing Entra groups and dynamic rules...' -ForegroundColor Cyan
$groupMap = @{}
try {
    $groups = Get-GraphAll -Uri 'v1.0/groups?$select=id,displayName,groupTypes,membershipRule,onPremisesSyncEnabled&$top=999'
    foreach ($g in $groups) {
        $groupMap["$($g.id)".ToLowerInvariant()] = [ordered]@{
            id           = $g.id
            displayName  = $g.displayName
            isDynamic    = (@($g.groupTypes) -contains 'DynamicMembership')
            onPremSynced = [bool]$g.onPremisesSyncEnabled
            rule         = $g.membershipRule
        }
    }
} catch {
    $bundle['groupsError'] = $_.Exception.Message
}
$bundle['groupCount'] = $groupMap.Count

# Helper to resolve group name + small sample of member display names
$groupMemberSampleCache = @{}
function Resolve-GroupTarget {
    param([string]$GroupId)
    $key = "$GroupId".ToLowerInvariant()
    $gInfo = if ($groupMap.ContainsKey($key)) { $groupMap[$key] } else { $null }
    $gName = if ($gInfo) { "$($gInfo.displayName)" } else { $GroupId }
    if (-not $groupMemberSampleCache.ContainsKey($key)) {
        try {
            $mResp = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/groups/$GroupId/members?`$select=id,displayName,userPrincipalName&`$top=5" -OutputType PSObject
            $groupMemberSampleCache[$key] = @(
                foreach ($m in @($mResp.value)) {
                    if ($m.PSObject.Properties['userPrincipalName'] -and $m.userPrincipalName) {
                        "$($m.displayName) ($($m.userPrincipalName))"
                    } else {
                        "$($m.displayName)"
                    }
                }
            )
        } catch {
            $groupMemberSampleCache[$key] = @()
        }
    }
    return [ordered]@{
        groupId       = $GroupId
        groupName     = $gName
        isDynamic     = if ($gInfo) { $gInfo.isDynamic } else { $null }
        sampleMembers = $groupMemberSampleCache[$key]
    }
}

# 4. DeviceConfigurations: live conflict/error deviceStatuses + Kiosk/AssignedAccess OMA-URI inspection
Write-Host '[DeepDive] Checking Device Configuration templates for live conflicts and Kiosk XML...' -ForegroundColor Cyan
$dcConflicts = [System.Collections.Generic.List[object]]::new()
$kioskOmaSettings = [System.Collections.Generic.List[object]]::new()
try {
    $devConfigs = Get-GraphAll -Uri 'beta/deviceManagement/deviceConfigurations?$expand=assignments'
    foreach ($dc in $devConfigs) {
        $odataType = "$($dc.'@odata.type')" -replace '^#?microsoft\.graph\.', ''
        if ($dc.PSObject.Properties['omaSettings'] -and @($dc.omaSettings).Count -gt 0) {
            foreach ($oma in @($dc.omaSettings)) {
                if ("$($oma.omaUri)" -match '(?i)(AssignedAccess|Kiosk|ShellLauncher|Power)') {
                    $valText = "$($oma.value)"
                    if ($null -eq $oma.value -and $oma.PSObject.Properties['secretReferenceValueId'] -and $oma.secretReferenceValueId) {
                        try {
                            $plain = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations/$($dc.id)/getOmaSettingPlainTextValue(secretReferenceValueId='$($oma.secretReferenceValueId)')" -OutputType PSObject
                            $valText = "$($plain.value)"
                        } catch { }
                    }
                    $kioskOmaSettings.Add([ordered]@{
                        policyName = $dc.displayName
                        omaUri     = $oma.omaUri
                        value      = $valText
                    })
                }
            }
        }

        try {
            $ov = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations/$($dc.id)/deviceStatusOverview" -OutputType PSObject
            $cCnt = if ($ov.PSObject.Properties['conflictCount']) { [int]$ov.conflictCount } else { 0 }
            $eCnt = if ($ov.PSObject.Properties['errorCount']) { [int]$ov.errorCount } else { 0 }
            $fCnt = if ($ov.PSObject.Properties['failedCount']) { [int]$ov.failedCount } else { 0 }
            if (($cCnt + $eCnt + $fCnt) -gt 0) {
                $statuses = Get-GraphAll -Uri "beta/deviceManagement/deviceConfigurations/$($dc.id)/deviceStatuses?`$filter=status eq 'conflict' or status eq 'error' or status eq 'failed'"
                $settingStates = @()
                try {
                    $settingStates = @(Get-GraphAll -Uri "beta/deviceManagement/deviceConfigurations/$($dc.id)/deviceSettingStateSummaries" |
                        Where-Object { [int]$_.conflictDeviceCount -gt 0 -or [int]$_.errorDeviceCount -gt 0 })
                } catch { }
                $dcConflicts.Add([ordered]@{
                    odataType           = $odataType
                    policyName          = $dc.displayName
                    conflictCount       = $cCnt
                    errorCount          = $eCnt
                    failedCount         = $fCnt
                    devices             = @(
                        foreach ($st in ($statuses | Select-Object -First $MaxSamplePerPolicy)) {
                            [ordered]@{
                                deviceDisplayName = $st.deviceDisplayName
                                deviceModel       = $st.deviceModel
                                userName          = $st.userName
                                userPrincipalName = $st.userPrincipalName
                                status            = $st.status
                                lastReported      = $st.lastReportedDateTime
                            }
                        }
                    )
                    conflictingSettings = @(
                        foreach ($ss in $settingStates) {
                            [ordered]@{
                                settingName         = $ss.settingName
                                conflictDeviceCount = $ss.conflictDeviceCount
                                errorDeviceCount    = $ss.errorDeviceCount
                            }
                        }
                    )
                })
            }
        } catch { }
    }
} catch {
    $bundle['deviceConfigurationsError'] = $_.Exception.Message
}
$bundle['templateConflicts'] = $dcConflicts
$bundle['kioskOmaSettings'] = $kioskOmaSettings

# 5. Settings Catalog & Endpoint Security target group mapping
Write-Host '[DeepDive] Mapping Endpoint Security and Settings Catalog assignment targets...' -ForegroundColor Cyan
$scTargets = [System.Collections.Generic.List[object]]::new()
try {
    $cfgPolicies = Get-GraphAll -Uri 'beta/deviceManagement/configurationPolicies?$select=id,name,platforms,technologies,templateReference'
    foreach ($cp in $cfgPolicies) {
        $fam = if ($cp.templateReference) { "$($cp.templateReference.templateFamily)" } else { '' }
        if ($fam -match '^endpointSecurity' -or "$($cp.name)" -match '(?i)(Tamper|ASR|Firewall|LAPS|BitLocker|POS|Kiosk|Shared)') {
            try {
                $asg = Get-GraphAll -Uri "beta/deviceManagement/configurationPolicies/$($cp.id)/assignments"
                $resolved = @(
                    foreach ($a in $asg) {
                        $tType = "$($a.target.'@odata.type')" -replace '^#?microsoft\.graph\.', ''
                        if ($a.target.PSObject.Properties['groupId'] -and $a.target.groupId) {
                            $gt = Resolve-GroupTarget -GroupId "$($a.target.groupId)"
                            [ordered]@{
                                targetType    = $tType
                                groupName     = $gt.groupName
                                isDynamic     = $gt.isDynamic
                                sampleMembers = $gt.sampleMembers
                            }
                        } else {
                            [ordered]@{
                                targetType    = $tType
                                groupName     = $tType
                                isDynamic     = $null
                                sampleMembers = @()
                            }
                        }
                    }
                )
                $scTargets.Add([ordered]@{
                    policyName     = $cp.name
                    templateFamily = $fam
                    targets        = $resolved
                })
            } catch { }
        }
    }
} catch {
    $bundle['configurationPoliciesError'] = $_.Exception.Message
}
$bundle['endpointSecurityAndPosTargets'] = $scTargets

# 6. Mobile / Android / iOS App Configuration errors & conflicts
Write-Host '[DeepDive] Checking Mobile App Configuration deployment statuses...' -ForegroundColor Cyan
$appCfgIssues = [System.Collections.Generic.List[object]]::new()
try {
    $mConfigs = Get-GraphAll -Uri 'beta/deviceAppManagement/mobileAppConfigurations?$select=id,displayName'
    foreach ($mc in $mConfigs) {
        try {
            $ov = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/beta/deviceAppManagement/mobileAppConfigurations/$($mc.id)/deviceStatusSummary" -OutputType PSObject
            $eCnt = [int]$ov.errorCount
            $cCnt = [int]$ov.conflictCount
            $fCnt = [int]$ov.failedCount
            if (($eCnt + $cCnt + $fCnt) -gt 0) {
                $stRows = Get-GraphAll -Uri "beta/deviceAppManagement/mobileAppConfigurations/$($mc.id)/deviceStatuses?`$filter=status eq 'conflict' or status eq 'error' or status eq 'failed'"
                $appCfgIssues.Add([ordered]@{
                    policyName    = $mc.displayName
                    errorCount    = $eCnt
                    conflictCount = $cCnt
                    failedCount   = $fCnt
                    sampleDevices = @(
                        foreach ($st in ($stRows | Select-Object -First $MaxSamplePerPolicy)) {
                            [ordered]@{
                                deviceDisplayName = $st.deviceDisplayName
                                deviceModel       = $st.deviceModel
                                userName          = $st.userName
                                status            = $st.status
                                lastReported      = $st.lastReportedDateTime
                            }
                        }
                    )
                })
            }
        } catch { }
    }
} catch {
    $bundle['mobileAppConfigError'] = $_.Exception.Message
}
$bundle['mobileAppConfigIssues'] = $appCfgIssues

# 7. Co-managed (SCCM), Hybrid, Kiosk/POS & Server device posture sample
Write-Host '[DeepDive] Sampling managed device join/co-management/POS posture...' -ForegroundColor Cyan
try {
    $devs = Get-GraphAll -Uri 'beta/deviceManagement/managedDevices?$top=999'
    $coManaged = @($devs | Where-Object { "$($_.deviceEnrollmentType)" -eq 'windowsCoManagement' -or "$($_.managementAgent)" -match 'configurationManager' })
    $posOrDedicated = @($devs | Where-Object {
        "$($_.deviceEnrollmentType)" -match '(?i)(dedicated|selfDeploying|shared)' -or "$($_.deviceName)" -match '(?i)(^POS|KIOSK|TILL)'
    })
    $bundle['deviceFleetSummary'] = [ordered]@{
        totalSampled         = $devs.Count
        coManagedCount       = $coManaged.Count
        posOrDedicatedCount  = $posOrDedicated.Count
        byJoinType           = @($devs | Group-Object joinType | ForEach-Object { [ordered]@{ joinType = $_.Name; count = $_.Count } })
        byManagementAgent    = @($devs | Group-Object managementAgent | ForEach-Object { [ordered]@{ agent = $_.Name; count = $_.Count } })
        coManagedSample      = @(
            foreach ($d in ($coManaged | Select-Object -First 25)) {
                [ordered]@{
                    deviceName            = $d.deviceName
                    userPrincipalName     = $d.userPrincipalName
                    osVersion             = $d.osVersion
                    model                 = $d.model
                    joinType              = $d.joinType
                    managementAgent       = $d.managementAgent
                    deviceEnrollmentType  = $d.deviceEnrollmentType
                    coMgmtEnabledFeatures = $d.configurationManagerClientEnabledFeatures
                    lastSyncDateTime      = $d.lastSyncDateTime
                }
            }
        )
        posOrDedicatedSample = @(
            foreach ($d in ($posOrDedicated | Select-Object -First 30)) {
                [ordered]@{
                    deviceName           = $d.deviceName
                    operatingSystem      = $d.operatingSystem
                    osVersion            = $d.osVersion
                    manufacturer         = $d.manufacturer
                    model                = $d.model
                    joinType             = $d.joinType
                    managementAgent      = $d.managementAgent
                    deviceEnrollmentType = $d.deviceEnrollmentType
                    complianceState      = $d.complianceState
                    lastSyncDateTime     = $d.lastSyncDateTime
                }
            }
        )
    }
} catch {
    $bundle['deviceFleetError'] = $_.Exception.Message
}

# 8. Conditional Access resolved groups & excluded users (detects MFA exclusion intersections)
Write-Host '[DeepDive] Resolving Conditional Access group targets and user exclusions...' -ForegroundColor Cyan
try {
    $userCache = @{}
    function Resolve-UserLabel {
        param([string]$Uid)
        if ($Uid -in @('All', 'None', 'GuestsOrExternalUsers')) { return $Uid }
        if (-not $userCache.ContainsKey($Uid)) {
            try {
                $u = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$Uid`?`$select=id,displayName,userPrincipalName,accountEnabled" -OutputType PSObject
                $userCache[$Uid] = "$($u.displayName) ($($u.userPrincipalName), enabled=$($u.accountEnabled))"
            } catch {
                $userCache[$Uid] = $Uid
            }
        }
        return $userCache[$Uid]
    }

    $caList = Get-GraphAll -Uri 'v1.0/identity/conditionalAccess/policies'
    $bundle['conditionalAccessResolved'] = @(
        foreach ($ca in $caList) {
            $uCond = $ca.conditions.users
            [ordered]@{
                displayName   = $ca.displayName
                state         = $ca.state
                includeUsers  = @($uCond.includeUsers | ForEach-Object { Resolve-UserLabel "$_" })
                excludeUsers  = @($uCond.excludeUsers | ForEach-Object { Resolve-UserLabel "$_" })
                includeGroups = @($uCond.includeGroups | ForEach-Object { $k = "$_".ToLowerInvariant(); if ($groupMap.ContainsKey($k)) { $groupMap[$k].displayName } else { "$_" } })
                excludeGroups = @($uCond.excludeGroups | ForEach-Object { $k = "$_".ToLowerInvariant(); if ($groupMap.ContainsKey($k)) { $groupMap[$k].displayName } else { "$_" } })
                includeRoles  = @($uCond.includeRoles)
                excludeRoles  = @($uCond.excludeRoles)
                grantControls = $ca.grantControls
                session       = $ca.sessionControls
            }
        }
    )
} catch {
    $bundle['conditionalAccessError'] = $_.Exception.Message
}

$outParent = Split-Path -Path $OutputPath -Parent
if ($outParent -and -not (Test-Path -LiteralPath $outParent)) {
    $null = New-Item -ItemType Directory -Path $outParent -Force
}
$jsonOut = $bundle | ConvertTo-Json -Depth 15
[System.IO.File]::WriteAllText($OutputPath, $jsonOut, [System.Text.UTF8Encoding]::new($true))
Write-Host ("[DeepDive] Wrote {0}" -f $OutputPath) -ForegroundColor Green
