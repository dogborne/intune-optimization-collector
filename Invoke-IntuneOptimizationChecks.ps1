#Requires -Version 5.1
# Module Microsoft.Graph.Authentication is verified/loaded at runtime or by Start-IntuneAssessment.ps1
<#
.SYNOPSIS
    Runs the Intune Optimization assessment checks through Microsoft Graph. The script is read-only.

.DESCRIPTION
    This script is READ-ONLY. It sends only HTTP GET requests through Invoke-MgGraphRequest.
    It does not create, change or delete any object in the tenant.
    It depends only on the Microsoft.Graph.Authentication module.

    The script has two check sets:
      Library  The 125 library checks (BASE, WIN, IOS and AND refs).
      Extra    84 extra best-practice checks (MS and COM refs) from Microsoft Learn, Microsoft blogs and MVP blogs.
    The script runs the checks that are marked Full or Partial for the platforms
    All, Base, Windows, iOS/iPadOS and Android. It writes one row for each Manual check, with a hint.
    Checks that need Azure Resource Manager or Log Analytics also show as Manual, with the request to run.
    The 'All' platform applies to every platform. The CSV keeps 'All' in the Platform column.

    Status values:
      Met              The code found the expected configuration.
      Not met          The code found a gap.
      Not applicable   The object that the check is about does not exist, for example no kiosk configuration.
                       The check does not apply. A missing control, for example no update ring, is Not met.
      Could not check  A request failed. Evidence gives the short reason, for example a missing permission.
      Manual           A person must do this check.
    Evidence for Partial checks starts with "Review required:" (not for Not applicable rows). A person must confirm the result.
    For an extra check, an HTTP 400 or 404 response gives evidence that starts with "Unverified endpoint:".
    Nobody tested these endpoints on a live tenant before version 1.1.

    Device checks (MS-014, MS-017, MS-019, MS-047 and COM-004) read only Windows devices that synced
    in the last 30 days, newest sync first. -MaxDeviceSample sets the number of devices. Evidence gives the sample size.

    Thresholds: all numeric thresholds of the extra checks are in $script:Thresholds near the top of the script.

    Privacy: Evidence holds counts, patterns and policy, profile or app names only.
    It does not hold user names, UPNs, email addresses, device names, serial numbers, group names or object IDs.

    Paging: the script follows @odata.nextLink.
    Throttling: on HTTP 429 or 503 the script waits for Retry-After, or uses exponential back-off. Maximum 5 retries.
    Cache: the script reads each request URI once and uses the cached result for other checks.

.PARAMETER TenantId
    Tenant ID or primary domain. Required for app-only sign-in.

.PARAMETER UseDeviceCode
    Use the device code flow for delegated sign-in.

.PARAMETER UseConsentedScopes
    Signs in without asking for new scopes. The script uses the scopes that an administrator already consented.
    Use it when the account cannot consent, for example a read-only account on a jump server.

.PARAMETER ClientId
    Application (client) ID for app-only certificate sign-in.

.PARAMETER CertificateThumbprint
    Thumbprint of the certificate in the current user or local machine store, for app-only sign-in.

.PARAMETER OutputPath
    Path of the CSV file. Default: .\IntuneOptimizationChecks_<yyyyMMdd-HHmm>.csv

.PARAMETER Ref
    Runs only these check references, for example BASE-021,WIN-035,MS-011.

.PARAMETER Platform
    Runs only these platforms: Base, Windows, iOS/iPadOS (or iOS), Android, All.
    The script always adds the checks with platform 'All'. -Platform All selects only the 'All' checks.

.PARAMETER CheckSet
    Runs only these check sets: Library (the 125 library refs) and Extra (the 84 extra refs). Default: both.

.PARAMETER StaleDeviceDays
    Threshold in days for the stale device check (BASE-017). Default: 90.

.PARAMETER MaxDeviceSample
    Maximum number of active Windows devices that the device checks read one by one. Default: 200.
    0 reads every active Windows device. The script sends one cached request for each device and data type.

.PARAMETER ListOnly
    Lists the selected checks, their check set and the required scopes. Does not sign in and does not send requests.

.NOTES
    Required Microsoft Graph permissions (all read-only):
      DeviceManagementConfiguration.Read.All
      DeviceManagementScripts.Read.All
      DeviceManagementServiceConfig.Read.All
      DeviceManagementApps.Read.All
      DeviceManagementManagedDevices.Read.All
      DeviceManagementRBAC.Read.All
      Policy.Read.All
      Policy.Read.DeviceConfiguration
      User.Read.All
      Device.Read.All
      Group.Read.All
      Organization.Read.All
      LicenseAssignment.Read.All
      RoleManagement.Read.Directory
      Reports.Read.All
      ServiceHealth.Read.All
      ServiceMessage.Read.All
      BitlockerKey.ReadBasic.All
      CustomSecAttributeDefinition.Read.All

    Delegated sign-in: the account also needs read roles, for example Global Reader and Intune Read Only Operator.
    BitLocker key metadata needs a supported role, for example Global Reader. The key value is never read.
    Custom security attribute definitions need the Attribute Definition Reader role.
    Most of these permissions need admin consent.
    The extra checks use the same scopes. Group.Read.All reads kiosk group members. RoleManagement.Read.Directory reads PIM schedules.

    Version 1.1 (14 December 2026): adds 84 extra checks from Microsoft Learn, Microsoft blogs and MVP blogs.
    Version 1.2 (15 December 2026): removes group and role-assignment display names from BASE-042 and BASE-013 evidence, handles empty HTTP 200 Teams usage reports in BASE-044 as Not met, adds MAC/IPv4 redaction in Protect-Evidence, and ensures output directory creation without obsolete Export-Csv warnings on PowerShell 7.7.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1
    Signs in interactively with delegated read-only scopes and runs all in-scope checks.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -TenantId contoso.onmicrosoft.com -UseDeviceCode -Platform Windows
    Uses the device code flow and runs the Windows checks only.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -TenantId <tenant-id> -ClientId <app-id> -CertificateThumbprint <thumbprint>
    Uses app-only certificate sign-in. Grant the application permissions in the NOTES list to the app registration.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -Ref BASE-021,BASE-022,WIN-035 -OutputPath .\ca-and-bitlocker.csv
    Runs three checks and writes the CSV to the given path.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -UseConsentedScopes
    Signs in with the scopes that are already consented. Use this on a jump server where the account cannot consent.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -ListOnly
    Shows the checks and scopes. Does not sign in.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -CheckSet Extra
    Runs only the 84 extra checks.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -CheckSet Extra -Platform Windows -MaxDeviceSample 500
    Runs the extra Windows checks and the extra 'All' checks. The device checks read up to 500 active Windows devices.

.EXAMPLE
    .\Invoke-IntuneOptimizationChecks.ps1 -Ref MS-014,MS-017 -MaxDeviceSample 0
    Runs two device checks on every active Windows device.
#>
[CmdletBinding(DefaultParameterSetName = 'Delegated')]
param(
    [Parameter(ParameterSetName = 'Delegated')]
    [Parameter(ParameterSetName = 'AppOnly', Mandatory = $true)]
    [string]$TenantId,

    [Parameter(ParameterSetName = 'Delegated')]
    [switch]$UseDeviceCode,

    [Parameter(ParameterSetName = 'Delegated')]
    [switch]$UseConsentedScopes,

    [Parameter(ParameterSetName = 'AppOnly', Mandatory = $true)]
    [string]$ClientId,

    [Parameter(ParameterSetName = 'AppOnly', Mandatory = $true)]
    [string]$CertificateThumbprint,

    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ('IntuneOptimizationChecks_{0}.csv' -f (Get-Date -Format 'yyyyMMdd-HHmm'))),

    [string[]]$Ref,

    [ValidateSet('All', 'Base', 'Windows', 'iOS/iPadOS', 'iOS', 'Android')]
    [string[]]$Platform,

    [ValidateSet('Library', 'Extra')]
    [string[]]$CheckSet = @('Library', 'Extra'),

    [ValidateRange(1, 3650)]
    [int]$StaleDeviceDays = 90,

    [ValidateRange(0, 100000)]
    [int]$MaxDeviceSample = 200,

    [switch]$ListOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region Constants
$script:RequiredScopes = @(
    'DeviceManagementConfiguration.Read.All'
    'DeviceManagementScripts.Read.All'
    'DeviceManagementServiceConfig.Read.All'
    'DeviceManagementApps.Read.All'
    'DeviceManagementManagedDevices.Read.All'
    'DeviceManagementRBAC.Read.All'
    'Policy.Read.All'
    'Policy.Read.DeviceConfiguration'
    'User.Read.All'
    'Device.Read.All'
    'Group.Read.All'
    'Organization.Read.All'
    'LicenseAssignment.Read.All'
    'RoleManagement.Read.Directory'
    'Reports.Read.All'
    'ServiceHealth.Read.All'
    'ServiceMessage.Read.All'
    'BitlockerKey.ReadBasic.All'
    'CustomSecAttributeDefinition.Read.All'
)

# Thresholds for the extra checks. Change a value here to change the rule. Each line names the checks that use it.
$script:Thresholds = [ordered]@{
    ActiveDeviceDays               = 30                 # A device that synced within this many days is active (MS-010, MS-014, MS-017, MS-019, MS-047, COM-004).
    ComplianceGraceHours           = 24                 # MS-025: maximum grace period in hours before the compliance block action.
    ComplianceValidityDays         = 30                 # MS-024: maximum compliance status validity period in days.
    EspMaxBlockingApps             = 10                 # MS-055: maximum number of apps that one ESP profile blocks on.
    EspDownloadMinutesPerApp       = 5                  # COM-006: download time in minutes that the check adds for each blocking Win32 app.
    LargeAppSizeMB                 = 1024               # COM-007: a non-blocking Win32 app of this size in MB or more is a large app.
    FeatureUpdateSupportMarginDays = 180                # MS-059: minimum days from the run date to the end-of-support date.
    ExpiryWarningDays              = 30                 # MS-037, MS-038, MS-039: minimum days before a certificate or token expires.
    TokenSyncMaxAgeDays            = 7                  # MS-038, MS-061: maximum days since the last successful token or inventory sync.
    DriverReviewMaxAgeDays         = 30                 # COM-016: maximum days that a released driver can stay in needsReview.
    MaxIntuneAdministrators        = 2                  # MS-002: maximum active Intune Administrator principals.
    UpdateDeadlineDays             = 2                  # MS-011: maximum quality and feature update deadline in days.
    UpdateGracePeriodDays          = 2                  # MS-011: maximum deadline grace period in days.
    ReportOnlyMaxAgeDays           = 30                 # MS-008: maximum days that a device-based CA policy can stay in report-only mode.
    MaxWin32AppsAllDevices         = 256                # COM-013: maximum Win32 apps with a required assignment to All devices.
    KioskMinimumBuild              = '10.0.26100.7840'  # COM-004: minimum Windows build for kiosk devices.
    TamperProtectionPercent        = 100                # MS-014: minimum percentage of sampled devices with tamper protection on.
    DefenderHealthyPercent         = 98                 # MS-017: minimum percentage of devices with real-time protection and current signatures.
    AppPinMinimumLength            = 6                  # MS-029: minimum app PIN length.
    AppPinMaximumRetries           = 5                  # MS-029: maximum app PIN retries.
    AppOfflineAccessCheckMinutes   = 10080              # MS-031: maximum offline time in minutes before the access check (7 days).
    AppOfflineWipeDays             = 30                 # MS-031: maximum offline time in days before the app data wipe.
    IosVersionsBehind              = 1                  # MS-033: the iOS minimum must be the newest major version minus this value or later.
    WhfbPinMinimumLength           = 6                  # MS-040: minimum Windows Hello for Business PIN length.
}

# Ordered list: the first pattern that matches the request path gives the permission for a 403 message.
$script:PermissionMap = @(
    @{ Pattern = '^/v1\.0/subscribedSkus'; Scope = 'LicenseAssignment.Read.All' }
    @{ Pattern = '/identity/conditionalAccess'; Scope = 'Policy.Read.All' }
    @{ Pattern = '/policies/deviceRegistrationPolicy'; Scope = 'Policy.Read.DeviceConfiguration' }
    @{ Pattern = '/policies/'; Scope = 'Policy.Read.All' }
    @{ Pattern = '/roleManagement/'; Scope = 'RoleManagement.Read.Directory' }
    @{ Pattern = '/admin/serviceAnnouncement/messages'; Scope = 'ServiceMessage.Read.All' }
    @{ Pattern = '/admin/serviceAnnouncement/'; Scope = 'ServiceHealth.Read.All' }
    @{ Pattern = '/reports/'; Scope = 'Reports.Read.All' }
    @{ Pattern = '/informationProtection/bitlocker'; Scope = 'BitlockerKey.ReadBasic.All (and a supported Entra role)' }
    @{ Pattern = '/directory/customSecurityAttributeDefinitions'; Scope = 'CustomSecAttributeDefinition.Read.All (and the Attribute Definition Reader role)' }
    @{ Pattern = '^/v1\.0/users'; Scope = 'User.Read.All' }
    @{ Pattern = '^/v1\.0/devices'; Scope = 'Device.Read.All' }
    @{ Pattern = '^/v1\.0/groups'; Scope = 'Group.Read.All' }
    @{ Pattern = '^/v1\.0/organization'; Scope = 'Organization.Read.All' }
    @{ Pattern = '/deviceManagement/(managedDevices|troubleshootingEvents|managedDeviceCleanupRules)'; Scope = 'DeviceManagementManagedDevices.Read.All' }
    @{ Pattern = '/deviceManagement/(deviceEnrollmentConfigurations|windowsAutopilot|depOnboardingSettings|applePushNotificationCertificate|androidManagedStoreAccountEnterpriseSettings|remoteAssistanceSettings)'; Scope = 'DeviceManagementServiceConfig.Read.All' }
    @{ Pattern = '/deviceManagement/(roleAssignments|operationApprovalPolicies)'; Scope = 'DeviceManagementRBAC.Read.All' }
    @{ Pattern = '/deviceAppManagement/'; Scope = 'DeviceManagementApps.Read.All' }
    @{ Pattern = '/deviceManagement/(deviceManagementScripts|deviceHealthScripts|deviceShellScripts|deviceCustomAttributeShellScripts|deviceComplianceScripts)'; Scope = 'DeviceManagementScripts.Read.All' }
    @{ Pattern = '/deviceManagement'; Scope = 'DeviceManagementConfiguration.Read.All' }
)

$script:MdeConnectorId = 'fc780465-2017-40d4-a0c5-307022471b92'
$script:IntunePlanId = 'c1ec4a95-1f05-45b3-a911-aa3fa01094f5'
$script:EntraP1PlanId = '41781fb2-bc02-4b7c-bd55-b576c07bb09d'
$script:EntraP2PlanId = 'eec0eb4f-6444-4f95-aba0-50c24d67f998'
$script:MaxRetries = 5
$script:GraphCache = @{}
$script:DefaultDiscoveryUrl = 'https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc'
$script:ManagedDevicesPath = '/beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures'
$script:UsersPath = '/v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999'
$script:DevicesPath = '/v1.0/devices?$select=accountEnabled,approximateLastSignInDateTime,trustType,operatingSystem&$top=999'
#endregion

#region Error handling
class GraphReadException : System.Exception {
    [int]$Status
    [string]$SafePath
    GraphReadException([string]$Message, [int]$Status, [string]$SafePath) : base($Message) {
        $this.Status = $Status
        $this.SafePath = $SafePath
    }
}

function Get-SafePath {
    param([string]$Path)
    $p = $Path -replace '^https://graph\.microsoft\.com', ''
    $p = ($p -split '\?')[0]
    $p -replace '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '{id}'
}

function Get-RequiredScopeForPath {
    param([string]$Path)
    $p = Get-SafePath -Path $Path
    foreach ($entry in $script:PermissionMap) {
        if ($p -match $entry.Pattern) { return $entry.Scope }
    }
    'a Microsoft Graph read permission'
}

function Get-GraphErrorInfo {
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    $status = $null
    $retryAfter = $null
    $code = $null
    $response = $null
    if ($ex.PSObject.Properties['Response']) { $response = $ex.Response }
    if ($response) {
        try { $status = [int]$response.StatusCode } catch { $status = $null }
        try {
            $ra = $response.Headers.RetryAfter
            if ($ra -and $ra.Delta) { $retryAfter = [int][math]::Ceiling($ra.Delta.TotalSeconds) }
            elseif ($ra -and $ra.Date) { $retryAfter = [int][math]::Max(1, ($ra.Date - [DateTimeOffset]::UtcNow).TotalSeconds) }
        } catch { $retryAfter = $null }
    }
    $text = '{0} {1}' -f $ErrorRecord.ErrorDetails.Message, $ex.Message
    if (-not $status) {
        if ($text -match 'status code[^0-9]{0,20}(\d{3})') { $status = [int]$Matches[1] }
        elseif ($text -match 'TooManyRequests') { $status = 429 }
        elseif ($text -match 'ServiceUnavailable') { $status = 503 }
        elseif ($text -match 'Forbidden') { $status = 403 }
        elseif ($text -match 'Unauthorized') { $status = 401 }
        elseif ($text -match 'NotFound') { $status = 404 }
        elseif ($text -match 'BadRequest') { $status = 400 }
    }
    if ($text -match '"code"\s*:\s*"([^"]{1,80})"') { $code = $Matches[1] }
    [pscustomobject]@{ Status = $status; RetryAfter = $retryAfter; Code = $code }
}

function New-GraphReadException {
    param($Info, [string]$Path, [string]$RawMessage)
    $safe = Get-SafePath -Path $Path
    $status = if ($Info.Status) { [int]$Info.Status } else { 0 }
    $codeText = if ($Info.Code) { " ($($Info.Code))" } else { '' }
    $message = switch ($status) {
        403 { "Access denied (HTTP 403) on $safe$codeText. Missing permission or role: $(Get-RequiredScopeForPath -Path $Path)." }
        401 { "Not authorised (HTTP 401) on $safe$codeText. Sign in again." }
        404 { "Not found (HTTP 404) on $safe$codeText. The feature is not set up or the endpoint is not available." }
        400 { "Bad request (HTTP 400) on $safe$codeText. The tenant or API version does not support this query." }
        429 { "Throttled (HTTP 429) on $safe after $($script:MaxRetries) retries." }
        503 { "Service unavailable (HTTP 503) on $safe after $($script:MaxRetries) retries." }
        0 {
            $short = ($RawMessage -replace '\s+', ' ')
            if ($short.Length -gt 120) { $short = $short.Substring(0, 120) }
            "Request failed on ${safe}: $short"
        }
        default { "HTTP $status on $safe$codeText." }
    }
    [GraphReadException]::new($message, $status, $safe)
}

function Get-GraphReadError {
    # Returns the GraphReadException in an exception chain, or $null.
    param($Exception)
    $e = $Exception
    while ($e) {
        if ($e -is [GraphReadException]) { return $e }
        $e = $e.InnerException
    }
    $null
}

function Protect-Evidence {
    param([string]$Text)
    if (-not $Text) { return '' }
    $t = $Text -replace '[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}', '[redacted]'
    $t = $t -replace '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '{id}'
    $t = $t -replace '\b[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}\b', '[redacted]'
    $t = $t -replace '(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])', '[redacted]'
    $t = $t -replace '(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*', '$1[redacted]'
    $t = $t -replace 'eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+', '[redacted]'
    if ($t.Length -gt 1500) { $t = $t.Substring(0, 1500) + ' ...' }
    $t
}
#endregion

#region Read-only Graph access (HTTP GET only)
function Invoke-ReadOnlyGraph {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [hashtable]$Headers
    )
    $uri = if ($Path -match '^https://') { $Path } else { "https://graph.microsoft.com$Path" }
    for ($attempt = 0; ; $attempt++) {
        try {
            if ($Headers -and $Headers.Count -gt 0) {
                return Invoke-MgGraphRequest -Method GET -Uri $uri -Headers $Headers -OutputType PSObject -ErrorAction Stop
            }
            return Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject -ErrorAction Stop
        } catch {
            $info = Get-GraphErrorInfo -ErrorRecord $_
            if (($info.Status -eq 429 -or $info.Status -eq 503) -and $attempt -lt $script:MaxRetries) {
                $wait = if ($info.RetryAfter -and $info.RetryAfter -gt 0) { [math]::Min($info.RetryAfter, 300) } else { [math]::Min(120, [math]::Pow(2, $attempt + 1)) }
                Write-Verbose ("HTTP {0} on {1}. Retry {2} of {3} in {4} s." -f $info.Status, (Get-SafePath -Path $Path), ($attempt + 1), $script:MaxRetries, $wait)
                Start-Sleep -Seconds $wait
                continue
            }
            throw (New-GraphReadException -Info $info -Path $Path -RawMessage $_.Exception.Message)
        }
    }
}

function Get-GraphCollection {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [hashtable]$Headers,
        [switch]$AllowNotFound
    )
    if (-not $script:GraphCache.ContainsKey($Path)) {
        try {
            $items = [System.Collections.Generic.List[object]]::new()
            $next = $Path
            while ($next) {
                $response = Invoke-ReadOnlyGraph -Path $next -Headers $Headers
                if ($null -ne $response -and $response.PSObject.Properties['value']) {
                    foreach ($item in @($response.value)) { if ($null -ne $item) { $items.Add($item) } }
                    $next = $response.'@odata.nextLink'
                } else {
                    if ($null -ne $response) { $items.Add($response) }
                    $next = $null
                }
            }
            $script:GraphCache[$Path] = $items.ToArray()
        } catch {
            $script:GraphCache[$Path] = $_.Exception
        }
    }
    $cached = $script:GraphCache[$Path]
    if ($cached -is [System.Exception]) {
        if ($AllowNotFound -and $cached -is [GraphReadException] -and $cached.Status -eq 404) { return }
        throw $cached
    }
    $cached
}

function Get-GraphObject {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [hashtable]$Headers,
        [switch]$AllowNotFound
    )
    @(Get-GraphCollection -Path $Path -Headers $Headers -AllowNotFound:$AllowNotFound) | Select-Object -First 1
}

function Get-CollectionWithAssignments {
    # Reads a collection with $expand=assignments. Falls back to one /assignments request per item on HTTP 400.
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$Query
    )
    $key = "WITHASSIGNMENTS::$Path::$Query"
    if (-not $script:GraphCache.ContainsKey($key)) {
        $sep = if ($Query) { "$Query&" } else { '' }
        try {
            $result = @(Get-GraphCollection -Path ('{0}?{1}$expand=assignments' -f $Path, $sep))
        } catch {
            if ($_.Exception -is [GraphReadException] -and $_.Exception.Status -eq 400) {
                $listPath = if ($Query) { '{0}?{1}' -f $Path, $Query } else { $Path }
                $result = @(Get-GraphCollection -Path $listPath)
                foreach ($item in $result) {
                    $assignments = @(Get-GraphCollection -Path ('{0}/{1}/assignments' -f $Path, $item.id))
                    $item | Add-Member -NotePropertyName assignments -NotePropertyValue $assignments -Force
                }
            } else {
                throw
            }
        }
        $script:GraphCache[$key] = $result
    }
    $script:GraphCache[$key]
}
#endregion

#region Data helpers
function Get-ShortType { param($Object) ("$($Object.'@odata.type')" -replace '^#?microsoft\.graph\.', '') }

function Test-IsAssigned {
    param($Object)
    if ($Object.PSObject.Properties['assignments'] -and $null -ne $Object.assignments) { return (@($Object.assignments).Count -gt 0) }
    if ($Object.PSObject.Properties['isAssigned']) { return [bool]$Object.isAssigned }
    $false
}

function ConvertTo-UtcDate {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    try {
        $d = if ($Value -is [datetime]) { $Value.ToUniversalTime() } else { ([DateTimeOffset]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime }
        if ($d.Year -lt 2000) { return $null }
        $d
    } catch { $null }
}

function Format-NameList {
    param([object[]]$Names, [int]$Max = 5, [string]$Noun = 'items')
    $list = @($Names | Where-Object { $_ } | ForEach-Object { $n = "$_"; if ($n.Length -gt 60) { $n.Substring(0, 57) + '...' } else { $n } } | Sort-Object -Unique)
    if ($list.Count -eq 0) { return "0 $Noun" }
    $shown = ($list | Select-Object -First $Max) -join '; '
    $more = if ($list.Count -gt $Max) { " (+$($list.Count - $Max) more)" } else { '' }
    "$($list.Count) ${Noun}: $shown$more"
}

function New-CheckResult {
    # 'Not applicable' is only for a check whose object does not exist. A missing control is 'Not met'.
    param([ValidateSet('Met', 'Not met', 'Not applicable')][string]$Status, [string]$Evidence)
    [pscustomobject]@{ Status = $Status; Evidence = $Evidence }
}

function Get-CompliancePolicies { Get-CollectionWithAssignments -Path '/beta/deviceManagement/deviceCompliancePolicies' }
function Get-DeviceConfigurations { Get-CollectionWithAssignments -Path '/beta/deviceManagement/deviceConfigurations' }
function Get-ConfigurationPolicies { Get-CollectionWithAssignments -Path '/beta/deviceManagement/configurationPolicies' }
function Get-EnrollmentConfigurations { Get-CollectionWithAssignments -Path '/beta/deviceManagement/deviceEnrollmentConfigurations' }
function Get-AutopilotProfiles { Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsAutopilotDeploymentProfiles' }
function Get-AppProtectionPolicies {
    param([ValidateSet('ios', 'android')][string]$Os)
    Get-CollectionWithAssignments -Path "/beta/deviceAppManagement/$($Os)ManagedAppProtections"
}
function Get-AssignedApps { Get-CollectionWithAssignments -Path '/beta/deviceAppManagement/mobileApps' -Query '$filter=isAssigned eq true' }
function Get-MtdConnectors { @(Get-GraphCollection -Path '/beta/deviceManagement/mobileThreatDefenseConnectors') }
function Get-ManagedDevices { @(Get-GraphCollection -Path $script:ManagedDevicesPath) }
function Get-TenantUsers { @(Get-GraphCollection -Path $script:UsersPath) }
function Get-EnabledMembers { @(Get-TenantUsers | Where-Object { $_.accountEnabled -eq $true -and ($_.userType -eq 'Member' -or -not $_.userType) }) }
function Get-DirectoryDevices { @(Get-GraphCollection -Path $script:DevicesPath) }
function Get-Skus { @(Get-GraphCollection -Path '/v1.0/subscribedSkus') }
function Get-CaPolicies { @(Get-GraphCollection -Path '/v1.0/identity/conditionalAccess/policies') }
function Get-DmSettings { (Get-GraphObject -Path '/beta/deviceManagement').settings }
function Get-Intents { @(Get-GraphCollection -Path '/beta/deviceManagement/intents') }
function Get-Templates { @(Get-GraphCollection -Path '/beta/deviceManagement/templates') }
function Get-Organization { Get-GraphObject -Path '/v1.0/organization?$select=onPremisesSyncEnabled,onPremisesLastSyncDateTime' }

function Get-MdeConnector { Get-MtdConnectors | Where-Object { $_.id -eq $script:MdeConnectorId } | Select-Object -First 1 }
function Test-MdeWindowsOn {
    $c = Get-MdeConnector
    [bool]($c -and $c.partnerState -eq 'enabled' -and $c.windowsEnabled)
}

function Test-UserHasPlan {
    param($User, [string[]]$PlanIds)
    [bool](@($User.assignedPlans | Where-Object { $_.capabilityStatus -eq 'Enabled' -and $PlanIds -contains $_.servicePlanId }).Count)
}

function Get-PolicySettingsText {
    # Returns the settings of one settings catalog policy as compact JSON text, for pattern matching.
    param([Parameter(Mandatory = $true)][string]$PolicyId)
    $settings = @(Get-GraphCollection -Path "/beta/deviceManagement/configurationPolicies/$PolicyId/settings")
    if ($settings.Count -eq 0) { return '' }
    ($settings | ConvertTo-Json -Depth 40 -Compress)
}

function Get-WindowsSettingsCatalogPolicies {
    param([string[]]$TemplateFamily = @('none', 'endpointSecurityDiskEncryption'))
    @(Get-ConfigurationPolicies | Where-Object { "$($_.platforms)" -match 'windows' -and $TemplateFamily -contains "$($_.templateReference.templateFamily)" -and (Test-IsAssigned $_) })
}

function Get-TemplateMap {
    $map = @{}
    foreach ($t in Get-Templates) { $map["$($t.id)"] = $t }
    $map
}

function Get-AssignmentTargetKeys {
    # Returns target keys of required assignments. Group IDs stay in memory only and never reach Evidence.
    param($App)
    @($App.assignments | Where-Object { $_.intent -eq 'required' } | ForEach-Object {
            $t = Get-ShortType $_.target
            switch ($t) {
                'allDevicesAssignmentTarget' { 'AllDevices' }
                'allLicensedUsersAssignmentTarget' { 'AllUsers' }
                'groupAssignmentTarget' { "group:$($_.target.groupId)" }
                default { $null }
            }
        } | Where-Object { $_ })
}

function Test-IsCoManaged { param($Device) ("$($Device.managementAgent)" -match '^configurationManagerClient') }

function Get-AppConfigStatus {
    param([string]$TypePattern, [string]$Label)
    $configs = @(Get-GraphCollection -Path '/beta/deviceAppManagement/mobileAppConfigurations' | Where-Object { (Get-ShortType $_) -match $TypePattern })
    if ($configs.Count -eq 0) { return New-CheckResult 'Met' "No $Label app configuration policies for managed devices." }
    $bad = @(); $total = 0; $read = 0
    foreach ($c in ($configs | Select-Object -First 100)) {
        $s = Get-GraphObject -Path "/beta/deviceAppManagement/mobileAppConfigurations/$($c.id)/deviceStatusSummary" -AllowNotFound
        if (-not $s) { continue }
        $read++
        $n = [int]$s.errorCount + [int]$s.failedCount + [int]$s.conflictCount
        $total += $n
        if ($n -gt 0) { $bad += $c.displayName }
    }
    $ev = "$($configs.Count) $Label app configuration policies; $read summaries read; $total device results in error, failed or conflict state."
    if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'policies with errors')) }
    New-CheckResult 'Met' $ev
}

function Get-MajorVersionSummary {
    param([object[]]$Devices, [int]$Top = 8)
    $groups = $Devices | Group-Object -Property {
        $v = "$($_.osVersion)"
        $parts = $v -split '\.'
        if ("$($_.operatingSystem)" -match 'Windows' -and $parts.Count -ge 3) { "$($_.operatingSystem) build $($parts[2])" }
        elseif ($parts.Count -ge 1 -and $parts[0]) { "$($_.operatingSystem) $($parts[0])" }
        else { "$($_.operatingSystem) unknown" }
    } | Sort-Object -Property Count -Descending | Select-Object -First $Top
    ($groups | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
}

function Test-CoManagementDuringAutopilot {
    param([ValidateSet('hybrid', 'selfDeploying', 'preProvisioning')][string]$Mode)
    $profiles = @(Get-AutopilotProfiles)
    $selected = switch ($Mode) {
        'hybrid' { @($profiles | Where-Object { (Get-ShortType $_) -eq 'activeDirectoryWindowsAutopilotDeploymentProfile' }) }
        'selfDeploying' { @($profiles | Where-Object { $_.outOfBoxExperienceSetting.deviceUsageType -eq 'shared' -or $_.outOfBoxExperienceSettings.deviceUsageType -eq 'shared' }) }
        'preProvisioning' { @($profiles | Where-Object { $_.preprovisioningAllowed -eq $true -or $_.enableWhiteGlove -eq $true }) }
    }
    if ($selected.Count -eq 0) { return New-CheckResult 'Met' "No $Mode Autopilot profiles found." }
    $coMgmt = @(Get-EnrollmentConfigurations | Where-Object { (Get-ShortType $_) -eq 'deviceComanagementAuthorityConfiguration' -and $_.installConfigurationManagerAgent -eq $true -and (Test-IsAssigned $_) })
    $ccm = @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -eq 'win32LobApp' -and ("$($_.displayName) $($_.fileName) $($_.setupFilePath)" -match '(?i)ccmsetup|configuration manager client') })
    $ev = "$((Format-NameList ($selected.displayName) -Noun "$Mode profiles")). $($coMgmt.Count) assigned co-management authority configurations install the agent. $($ccm.Count) assigned Win32 apps look like ccmsetup."
    if ($coMgmt.Count -or $ccm.Count) { return New-CheckResult 'Not met' "$ev A person confirms that the targets overlap." }
    New-CheckResult 'Met' $ev
}

function Test-CoManagementWorkload {
    param([string]$Flag, [int]$IntuneObjectCount, [string]$IntuneLabel)
    $co = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'Windows' -and (Test-IsCoManaged $_) })
    if ($co.Count -eq 0) { return New-CheckResult 'Met' 'No co-managed Windows devices found.' }
    $withData = @($co | Where-Object { $null -ne $_.configurationManagerClientEnabledFeatures })
    if ($withData.Count -eq 0) { throw 'The configurationManagerClientEnabledFeatures property was not returned for co-managed devices.' }
    $notIntune = @($withData | Where-Object { $_.configurationManagerClientEnabledFeatures.$Flag -ne $true })
    $ev = "$($co.Count) co-managed devices; $($notIntune.Count) have the $Flag workload outside Intune. Intune has $IntuneObjectCount assigned $IntuneLabel."
    if ($IntuneObjectCount -gt 0 -and $notIntune.Count -gt 0) { return New-CheckResult 'Not met' $ev }
    New-CheckResult 'Met' $ev
}

function Get-AndroidEnterpriseDeviceCount {
    @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'Android' -and ("$($_.deviceType)" -match '^androidEnterprise|^androidForWork' -or "$($_.deviceEnrollmentType)" -match '^androidEnterprise') }).Count
}

function Test-AndroidAppTypeOnEnterprise {
    param([string[]]$Types, [string]$Label)
    $apps = @(Get-AssignedApps | Where-Object { $Types -contains (Get-ShortType $_) })
    $ae = Get-AndroidEnterpriseDeviceCount
    $ev = "$ae Android Enterprise devices. " + (Format-NameList ($apps.displayName) -Noun "assigned $Label apps")
    if ($apps.Count -gt 0 -and $ae -gt 0) { return New-CheckResult 'Not met' $ev }
    New-CheckResult 'Met' $ev
}

function Get-CaAppScopeMatch {
    param($Policy, [string[]]$Apps)
    $inc = @($Policy.conditions.applications.includeApplications)
    [bool](@($inc | Where-Object { $Apps -contains $_ }).Count)
}

function Get-BaselineSummary {
    $templates = Get-TemplateMap
    $sc = @(Get-ConfigurationPolicies | Where-Object { "$($_.templateReference.templateFamily)" -eq 'baseline' -and (Test-IsAssigned $_) })
    $intents = @(Get-Intents | Where-Object { $_.isAssigned -eq $true -and $templates.ContainsKey("$($_.templateId)") -and "$($templates["$($_.templateId)"].templateType)" -match 'Baseline$' })
    $edge = @($sc | Where-Object { "$($_.templateReference.templateDisplayName) $($_.name)" -match 'Edge' }) + @($intents | Where-Object { "$($templates["$($_.templateId)"].templateType)" -eq 'microsoftEdgeSecurityBaseline' })
    $w365 = @($sc | Where-Object { "$($_.templateReference.templateDisplayName)" -match 'Windows 365|Cloud PC' }) + @($intents | Where-Object { "$($templates["$($_.templateId)"].templateType)" -eq 'cloudPC' })
    $windows = @($sc | Where-Object { "$($_.templateReference.templateDisplayName)" -match 'Windows' -and "$($_.templateReference.templateDisplayName)" -notmatch 'Edge|365' }) + @($intents | Where-Object { "$($templates["$($_.templateId)"].templateType)" -eq 'securityBaseline' })
    [pscustomobject]@{
        All     = @($sc.name) + @($intents.displayName)
        Windows = @($windows | ForEach-Object { if ($_.name) { $_.name } else { $_.displayName } })
        Edge    = @($edge | ForEach-Object { if ($_.name) { $_.name } else { $_.displayName } })
        W365    = @($w365 | ForEach-Object { if ($_.name) { $_.name } else { $_.displayName } })
    }
}

function Get-EndpointSecurityByFamily {
    param([string]$Family, [string]$IntentSubtype)
    $templates = Get-TemplateMap
    $sc = @(Get-ConfigurationPolicies | Where-Object { "$($_.templateReference.templateFamily)" -eq $Family -and (Test-IsAssigned $_) } | ForEach-Object { $_.name })
    $it = @(Get-Intents | Where-Object { $_.isAssigned -eq $true -and $templates.ContainsKey("$($_.templateId)") -and "$($templates["$($_.templateId)"].templateSubtype)" -eq $IntentSubtype } | ForEach-Object { $_.displayName })
    @($sc) + @($it)
}

function Get-AutopatchRings {
    @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsUpdateForBusinessConfiguration' -and $_.displayName -match '(?i)^(Windows Autopatch|Modern Workplace)' })
}
#endregion

#region Check definitions
# Each row: Ref, Platform, Category, Title, Automation, Requests, Hint, ScriptBlock.
# Add a check: add one row. The ScriptBlock returns New-CheckResult 'Met'|'Not met' '<evidence>'.
# Rows with Automation 'Manual' (or no ScriptBlock) become Manual rows with the Hint text.
$script:CheckDefinitions = @(
    [pscustomobject]@{
        Ref         = 'BASE-001'
        Platform    = 'Base'
        Category    = 'Tenant Status'
        Title       = 'Connectors not in Healthy State'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/certificateConnectorDetails', 'GET /beta/deviceManagement/ndesConnectors', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors', 'GET /beta/deviceManagement/applePushNotificationCertificate', 'GET /beta/deviceAppManagement/vppTokens', 'GET /beta/deviceManagement/depOnboardingSettings', 'GET /beta/deviceManagement/androidManagedStoreAccountEnterpriseSettings')
        Hint        = ''
        ScriptBlock = {
            $now = [datetime]::UtcNow
            $issues = [System.Collections.Generic.List[string]]::new()
            $okText = [System.Collections.Generic.List[string]]::new()
            $unread = [System.Collections.Generic.List[string]]::new()
            function Read-Part { param([string]$Label, [scriptblock]$Block)
                try { & $Block; $script:partRead++ } catch { $unread.Add("$Label ($($_.Exception.Message -replace '\s+', ' '))") }
            }
            $script:partRead = 0
            Read-Part 'certificate connectors' {
                $cert = @(Get-GraphCollection -Path '/beta/deviceManagement/certificateConnectorDetails' -AllowNotFound)
                if ($cert.Count) {
                    $stale = @($cert | Where-Object { $d = ConvertTo-UtcDate $_.lastCheckinDateTime; -not $d -or $d -lt $now.AddDays(-7) })
                    if ($stale.Count) { $issues.Add("$($stale.Count) of $($cert.Count) certificate connectors have no check-in for 7 days") } else { $okText.Add("$($cert.Count) certificate connectors checked in") }
                }
            }
            Read-Part 'NDES connectors' {
                $ndes = @(Get-GraphCollection -Path '/beta/deviceManagement/ndesConnectors' -AllowNotFound)
                $bad = @($ndes | Where-Object { $_.state -ne 'active' })
                if ($bad.Count) { $issues.Add("$($bad.Count) of $($ndes.Count) legacy NDES connectors are not active") } elseif ($ndes.Count) { $okText.Add("$($ndes.Count) legacy NDES connectors active") }
            }
            Read-Part 'MTD connectors' {
                $mtd = Get-MtdConnectors
                $badMtd = @($mtd | Where-Object { $_.partnerState -in @('unresponsive', 'error') })
                if ($badMtd.Count) { $issues.Add("$($badMtd.Count) MTD connectors are unresponsive or in error") } elseif ($mtd.Count) { $okText.Add("$($mtd.Count) MTD connectors without error") }
            }
            Read-Part 'APNs certificate' {
                $apns = Get-GraphObject -Path '/beta/deviceManagement/applePushNotificationCertificate' -AllowNotFound
                $apnsExp = if ($apns) { ConvertTo-UtcDate $apns.expirationDateTime } else { $null }
                if ($apnsExp) {
                    $days = [int]($apnsExp - $now).TotalDays
                    if ($days -lt 30) { $issues.Add("APNs certificate expires in $days days") } else { $okText.Add("APNs certificate valid for $days days") }
                }
            }
            Read-Part 'VPP tokens' {
                $vpp = @(Get-GraphCollection -Path '/beta/deviceAppManagement/vppTokens' -AllowNotFound)
                $badVpp = @($vpp | Where-Object { $e = ConvertTo-UtcDate $_.expirationDateTime; $_.state -ne 'valid' -or ($e -and $e -lt $now.AddDays(30)) })
                if ($badVpp.Count) { $issues.Add("$($badVpp.Count) of $($vpp.Count) VPP tokens are not valid or expire within 30 days") } elseif ($vpp.Count) { $okText.Add("$($vpp.Count) VPP tokens valid") }
            }
            Read-Part 'ADE tokens' {
                $dep = @(Get-GraphCollection -Path '/beta/deviceManagement/depOnboardingSettings' -AllowNotFound)
                $badDep = @($dep | Where-Object { $e = ConvertTo-UtcDate $_.tokenExpirationDateTime; $e -and $e -lt $now.AddDays(30) })
                if ($badDep.Count) { $issues.Add("$($badDep.Count) of $($dep.Count) ADE tokens expire within 30 days") } elseif ($dep.Count) { $okText.Add("$($dep.Count) ADE tokens valid") }
            }
            Read-Part 'managed Google Play' {
                $amapi = Get-GraphObject -Path '/beta/deviceManagement/androidManagedStoreAccountEnterpriseSettings' -AllowNotFound
                if ($amapi -and $amapi.bindStatus -and $amapi.bindStatus -notin @('boundAndValidated', 'notBound')) { $issues.Add("Managed Google Play binding state is $($amapi.bindStatus)") }
                elseif ($amapi -and $amapi.bindStatus -eq 'boundAndValidated') { $okText.Add('Managed Google Play bound') }
            }
            if ($script:partRead -eq 0) { throw ('No connector endpoint was readable: ' + ($unread -join '; ')) }
            $tail = if ($unread.Count) { ' Not readable: ' + ($unread -join '; ') } else { '' }
            if ($issues.Count) { return New-CheckResult 'Not met' (($issues -join '; ') + '. Healthy: ' + ($okText -join '; ') + '.' + $tail) }
            New-CheckResult 'Met' ('No connector problem found. ' + ($okText -join '; ') + '.' + $tail)
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-002'
        Platform    = 'Base'
        Category    = 'Tenant Status'
        Title       = 'Service Health and Message center reports messages that may require actions'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/admin/serviceAnnouncement/issues', 'GET /v1.0/admin/serviceAnnouncement/messages')
        Hint        = ''
        ScriptBlock = {
            $issues = @(Get-GraphCollection -Path '/v1.0/admin/serviceAnnouncement/issues' | Where-Object { $_.service -eq 'Microsoft Intune' -and $_.isResolved -ne $true })
            $messages = @(Get-GraphCollection -Path '/v1.0/admin/serviceAnnouncement/messages' | Where-Object { @($_.services) -contains 'Microsoft Intune' })
            $now = [datetime]::UtcNow
            $action = @($messages | Where-Object { $d = ConvertTo-UtcDate $_.actionRequiredByDateTime; $d -and $d -gt $now })
            $byClass = ($issues | Group-Object classification | ForEach-Object { "$($_.Count) $($_.Name)" }) -join ', '
            $ids = Format-NameList ($issues.id) -Max 5 -Noun 'open issue IDs'
            $ev = "Open Intune issues: $($issues.Count) ($byClass). $ids. Intune messages: $($messages.Count); $($action.Count) with a future action-required date."
            if ($issues.Count -or $action.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-003'
        Platform    = 'Base'
        Category    = 'Tenant Status'
        Title       = 'Microsoft Teams'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/subscribedSkus')
        Hint        = ''
        ScriptBlock = {
            $skus = @(Get-Skus | Where-Object { $_.capabilityStatus -eq 'Enabled' })
            $teams = @($skus | Where-Object { @($_.servicePlans | Where-Object { "$($_.servicePlanName)" -like 'TEAMS*' }).Count })
            $text = ($teams | ForEach-Object { "$($_.skuPartNumber) (enabled $($_.prepaidUnits.enabled), consumed $($_.consumedUnits))" }) -join '; '
            if ($teams.Count) { return New-CheckResult 'Met' "$($teams.Count) enabled SKUs include a Teams plan: $text" }
            New-CheckResult 'Not met' "No enabled SKU includes a Teams service plan. $($skus.Count) enabled SKUs read."
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-004'
        Platform    = 'Base'
        Category    = 'Tenant Status'
        Title       = 'M365 Apps licenses available'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/subscribedSkus')
        Hint        = ''
        ScriptBlock = {
            $skus = @(Get-Skus | Where-Object { $_.capabilityStatus -eq 'Enabled' })
            $apps = @($skus | Where-Object { @($_.servicePlans | Where-Object { "$($_.servicePlanName)" -eq 'OFFICESUBSCRIPTION' }).Count })
            $text = ($apps | ForEach-Object { "$($_.skuPartNumber) (enabled $($_.prepaidUnits.enabled), consumed $($_.consumedUnits), free $([int]$_.prepaidUnits.enabled - [int]$_.consumedUnits))" }) -join '; '
            if ($apps.Count) { return New-CheckResult 'Met' "$($apps.Count) SKUs include Microsoft 365 Apps: $text" }
            New-CheckResult 'Not met' 'No enabled SKU includes the OFFICESUBSCRIPTION service plan.'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-005'
        Platform    = 'Base'
        Category    = 'Tenant Status'
        Title       = 'Security Copilot in Intune'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/subscribedSkus', 'GET https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.SecurityCopilot/capacities?api-version=2023-12-01-preview')
        Hint        = ''
        ScriptBlock = {
            $skus = @(Get-Skus | Where-Object { $_.capabilityStatus -eq 'Enabled' })
            $copilot = @($skus | Where-Object { "$($_.skuPartNumber)" -match '(?i)security.?copilot' -or @($_.servicePlans | Where-Object { "$($_.servicePlanName)" -match '(?i)security.?copilot' }).Count })
            $e5 = @($skus | Where-Object { "$($_.skuPartNumber)" -match '^(SPE_E5|M365_E5|ENTERPRISEPREMIUM|IDENTITY_THREAT_PROTECTION)' })
            $ev = "Security Copilot SKUs or plans: $($copilot.Count). Microsoft 365 E5 or E5 Security SKUs: " + (Format-NameList ($e5.skuPartNumber) -Noun 'SKUs') + '. The Azure capacity part needs Azure Resource Manager and is not run.'
            if ($copilot.Count -or $e5.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-006'
        Platform    = 'Base'
        Category    = 'Tenant wide configuration'
        Title       = 'Confirm if Device Clean-up Rules are set correctly'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/managedDeviceCleanupRules', 'GET /beta/deviceManagement?$select=settings')
        Hint        = ''
        ScriptBlock = {
            $rules = @()
            try { $rules = @(Get-GraphCollection -Path '/beta/deviceManagement/managedDeviceCleanupRules' -AllowNotFound) } catch { $rules = @() }
            $days = (Get-DmSettings).deviceInactivityBeforeRetirementInDay
            if ($rules.Count) {
                $text = ($rules | ForEach-Object { "$($_.deviceCleanupRulePlatformType) $($_.deviceInactivityBeforeRetirementInDays) days" }) -join '; '
                return New-CheckResult 'Met' "$($rules.Count) device clean-up rules: $text."
            }
            if ($days -ge 30 -and $days -le 270) { return New-CheckResult 'Met' "Tenant clean-up rule removes devices after $days days without check-in." }
            New-CheckResult 'Not met' "No device clean-up rule is set (tenant value: $(if ($null -ne $days) { $days } else { 'not set' }))."
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-007'
        Platform    = 'Base'
        Category    = 'Tenant wide configuration'
        Title       = 'Azure subscription identified'
        Automation  = 'Manual'
        Requests    = @('GET https://management.azure.com/subscriptions?api-version=2022-12-01')
        Hint        = 'Not run by this Graph-only script. Needs Azure Resource Manager (Reader). Request: GET https://management.azure.com/subscriptions?api-version=2022-12-01. Rule: Met if the reader can see at least one enabled Azure subscription in the tenant. A person confirms which subscription to use.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'BASE-008'
        Platform    = 'Base'
        Category    = 'Tenant wide configuration'
        Title       = 'Azure Resource Group created for the Log Analytics data'
        Automation  = 'Manual'
        Requests    = @('GET https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.OperationalInsights/workspaces?api-version=2023-09-01', 'GET https://management.azure.com/providers/microsoft.intune/diagnosticSettings?api-version=2017-04-01-preview')
        Hint        = 'Not run by this Graph-only script. Needs Azure Resource Manager (Reader). Request: GET https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.OperationalInsights/workspaces?api-version=2023-09-01. Rule: Met if a Log Analytics workspace exists and an Intune diagnostic setting sends data to it. A person confirms the resource group.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'BASE-009'
        Platform    = 'Base'
        Category    = 'Tenant wide configuration'
        Title       = 'Users licensed for EMS (E3 or E5) or Intune'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/subscribedSkus', 'GET /v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999')
        Hint        = ''
        ScriptBlock = {
            $members = Get-EnabledMembers
            $withIntune = @($members | Where-Object { Test-UserHasPlan -User $_ -PlanIds @($script:IntunePlanId) })
            $pct = if ($members.Count) { [math]::Round(100 * $withIntune.Count / $members.Count, 1) } else { 0 }
            $ev = "$($withIntune.Count) of $($members.Count) enabled member users ($pct %) have the Intune plan INTUNE_A."
            if ($withIntune.Count -gt 0) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-010'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'Users is not set to allow to join devices to Entra ID'
        Automation  = 'Full'
        Requests    = @('GET /beta/policies/deviceRegistrationPolicy')
        Hint        = ''
        ScriptBlock = {
            $policy = Get-GraphObject -Path '/beta/policies/deviceRegistrationPolicy'
            $type = Get-ShortType $policy.azureADJoin.allowedToJoin
            switch ($type) {
                'allDeviceRegistrationMembership' { return New-CheckResult 'Met' 'All users can join devices to Microsoft Entra ID.' }
                'enumeratedDeviceRegistrationMembership' { return New-CheckResult 'Met' "Selected users and groups can join devices ($(@($policy.azureADJoin.allowedToJoin.users).Count) users, $(@($policy.azureADJoin.allowedToJoin.groups).Count) groups)." }
                'noDeviceRegistrationMembership' { return New-CheckResult 'Not met' 'No user can join devices to Microsoft Entra ID.' }
                default { throw "Unknown allowedToJoin type: $type" }
            }
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-011'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'UPN mismatch for Hybrid Entra ID join'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999')
        Hint        = ''
        ScriptBlock = {
            $synced = @(Get-EnabledMembers | Where-Object { $_.onPremisesSyncEnabled -eq $true })
            $mismatch = @($synced | Where-Object { $_.onPremisesUserPrincipalName -and $_.onPremisesUserPrincipalName -ne $_.userPrincipalName })
            $domains = ($mismatch | ForEach-Object { "$($_.onPremisesUserPrincipalName)".Split('@')[-1] } | Group-Object | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Count) with on-premises suffix .$(("$($_.Name)" -split '\.')[-1])" }) -join '; '
            $ev = "$($mismatch.Count) of $($synced.Count) enabled synchronised users have a different on-premises UPN. $domains"
            if ($mismatch.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-012'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'User account does not have usage location defined'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999')
        Hint        = ''
        ScriptBlock = {
            $members = @(Get-EnabledMembers | Where-Object { "$($_.userPrincipalName)" -notmatch '^(Sync_|ADToAADSyncServiceAccount)' })
            $noLocation = @($members | Where-Object { -not $_.usageLocation })
            $ev = "$($noLocation.Count) of $($members.Count) enabled member users have no usage location."
            if ($noLocation.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-013'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'User identified for setting up Intune Endpoint Management'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/roleManagement/directory/roleAssignments?$filter=roleDefinitionId eq ''3a2c62db-5318-420d-8d74-23affee5d9d5''', 'GET /beta/deviceManagement/roleAssignments')
        Hint        = ''
        ScriptBlock = {
            $entra = @(Get-GraphCollection -Path "/v1.0/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '3a2c62db-5318-420d-8d74-23affee5d9d5'")
            $intune = @(Get-GraphCollection -Path '/beta/deviceManagement/roleAssignments')
            $ev = "$($entra.Count) active Intune Administrator role assignments. $($intune.Count) Intune RBAC role assignments."
            if ($entra.Count -or $intune.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-014'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'Entra ID Connect setup to sync devices into Entra ID'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/organization?$select=onPremisesSyncEnabled,onPremisesLastSyncDateTime', 'GET /v1.0/devices?$select=accountEnabled,approximateLastSignInDateTime,trustType,operatingSystem&$top=999')
        Hint        = ''
        ScriptBlock = {
            $org = Get-Organization
            $hybrid = @(Get-DirectoryDevices | Where-Object { $_.trustType -eq 'ServerAd' })
            $ev = "Directory synchronisation enabled: $([bool]$org.onPremisesSyncEnabled). Last synchronisation: $($org.onPremisesLastSyncDateTime). Hybrid joined devices: $($hybrid.Count)."
            if ($org.onPremisesSyncEnabled -and $hybrid.Count -gt 0) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-015'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'AD accounts for endpoint users synchronized to cloud with Entra ID Connect'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/organization?$select=onPremisesSyncEnabled,onPremisesLastSyncDateTime', 'GET /v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999')
        Hint        = ''
        ScriptBlock = {
            $org = Get-Organization
            $members = Get-EnabledMembers
            $synced = @($members | Where-Object { $_.onPremisesSyncEnabled -eq $true })
            $ev = "Directory synchronisation enabled: $([bool]$org.onPremisesSyncEnabled). $($synced.Count) of $($members.Count) enabled member users are synchronised."
            if ($org.onPremisesSyncEnabled -and $synced.Count -gt 0) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-016'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'Microsoft Entra ID plan'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/subscribedSkus')
        Hint        = ''
        ScriptBlock = {
            $skus = @(Get-Skus | Where-Object { $_.capabilityStatus -eq 'Enabled' })
            $p1 = @($skus | Where-Object { @($_.servicePlans.servicePlanId) -contains $script:EntraP1PlanId })
            $p2 = @($skus | Where-Object { @($_.servicePlans.servicePlanId) -contains $script:EntraP2PlanId })
            $ev = (Format-NameList ($p1.skuPartNumber) -Noun 'SKUs with Entra ID P1') + '. ' + (Format-NameList ($p2.skuPartNumber) -Noun 'SKUs with Entra ID P2') + '.'
            if ($p1.Count -or $p2.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-017'
        Platform    = 'Base'
        Category    = 'Entra ID'
        Title       = 'Stale devices in Entra ID'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/devices?$select=accountEnabled,approximateLastSignInDateTime,trustType,operatingSystem&$top=999')
        Hint        = ''
        ScriptBlock = {
            $limit = [datetime]::UtcNow.AddDays(-$StaleDeviceDays)
            $enabled = @(Get-DirectoryDevices | Where-Object { $_.accountEnabled -eq $true })
            $stale = @($enabled | Where-Object { $d = ConvertTo-UtcDate $_.approximateLastSignInDateTime; -not $d -or $d -lt $limit })
            $byOs = ($stale | Group-Object operatingSystem | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
            $ev = "$($stale.Count) of $($enabled.Count) enabled devices have no sign-in for $StaleDeviceDays days. By OS: $byOs"
            if ($stale.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-018'
        Platform    = 'Base'
        Category    = 'Adoption and Usage'
        Title       = 'User without Intune Licenses'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999')
        Hint        = ''
        ScriptBlock = {
            $members = Get-EnabledMembers
            $without = @($members | Where-Object { -not (Test-UserHasPlan -User $_ -PlanIds @($script:IntunePlanId)) })
            $ev = "$($without.Count) of $($members.Count) enabled member users have no Intune plan."
            if ($without.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-019'
        Platform    = 'Base'
        Category    = 'Adoption and Usage'
        Title       = 'Intune Suite features available with EMS E3 / E5 but not all features are adopted and deployed'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/subscribedSkus', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/remoteAssistanceSettings')
        Hint        = ''
        ScriptBlock = {
            $skus = @(Get-Skus | Where-Object { $_.capabilityStatus -eq 'Enabled' })
            $addOnPlans = @($skus.servicePlans | Where-Object { "$($_.servicePlanName)" -match '(?i)intune' -and "$($_.servicePlanName)" -notmatch '^(INTUNE_A|INTUNE_O365|INTUNE_EDU|INTUNE_A_VL|INTUNE_SMBIZ)$' } | ForEach-Object { $_.servicePlanName } | Sort-Object -Unique)
            $epm = @(Get-ConfigurationPolicies | Where-Object { "$($_.templateReference.templateFamily)" -eq 'endpointSecurityEndpointPrivilegeManagement' })
            $remoteHelp = 'unknown'
            try { $rh = Get-GraphObject -Path '/beta/deviceManagement/remoteAssistanceSettings' -AllowNotFound; if ($rh) { $remoteHelp = "$($rh.remoteAssistanceState)" } } catch { $remoteHelp = 'not readable' }
            $ev = (Format-NameList $addOnPlans -Noun 'Intune add-on service plans') + ". EPM policies: $($epm.Count). Remote Help state: $remoteHelp."
            if ($addOnPlans.Count -and $epm.Count -eq 0 -and $remoteHelp -ne 'enabled') { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-020'
        Platform    = 'Base'
        Category    = 'Conditional Access'
        Title       = 'Users found without Entra ID P1/P2 license'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999')
        Hint        = ''
        ScriptBlock = {
            $members = Get-EnabledMembers
            $without = @($members | Where-Object { -not (Test-UserHasPlan -User $_ -PlanIds @($script:EntraP1PlanId, $script:EntraP2PlanId)) })
            $ev = "$($without.Count) of $($members.Count) enabled member users have no Entra ID P1 or P2 plan."
            if ($without.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-021'
        Platform    = 'Base'
        Category    = 'Conditional Access'
        Title       = 'Conditional access policies may end up locking everyone out of M365'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $targets = @('All', 'MicrosoftAdminPortals', '797f4846-ba00-4fd7-ba43-dac1f8f63013')
            $risky = @(Get-CaPolicies | Where-Object {
                    $p = $_
                    $controls = @($p.grantControls.builtInControls)
                    $onlyMfa = ($controls.Count -eq 1 -and $controls[0] -eq 'mfa') -or ($controls.Count -eq 0 -and $p.grantControls.authenticationStrength)
                    $p.state -eq 'enabled' -and @($p.conditions.users.includeUsers) -contains 'All' -and (Get-CaAppScopeMatch -Policy $p -Apps $targets) -and
                    @($p.conditions.users.excludeUsers).Count -eq 0 -and @($p.conditions.users.excludeGroups).Count -eq 0 -and -not $onlyMfa
                })
            if ($risky.Count) { return New-CheckResult 'Not met' ((Format-NameList ($risky.displayName) -Noun 'enabled policies for All users without user or group exclusions') + '.') }
            New-CheckResult 'Met' 'No enabled policy for All users and all or admin apps lacks a user or group exclusion (MFA-only policies ignored).'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-022'
        Platform    = 'Base'
        Category    = 'Conditional Access'
        Title       = 'Conditional access policies block admin sites without excluding break glass account'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $targets = @('All', 'MicrosoftAdminPortals', '797f4846-ba00-4fd7-ba43-dac1f8f63013')
            $block = @(Get-CaPolicies | Where-Object { $_.state -eq 'enabled' -and @($_.grantControls.builtInControls) -contains 'block' -and (Get-CaAppScopeMatch -Policy $_ -Apps $targets) })
            $noExcl = @($block | Where-Object { @($_.conditions.users.excludeUsers).Count -eq 0 -and @($_.conditions.users.excludeGroups).Count -eq 0 })
            $ev = "$($block.Count) enabled block policies target all apps, admin portals or Azure management. " + (Format-NameList ($noExcl.displayName) -Noun 'without user or group exclusions')
            if ($noExcl.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-023'
        Platform    = 'Base'
        Category    = 'Conditional Access'
        Title       = 'MFA Configured'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies', 'GET /v1.0/policies/identitySecurityDefaultsEnforcementPolicy')
        Hint        = ''
        ScriptBlock = {
            $sd = Get-GraphObject -Path '/v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
            $mfa = @(Get-CaPolicies | Where-Object { $_.state -eq 'enabled' -and @($_.conditions.users.includeUsers) -contains 'All' -and (@($_.grantControls.builtInControls) -contains 'mfa' -or $_.grantControls.authenticationStrength) })
            $ev = "Security defaults enabled: $([bool]$sd.isEnabled). " + (Format-NameList ($mfa.displayName) -Noun 'enabled MFA policies for All users')
            if ($sd.isEnabled -or $mfa.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-024'
        Platform    = 'Base'
        Category    = 'Conditional Access'
        Title       = 'Conditional Access policy using custom security attributes'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies', 'GET /v1.0/directory/customSecurityAttributeDefinitions')
        Hint        = ''
        ScriptBlock = {
            $withFilter = @(Get-CaPolicies | Where-Object { $_.conditions.applications.applicationFilter.rule })
            if ($withFilter.Count -eq 0) { return New-CheckResult 'Met' 'No Conditional Access policy uses an application filter with custom security attributes.' }
            $defs = @(Get-GraphCollection -Path '/v1.0/directory/customSecurityAttributeDefinitions')
            $available = @($defs | Where-Object { $_.status -eq 'Available' } | ForEach-Object { $_.id })
            $missing = [System.Collections.Generic.List[string]]::new()
            foreach ($p in $withFilter) {
                foreach ($m in [regex]::Matches("$($p.conditions.applications.applicationFilter.rule)", 'CustomSecurityAttribute\.([A-Za-z0-9_]+)')) {
                    if ($available -notcontains $m.Groups[1].Value) { $missing.Add("$($p.displayName) -> $($m.Groups[1].Value)") }
                }
            }
            $ev = "$($withFilter.Count) policies use application filters. $($available.Count) attribute definitions are Available. " + (Format-NameList $missing -Noun 'missing or inactive references')
            if ($missing.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-025'
        Platform    = 'Base'
        Category    = 'Conditional Access'
        Title       = 'The device compliance status is not included in the Conditional Access evaluation process'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $p = @(Get-CaPolicies | Where-Object { $_.state -eq 'enabled' -and @($_.grantControls.builtInControls) -contains 'compliantDevice' })
            if ($p.Count) { return New-CheckResult 'Met' ((Format-NameList ($p.displayName) -Noun 'enabled policies require a compliant device') + '.') }
            New-CheckResult 'Not met' 'No enabled Conditional Access policy requires a compliant device.'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-026'
        Platform    = 'Base'
        Category    = 'Enrollment'
        Title       = 'Device Limit Restriction may be set wrongly'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $limits = @(Get-EnrollmentConfigurations | Where-Object { (Get-ShortType $_) -eq 'deviceEnrollmentLimitConfiguration' })
            if ($limits.Count -eq 0) { throw 'No device limit configuration found.' }
            $default = $limits | Sort-Object { [int]$_.priority } | Where-Object { $_.priority -eq 0 -or "$($_.deviceEnrollmentConfigurationType)" -eq 'defaultLimit' } | Select-Object -First 1
            $text = ($limits | Sort-Object { [int]$_.priority } | ForEach-Object { "$($_.displayName) = $($_.limit) (priority $($_.priority))" }) -join '; '
            if ($default -and [int]$default.limit -ge 15) { return New-CheckResult 'Not met' "The default device limit is $($default.limit). $text" }
            New-CheckResult 'Met' "Device limits: $text"
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-027'
        Platform    = 'Base'
        Category    = 'Enrollment'
        Title       = 'Android Enterprise (work profile) is set to "Blocked" for enrollment restrictions'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $configs = @(Get-EnrollmentConfigurations)
            $legacy = @($configs | Where-Object { (Get-ShortType $_) -eq 'deviceEnrollmentPlatformRestrictionsConfiguration' -and $_.androidForWorkRestriction.platformBlocked -eq $true })
            $single = @($configs | Where-Object { (Get-ShortType $_) -eq 'deviceEnrollmentPlatformRestrictionConfiguration' -and "$($_.platformType)" -eq 'androidForWork' -and $_.platformRestriction.platformBlocked -eq $true })
            $blocked = @($legacy) + @($single)
            if ($blocked.Count) { return New-CheckResult 'Not met' ((Format-NameList ($blocked.displayName) -Noun 'restrictions block Android Enterprise work profile') + '.') }
            New-CheckResult 'Met' 'No platform restriction blocks Android Enterprise work profile.'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-028'
        Platform    = 'Base'
        Category    = 'Enrollment'
        Title       = 'Android device administrator is set to "Allow" in Device Platform Restrictions'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments', 'GET /beta/deviceManagement?$select=settings')
        Hint        = ''
        ScriptBlock = {
            $configs = @(Get-EnrollmentConfigurations)
            $default = $configs | Where-Object { (Get-ShortType $_) -eq 'deviceEnrollmentPlatformRestrictionsConfiguration' -and ($_.priority -eq 0 -or "$($_.deviceEnrollmentConfigurationType)" -eq 'defaultPlatformRestrictions') } | Select-Object -First 1
            $settingOn = (Get-DmSettings).androidDeviceAdministratorEnrollmentEnabled
            $ev = "Default restriction blocks Android device administrator: $([bool]$default.androidRestriction.platformBlocked). Tenant setting androidDeviceAdministratorEnrollmentEnabled: $settingOn."
            if (($default -and $default.androidRestriction.platformBlocked -ne $true) -or $settingOn -eq $true) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-029'
        Platform    = 'Base'
        Category    = 'Enrollment'
        Title       = 'SSL Inspection disabled on firewall or proxy'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Device-side script: A person runs a TLS test from a managed network and compares the certificate issuer with the Microsoft issuer. Not met if a proxy certificate replaces it. Device command: $t=[Net.Sockets.TcpClient]::new(''enrollment.manage.microsoft.com'',443); $s=[Net.Security.SslStream]::new($t.GetStream(),$false,{$true}); $s.AuthenticateAsClient(''enrollment.manage.microsoft.com''); $s.RemoteCertificate.Issuer'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'BASE-030'
        Platform    = 'Base'
        Category    = 'Enrollment'
        Title       = 'Service URLs for Microsoft Intune accessed by the endpoints opened in the firewall'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Device-side script: A person runs connection tests to the Intune endpoints on port 443 from a managed network. Not met if any test fails. Device command: Test-NetConnection -ComputerName ''enrollment.manage.microsoft.com'' -Port 443'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'BASE-031'
        Platform    = 'Base'
        Category    = 'Enrollment'
        Title       = 'Has Microsoft Intune been configured to use the default mobile device management (MDM) URLs?'
        Automation  = 'Full'
        Requests    = @('GET /beta/policies/mobileDeviceManagementPolicies')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-GraphCollection -Path '/beta/policies/mobileDeviceManagementPolicies')
            $intune = $policies | Where-Object { $_.displayName -eq 'Microsoft Intune' } | Select-Object -First 1
            if (-not $intune) { $intune = $policies | Where-Object { "$($_.discoveryUrl)" -match 'manage\.microsoft\.com' } | Select-Object -First 1 }
            if (-not $intune) { return New-CheckResult 'Not met' "No Microsoft Intune MDM application found in $($policies.Count) mobility policies." }
            if ("$($intune.discoveryUrl)".TrimEnd('/') -eq $script:DefaultDiscoveryUrl) { return New-CheckResult 'Met' 'The Microsoft Intune MDM discovery URL is the default value.' }
            New-CheckResult 'Not met' "The Microsoft Intune MDM discovery URL is not the default value ($($intune.discoveryUrl))."
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-032'
        Platform    = 'Base'
        Category    = 'Enrollment'
        Title       = 'Enrollment restriction policy in place'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $configs = @(Get-EnrollmentConfigurations)
            $active = @($configs | Where-Object {
                    $c = $_
                    switch (Get-ShortType $c) {
                        'deviceEnrollmentPlatformRestrictionsConfiguration' {
                            @($c.iosRestriction, $c.windowsRestriction, $c.windowsMobileRestriction, $c.androidRestriction, $c.androidForWorkRestriction, $c.macOSRestriction, $c.macRestriction) |
                                Where-Object { $_ -and ($_.platformBlocked -eq $true -or $_.personalDeviceEnrollmentBlocked -eq $true) } | Select-Object -First 1
                        }
                        'deviceEnrollmentPlatformRestrictionConfiguration' {
                            if ($c.platformRestriction.platformBlocked -eq $true -or $c.platformRestriction.personalDeviceEnrollmentBlocked -eq $true) { $true }
                        }
                    }
                })
            if ($active.Count) { return New-CheckResult 'Met' ((Format-NameList ($active.displayName) -Noun 'restrictions block a platform or personal enrolment') + '.') }
            New-CheckResult 'Not met' 'No platform restriction blocks a platform or personal enrolment.'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-033'
        Platform    = 'Base'
        Category    = 'Compliance'
        Title       = 'MDE connector not enabled when compliance policies has "Require the device to be at or under the machine risk score" set.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors')
        Hint        = ''
        ScriptBlock = {
            $riskPolicies = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and $_.deviceThreatProtectionEnabled -eq $true })
            $mde = Get-MdeConnector
            $ev = "MDE connector state: $($mde.partnerState); Windows enabled: $([bool]$mde.windowsEnabled). " + (Format-NameList ($riskPolicies.displayName) -Noun 'Windows policies require a machine risk score')
            if ($riskPolicies.Count -and -not (Test-MdeWindowsOn)) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-034'
        Platform    = 'Base'
        Category    = 'Compliance'
        Title       = 'Devices assigned with "Require the device to be at or under the machine risk score" compliance setting but is not onboarded to MDE'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments', 'GET /beta/deviceManagement/deviceCompliancePolicies/{id}/deviceStatusOverview', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors')
        Hint        = ''
        ScriptBlock = {
            $riskPolicies = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and $_.deviceThreatProtectionEnabled -eq $true })
            if ($riskPolicies.Count -eq 0) { return New-CheckResult 'Met' 'No Windows compliance policy requires a machine risk score.' }
            $nonCompliant = 0; $parts = @()
            foreach ($p in ($riskPolicies | Select-Object -First 25)) {
                $o = Get-GraphObject -Path "/beta/deviceManagement/deviceCompliancePolicies/$($p.id)/deviceStatusOverview" -AllowNotFound
                if ($o) { $nonCompliant += [int]$o.nonCompliantDeviceCount + [int]$o.errorDeviceCount; $parts += "$($p.displayName): $($o.compliantDeviceCount) compliant, $($o.nonCompliantDeviceCount) non-compliant" }
            }
            $ev = "MDE connector on for Windows: $(Test-MdeWindowsOn). " + ($parts -join '; ')
            if (-not (Test-MdeWindowsOn) -or $nonCompliant -gt 0) { return New-CheckResult 'Not met' "$ev. Confirm onboarding in the Defender portal." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-035'
        Platform    = 'Base'
        Category    = 'Compliance'
        Title       = 'No MTD connector enabled when "Require the device to be at or under the Device Threat Level" is set (IOS and Android only)'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors')
        Hint        = ''
        ScriptBlock = {
            $mtd = @(Get-MtdConnectors | Where-Object { $_.partnerState -eq 'enabled' })
            $iosOn = [bool](@($mtd | Where-Object { $_.iosEnabled }).Count)
            $androidOn = [bool](@($mtd | Where-Object { $_.androidEnabled }).Count)
            $policies = @(Get-CompliancePolicies | Where-Object { $_.deviceThreatProtectionEnabled -eq $true })
            $iosPol = @($policies | Where-Object { (Get-ShortType $_) -match '^ios' })
            $andPol = @($policies | Where-Object { (Get-ShortType $_) -match '^(android|aosp)' })
            $gaps = @()
            if ($iosPol.Count -and -not $iosOn) { $gaps += (Format-NameList ($iosPol.displayName) -Noun 'iOS policies without an enabled iOS connector') }
            if ($andPol.Count -and -not $androidOn) { $gaps += (Format-NameList ($andPol.displayName) -Noun 'Android policies without an enabled Android connector') }
            $ev = "iOS policies with threat level: $($iosPol.Count), iOS connector on: $iosOn. Android policies with threat level: $($andPol.Count), Android connector on: $androidOn."
            if ($gaps.Count) { return New-CheckResult 'Not met' ("$ev " + ($gaps -join '. ')) }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-036'
        Platform    = 'Base'
        Category    = 'Compliance'
        Title       = 'Mark devices with no compliance policy assigned as non-compliant'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement?$select=settings')
        Hint        = ''
        ScriptBlock = {
            $s = Get-DmSettings
            if ($s.secureByDefault -eq $true) { return New-CheckResult 'Met' 'Devices with no compliance policy are marked Not compliant.' }
            New-CheckResult 'Not met' 'Devices with no compliance policy are marked Compliant (secureByDefault is false).'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-037'
        Platform    = 'Base'
        Category    = 'Compliance'
        Title       = 'MDE connector enabled but no compliance policies has "Require the device to be at or under the machine risk score" set.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors')
        Hint        = ''
        ScriptBlock = {
            $riskPolicies = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and $_.deviceThreatProtectionEnabled -eq $true })
            $on = Test-MdeWindowsOn
            $ev = "MDE connector on for Windows: $on. Windows policies that require a machine risk score: $($riskPolicies.Count)."
            if ($on -and $riskPolicies.Count -eq 0) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-038'
        Platform    = 'Base'
        Category    = 'Configuration'
        Title       = 'Conflicts found in Configuration profiles and Endpoint Security policies'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurationConflictSummary', 'GET /beta/deviceManagement/deviceConfigurationDeviceStateSummaries')
        Hint        = ''
        ScriptBlock = {
            $parts = @(); $conflicts = 0; $readOk = 0
            try {
                $summary = @(Get-GraphCollection -Path '/beta/deviceManagement/deviceConfigurationConflictSummary')
                $readOk++
                $conflicts += $summary.Count
                $parts += "$($summary.Count) conflict summary entries; $((($summary | Measure-Object -Property deviceCheckinsImpacted -Sum).Sum)) device check-ins impacted"
            } catch { $parts += 'Conflict summary not readable' }
            try {
                $state = Get-GraphObject -Path '/beta/deviceManagement/deviceConfigurationDeviceStateSummaries'
                $readOk++
                $conflicts += [int]$state.conflictDeviceCount
                $parts += "conflictDeviceCount $($state.conflictDeviceCount); errorDeviceCount $($state.errorDeviceCount)"
            } catch { $parts += 'Device state summary not readable' }
            if ($readOk -eq 0) { throw 'Neither conflict summary endpoint was readable.' }
            $ev = ($parts -join '. ') + '. Settings catalog conflicts are not included.'
            if ($conflicts -gt 0) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-039'
        Platform    = 'Base'
        Category    = 'Configuration'
        Title       = 'PKCS policies created but no trusted cert policy created'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            function Get-CertPlatform { param([string]$Type)
                switch -Regex ($Type) { '^windows' { 'Windows' } '^ios' { 'iOS' } '^macOS' { 'macOS' } '^androidWorkProfile' { 'Android work profile' } '^androidDeviceOwner' { 'Android fully managed' } '^aosp' { 'AOSP' } '^androidForWork' { 'Android for Work' } '^android' { 'Android device administrator' } default { 'Other' } }
            }
            $configs = @(Get-DeviceConfigurations)
            $pkcs = @($configs | Where-Object { (Get-ShortType $_) -match 'PkcsCertificateProfile$' })
            $roots = @($configs | Where-Object { (Get-ShortType $_) -match 'TrustedRootCertificate$' })
            $rootPlatforms = @($roots | ForEach-Object { Get-CertPlatform (Get-ShortType $_) } | Sort-Object -Unique)
            $gaps = @($pkcs | Where-Object { $rootPlatforms -notcontains (Get-CertPlatform (Get-ShortType $_)) })
            $ev = "PKCS profiles: $($pkcs.Count). Trusted root profiles: $($roots.Count) on platforms $($rootPlatforms -join ', ')."
            if ($gaps.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($gaps.displayName) -Noun 'PKCS profiles without a trusted root on the same platform')) }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-040'
        Platform    = 'Base'
        Category    = 'Configuration'
        Title       = 'PKCS policies created but Intune Certificate Connector not setup'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/certificateConnectorDetails', 'GET /beta/deviceManagement/ndesConnectors')
        Hint        = ''
        ScriptBlock = {
            $certProfiles = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -match '(Pkcs|Scep)CertificateProfile$' })
            if ($certProfiles.Count -eq 0) { return New-CheckResult 'Met' 'No PKCS or SCEP certificate profiles found.' }
            $cutoff = [datetime]::UtcNow.AddDays(-7)
            $cert = @(Get-GraphCollection -Path '/beta/deviceManagement/certificateConnectorDetails' -AllowNotFound | Where-Object { $d = ConvertTo-UtcDate $_.lastCheckinDateTime; $d -and $d -gt $cutoff })
            $ndes = @(Get-GraphCollection -Path '/beta/deviceManagement/ndesConnectors' -AllowNotFound | Where-Object { $_.state -eq 'active' })
            $ev = "$($certProfiles.Count) PKCS or SCEP profiles. Connectors with check-in in 7 days: $($cert.Count). Active legacy NDES connectors: $($ndes.Count)."
            if (($cert.Count + $ndes.Count) -eq 0) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-041'
        Platform    = 'Base'
        Category    = 'Configuration'
        Title       = 'Device versions to be configured'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $devices = Get-ManagedDevices
            if ($devices.Count -eq 0) { return New-CheckResult 'Not met' 'No managed devices found.' }
            New-CheckResult 'Met' ("$($devices.Count) managed devices. Top OS versions: " + (Get-MajorVersionSummary -Devices $devices -Top 10))
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-042'
        Platform    = 'Base'
        Category    = 'Configuration'
        Title       = 'Has a dynamic group that includes all endpoints enrolled?'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/groups?$filter=groupTypes/any(c:c eq ''DynamicMembership'')&$select=id,membershipRule&$count=true (header ConsistencyLevel: eventual)')
        Hint        = ''
        ScriptBlock = {
            $groups = @(Get-GraphCollection -Path "/v1.0/groups?`$filter=groupTypes/any(c:c eq 'DynamicMembership')&`$select=id,membershipRule&`$count=true&`$top=999" -Headers @{ ConsistencyLevel = 'eventual' })
            $props = @('deviceOwnership', 'managementType', 'enrollmentProfileName', 'deviceManagementAppId')
            $deviceRules = @($groups | Where-Object { "$($_.membershipRule)" -match '(?i)device\.(deviceOwnership|managementType|enrollmentProfileName|deviceManagementAppId)' })
            $matchedProps = @($props | Where-Object { $prop = $_; @($deviceRules | Where-Object { "$($_.membershipRule)" -match "(?i)device\.$prop\b" }).Count -gt 0 })
            $propText = if ($matchedProps.Count) { 'Matched rule properties: ' + ($matchedProps -join ', ') + '.' } else { 'No enrolled-device rule properties matched.' }
            $ev = "$($groups.Count) dynamic groups; $($deviceRules.Count) groups with enrolled-device membership rules. $propText"
            if ($deviceRules.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-043'
        Platform    = 'Base'
        Category    = 'Apps Deployment'
        Title       = 'Same application deployed in several App Deployment policy'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $apps = @(Get-AssignedApps)
            $dupes = @($apps | Group-Object -Property { "$($_.displayName)|$(Get-ShortType $_)" } | Where-Object { $_.Count -gt 1 })
            $names = @($dupes | ForEach-Object { "$(($_.Name -split '\|')[0]) x$($_.Count)" })
            $ev = "$($apps.Count) assigned apps. " + (Format-NameList $names -Noun 'app names deployed more than once')
            if ($dupes.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-044'
        Platform    = 'Base'
        Category    = 'Apps Deployment'
        Title       = 'MS Teams being used on endpoints'
        Automation  = 'Partial'
        Requests    = @('GET /beta/reports/getTeamsDeviceUsageDistributionUserCounts(period=''D30'')?$format=application/json')
        Hint        = ''
        ScriptBlock = {
            $r = Get-GraphObject -Path "/beta/reports/getTeamsDeviceUsageDistributionUserCounts(period='D30')?`$format=application/json"
            if (-not $r) { return New-CheckResult 'Not met' 'The Teams device usage report returned 0 active device usage rows in 30 days.' }
            $total = [int]$r.windows + [int]$r.mac + [int]$r.ios + [int]$r.androidPhone + [int]$r.linux + [int]$r.web
            $ev = "Teams users in 30 days by device: Windows $($r.windows), Mac $($r.mac), iOS $($r.ios), Android $($r.androidPhone), Linux $($r.linux), Web $($r.web)."
            if ($total -gt 0) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-045'
        Platform    = 'Base'
        Category    = 'App Protection'
        Title       = 'Max allowed device threat level configured but MTD/MDE connectors not setup'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors')
        Hint        = ''
        ScriptBlock = {
            $mtd = @(Get-MtdConnectors | Where-Object { $_.partnerState -eq 'enabled' })
            $gaps = @()
            foreach ($os in 'ios', 'android') {
                $flag = "$($os)MobileApplicationManagementEnabled"
                $on = [bool](@($mtd | Where-Object { $_.$flag }).Count)
                $pol = @(Get-AppProtectionPolicies -Os $os | Where-Object { $_.maximumAllowedDeviceThreatLevel -and $_.maximumAllowedDeviceThreatLevel -ne 'notConfigured' })
                if ($pol.Count -and -not $on) { $gaps += (Format-NameList ($pol.displayName) -Noun "$os policies with a threat level and no MAM connector") }
            }
            if ($gaps.Count) { return New-CheckResult 'Not met' (($gaps -join '. ') + '.') }
            New-CheckResult 'Met' 'Each app protection policy with a threat level has an enabled MAM connector for its platform.'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-046'
        Platform    = 'Base'
        Category    = 'App Protection'
        Title       = 'Primary MTD service not configured when there are several MTD (including MDE) connectors'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors')
        Hint        = ''
        ScriptBlock = {
            $mtd = @(Get-MtdConnectors | Where-Object { $_.partnerState -eq 'enabled' })
            $gaps = @(); $info = @()
            foreach ($os in 'ios', 'android') {
                $flag = "$($os)MobileApplicationManagementEnabled"
                $count = @($mtd | Where-Object { $_.$flag }).Count
                $info += "$os MAM connectors: $count"
                if ($count -ge 2) {
                    $pol = @(Get-AppProtectionPolicies -Os $os | Where-Object { $_.maximumAllowedDeviceThreatLevel -and $_.maximumAllowedDeviceThreatLevel -ne 'notConfigured' -and -not $_.mobileThreatDefensePartnerPriority })
                    if ($pol.Count) { $gaps += (Format-NameList ($pol.displayName) -Noun "$os policies without a primary MTD service") }
                }
            }
            $ev = ($info -join '; ') + '.'
            if ($gaps.Count) { return New-CheckResult 'Not met' ("$ev " + ($gaps -join '. ')) }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-047'
        Platform    = 'Base'
        Category    = 'App Protection'
        Title       = 'Manage devices with / without enrollment'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $app = @(Get-AppProtectionPolicies -Os ios) + @(Get-AppProtectionPolicies -Os android)
            $levels = ($app | Group-Object { if ($_.targetedAppManagementLevels) { "$($_.targetedAppManagementLevels)" } else { 'unspecified' } } | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
            $devices = Get-ManagedDevices
            $ios = @($devices | Where-Object { "$($_.operatingSystem)" -match 'iOS|iPadOS' }).Count
            $and = @($devices | Where-Object { "$($_.operatingSystem)" -match 'Android' }).Count
            $ev = "$($app.Count) app protection policies by target level: $levels. Enrolled iOS/iPadOS devices: $ios. Enrolled Android devices: $and."
            if ($app.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-048'
        Platform    = 'Base'
        Category    = 'App Protection'
        Title       = 'App protection policy allows leaking data to unprotected applications'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $app = @(@(Get-AppProtectionPolicies -Os ios) + @(Get-AppProtectionPolicies -Os android) | Where-Object { Test-IsAssigned $_ })
            $leaky = @($app | Where-Object { $_.allowedOutboundDataTransferDestinations -eq 'allApps' -or $_.allowedOutboundClipboardSharingLevel -eq 'allApps' -or $_.saveAsBlocked -ne $true })
            $ev = "$($app.Count) assigned app protection policies. " + (Format-NameList ($leaky.displayName) -Noun 'policies allow transfer to all apps, clipboard to all apps, or Save As')
            if ($leaky.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-049'
        Platform    = 'Base'
        Category    = 'App Protection'
        Title       = 'App protection policy does not allow synchronizing telecommunication data with the native applications'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $app = @(@(Get-AppProtectionPolicies -Os ios) + @(Get-AppProtectionPolicies -Os android) | Where-Object { Test-IsAssigned $_ })
            $blocked = @($app | Where-Object { $_.contactSyncBlocked -eq $true })
            $msg = ($app | Group-Object { "$($_.protectedMessagingRedirectAppType)" } | ForEach-Object { "$(if ($_.Name) { $_.Name } else { 'not set' }): $($_.Count)" }) -join ', '
            $dial = ($app | Group-Object { "$($_.dialerRestrictionLevel)" } | ForEach-Object { "$(if ($_.Name) { $_.Name } else { 'not set' }): $($_.Count)" }) -join ', '
            $ev = "$($app.Count) assigned policies. Messaging redirect: $msg. Dialer: $dial. " + (Format-NameList ($blocked.displayName) -Noun 'policies block contact sync')
            if ($blocked.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-050'
        Platform    = 'Base'
        Category    = 'App Configuration'
        Title       = 'Challenges with Intune App Configuration'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileAppConfigurations', 'GET /beta/deviceAppManagement/mobileAppConfigurations/{id}/deviceStatusSummary', 'GET /beta/deviceAppManagement/targetedManagedAppConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            Get-AppConfigStatus -TypePattern '.' -Label 'managed device'
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-051'
        Platform    = 'Base'
        Category    = 'Endpoint Security'
        Title       = 'Leverage Security Copilot with Microsoft Intune to accelerate endpoint security and compliance'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Customer interview: A person asks if Security Copilot is used with Intune, and for which tasks. Met if the customer uses it or has a plan.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'BASE-052'
        Platform    = 'Base'
        Category    = 'Endpoint Security'
        Title       = 'Defender for Endpoint Policies Are Applied Correctly'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/intents', 'GET /beta/deviceManagement/mobileThreatDefenseConnectors')
        Hint        = ''
        ScriptBlock = {
            $av = Get-EndpointSecurityByFamily -Family 'endpointSecurityAntivirus' -IntentSubtype 'antivirus'
            $edr = Get-EndpointSecurityByFamily -Family 'endpointSecurityEndpointDetectionAndResponse' -IntentSubtype 'endpointDetectionReponse'
            $mde = Test-MdeWindowsOn
            $ev = (Format-NameList $av -Noun 'assigned antivirus policies') + '. ' + (Format-NameList $edr -Noun 'assigned EDR policies') + ". MDE connector on for Windows: $mde."
            if ($av.Count -and $edr.Count -and $mde) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'BASE-053'
        Platform    = 'Base'
        Category    = 'AI'
        Title       = 'AI-Based App Vulnerability Exposure'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Customer interview: A person reviews Defender Vulnerability Management data with the customer. Not met if vulnerable app versions have no patch plan.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'WIN-001'
        Platform    = 'Windows'
        Category    = 'Enrollment'
        Title       = 'Enrollment of private Windows devices is not blocked'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $configs = @(Get-EnrollmentConfigurations)
            $blocking = @($configs | Where-Object {
                    ((Get-ShortType $_) -eq 'deviceEnrollmentPlatformRestrictionsConfiguration' -and $_.windowsRestriction.personalDeviceEnrollmentBlocked -eq $true) -or
                    ((Get-ShortType $_) -eq 'deviceEnrollmentPlatformRestrictionConfiguration' -and "$($_.platformType)" -eq 'windows' -and $_.platformRestriction.personalDeviceEnrollmentBlocked -eq $true)
                })
            if ($blocking.Count) { return New-CheckResult 'Met' ((Format-NameList ($blocking.displayName) -Noun 'restrictions block personal Windows enrolment') + '.') }
            New-CheckResult 'Not met' 'No platform restriction blocks personally owned Windows devices.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-002'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'MDM auto enrollment not enabled'
        Automation  = 'Full'
        Requests    = @('GET /beta/policies/mobileDeviceManagementPolicies', 'GET /beta/policies/mobileDeviceManagementPolicies/{id}/includedGroups')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-GraphCollection -Path '/beta/policies/mobileDeviceManagementPolicies')
            $intune = $policies | Where-Object { $_.displayName -eq 'Microsoft Intune' } | Select-Object -First 1
            if (-not $intune) { $intune = $policies | Where-Object { "$($_.discoveryUrl)" -match 'manage\.microsoft\.com' } | Select-Object -First 1 }
            if (-not $intune) { return New-CheckResult 'Not met' 'No Microsoft Intune MDM application found.' }
            switch ("$($intune.appliesTo)") {
                'all' { return New-CheckResult 'Met' 'MDM user scope is All.' }
                'selected' {
                    $groups = @(Get-GraphCollection -Path "/beta/policies/mobileDeviceManagementPolicies/$($intune.id)/includedGroups")
                    if ($groups.Count) { return New-CheckResult 'Met' "MDM user scope is Some, with $($groups.Count) groups." }
                    return New-CheckResult 'Not met' 'MDM user scope is Some, with no group.'
                }
                default { return New-CheckResult 'Not met' "MDM user scope is $($intune.appliesTo)." }
            }
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-003'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = '"Show an error when installation takes longer than specified number of minutes" set to 60mins or less for Entra hybrid joined Autopilot'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $hybrid = @(Get-AutopilotProfiles | Where-Object { (Get-ShortType $_) -eq 'activeDirectoryWindowsAutopilotDeploymentProfile' })
            if ($hybrid.Count -eq 0) { return New-CheckResult 'Met' 'No hybrid join Autopilot profile found.' }
            $esp = @(Get-EnrollmentConfigurations | Where-Object { (Get-ShortType $_) -eq 'windows10EnrollmentCompletionPageConfiguration' })
            $short = @($esp | Where-Object { $_.showInstallationProgress -eq $true -and [int]$_.installProgressTimeoutInMinutes -le 60 })
            $ev = "$($hybrid.Count) hybrid join profiles. " + (($esp | ForEach-Object { "$($_.displayName): $($_.installProgressTimeoutInMinutes) min" }) -join '; ')
            if ($short.Count) { return New-CheckResult 'Not met' ("$ev. " + (Format-NameList ($short.displayName) -Noun 'ESPs with a timeout of 60 minutes or less')) }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-004'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = '"Show app and profile configuration progress" not enabled for pre-provisioning and self-deployment Autopilot'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-AutopilotProfiles | Where-Object { $_.preprovisioningAllowed -eq $true -or $_.enableWhiteGlove -eq $true -or $_.outOfBoxExperienceSetting.deviceUsageType -eq 'shared' -or $_.outOfBoxExperienceSettings.deviceUsageType -eq 'shared' })
            if ($profiles.Count -eq 0) { return New-CheckResult 'Met' 'No pre-provisioning or self-deploying Autopilot profile found.' }
            $esp = @(Get-EnrollmentConfigurations | Where-Object { (Get-ShortType $_) -eq 'windows10EnrollmentCompletionPageConfiguration' })
            $assignedOff = @($esp | Where-Object { $_.priority -ne 0 -and (Test-IsAssigned $_) -and $_.showInstallationProgress -ne $true })
            $default = $esp | Where-Object { $_.priority -eq 0 } | Select-Object -First 1
            $assignedOn = @($esp | Where-Object { $_.priority -ne 0 -and (Test-IsAssigned $_) -and $_.showInstallationProgress -eq $true })
            $ev = "$($profiles.Count) pre-provisioning or self-deploying profiles. Assigned ESPs with progress on: $($assignedOn.Count). Default ESP shows progress: $([bool]$default.showInstallationProgress)."
            if ($assignedOff.Count -or ($assignedOn.Count -eq 0 -and $default.showInstallationProgress -ne $true)) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($assignedOff.displayName) -Noun 'assigned ESPs with progress off')) }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-005'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Autopilot devices not assigned to Deployment profile'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeviceIdentities')
        Hint        = ''
        ScriptBlock = {
            $devices = @(Get-GraphCollection -Path '/beta/deviceManagement/windowsAutopilotDeviceIdentities')
            if ($devices.Count -eq 0) { return New-CheckResult 'Met' 'No Autopilot devices registered.' }
            $byStatus = ($devices | Group-Object deploymentProfileAssignmentStatus | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
            $bad = @($devices | Where-Object { "$($_.deploymentProfileAssignmentStatus)" -in @('notAssigned', 'failed', 'unknown') })
            $ev = "$($devices.Count) Autopilot devices by profile status: $byStatus."
            if ($bad.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-006'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Hybrid Entra ID Join Autopilot Devices has user assigned'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles/{id}/assignedDevices')
        Hint        = ''
        ScriptBlock = {
            $hybrid = @(Get-AutopilotProfiles | Where-Object { (Get-ShortType $_) -eq 'activeDirectoryWindowsAutopilotDeploymentProfile' })
            if ($hybrid.Count -eq 0) { return New-CheckResult 'Met' 'No hybrid join Autopilot profile found.' }
            $total = 0; $withUser = 0
            foreach ($p in $hybrid) {
                $assigned = @(Get-GraphCollection -Path "/beta/deviceManagement/windowsAutopilotDeploymentProfiles/$($p.id)/assignedDevices")
                $total += $assigned.Count
                $withUser += @($assigned | Where-Object { $_.userPrincipalName }).Count
            }
            $ev = "$($hybrid.Count) hybrid join profiles; $total assigned devices; $withUser have a user assigned."
            if ($withUser -gt 0) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-007'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Hybrid Entra ID Join Autopilot Devices with "Skip AD connectivity check" = No when connection to AD is via VPN'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $hybrid = @(Get-AutopilotProfiles | Where-Object { (Get-ShortType $_) -eq 'activeDirectoryWindowsAutopilotDeploymentProfile' })
            if ($hybrid.Count -eq 0) { return New-CheckResult 'Met' 'No hybrid join Autopilot profile found.' }
            $noSkip = @($hybrid | Where-Object { $_.hybridAzureADJoinSkipConnectivityCheck -ne $true })
            $ev = (Format-NameList ($noSkip.displayName) -Noun 'hybrid join profiles do not skip the AD connectivity check') + '. Confirm with the customer if devices reach a domain controller only through VPN.'
            if ($noSkip.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' 'All hybrid join profiles skip the AD connectivity check.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-008'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Autopilot process has LOB and win32 apps assigned to it'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $apps = @(Get-AssignedApps)
            $msi = @($apps | Where-Object { (Get-ShortType $_) -eq 'windowsMobileMSI' -and (Get-AssignmentTargetKeys $_).Count })
            $w32 = @($apps | Where-Object { (Get-ShortType $_) -eq 'win32LobApp' -and (Get-AssignmentTargetKeys $_).Count })
            $msiTargets = @($msi | ForEach-Object { Get-AssignmentTargetKeys $_ } | Sort-Object -Unique)
            $w32Targets = @($w32 | ForEach-Object { Get-AssignmentTargetKeys $_ } | Sort-Object -Unique)
            $broad = @('AllDevices', 'AllUsers')
            $overlap = @($msiTargets | Where-Object { ($w32Targets -contains $_) -or (($broad -contains $_) -and $w32Targets.Count -gt 0) })
            if ($overlap.Count -eq 0 -and $msiTargets.Count -gt 0 -and @($w32Targets | Where-Object { $broad -contains $_ }).Count) { $overlap = @('broad') }
            $ev = "Required MSI line-of-business apps: $($msi.Count). Required Win32 apps: $($w32.Count). Shared required targets: $($overlap.Count)."
            if ($msi.Count -and $w32.Count -and $overlap.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($msi.displayName) -Noun 'MSI apps')) }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-009'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'OU (Organizational Unit) created in AD for Autopilot Hybrid computer objects'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.windowsDomainJoinConfiguration'')')
        Hint        = ''
        ScriptBlock = {
            $hybrid = @(Get-AutopilotProfiles | Where-Object { (Get-ShortType $_) -eq 'activeDirectoryWindowsAutopilotDeploymentProfile' })
            $dj = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsDomainJoinConfiguration' })
            $withOu = @($dj | Where-Object { $_.organizationalUnit })
            $ev = "$($hybrid.Count) hybrid join profiles. $($dj.Count) domain join profiles; $($withOu.Count) set an OU. Confirm in Active Directory that the OU exists."
            if ($hybrid.Count -eq 0) { return New-CheckResult 'Met' 'No hybrid join Autopilot profile found.' }
            if ($withOu.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-010'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Has the domain join account been delegated rights to create computer objects in the organizational unit (OU) that was created for Cloud PCs?'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Device-side script: A person reads the OU access control list and confirms Create Computer objects rights for the connector account. Not met if the right is missing. Device command: (Get-Acl -Path ''AD:OU=Autopilot,DC=contoso,DC=com'').Access | Where-Object ActiveDirectoryRights -match ''CreateChild'''
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'WIN-011'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Access to Windows Push Notifications Allowed'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Device-side script: A person tests outbound access to the Windows Push Notification Services endpoints from a managed device. Not met if a test fails. Device command: Test-NetConnection -ComputerName ''client.wns.windows.com'' -Port 443'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'WIN-012'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Windows Autopilot is being used to provision hybrid Entra ID-joined devices'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $hybrid = @(Get-AutopilotProfiles | Where-Object { (Get-ShortType $_) -eq 'activeDirectoryWindowsAutopilotDeploymentProfile' })
            if ($hybrid.Count) { return New-CheckResult 'Not met' ((Format-NameList ($hybrid.displayName) -Noun 'Autopilot profiles use hybrid join') + '.') }
            New-CheckResult 'Met' 'All Autopilot profiles use Microsoft Entra join.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-013'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Device configured to go into co-management during Hybrid Entra ID Join Autopilot'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            Test-CoManagementDuringAutopilot -Mode hybrid
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-014'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Device configured to go into co-management during self deployment mode Autopilot'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            Test-CoManagementDuringAutopilot -Mode selfDeploying
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-015'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Device configured to go into co-management during pre-provisioning Autopilot'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            Test-CoManagementDuringAutopilot -Mode preProvisioning
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-016'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Co-management workloads set to Pilot Intune for Autopilot'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Customer interview: A person reads the co-management workload settings in the Configuration Manager console. Not met if workloads for Autopilot devices are set to Pilot Intune.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'WIN-017'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Compliance Workloads set to ConfigMgr When there are compliance policies defined in Intune'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $n = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and (Test-IsAssigned $_) }).Count
            Test-CoManagementWorkload -Flag 'compliancePolicy' -IntuneObjectCount $n -IntuneLabel 'Windows compliance policies'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-018'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Windows Update Workload set to ConfigMgr update rings or Autopatch is used'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.windowsUpdateForBusinessConfiguration'')&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $n = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsUpdateForBusinessConfiguration' -and (Test-IsAssigned $_) }).Count
            Test-CoManagementWorkload -Flag 'windowsUpdateForBusiness' -IntuneObjectCount $n -IntuneLabel 'update rings'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-019'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Resource access policies Workload set to ConfigMgr'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $n = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -match '^windows.*(Wifi|WiFi|Vpn|VPN|Certificate|Scep|Pkcs)' -and (Test-IsAssigned $_) }).Count
            Test-CoManagementWorkload -Flag 'resourceAccess' -IntuneObjectCount $n -IntuneLabel 'Windows resource access profiles'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-020'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Endpoint Protection Workloads set to ConfigMgr When there is Endpoint Protection policies defined in Intune'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/intents')
        Hint        = ''
        ScriptBlock = {
            $n = @(Get-ConfigurationPolicies | Where-Object { "$($_.templateReference.templateFamily)" -like 'endpointSecurity*' -and "$($_.platforms)" -match 'windows' -and (Test-IsAssigned $_) }).Count + @(Get-Intents | Where-Object { $_.isAssigned -eq $true }).Count
            Test-CoManagementWorkload -Flag 'endpointProtection' -IntuneObjectCount $n -IntuneLabel 'endpoint security policies'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-021'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Device configuration Workloads set to ConfigMgr When there are configuration profile/endpoint security policies defined in Intune'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $n = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -match '^windows' -and (Test-IsAssigned $_) }).Count + @(Get-ConfigurationPolicies | Where-Object { "$($_.platforms)" -match 'windows' -and "$($_.templateReference.templateFamily)" -eq 'none' -and (Test-IsAssigned $_) }).Count
            Test-CoManagementWorkload -Flag 'deviceConfiguration' -IntuneObjectCount $n -IntuneLabel 'Windows configuration profiles'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-022'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Device configuration\Endpoint protection Workload set to Pilot'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $co = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'Windows' -and (Test-IsCoManaged $_) -and $null -ne $_.configurationManagerClientEnabledFeatures })
            if ($co.Count -eq 0) { return New-CheckResult 'Met' 'No co-managed Windows devices with workload data found.' }
            $mixed = @()
            foreach ($flag in 'deviceConfiguration', 'endpointProtection') {
                $on = @($co | Where-Object { $_.configurationManagerClientEnabledFeatures.$flag -eq $true }).Count
                if ($on -gt 0 -and $on -lt $co.Count) { $mixed += "$flag on Intune for $on of $($co.Count) devices" }
            }
            if ($mixed.Count) { return New-CheckResult 'Not met' (($mixed -join '; ') + '. This pattern shows a Pilot workload.') }
            New-CheckResult 'Met' "$($co.Count) co-managed devices have the same device configuration and endpoint protection workload state."
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-023'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Office Click-to-Run apps Workloads set to ConfigMgr When M365 apps are to be managed by Intune'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $n = @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -eq 'officeSuiteApp' }).Count
            Test-CoManagementWorkload -Flag 'officeApps' -IntuneObjectCount $n -IntuneLabel 'Microsoft 365 Apps deployments'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-024'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Client apps workload set to ConfigMgr'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $n = @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -in @('win32LobApp', 'winGetApp', 'windowsMobileMSI', 'windowsUniversalAppX', 'windowsMicrosoftEdgeApp', 'win32CatalogApp') }).Count
            Test-CoManagementWorkload -Flag 'modernApps' -IntuneObjectCount $n -IntuneLabel 'Windows apps'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-025'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Hybrid Entra join configured for devices in Entra ID Connect'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/organization?$select=onPremisesSyncEnabled,onPremisesLastSyncDateTime', 'GET /v1.0/devices?$select=accountEnabled,approximateLastSignInDateTime,trustType,operatingSystem&$top=999')
        Hint        = ''
        ScriptBlock = {
            $org = Get-Organization
            $hybrid = @(Get-DirectoryDevices | Where-Object { $_.trustType -eq 'ServerAd' -and "$($_.operatingSystem)" -match 'Windows' })
            $ev = "Directory synchronisation enabled: $([bool]$org.onPremisesSyncEnabled). Hybrid joined Windows devices: $($hybrid.Count)."
            if ($hybrid.Count -gt 0) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-026'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Account in AD to be used for domain join created and/or identified'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Customer interview: A person asks which account the Intune Connector for Active Directory uses. Met if the customer names a dedicated account.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'WIN-027'
        Platform    = 'Windows'
        Category    = 'Co-Management'
        Title       = 'Co-management setup'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $windows = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'Windows' })
            $co = @($windows | Where-Object { Test-IsCoManaged $_ })
            $ev = "$($co.Count) of $($windows.Count) Windows devices are co-managed."
            if ($co.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-028'
        Platform    = 'Windows'
        Category    = 'Compliance'
        Title       = 'Compliance policy has both "Require Bitlocker" and "Require encryption of data storage on device" set to Require'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $both = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and $_.bitLockerEnabled -eq $true -and $_.storageRequireEncryption -eq $true })
            if ($both.Count) { return New-CheckResult 'Not met' ((Format-NameList ($both.displayName) -Noun 'policies require both BitLocker and storage encryption') + '.') }
            New-CheckResult 'Met' 'No Windows compliance policy requires both BitLocker and storage encryption.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-029'
        Platform    = 'Windows'
        Category    = 'Compliance'
        Title       = 'Devices that are not co-managed assigned compliance policy with "Require device compliance from Configuration Manager" set to require'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $pol = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and $_.configurationManagerComplianceRequired -eq $true })
            if ($pol.Count -eq 0) { return New-CheckResult 'Met' 'No Windows compliance policy requires Configuration Manager compliance.' }
            $windows = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'Windows' })
            $notCo = @($windows | Where-Object { -not (Test-IsCoManaged $_) })
            $ev = (Format-NameList ($pol.displayName) -Noun 'policies require Configuration Manager compliance') + ". Windows devices that are not co-managed: $($notCo.Count) of $($windows.Count)."
            if ($notCo.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-030'
        Platform    = 'Windows'
        Category    = 'Compliance'
        Title       = 'Using min OS and Max OS version may end up allowing unpatched devices'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $bad = @(Get-CompliancePolicies | Where-Object {
                    (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and $_.osMinimumVersion -and $_.osMaximumVersion -and
                    ((("$($_.osMinimumVersion)" -split '\.')[2]) -ne (("$($_.osMaximumVersion)" -split '\.')[2]))
                })
            $text = ($bad | ForEach-Object { "$($_.displayName) ($($_.osMinimumVersion) to $($_.osMaximumVersion))" }) -join '; '
            if ($bad.Count) { return New-CheckResult 'Not met' "$($bad.Count) policies set a minimum and maximum OS version across builds: $text" }
            New-CheckResult 'Met' 'No Windows compliance policy sets a minimum and maximum OS version across builds.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-031'
        Platform    = 'Windows'
        Category    = 'Compliance'
        Title       = 'Compliance implementation and/or devices onboarded to the environment'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $pol = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and (Test-IsAssigned $_) })
            if ($pol.Count) { return New-CheckResult 'Met' ((Format-NameList ($pol.displayName) -Noun 'assigned Windows compliance policies') + '.') }
            New-CheckResult 'Not met' 'No assigned Windows compliance policy found.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-032'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'AV Settings created as Device Restriction configuration profile'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $boolProps = 'defenderRequireRealTimeMonitoring', 'defenderRequireBehaviorMonitoring', 'defenderRequireNetworkInspectionSystem', 'defenderScanDownloads', 'defenderScanArchiveFiles', 'defenderScanIncomingMail', 'defenderScanRemovableDrivesDuringFullScan', 'defenderScanNetworkFiles', 'defenderRequireCloudProtection', 'defenderBlockEndUserAccess'
            $withAv = @(Get-DeviceConfigurations | Where-Object {
                    $c = $_
                    (Get-ShortType $c) -eq 'windows10GeneralConfiguration' -and (Test-IsAssigned $c) -and (
                        @($boolProps | Where-Object { $c.$_ -eq $true }).Count -or
                        ($c.defenderCloudBlockLevel -and $c.defenderCloudBlockLevel -ne 'notConfigured') -or
                        ($c.defenderMonitorFileActivity -and $c.defenderMonitorFileActivity -ne 'userDefined'))
                })
            if ($withAv.Count) { return New-CheckResult 'Not met' ((Format-NameList ($withAv.displayName) -Noun 'device restriction profiles set Defender antivirus values') + '.') }
            New-CheckResult 'Met' 'No assigned device restriction profile sets Defender antivirus values.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-033'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Bitlocker policies not configured for Silent Encryption'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $findings = @(); $found = 0
            foreach ($p in Get-WindowsSettingsCatalogPolicies) {
                $t = Get-PolicySettingsText -PolicyId $p.id
                if ($t -notmatch 'device_vendor_msft_bitlocker_') { continue }
                $found++
                $gaps = @()
                if ($t -notmatch 'device_vendor_msft_bitlocker_requiredeviceencryption_1') { $gaps += 'device encryption not required' }
                if ($t -notmatch 'allowwarningforotherdiskencryption_0') { $gaps += 'third-party encryption warning not off' }
                if ($t -notmatch 'allowstandarduserencryption_1') { $gaps += 'standard user encryption not allowed' }
                if ($gaps.Count) { $findings += "$($p.name) ($($gaps -join ', '))" }
            }
            foreach ($c in @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windows10EndpointProtectionConfiguration' -and $_.bitLockerEncryptDevice -eq $true -and (Test-IsAssigned $_) })) {
                $found++
                if ($c.bitLockerDisableWarningForOtherDiskEncryption -ne $true -or $c.bitLockerAllowStandardUserEncryption -ne $true) { $findings += "$($c.displayName) (silent settings not set)" }
            }
            if ($found -eq 0) { return New-CheckResult 'Not met' 'No assigned BitLocker policy found.' }
            if ($findings.Count) { return New-CheckResult 'Not met' ("$found BitLocker policies read. " + (Format-NameList $findings -Noun 'policies not set for silent encryption')) }
            New-CheckResult 'Met' "$found assigned BitLocker policies are set for silent encryption."
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-034'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Key Rotation not enabled for bitlocker'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $on = @(); $found = 0
            foreach ($p in Get-WindowsSettingsCatalogPolicies) {
                $t = Get-PolicySettingsText -PolicyId $p.id
                if ($t -notmatch 'device_vendor_msft_bitlocker_') { continue }
                $found++
                if ($t -match 'configurerecoverypasswordrotation_(1|2)') { $on += $p.name }
            }
            foreach ($c in @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windows10EndpointProtectionConfiguration' -and (Test-IsAssigned $_) -and $_.bitLockerEncryptDevice -eq $true })) {
                $found++
                if ("$($c.bitLockerRecoveryPasswordRotation)" -match '^enabledFor') { $on += $c.displayName }
            }
            $ev = "$found assigned BitLocker policies read. " + (Format-NameList $on -Noun 'policies turn on recovery password rotation')
            if ($on.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-035'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Devices found encrypted without bitlocker key'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /v1.0/informationProtection/bitlocker/recoveryKeys')
        Hint        = ''
        ScriptBlock = {
            $encrypted = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'Windows' -and $_.isEncrypted -eq $true -and $_.azureADDeviceId -and $_.azureADDeviceId -ne '00000000-0000-0000-0000-000000000000' })
            $keys = @(Get-GraphCollection -Path '/v1.0/informationProtection/bitlocker/recoveryKeys' -Headers @{ 'ocp-client-name' = 'IntuneOptimizationChecks'; 'ocp-client-version' = '1.0' })
            $withKey = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($k in $keys) { if ($k.deviceId) { [void]$withKey.Add("$($k.deviceId)") } }
            $noKey = @($encrypted | Where-Object { -not $withKey.Contains("$($_.azureADDeviceId)") })
            $ev = "$($noKey.Count) of $($encrypted.Count) encrypted Windows devices have no recovery key in Microsoft Entra ID."
            if ($noKey.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-036'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Device configuration policy for Endpoint analytics enrollment configured?'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.windowsHealthMonitoringConfiguration'')&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $hm = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsHealthMonitoringConfiguration' })
            $ok = @($hm | Where-Object { $_.allowDeviceHealthMonitoring -eq 'enabled' -and "$($_.configDeviceHealthMonitoringScope)" -match 'bootPerformance' -and (Test-IsAssigned $_) })
            $ev = "$($hm.Count) health monitoring profiles. " + (Format-NameList ($ok.displayName) -Noun 'assigned profiles collect Endpoint analytics data')
            if ($ok.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-037'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Plan to deploy Windows Security baselines in Intune'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/intents', 'GET /beta/deviceManagement/templates')
        Hint        = ''
        ScriptBlock = {
            $b = Get-BaselineSummary
            if ($b.All.Count) { return New-CheckResult 'Met' ((Format-NameList $b.All -Noun 'assigned security baselines') + '.') }
            New-CheckResult 'Not met' 'No assigned security baseline found.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-038'
        Platform    = 'Windows'
        Category    = 'Apps Deployment'
        Title       = 'MS Store apps deployed to devices in Autopilot phase with Install behavior set as "User"'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isof(''microsoft.graph.winGetApp'')&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $store = @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -eq 'winGetApp' })
            $userCtx = @($store | Where-Object { "$($_.installExperience.runAsAccount)" -eq 'user' -and @($_.assignments | Where-Object { $_.intent -eq 'required' }).Count })
            $ev = "$($store.Count) assigned Microsoft Store apps. " + (Format-NameList ($userCtx.displayName) -Noun 'required apps install in user context')
            if ($userCtx.Count) { return New-CheckResult 'Not met' "$ev. Confirm if these apps target Autopilot devices." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-039'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Data collection configuration profile policy not created and assigned when using windows update for business reports'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/dataProcessorServiceForWindowsFeaturesOnboarding', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $dps = Get-GraphObject -Path '/beta/deviceManagement/dataProcessorServiceForWindowsFeaturesOnboarding' -AllowNotFound
            $hm = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsHealthMonitoringConfiguration' -and $_.allowDeviceHealthMonitoring -eq 'enabled' -and "$($_.configDeviceHealthMonitoringScope)" -match 'windowsUpdates' -and (Test-IsAssigned $_) })
            $ev = "Windows data features enabled: $([bool]$dps.areDataProcessorServiceForWindowsFeaturesEnabled). Windows licence verified: $([bool]$dps.hasValidWindowsLicense). " + (Format-NameList ($hm.displayName) -Noun 'assigned profiles collect Windows update data')
            if ($dps.areDataProcessorServiceForWindowsFeaturesEnabled -and $hm.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-040'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Windows update for business reports not setup'
        Automation  = 'Manual'
        Requests    = @('GET https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.OperationalInsights/workspaces?api-version=2023-09-01', 'GET https://api.loganalytics.io/v1/workspaces/{workspaceId}/query?query=UCClient | where TimeGenerated > ago(7d) | count')
        Hint        = 'Not run by this Graph-only script. Needs Log Analytics (KQL) (Log Analytics Reader). Request: GET https://management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.OperationalInsights/workspaces?api-version=2023-09-01. Rule: Met if the UCClient table has rows from the last 7 days. Not met if the table is empty or missing.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'WIN-041'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Hybrid devices with Update GPO not assigned MDM over GPO policy'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $on = @()
            foreach ($p in Get-WindowsSettingsCatalogPolicies -TemplateFamily @('none')) {
                if ((Get-PolicySettingsText -PolicyId $p.id) -match 'controlpolicyconflict_mdmwinsovergp_1') { $on += $p.name }
            }
            foreach ($c in @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windows10CustomConfiguration' -and (Test-IsAssigned $_) })) {
                if (@($c.omaSettings | Where-Object { "$($_.omaUri)" -match '(?i)ControlPolicyConflict/MDMWinsOverGP' }).Count) { $on += $c.displayName }
            }
            if ($on.Count) { return New-CheckResult 'Met' ((Format-NameList $on -Noun 'assigned policies set MDM wins over GP') + '. Confirm the update GPO state on hybrid devices.') }
            New-CheckResult 'Not met' 'No assigned policy sets MDM wins over GP. Confirm if hybrid devices still get an update GPO.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-042'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Update Rings not created'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.windowsUpdateForBusinessConfiguration'')&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $rings = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsUpdateForBusinessConfiguration' -and (Test-IsAssigned $_) })
            if ($rings.Count) { return New-CheckResult 'Met' ((Format-NameList ($rings.displayName) -Noun 'assigned update rings') + '.') }
            New-CheckResult 'Not met' 'No assigned update ring found.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-043'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Non-Autopatch Update Rings created when Autopatch is enabled'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.windowsUpdateForBusinessConfiguration'')&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $rings = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsUpdateForBusinessConfiguration' -and (Test-IsAssigned $_) })
            $autopatch = Get-AutopatchRings
            if ($autopatch.Count -eq 0) { return New-CheckResult 'Met' 'No Autopatch update rings found by name.' }
            $other = @($rings | Where-Object { $_.displayName -notmatch '(?i)^(Windows Autopatch|Modern Workplace)' })
            $ev = "$($autopatch.Count) Autopatch rings. " + (Format-NameList ($other.displayName) -Noun 'other assigned rings')
            if ($other.Count) { return New-CheckResult 'Not met' "$ev. Confirm that no Autopatch device is in these rings." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-044'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Feature update not configured'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsFeatureUpdateProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $fu = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsFeatureUpdateProfiles' | Where-Object { Test-IsAssigned $_ })
            if ($fu.Count) { return New-CheckResult 'Met' ('Assigned feature update profiles: ' + (($fu | ForEach-Object { "$($_.displayName) ($($_.featureUpdateVersion))" }) -join '; ')) }
            New-CheckResult 'Not met' 'No assigned feature update profile found.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-045'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Autopatch using default Feature release'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsFeatureUpdateProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $fu = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsFeatureUpdateProfiles' | Where-Object { $_.displayName -match '(?i)autopatch|DSS Policy' })
            if ($fu.Count -eq 0) { return New-CheckResult 'Met' 'No Autopatch feature update profile found by name.' }
            $versions = @($fu.featureUpdateVersion | Sort-Object -Unique)
            $ev = "$($fu.Count) Autopatch feature update profiles. Versions: $($versions -join ', ')."
            if ($versions.Count -le 1) { return New-CheckResult 'Not met' "$ev Only one release is in use." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-046'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Plan to deploy Windows Updates'
        Automation  = 'Manual'
        Requests    = @()
        Hint        = 'Customer interview: A person asks which tool deploys updates today and which ring model the customer wants. Met if a documented plan exists.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'WIN-047'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Windows Autopatch to be used to manage updates on endpoints'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.windowsUpdateForBusinessConfiguration'')&$expand=assignments', 'GET /v1.0/groups?$filter=startswith(displayName,''Windows Autopatch'')&$select=displayName')
        Hint        = ''
        ScriptBlock = {
            $groups = @(Get-GraphCollection -Path "/v1.0/groups?`$filter=startswith(displayName,'Windows Autopatch')&`$select=displayName")
            $rings = Get-AutopatchRings
            $ev = "$($groups.Count) groups named Windows Autopatch*. $($rings.Count) Autopatch update rings."
            if ($groups.Count -or $rings.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-048'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Windows Autopatch - Quality Update End User Experience'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.windowsUpdateForBusinessConfiguration'')&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $rings = Get-AutopatchRings
            if ($rings.Count -eq 0) { return New-CheckResult 'Not met' 'No Autopatch update rings found by name.' }
            $text = ($rings | ForEach-Object { "$($_.displayName): deadline $($_.deadlineForQualityUpdatesInDays) d, grace $($_.deadlineGracePeriodInDays) d" }) -join '; '
            $bad = @($rings | Where-Object { [int]$_.deadlineForQualityUpdatesInDays -gt 2 -or [int]$_.deadlineGracePeriodInDays -gt 3 })
            if ($bad.Count) { return New-CheckResult 'Not met' "$($bad.Count) rings exceed 2 days deadline or 3 days grace. $text" }
            New-CheckResult 'Met' $text
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-049'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Windows Driver Updates Not Actively Managed'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsDriverUpdateProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $du = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsDriverUpdateProfiles' | Where-Object { Test-IsAssigned $_ })
            if ($du.Count) { return New-CheckResult 'Met' ((Format-NameList ($du.displayName) -Noun 'assigned driver update profiles') + '.') }
            New-CheckResult 'Not met' 'No assigned driver update profile found. Confirm if Autopatch manages drivers.'
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-050'
        Platform    = 'Windows'
        Category    = 'Endpoint Security'
        Title       = 'Windows Endpoint Security, Microsoft Edge - Challenges'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/intents', 'GET /beta/deviceManagement/templates')
        Hint        = ''
        ScriptBlock = {
            $b = Get-BaselineSummary
            $ev = (Format-NameList $b.Windows -Noun 'Windows baselines') + '. ' + (Format-NameList $b.Edge -Noun 'Microsoft Edge baselines') + '.'
            if ($b.Windows.Count -and $b.Edge.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'WIN-051'
        Platform    = 'Windows'
        Category    = 'Endpoint Security'
        Title       = 'Disk Encryption Policy'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/intents', 'GET /beta/deviceManagement/templates')
        Hint        = ''
        ScriptBlock = {
            $de = Get-EndpointSecurityByFamily -Family 'endpointSecurityDiskEncryption' -IntentSubtype 'diskEncryption'
            if ($de.Count) { return New-CheckResult 'Met' ((Format-NameList $de -Noun 'assigned disk encryption policies') + '.') }
            New-CheckResult 'Not met' 'No assigned disk encryption endpoint security policy found.'
        }
    }
    [pscustomobject]@{
        Ref         = 'IOS-001'
        Platform    = 'iOS/iPadOS'
        Category    = 'Enrollment'
        Title       = 'iOS Enrollment Failures in Intune'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/troubleshootingEvents', 'GET /beta/deviceManagement/applePushNotificationCertificate')
        Hint        = ''
        ScriptBlock = {
            $now = [datetime]::UtcNow
            $apns = Get-GraphObject -Path '/beta/deviceManagement/applePushNotificationCertificate' -AllowNotFound
            $exp = if ($apns) { ConvertTo-UtcDate $apns.expirationDateTime } else { $null }
            $events = @(Get-GraphCollection -Path '/beta/deviceManagement/troubleshootingEvents' -AllowNotFound | Where-Object { (Get-ShortType $_) -eq 'enrollmentTroubleshootingEvent' -and "$($_.operatingSystem)" -match '(?i)ios|ipad' })
            $byCat = ($events | Group-Object failureCategory | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
            $days = if ($exp) { [int]($exp - $now).TotalDays } else { $null }
            $ev = "APNs certificate days left: $(if ($null -ne $days) { $days } else { 'not set' }). iOS enrolment failure events: $($events.Count). $byCat"
            if (-not $exp -or $days -lt 30 -or $events.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'IOS-002'
        Platform    = 'iOS/iPadOS'
        Category    = 'Compliance'
        Title       = 'Minimum/Maximum OS version configured with Minimum/Maximum OS build version and versions do not match'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $bad = @(Get-CompliancePolicies | Where-Object {
                    (Get-ShortType $_) -eq 'iosCompliancePolicy' -and (($_.osMinimumVersion -and $_.osMinimumBuildVersion) -or ($_.osMaximumVersion -and $_.osMaximumBuildVersion))
                })
            $text = ($bad | ForEach-Object { "$($_.displayName) (min $($_.osMinimumVersion)/$($_.osMinimumBuildVersion), max $($_.osMaximumVersion)/$($_.osMaximumBuildVersion))" }) -join '; '
            if ($bad.Count) { return New-CheckResult 'Not met' "$($bad.Count) iOS policies set both a version and a build: $text" }
            New-CheckResult 'Met' 'No iOS compliance policy sets both a version and a build for the same limit.'
        }
    }
    [pscustomobject]@{
        Ref         = 'IOS-003'
        Platform    = 'iOS/iPadOS'
        Category    = 'Configuration'
        Title       = 'App store is blocked without enabling VPP'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceAppManagement/vppTokens')
        Hint        = ''
        ScriptBlock = {
            $blocked = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'iosGeneralDeviceConfiguration' -and $_.appStoreBlocked -eq $true -and (Test-IsAssigned $_) })
            $vpp = @(Get-GraphCollection -Path '/beta/deviceAppManagement/vppTokens' -AllowNotFound | Where-Object { $_.state -eq 'valid' })
            $ev = (Format-NameList ($blocked.displayName) -Noun 'assigned iOS restriction profiles block the App Store') + ". Valid VPP tokens: $($vpp.Count)."
            if ($blocked.Count -and $vpp.Count -eq 0) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'IOS-004'
        Platform    = 'iOS/iPadOS'
        Category    = 'App Protection'
        Title       = 'Non-default Universal Link to unmanaged apps Exemption found'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AppProtectionPolicies -Os ios)
            $bad = @()
            foreach ($p in $policies) {
                $extra = @($p.exemptedUniversalLinks | Where-Object { "$_" -notmatch '^https?://(maps|facetime)\.apple\.com(/.*)?$' })
                if ($extra.Count) { $bad += "$($p.displayName) ($($extra.Count) extra links)" }
            }
            if ($bad.Count) { return New-CheckResult 'Not met' ((Format-NameList $bad -Noun 'iOS policies with non-default universal link exemptions') + '.') }
            New-CheckResult 'Met' "$($policies.Count) iOS app protection policies have only the default universal link exemptions."
        }
    }
    [pscustomobject]@{
        Ref         = 'IOS-005'
        Platform    = 'iOS/iPadOS'
        Category    = 'App Protection'
        Title       = 'Encrypt Org data is not set to Required'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AppProtectionPolicies -Os ios | Where-Object { Test-IsAssigned $_ })
            $bad = @($policies | Where-Object { "$($_.appDataEncryptionType)" -eq 'useDeviceSettings' })
            $ev = "$($policies.Count) assigned iOS policies. " + (Format-NameList ($bad.displayName) -Noun 'policies use device settings for app data encryption')
            if ($bad.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'IOS-006'
        Platform    = 'iOS/iPadOS'
        Category    = 'App Configuration'
        Title       = 'App Configuration Challenges on iOS'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileAppConfigurations', 'GET /beta/deviceAppManagement/mobileAppConfigurations/{id}/deviceStatusSummary')
        Hint        = ''
        ScriptBlock = {
            Get-AppConfigStatus -TypePattern '^ios' -Label 'iOS'
        }
    }
    [pscustomobject]@{
        Ref         = 'IOS-007'
        Platform    = 'iOS/iPadOS'
        Category    = 'Update Management'
        Title       = 'iOS Update Management Challenges'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $legacy = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'iosUpdateConfiguration' -and (Test-IsAssigned $_) })
            $ddm = @()
            foreach ($p in @(Get-ConfigurationPolicies | Where-Object { "$($_.platforms)" -match 'iOS' -and (Test-IsAssigned $_) })) {
                if ((Get-PolicySettingsText -PolicyId $p.id) -match '(?i)softwareupdate') { $ddm += $p.name }
            }
            $ios = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'iOS|iPadOS' })
            $ev = (Format-NameList ($legacy.displayName) -Noun 'assigned iOS update profiles') + '. ' + (Format-NameList $ddm -Noun 'assigned DDM software update policies') + ". iOS versions: $(Get-MajorVersionSummary -Devices $ios)"
            if ($legacy.Count -or $ddm.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-001'
        Platform    = 'Android'
        Category    = 'Enrollment'
        Title       = 'Android devices version to manage'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $android = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'Android' })
            if ($android.Count -eq 0) { return New-CheckResult 'Met' 'No Android devices enrolled.' }
            $byType = ($android | Group-Object { if ($_.deviceType) { "$($_.deviceType)" } else { 'unknown' } } | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
            $byEnrol = ($android | Group-Object deviceEnrollmentType | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
            $da = @($android | Where-Object { "$($_.deviceType)" -eq 'android' })
            $ev = "$($android.Count) Android devices. By device type: $byType. By enrolment type: $byEnrol. Versions: $(Get-MajorVersionSummary -Devices $android)"
            if ($da.Count) { return New-CheckResult 'Not met' "$ev. $($da.Count) devices look like device administrator enrolments." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-002'
        Platform    = 'Android'
        Category    = 'Compliance'
        Title       = '"Require encryption of data storage on device" is set in compliance policy for Android Enterprise'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $bad = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -in @('androidWorkProfileCompliancePolicy', 'androidDeviceOwnerCompliancePolicy') -and $_.storageRequireEncryption -eq $true })
            if ($bad.Count) { return New-CheckResult 'Not met' ((Format-NameList ($bad.displayName) -Noun 'Android Enterprise policies require storage encryption') + '.') }
            New-CheckResult 'Met' 'No Android Enterprise compliance policy sets storage encryption.'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-003'
        Platform    = 'Android'
        Category    = 'Compliance'
        Title       = '"Block apps from unknown sources" is set in compliance policy for Android Enterprise'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $bad = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'androidWorkProfileCompliancePolicy' -and $_.securityPreventInstallAppsFromUnknownSources -eq $true })
            if ($bad.Count) { return New-CheckResult 'Not met' ((Format-NameList ($bad.displayName) -Noun 'work profile policies block apps from unknown sources') + '.') }
            New-CheckResult 'Met' 'No work profile compliance policy sets Block apps from unknown sources.'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-004'
        Platform    = 'Android'
        Category    = 'Compliance'
        Title       = '"Block USB debugging on device" is set in compliance policy for Android Enterprise'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $bad = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'androidWorkProfileCompliancePolicy' -and $_.securityDisableUsbDebugging -eq $true })
            if ($bad.Count) { return New-CheckResult 'Not met' ((Format-NameList ($bad.displayName) -Noun 'work profile policies block USB debugging') + '.') }
            New-CheckResult 'Met' 'No work profile compliance policy sets Block USB debugging.'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-005'
        Platform    = 'Android'
        Category    = 'Compliance'
        Title       = 'Play integrity verdict not configured'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $ae = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -in @('androidWorkProfileCompliancePolicy', 'androidDeviceOwnerCompliancePolicy') -and (Test-IsAssigned $_) })
            if ($ae.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned Android Enterprise compliance policy found.' }
            $bad = @($ae | Where-Object { $_.securityRequireSafetyNetAttestationBasicIntegrity -ne $true -and $_.securityRequireSafetyNetAttestationCertifiedDevice -ne $true })
            $ev = "$($ae.Count) assigned Android Enterprise policies. " + (Format-NameList ($bad.displayName) -Noun 'policies without a Play Integrity verdict')
            if ($bad.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-006'
        Platform    = 'Android'
        Category    = 'Configuration'
        Title       = 'Challenges when Configuring Android in Intune'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/androidManagedStoreAccountEnterpriseSettings', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/deviceConfigurations/{id}/deviceStatusOverview')
        Hint        = ''
        ScriptBlock = {
            $bind = Get-GraphObject -Path '/beta/deviceManagement/androidManagedStoreAccountEnterpriseSettings' -AllowNotFound
            $profiles = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -match '^(android|aosp)' -and (Test-IsAssigned $_) })
            $errors = 0; $withErrors = @()
            foreach ($p in ($profiles | Select-Object -First 50)) {
                $o = Get-GraphObject -Path "/beta/deviceManagement/deviceConfigurations/$($p.id)/deviceStatusOverview" -AllowNotFound
                if ($o) { $n = [int]$o.errorCount + [int]$o.failedCount + [int]$o.conflictCount; $errors += $n; if ($n) { $withErrors += $p.displayName } }
            }
            $ev = "Managed Google Play binding: $($bind.bindStatus). $($profiles.Count) assigned Android profiles; $errors device results in error, failed or conflict state. " + (Format-NameList $withErrors -Noun 'profiles with errors')
            if ($bind.bindStatus -ne 'boundAndValidated' -or $errors -gt 0) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-007'
        Platform    = 'Android'
        Category    = 'Apps Deployment'
        Title       = 'Google Play store apps deployed to Android Enterprise Devices'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            Test-AndroidAppTypeOnEnterprise -Types @('androidStoreApp') -Label 'Google Play store (not managed)'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-008'
        Platform    = 'Android'
        Category    = 'Apps Deployment'
        Title       = 'Web apps deployed to Android Enterprise Devices'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            Test-AndroidAppTypeOnEnterprise -Types @('webApp') -Label 'web link'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-009'
        Platform    = 'Android'
        Category    = 'Apps Deployment'
        Title       = 'Built-in apps deployed to Android Enterprise Devices'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            Test-AndroidAppTypeOnEnterprise -Types @('managedAndroidStoreApp') -Label 'built-in Android'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-010'
        Platform    = 'Android'
        Category    = 'Apps Deployment'
        Title       = 'Line of Business apps deployed to Android Enterprise Devices'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            Test-AndroidAppTypeOnEnterprise -Types @('androidLobApp', 'managedAndroidLobApp') -Label 'Android line-of-business'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-011'
        Platform    = 'Android'
        Category    = 'App Protection'
        Title       = 'Encrypt Org data is not set to Required'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AppProtectionPolicies -Os android | Where-Object { Test-IsAssigned $_ })
            $bad = @($policies | Where-Object { $_.encryptAppData -ne $true })
            $ev = "$($policies.Count) assigned Android policies. " + (Format-NameList ($bad.displayName) -Noun 'policies do not encrypt org data')
            if ($bad.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-012'
        Platform    = 'Android'
        Category    = 'App Protection'
        Title       = 'Require threat scan on apps not configured'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $ae = @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -in @('androidWorkProfileCompliancePolicy', 'androidDeviceOwnerCompliancePolicy') -and (Test-IsAssigned $_) })
            $on = @($ae | Where-Object { $_.securityRequireVerifyApps -eq $true })
            $ev = "$($ae.Count) assigned Android Enterprise policies. " + (Format-NameList ($on.displayName) -Noun 'policies require threat scan on apps')
            if ($on.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-013'
        Platform    = 'Android'
        Category    = 'App Configuration'
        Title       = 'Android App Configuration Challenges in Intune'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileAppConfigurations', 'GET /beta/deviceAppManagement/mobileAppConfigurations/{id}/deviceStatusSummary')
        Hint        = ''
        ScriptBlock = {
            Get-AppConfigStatus -TypePattern '^android' -Label 'Android'
        }
    }
    [pscustomobject]@{
        Ref         = 'AND-014'
        Platform    = 'Android'
        Category    = 'Update Management'
        Title       = 'How to Use Update Management for Android'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$filter=isof(''microsoft.graph.androidDeviceOwnerGeneralDeviceConfiguration'')&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $owner = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'androidDeviceOwnerGeneralDeviceConfiguration' -and (Test-IsAssigned $_) })
            $ok = @($owner | Where-Object { "$($_.systemUpdateInstallType)" -in @('windowed', 'automatic') })
            $ev = "$($owner.Count) assigned fully managed or dedicated restriction profiles. " + (Format-NameList ($ok.displayName) -Noun 'profiles set a system update policy')
            if ($ok.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
)
#endregion

#region Extra check helpers
# Helpers for the extra checks. They reuse the cache and the library helpers. All reads use HTTP GET.
function Format-Count {
    param([int]$Value)
    $Value.ToString('N0', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertFrom-IsoDuration {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    if ($Value -is [timespan]) { return $Value }
    try { [System.Xml.XmlConvert]::ToTimeSpan("$Value") } catch { $null }
}

function ConvertTo-VersionOrNull {
    param($Value)
    $v = $null
    if ([version]::TryParse("$Value", [ref]$v)) { return $v }
    $null
}

function Get-AssignmentScope {
    # Returns the include and exclude target keys of an object. Group IDs stay in memory only and never reach Evidence.
    param($Object)
    $include = [System.Collections.Generic.List[string]]::new()
    $exclude = [System.Collections.Generic.List[string]]::new()
    foreach ($a in @($Object.assignments)) {
        if ($null -eq $a -or $null -eq $a.target) { continue }
        switch (Get-ShortType $a.target) {
            'allDevicesAssignmentTarget' { $include.Add('AllDevices') }
            'allLicensedUsersAssignmentTarget' { $include.Add('AllUsers') }
            'groupAssignmentTarget' { $include.Add("group:$($a.target.groupId)".ToLowerInvariant()) }
            'exclusionGroupAssignmentTarget' { $exclude.Add("group:$($a.target.groupId)".ToLowerInvariant()) }
        }
    }
    [pscustomobject]@{ Include = @($include | Sort-Object -Unique); Exclude = @($exclude | Sort-Object -Unique) }
}

function Test-ScopeOverlap {
    # True if two include lists share a group, or if one of them targets All devices.
    param([string[]]$A, [string[]]$B)
    $first = @($A | Where-Object { $_ })
    $second = @($B | Where-Object { $_ })
    if ($first.Count -eq 0 -or $second.Count -eq 0) { return $false }
    if ($first -contains 'AllDevices' -or $second -contains 'AllDevices') { return $true }
    [bool](@($first | Where-Object { $second -contains $_ }).Count)
}

function Get-ConfigPolicyFamily {
    # Filters the cached configurationPolicies on templateReference.templateFamily.
    param([Parameter(Mandatory = $true)][string]$Family, [switch]$AssignedOnly)
    @(Get-ConfigurationPolicies | Where-Object { "$($_.templateReference.templateFamily)" -eq $Family -and (-not $AssignedOnly -or (Test-IsAssigned $_)) })
}

function Find-SettingsPolicies {
    # Returns the assigned Windows settings catalog policies whose settings JSON text matches the pattern (case-insensitive).
    param([Parameter(Mandatory = $true)][string]$Pattern)
    @(Get-ConfigurationPolicies | Where-Object { "$($_.platforms)" -match 'windows' -and (Test-IsAssigned $_) } | Where-Object { (Get-PolicySettingsText -PolicyId $_.id) -match $Pattern })
}

function Get-UpdateRings {
    param([switch]$AssignedOnly)
    @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsUpdateForBusinessConfiguration' -and (-not $AssignedOnly -or (Test-IsAssigned $_)) })
}

function Get-AssignedWindowsCompliance {
    @(Get-CompliancePolicies | Where-Object { (Get-ShortType $_) -eq 'windows10CompliancePolicy' -and (Test-IsAssigned $_) })
}

function Get-ComplianceActions {
    # Returns a map of compliance policy ID to its scheduled action configurations.
    $key = 'EXTRA::COMPLIANCEACTIONS'
    if (-not $script:GraphCache.ContainsKey($key)) {
        $map = @{}
        try {
            foreach ($p in @(Get-GraphCollection -Path '/beta/deviceManagement/deviceCompliancePolicies?$expand=scheduledActionsForRule($expand=scheduledActionConfigurations)')) {
                $map["$($p.id)"] = @($p.scheduledActionsForRule | ForEach-Object { $_.scheduledActionConfigurations } | Where-Object { $_ })
            }
        } catch {
            $graphError = Get-GraphReadError -Exception $_.Exception
            if (-not $graphError -or $graphError.Status -ne 400) { throw }
            foreach ($p in @(Get-CompliancePolicies)) {
                $rules = @(Get-GraphCollection -Path "/beta/deviceManagement/deviceCompliancePolicies/$($p.id)/scheduledActionsForRule?`$expand=scheduledActionConfigurations")
                $map["$($p.id)"] = @($rules | ForEach-Object { $_.scheduledActionConfigurations } | Where-Object { $_ })
            }
        }
        $script:GraphCache[$key] = $map
    }
    $script:GraphCache[$key]
}

function Get-AssignedAppProtection {
    # Returns the assigned iOS and Android app protection policies. Each item gets an Os note property.
    param([ValidateSet('ios', 'android')][string[]]$Os = @('ios', 'android'))
    foreach ($o in $Os) {
        foreach ($p in @(Get-AppProtectionPolicies -Os $o | Where-Object { Test-IsAssigned $_ })) {
            $p | Add-Member -NotePropertyName Os -NotePropertyValue $o -Force -PassThru
        }
    }
}

function Get-AppProtectionAppIds {
    # Returns the lower-case bundle IDs or package IDs of the apps in one app protection policy.
    param([ValidateSet('ios', 'android')][string]$Os, [string]$PolicyId)
    @(Get-GraphCollection -Path "/beta/deviceAppManagement/$($Os)ManagedAppProtections/$PolicyId/apps" | ForEach-Object { "$($_.mobileAppIdentifier.bundleId)$($_.mobileAppIdentifier.packageId)".ToLowerInvariant() } | Where-Object { $_ })
}

function Get-ActiveWindowsDevices {
    # Returns the Windows managed devices that synced within the active device window, newest sync first.
    $key = 'EXTRA::ACTIVEWINDOWS'
    if (-not $script:GraphCache.ContainsKey($key)) {
        $limit = [datetime]::UtcNow.AddDays(-[int]$script:Thresholds.ActiveDeviceDays)
        $script:GraphCache[$key] = @(Get-ManagedDevices | Where-Object { $d = ConvertTo-UtcDate $_.lastSyncDateTime; "$($_.operatingSystem)" -match '^Windows' -and $d -and $d -ge $limit } |
                Sort-Object -Property @{ Expression = { ConvertTo-UtcDate $_.lastSyncDateTime }; Descending = $true })
    }
    @($script:GraphCache[$key])
}

function Get-WindowsDeviceSample {
    # Applies -MaxDeviceSample to a device list. The default list is all active Windows devices.
    param([object[]]$Devices, [string]$Label = 'active Windows devices')
    $all = if ($PSBoundParameters.ContainsKey('Devices')) { @($Devices | Where-Object { $_ }) } else { @(Get-ActiveWindowsDevices) }
    $sample = if ($MaxDeviceSample -gt 0) { @($all | Select-Object -First $MaxDeviceSample) } else { @($all) }
    [pscustomobject]@{
        Devices = @($sample)
        Total   = $all.Count
        Text    = ('Sample: {0} of {1} {2}.' -f (Format-Count @($sample).Count), (Format-Count $all.Count), $Label)
    }
}

function Get-DeviceProtectionState {
    # One cached request for each device. MS-014 and MS-017 share the response.
    param([Parameter(Mandatory = $true)][string]$DeviceId)
    Get-GraphObject -Path "/v1.0/deviceManagement/managedDevices/$DeviceId/windowsProtectionState" -AllowNotFound
}

function Get-DeviceHardware {
    # One cached request for each device. MS-019 and MS-047 share the response.
    param([Parameter(Mandatory = $true)][string]$DeviceId)
    $device = Get-GraphObject -Path "/beta/deviceManagement/managedDevices/$($DeviceId)?`$select=id,hardwareInformation" -AllowNotFound
    if ($device) { $device.hardwareInformation }
}

function Get-GroupDeviceIds {
    # Returns the Entra device IDs (deviceId) of the transitive device members of one group.
    param([Parameter(Mandatory = $true)][string]$GroupId)
    @(Get-GraphCollection -Path "/v1.0/groups/$GroupId/transitiveMembers/microsoft.graph.device?`$select=deviceId&`$top=999" | ForEach-Object { "$($_.deviceId)".ToLowerInvariant() } | Where-Object { $_ })
}

function Get-GroupUserIds {
    # Returns the object IDs of the transitive user members of one group.
    param([Parameter(Mandatory = $true)][string]$GroupId)
    @(Get-GraphCollection -Path "/v1.0/groups/$GroupId/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999" | ForEach-Object { "$($_.id)".ToLowerInvariant() } | Where-Object { $_ })
}

function Get-ScopeMemberIds {
    # Resolves an assignment scope to member IDs. The universe replaces All devices or All users. Exclusion groups are removed.
    param($Scope, [string[]]$Universe, [ValidateSet('device', 'user')][string]$Kind)
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $allKey = if ($Kind -eq 'device') { 'AllDevices' } else { 'AllUsers' }
    if ($Scope.Include -contains $allKey) { foreach ($u in @($Universe)) { if ($u) { [void]$set.Add($u) } } }
    foreach ($key in @($Scope.Include | Where-Object { $_ -like 'group:*' })) {
        $members = if ($Kind -eq 'device') { Get-GroupDeviceIds -GroupId $key.Substring(6) } else { Get-GroupUserIds -GroupId $key.Substring(6) }
        foreach ($m in @($members)) { [void]$set.Add($m) }
    }
    foreach ($key in @($Scope.Exclude | Where-Object { $_ -like 'group:*' })) {
        $members = if ($Kind -eq 'device') { Get-GroupDeviceIds -GroupId $key.Substring(6) } else { Get-GroupUserIds -GroupId $key.Substring(6) }
        foreach ($m in @($members)) { [void]$set.Remove($m) }
    }
    , $set
}

function Get-KioskContext {
    # A kiosk group is a group that has a kiosk configuration assigned. The script does not guess kiosk groups from group names.
    $key = 'EXTRA::KIOSK'
    if (-not $script:GraphCache.ContainsKey($key)) {
        $configs = [System.Collections.Generic.List[object]]::new()
        foreach ($c in @(Get-DeviceConfigurations)) {
            $type = Get-ShortType $c
            $kind = $null
            if ($type -eq 'windowsKioskConfiguration') { $kind = 'kiosk profile' }
            elseif ($type -eq 'windows10CustomConfiguration' -and @($c.omaSettings | Where-Object { "$($_.omaUri)" -match 'AssignedAccess' }).Count) { $kind = 'custom profile' }
            if ($kind) { $configs.Add([pscustomobject]@{ Name = $c.displayName; Kind = $kind; Scope = (Get-AssignmentScope $c) }) }
        }
        foreach ($p in @(Get-ConfigurationPolicies | Where-Object { "$($_.platforms)" -match 'windows' -and (Test-IsAssigned $_) })) {
            if ((Get-PolicySettingsText -PolicyId $p.id) -match 'assignedaccess') { $configs.Add([pscustomobject]@{ Name = $p.name; Kind = 'settings catalog policy'; Scope = (Get-AssignmentScope $p) }) }
        }
        $groupKeys = @($configs | ForEach-Object { $_.Scope.Include } | Where-Object { $_ -and $_ -ne 'AllUsers' } | Sort-Object -Unique)
        $script:GraphCache[$key] = [pscustomobject]@{ Configs = $configs.ToArray(); GroupKeys = $groupKeys }
    }
    $script:GraphCache[$key]
}

function Get-KioskDevices {
    # Reads the device members of the kiosk groups and joins them to the active Windows managed devices on azureADDeviceId.
    $key = 'EXTRA::KIOSKDEVICES'
    if (-not $script:GraphCache.ContainsKey($key)) {
        $context = Get-KioskContext
        $active = @(Get-ActiveWindowsDevices)
        if ($context.GroupKeys -contains 'AllDevices') {
            $devices = $active
        } else {
            $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($k in @($context.GroupKeys | Where-Object { $_ -like 'group:*' })) {
                foreach ($id in @(Get-GroupDeviceIds -GroupId $k.Substring(6))) { [void]$ids.Add($id) }
            }
            $devices = @($active | Where-Object { $_.azureADDeviceId -and $ids.Contains("$($_.azureADDeviceId)") })
        }
        $script:GraphCache[$key] = @($devices)
    }
    @($script:GraphCache[$key])
}

function Get-EspProfiles {
    # Returns the default Enrollment Status Page (ESP) profile and the assigned ESP profiles.
    @(Get-EnrollmentConfigurations | Where-Object { (Get-ShortType $_) -eq 'windows10EnrollmentCompletionPageConfiguration' } | ForEach-Object {
            $isDefault = ($_.priority -eq 0 -or "$($_.deviceEnrollmentConfigurationType)" -like 'default*')
            if ($isDefault -or (Test-IsAssigned $_)) {
                [pscustomobject]@{ Name = $_.displayName; IsDefault = $isDefault; Object = $_; Scope = (Get-AssignmentScope $_) }
            }
        })
}

function Get-OobeValue {
    # Reads a value from outOfBoxExperienceSetting, or from the deprecated outOfBoxExperienceSettings.
    param($AutopilotProfile, [string]$Name)
    $value = $null
    if ($AutopilotProfile.outOfBoxExperienceSetting) { $value = $AutopilotProfile.outOfBoxExperienceSetting.$Name }
    if ($null -eq $value -and $AutopilotProfile.outOfBoxExperienceSettings) { $value = $AutopilotProfile.outOfBoxExperienceSettings.$Name }
    "$value"
}

function Get-AutopilotScopeKeys {
    @(Get-AutopilotProfiles | Where-Object { Test-IsAssigned $_ } | ForEach-Object { (Get-AssignmentScope $_).Include } | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-Win32MaxRunTime {
    # Returns installExperience.maxRunTimeInMinutes. Reads the app object if the list does not hold the value. Default: 60.
    param($App)
    $value = $App.installExperience.maxRunTimeInMinutes
    if ($null -eq $value) {
        $full = Get-GraphObject -Path "/beta/deviceAppManagement/mobileApps/$($App.id)" -AllowNotFound
        if ($full) { $value = $full.installExperience.maxRunTimeInMinutes }
    }
    if ($value) { [int]$value } else { 60 }
}

function Test-AppProtectionShareApp {
    # True if two app protection policies on the same platform can target the same app.
    param([string]$Os, $A, $B)
    $broad = @('allCoreMicrosoftApps', 'allMicrosoftApps', 'allApps')
    if ($broad -contains "$($A.appGroupType)" -or $broad -contains "$($B.appGroupType)") { return $true }
    $first = @(Get-AppProtectionAppIds -Os $Os -PolicyId $A.id)
    $second = @(Get-AppProtectionAppIds -Os $Os -PolicyId $B.id)
    [bool](@($first | Where-Object { $second -contains $_ }).Count)
}
#endregion

#region Extra check definitions
# 84 extra checks (MS-001 to MS-062, COM-001 to COM-025) from Microsoft Learn, Microsoft blogs and MVP blogs.
# Same row pattern as the library checks. The ScriptBlock can also return 'Not applicable'.
# On HTTP 400 or 404 the runner starts the evidence with 'Unverified endpoint:'.
$script:ExtraCheckDefinitions = @(
    [pscustomobject]@{
        Ref         = 'MS-001'
        Platform    = 'Base'
        Category    = 'Tenant administration'
        Title       = 'Multi Admin Approval protects scripts, apps, roles and destructive device actions.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/operationApprovalPolicies')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-GraphCollection -Path '/beta/deviceManagement/operationApprovalPolicies')
            if ($policies.Count -eq 0) { return New-CheckResult 'Not met' 'No Multi Admin Approval policy exists.' }
            $types = @($policies | ForEach-Object { "$($_.policyType)" } | Where-Object { $_ } | Sort-Object -Unique)
            $missing = @(@('script', 'app', 'role') | Where-Object { $types -notcontains $_ })
            if (@(@('deviceWipe', 'deviceDelete', 'deviceAction') | Where-Object { $types -contains $_ }).Count -eq 0) { $missing += 'deviceWipe, deviceDelete or deviceAction' }
            $noApprover = @($policies | Where-Object { @($_.approverGroupIds | Where-Object { $_ }).Count -eq 0 })
            $ev = "$($policies.Count) approval policies. Policy types: $($types -join ', '). Missing types: $(if ($missing.Count) { $missing -join '; ' } else { 'none' })."
            if ($noApprover.Count) { $ev += ' ' + (Format-NameList ($noApprover.displayName) -Noun 'policies without an approver group') + '.' }
            if ($missing.Count -or $noApprover.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-002'
        Platform    = 'Base'
        Category    = 'Tenant administration'
        Title       = 'Few accounts hold Intune Administrator, and no account holds it permanently.'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/roleManagement/directory/roleAssignments?$filter=roleDefinitionId eq ''3a2c62db-5318-420d-8d74-23affee5d9d5''', 'GET /v1.0/roleManagement/directory/roleAssignmentSchedules?$filter=roleDefinitionId eq ''3a2c62db-5318-420d-8d74-23affee5d9d5''', 'GET /v1.0/roleManagement/directory/roleEligibilitySchedules?$filter=roleDefinitionId eq ''3a2c62db-5318-420d-8d74-23affee5d9d5''')
        Hint        = ''
        ScriptBlock = {
            $roleId = '3a2c62db-5318-420d-8d74-23affee5d9d5'
            $active = @(Get-GraphCollection -Path "/v1.0/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$roleId'")
            $principals = @($active | ForEach-Object { "$($_.principalId)" } | Where-Object { $_ } | Sort-Object -Unique)
            $limit = [int]$script:Thresholds.MaxIntuneAdministrators
            $permanent = $null
            try {
                $schedules = @(Get-GraphCollection -Path "/v1.0/roleManagement/directory/roleAssignmentSchedules?`$filter=roleDefinitionId eq '$roleId'")
                $permanent = @($schedules | Where-Object { "$($_.assignmentType)" -eq 'Assigned' -and "$($_.scheduleInfo.expiration.type)" -eq 'noExpiration' }).Count
                $eligible = @(Get-GraphCollection -Path "/v1.0/roleManagement/directory/roleEligibilitySchedules?`$filter=roleDefinitionId eq '$roleId'").Count
                $pimText = " Permanent active assignments: $permanent. Eligible Privileged Identity Management (PIM) assignments: $eligible."
            } catch {
                $pimText = ' The PIM schedules are not readable, so the permanent state is not known.'
            }
            $ev = "Active Intune Administrator principals: $($principals.Count). Limit: $limit.$pimText The count includes break-glass accounts, if any."
            if ($principals.Count -gt $limit -or $permanent -gt 0) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-003'
        Platform    = 'Base'
        Category    = 'Tenant administration'
        Title       = 'Intune role assignments use scope groups and scope tags for delegated admins.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/roleAssignments')
        Hint        = 'Request: GET /beta/deviceManagement/roleAssignments. Look for delegated assignments with an empty resourceScopes value or only the default scope tag.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-004'
        Platform    = 'All'
        Category    = 'Conditional Access'
        Title       = 'A Conditional Access policy blocks unknown and unsupported device platforms.'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $p = @(Get-CaPolicies | Where-Object { $_.state -eq 'enabled' -and @($_.conditions.platforms.includePlatforms) -contains 'all' -and @($_.grantControls.builtInControls) -contains 'block' -and @($_.conditions.applications.includeApplications) -contains 'All' })
            if ($p.Count -eq 0) { return New-CheckResult 'Not met' 'No enabled policy blocks all device platforms for all resources.' }
            $excluded = @($p | ForEach-Object { @($_.conditions.platforms.excludePlatforms) } | Where-Object { $_ } | Sort-Object -Unique)
            New-CheckResult 'Met' ((Format-NameList ($p.displayName) -Noun 'enabled policies block all platforms for all resources') + ". Excluded platforms: $(if ($excluded.Count) { $excluded -join ', ' } else { 'none' }).")
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-005'
        Platform    = 'All'
        Category    = 'Conditional Access'
        Title       = 'Conditional Access requires an app protection policy on iOS and Android.'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $p = @(Get-CaPolicies | Where-Object { $_.state -eq 'enabled' -and @($_.grantControls.builtInControls) -contains 'compliantApplication' -and @($_.conditions.applications.includeApplications) -contains 'All' })
            $ios = @($p | Where-Object { $pl = @($_.conditions.platforms.includePlatforms); $pl -contains 'iOS' -or $pl -contains 'all' })
            $android = @($p | Where-Object { $pl = @($_.conditions.platforms.includePlatforms); $pl -contains 'android' -or $pl -contains 'all' })
            $ev = (Format-NameList ($ios.displayName) -Noun 'enabled policies require app protection on iOS') + '. ' + (Format-NameList ($android.displayName) -Noun 'enabled policies require app protection on Android') + '.'
            if ($ios.Count -and $android.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-006'
        Platform    = 'All'
        Category    = 'Conditional Access'
        Title       = 'No Conditional Access policy depends only on the retired approved client app grant.'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $p = @(Get-CaPolicies | Where-Object { $_.state -ne 'disabled' -and @($_.grantControls.builtInControls) -contains 'approvedApplication' -and @($_.grantControls.builtInControls) -notcontains 'compliantApplication' })
            if ($p.Count) { return New-CheckResult 'Not met' ((Format-NameList ($p.displayName) -Noun 'policies use only the retired approved client app grant') + '. Move them to Require app protection policy.') }
            New-CheckResult 'Met' 'No enabled or report-only policy depends only on the approved client app grant.'
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-007'
        Platform    = 'All'
        Category    = 'Conditional Access'
        Title       = 'Exchange ActiveSync clients cannot reach Exchange Online without app protection.'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $p = @(Get-CaPolicies | Where-Object { $g = @($_.grantControls.builtInControls); $_.state -eq 'enabled' -and @($_.conditions.clientAppTypes) -contains 'exchangeActiveSync' -and ($g -contains 'block' -or $g -contains 'compliantApplication') })
            if ($p.Count) { return New-CheckResult 'Met' ((Format-NameList ($p.displayName) -Noun 'enabled policies block or protect Exchange ActiveSync clients') + '.') }
            New-CheckResult 'Not met' 'No enabled policy blocks Exchange ActiveSync clients or requires app protection for them.'
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-008'
        Platform    = 'All'
        Category    = 'Conditional Access'
        Title       = 'Device-based Conditional Access policies are enforced, not left in report-only mode.'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $days = [int]$script:Thresholds.ReportOnlyMaxAgeDays
            $limit = [datetime]::UtcNow.AddDays(-$days)
            $ro = @(Get-CaPolicies | Where-Object { $g = @($_.grantControls.builtInControls); $_.state -eq 'enabledForReportingButNotEnforced' -and ($g -contains 'compliantDevice' -or $g -contains 'compliantApplication') })
            $old = @($ro | Where-Object { $d = ConvertTo-UtcDate $_.modifiedDateTime; if (-not $d) { $d = ConvertTo-UtcDate $_.createdDateTime }; -not $d -or $d -lt $limit })
            $ev = "$($ro.Count) report-only policies use device or app grant controls."
            if ($old.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($old.displayName) -Noun "policies have no change for more than $days days") + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-009'
        Platform    = 'All'
        Category    = 'Conditional Access'
        Title       = 'Administrator roles must use a compliant or hybrid joined device.'
        Automation  = 'Full'
        Requests    = @('GET /v1.0/identity/conditionalAccess/policies')
        Hint        = ''
        ScriptBlock = {
            $p = @(Get-CaPolicies | Where-Object { $g = @($_.grantControls.builtInControls); $_.state -eq 'enabled' -and @($_.conditions.users.includeRoles | Where-Object { $_ }).Count -gt 0 -and ($g -contains 'compliantDevice' -or $g -contains 'domainJoinedDevice') })
            if ($p.Count) { return New-CheckResult 'Met' ((Format-NameList ($p.displayName) -Noun 'enabled policies require a compliant or hybrid joined device for directory roles') + '.') }
            New-CheckResult 'Not met' 'No enabled policy for directory roles requires a compliant or hybrid joined device.'
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-010'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'No managed device runs Windows 10, which reached end of support.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $windows = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match '^Windows' })
            $win10 = @($windows | Where-Object { $parts = "$($_.osVersion)" -split '\.'; $build = if ($parts.Count -ge 3) { $parts[2] -as [int] } else { $null }; $build -gt 0 -and $build -lt 22000 })
            $activeIds = @{}
            foreach ($d in @(Get-ActiveWindowsDevices)) { $activeIds["$($d.id)"] = $true }
            $activeWin10 = @($win10 | Where-Object { $activeIds.ContainsKey("$($_.id)") }).Count
            $ev = "$($win10.Count) of $($windows.Count) Windows devices run Windows 10 (build below 22000). $activeWin10 of them synced in the last $($script:Thresholds.ActiveDeviceDays) days. Graph does not show Extended Security Updates (ESU) or Long-Term Servicing Channel (LTSC) editions."
            if ($win10.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-011'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'Update rings set quality and feature update deadlines of two days or fewer.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $rings = @(Get-UpdateRings -AssignedOnly)
            if ($rings.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned update ring exists.' }
            $max = [int]$script:Thresholds.UpdateDeadlineDays
            $grace = [int]$script:Thresholds.UpdateGracePeriodDays
            $bad = @($rings | Where-Object {
                    $q = $_.deadlineForQualityUpdatesInDays; $f = $_.deadlineForFeatureUpdatesInDays; $g = $_.deadlineGracePeriodInDays
                    $null -eq $q -or $null -eq $f -or $null -eq $g -or [int]$q -gt $max -or [int]$f -gt $max -or [int]$g -gt $grace
                })
            $text = ($rings | Select-Object -First 10 | ForEach-Object { '{0}: quality {1} d, feature {2} d, grace {3} d' -f $_.displayName, $_.deadlineForQualityUpdatesInDays, $_.deadlineForFeatureUpdatesInDays, $_.deadlineGracePeriodInDays }) -join '; '
            $ev = "$($rings.Count) assigned update rings. $text."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun "rings have an empty deadline or a value above the limit ($max d deadline, $grace d grace)") + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-012'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Update rings stop users pausing Windows updates.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $rings = @(Get-UpdateRings -AssignedOnly)
            if ($rings.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned update ring exists.' }
            $bad = @($rings | Where-Object { "$($_.userPauseAccess)" -ne 'disabled' })
            $ev = "$($rings.Count) assigned update rings."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'rings let users pause updates') + '.') }
            New-CheckResult 'Met' "$ev All rings stop users pausing updates."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-013'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'No update ring stays paused without an approved reason.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $rings = @(Get-UpdateRings -AssignedOnly)
            if ($rings.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned update ring exists.' }
            $paused = @($rings | Where-Object { $_.qualityUpdatesPaused -eq $true -or $_.featureUpdatesPaused -eq $true })
            if ($paused.Count -eq 0) { return New-CheckResult 'Met' "$($rings.Count) assigned update rings. No ring is paused." }
            $text = ($paused | Select-Object -First 5 | ForEach-Object { '{0} (quality paused: {1}, expiry {2}; feature paused: {3}, expiry {4})' -f $_.displayName, [bool]$_.qualityUpdatesPaused, $_.qualityUpdatesPauseExpiryDateTime, [bool]$_.featureUpdatesPaused, $_.featureUpdatesPauseExpiryDateTime }) -join '; '
            New-CheckResult 'Not met' "$($paused.Count) of $($rings.Count) assigned update rings are paused: $text. A person confirms a change record for each pause."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-014'
        Platform    = 'Windows'
        Category    = 'Endpoint Security'
        Title       = 'Tamper protection is on for all Windows devices.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /v1.0/deviceManagement/managedDevices/{id}/windowsProtectionState')
        Hint        = ''
        ScriptBlock = {
            $s = Get-WindowsDeviceSample
            if ($s.Total -eq 0) { return New-CheckResult 'Not applicable' "No Windows device synced in the last $($script:Thresholds.ActiveDeviceDays) days. The check does not apply." }
            $on = 0; $off = 0; $none = 0
            foreach ($d in $s.Devices) {
                $state = Get-DeviceProtectionState -DeviceId $d.id
                if ($null -eq $state -or $null -eq $state.tamperProtectionEnabled) { $none++ }
                elseif ($state.tamperProtectionEnabled -eq $true) { $on++ }
                else { $off++ }
            }
            $target = [double]$script:Thresholds.TamperProtectionPercent
            $pct = [math]::Round(100 * $on / $s.Devices.Count, 1)
            $ev = "$($s.Text) Tamper protection on: $on ($pct %). Off: $off. No data: $none. Target: $target %."
            if ($pct -lt $target) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-015'
        Platform    = 'Windows'
        Category    = 'Endpoint Security'
        Title       = 'The three standard protection ASR rules are in Block mode.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-ConfigPolicyFamily -Family 'endpointSecurityAttackSurfaceReduction' -AssignedOnly)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned attack surface reduction (ASR) policy exists.' }
            $rules = [ordered]@{
                'vulnerable signed drivers'      = 'blockabuseofexploitedvulnerablesigneddrivers_block"'
                'Local Security Authority theft' = 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem_block"'
                'persistence through WMI events' = 'blockpersistencethroughwmieventsubscription_block"'
            }
            $found = @(); $missing = @()
            foreach ($rule in $rules.GetEnumerator()) {
                $hit = @($policies | Where-Object { (Get-PolicySettingsText -PolicyId $_.id) -match [regex]::Escape($rule.Value) })
                if ($hit.Count) { $found += ('{0} in {1}' -f $rule.Key, ((@($hit | ForEach-Object { $_.name }) | Select-Object -First 3) -join ', ')) } else { $missing += $rule.Key }
            }
            $ev = "$($policies.Count) assigned attack surface reduction (ASR) policies. Block mode found: $(if ($found.Count) { $found -join '; ' } else { 'none' })."
            if ($missing.Count) { return New-CheckResult 'Not met' "$ev Rules not in Block mode: $($missing -join ', ')." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-016'
        Platform    = 'Windows'
        Category    = 'Endpoint Security'
        Title       = 'An endpoint detection and response policy is assigned to all Windows devices.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments')
        Hint        = 'Request: GET /beta/deviceManagement/configurationPolicies?$expand=assignments. Find an assigned endpoint detection and response policy whose groups cover all Windows devices. Confirm onboarding in the Defender portal.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-017'
        Platform    = 'Windows'
        Category    = 'Endpoint Security'
        Title       = 'Defender real-time protection is on and signatures are current.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /v1.0/deviceManagement/managedDevices/{id}/windowsProtectionState', 'GET /v1.0/deviceManagement?$select=deviceProtectionOverview')
        Hint        = ''
        ScriptBlock = {
            $s = Get-WindowsDeviceSample
            if ($s.Total -eq 0) { return New-CheckResult 'Not applicable' "No Windows device synced in the last $($script:Thresholds.ActiveDeviceDays) days. The check does not apply." }
            $rtp = 0; $sigOld = 0; $fault = 0; $none = 0
            $okStatus = @('noStatus', 'noStatusFlagsSet')
            foreach ($d in $s.Devices) {
                $state = Get-DeviceProtectionState -DeviceId $d.id
                if ($null -eq $state) { $none++; continue }
                if ($state.realTimeProtectionEnabled -eq $true) { $rtp++ }
                if ($state.signatureUpdateOverdue -ne $false) { $sigOld++ }
                $flags = @("$($state.productStatus)" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $okStatus -notcontains $_ })
                if ($flags.Count) { $fault++ }
            }
            $target = [double]$script:Thresholds.DefenderHealthyPercent
            $rtpPct = [math]::Round(100 * $rtp / $s.Devices.Count, 1)
            $sigPct = [math]::Round(100 * ($s.Devices.Count - $sigOld - $none) / $s.Devices.Count, 1)
            $sigSource = 'the sample'
            $overview = $null
            try { $overview = (Get-GraphObject -Path '/v1.0/deviceManagement?$select=deviceProtectionOverview').deviceProtectionOverview } catch { $overview = $null }
            if ($overview -and [int]$overview.totalReportedDeviceCount -gt 0) {
                $total = [int]$overview.totalReportedDeviceCount
                $sigPct = [math]::Round(100 * ($total - [int]$overview.pendingSignatureUpdateDeviceCount) / $total, 1)
                $sigSource = "the tenant protection overview ($(Format-Count $total) reporting devices)"
            }
            $ev = "$($s.Text) Real-time protection on: $rtpPct %. No data: $none. Current signatures: $sigPct %, from $sigSource. Devices with a product status fault: $fault. Target: $target %."
            if ($rtpPct -lt $target -or $sigPct -lt $target) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-018'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'Windows LAPS manages local administrator passwords and backs them up.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /v1.0/devices?$select=accountEnabled,approximateLastSignInDateTime,trustType,operatingSystem&$top=999', 'GET /beta/policies/deviceRegistrationPolicy')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-ConfigPolicyFamily -Family 'endpointSecurityAccountProtection' -AssignedOnly)
            $laps = @($policies | Where-Object { (Get-PolicySettingsText -PolicyId $_.id) -match 'laps_policies_backupdirectory_[12]"' })
            if ($laps.Count -eq 0) { return New-CheckResult 'Not met' "$($policies.Count) assigned account protection policies. No assigned policy sets the Windows Local Administrator Password Solution (LAPS) backup directory." }
            $toEntra = @($laps | Where-Object { (Get-PolicySettingsText -PolicyId $_.id) -match 'laps_policies_backupdirectory_1"' })
            $entraJoined = @(Get-DirectoryDevices | Where-Object { $_.trustType -eq 'AzureAd' -and $_.accountEnabled -eq $true -and "$($_.operatingSystem)" -match 'Windows' }).Count
            $registration = Get-GraphObject -Path '/beta/policies/deviceRegistrationPolicy'
            $entraLaps = [bool]$registration.localAdminPassword.isEnabled
            $ev = (Format-NameList ($laps.name) -Noun 'assigned policies set the Windows Local Administrator Password Solution (LAPS) backup directory') + ". Policies that back up to Entra ID: $($toEntra.Count). Enabled Entra joined Windows devices: $entraJoined. LAPS on in Entra device settings: $entraLaps."
            if (($entraJoined -gt 0 -and $toEntra.Count -eq 0) -or ($toEntra.Count -gt 0 -and -not $entraLaps)) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-019'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Credential Guard runs on all capable Windows devices.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/managedDevices/{id}?$select=id,hardwareInformation')
        Hint        = ''
        ScriptBlock = {
            $s = Get-WindowsDeviceSample
            if ($s.Total -eq 0) { return New-CheckResult 'Not applicable' "No Windows device synced in the last $($script:Thresholds.ActiveDeviceDays) days. The check does not apply." }
            $gaps = @{}; $capable = 0; $running = 0; $notCapable = 0; $none = 0
            foreach ($d in $s.Devices) {
                $hw = Get-DeviceHardware -DeviceId $d.id
                if ($null -eq $hw) { $none++; continue }
                $cg = "$($hw.deviceGuardLocalSystemAuthorityCredentialGuardState)"
                $hwState = "$($hw.deviceGuardVirtualizationBasedSecurityHardwareRequirementState)"
                if ($cg -eq 'notLicensed' -or ($hwState -and $hwState -ne 'meetHardwareRequirements')) { $notCapable++; continue }
                $capable++
                if ($cg -eq 'running') { $running++ } else { $label = if ($cg) { $cg } else { 'no value' }; $gaps[$label] = 1 + [int]$gaps[$label] }
            }
            $ev = "$($s.Text) Capable devices: $capable. Credential Guard running: $running. Not capable or not licensed: $notCapable. No hardware data: $none."
            if ($capable -gt $running) {
                $gapText = ($gaps.GetEnumerator() | Sort-Object -Property Name | ForEach-Object { '{0}: {1}' -f $_.Key, $_.Value }) -join '; '
                return New-CheckResult 'Not met' "$ev Capable devices without Credential Guard, by state: $gapText."
            }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-020'
        Platform    = 'Windows'
        Category    = 'Endpoint Security'
        Title       = 'An endpoint security firewall policy is assigned to all Windows devices.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-ConfigPolicyFamily -Family 'endpointSecurityFirewall' -AssignedOnly)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned endpoint security firewall policy exists.' }
            $found = @(); $missing = @()
            foreach ($fwProfile in 'domain', 'private', 'public') {
                $pattern = '{0}profile_enablefirewall_true"' -f $fwProfile
                $hit = @($policies | Where-Object { (Get-PolicySettingsText -PolicyId $_.id) -match $pattern })
                if ($hit.Count) { $found += $fwProfile } else { $missing += $fwProfile }
            }
            $targets = @($policies | ForEach-Object { (Get-AssignmentScope $_).Include } | ForEach-Object { if ($_ -like 'group:*') { 'groups' } else { $_ } } | Sort-Object -Unique)
            $ev = (Format-NameList ($policies.name) -Noun 'assigned firewall policies') + ". Profiles turned on: $(if ($found.Count) { $found -join ', ' } else { 'none' }). Assignment targets: $($targets -join ', ')."
            if ($missing.Count) { return New-CheckResult 'Not met' "$ev Profiles not turned on: $($missing -join ', ')." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-021'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'App Control for Business restricts execution on workstations.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = 'Request: GET /beta/deviceManagement/configurationPolicies?$expand=assignments. Find an assigned App Control policy or an ApplicationControl OMA-URI, and confirm enforce mode in the policy content.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-022'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'ASR blocks Win32 API calls from Office macros.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-ConfigPolicyFamily -Family 'endpointSecurityAttackSurfaceReduction' -AssignedOnly)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned attack surface reduction (ASR) policy exists.' }
            $hit = @($policies | Where-Object { (Get-PolicySettingsText -PolicyId $_.id) -match 'blockwin32apicallsfromofficemacros_block"' })
            $ev = "$($policies.Count) assigned attack surface reduction (ASR) policies."
            if ($hit.Count) { return New-CheckResult 'Met' ("$ev " + (Format-NameList ($hit.name) -Noun 'policies block Win32 API calls from Office macros') + '.') }
            New-CheckResult 'Not met' "$ev No assigned policy sets the Win32 API calls from Office macros rule to Block."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-023'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'Office macro hardening blocks macros from the internet for all Office users.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            $apps = [ordered]@{ Word = 'word16v2'; Excel = 'excel16v2'; PowerPoint = 'ppt16v2'; Visio = 'visio16v2'; Access = 'access16v2' }
            $covered = @{}
            $matched = @()
            foreach ($p in @(Get-ConfigurationPolicies | Where-Object { "$($_.platforms)" -match 'windows' -and (Test-IsAssigned $_) })) {
                $t = Get-PolicySettingsText -PolicyId $p.id
                if ($t -notmatch 'block(macro|content)executionfrominternet') { continue }
                $hit = $false
                foreach ($app in $apps.GetEnumerator()) {
                    if ($t -match ('{0}[^"]*block(macro|content)executionfrominternet_1"' -f $app.Value)) { $covered[$app.Key] = $true; $hit = $true }
                }
                if ($hit) { $matched += $p.name }
            }
            $coveredText = @($apps.Keys | Where-Object { $covered.ContainsKey($_) }) -join ', '
            $missing = @(@('Word', 'Excel', 'PowerPoint') | Where-Object { -not $covered.ContainsKey($_) })
            $ev = (Format-NameList $matched -Noun 'assigned policies block macros from the internet') + ". Office apps covered: $(if ($coveredText) { $coveredText } else { 'none' })."
            if ($missing.Count) { return New-CheckResult 'Not met' "$ev Apps not covered: $($missing -join ', ')." }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-024'
        Platform    = 'Base'
        Category    = 'Compliance'
        Title       = 'The compliance status validity period is 30 days or less.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement?$select=settings')
        Hint        = ''
        ScriptBlock = {
            $dmSettings = Get-DmSettings
            if ($null -eq $dmSettings) { throw 'The deviceManagement settings object was not returned.' }
            $days = if ($null -ne $dmSettings.deviceComplianceCheckinThresholdDays) { [int]$dmSettings.deviceComplianceCheckinThresholdDays } else { 30 }
            $max = [int]$script:Thresholds.ComplianceValidityDays
            $ev = "The compliance status validity period is $days days. Maximum: $max days."
            if ([int]$days -le $max) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-025'
        Platform    = 'All'
        Category    = 'Compliance'
        Title       = 'The grace period before a device is marked noncompliant is short and agreed.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments', 'GET /beta/deviceManagement/deviceCompliancePolicies?$expand=scheduledActionsForRule($expand=scheduledActionConfigurations)')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-CompliancePolicies | Where-Object { Test-IsAssigned $_ })
            if ($policies.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned compliance policy exists.' }
            $actions = Get-ComplianceActions
            $max = [int]$script:Thresholds.ComplianceGraceHours
            $bad = @()
            foreach ($p in $policies) {
                $block = @($actions["$($p.id)"] | Where-Object { $_.actionType -eq 'block' })
                if ($block.Count -eq 0) { $bad += ('{0} (no block action)' -f $p.displayName); continue }
                $hours = [int]($block | Measure-Object -Property gracePeriodHours -Maximum).Maximum
                if ($hours -gt $max) { $bad += ('{0} ({1} h)' -f $p.displayName, $hours) }
            }
            $ev = "$($policies.Count) assigned compliance policies. Maximum grace period: $max hours."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'policies are above the limit') + '. A documented exception can apply.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-026'
        Platform    = 'All'
        Category    = 'Compliance'
        Title       = 'Compliance policies notify users and add long-term noncompliant devices to the retire list.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments', 'GET /beta/deviceManagement/deviceCompliancePolicies?$expand=scheduledActionsForRule($expand=scheduledActionConfigurations)')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-CompliancePolicies | Where-Object { Test-IsAssigned $_ })
            if ($policies.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned compliance policy exists.' }
            $actions = Get-ComplianceActions
            $noNotify = @(); $noRetire = @()
            foreach ($p in $policies) {
                $list = @($actions["$($p.id)"])
                $notify = @($list | Where-Object { $_.actionType -eq 'notification' -and $_.notificationTemplateId -and "$($_.notificationTemplateId)" -ne '00000000-0000-0000-0000-000000000000' })
                if ($notify.Count -eq 0) { $noNotify += $p.displayName }
                if (@($list | Where-Object { $_.actionType -eq 'retire' }).Count -eq 0) { $noRetire += $p.displayName }
            }
            $ev = "$($policies.Count) assigned compliance policies. " + (Format-NameList $noNotify -Noun 'policies without a notification action') + '. ' + (Format-NameList $noRetire -Noun 'policies without a retire action') + '.'
            if ($noNotify.Count -or $noRetire.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-027'
        Platform    = 'Windows'
        Category    = 'Compliance'
        Title       = 'Windows compliance requires Secure Boot and code integrity.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $w = @(Get-AssignedWindowsCompliance)
            if ($w.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned Windows compliance policy exists.' }
            $bad = @($w | Where-Object { $_.secureBootEnabled -ne $true -or $_.codeIntegrityEnabled -ne $true })
            $ev = "$($w.Count) assigned Windows compliance policies."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'policies do not require both Secure Boot and code integrity') + '.') }
            New-CheckResult 'Met' "$ev All policies require Secure Boot and code integrity."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-028'
        Platform    = 'Windows'
        Category    = 'Compliance'
        Title       = 'Windows compliance requires Defender antimalware, real-time protection, current signatures and firewall.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceCompliancePolicies?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $w = @(Get-AssignedWindowsCompliance)
            if ($w.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned Windows compliance policy exists.' }
            $props = @('defenderEnabled', 'rtpEnabled', 'signatureOutOfDate', 'activeFirewallRequired')
            $full = @($w | Where-Object { $o = $_; @($props | Where-Object { $o.$_ -ne $true }).Count -eq 0 })
            $missing = @($props | Where-Object { $prop = $_; @($w | Where-Object { $_.$prop -eq $true }).Count -eq 0 })
            $ev = "$($w.Count) assigned Windows compliance policies. " + (Format-NameList ($full.displayName) -Noun 'policies require all four Defender and firewall settings') + '.'
            if ($full.Count) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' "$ev Settings that no assigned policy requires: $(if ($missing.Count) { $missing -join ', ' } else { 'none' })."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-029'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'App protection requires a PIN with a strong length and limited retries.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $minLength = [int]$script:Thresholds.AppPinMinimumLength
            $maxRetries = [int]$script:Thresholds.AppPinMaximumRetries
            $bad = @($policies | Where-Object { $_.pinRequired -ne $true -or [int]$_.minimumPinLength -lt $minLength -or $_.simplePinBlocked -ne $true -or [int]$_.maximumPinRetries -gt $maxRetries })
            $levels = ($policies | Group-Object { if ($_.targetedAppManagementLevels) { "$($_.targetedAppManagementLevels)" } else { 'unspecified' } } | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Count }) -join '; '
            $ev = "$($policies.Count) assigned iOS and Android policies. Target levels: $levels. Rule: PIN required, $minLength characters or more, simple PIN blocked, $maxRetries retries or fewer."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'policies fail the PIN rule') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-030'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'App protection blocks backup and ''Save as'' to unmanaged locations.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $allowed = @('oneDriveForBusiness', 'sharePoint', 'photoLibrary')
            $bad = @($policies | Where-Object { $_.dataBackupBlocked -ne $true -or $_.saveAsBlocked -ne $true -or @($_.allowedDataStorageLocations | Where-Object { $_ -and $allowed -notcontains "$_" }).Count })
            $ev = "$($policies.Count) assigned iOS and Android policies."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'policies allow backup, Save As or an unmanaged storage location') + '.') }
            New-CheckResult 'Met' "$ev All policies block backup and Save As to unmanaged locations."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-031'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'App protection blocks access after 7 days offline and wipes after 30 days.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $accessMax = [int]$script:Thresholds.AppOfflineAccessCheckMinutes
            $wipeMax = [int]$script:Thresholds.AppOfflineWipeDays
            $bad = @()
            foreach ($p in $policies) {
                $access = ConvertFrom-IsoDuration $p.periodOfflineBeforeAccessCheck
                $wipe = ConvertFrom-IsoDuration $p.periodOfflineBeforeWipeIsEnforced
                if ($null -eq $access -or $null -eq $wipe -or $access.TotalMinutes -gt $accessMax -or $wipe.TotalDays -gt $wipeMax) {
                    $bad += ('{0} (access check {1}, wipe {2})' -f $p.displayName, $p.periodOfflineBeforeAccessCheck, $p.periodOfflineBeforeWipeIsEnforced)
                }
            }
            $ev = "$($policies.Count) assigned iOS and Android policies. Limits: access check $accessMax minutes, wipe $wipeMax days."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'policies are above a limit') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-032'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'App protection conditional launch blocks jailbroken and rooted devices.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $bad = @($policies | Where-Object { $_.deviceComplianceRequired -ne $true })
            $ev = "$($policies.Count) assigned iOS and Android policies."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'policies do not block jailbroken or rooted devices') + '.') }
            New-CheckResult 'Met' "$ev All policies block jailbroken and rooted devices."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-033'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'App protection sets a minimum OS version and Android patch level.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $ios = @($policies | Where-Object { $_.Os -eq 'ios' })
            $android = @($policies | Where-Object { $_.Os -eq 'android' })
            $majors = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match 'iOS|iPadOS' } | ForEach-Object { ("$($_.osVersion)" -split '\.')[0] -as [int] } | Where-Object { $_ })
            $current = if ($majors.Count) { [int]($majors | Measure-Object -Maximum).Maximum } else { $null }
            $floor = if ($current) { $current - [int]$script:Thresholds.IosVersionsBehind } else { $null }
            $bad = @()
            foreach ($p in $ios) {
                $v = "$($p.minimumRequiredOsVersion)"
                $major = ($v -split '\.')[0] -as [int]
                if (-not $v) { $bad += ('{0} (iOS minimum not set)' -f $p.displayName) }
                elseif ($floor -and $major -lt $floor) { $bad += ('{0} (iOS minimum {1})' -f $p.displayName, $v) }
            }
            foreach ($p in $android) {
                if (-not $p.minimumRequiredOsVersion -or -not $p.minimumRequiredPatchVersion) { $bad += ('{0} (Android minimum version or patch level not set)' -f $p.displayName) }
            }
            $ev = "$($ios.Count) iOS and $($android.Count) Android assigned policies. Newest iOS major version on enrolled devices: $(if ($current) { $current } else { 'not known, so only empty values fail' })."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'policies fail') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-034'
        Platform    = 'Android'
        Category    = 'App Protection'
        Title       = 'Android app protection blocks screen capture of organisational data.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection -Os android)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned Android app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $bad = @($policies | Where-Object { $_.screenCaptureBlocked -ne $true })
            $ev = "$($policies.Count) assigned Android policies."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'policies allow screen capture') + '.') }
            New-CheckResult 'Met' "$ev All policies block screen capture."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-035'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'App protection policies are assigned and include the core Microsoft apps.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/iosManagedAppProtections/{id}/apps', 'GET /beta/deviceAppManagement/androidManagedAppProtections/{id}/apps')
        Hint        = ''
        ScriptBlock = {
            $core = @{
                ios     = [ordered]@{ Outlook = 'com.microsoft.office.outlook'; Teams = 'com.microsoft.skype.teams'; OneDrive = 'com.microsoft.skydrive'; Edge = 'com.microsoft.msedge'; Word = 'com.microsoft.office.word'; Excel = 'com.microsoft.office.excel'; PowerPoint = 'com.microsoft.office.powerpoint' }
                android = [ordered]@{ Outlook = 'com.microsoft.office.outlook'; Teams = 'com.microsoft.teams'; OneDrive = 'com.microsoft.skydrive'; Edge = 'com.microsoft.emmx'; Word = 'com.microsoft.office.word'; Excel = 'com.microsoft.office.excel'; PowerPoint = 'com.microsoft.office.powerpoint' }
            }
            $broad = @('allCoreMicrosoftApps', 'allMicrosoftApps', 'allApps')
            $issues = @(); $parts = @(); $total = 0
            foreach ($os in 'ios', 'android') {
                $list = @(Get-AppProtectionPolicies -Os $os)
                $total += $list.Count
                $assigned = @($list | Where-Object { Test-IsAssigned $_ })
                $unassigned = $list.Count - $assigned.Count
                if ($assigned.Count -eq 0) { $issues += ('{0}: no assigned policy' -f $os); $parts += ('{0}: {1} policies, 0 assigned' -f $os, $list.Count); continue }
                $noApps = @($assigned | Where-Object { $null -ne $_.deployedAppCount -and [int]$_.deployedAppCount -eq 0 })
                if ($noApps.Count) { $issues += (Format-NameList ($noApps.displayName) -Noun ('{0} policies with no deployed app' -f $os)) }
                $covered = @{}
                foreach ($p in $assigned) {
                    if ($broad -contains "$($p.appGroupType)") { foreach ($name in $core[$os].Keys) { $covered[$name] = $true }; continue }
                    $ids = @(Get-AppProtectionAppIds -Os $os -PolicyId $p.id)
                    foreach ($name in $core[$os].Keys) { if ($ids -contains $core[$os][$name]) { $covered[$name] = $true } }
                }
                $missing = @($core[$os].Keys | Where-Object { -not $covered.ContainsKey($_) })
                if ($missing.Count) { $issues += ('{0}: core apps not protected: {1}' -f $os, ($missing -join ', ')) }
                $parts += ('{0}: {1} policies, {2} assigned, {3} not assigned' -f $os, $list.Count, $assigned.Count, $unassigned)
            }
            if ($total -eq 0) { return New-CheckResult 'Not met' 'No iOS or Android app protection policy exists.' }
            $ev = ($parts -join '; ') + '.'
            if ($issues.Count) { return New-CheckResult 'Not met' ("$ev " + ($issues -join '. ') + '.') }
            New-CheckResult 'Met' "$ev The assigned policies protect the core Microsoft apps."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-036'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'Managed-app assignment filters separate personal-device policies from enrolled-device policies.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/assignmentFilters')
        Hint        = 'Request: GET /beta/deviceManagement/assignmentFilters. Find filters with management type apps that app protection policies use, and review each rule.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-037'
        Platform    = 'iOS/iPadOS'
        Category    = 'Tenant administration'
        Title       = 'The Apple MDM push certificate is valid for more than 30 days.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/applePushNotificationCertificate')
        Hint        = ''
        ScriptBlock = {
            $apns = Get-GraphObject -Path '/beta/deviceManagement/applePushNotificationCertificate' -AllowNotFound
            $expiry = if ($apns) { ConvertTo-UtcDate $apns.expirationDateTime } else { $null }
            if (-not $expiry) { return New-CheckResult 'Not applicable' 'No Apple mobile device management (MDM) push certificate is set up. The check does not apply.' }
            $days = [int][math]::Floor(($expiry - [datetime]::UtcNow).TotalDays)
            $warn = [int]$script:Thresholds.ExpiryWarningDays
            $ev = "The Apple mobile device management (MDM) push certificate expires in $days days. Minimum: $warn days. A person confirms that the Apple ID is a shared company mailbox."
            if ($days -gt $warn) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-038'
        Platform    = 'iOS/iPadOS'
        Category    = 'Tenant administration'
        Title       = 'Automated Device Enrollment tokens are valid and sync successfully.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/depOnboardingSettings')
        Hint        = ''
        ScriptBlock = {
            $tokens = @(Get-GraphCollection -Path '/beta/deviceManagement/depOnboardingSettings' -AllowNotFound)
            if ($tokens.Count -eq 0) { return New-CheckResult 'Not applicable' 'No Automated Device Enrollment (ADE) token exists. The check does not apply.' }
            $now = [datetime]::UtcNow
            $warn = [int]$script:Thresholds.ExpiryWarningDays
            $syncDays = [int]$script:Thresholds.TokenSyncMaxAgeDays
            $expiring = @($tokens | Where-Object { $e = ConvertTo-UtcDate $_.tokenExpirationDateTime; -not $e -or $e -le $now.AddDays($warn) }).Count
            $stale = @($tokens | Where-Object { $d = ConvertTo-UtcDate $_.lastSuccessfulSyncDateTime; -not $d -or $d -lt $now.AddDays(-$syncDays) }).Count
            $errors = @($tokens | Where-Object { [int]$_.lastSyncErrorCode -ne 0 }).Count
            $failed = @($tokens | Where-Object { $e = ConvertTo-UtcDate $_.tokenExpirationDateTime; $d = ConvertTo-UtcDate $_.lastSuccessfulSyncDateTime; -not $e -or $e -le $now.AddDays($warn) -or -not $d -or $d -lt $now.AddDays(-$syncDays) -or [int]$_.lastSyncErrorCode -ne 0 }).Count
            $ev = "$($tokens.Count) Automated Device Enrollment (ADE) tokens. $failed fail a condition. Expire within $warn days: $expiring. No successful sync in $syncDays days: $stale. Sync error code: $errors."
            if ($failed) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-039'
        Platform    = 'iOS/iPadOS'
        Category    = 'Tenant administration'
        Title       = 'Apple Volume Purchase Program tokens are valid and app sync works.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/vppTokens')
        Hint        = ''
        ScriptBlock = {
            $tokens = @(Get-GraphCollection -Path '/beta/deviceAppManagement/vppTokens' -AllowNotFound)
            if ($tokens.Count -eq 0) { return New-CheckResult 'Not applicable' 'No Apple Volume Purchase Program (VPP) token exists. The check does not apply.' }
            $now = [datetime]::UtcNow
            $warn = [int]$script:Thresholds.ExpiryWarningDays
            $notValid = @($tokens | Where-Object { "$($_.state)" -ne 'valid' }).Count
            $expiring = @($tokens | Where-Object { $e = ConvertTo-UtcDate $_.expirationDateTime; -not $e -or $e -le $now.AddDays($warn) }).Count
            $syncFailed = @($tokens | Where-Object { "$($_.lastSyncStatus)" -eq 'failed' }).Count
            $failed = @($tokens | Where-Object { $e = ConvertTo-UtcDate $_.expirationDateTime; "$($_.state)" -ne 'valid' -or -not $e -or $e -le $now.AddDays($warn) -or "$($_.lastSyncStatus)" -eq 'failed' }).Count
            $ev = "$($tokens.Count) Volume Purchase Program (VPP) tokens. $failed fail a condition. Not valid: $notValid. Expire within $warn days: $expiring. Last app sync failed: $syncFailed."
            if ($failed) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-040'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'The Windows Hello for Business enrolment policy is enabled and requires a TPM.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $whfb = @(Get-EnrollmentConfigurations | Where-Object { (Get-ShortType $_) -eq 'deviceEnrollmentWindowsHelloForBusinessConfiguration' })
            $default = $whfb | Where-Object { $_.priority -eq 0 -or "$($_.deviceEnrollmentConfigurationType)" -like 'default*' } | Select-Object -First 1
            if (-not $default) { throw 'The tenant-wide Windows Hello for Business enrolment policy was not returned.' }
            $min = [int]$script:Thresholds.WhfbPinMinimumLength
            $ev = "Tenant-wide policy state: $($default.state). Trusted Platform Module (TPM) required: $([bool]$default.securityDeviceRequired). Minimum PIN length: $($default.pinMinimumLength). Required minimum: $min."
            $weak = @($whfb | Where-Object { "$($_.id)" -ne "$($default.id)" -and (Test-IsAssigned $_) -and "$($_.state)" -eq 'enabled' -and ($_.securityDeviceRequired -ne $true -or [int]$_.pinMinimumLength -lt $min) })
            if ($weak.Count) { $ev += ' ' + (Format-NameList ($weak.displayName) -Noun 'assigned policies do not require a TPM or allow a shorter PIN') + '.' }
            if ("$($default.state)" -eq 'enabled' -and $default.securityDeviceRequired -eq $true -and [int]$default.pinMinimumLength -ge $min -and $weak.Count -eq 0) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-041'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Security baseline profiles use the latest baseline version.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicyTemplates', 'GET /beta/deviceManagement/intents', 'GET /beta/deviceManagement/templates')
        Hint        = ''
        ScriptBlock = {
            $templates = @(Get-GraphCollection -Path '/beta/deviceManagement/configurationPolicyTemplates' | Where-Object { "$($_.templateFamily)" -eq 'baseline' })
            $state = @{}
            foreach ($t in $templates) { $state["$($t.id)"] = "$($t.lifecycleState)" }
            $policies = @(Get-ConfigPolicyFamily -Family 'baseline' -AssignedOnly)
            $legacy = Get-TemplateMap
            $intents = @(Get-Intents | Where-Object { $_.isAssigned -eq $true -and $legacy.ContainsKey("$($_.templateId)") -and "$($legacy["$($_.templateId)"].templateType)" -match 'Baseline$' })
            if ($policies.Count + $intents.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned security baseline exists.' }
            $old = @($policies | ForEach-Object {
                    $s = $state["$($_.templateReference.templateId)"]
                    if ($s -ne 'active') { '{0} ({1} {2}: {3})' -f $_.name, $_.templateReference.templateDisplayName, $_.templateReference.templateDisplayVersion, $(if ($s) { $s } else { 'template not found' }) }
                })
            $oldIntents = @($intents | Where-Object { $legacy["$($_.templateId)"].isDeprecated -eq $true } | ForEach-Object { $_.displayName })
            $ev = "$($policies.Count) assigned settings catalog baselines. $($intents.Count) assigned baselines in the older intents format. $($templates.Count) baseline templates read."
            if ($old.Count) { $ev += ' ' + (Format-NameList $old -Noun 'baselines use a template that is not active') + '.' }
            if ($oldIntents.Count) { $ev += ' ' + (Format-NameList $oldIntents -Noun 'older-format baselines use a deprecated template') + '.' }
            elseif ($intents.Count) { $ev += ' ' + (Format-NameList ($intents.displayName) -Noun 'older-format baselines to move to the settings catalog') + '.' }
            if ($old.Count -or $oldIntents.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-042'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'The Microsoft Edge security baseline is assigned to Windows devices.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/intents', 'GET /beta/deviceManagement/templates')
        Hint        = ''
        ScriptBlock = {
            $edge = @(Get-ConfigPolicyFamily -Family 'baseline' -AssignedOnly | Where-Object { "$($_.templateReference.templateDisplayName)" -match 'Microsoft Edge' } | ForEach-Object { $_.name })
            $legacy = Get-TemplateMap
            $edgeIntents = @(Get-Intents | Where-Object { $_.isAssigned -eq $true -and $legacy.ContainsKey("$($_.templateId)") -and "$($legacy["$($_.templateId)"].templateType)" -eq 'microsoftEdgeSecurityBaseline' } | ForEach-Object { $_.displayName })
            $names = @($edge) + @($edgeIntents)
            if ($names.Count) { return New-CheckResult 'Met' ((Format-NameList $names -Noun 'assigned Microsoft Edge security baselines') + '.') }
            New-CheckResult 'Not met' 'No assigned Microsoft Edge security baseline exists.'
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-043'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Deprecated Windows templates are replaced by settings catalog policies.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/groupPolicyConfigurations?$expand=assignments', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $gp = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/groupPolicyConfigurations' | Where-Object { Test-IsAssigned $_ })
            $windows = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -match '^windows' -and (Test-IsAssigned $_) })
            $restrictions = @($windows | Where-Object { (Get-ShortType $_) -eq 'windows10GeneralConfiguration' })
            $byType = ($windows | Group-Object { Get-ShortType $_ } | Sort-Object -Property Count -Descending | Select-Object -First 6 | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Count }) -join '; '
            $ev = "Assigned Administrative Templates profiles: $($gp.Count). Assigned device restriction profiles: $($restrictions.Count). Assigned Windows template profiles by type: $(if ($byType) { $byType } else { 'none' })."
            if ($gp.Count -or $restrictions.Count) {
                $names = @($gp | ForEach-Object { $_.displayName }) + @($restrictions | ForEach-Object { $_.displayName })
                return New-CheckResult 'Not met' ("$ev " + (Format-NameList $names -Noun 'migration candidates') + '.')
            }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-044'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Each point-of-sale kiosk device group has one assigned kiosk configuration.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            if (@((Get-KioskContext).Configs).Count -eq 0) { return New-CheckResult 'Not applicable' 'No kiosk configuration exists. The check does not apply.' }
            $k = Get-KioskContext
            $counts = @{}
            foreach ($c in @($k.Configs)) { foreach ($key in @($c.Scope.Include | Where-Object { $_ -ne 'AllUsers' })) { $counts[$key] = 1 + [int]$counts[$key] } }
            $allDevices = [int]$counts['AllDevices']
            $multi = @($counts.Keys | Where-Object { $_ -ne 'AllDevices' -and ([int]$counts[$_] + $allDevices) -gt 1 })
            if ($allDevices -gt 1) { $multi += 'AllDevices' }
            $multiNames = @($k.Configs | Where-Object { @($_.Scope.Include | Where-Object { $multi -contains $_ -or ($_ -eq 'AllDevices' -and $multi.Count) }).Count } | ForEach-Object { $_.Name })
            $unassigned = @($k.Configs | Where-Object { @($_.Scope.Include).Count -eq 0 }).Count
            $ev = "$(@($k.Configs).Count) kiosk configurations. $unassigned are not assigned. Kiosk assignment targets: $($counts.Keys.Count). Targets with more than one kiosk configuration: $($multi.Count)."
            if ($multi.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $multiNames -Noun 'kiosk configurations share a target') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-045'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Browser kiosks use Microsoft Edge kiosk mode, not Kiosk Browser or Edge Legacy.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsKioskConfiguration' })
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not applicable' 'No Windows kiosk profile exists. The check does not apply.' }
            $bad = @()
            foreach ($p in $profiles) {
                $reasons = @()
                if ($p.kioskBrowserDefaultUrl) { $reasons += 'Kiosk Browser default URL set' }
                $appsText = @($p.kioskProfiles) | ConvertTo-Json -Depth 20 -Compress
                if ("$appsText" -match 'Microsoft\.KioskBrowser') { $reasons += 'Kiosk Browser app' }
                if ("$appsText" -match 'Microsoft\.MicrosoftEdge_8wekyb3d8bbwe!MicrosoftEdge') { $reasons += 'Microsoft Edge Legacy app' }
                if ($reasons.Count) { $bad += ('{0} ({1})' -f $p.displayName, ($reasons -join ', ')) }
            }
            $ev = "$($profiles.Count) Windows kiosk profiles."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'profiles use Kiosk Browser or Edge Legacy') + '.') }
            New-CheckResult 'Met' "$ev No profile uses Kiosk Browser or Microsoft Edge Legacy."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-046'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Kiosks that run a desktop POS app use Shell Launcher on Enterprise or Education.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/managedDevices/{id}?$select=id,hardwareInformation')
        Hint        = 'Request: GET /beta/deviceManagement/managedDevices/{id}?$select=id,hardwareInformation. For each device with a Shell Launcher profile, confirm that operatingSystemEdition contains Enterprise or Education.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-047'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Kiosk devices use a self-deploying Autopilot profile and have TPM 2.0.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /v1.0/groups/{id}/transitiveMembers/microsoft.graph.device?$select=deviceId&$top=999', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/managedDevices/{id}?$select=id,hardwareInformation')
        Hint        = ''
        ScriptBlock = {
            if (@((Get-KioskContext).Configs).Count -eq 0) { return New-CheckResult 'Not applicable' 'No kiosk configuration exists. The check does not apply.' }
            $k = Get-KioskContext
            $profiles = @(Get-AutopilotProfiles | Where-Object { (Test-IsAssigned $_) -and (Test-ScopeOverlap -A (Get-AssignmentScope $_).Include -B $k.GroupKeys) })
            $notShared = @($profiles | Where-Object { (Get-OobeValue -AutopilotProfile $_ -Name 'deviceUsageType') -ne 'shared' })
            $s = Get-WindowsDeviceSample -Devices (Get-KioskDevices) -Label 'active Windows kiosk devices'
            $tpm2 = 0; $other = 0; $none = 0
            foreach ($d in $s.Devices) {
                $hw = Get-DeviceHardware -DeviceId $d.id
                $tpm = if ($hw) { "$($hw.tpmSpecificationVersion)".Trim() } else { '' }
                if (-not $tpm) { $none++ } elseif ($tpm -like '2.0*') { $tpm2++ } else { $other++ }
            }
            $ev = "$($profiles.Count) assigned Autopilot profiles target kiosk groups. " + (Format-NameList ($notShared.displayName) -Noun 'of them are not self-deploying') + ". $($s.Text) Trusted Platform Module (TPM) 2.0: $tpm2. Other TPM version: $other. No TPM data: $none."
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not met' "$ev No Autopilot profile targets a kiosk group." }
            if ($notShared.Count -or $other -or $none) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-048'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Kiosk auto-logon accounts are standard users, not local administrators.'
        Automation  = 'Manual'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = 'Request: GET /beta/deviceManagement/configurationPolicies/{id}/settings. Find LocalUsersAndGroups settings that add the kiosk account to Administrators, then check one kiosk device.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-049'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'The ESP for auto-logon kiosks does not install quality updates during OOBE.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            if (@((Get-KioskContext).Configs).Count -eq 0) { return New-CheckResult 'Not applicable' 'No kiosk configuration exists. The check does not apply.' }
            $k = Get-KioskContext
            $esp = @(Get-EspProfiles)
            $kioskEsp = @($esp | Where-Object { -not $_.IsDefault -and (Test-ScopeOverlap -A $_.Scope.Include -B $k.GroupKeys) })
            $scopeText = 'assigned to kiosk groups'
            if ($kioskEsp.Count -eq 0) { $kioskEsp = @($esp | Where-Object { $_.IsDefault }); $scopeText = 'the default ESP, because no assigned ESP targets a kiosk group' }
            $bad = @($kioskEsp | Where-Object { $_.Object.installQualityUpdates -eq $true })
            $ev = "Enrollment Status Page (ESP) profiles checked: $($kioskEsp.Count) ($scopeText)."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.Name) -Noun 'ESP profiles install quality updates during the out-of-box experience (OOBE)') + '.') }
            New-CheckResult 'Met' "$ev No kiosk ESP profile installs quality updates during the out-of-box experience (OOBE)."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-050'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Kiosk profiles set a daily maintenance window for app restarts.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsKioskConfiguration' })
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not applicable' 'No Windows kiosk profile exists. The check does not apply.' }
            $bad = @(); $times = @()
            foreach ($p in $profiles) {
                $schedule = $p.windowsKioskForceUpdateSchedule
                if (-not $schedule -or "$($schedule.recurrence)" -ne 'daily') {
                    $bad += ('{0} (recurrence: {1})' -f $p.displayName, $(if ($schedule -and $schedule.recurrence) { $schedule.recurrence } else { 'not set' }))
                } else {
                    $start = ConvertTo-UtcDate $schedule.startDateTime
                    $times += ('{0} at {1}' -f $p.displayName, $(if ($start) { $start.ToString('HH:mm') + ' UTC' } else { 'an unknown time' }))
                }
            }
            $ev = "$($profiles.Count) kiosk profiles. Daily schedules: $(if ($times.Count) { $times -join '; ' } else { 'none' }). A person confirms that the start times are outside trading hours."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'profiles have no daily maintenance window') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-051'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Shared PCs delete cached accounts and control local storage.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            $spc = @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'sharedPCConfiguration' -and (Test-IsAssigned $_) })
            $sc = @(Find-SettingsPolicies -Pattern 'device_vendor_msft_sharedpc_')
            if ($spc.Count + $sc.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned shared PC configuration exists. The check does not apply.' }
            $bad = @()
            foreach ($c in $spc) {
                $r = @()
                if ($c.enabled -ne $true) { $r += 'shared PC mode off' }
                if ($c.disableAccountManager -eq $true -or -not $c.accountManagerPolicy.accountDeletionPolicy) { $r += 'no account deletion policy' }
                if ($c.allowLocalStorage -eq $true -or "$($c.localStorage)" -eq 'enabled') { $r += 'local storage allowed' }
                if ($r.Count) { $bad += ('{0} ({1})' -f $c.displayName, ($r -join ', ')) }
            }
            foreach ($p in $sc) {
                $t = Get-PolicySettingsText -PolicyId $p.id
                $r = @()
                if ($t -notmatch 'sharedpc_enablesharedpcmode[a-z]*_true"') { $r += 'shared PC mode not set' }
                if ($t -notmatch 'sharedpc_deletionpolicy') { $r += 'no account deletion policy' }
                if ($t -notmatch 'sharedpc_restrictlocalstorage_true"') { $r += 'local storage not restricted' }
                if ($r.Count) { $bad += ('{0} ({1})' -f $p.name, ($r -join ', ')) }
            }
            $ev = "$($spc.Count) assigned shared PC profiles. $($sc.Count) assigned settings catalog policies with SharedPC settings."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'policies fail') + '. Local storage is acceptable only with a documented business need.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-052'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Microsoft 365 Apps on shared devices use shared computer activation.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = 'Request: GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments. Confirm that the officeSuiteApp for shared device groups sets useSharedComputerActivation to true.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-053'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'The ESP installs Windows quality updates on user devices during OOBE.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $k = Get-KioskContext
            $kioskKeys = @($k.GroupKeys)
            $userEsp = @(Get-EspProfiles | Where-Object { $inc = @($_.Scope.Include); $_.IsDefault -or $inc.Count -eq 0 -or @($inc | Where-Object { $_ -eq 'AllDevices' -or $kioskKeys -notcontains $_ }).Count -gt 0 })
            $bad = @($userEsp | Where-Object { $_.Object.installQualityUpdates -ne $true })
            $ev = "$($userEsp.Count) default or assigned Enrollment Status Page (ESP) profiles for user devices. ESP profiles that target only kiosk groups are not counted."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.Name) -Noun 'ESP profiles do not install quality updates during the out-of-box experience (OOBE)') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-054'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'The ESP lets users collect logs when installation fails.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $esp = @(Get-EspProfiles)
            $bad = @($esp | Where-Object { $_.Object.allowLogCollectionOnInstallFailure -ne $true })
            $ev = "$($esp.Count) default or assigned Enrollment Status Page (ESP) profiles."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.Name) -Noun 'ESP profiles do not let users collect logs') + '.') }
            New-CheckResult 'Met' "$ev All ESP profiles let users collect logs."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-055'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'The ESP blocks only on a short list of critical apps.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $esp = @(Get-EspProfiles | Where-Object { $_.Object.showInstallationProgress -eq $true })
            if ($esp.Count -eq 0) { return New-CheckResult 'Met' 'No default or assigned Enrollment Status Page (ESP) profile shows installation progress. No ESP blocks on apps.' }
            $max = [int]$script:Thresholds.EspMaxBlockingApps
            $bad = @()
            foreach ($e in $esp) {
                $n = @($e.Object.selectedMobileAppIds | Where-Object { $_ }).Count
                if ($n -eq 0) { $bad += ('{0} (blocks on all required apps)' -f $e.Name) }
                elseif ($n -gt $max) { $bad += ('{0} ({1} apps)' -f $e.Name, $n) }
            }
            $ev = "$($esp.Count) Enrollment Status Page (ESP) profiles show installation progress. Maximum blocking apps: $max."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'ESP profiles fail') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-056'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'The ESP does not track the Microsoft 365 Apps app type.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $office = @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -eq 'officeSuiteApp' })
            $ids = @($office | ForEach-Object { "$($_.id)" })
            $esp = @(Get-EspProfiles)
            $bad = @($esp | Where-Object { @($_.Object.selectedMobileAppIds | Where-Object { $ids -contains "$_" }).Count })
            $ev = "$($office.Count) assigned Microsoft 365 Apps (officeSuiteApp) objects. $($esp.Count) Enrollment Status Page (ESP) profiles checked."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.Name) -Noun 'ESP profiles track the officeSuiteApp type') + '.') }
            New-CheckResult 'Met' "$ev No ESP profile tracks the officeSuiteApp type."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-057'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Autopilot profiles make the primary user a standard user.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-AutopilotProfiles | Where-Object { (Test-IsAssigned $_) -and (Get-OobeValue -AutopilotProfile $_ -Name 'deviceUsageType') -ne 'shared' })
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned user-driven Autopilot profile exists. The check does not apply.' }
            $bad = @($profiles | Where-Object { (Get-OobeValue -AutopilotProfile $_ -Name 'userType') -ne 'standard' })
            $ev = "$($profiles.Count) assigned user-driven Autopilot profiles."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'profiles make the primary user an administrator') + '.') }
            New-CheckResult 'Met' "$ev All profiles make the primary user a standard user."
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-058'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Autopilot device preparation is assessed for Entra-joined devices with large apps.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$select=id,name,technologies,templateReference')
        Hint        = 'Request: GET /beta/deviceManagement/configurationPolicies?$select=id,name,technologies,templateReference. Find policies with the enrollment technology, and confirm the device preparation decision in the admin centre.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'MS-059'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Feature update policies target a Windows version that is still in support.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsFeatureUpdateProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsFeatureUpdateProfiles' | Where-Object { Test-IsAssigned $_ })
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned feature update profile exists.' }
            $margin = [int]$script:Thresholds.FeatureUpdateSupportMarginDays
            $limit = [datetime]::UtcNow.AddDays($margin)
            $bad = @()
            foreach ($p in $profiles) {
                $end = ConvertTo-UtcDate $p.endOfSupportDate
                if (-not $end -or $end -le $limit) { $bad += ('{0} ({1}, end of support {2})' -f $p.displayName, $p.featureUpdateVersion, $(if ($end) { $end.ToString('yyyy-MM-dd') } else { 'not returned' })) }
            }
            $ev = "$($profiles.Count) assigned feature update profiles. Minimum support left: $margin days."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'profiles are near or past end of support') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-060'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'The tenant lets Intune use Windows diagnostic data for update policies.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/dataProcessorServiceForWindowsFeaturesOnboarding')
        Hint        = ''
        ScriptBlock = {
            $d = Get-GraphObject -Path '/beta/deviceManagement/dataProcessorServiceForWindowsFeaturesOnboarding'
            if (-not $d) { throw 'The Windows data onboarding object was not returned.' }
            $ev = "Windows data features enabled: $([bool]$d.areDataProcessorServiceForWindowsFeaturesEnabled). Windows licence verified: $([bool]$d.hasValidWindowsLicense). Devices must also send Required diagnostic data or more."
            if ($d.areDataProcessorServiceForWindowsFeaturesEnabled -eq $true -and $d.hasValidWindowsLicense -eq $true) { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-061'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Driver update policies have no backlog and sync their inventory.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsDriverUpdateProfiles?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsDriverUpdateProfiles')
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not applicable' 'No driver update profile exists. The check does not apply.' }
            $syncDays = [int]$script:Thresholds.TokenSyncMaxAgeDays
            $limit = [datetime]::UtcNow.AddDays(-$syncDays)
            $backlog = @($profiles | Where-Object { "$($_.approvalType)" -eq 'manual' -and [int]$_.newUpdates -gt 0 } | ForEach-Object { '{0} ({1} new)' -f $_.displayName, $_.newUpdates })
            $syncBad = @($profiles | Where-Object { $sync = $_.inventorySyncStatus; $d = ConvertTo-UtcDate $sync.lastSuccessfulSyncDateTime; "$($sync.driverInventorySyncState)" -ne 'success' -or -not $d -or $d -lt $limit } | ForEach-Object { $_.displayName })
            $ev = "$($profiles.Count) driver update profiles. " + (Format-NameList $backlog -Noun 'manual profiles with new drivers') + '. ' + (Format-NameList $syncBad -Noun "profiles without a successful inventory sync in $syncDays days") + '.'
            if ($backlog.Count -or $syncBad.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'MS-062'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'Update rings allow Windows drivers and Microsoft product updates.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $rings = @(Get-UpdateRings -AssignedOnly)
            if ($rings.Count -eq 0) { return New-CheckResult 'Not met' 'No assigned update ring exists.' }
            $bad = @($rings | Where-Object { $_.driversExcluded -eq $true -or $_.microsoftUpdateServiceAllowed -ne $true })
            $ev = "$($rings.Count) assigned update rings."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'rings exclude drivers or block Microsoft product updates') + '.') }
            New-CheckResult 'Met' "$ev All rings allow drivers and Microsoft product updates."
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-001'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Public Windows 11 kiosks use Assigned Access with an auto-logon local standard account.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations/{id}')
        Hint        = 'Request: GET /beta/deviceManagement/deviceConfigurations/{id}. Read the AssignedAccess XML and confirm that public kiosks use an auto-logon or local account, not an AzureAD account.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-002'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'The multi-app kiosk configuration applies only after all kiosk apps are installed.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps/{id}/relationships')
        Hint        = 'Request: GET /beta/deviceAppManagement/mobileApps/{id}/relationships. Confirm that the Win32 app that sets Assigned Access depends on each kiosk app.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-003'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Kiosk and POS devices use a maintenance window and have no update deadlines.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = 'Request: GET /beta/deviceManagement/deviceConfigurations?$expand=assignments. For rings that target kiosk and point of sale (POS) groups, confirm empty deadlines and a maintenance window.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-004'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Kiosk and POS devices run Windows 11 build 26100.7840 or later.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /v1.0/groups/{id}/transitiveMembers/microsoft.graph.device?$select=deviceId&$top=999', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures')
        Hint        = ''
        ScriptBlock = {
            if (@((Get-KioskContext).Configs).Count -eq 0) { return New-CheckResult 'Not applicable' 'No kiosk configuration exists. The check does not apply.' }
            $s = Get-WindowsDeviceSample -Devices (Get-KioskDevices) -Label 'active Windows kiosk devices'
            $min = [version]$script:Thresholds.KioskMinimumBuild
            $old = 0; $unknown = 0
            foreach ($d in $s.Devices) {
                $v = ConvertTo-VersionOrNull $d.osVersion
                if (-not $v) { $unknown++ } elseif ($v -lt $min) { $old++ }
            }
            $ev = "$($s.Text) Below build ${min}: $old. Unknown version: $unknown."
            if ($old -or $unknown) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-005'
        Platform    = 'Windows'
        Category    = 'Kiosk and shared devices'
        Title       = 'Shared PC devices do not receive any profile that sets MDMWinsOverGP.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = 'Request: GET /beta/deviceManagement/configurationPolicies/{id}/settings. Confirm that no policy that sets MDMWinsOverGP to 1 targets a group that also gets Shared PC settings.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-006'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'The ESP time-out exceeds the total maximum install time of all blocking apps.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments', 'GET /beta/deviceAppManagement/mobileApps/{id}')
        Hint        = ''
        ScriptBlock = {
            $esp = @(Get-EspProfiles | Where-Object { $_.Object.showInstallationProgress -eq $true })
            if ($esp.Count -eq 0) { return New-CheckResult 'Met' 'No default or assigned Enrollment Status Page (ESP) profile shows installation progress. No app blocks the ESP.' }
            $win32 = @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -eq 'win32LobApp' })
            $byId = @{}
            foreach ($a in $win32) { $byId["$($a.id)"] = $a }
            $required = @($win32 | Where-Object { @($_.assignments | Where-Object { $_.intent -eq 'required' }).Count })
            $perApp = [int]$script:Thresholds.EspDownloadMinutesPerApp
            $bad = @(); $text = @()
            foreach ($e in $esp) {
                $ids = @($e.Object.selectedMobileAppIds | Where-Object { $_ })
                $blocking = if ($ids.Count) { @($ids | Where-Object { $byId.ContainsKey("$_") } | ForEach-Object { $byId["$_"] }) } else { $required }
                $sum = 0
                foreach ($a in $blocking) { $sum += (Get-Win32MaxRunTime -App $a) + $perApp }
                $timeout = [int]$e.Object.installProgressTimeoutInMinutes
                $text += ('{0}: time-out {1} min, {2} blocking Win32 apps need {3} min' -f $e.Name, $timeout, $blocking.Count, $sum)
                if ($blocking.Count -and $timeout -le $sum) { $bad += $e.Name }
            }
            $ev = "Download time: $perApp min for each app. " + (($text | Select-Object -First 5) -join '; ') + '.'
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $bad -Noun 'ESP profiles time out before the apps can finish') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-007'
        Platform    = 'Windows'
        Category    = 'Apps Deployment'
        Title       = 'ESP blocking apps use foreground download priority. Large optional apps use background priority.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/deviceEnrollmentConfigurations?$expand=assignments', 'GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $esp = @(Get-EspProfiles | Where-Object { $_.Object.showInstallationProgress -eq $true })
            $blockingIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $allRequiredBlock = $false
            foreach ($e in $esp) {
                $ids = @($e.Object.selectedMobileAppIds | Where-Object { $_ })
                if ($ids.Count -eq 0) { $allRequiredBlock = $true }
                foreach ($id in $ids) { [void]$blockingIds.Add("$id") }
            }
            $largeBytes = [int64]$script:Thresholds.LargeAppSizeMB * 1MB
            $notForeground = @(); $largeForeground = @(); $blockingCount = 0
            foreach ($a in @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -eq 'win32LobApp' })) {
                $req = @($a.assignments | Where-Object { $_.intent -eq 'required' })
                if ($req.Count -eq 0) { continue }
                $priorities = @($req | ForEach-Object { "$($_.settings.deliveryOptimizationPriority)" })
                if ($allRequiredBlock -or $blockingIds.Contains("$($a.id)")) {
                    $blockingCount++
                    if (@($priorities | Where-Object { $_ -ne 'foreground' }).Count) { $notForeground += $a.displayName }
                } elseif ([int64]$a.size -ge $largeBytes -and @($priorities | Where-Object { $_ -eq 'foreground' }).Count) {
                    $largeForeground += $a.displayName
                }
            }
            $ev = "$blockingCount required Win32 apps block an Enrollment Status Page (ESP). " + (Format-NameList $notForeground -Noun 'blocking apps without foreground priority') + '. ' + (Format-NameList $largeForeground -Noun "large non-blocking apps ($($script:Thresholds.LargeAppSizeMB) MB or more) with foreground priority") + '.'
            if ($notForeground.Count -or $largeForeground.Count) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-008'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'Autopilot devices use a foreground HTTP fallback delay of zero seconds.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $apKeys = @(Get-AutopilotScopeKeys)
            if ($apKeys.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned Autopilot profile exists. The check does not apply.' }
            $findings = @(); $checked = 0
            foreach ($p in @(Find-SettingsPolicies -Pattern 'dodelayforegrounddownloadfromhttp')) {
                $checked++
                $m = [regex]::Match((Get-PolicySettingsText -PolicyId $p.id), '(?i)dodelayforegrounddownloadfromhttp".{0,400}?"value":(\d+)')
                $value = if ($m.Success) { [int]$m.Groups[1].Value } else { $null }
                if ($value -ne 0 -and (Test-ScopeOverlap -A (Get-AssignmentScope $p).Include -B $apKeys)) { $findings += ('{0} ({1})' -f $p.name, $(if ($null -eq $value) { 'value not read' } else { [string]$value + ' s' })) }
            }
            foreach ($c in @(Get-DeviceConfigurations | Where-Object { (Get-ShortType $_) -eq 'windowsDeliveryOptimizationConfiguration' -and (Test-IsAssigned $_) -and $null -ne $_.foregroundDownloadFromHttpDelayInSeconds })) {
                $checked++
                $value = [int64]$c.foregroundDownloadFromHttpDelayInSeconds
                if ($value -ne 0 -and (Test-ScopeOverlap -A (Get-AssignmentScope $c).Include -B $apKeys)) { $findings += ('{0} ({1} s)' -f $c.displayName, $value) }
            }
            $ev = "$checked assigned policies set the foreground HTTP fallback delay. The check compares the direct targets with the Autopilot profile targets."
            if ($findings.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $findings -Noun 'policies set a delay above 0 for Autopilot groups') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-009'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'Each device gets one Delivery Optimization profile, assigned to device groups.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies/{id}/settings', 'GET /v1.0/groups/{id}/members?$select=id')
        Hint        = 'Request: GET /beta/deviceManagement/configurationPolicies/{id}/settings. Confirm that each device gets one Delivery Optimization profile, and that the profiles target device groups.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-010'
        Platform    = 'Windows'
        Category    = 'Apps Deployment'
        Title       = 'Microsoft Connected Cache nodes serve Intune Win32 content over HTTPS.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = 'Request: GET /beta/deviceManagement/configurationPolicies/{id}/settings. Find DOCacheHost values and confirm with the customer that each Connected Cache node uses HTTPS.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-012'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'The Intune Provisioning Client owns each device preparation group.'
        Automation  = 'Partial'
        Requests    = @('GET /v1.0/groups/{id}/owners')
        Hint        = 'Request: GET /v1.0/groups/{id}/owners. Confirm that the Intune Provisioning Client is an owner of each device preparation group.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-013'
        Platform    = 'Windows'
        Category    = 'Autopilot'
        Title       = 'No more than 256 Win32 apps are required for All devices.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/mobileApps?$filter=isAssigned eq true&$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $max = [int]$script:Thresholds.MaxWin32AppsAllDevices
            $n = @(Get-AssignedApps | Where-Object { (Get-ShortType $_) -eq 'win32LobApp' -and @($_.assignments | Where-Object { $_.intent -eq 'required' -and (Get-ShortType $_.target) -eq 'allDevicesAssignmentTarget' }).Count }).Count
            $ev = "$n Win32 apps have a required assignment to All devices. Maximum: $max."
            if ($n -gt $max) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-014'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'No settings catalog policy excludes Windows Update drivers.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            $hit = @(Find-SettingsPolicies -Pattern 'excludewudriversinqualityupdate_1"')
            if ($hit.Count) { return New-CheckResult 'Not met' ((Format-NameList ($hit.name) -Noun 'assigned settings catalog policies exclude Windows Update drivers') + '.') }
            New-CheckResult 'Met' 'No assigned settings catalog policy excludes Windows Update drivers.'
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-015'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Each device has one driver policy. Critical hardware uses manual approval.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsDriverUpdateProfiles?$expand=assignments', 'GET /v1.0/groups/{id}/transitiveMembers/microsoft.graph.device?$select=deviceId&$top=999', 'GET /beta/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,managementAgent,deviceEnrollmentType,deviceType,ownerType,complianceState,isEncrypted,azureADDeviceId,lastSyncDateTime,configurationManagerClientEnabledFeatures', 'GET /beta/deviceManagement/deviceConfigurations?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies?$expand=assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/settings')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsDriverUpdateProfiles' | Where-Object { Test-IsAssigned $_ })
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned driver update profile exists. The check does not apply.' }
            $universe = @(Get-ManagedDevices | Where-Object { "$($_.operatingSystem)" -match '^Windows' -and $_.azureADDeviceId } | ForEach-Object { "$($_.azureADDeviceId)".ToLowerInvariant() })
            $counts = @{}
            foreach ($p in $profiles) {
                foreach ($id in (Get-ScopeMemberIds -Scope (Get-AssignmentScope $p) -Universe $universe -Kind device)) { $counts[$id] = 1 + [int]$counts[$id] }
            }
            $overlap = @($counts.Keys | Where-Object { $counts[$_] -gt 1 }).Count
            $kioskKeys = @((Get-KioskContext).GroupKeys)
            $kioskAuto = @($profiles | Where-Object { "$($_.approvalType)" -ne 'manual' -and (Test-ScopeOverlap -A (Get-AssignmentScope $_).Include -B $kioskKeys) }).Count
            $manual = @($profiles | Where-Object { "$($_.approvalType)" -eq 'manual' }).Count
            $ev = "$($profiles.Count) assigned driver update profiles. $manual use manual approval. Devices in scope of more than one profile: $overlap. Automatic profiles that target kiosk groups: $kioskAuto. A person confirms manual approval for computer-aided design (CAD) device groups."
            if ($overlap -or $kioskAuto) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-016'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Administrators review pending driver updates within an agreed time limit.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceManagement/windowsDriverUpdateProfiles?$expand=assignments', 'GET /beta/deviceManagement/windowsDriverUpdateProfiles/{id}/driverInventories')
        Hint        = ''
        ScriptBlock = {
            $profiles = @(Get-CollectionWithAssignments -Path '/beta/deviceManagement/windowsDriverUpdateProfiles')
            if ($profiles.Count -eq 0) { return New-CheckResult 'Not applicable' 'No driver update profile exists. The check does not apply.' }
            $days = [int]$script:Thresholds.DriverReviewMaxAgeDays
            $limit = [datetime]::UtcNow.AddDays(-$days)
            $pending = 0; $late = 0; $lateProfiles = @()
            foreach ($p in $profiles) {
                $needs = @(Get-GraphCollection -Path "/beta/deviceManagement/windowsDriverUpdateProfiles/$($p.id)/driverInventories" | Where-Object { "$($_.approvalStatus)" -eq 'needsReview' })
                $old = @($needs | Where-Object { $d = ConvertTo-UtcDate $_.releaseDateTime; $d -and $d -lt $limit })
                $pending += $needs.Count
                $late += $old.Count
                if ($old.Count) { $lateProfiles += ('{0} ({1} drivers)' -f $p.displayName, $old.Count) }
            }
            $ev = "$($profiles.Count) driver update profiles. Drivers that need review: $pending. Released more than $days days ago: $late."
            if ($late) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList $lateProfiles -Noun 'profiles have late reviews') + '.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-017'
        Platform    = 'Windows'
        Category    = 'Update Management'
        Title       = 'Each ring has a quality update policy that approves security updates within three days.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsQualityUpdatePolicies?$expand=assignments')
        Hint        = 'Request: GET /beta/deviceManagement/windowsQualityUpdatePolicies?$expand=assignments. Confirm that each ring approves security updates within 3 days. Confirm this endpoint with Graph X-Ray first.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-018'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'An expedite process installs exploited Windows security updates within the target time.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/windowsQualityUpdateProfiles?$expand=assignments')
        Hint        = 'Request: GET /beta/deviceManagement/windowsQualityUpdateProfiles?$expand=assignments. Compare the expedite releases with recent exploited vulnerabilities, and confirm the install times in the reports.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-020'
        Platform    = 'Windows'
        Category    = 'Configuration'
        Title       = 'A legacy profile and its settings catalog replacement never target the same devices.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceManagement/deviceConfigurations/{id}/assignments', 'GET /beta/deviceManagement/configurationPolicies/{id}/assignments')
        Hint        = 'Request: GET /beta/deviceManagement/deviceConfigurations/{id}/assignments. Confirm that no legacy profile and its settings catalog replacement share a group or an All devices target.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-021'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'App protection policies target selected core Microsoft apps, not all Microsoft apps.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $byType = ($policies | Group-Object { if ($_.appGroupType) { "$($_.appGroupType)" } else { 'not returned' } } | ForEach-Object { '{0}: {1}' -f $_.Name, $_.Count }) -join '; '
            $bad = @($policies | Where-Object { "$($_.appGroupType)" -in @('allMicrosoftApps', 'allApps') })
            $ev = "$($policies.Count) assigned iOS and Android policies. App group types: $byType."
            if ($bad.Count) { return New-CheckResult 'Not met' ("$ev " + (Format-NameList ($bad.displayName) -Noun 'policies target all Microsoft apps or all apps') + '. Review each exception with the customer.') }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-022'
        Platform    = 'All'
        Category    = 'App Protection'
        Title       = 'Each user has one app protection policy per platform and app.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/iosManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/androidManagedAppProtections?$expand=assignments', 'GET /beta/deviceAppManagement/iosManagedAppProtections/{id}/apps', 'GET /beta/deviceAppManagement/androidManagedAppProtections/{id}/apps', 'GET /v1.0/groups/{id}/transitiveMembers/microsoft.graph.user?$select=id&$top=999', 'GET /v1.0/users?$select=id,accountEnabled,userType,userPrincipalName,usageLocation,assignedPlans,onPremisesSyncEnabled,onPremisesUserPrincipalName&$top=999')
        Hint        = ''
        ScriptBlock = {
            $policies = @(Get-AssignedAppProtection)
            if ($policies.Count -eq 0) { return New-CheckResult 'Not applicable' 'No assigned app protection policy exists. The check does not apply. MS-035 reports this gap.' }
            $universe = @()
            if (@($policies | Where-Object { (Get-AssignmentScope $_).Include -contains 'AllUsers' }).Count) { $universe = @(Get-EnabledMembers | ForEach-Object { "$($_.id)".ToLowerInvariant() }) }
            $pairs = 0
            $users = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($os in 'ios', 'android') {
                $list = @($policies | Where-Object { $_.Os -eq $os })
                for ($i = 0; $i -lt $list.Count; $i++) {
                    for ($j = $i + 1; $j -lt $list.Count; $j++) {
                        if (-not (Test-AppProtectionShareApp -Os $os -A $list[$i] -B $list[$j])) { continue }
                        $first = Get-ScopeMemberIds -Scope (Get-AssignmentScope $list[$i]) -Universe $universe -Kind user
                        $second = Get-ScopeMemberIds -Scope (Get-AssignmentScope $list[$j]) -Universe $universe -Kind user
                        $both = @($first | Where-Object { $second.Contains($_) })
                        if ($both.Count) { $pairs++; foreach ($u in $both) { [void]$users.Add($u) } }
                    }
                }
            }
            $ev = "$($policies.Count) assigned iOS and Android policies. Policy pairs that share an app and a user: $pairs. Users in scope of two policies for the same app: $($users.Count)."
            if ($pairs) { return New-CheckResult 'Not met' $ev }
            New-CheckResult 'Met' $ev
        }
    }
    [pscustomobject]@{
        Ref         = 'COM-024'
        Platform    = 'iOS/iPadOS'
        Category    = 'App Protection'
        Title       = 'The design states how Outlook and Teams handle multiple managed franchisee accounts.'
        Automation  = 'Partial'
        Requests    = @('GET /beta/deviceAppManagement/mobileAppConfigurations/{id}')
        Hint        = 'Request: GET /beta/deviceAppManagement/mobileAppConfigurations/{id}. Find IntuneMAMAllowedAccountsOnly and confirm that it matches the tested multi-account design.'
        ScriptBlock = $null
    }
    [pscustomobject]@{
        Ref         = 'COM-025'
        Platform    = 'Windows'
        Category    = 'Essential Eight'
        Title       = 'The Intune managed installer is on for App Control for Business.'
        Automation  = 'Full'
        Requests    = @('GET /beta/deviceAppManagement/windowsManagementApp')
        Hint        = ''
        ScriptBlock = {
            $app = Get-GraphObject -Path '/beta/deviceAppManagement/windowsManagementApp'
            if (-not $app) { throw 'The windowsManagementApp object was not returned.' }
            $ev = "The Intune managed installer state is $(if ($app.managedInstaller) { $app.managedInstaller } else { 'not returned' })."
            if ("$($app.managedInstaller)" -eq 'enabled') { return New-CheckResult 'Met' $ev }
            New-CheckResult 'Not met' $ev
        }
    }
)
#endregion

#region Runner
foreach ($definition in $script:CheckDefinitions) { $definition | Add-Member -NotePropertyName CheckSet -NotePropertyValue 'Library' -Force }
foreach ($definition in $script:ExtraCheckDefinitions) { $definition | Add-Member -NotePropertyName CheckSet -NotePropertyValue 'Extra' -Force }
$allDefinitions = @($script:CheckDefinitions) + @($script:ExtraCheckDefinitions)
$selected = @($allDefinitions | Where-Object { $CheckSet -contains $_.CheckSet })
if ($Platform) {
    $wanted = @($Platform | ForEach-Object { if ($_ -eq 'iOS') { 'iOS/iPadOS' } else { $_ } })
    # The 'All' checks apply to every platform, so the script always adds them. -Platform All selects only them.
    $selected = @($selected | Where-Object { $wanted -contains $_.Platform -or $_.Platform -eq 'All' })
}
if ($Ref) {
    $refs = @($Ref | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ })
    $unknown = @($refs | Where-Object { $allDefinitions.Ref -notcontains $_ })
    if ($unknown.Count) { Write-Warning ("Unknown refs: {0}" -f ($unknown -join ', ')) }
    $selected = @($selected | Where-Object { $refs -contains $_.Ref })
}
if ($selected.Count -eq 0) { throw 'No checks match the -Ref, -Platform and -CheckSet filters.' }

Write-Host 'Intune Optimization checks (read-only, HTTP GET only).' -ForegroundColor Cyan
Write-Host ('Required read-only scopes: {0}' -f ($script:RequiredScopes -join ', '))
Write-Host ('Selected checks: {0} ({1} automated, {2} manual). Library: {3}. Extra: {4}.' -f $selected.Count, @($selected | Where-Object { $_.ScriptBlock -and $_.Automation -ne 'Manual' }).Count, @($selected | Where-Object { -not $_.ScriptBlock -or $_.Automation -eq 'Manual' }).Count, @($selected | Where-Object { $_.CheckSet -eq 'Library' }).Count, @($selected | Where-Object { $_.CheckSet -eq 'Extra' }).Count)

if ($ListOnly) {
    $selected | Select-Object Ref, CheckSet, Platform, Category, Automation, Title | Format-Table -AutoSize -Wrap
    return
}

$existingCtx = Get-MgContext -ErrorAction SilentlyContinue
$reuseExisting = ($null -ne $existingCtx) -and ([string]::IsNullOrWhiteSpace($TenantId) -or "$($existingCtx.TenantId)" -ieq $TenantId.Trim())
if (-not $reuseExisting) {
    if ($PSCmdlet.ParameterSetName -eq 'AppOnly') {
        Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -ContextScope Process -NoWelcome
    } else {
        $connect = @{ ContextScope = 'Process'; NoWelcome = $true }
        if (-not $UseConsentedScopes) { $connect.Scopes = $script:RequiredScopes }
        if ($TenantId) { $connect.TenantId = $TenantId }
        if ($UseDeviceCode) { $connect.UseDeviceAuthentication = $true }
        Connect-MgGraph @connect
    }
}
$context = Get-MgContext
if (-not $context) { throw 'Sign-in failed. No Microsoft Graph context.' }
$granted = @($context.Scopes)
$missing = @($script:RequiredScopes | Where-Object { $granted -notcontains $_ })
if ($missing.Count) { Write-Warning ("The token does not contain these scopes. Related checks show 'Could not check': {0}" -f ($missing -join ', ')) }

$results = [System.Collections.Generic.List[object]]::new()
$index = 0
foreach ($check in $selected) {
    $index++
    Write-Progress -Activity 'Intune Optimization checks' -Status $check.Ref -PercentComplete ([int](100 * $index / $selected.Count))
    $row = [ordered]@{
        Ref      = $check.Ref
        Platform = $check.Platform
        Category = $check.Category
        Check    = $check.Title
        Status   = ''
        Evidence = ''
        Requests = (@($check.Requests) -join ' | ')
    }
    if ($check.Automation -eq 'Manual' -or -not $check.ScriptBlock) {
        $row.Status = 'Manual'
        $row.Evidence = Protect-Evidence -Text $check.Hint
    } else {
        try {
            $result = & $check.ScriptBlock
            if (-not $result -or @('Met', 'Not met', 'Not applicable') -notcontains $result.Status) { throw 'The check returned no valid status.' }
            $prefix = if ($check.Automation -eq 'Partial' -and $result.Status -ne 'Not applicable') { 'Review required: ' } else { '' }
            $row.Status = $result.Status
            $row.Evidence = Protect-Evidence -Text ($prefix + $result.Evidence)
        } catch {
            $row.Status = 'Could not check'
            $message = $_.Exception.Message
            $graphError = Get-GraphReadError -Exception $_.Exception
            # The extra checks use endpoints that nobody tested on a live tenant. HTTP 400 or 404 marks the endpoint as unverified.
            if ($check.CheckSet -eq 'Extra' -and $graphError -and @(400, 404) -contains $graphError.Status) { $message = 'Unverified endpoint: ' + $graphError.Message }
            $row.Evidence = Protect-Evidence -Text $message
        }
    }
    $results.Add([pscustomobject]$row)
}
Write-Progress -Activity 'Intune Optimization checks' -Completed

$outDir = Split-Path -Path $OutputPath -Parent
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) { $null = New-Item -Path $outDir -ItemType Directory -Force }
if ($PSVersionTable.PSVersion.Major -ge 7) {
    $results | Export-Csv -Path $OutputPath -Encoding utf8BOM
} else {
    $results | Export-Csv -Path $OutputPath -Encoding UTF8 -NoTypeInformation
}
Write-Host ''
Write-Host 'Results by status:' -ForegroundColor Cyan
foreach ($s in 'Met', 'Not met', 'Not applicable', 'Could not check', 'Manual') {
    Write-Host ('  {0,-16} {1}' -f $s, @($results | Where-Object { $_.Status -eq $s }).Count)
}
Write-Host ('CSV file: {0}' -f (Resolve-Path -Path $OutputPath))
#endregion
