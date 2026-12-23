#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Guid]$TenantId,
    [Guid]$ClientId,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 _.-]{0,79}$')][string]$CustomerName = 'Assessment',
    [string]$OutputRoot = 'C:\IntuneAssessmentData',
    [switch]$Upload,
    [ValidatePattern('^[a-z0-9]{3,24}$')][string]$StorageAccountName,
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$')][string]$ContainerName = 'drop',
    [switch]$SkipModuleInstall,
    [switch]$BulkConfigurationStatus,
    [switch]$ReportsOnly,
    [string]$ResumeFrom,
    [ValidateRange(0,60000)][int]$RequestIntervalMilliseconds = 250,
    [ValidatePattern('^[a-fA-F0-9]{40}$')][string]$RepositoryRevision
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
if ($TenantId -eq [Guid]::Empty) { throw 'Specify a real tenant GUID.' }
if ($ClientId -eq [Guid]::Empty -and $PSBoundParameters.ContainsKey('ClientId')) { throw 'Specify a real application client GUID.' }
if ($Upload -and -not $StorageAccountName) { throw 'Upload requires the approved StorageAccountName.' }
$dependencies = @('Collect-IntuneEvidence.ps1','Export-IntuneEvidenceReports.ps1','Send-IntuneEvidence.ps1','Read-IntuneEvidenceResume.ps1','IntuneReportNames.json')
$scriptDirectory = $PSScriptRoot
$missing = @($dependencies | Where-Object { -not $scriptDirectory -or -not (Test-Path -LiteralPath (Join-Path $scriptDirectory $_)) })
if ($missing.Count) {
    if (-not $RepositoryRevision) {
        $commit = Invoke-RestMethod -Uri 'https://api.github.com/repos/dogborne/intune-optimization-collector/commits/main' -ErrorAction Stop
        $RepositoryRevision = [string]$commit.sha
        if ($RepositoryRevision -notmatch '^[a-fA-F0-9]{40}$') { throw 'GitHub did not return a valid repository revision.' }
    }
    $scriptDirectory = (New-Item -ItemType Directory -Path (Join-Path $env:TEMP ('intune-evidence-code-' + [Guid]::NewGuid().ToString('N')))).FullName
    foreach ($name in @('Start-IntuneEvidence.ps1') + $dependencies) {
        $url = "https://raw.githubusercontent.com/dogborne/intune-optimization-collector/$RepositoryRevision/$name"
        Invoke-WebRequest -Uri $url -UseBasicParsing -OutFile (Join-Path $scriptDirectory $name) -ErrorAction Stop
    }
    Write-Host "Downloaded collection components at revision $RepositoryRevision to $scriptDirectory." -ForegroundColor Cyan -InformationAction Continue
    $runArguments = @{}
    foreach ($key in $PSBoundParameters.Keys) { $runArguments[$key] = $PSBoundParameters[$key] }
    $runArguments.RepositoryRevision = $RepositoryRevision
    & (Join-Path $scriptDirectory 'Start-IntuneEvidence.ps1') @runArguments
    return
}

$resumeRoot = $null
if ($ResumeFrom) {
    $resumeRoot = (Resolve-Path -LiteralPath $ResumeFrom -ErrorAction Stop).ProviderPath
    $components = @('configuration','reports','bulk-configuration-status' | Where-Object {
        Test-Path -LiteralPath (Join-Path $resumeRoot "$_\coverage.json")
    })
    if (-not $components.Count) { throw 'ResumeFrom must contain prior evidence coverage manifests, not a ZIP file.' }
    foreach ($component in $components) {
        $null = & (Join-Path $scriptDirectory 'Read-IntuneEvidenceResume.ps1') `
            -Directory (Join-Path $resumeRoot $component) -TenantId $TenantId.ToString()
    }
}

function Get-ResumeArguments {
    param([string]$Component)
    if ($resumeRoot -and (Test-Path -LiteralPath (Join-Path $resumeRoot "$Component\coverage.json"))) {
        return @{ ResumeFrom=(Join-Path $resumeRoot $Component) }
    }
    return @{}
}

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    if ($SkipModuleInstall) { throw 'Microsoft.Graph.Authentication is missing; install it through the approved process.' }
    Write-Host 'Microsoft.Graph.Authentication is missing; installing only that module in CurrentUser scope.' -ForegroundColor Yellow -InformationAction Continue
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery -ErrorAction Stop
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
$expectedTenant = $TenantId.ToString()
$requiredScopes = @(
    'DeviceManagementConfiguration.Read.All',
    'DeviceManagementManagedDevices.Read.All',
    'DeviceManagementApps.Read.All',
    'DeviceManagementScripts.Read.All',
    'DeviceManagementServiceConfig.Read.All',
    'DeviceManagementRBAC.Read.All',
    'Policy.Read.All',
    'Group.Read.All',
    'Member.Read.Hidden',
    'User.Read.All',
    'Device.Read.All',
    'Organization.Read.All'
)
$context = Get-MgContext
if ($context -and $context.TenantId -ine $expectedTenant) { throw 'A different Graph tenant is connected. Disconnect explicitly before continuing.' }
if ($context -and $ClientId -ne [Guid]::Empty -and $context.ClientId -ine $ClientId.ToString()) {
    throw 'The active Graph session uses a different application. Disconnect and rerun to sign in with the requested ClientId.'
}
if ($context -and $ClientId -ne [Guid]::Empty) {
    $missingScopes = @($requiredScopes | Where-Object { $_ -notin @($context.Scopes) })
    if ($missingScopes.Count) {
        throw "The active app session is missing required delegated scopes: $($missingScopes -join ', '). Disconnect and sign in again after granting the app permissions."
    }
}
$connectedHere = $false
$label = $CustomerName -replace '[^A-Za-z0-9_-]', ''
$runName = $label + '-IntuneEvidence-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
$runDirectory = Join-Path $OutputRoot $runName
$archivePath = Join-Path $OutputRoot "$runName.zip"
$incomplete = $false
try {
    if (-not $context) {
        $connect = @{TenantId=$expectedTenant;ContextScope='Process';UseDeviceAuthentication=$true;NoWelcome=$true}
        if ($ClientId -ne [Guid]::Empty) { $connect.ClientId = $ClientId.ToString() }
        $connect.Scopes = $requiredScopes
        Write-Host 'Complete the device-code sign-in shown below. Do not pipe this command or start a transcript before sign-in.' -ForegroundColor Yellow -InformationAction Continue
        Connect-MgGraph @connect
        $connectedHere = $true
    }
    if ((Get-MgContext).TenantId -ine $expectedTenant) { throw 'Graph tenant guard failed.' }
    $null = New-Item -ItemType Directory -Path $runDirectory -ErrorAction Stop
    $bulkReportFailed = $false
    $bulkThrottled = $false
    $bulkClientFailure = $false
    if ($BulkConfigurationStatus) {
        Write-Host 'Exporting the bulk configuration device-status report first...' -ForegroundColor Cyan -InformationAction Continue
        $columns = @('PolicyId','PolicyName','IntuneDeviceId','DeviceName','UPN','PolicyStatus',
            'PspdpuLastModifiedTimeUtc','UnifiedPolicyPlatformType','UnifiedPolicyType','ReportStatus')
        $global:LASTEXITCODE = 0
        $bulkResume = Get-ResumeArguments -Component 'bulk-configuration-status'
        & (Join-Path $scriptDirectory 'Export-IntuneEvidenceReports.ps1') -TenantId $expectedTenant `
            -OutputDirectory (Join-Path $runDirectory 'bulk-configuration-status') `
            -ReportName 'DeviceStatusesByConfigurationProfile' -SelectColumn $columns @bulkResume
        if ($LASTEXITCODE -eq 2) { $incomplete = $true; $bulkReportFailed = $true }
        elseif ($LASTEXITCODE -ne 0) { throw "Bulk report exporter exited with code $LASTEXITCODE." }
        $bulkManifest = Get-Content -LiteralPath (Join-Path $runDirectory 'bulk-configuration-status\coverage.json') -Raw | ConvertFrom-Json
        $bulkThrottled = [bool]$bulkManifest.stoppedForThrottling
        $bulkClientFailure = [bool]$bulkManifest.stoppedForClientError
    }
    if ($ReportsOnly -or $bulkThrottled -or $bulkClientFailure) {
        $incomplete = $true
        $configurationDirectory = Join-Path $runDirectory 'configuration'
        $null = New-Item -ItemType Directory -Path $configurationDirectory -ErrorAction Stop
        $skippedConfiguration = [ordered]@{
            tenantId = $expectedTenant
            runStatus = 'skipped'
            stopReason = if ($ReportsOnly) {
                'Configuration collection was not requested (ReportsOnly). This archive is report evidence only.'
            } elseif ($bulkClientFailure) {
                'The initial bulk export encountered a local SDK URI error. Configuration collection was not started. Start a fresh PowerShell process before retrying.'
            } else {
                'The initial bulk export encountered throttling or SDK retry exhaustion. Configuration collection was not started.'
            }
            retryCircuitOpen = $false
            throttleCircuitOpen = $false
            requests = @()
        }
        [IO.File]::WriteAllText((Join-Path $configurationDirectory 'coverage.json'),
            (ConvertTo-Json $skippedConfiguration -Depth 10 -WarningAction Stop), [Text.UTF8Encoding]::new($false))
        Write-Warning $skippedConfiguration.stopReason
    } else {
        Write-Host 'Collecting Intune configuration and device evidence...' -ForegroundColor Cyan -InformationAction Continue
        $global:LASTEXITCODE = 0
        $configurationResume = Get-ResumeArguments -Component 'configuration'
        & (Join-Path $scriptDirectory 'Collect-IntuneEvidence.ps1') -TenantId $expectedTenant `
            -OutputDirectory (Join-Path $runDirectory 'configuration') -SkipLegacyDeviceStatuses:$BulkConfigurationStatus `
            -SkipDeviceConfigurationStates:$BulkConfigurationStatus -SkipComplianceSettingStates:$BulkConfigurationStatus `
            -RequestIntervalMilliseconds $RequestIntervalMilliseconds @configurationResume
        if ($LASTEXITCODE -eq 2) { $incomplete = $true }
        elseif ($LASTEXITCODE -ne 0) { throw "Configuration collector exited with code $LASTEXITCODE." }
    }
    $configurationManifestPath = Join-Path $runDirectory 'configuration\coverage.json'
    if (-not (Test-Path -LiteralPath $configurationManifestPath)) { throw 'Configuration coverage manifest is missing.' }
    $configurationManifest = Get-Content -LiteralPath $configurationManifestPath -Raw | ConvertFrom-Json
    if ($bulkReportFailed -or $configurationManifest.retryCircuitOpen -or $configurationManifest.throttleCircuitOpen -or $configurationManifest.deviceStatusReportLimited) {
        $incomplete = $true
        $reportsDirectory = Join-Path $runDirectory 'reports'
        $null = New-Item -ItemType Directory -Path $reportsDirectory -ErrorAction Stop
        $reportManifest = [ordered]@{
            tenantId = $expectedTenant
            startedUtc = [DateTime]::UtcNow.ToString('o')
            completedUtc = [DateTime]::UtcNow.ToString('o')
            runStatus = 'skipped'
            skipReason = if ($configurationManifest.stopReason) { $configurationManifest.stopReason } elseif ($bulkReportFailed) { 'The initial bulk report failed; further report exports were skipped as a precaution. See bulk-configuration-status\coverage.json.' } elseif ($configurationManifest.deviceStatusReportLimited) { 'A device configuration status report returned a tenant report limit; report exports were skipped as a precaution.' } else { 'Configuration collection stopped by the Graph retry safeguard. See configuration\coverage.json for details.' }
            attemptedReports = 0
            failedReports = 0
            reports = @()
        }
        [IO.File]::WriteAllText(
            (Join-Path $reportsDirectory 'coverage.json'),
            (ConvertTo-Json $reportManifest -Depth 10 -WarningAction Stop),
            [System.Text.UTF8Encoding]::new($false)
        )
        Write-Warning "Skipping report exports: $($reportManifest.skipReason)"
    } else {
        Write-Host 'Exporting Intune reports...' -ForegroundColor Cyan -InformationAction Continue
        $global:LASTEXITCODE = 0
        $reportArguments = @{ TenantId=$expectedTenant; OutputDirectory=(Join-Path $runDirectory 'reports') }
        $reportResume = Get-ResumeArguments -Component 'reports'
        if ($BulkConfigurationStatus) {
            $catalog = Get-Content -LiteralPath (Join-Path $scriptDirectory 'IntuneReportNames.json') -Raw | ConvertFrom-Json
            $reportArguments.ReportName = @($catalog | Where-Object { $_ -ne 'DeviceStatusesByConfigurationProfile' })
            if (-not $reportArguments.ReportName.Count) { throw 'No remaining report names were found in the report catalog.' }
        }
        & (Join-Path $scriptDirectory 'Export-IntuneEvidenceReports.ps1') @reportArguments @reportResume
        if ($LASTEXITCODE -eq 2) { $incomplete = $true }
        elseif ($LASTEXITCODE -ne 0) { throw "Report exporter exited with code $LASTEXITCODE." }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $runDirectory 'reports\coverage.json'))) { throw 'Report coverage manifest is missing.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($runDirectory,$archivePath)
    Write-Host "Archive: $archivePath" -ForegroundColor Green -InformationAction Continue
    Write-Host "SHA-256: $((Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash)" -ForegroundColor Green -InformationAction Continue
    if ($incomplete) { Write-Warning 'Some requests or memberships need review. The archive is partial evidence, not verified complete portal coverage.' }
    if ($Upload) {
        Write-Host 'Collection finished. Generate a fresh write-only SAS locally for the archive filename above, then paste it at the hidden prompt.' -ForegroundColor Yellow -InformationAction Continue
        & (Join-Path $scriptDirectory 'Send-IntuneEvidence.ps1') -ArchivePath $archivePath -StorageAccountName $StorageAccountName -ContainerName $ContainerName
    }
} finally {
    if ($connectedHere) { Disconnect-MgGraph -ErrorAction Stop | Out-Null }
}
if ($incomplete) { exit 2 }
