#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Guid]$TenantId,
    [Parameter(Mandatory)][Guid]$ClientId,
    [string]$OutputRoot = 'C:\IntuneAssessmentData',
    [switch]$ComplianceActionsOnly
)

$ErrorActionPreference = 'Stop'
if ($TenantId -eq [Guid]::Empty -or $ClientId -eq [Guid]::Empty) {
    throw 'Specify a real tenant GUID and public-client application GUID.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$expectedTenant = $TenantId.ToString()
$expectedClient = $ClientId.ToString()
$revision = '9e0106bea59ade0f9a606244d706f7278ce7050b'
$expectedHash = 'B203345076B5045677CE6A3EB3DED98F4593409EFF4AB3BE264867F001A43503'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw 'Microsoft.Graph.Authentication is missing. Install it through the approved process before running this confirmation.'
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
if (Get-MgContext) {
    throw 'Run this script in a fresh powershell -NoProfile process, without an existing Graph connection.'
}

$runName = 'Intune-SdkRecovery-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
$runDirectory = (New-Item -ItemType Directory -Path (Join-Path $OutputRoot $runName) -ErrorAction Stop).FullName
$exporter = Join-Path $runDirectory 'Export-IntuneEvidenceReports.ps1'
$reportDirectory = Join-Path $runDirectory 'report'
$connectedHere = $false
try {
    if (-not $ComplianceActionsOnly) {
        Write-Host "Downloading the corrected exporter at revision $revision..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "https://raw.githubusercontent.com/dogborne/intune-optimization-collector/$revision/Export-IntuneEvidenceReports.ps1" `
            -UseBasicParsing -OutFile $exporter -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $exporter -Algorithm SHA256).Hash -ine $expectedHash) {
            throw 'The downloaded exporter does not match the verified revision. It was not executed.'
        }
    }

    Write-Host 'Complete the device-code sign-in below. Do not pipe this command or start a transcript before sign-in.' -ForegroundColor Yellow
    Connect-MgGraph -TenantId $expectedTenant -ClientId $expectedClient -ContextScope Process -UseDeviceAuthentication -NoWelcome `
        -Scopes @('DeviceManagementConfiguration.Read.All','Organization.Read.All')
    $connectedHere = $true
    $context = Get-MgContext
    if ($context.TenantId -ine $expectedTenant -or $context.ClientId -ine $expectedClient) {
        throw 'The signed-in tenant or application does not match the requested context.'
    }

    if ($ComplianceActionsOnly) {
        $policies = Invoke-MgGraphRequest -Method GET `
            -Uri '/v1.0/deviceManagement/deviceCompliancePolicies?$top=1&$select=id,displayName' -OutputType PSObject -ErrorAction Stop
        $first = @($policies.value | Select-Object -First 1)
        if ($first.Count -ne 1 -or [string]$first[0].id -notmatch '^[A-Za-z0-9_-]+$') {
            throw 'No safe, visible compliance-policy ID was returned; this read path cannot be confirmed.'
        }
        $id = [string]$first[0].id
        $actions = Invoke-MgGraphRequest -Method GET `
            -Uri "/v1.0/deviceManagement/deviceCompliancePolicies/$id`?`$expand=scheduledActionsForRule(`$expand=scheduledActionConfigurations)" `
            -OutputType PSObject -ErrorAction Stop
        if ($actions.scheduledActionsForRule -isnot [System.Array]) {
            throw 'The stable expanded response did not return a scheduledActionsForRule array.'
        }
        foreach ($rule in $actions.scheduledActionsForRule) {
            if ($rule.scheduledActionConfigurations -isnot [System.Array]) {
                throw 'An expanded rule did not return a scheduledActionConfigurations array.'
            }
        }
        [IO.File]::WriteAllText((Join-Path $runDirectory 'compliance-actions.json'),
            (ConvertTo-Json -InputObject $actions -Depth 100 -WarningAction Stop), [Text.UTF8Encoding]::new($false))
        Write-Host 'PASS: one stable expanded compliance-policy read returned the requested collection shapes.' -ForegroundColor Green
        Write-Host "Action rules returned: $($actions.scheduledActionsForRule.Count). An empty rule array does not exercise nested action configuration." -ForegroundColor Yellow
        Write-Host "Evidence retained at: $runDirectory" -ForegroundColor Green
        Write-Host 'Only two logical Graph GETs were requested. This is not a full collection or a tenant-wide completeness check; no report export or upload was started.' -ForegroundColor Yellow
        return
    }

    $previousRetry = [int](Get-MgRequestContext).MaxRetry
    $global:LASTEXITCODE = 0
    & $exporter -TenantId $expectedTenant -OutputDirectory $reportDirectory -JobTimeoutMinutes 10 `
        -ReportName 'DeviceStatusesByConfigurationProfile' `
        -SelectColumn @('PolicyId','PolicyName','IntuneDeviceId','DeviceName','UPN','PolicyStatus',
            'PspdpuLastModifiedTimeUtc','UnifiedPolicyPlatformType','UnifiedPolicyType','ReportStatus')
    $exportCode = $LASTEXITCODE
    $coverage = Get-Content -LiteralPath (Join-Path $reportDirectory 'coverage.json') -Raw | ConvertFrom-Json
    if ($exportCode -ne 0 -or $coverage.attemptedReports -ne 1 -or $coverage.failedReports -ne 0 -or
        $coverage.skippedReports -ne 0 -or @($coverage.reports).Count -ne 1 -or
        $coverage.reports[0].status -ne 'downloaded') {
        throw "The bounded export did not complete successfully. See $reportDirectory\coverage.json. No further Graph requests were started."
    }
    if ([int](Get-MgRequestContext).MaxRetry -ne $previousRetry) {
        throw 'The exporter did not restore the original SDK retry setting.'
    }

    Write-Host 'Checking the next authenticated GET after the exporter reset its HTTP client...' -ForegroundColor Cyan
    $organization = Invoke-MgGraphRequest -Method GET -Uri '/v1.0/organization?$select=id,displayName' `
        -OutputType PSObject -ErrorAction Stop
    if (@($organization.value | Where-Object { $_.id -ieq $expectedTenant }).Count -ne 1) {
        throw 'The follow-up organization response did not confirm the requested tenant.'
    }
    Write-Host 'PASS: the report downloaded, the SDK retry setting was restored, and the next authenticated GET succeeded.' -ForegroundColor Green
    Write-Host "Evidence retained at: $runDirectory" -ForegroundColor Green
    Write-Host 'This confirms the SDK recovery path only, not report-row completeness or full tenant coverage. No full collection or upload was started.' -ForegroundColor Yellow
} catch {
    Write-Warning "Recovery confirmation failed. Any downloaded code and partial evidence are retained at: $runDirectory"
    throw
} finally {
    if ($connectedHere) { Disconnect-MgGraph -ErrorAction Stop | Out-Null }
}
