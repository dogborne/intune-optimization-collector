#Requires -Version 5.1
<#
.SYNOPSIS
    Turnkey, strictly read-only Intune & Conditional Access Assessment Collector for Windows Admin Servers and Workstations.

.DESCRIPTION
    Designed to run cleanly on customer Windows Admin Servers / Jump Hosts (Windows Server 2016/2019/2022/2025) as well as
    Windows 10/11 workstations under EITHER Windows PowerShell 5.1 (powershell.exe) OR PowerShell 7+ (pwsh.exe).

    Key guarantees:
      1. 100% READ-ONLY: Installs an in-memory Proxy Guard on Invoke-MgGraphRequest that hard-blocks every HTTP verb except GET.
      2. Windows Server Auth Ready: Enforces TLS 1.2, automatically disables Web Account Manager (WAM) broker on Windows Server
         RDP sessions (preventing hidden popup hangs), and supports -AuthMode DeviceCode so you can complete sign-in/MFA on
         your own laptop browser when the Admin Server has restricted browser policies.
      3. Lightweight Dependency Bootstrap: Requires ONLY Microsoft.Graph.Authentication (no multi-GB Graph submodules).
         Automatically installs Microsoft.Graph.Authentication into -Scope CurrentUser if missing (unless -SkipModuleInstall is set).
      4. Single Portable ZIP Output: Runs Access Check + 209 Best-Practice Checks + 20 Inventory/Conflict CSVs + Deep-Dive JSON
         in one Graph session, disconnects cleanly, and packages everything into a single .zip archive ready to copy off the server.

.PARAMETER CustomerName
    Short customer label used for output folder and ZIP naming (for example 'Contoso'). Prompts interactively if omitted.

.PARAMETER TenantId
    Target Microsoft Entra Tenant ID (GUID) or primary verified domain (for example 'contoso.com'). Prompts if omitted.

.PARAMETER AdminUpn
    Optional expected signed-in UPN (supports both native member UPNs and B2B guest #EXT# accounts) for post-login verification.

.PARAMETER OutputRoot
    Local non-synced directory on the server/workstation to write assessment data and the portable ZIP. Default: C:\IntuneAssessmentData

.PARAMETER AuthMode
    Authentication flow:
      Auto        (Default) Uses DeviceCode on Windows Server if interactive browser fails, and disables WAM on Windows Server.
      DeviceCode  Prints https://microsoft.com/devicelogin + 9-char code so you can sign in from any separate browser/device.
      Interactive Opens local browser sign-in prompt (with WAM disabled on Windows Server).

.PARAMETER UseConsentedScopes
    Signs in using only permissions already consented in the tenant without requesting a new consent prompt.
    Ideal when running with a least-privilege Global Reader / Intune Read-Only Operator account on an admin jump host.

.PARAMETER IncludeDeepDive
    Collects deep-dive.json (exact subscribed SKUs, per-device/per-setting live conflicts, Kiosk XML, co-management & CA exclusions).
    Default: $true.

.PARAMETER MaxDeviceSample
    Maximum active Windows devices sampled individually for per-device Defender/BitLocker checks. Default: 200 (0 = all).

.PARAMETER SkipModuleInstall
    Fails fast instead of installing Microsoft.Graph.Authentication from PSGallery when the module is not pre-installed.

.EXAMPLE
    .\Start-IntuneAssessment.ps1 -CustomerName "Contoso" -TenantId "contoso.com" -AuthMode DeviceCode
    Runs the full read-only assessment on an Admin Server using Device Code sign-in and produces C:\IntuneAssessmentData\Contoso-IntuneAssessment-<timestamp>.zip.

.EXAMPLE
    .\Start-IntuneAssessment.ps1 -CustomerName "Contoso" -TenantId "00000000-0000-0000-0000-000000000000" -UseConsentedScopes
    Runs using pre-consented read-only Graph permissions without triggering a consent prompt.
#>
[CmdletBinding()]
param(
    [string]$CustomerName,

    [string]$TenantId,

    [string]$AdminUpn,

    [string]$OutputRoot = 'C:\IntuneAssessmentData',

    [ValidateSet('Auto', 'DeviceCode', 'Interactive')]
    [string]$AuthMode = 'Auto',

    [switch]$UseConsentedScopes,

    [bool]$IncludeDeepDive = $true,

    [int]$MaxDeviceSample = 200,

    [switch]$SkipModuleInstall
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

Write-Host ''
Write-Host '=========================================================================' -ForegroundColor Cyan
Write-Host '  Microsoft Intune & Conditional Access Optimization Collector (Read-Only)' -ForegroundColor Cyan
Write-Host '=========================================================================' -ForegroundColor Cyan

if ([string]::IsNullOrWhiteSpace($CustomerName)) {
    $CustomerName = (Read-Host 'Enter Customer Name (e.g. Contoso)').Trim()
}
if ([string]::IsNullOrWhiteSpace($CustomerName)) {
    throw 'CustomerName is required.'
}

if ([string]::IsNullOrWhiteSpace($TenantId)) {
    $TenantId = (Read-Host 'Enter Tenant ID (GUID) or primary domain (e.g. contoso.com)').Trim()
}
if ([string]::IsNullOrWhiteSpace($TenantId)) {
    throw 'TenantId or primary tenant domain is required.'
}

$slug = ($CustomerName -replace '[^A-Za-z0-9_-]', '')
if ([string]::IsNullOrWhiteSpace($slug)) { $slug = 'Customer' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$runFolder = Join-Path -Path (Join-Path -Path $OutputRoot -ChildPath $slug) -ChildPath "run-$stamp"
$exportFolder = Join-Path -Path $runFolder -ChildPath 'export'
$saltPath = Join-Path -Path (Join-Path -Path $OutputRoot -ChildPath $slug) -ChildPath 'label-salt.txt'
$zipPath = Join-Path -Path $OutputRoot -ChildPath ("{0}-IntuneAssessment-{1}.zip" -f $slug, $stamp)

$null = New-Item -ItemType Directory -Path $runFolder -Force
$null = New-Item -ItemType Directory -Path $exportFolder -Force

$logPath = Join-Path -Path $runFolder -ChildPath 'collector.log'
$global:IocGraphRequestCount = 0
$script:TranscriptStarted = $false
$script:ConnectedByRunner = $false

try {
    # 1. Detect OS type (Client vs Windows Server) and PowerShell edition
    $isWindowsServer = $false
    try {
        $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        if ($osInfo -and [int]$osInfo.ProductType -ne 1) {
            $isWindowsServer = $true
        }
    } catch { }
    Write-Host ("[1/6] Environment: PS {0} ({1}) | WindowsServer={2}" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $isWindowsServer) -ForegroundColor Gray

    # 2. Ensure Microsoft.Graph.Authentication is available
    if (-not (Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication')) {
        if ($SkipModuleInstall) {
            throw 'Microsoft.Graph.Authentication is not installed and -SkipModuleInstall was specified.'
        }
        Write-Host '[1/6] Installing Microsoft.Graph.Authentication in CurrentUser scope...' -ForegroundColor Yellow
        if ($PSVersionTable.PSVersion.Major -lt 7) {
            try {
                if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
                    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope CurrentUser | Out-Null
                }
            } catch { }
        }
        Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery -Force -AllowClobber
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

    # Disable WAM broker on Windows Server RDP sessions (prevents hidden sign-in dialog hangs)
    if ($isWindowsServer -or $AuthMode -eq 'DeviceCode') {
        $setOptCmd = Get-Command -Name 'Set-MgGraphOption' -ErrorAction SilentlyContinue
        if ($setOptCmd -and $setOptCmd.Parameters.ContainsKey('DisableLoginByWAM')) {
            Set-MgGraphOption -DisableLoginByWAM $true
            Write-Host '[1/6] Disabled WAM login broker for Windows Server / DeviceCode compatibility.' -ForegroundColor Gray
        }
    }

    # 3. Pre-sign-in OpenID tenant discovery check
    Write-Host ("[2/6] Verifying tenant '{0}' via Microsoft Entra OpenID metadata..." -f $TenantId) -ForegroundColor Cyan
    $openId = Invoke-RestMethod -Method GET -Uri ("https://login.microsoftonline.com/{0}/v2.0/.well-known/openid-configuration" -f [uri]::EscapeDataString($TenantId)) -ErrorAction Stop
    $resolvedTenantGuid = ''
    if ("$($openId.issuer)" -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        $resolvedTenantGuid = $Matches[1].ToLowerInvariant()
    }
    if ([string]::IsNullOrWhiteSpace($resolvedTenantGuid)) {
        throw "Could not resolve a valid Entra Tenant GUID for '$TenantId'."
    }
    Write-Host ("[2/6] Verified Entra Tenant GUID: {0}" -f $resolvedTenantGuid) -ForegroundColor Green

    # 4. Sign in BEFORE starting transcript or pipeline redirection so PS 5.1 prints the DeviceCode prompt immediately
    $requiredScopes = @(
        'DeviceManagementConfiguration.Read.All',
        'DeviceManagementScripts.Read.All',
        'DeviceManagementServiceConfig.Read.All',
        'DeviceManagementApps.Read.All',
        'DeviceManagementManagedDevices.Read.All',
        'DeviceManagementRBAC.Read.All',
        'Policy.Read.All',
        'Policy.Read.DeviceConfiguration',
        'User.Read.All',
        'Device.Read.All',
        'Group.Read.All',
        'Organization.Read.All',
        'LicenseAssignment.Read.All',
        'RoleManagement.Read.Directory',
        'Reports.Read.All',
        'ServiceHealth.Read.All',
        'ServiceMessage.Read.All',
        'BitlockerKey.ReadBasic.All',
        'CustomSecAttributeDefinition.Read.All'
    )

    $useDevAuth = ($AuthMode -eq 'DeviceCode') -or ($AuthMode -eq 'Auto' -and $isWindowsServer)
    Write-Host ("[3/6] Connecting to Microsoft Graph (Method={0}, UseConsentedScopes={1})..." -f ($(if ($useDevAuth) { 'DeviceCode' } else { 'Interactive' }), [bool]$UseConsentedScopes)) -ForegroundColor Cyan
    if ($useDevAuth) {
        Write-Host '      ACTION REQUIRED: Copy the code printed below and open https://microsoft.com/devicelogin in any browser to sign in.' -ForegroundColor Yellow
    }

    $connArgs = @{
        TenantId  = $resolvedTenantGuid
        NoWelcome = $true
    }
    if (-not $UseConsentedScopes) { $connArgs['Scopes'] = $requiredScopes }
    if ($useDevAuth) { $connArgs['UseDeviceAuthentication'] = $true }

    try {
        Microsoft.Graph.Authentication\Connect-MgGraph @connArgs
    } catch {
        if ($AuthMode -eq 'Auto' -and -not $useDevAuth) {
            Write-Warning "Interactive browser sign-in failed ($($_.Exception.Message)). Falling back automatically to Device Code flow..."
            $connArgs['UseDeviceAuthentication'] = $true
            Microsoft.Graph.Authentication\Connect-MgGraph @connArgs
        } else {
            throw
        }
    }
    $script:ConnectedByRunner = $true

    # Start transcript only AFTER interactive/device-code prompt completes so PS 5.1 never buffers Console.WriteLine
    try {
        Start-Transcript -Path $logPath -Append | Out-Null
        $script:TranscriptStarted = $true
    } catch { }

    # 5. Install full ProxyCommand HTTP GET-only guard + Connect/Disconnect session reuse guards
    $origCmd = Get-Command -Name 'Microsoft.Graph.Authentication\Invoke-MgGraphRequest' -CommandType Cmdlet -ErrorAction Stop
    $meta = [System.Management.Automation.CommandMetadata]::new($origCmd)
    $proxyCode = [System.Management.Automation.ProxyCommand]::Create($meta)
    $guardInject = @'
begin
{
    if ($PSBoundParameters.ContainsKey('Method') -and "$($PSBoundParameters['Method'])" -ine 'GET') {
        throw ("ReadOnlyGuardBlocked: HTTP method '{0}' is prohibited. This collector allows GET requests only." -f $PSBoundParameters['Method'])
    }
    if (-not $PSBoundParameters.ContainsKey('Method')) {
        $PSBoundParameters['Method'] = 'GET'
    }
    $global:IocGraphRequestCount = 1 + [int]$global:IocGraphRequestCount
    try {
'@
    $rxBegin = [regex]::new('begin\s*\{\s*try\s*\{')
    $guardedProxy = $rxBegin.Replace($proxyCode, $guardInject, 1)
    Set-Item -Path 'Function:\global:Invoke-MgGraphRequest' -Value ([scriptblock]::Create($guardedProxy)) -Force

    Set-Item -Path 'Function:\global:Connect-MgGraph' -Value {
        [CmdletBinding()]
        param(
            [string]$TenantId,
            [string[]]$Scopes,
            [string]$ContextScope,
            [switch]$NoWelcome,
            [switch]$UseDeviceCode,
            [switch]$UseDeviceAuthentication,
            [string]$ClientId,
            [string]$CertificateThumbprint
        )
        $activeCtx = Microsoft.Graph.Authentication\Get-MgContext
        if (-not $activeCtx) {
            throw 'Blocked: Start-IntuneAssessment.ps1 owns the Graph sign-in.'
        }
        return
    } -Force

    Set-Item -Path 'Function:\global:Disconnect-MgGraph' -Value {
        [CmdletBinding()]
        param()
        return
    } -Force

    $ctx = Get-MgContext
    if (-not $ctx -or "$($ctx.TenantId)".ToLowerInvariant() -ne $resolvedTenantGuid) {
        throw "Tenant mismatch after sign-in: expected '$resolvedTenantGuid', got '$($ctx.TenantId)'."
    }

    # Optional UPN check (supports native UPNs and B2B #EXT# UPNs)
    if (-not [string]::IsNullOrWhiteSpace($AdminUpn)) {
        $expectedNorm = $AdminUpn.Trim().ToLowerInvariant()
        $b2bPrefix = ($expectedNorm -replace '@', '_') + '#ext#@'
        $acctNorm = "$($ctx.Account)".Trim().ToLowerInvariant()
        if ($acctNorm -ne $expectedNorm -and -not $acctNorm.StartsWith($b2bPrefix)) {
            $meObj = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me?$select=userPrincipalName,mail' -OutputType PSObject
            $meMail = "$($meObj.mail)".Trim().ToLowerInvariant()
            if ($meMail -ne $expectedNorm) {
                throw "Signed-in account '$($ctx.Account)' does not match expected AdminUpn '$AdminUpn'."
            }
        }
    }

    $orgResp = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/organization?$select=id,displayName,verifiedDomains' -OutputType PSObject
    $org = @($orgResp.value) | Select-Object -First 1
    $defaultDomain = @($org.verifiedDomains | Where-Object { $_.isDefault } | ForEach-Object { $_.name }) | Select-Object -First 1
    Write-Host ("[3/6] Connected to '{0}' ({1}) as {2}" -f $org.displayName, $defaultDomain, $ctx.Account) -ForegroundColor Green

    # Quick endpoint access probe
    $probes = [ordered]@{
        'IntuneServiceConfig'  = 'https://graph.microsoft.com/v1.0/deviceManagement'
        'IntuneManagedDevices' = 'https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$top=1&$select=id'
        'ConditionalAccess'    = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$top=1&$select=id'
        'SubscribedSkus'       = 'https://graph.microsoft.com/v1.0/subscribedSkus'
    }
    $probeResults = [ordered]@{}
    foreach ($pk in $probes.Keys) {
        try {
            $null = Invoke-MgGraphRequest -Method GET -Uri $probes[$pk] -OutputType PSObject
            $probeResults[$pk] = '200 OK'
        } catch {
            $probeResults[$pk] = "Error: $($_.Exception.Message)"
        }
    }
    $accessSummary = [ordered]@{
        checkedUtc      = (Get-Date).ToUniversalTime().ToString('o')
        tenantId        = $resolvedTenantGuid
        tenantName      = "$($org.displayName)"
        defaultDomain   = "$defaultDomain"
        consentedScopes = @($ctx.Scopes)
        probes          = $probeResults
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $runFolder 'access-check.json'),
        ($accessSummary | ConvertTo-Json -Depth 6),
        [System.Text.UTF8Encoding]::new($true)
    )

    # 6. Run 209 Best-Practice Checks
    $checksScript = Join-Path -Path $PSScriptRoot -ChildPath 'Invoke-IntuneOptimizationChecks.ps1'
    $checksCsv = Join-Path -Path $runFolder -ChildPath 'checks.csv'
    Write-Host '[4/6] Running 209 Intune & Entra Optimization Checks...' -ForegroundColor Cyan
    & $checksScript -OutputPath $checksCsv -MaxDeviceSample $MaxDeviceSample -UseConsentedScopes

    # 7. Run 20-file Configuration, AppProtection & PointOfSale Exporter
    $exportScript = Join-Path -Path $PSScriptRoot -ChildPath 'Export-IntuneOptimizationData.ps1'
    Write-Host '[5/6] Exporting Configuration, App Protection, Conditional Access & POS inventories...' -ForegroundColor Cyan
    & $exportScript -OutputFolder $exportFolder -LabelSaltPath $saltPath -UseConsentedScopes

    # 8. Run Deep-Dive SKU & Live Conflict Collector
    $deepDiveJson = Join-Path -Path $runFolder -ChildPath 'deep-dive.json'
    if ($IncludeDeepDive) {
        $deepDiveScript = Join-Path -Path $PSScriptRoot -ChildPath 'Invoke-IntuneDeepDive.ps1'
        Write-Host '[6/6] Running Deep-Dive SKU, Co-Management & Live Conflict Collector...' -ForegroundColor Cyan
        & $deepDiveScript -OutputPath $deepDiveJson
    } else {
        Write-Host '[6/6] Skipping Deep-Dive collector (-IncludeDeepDive:$false).' -ForegroundColor Gray
    }

    # Write run manifest
    $manifest = [ordered]@{
        customerName      = $CustomerName
        tenantId          = $resolvedTenantGuid
        defaultDomain     = "$defaultDomain"
        completedUtc      = (Get-Date).ToUniversalTime().ToString('o')
        psVersion         = "$($PSVersionTable.PSVersion)"
        isWindowsServer   = $isWindowsServer
        includeDeepDive   = $IncludeDeepDive
        totalGraphGets    = [int]$global:IocGraphRequestCount
        readOnlyEnforced  = $true
    }
    [System.IO.File]::WriteAllText(
        (Join-Path $runFolder 'run-manifest.json'),
        ($manifest | ConvertTo-Json -Depth 5),
        [System.Text.UTF8Encoding]::new($true)
    )
} finally {
    Remove-Item -Path 'Function:\global:Invoke-MgGraphRequest' -ErrorAction SilentlyContinue
    Remove-Item -Path 'Function:\global:Connect-MgGraph' -ErrorAction SilentlyContinue
    Remove-Item -Path 'Function:\global:Disconnect-MgGraph' -ErrorAction SilentlyContinue
    Remove-Variable -Name 'IocGraphRequestCount' -Scope Global -ErrorAction SilentlyContinue
    if ($script:ConnectedByRunner) {
        try { Microsoft.Graph.Authentication\Disconnect-MgGraph | Out-Null } catch { }
        Write-Host 'Disconnected Microsoft Graph session cleanly.' -ForegroundColor Gray
    }
    if ($script:TranscriptStarted) {
        try { Stop-Transcript | Out-Null } catch { }
    }
}

# Package portable ZIP outside runFolder for easy copy off the Admin Server
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
Compress-Archive -Path (Join-Path $runFolder '*') -DestinationPath $zipPath -Force

Write-Host ''
Write-Host '=========================================================================' -ForegroundColor Green
Write-Host '  COLLECTION COMPLETE (100% Read-Only)' -ForegroundColor Green
Write-Host ("  Run Folder : {0}" -f $runFolder) -ForegroundColor Green
Write-Host ("  Portable ZIP: {0}" -f $zipPath) -ForegroundColor Yellow
Write-Host '  Copy the .zip file above off the Admin Server for offline analysis.' -ForegroundColor Green
Write-Host '=========================================================================' -ForegroundColor Green
