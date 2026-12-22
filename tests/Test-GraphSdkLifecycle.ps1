#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
Add-Type -AssemblyName System.Net.Http,System.IO.Compression,System.IO.Compression.FileSystem
$sdkTypes = [AppDomain]::CurrentDomain.GetAssemblies() |
    Where-Object { $_.GetName().Name -like '*Graph*Authentication*' } |
    ForEach-Object { $_.GetTypes() }
$sessionType = $sdkTypes | Where-Object FullName -eq 'Microsoft.Graph.PowerShell.Authentication.GraphSession' | Select-Object -First 1
$contextType = $sdkTypes | Where-Object FullName -eq 'Microsoft.Graph.PowerShell.Authentication.AuthContext' | Select-Object -First 1
$helperType = $sdkTypes | Where-Object FullName -eq 'Microsoft.Graph.PowerShell.Authentication.Helpers.HttpHelpers' | Select-Object -First 1
$cacheType = $sdkTypes | Where-Object Name -eq InMemoryTokenCache | Select-Object -First 1
Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public sealed class OfflineEvidenceHandler : HttpMessageHandler {
    public static int Calls;
    public static int Submissions;
    public static int Polls;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) {
        if (request.RequestUri.Host != "graph.microsoft.com")
            throw new InvalidOperationException("Unexpected HTTP destination in offline test.");
        Calls++;
        string path = request.RequestUri.AbsolutePath;
        string json = "{\"value\":[]}";
        if (request.Method == HttpMethod.Post && path == "/beta/deviceManagement/reports/exportJobs") {
            Submissions++;
            json = "{\"id\":\"offline-job\",\"status\":\"inProgress\"}";
        } else if (request.Method == HttpMethod.Get && path == "/beta/deviceManagement/reports/exportJobs/offline-job") {
            Polls++;
            json = "{\"id\":\"offline-job\",\"status\":\"completed\",\"url\":\"https://mock.blob.core.windows.net/report/test.zip?sig=SYNTHETIC\"}";
        } else if (request.Method == HttpMethod.Get && path == "/beta/deviceManagement/deviceConfigurations") {
            json = "{\"value\":[{\"id\":\"legacy1\",\"displayName\":\"Synthetic legacy policy\"}]}";
        } else if (request.Method == HttpMethod.Get && path == "/beta/deviceManagement/deviceConfigurations/legacy1") {
            json = "{\"id\":\"legacy1\",\"displayName\":\"Synthetic legacy policy\"}";
        } else if (request.Method == HttpMethod.Get && path == "/beta/deviceManagement/deviceCompliancePolicies") {
            json = "{\"value\":[{\"id\":\"compliance1\",\"displayName\":\"Synthetic compliance policy\"}]}";
        } else if (request.Method == HttpMethod.Get && path == "/beta/deviceManagement/deviceCompliancePolicies/compliance1") {
            json = "{\"id\":\"compliance1\",\"displayName\":\"Synthetic compliance policy\"}";
        } else if (request.Method == HttpMethod.Get && path == "/v1.0/deviceManagement/deviceCompliancePolicies/compliance1") {
            json = "{\"id\":\"compliance1\",\"scheduledActionsForRule\":[{\"id\":\"rule1\",\"scheduledActionConfigurations\":[{\"id\":\"action1\",\"actionType\":\"block\",\"gracePeriodHours\":24}]}]}";
        } else if (request.Method == HttpMethod.Get && path == "/beta/deviceManagement/managedDevices") {
            json = "{\"value\":[{\"id\":\"device1\"}]}";
        } else if (request.Method != HttpMethod.Get) {
            throw new InvalidOperationException("Unexpected write in offline test.");
        }
        var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.RequestMessage = request;
        response.Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
        return Task.FromResult(response);
    }
}
'@ -ReferencedAssemblies @([System.Net.Http.HttpClient].Assembly.Location, [System.Net.HttpStatusCode].Assembly.Location)

$session = $sessionType::Instance
if ($session.AuthContext) { throw 'Run this offline test in a fresh PowerShell process, without a signed-in Graph context.' }
$context = $contextType::new()
$context.Environment = 'Global'
$context.TenantId = '11111111-1111-1111-1111-111111111111'
$context.ClientId = '22222222-2222-2222-2222-222222222222'
$context.AuthType = 'AppOnly'
$context.TokenCredentialType = 'ClientSecret'
$context.ClientSecret = ConvertTo-SecureString 'offline-placeholder-not-a-credential' -AsPlainText -Force
$context.ContextScope = 'Process'
$context.PSHostVersion = $PSVersionTable.PSVersion
$context.Scopes = @('DeviceManagementConfiguration.Read.All','DeviceManagementManagedDevices.Read.All',
    'DeviceManagementApps.Read.All','DeviceManagementScripts.Read.All','DeviceManagementServiceConfig.Read.All',
    'DeviceManagementRBAC.Read.All','Policy.Read.All','Group.Read.All','Member.Read.Hidden','User.Read.All',
    'Device.Read.All','Organization.Read.All')
$session.AuthContext = $context
$session.Environment = Get-MgEnvironment -Name Global
$session.InMemoryTokenCache = $cacheType::new()
$fixture = @{ Rebuilds = 0 }

function Set-MgRequestContext {
    [CmdletBinding()]
    param([int]$MaxRetry)
    $previousClient = $session.GraphHttpClient
    Microsoft.Graph.Authentication\Set-MgRequestContext -MaxRetry $MaxRetry -ErrorAction Stop | Out-Null
    try {
        # Build authentication middleware but never send it a request or acquire a token.
        $builtClient = $helperType::GetGraphHttpClient()
        $builtClient.Dispose()
        $fixture.Rebuilds++
    } finally {
        $session.GraphHttpClient = $null
        if ($previousClient) { $previousClient.Dispose() }
    }
    $offlineClient = [System.Net.Http.HttpClient]::new([OfflineEvidenceHandler]::new())
    $offlineClient.BaseAddress = [Uri]'https://graph.microsoft.com/'
    $session.GraphHttpClient = $offlineClient
}
function Start-Sleep {
    param([int]$Seconds,[int]$Milliseconds)
    if ($PSBoundParameters.ContainsKey('Milliseconds')) {
        if ($Milliseconds -ne 250) { throw 'Unexpected request pacing delay.' }
        return
    }
    if ($Seconds -ne 8) { throw "Unexpected delay in offline SDK test: $Seconds" }
}
function Connect-MgGraph { throw 'Authentication is forbidden in this offline test.' }
function Disconnect-MgGraph { throw 'Authentication is forbidden in this offline test.' }
function Invoke-WebRequest {
    [CmdletBinding()]
    param([string]$Uri,[string]$OutFile,[switch]$UseBasicParsing)
    if ($Uri -ne 'https://mock.blob.core.windows.net/report/test.zip?sig=SYNTHETIC') {
        throw 'Network downloads are forbidden in this offline test.'
    }
    $archive = [IO.Compression.ZipFile]::Open($OutFile,[IO.Compression.ZipArchiveMode]::Create)
    try {
        $writer = [IO.StreamWriter]::new($archive.CreateEntry('report.csv').Open())
        try {
            $writer.WriteLine('PolicyId,PolicyName,IntuneDeviceId,DeviceName,UPN,PolicyStatus,PspdpuLastModifiedTimeUtc,UnifiedPolicyPlatformType,UnifiedPolicyType,ReportStatus')
            $writer.WriteLine('legacy1,Synthetic policy,device1,Synthetic device,user@example.invalid,0,2026-01-01T00:00:00Z,0,0,0')
        } finally { $writer.Dispose() }
    } finally { $archive.Dispose() }
}

$repository = Split-Path -Parent $PSScriptRoot
$outputRoot = Join-Path $env:TEMP ('intune-sdk-lifecycle-' + [Guid]::NewGuid().ToString('N'))
try {
    $global:LASTEXITCODE = 0
    $null = & (Join-Path $repository 'Start-IntuneEvidence.ps1') -TenantId $context.TenantId -ClientId $context.ClientId `
        -OutputRoot $outputRoot -BulkConfigurationStatus -SkipModuleInstall 6>$null
    if ($LASTEXITCODE -ne 2) { throw 'Expected explicit incomplete status for omitted legacy live statuses.' }
    if ($session.Environment.Name -ne 'Global' -or
        $session.Environment.AzureADEndpoint -ne 'https://login.microsoftonline.com') {
        throw 'The real SDK authentication environment was changed by the collector.'
    }
    $catalog = Get-Content -LiteralPath (Join-Path $repository 'IntuneReportNames.json') -Raw | ConvertFrom-Json
    if ([OfflineEvidenceHandler]::Submissions -ne $catalog.Count -or
        [OfflineEvidenceHandler]::Polls -ne $catalog.Count -or $fixture.Rebuilds -ne 6) {
        throw "The report/configuration/report lifecycle did not complete: submissions=$([OfflineEvidenceHandler]::Submissions), polls=$([OfflineEvidenceHandler]::Polls), rebuilds=$($fixture.Rebuilds)."
    }
    $archives = @(Get-ChildItem -LiteralPath $outputRoot -Filter '*.zip' -File)
    if ($archives.Count -ne 1) { throw 'The offline SDK run did not create its evidence archive.' }
    $archive = [IO.Compression.ZipFile]::OpenRead($archives[0].FullName)
    try {
        $manifests = @{}
        foreach ($path in @('bulk-configuration-status/coverage.json','configuration/coverage.json','reports/coverage.json')) {
            $entry = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq $path })[0]
            $reader = [IO.StreamReader]::new($entry.Open())
            try { $manifests[$path] = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        }
        $configuration = $manifests['configuration/coverage.json']
        $incompleteRequests = @($configuration.requests | Where-Object { $_.status -ne 'complete' })
        if ($configuration.requests.Count -le 1 -or $incompleteRequests.Count -ne 2 -or
            @($incompleteRequests | Where-Object status -ne 'skipped').Count -or
            'deviceConfigurations/legacy1/deviceStatuses' -notin @($incompleteRequests.name) -or
            'managedDevices/device1/deviceConfigurationStates' -notin @($incompleteRequests.name) -or
            @($configuration.requests | Where-Object retrieval -eq 'expanded-response').Count -ne 1) {
            throw 'The real SDK did not complete configuration collection apart from the explicitly omitted live status.'
        }
        foreach ($path in @('bulk-configuration-status/coverage.json','reports/coverage.json')) {
            if ($manifests[$path].failedReports -ne 0 -or $manifests[$path].skippedReports -ne 0 -or
                @($manifests[$path].reports | Where-Object { $_.status -ne 'downloaded' }).Count) {
                throw 'The real SDK did not complete and archive every synthetic report export.'
            }
        }
    } finally { $archive.Dispose() }
    Write-Output "PASS real SDK $((Get-Module Microsoft.Graph.Authentication).Version): $([OfflineEvidenceHandler]::Submissions) report submissions, $([OfflineEvidenceHandler]::Polls) polls, $($fixture.Rebuilds) client rebuilds; no network or sign-in."
} finally {
    if ($session.GraphHttpClient) { $session.GraphHttpClient.Dispose(); $session.GraphHttpClient = $null }
    $session.AuthContext = $null
    if (Test-Path -LiteralPath $outputRoot) { Remove-Item -LiteralPath $outputRoot -Recurse -Force }
}
