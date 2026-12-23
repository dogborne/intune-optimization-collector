#Requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('local','bootstrap','partial','throttle','interleaved-throttle','report-limit','long-retry','late-long-retry','sdk-exhaustion','uri-error','export-throttle','export-uri-error','bulk','bulk-poll','bulk-fail','bulk-invalid','bulk-throttle','bulk-uri-error','reports-only','resume','upload','wrong-tenant','wrong-client','missing-scope','missing-script-scope')][string]$Scenario = 'local'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$repository = Split-Path -Parent $PSScriptRoot
$fixture = @{
    Scenario=$Scenario; Tenant='11111111-1111-1111-1111-111111111111'; ClientId='22222222-2222-2222-2222-222222222222'
    Connected=$false; Connects=0; Disconnects=0; Downloads=0; Uploads=0; Gets=0; ReportExports=0; ReportPolls=0; SelectedColumns=@(); ReportNames=[System.Collections.Generic.List[string]]::new()
    Revision=('a'*40); Repository=$repository
    RequestContext=[pscustomobject]@{MaxRetry=3}; PacedGets=0; Sleeps=0; SleepSeconds=[System.Collections.Generic.List[int]]::new(); RequestedUris=[System.Collections.Generic.List[string]]::new()
}
function Get-MgRequestContext { $fixture.RequestContext }
function Set-MgRequestContext {
    [CmdletBinding()]
    param([int]$MaxRetry)
    $fixture.RequestContext.MaxRetry=$MaxRetry
}
function Start-Sleep {
    param([int]$Seconds,[int]$Milliseconds)
    if ($PSBoundParameters.ContainsKey('Milliseconds')) {
        if ($Milliseconds -ne 250) { throw 'Unexpected request pacing delay' }
        $fixture.PacedGets++
        return
    }
    if (@(Get-PSCallStack | Where-Object { $_.ScriptName -like '*Export-IntuneEvidenceReports.ps1' }).Count) {
        if ($Seconds -ne 8) { throw 'Unexpected export pacing delay' }
        return
    }
    if (($fixture.Scenario -in @('throttle','interleaved-throttle') -and $Seconds -notin @(8,9)) -or
        ($fixture.Scenario -in @('report-limit','late-long-retry') -and $Seconds -notin @(3,5,8,9)) -or
        $fixture.Scenario -notin @('throttle','interleaved-throttle','report-limit','late-long-retry')) { throw 'Unexpected retry delay' }
    $fixture.Sleeps++
    $fixture.SleepSeconds.Add($Seconds)
}
function Get-Random { param([int]$Minimum,[int]$Maximum) return 1 }
if ($Scenario -in @('wrong-tenant','wrong-client','missing-scope','missing-script-scope')) { $fixture.Connected=$true }
function Get-Module {
    param([string]$Name,[switch]$ListAvailable)
    if ($Name -ne 'Microsoft.Graph.Authentication' -or -not $ListAvailable) { throw 'Unexpected module lookup' }
    [pscustomobject]@{Name=$Name}
}
function Import-Module {
    [CmdletBinding()]
    param([string]$Name)
    if ($Name -ne 'Microsoft.Graph.Authentication') { throw 'Unexpected import' }
}
function Get-MgContext {
    if ($fixture.Connected) {
        $clientId=$fixture.ClientId
        if ($fixture.Scenario -eq 'wrong-client') { $clientId='33333333-3333-3333-3333-333333333333' }
        $scopes=@(
        'DeviceManagementConfiguration.Read.All','DeviceManagementManagedDevices.Read.All','DeviceManagementApps.Read.All',
        'DeviceManagementScripts.Read.All','DeviceManagementServiceConfig.Read.All','DeviceManagementRBAC.Read.All','Policy.Read.All','Group.Read.All',
        'Member.Read.Hidden','User.Read.All','Device.Read.All','Organization.Read.All'
        )
        if ($fixture.Scenario -eq 'missing-scope') { $scopes=$scopes | Where-Object { $_ -ne 'Member.Read.Hidden' } }
        if ($fixture.Scenario -eq 'missing-script-scope') { $scopes=$scopes | Where-Object { $_ -ne 'DeviceManagementScripts.Read.All' } }
        [pscustomobject]@{TenantId=$fixture.Tenant;ClientId=$clientId;Account='test@example.invalid';Scopes=$scopes}
    }
}
function Connect-MgGraph {
    param($TenantId,$ClientId,$ContextScope,$UseDeviceAuthentication,$NoWelcome,$Scopes)
    if ($TenantId -ne $fixture.Tenant -or $ClientId -ne $fixture.ClientId -or $ContextScope -ne 'Process' -or -not $UseDeviceAuthentication -or -not $NoWelcome -or 'Member.Read.Hidden' -notin $Scopes -or 'DeviceManagementScripts.Read.All' -notin $Scopes -or $Scopes.Count -ne 12) { throw 'Unexpected authentication parameters' }
    $fixture.Connected=$true
    $fixture.Connects++
}
function Disconnect-MgGraph {
    [CmdletBinding()]
    param()
    $fixture.Connected=$false
    $fixture.Disconnects++
}
function Invoke-MgGraphRequest {
    [CmdletBinding()]
    param($Method,$Uri,$OutputType,$Body,$ContentType,$StatusCodeVariable,$ResponseHeadersVariable,[switch]$SkipHttpErrorCheck)
    if ($OutputType -ne 'PSObject') { throw 'Unexpected Graph output format' }
    if ($Method -eq 'POST') {
        if ($fixture.RequestContext.MaxRetry -ne 0) { throw 'SDK retries were not disabled during report exports.' }
        $fixture.ReportExports++
        if ($Uri -ne '/beta/deviceManagement/reports/exportJobs' -or $ContentType -ne 'application/json' -or -not ($Body | ConvertFrom-Json).reportName) { throw 'Unexpected Graph write' }
        $request = $Body | ConvertFrom-Json
        $fixture.ReportNames.Add([string]$request.reportName)
        $fixture.SelectedColumns = @($request.select)
        if ($fixture.Scenario -eq 'export-throttle') { throw 'HTTP 429 TooManyRequests' }
        if ($fixture.Scenario -in @('export-uri-error','bulk-uri-error')) {
            throw [System.InvalidOperationException]::new('Synthetic SDK failure',
                [System.UriFormatException]::new('Invalid URI: The format of the URI could not be determined.'))
        }
        if ($fixture.Scenario -in @('bulk','bulk-poll','bulk-fail','bulk-invalid','bulk-throttle') -and $fixture.ReportExports -eq 1) {
            if ($fixture.Gets -ne 0 -or $request.reportName -ne 'DeviceStatusesByConfigurationProfile' -or
                'PolicyId' -notin $fixture.SelectedColumns -or 'IntuneDeviceId' -notin $fixture.SelectedColumns) {
                throw 'The selected bulk report was not requested before configuration collection.'
            }
            if ($fixture.Scenario -eq 'bulk-fail') { throw 'Synthetic export failure' }
            if ($fixture.Scenario -eq 'bulk-throttle') { throw 'HTTP 429 TooManyRequests' }
            if ($fixture.Scenario -eq 'bulk-poll') { return [pscustomobject]@{id='test';status='inProgress'} }
        }
        return [pscustomobject]@{id='test';status='completed';url='https://mock.blob.core.windows.net/report/test.zip?sig=SYNTHETIC'}
    }
    if ($Method -ne 'GET') { throw 'Unexpected method' }
    if ($fixture.RequestContext.MaxRetry -ne 0) { throw 'SDK retries were not disabled during configuration collection.' }
    if ($Uri -notmatch '^/(?:beta|v1\.0)/') { throw 'Expected an SDK-relative Graph GET URI.' }
    $Uri = "https://graph.microsoft.com$Uri"
    if ($Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/reports/exportJobs/test') {
        $fixture.ReportPolls++
        return [pscustomobject]@{id='test';status='completed';url='https://mock.blob.core.windows.net/report/test.zip?sig=SYNTHETIC'}
    }
    $fixture.Gets++
    $fixture.RequestedUris.Add($Uri)
    if ($fixture.Scenario -eq 'uri-error') {
        throw [System.InvalidOperationException]::new('Synthetic SDK failure',
            [System.UriFormatException]::new('Invalid URI: The format of the URI could not be determined.'))
    }
    if ($fixture.Scenario -eq 'sdk-exhaustion' -and $Uri -match '/deviceConfigurations/[^/]+/deviceStatuses$') {
        $exception = [System.InvalidOperationException]::new('Too many retries performed. More than 3 retries encountered while sending the request.')
        $exception.Data['GraphRequestId'] = 'runner-throttle-exhausted'
        throw $exception
    }
    if ($fixture.Scenario -eq 'throttle' -or
        ($fixture.Scenario -eq 'interleaved-throttle' -and $Uri -match '/deviceConfigurations/[^/]+/deviceStatuses$')) {
        Set-Variable -Name $StatusCodeVariable -Value 429 -Scope 1
        Set-Variable -Name $ResponseHeadersVariable -Value @{'Retry-After'='7';'request-id'='runner-429'} -Scope 1
        return [pscustomobject]@{error=[pscustomobject]@{code='TooManyRequests';message='Synthetic throttling'}}
    }
    if ($fixture.Scenario -in @('long-retry','late-long-retry') -or
        ($fixture.Scenario -eq 'report-limit' -and $Uri -match '/deviceConfigurations/[^/]+/deviceStatuses$')) {
        Set-Variable -Name $StatusCodeVariable -Value 429 -Scope 1
        $retryAfter = if ($fixture.Scenario -eq 'long-retry' -or ($fixture.Scenario -eq 'late-long-retry' -and $fixture.Gets -eq 4)) { '121' } else { '2' }
        Set-Variable -Name $ResponseHeadersVariable -Value @{'Retry-After'=$retryAfter;'request-id'='report-429'} -Scope 1
        return [pscustomobject]@{error=[pscustomobject]@{code='TooManyRequests';message='You have reached the tenant limit for this report. Retry after the indicated delay.'}}
    }
    if ($StatusCodeVariable) { Set-Variable -Name $StatusCodeVariable -Value 200 -Scope 1 }
    if ($ResponseHeadersVariable) { Set-Variable -Name $ResponseHeadersVariable -Value @{} -Scope 1 }
    if ($fixture.Scenario -eq 'partial' -and $Uri -like '*/assignmentFilters') {
        if ($StatusCodeVariable) { Set-Variable -Name $StatusCodeVariable -Value 403 -Scope 1 }
        return [pscustomobject]@{error=[pscustomobject]@{code='Forbidden';message='Simulated access denied'}}
    }
    if ($fixture.Scenario -in @('sdk-exhaustion','interleaved-throttle','report-limit','bulk','bulk-poll','bulk-fail','bulk-invalid') -and $Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/deviceConfigurations') {
        return [pscustomobject]@{ value = @(1..4 | ForEach-Object { [pscustomobject]@{ id = "legacy$_"; displayName = "Legacy policy $_" } }) }
    }
    if ($fixture.Scenario -in @('bulk','bulk-poll','bulk-fail','bulk-invalid') -and $Uri -eq 'https://graph.microsoft.com/beta/deviceManagement/managedDevices') {
        return [pscustomobject]@{ value = @(1..3 | ForEach-Object { [pscustomobject]@{ id = "device$_" } }) }
    }
    if ($fixture.Scenario -in @('bulk','bulk-poll','bulk-fail','bulk-invalid') -and $Uri -match '/managedDevices/[^/]+/deviceCompliancePolicyStates$') {
        return [pscustomobject]@{value=@([pscustomobject]@{id='state1'})}
    }
    if ($Uri -match '/managedDevices/[^/]+/deviceConfigurationStates') {
        throw 'Bulk mode must not request the per-device configuration-state endpoint.'
    }
    if ($fixture.Scenario -in @('bulk','bulk-poll','bulk-fail','bulk-invalid') -and
        $Uri -match '/managedDevices/[^/]+/deviceCompliancePolicyStates/[^/]+/settingStates$') {
        throw 'Bulk mode must not request per-device compliance setting states.'
    }
    [pscustomobject]@{value=@()}
}
function Invoke-WebRequest {
    [CmdletBinding()]
    param($Uri,$OutFile,[switch]$UseBasicParsing)
    if (-not $UseBasicParsing) { throw 'Expected basic parsing for Windows PowerShell' }
    if ($Uri -like "https://raw.githubusercontent.com/dogborne/intune-optimization-collector/$($fixture.Revision)/*") {
        $fixture.Downloads++
        Copy-Item -LiteralPath (Join-Path $fixture.Repository ([Uri]$Uri).Segments[-1]) -Destination $OutFile
    } elseif ($Uri -like 'https://mock.blob.core.windows.net/*') {
        $archive=[IO.Compression.ZipFile]::Open($OutFile,[IO.Compression.ZipArchiveMode]::Create)
        try {
            $writer=[IO.StreamWriter]::new($archive.CreateEntry('report.csv').Open())
            try {
                if ($fixture.SelectedColumns.Count -and $fixture.SelectedColumns[0] -and $fixture.Scenario -ne 'bulk-invalid') {
                    $writer.WriteLine(($fixture.SelectedColumns -join ','))
                } else { $writer.WriteLine('Synthetic report') }
            } finally { $writer.Dispose() }
        } finally { $archive.Dispose() }
    } else { throw 'Unexpected network download' }
}
function Invoke-RestMethod {
    [CmdletBinding()]
    param($Uri,$Method,$Headers,$InFile,$ContentType)
    if ($Uri -eq 'https://api.github.com/repos/dogborne/intune-optimization-collector/commits/main') { return [pscustomobject]@{sha=$fixture.Revision} }
    if ($Method -ne 'Put' -or ([Uri]$Uri).Host -ne 'mockstorage123.blob.core.windows.net' -or $Headers['If-None-Match'] -ne '*' -or -not (Test-Path -LiteralPath $InFile) -or $ContentType -ne 'application/octet-stream') { throw 'Unexpected upload' }
    $fixture.Uploads++
}
function Read-Host {
    param([string]$Prompt,[switch]$AsSecureString)
    if (-not $Prompt -or -not $AsSecureString) { throw 'Expected hidden upload prompt' }
    $expiry=[Uri]::EscapeDataString([DateTimeOffset]::UtcNow.AddMinutes(10).ToString('o'))
    ConvertTo-SecureString "https://mockstorage123.blob.core.windows.net/drop/test.zip?sr=b&spr=https&sp=cw&se=$expiry&sig=SYNTHETIC" -AsPlainText -Force
}
$arguments=@{TenantId=$fixture.Tenant;ClientId=$fixture.ClientId;CustomerName='Test';OutputRoot=$OutputDirectory}
if ($Scenario -eq 'resume') {
    $prior=Join-Path $OutputDirectory 'prior'
    $configuration=Join-Path $prior 'configuration'
    $null=New-Item -ItemType Directory -Path (Join-Path $configuration 'families\configurationPolicies') -Force
    [IO.File]::WriteAllText((Join-Path $configuration 'families\configurationPolicies\index.json'),'[]')
    $sourceManifest=@{
        tenantId=$fixture.Tenant
        requests=@(@{
            name='configurationPolicies'; request='https://graph.microsoft.com/beta/deviceManagement/configurationPolicies'
            file='families\configurationPolicies\index.json'; status='complete'; count=0; pages=1
            startedUtc='2026-01-01T00:00:00Z'; completedUtc='2026-01-01T00:00:01Z'
        })
    }
    [IO.File]::WriteAllText((Join-Path $configuration 'coverage.json'),(ConvertTo-Json $sourceManifest -Depth 10))
    foreach ($component in @('bulk-configuration-status','reports')) {
        $directory=Join-Path $prior $component
        $null=New-Item -ItemType Directory -Path $directory -Force
        $name=if($component -eq 'reports') {'ActiveMalware'} else {'DeviceStatusesByConfigurationProfile'}
        $columns=if($component -eq 'reports') {@()} else {
            @('PolicyId','PolicyName','IntuneDeviceId','DeviceName','UPN','PolicyStatus',
                'PspdpuLastModifiedTimeUtc','UnifiedPolicyPlatformType','UnifiedPolicyType','ReportStatus')
        }
        $fixture.SelectedColumns=@($columns)
        $file=Join-Path $directory "$name.zip"
        Invoke-WebRequest -Uri 'https://mock.blob.core.windows.net/report/test.zip' -OutFile $file -UseBasicParsing
        $sourceManifest=@{
            tenantId=$fixture.Tenant
            reports=@(@{
                reportName=$name; filter=''; selectedColumns=@($columns); file="$name.zip"; status='downloaded'
                sha256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash; jobId='old-job'
                startedUtc='2026-01-01T00:00:00Z'; completedUtc='2026-01-01T00:00:01Z'
            })
        }
        [IO.File]::WriteAllText((Join-Path $directory 'coverage.json'),(ConvertTo-Json $sourceManifest -Depth 10))
    }
    $arguments.ResumeFrom=$prior
    $arguments.BulkConfigurationStatus=$true
}
if ($Scenario -eq 'upload') { $arguments.Upload=$true; $arguments.StorageAccountName='mockstorage123' }
if ($Scenario -in @('bulk','bulk-poll','bulk-fail','bulk-invalid','bulk-throttle','bulk-uri-error')) { $arguments.BulkConfigurationStatus=$true }
if ($Scenario -eq 'reports-only') { $arguments.ReportsOnly=$true }
if ($Scenario -eq 'wrong-tenant') { $arguments.TenantId='44444444-4444-4444-4444-444444444444' }
$failure=$null
try {
    if ($Scenario -eq 'bootstrap') {
        & ([scriptblock]::Create((Get-Content -LiteralPath (Join-Path $repository 'Start-IntuneEvidence.ps1') -Raw))) @arguments
    } else {
        & (Join-Path $repository 'Start-IntuneEvidence.ps1') @arguments
    }
} catch { $failure=$_.Exception.Message }
$code=$LASTEXITCODE
if ($Scenario -in @('wrong-tenant','wrong-client','missing-scope','missing-script-scope')) {
    if (-not $failure -or $fixture.Gets -or (Test-Path -LiteralPath $OutputDirectory)) { throw "Invalid existing session ($Scenario) was not blocked before collection" }
} else {
    if ($failure) { throw $failure }
    if ($fixture.Connects -ne 1 -or $fixture.Disconnects -ne 1 -or ($fixture.Gets -lt 1 -and $Scenario -notin @('bulk-throttle','bulk-uri-error','reports-only')) -or $fixture.RequestContext.MaxRetry -ne 3 -or $fixture.PacedGets -ne $fixture.Gets) { throw 'Authentication lifecycle, pacing or SDK retry-setting restoration failed' }
    $archives=@(Get-ChildItem -LiteralPath $OutputDirectory -Filter '*.zip')
    if ($archives.Count -ne 1) { throw 'Expected one output archive' }
    $archive=[IO.Compression.ZipFile]::OpenRead($archives[0].FullName)
    try {
        $entries=@($archive.Entries | ForEach-Object { $_.FullName.Replace('\','/') })
        if ('configuration/coverage.json' -notin $entries -or 'reports/coverage.json' -notin $entries) { throw 'Coverage manifests missing from archive' }
        if ($Scenario -eq 'resume') {
            $readResumedManifest = {
                param($path)
                $entry=@($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq $path })[0]
                $reader=[IO.StreamReader]::new($entry.Open())
                try { $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            }
            $config=& $readResumedManifest 'configuration/coverage.json'
            $bulk=& $readResumedManifest 'bulk-configuration-status/coverage.json'
            $reports=& $readResumedManifest 'reports/coverage.json'
            $catalog=Get-Content -LiteralPath (Join-Path $repository 'IntuneReportNames.json') -Raw | ConvertFrom-Json
            if ($config.reusedRequests -ne 1 -or $bulk.reusedReports -ne 1 -or $reports.reusedReports -ne 1 -or
                $fixture.ReportExports -ne ($catalog.Count - 2) -or
                'DeviceStatusesByConfigurationProfile' -in $fixture.ReportNames -or 'ActiveMalware' -in $fixture.ReportNames) {
                throw 'Runner did not forward resume sources or reuse older hash-less configuration and matching report exports.'
            }
        }
        if ($Scenario -eq 'reports-only') {
            $run = @(Get-ChildItem -LiteralPath $OutputDirectory -Directory)[0]
            $configuration = Get-Content -LiteralPath (Join-Path $run.FullName 'configuration\coverage.json') -Raw | ConvertFrom-Json
            $reports = Get-Content -LiteralPath (Join-Path $run.FullName 'reports\coverage.json') -Raw | ConvertFrom-Json
            if ($fixture.Gets -ne 0 -or $fixture.ReportExports -le 0 -or $configuration.runStatus -ne 'skipped' -or
                $configuration.stopReason -notmatch 'ReportsOnly' -or $reports.failedReports -ne 0 -or $code -ne 2) {
                throw 'Reports-only recovery did not omit configuration and retain explicit partial coverage.'
            }
        }
        if ($Scenario -in @('export-throttle','export-uri-error')) {
            $entry = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq 'reports/coverage.json' })[0]
            $reader = [IO.StreamReader]::new($entry.Open())
            try { $reportCoverage = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($fixture.ReportExports -ne 1 -or $reportCoverage.attemptedReports -ne 1 -or
                $reportCoverage.failedReports -ne 1 -or $reportCoverage.reports[0].status -ne 'failed' -or
                @($reportCoverage.reports | Where-Object { $_.status -eq 'skipped' }).Count -ne ($reportCoverage.reports.Count - 1)) {
                throw 'The export stop condition did not preserve the failure and skip remaining reports.'
            }
            if ($reportCoverage.stoppedForThrottling -ne ($Scenario -eq 'export-throttle') -or
                $reportCoverage.stoppedForClientError -ne ($Scenario -eq 'export-uri-error')) {
                throw 'A local SDK URI error was not distinguished from export throttling.'
            }
        }
        if ($Scenario -in @('bulk-throttle','bulk-uri-error')) {
            $configEntry = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq 'configuration/coverage.json' })[0]
            $reader = [IO.StreamReader]::new($configEntry.Open())
            try { $configurationCoverage = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            $bulkEntry = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq 'bulk-configuration-status/coverage.json' })[0]
            $reader = [IO.StreamReader]::new($bulkEntry.Open())
            try { $bulkCoverage = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            $reason = if ($Scenario -eq 'bulk-uri-error') { 'SDK URI error' } else { 'throttling' }
            if ($fixture.Gets -ne 0 -or $fixture.ReportExports -ne 1 -or $configurationCoverage.runStatus -ne 'skipped' -or
                $configurationCoverage.stopReason -notmatch $reason -or $bulkCoverage.failedReports -ne 1 -or
                $bulkCoverage.stoppedForClientError -ne ($Scenario -eq 'bulk-uri-error') -or
                $bulkCoverage.stoppedForThrottling -ne ($Scenario -eq 'bulk-throttle')) {
                throw 'Configuration collection did not stop after the priority report failed with a stop condition.'
            }
        }
        if ($Scenario -in @('bulk','bulk-poll','bulk-fail','bulk-invalid')) {
            if ('bulk-configuration-status/coverage.json' -notin $entries) { throw 'Bulk report coverage manifest missing.' }
            $readManifest = {
                param($path)
                $entry = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq $path })[0]
                $reader = [IO.StreamReader]::new($entry.Open())
                try { $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            }
            $bulkManifest = & $readManifest 'bulk-configuration-status/coverage.json'
            $configurationManifest = & $readManifest 'configuration/coverage.json'
            $reportsManifest = & $readManifest 'reports/coverage.json'
            $skipped = @($configurationManifest.requests | Where-Object { $_.name -match '^deviceConfigurations/[^/]+/deviceStatuses$' })
            if (-not $configurationManifest.legacyDeviceStatusesSkippedByRequest -or $skipped.Count -ne 4 -or
                @($skipped | Where-Object { $_.status -ne 'skipped' -or $null -ne $_.file -or $null -ne $_.count }).Count -ne 0 -or
                @($fixture.RequestedUris | Where-Object { $_ -match '/deviceConfigurations/[^/]+/deviceStatuses$' }).Count -ne 0) {
                throw 'Bulk mode did not explicitly record all omitted legacy status requests.'
            }
            $deviceSkips = @($configurationManifest.requests | Where-Object { $_.name -match '^managedDevices/[^/]+/deviceConfigurationStates$' })
            if (-not $configurationManifest.deviceConfigurationStatesSkippedByRequest -or $deviceSkips.Count -ne 3 -or
                @($deviceSkips | Where-Object { $_.status -ne 'skipped' -or $null -ne $_.file }).Count -or
                $configurationManifest.skippedRequests -ne 10 -or $configurationManifest.failedRequests -ne 0) {
                throw 'Bulk mode did not distinguish omitted per-device configuration states from failures.'
            }
            $complianceSkips = @($configurationManifest.requests | Where-Object { $_.name -match '^managedDevices/[^/]+/deviceCompliancePolicyStates/[^/]+/settingStates$' })
            if (-not $configurationManifest.complianceSettingStatesSkippedByRequest -or $complianceSkips.Count -ne 3 -or
                @($complianceSkips | Where-Object { $_.status -ne 'skipped' -or $null -ne $_.file }).Count -or
                @($fixture.RequestedUris | Where-Object { $_ -match '/deviceCompliancePolicyStates/[^/]+/settingStates$' }).Count) {
                throw 'Bulk mode did not record the skipped compliance setting states without calling Graph.'
            }
            if ($Scenario -in @('bulk','bulk-poll') -and ($bulkManifest.failedReports -ne 0 -or $bulkManifest.reports[0].status -ne 'downloaded' -or
                @($fixture.ReportNames | Where-Object { $_ -eq 'DeviceStatusesByConfigurationProfile' }).Count -ne 1 -or
                $reportsManifest.attemptedReports -le 0)) { throw 'Bulk report was not exported once ahead of the remaining reports.' }
            if ($Scenario -eq 'bulk-poll' -and $fixture.ReportPolls -ne 1) { throw 'The asynchronous bulk report was not polled to completion.' }
            if ($Scenario -in @('bulk-fail','bulk-invalid') -and ($bulkManifest.failedReports -ne 1 -or
                $reportsManifest.runStatus -ne 'skipped' -or $fixture.ReportExports -ne 1)) {
                throw 'Bulk failure did not preserve the error and stop further report exports.'
            }
        }
        if ($Scenario -in @('throttle','interleaved-throttle','report-limit','long-retry','late-long-retry','sdk-exhaustion','uri-error')) {
            $configurationEntry = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq 'configuration/coverage.json' })[0]
            $reportsEntry = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -eq 'reports/coverage.json' })[0]
            $configurationReader = [IO.StreamReader]::new($configurationEntry.Open())
            try { $configurationManifest = $configurationReader.ReadToEnd() | ConvertFrom-Json } finally { $configurationReader.Dispose() }
            $reportsReader = [IO.StreamReader]::new($reportsEntry.Open())
            try { $reportsManifest = $reportsReader.ReadToEnd() | ConvertFrom-Json } finally { $reportsReader.Dispose() }
            if ($configurationManifest.runStatus -ne 'incomplete') { throw 'Partial configuration evidence was not archived as incomplete.' }
            if ($Scenario -ne 'report-limit' -and -not $configurationManifest.retryCircuitOpen) { throw 'Expected retry safeguard to stop collection.' }
            if ($reportsManifest.runStatus -ne 'skipped' -or $reportsManifest.attemptedReports -ne 0 -or $fixture.ReportExports -ne 0) {
                throw 'Report exports were not skipped with the actual configuration stop reason.'
            }
            if ($Scenario -ne 'report-limit' -and $reportsManifest.skipReason -ne $configurationManifest.stopReason) { throw 'The report skip reason does not match the stop reason.' }
            if ($Scenario -eq 'uri-error' -and ($fixture.Gets -ne 1 -or $fixture.Sleeps -ne 0 -or
                $configurationManifest.requests.Count -ne 1 -or $configurationManifest.requests[0].status -ne 'failed' -or
                $configurationManifest.throttleCircuitOpen -or $configurationManifest.throttleFailures -ne 0 -or
                $configurationManifest.stopReason -notmatch 'URI-format error')) {
                throw 'A local SDK URI error did not stop at the first request with accurate partial coverage.'
            }
            if ($Scenario -eq 'report-limit') {
                $statusRequests = @($fixture.RequestedUris | Where-Object { $_ -match '/deviceConfigurations/[^/]+/deviceStatuses$' })
                $skipped = @($configurationManifest.requests | Where-Object { $_.status -eq 'skipped' })
                $failed = @($configurationManifest.requests | Where-Object { $_.name -eq 'deviceConfigurations/legacy1/deviceStatuses' })
                if (-not $configurationManifest.deviceStatusReportLimited -or $configurationManifest.retryCircuitOpen -or
                    $configurationManifest.throttleFailures -ne 1 -or $statusRequests.Count -ne 4 -or
                    @($statusRequests | Where-Object { $_ -notmatch '/legacy1/deviceStatuses$' }).Count -ne 0 -or
                    $failed.Count -ne 1 -or $failed[0].httpStatusOnFailure -ne 429 -or
                    $skipped.Count -ne 3 -or @($skipped | Where-Object { $null -ne $_.file -or $null -ne $_.count }).Count -ne 0 -or
                    ($fixture.SleepSeconds -join ',') -ne '3,5,9,8' -or
                    $reportsManifest.skipReason -notmatch 'tenant report limit' -or
                    @($configurationManifest.requests | Where-Object { $_.name -eq 'subscribedSkus' -and $_.status -eq 'complete' }).Count -ne 1) {
                    throw 'Report-specific limit handling did not preserve failed/skipped coverage and continue other evidence safely.'
                }
            }
            if ($Scenario -eq 'long-retry' -and ($fixture.Gets -ne 1 -or $fixture.Sleeps -ne 0 -or $reportsManifest.skipReason -notmatch '121 seconds')) {
                throw 'An excessive Retry-After did not stop subsequent Graph calls.'
            }
            if ($Scenario -eq 'late-long-retry' -and ($fixture.Gets -ne 4 -or ($fixture.SleepSeconds -join ',') -ne '3,5,9' -or $reportsManifest.skipReason -notmatch '121 seconds')) {
                throw 'An excessive Retry-After on the final attempt did not stop subsequent Graph calls.'
            }
            if ($Scenario -eq 'throttle' -and ($fixture.Gets -ne 12 -or $fixture.Sleeps -ne 9 -or
                -not $configurationManifest.throttleCircuitOpen -or $reportsManifest.skipReason -notmatch '429')) {
                throw 'Confirmed 429 throttling did not stop after three failed requests with three collector retries each.'
            }
            if ($Scenario -eq 'interleaved-throttle' -and ($fixture.Sleeps -ne 9 -or
                $configurationManifest.throttleFailures -ne 3 -or -not $configurationManifest.throttleCircuitOpen -or
                $fixture.Gets -ne ($configurationManifest.requests.Count + 9) -or
                $configurationManifest.requests[-1].name -ne 'deviceConfigurations/legacy3/deviceStatuses')) {
                throw 'Successful requests masked repeated terminal HTTP 429 failures.'
            }
            if ($Scenario -in @('throttle','interleaved-throttle') -and @($configurationManifest.requests | Where-Object {
                $_.status -ne 'complete'
            } | Where-Object {
                $_.httpStatusOnFailure -ne 429 -or $_.retryAfterOnFailure -ne '7' -or $_.graphRequestId -ne 'runner-429'
            }).Count) {
                throw 'The raw HTTP status, Retry-After or request ID was not preserved.'
            }
            if ($Scenario -eq 'sdk-exhaustion' -and ($configurationManifest.throttleCircuitOpen -or
                $configurationManifest.sdkRetryExhaustionFailures -ne 3 -or $reportsManifest.skipReason -notmatch 'SDK' -or
                $reportsManifest.skipReason -match '429' -or
                $configurationManifest.requests[-1].name -ne 'deviceConfigurations/legacy3/deviceStatuses')) {
                throw 'Status-less SDK exhaustion did not stop interleaved requests accurately.'
            }
        }
    } finally { $archive.Dispose() }
    if ($Scenario -in @('partial','throttle','interleaved-throttle','report-limit','long-retry','late-long-retry','sdk-exhaustion','uri-error','export-throttle','export-uri-error','bulk','bulk-poll','bulk-fail','bulk-invalid','bulk-throttle','bulk-uri-error') -and $code -ne 2) { throw 'Partial evidence did not propagate exit 2' }
    if ($Scenario -notin @('partial','throttle','interleaved-throttle','report-limit','long-retry','late-long-retry','sdk-exhaustion','uri-error','export-throttle','export-uri-error','bulk','bulk-poll','bulk-fail','bulk-invalid','bulk-throttle','bulk-uri-error','reports-only') -and $code) { throw 'Successful runner returned failure' }
    if ($Scenario -eq 'bootstrap' -and $fixture.Downloads -ne 6) { throw 'Remote launcher did not pin all six downloads to one revision' }
    if ($Scenario -eq 'upload' -and $fixture.Uploads -ne 1) { throw 'Optional upload was not exercised' }
}
Write-Output "PASS $Scenario"
