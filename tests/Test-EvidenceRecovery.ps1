#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$repository = Split-Path -Parent $PSScriptRoot
$work = Join-Path $env:TEMP ('intune-evidence-recovery-' + [Guid]::NewGuid().ToString('N'))
$tenant = '11111111-1111-1111-1111-111111111111'
$fixture = @{
    MaxRetry=3; FailFilters=$true; ExpandShape='valid'; ThrottleExport=$false; ExportDirectory=$null
    Gets=[Collections.Generic.List[string]]::new()
    Posts=[Collections.Generic.List[string]]::new()
    Polls=[Collections.Generic.List[string]]::new()
}
function Get-MgContext { [pscustomobject]@{ TenantId=$tenant; Account='test@example.invalid'; Scopes=@() } }
function Get-MgRequestContext { [pscustomobject]@{ MaxRetry=$fixture.MaxRetry } }
function Set-MgRequestContext {
    [CmdletBinding()]param([int]$MaxRetry)
    $fixture.MaxRetry=$MaxRetry
}
function Start-Sleep {
    param([int]$Seconds,[int]$Milliseconds)
    if ($PSBoundParameters.ContainsKey('Milliseconds')) {
        if ($Milliseconds -ne 250) { throw 'Unexpected configuration pacing.' }
    } elseif ($Seconds -ne 8) { throw 'Unexpected report pacing.' }
}
function Invoke-MgGraphRequest {
    [CmdletBinding()]param($Method,$Uri,$OutputType,$Body,$ContentType,$StatusCodeVariable,$ResponseHeadersVariable,[switch]$SkipHttpErrorCheck)
    if ($fixture.MaxRetry -ne 0 -or $Uri -notmatch '^/(?:v1\.0|beta)/') { throw 'Unsafe SDK request contract.' }
    if ($Method -eq 'POST') {
        if ($Uri -ne '/beta/deviceManagement/reports/exportJobs') { throw 'Unexpected Graph write.' }
        $request = $Body | ConvertFrom-Json
        $fixture.Posts.Add($request.reportName)
        $checkpoint = Get-Content -LiteralPath (Join-Path $fixture.ExportDirectory 'coverage.json') -Raw | ConvertFrom-Json
        $pending = @($checkpoint.reports | Where-Object reportName -eq $request.reportName)[0]
        if ($pending.status -ne 'in-progress' -or -not $pending.submissionAttempted -or $pending.jobId) {
            throw 'The uncertain-submission checkpoint was not saved before POST.'
        }
        if ($fixture.ThrottleExport) {
            $failure = [InvalidOperationException]::new('HTTP 429 TooManyRequests')
            $failure.Data['GraphRetryAfter']='3600'
            throw $failure
        }
        return [pscustomobject]@{ id="job-$($request.reportName)"; status='inProgress' }
    }
    if ($Method -ne 'GET') { throw 'Unexpected Graph method.' }
    if ($Uri -like '/beta/deviceManagement/reports/exportJobs/*') {
        $fixture.Polls.Add($Uri)
        $checkpoint = Get-Content -LiteralPath (Join-Path $fixture.ExportDirectory 'coverage.json') -Raw | ConvertFrom-Json
        if (-not @($checkpoint.reports | Where-Object { $_.jobId -and $_.status -eq 'in-progress' }).Count) {
            throw 'The known-job checkpoint was not saved before polling.'
        }
        return [pscustomobject]@{ id='job-complete'; status='completed'; url='https://mock.blob.core.windows.net/report/test.zip' }
    }
    $fixture.Gets.Add($Uri)
    Set-Variable -Name $StatusCodeVariable -Value 200 -Scope 1
    Set-Variable -Name $ResponseHeadersVariable -Value @{} -Scope 1
    if ($Uri -match '/scheduledActionsForRule(?:/|$)') { throw 'The failing navigation route was requested.' }
    if ($Uri -match '/managedDevices/[^/]+/deviceConfigurationStates') { throw 'Bulk mode made a live configuration-state request.' }
    if ($Uri -eq '/beta/deviceManagement/deviceCompliancePolicies') {
        return [pscustomobject]@{ value=@([pscustomobject]@{id='compliance1'}) }
    }
    if ($Uri -like '/v1.0/deviceManagement/deviceCompliancePolicies/compliance1?*') {
        if ($Uri -cne '/v1.0/deviceManagement/deviceCompliancePolicies/compliance1?$expand=scheduledActionsForRule($expand=scheduledActionConfigurations)') {
            throw 'The stable expanded request changed its query.'
        }
        if ($fixture.ExpandShape -eq 'missing') { return [pscustomobject]@{id='compliance1'} }
        if ($fixture.ExpandShape -eq 'scalar') {
            return [pscustomobject]@{ scheduledActionsForRule=[pscustomobject]@{id='not-an-array'} }
        }
        return [pscustomobject]@{
            id='compliance1'
            scheduledActionsForRule=@([pscustomobject]@{
                id='rule1'
                scheduledActionConfigurations=@([pscustomobject]@{id='action1'; actionType='block'; gracePeriodHours=24})
            })
        }
    }
    if ($Uri -eq '/beta/deviceManagement/managedDevices') {
        return [pscustomobject]@{ value=@([pscustomobject]@{id='device1'}) }
    }
    if ($Uri -eq '/beta/deviceManagement/managedDevices/device1/deviceCompliancePolicyStates') {
        return [pscustomobject]@{ value=@([pscustomobject]@{id='stateA'},[pscustomobject]@{id='stateB'}) }
    }
    if ($Uri -eq '/beta/deviceManagement/managedDevices/device1/deviceCompliancePolicyStates/stateB/settingStates') {
        Set-Variable -Name $StatusCodeVariable -Value 403 -Scope 1
        return [pscustomobject]@{ error=[pscustomobject]@{code='Forbidden'; message='Synthetic missing permission'} }
    }
    if ($fixture.FailFilters -and $Uri -eq '/beta/deviceManagement/assignmentFilters') {
        Set-Variable -Name $StatusCodeVariable -Value 403 -Scope 1
        return [pscustomobject]@{ error=[pscustomobject]@{code='Forbidden'; message='Synthetic missing permission'} }
    }
    [pscustomobject]@{value=@()}
}
function Invoke-WebRequest {
    [CmdletBinding()]param($Uri,$OutFile,[switch]$UseBasicParsing)
    if ($Uri -ne 'https://mock.blob.core.windows.net/report/test.zip' -or -not $UseBasicParsing) { throw 'Unexpected download.' }
    $zip = [IO.Compression.ZipFile]::Open($OutFile,[IO.Compression.ZipArchiveMode]::Create)
    try {
        $writer = [IO.StreamWriter]::new($zip.CreateEntry('report.csv').Open())
        try { $writer.WriteLine('Id'); $writer.WriteLine('synthetic') } finally { $writer.Dispose() }
    } finally { $zip.Dispose() }
}
function Write-FixtureJson {
    param([string]$Path,$Value)
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
    [IO.File]::WriteAllText($Path,(ConvertTo-Json -InputObject $Value -Depth 30),[Text.UTF8Encoding]::new($false))
}
function Invoke-Configuration {
    param([string]$Name,[string]$Source,[switch]$SkipCompliance)
    $arguments = @{ TenantId=$tenant; OutputDirectory=(Join-Path $work $Name); SkipLegacyDeviceStatuses=$true; SkipDeviceConfigurationStates=$true }
    if ($Source) { $arguments.ResumeFrom=$Source }
    if ($SkipCompliance) { $arguments.SkipComplianceSettingStates=$true }
    $global:LASTEXITCODE=0
    $null = & (Join-Path $repository 'Collect-IntuneEvidence.ps1') @arguments 6>$null
    if ($fixture.MaxRetry -ne 3) { throw 'Configuration did not restore SDK retries.' }
    Get-Content -LiteralPath (Join-Path $arguments.OutputDirectory 'coverage.json') -Raw | ConvertFrom-Json
}
function Invoke-Reports {
    param([string]$Name,[string]$Source,[string[]]$Names=@('AlphaReport','BetaReport'),[string]$Filter)
    $fixture.ExportDirectory=Join-Path $work $Name
    $arguments = @{ TenantId=$tenant; OutputDirectory=$fixture.ExportDirectory; ReportName=$Names }
    if ($Source) { $arguments.ResumeFrom=$Source }
    if ($Filter) { $arguments.Filter=$Filter }
    $global:LASTEXITCODE=0
    $null = & (Join-Path $repository 'Export-IntuneEvidenceReports.ps1') @arguments 6>$null
    if ($fixture.MaxRetry -ne 3) { throw 'Reports did not restore SDK retries.' }
    Get-Content -LiteralPath (Join-Path $arguments.OutputDirectory 'coverage.json') -Raw | ConvertFrom-Json
}
try {
    $null = New-Item -ItemType Directory -Path $work
    $original = Invoke-Configuration -Name 'original'
    $originalDirectory = Join-Path $work 'original'
    $action = @(Get-Content -LiteralPath (Join-Path $originalDirectory 'families\compliancePolicies\compliance1\scheduledActionsForRule\rule1\scheduledActionConfigurations.json') -Raw | ConvertFrom-Json)
    if ($action.Count -ne 1 -or $action[0].actionType -ne 'block' -or $action[0].gracePeriodHours -ne 24) {
        throw 'Expanded compliance actions were not preserved in the existing evidence shape.'
    }
    $derived = @($original.requests | Where-Object retrieval -eq 'expanded-response')
    if ($derived.Count -ne 1 -or $original.failedRequests -ne 2 -or $original.skippedRequests -ne 1) {
        throw 'Derived data, omitted device states and actual failures were not distinguished.'
    }
    $sourceHash = (Get-FileHash -LiteralPath (Join-Path $originalDirectory 'inventory\managedDevices.json')).Hash
    $fixture.FailFilters=$false
    $fixture.Gets.Clear()
    $recovered = Invoke-Configuration -Name 'recovered' -Source $originalDirectory -SkipCompliance
    $stateA = @($recovered.requests | Where-Object name -eq 'managedDevices/device1/deviceCompliancePolicyStates/stateA/settingStates')
    $stateB = @($recovered.requests | Where-Object name -eq 'managedDevices/device1/deviceCompliancePolicyStates/stateB/settingStates')
    if ($fixture.Gets.Count -ne 1 -or $fixture.Gets[0] -ne '/beta/deviceManagement/assignmentFilters' -or
        $recovered.failedRequests -ne 0 -or $recovered.reusedRequests -lt 1 -or $recovered.skippedRequests -ne 2 -or
        -not $recovered.complianceSettingStatesSkippedByRequest -or $stateA.Count -ne 1 -or $stateA[0].retrieval -ne 'reused' -or
        $stateB.Count -ne 1 -or $stateB[0].status -ne 'skipped' -or $null -ne $stateB[0].file -or
        (Get-FileHash -LiteralPath (Join-Path $originalDirectory 'inventory\managedDevices.json')).Hash -ne $sourceHash) {
        throw 'Configuration recovery repeated completed requests, lost gaps, or changed source evidence.'
    }
    foreach ($shape in @('missing','scalar')) {
        $fixture.ExpandShape=$shape
        $invalid = Invoke-Configuration -Name "expand-$shape"
        $actions = @($invalid.requests | Where-Object name -eq 'compliancePolicies/compliance1/scheduledActionsForRule')[0]
        if ($actions.status -ne 'failed' -or $actions.error -notmatch 'requested.*collection') {
            throw 'Missing or malformed expanded data was falsely recorded as an empty success.'
        }
    }
    $fixture.ExpandShape='valid'
    $corruptDirectory=Join-Path $work 'corrupt'
    Copy-Item -LiteralPath $originalDirectory -Destination $corruptDirectory -Recurse
    Write-FixtureJson -Path (Join-Path $corruptDirectory 'inventory\managedDevices.json') -Value @(@{id='changed'})
    $caught=$null
    try { $null=Invoke-Configuration -Name 'corrupt-recovery' -Source $corruptDirectory } catch { $caught=$_.Exception.Message }
    if ($caught -notmatch 'SHA-256' -or $fixture.MaxRetry -ne 3) { throw 'Altered completed evidence was not rejected.' }

    $reports = Invoke-Reports -Name 'reports'
    if ($LASTEXITCODE -ne 0 -or $fixture.Posts.Count -ne 2 -or $fixture.Polls.Count -ne 2 -or $reports.submittedReports -ne 2) {
        throw 'The initial report lifecycle failed.'
    }
    $caught=$null
    try { $null=Invoke-Reports -Name 'wrong-component' -Source $originalDirectory } catch { $caught=$_.Exception.Message }
    if ($caught -notmatch 'report coverage, not configuration coverage') { throw 'A wrong-component resume source was not rejected.' }
    $fixture.Posts.Clear(); $fixture.Polls.Clear()
    $reused = Invoke-Reports -Name 'reports-reused' -Source (Join-Path $work 'reports')
    if ($fixture.Posts.Count -or $fixture.Polls.Count -or $reused.reusedReports -ne 2 -or
        $reused.attemptedReports -ne 0 -or $reused.reports[0].completedUtc -ne $reports.reports[0].completedUtc) {
        throw 'Completed report recovery made requests or presented old data as newly collected.'
    }
    $changed = Invoke-Reports -Name 'changed-filter' -Source (Join-Path $work 'reports') -Names @('AlphaReport') -Filter "Platform eq 'Windows'"
    if ($fixture.Posts.Count -ne 1 -or $changed.reusedReports -ne 0 -or $changed.reports[0].filter -ne "Platform eq 'Windows'") {
        throw 'A report with a different filter was incorrectly reused.'
    }
    $fixture.Posts.Clear(); $fixture.Polls.Clear()
    $badReports=Join-Path $work 'corrupt-reports'
    Copy-Item -LiteralPath (Join-Path $work 'reports') -Destination $badReports -Recurse
    [IO.File]::WriteAllText((Join-Path $badReports 'AlphaReport.zip'),'changed')
    $bad = Invoke-Reports -Name 'bad-report-recovery' -Source $badReports
    if ($LASTEXITCODE -ne 2 -or $fixture.Posts.Count -or $fixture.Polls.Count -or
        $bad.failedReports -ne 1 -or $bad.reusedReports -ne 1 -or $bad.reports[0].error -notmatch 'SHA-256') {
        throw 'A damaged downloaded report was reused or silently resubmitted.'
    }
    $jobDirectory=Join-Path $work 'known-job'
    Write-FixtureJson -Path (Join-Path $jobDirectory 'coverage.json') -Value @{
        tenantId=$tenant
        reports=@(@{
            reportName='AlphaReport'; status='in-progress'; jobId='known-job'; filter=''; selectedColumns=@()
            startedUtc='2026-01-01T00:00:00Z'; completedUtc=[DateTime]::UtcNow.AddHours(-1).ToString('o'); retryAfterOnFailure='1'
        })
    }
    $known = Invoke-Reports -Name 'known-job-recovery' -Source $jobDirectory -Names @('AlphaReport')
    if ($fixture.Posts.Count -or $fixture.Polls.Count -ne 1 -or $known.reports[0].retrieval -ne 'resumed-job' -or
        $known.reports[0].status -ne 'downloaded') { throw 'A known prior job was resubmitted instead of polled.' }
    $fixture.Polls.Clear()
    foreach ($status in @('failed','in-progress')) {
        $unknownDirectory=Join-Path $work "unknown-$status"
        Write-FixtureJson -Path (Join-Path $unknownDirectory 'coverage.json') -Value @{
            tenantId=$tenant
            reports=@(@{reportName='AlphaReport'; status=$status; jobId=$null; filter=''; selectedColumns=@()})
        }
        $unknown = Invoke-Reports -Name "unknown-$status-recovery" -Source $unknownDirectory -Names @('AlphaReport')
        if ($LASTEXITCODE -ne 2 -or $fixture.Posts.Count -or $fixture.Polls.Count -or
            $unknown.skippedReports -ne 1 -or $unknown.reports[0].error -notmatch 'no known job ID') {
            throw 'An uncertain submission without a job ID was silently repeated.'
        }
        $chained = Invoke-Reports -Name "chained-$status-recovery" -Source $fixture.ExportDirectory -Names @('AlphaReport')
        if ($fixture.Posts.Count -or $fixture.Polls.Count -or -not $chained.reports[0].requiresSubmissionReconciliation) {
            throw 'A second recovery lost the unresolved-submission safeguard.'
        }
    }
    $fixture.ThrottleExport=$true
    $throttled = Invoke-Reports -Name 'throttled'
    if (-not $throttled.stoppedForThrottling -or $throttled.reports[0].retryAfterOnFailure -ne '3600') {
        throw 'The report Retry-After was not retained.'
    }
    $fixture.Posts.Clear()
    $caught=$null
    try { $null=Invoke-Reports -Name 'too-early' -Source (Join-Path $work 'throttled') } catch { $caught=$_.Exception.Message }
    if ($caught -notmatch 'Retry-After remains active' -or $fixture.Posts.Count -or $fixture.Polls.Count) {
        throw "Retry-After recovery guard failed: error=$caught; submissions=$($fixture.Posts.Count); polls=$($fixture.Polls.Count)."
    }
    $dateDirectory=Join-Path $work 'http-date'
    Write-FixtureJson -Path (Join-Path $dateDirectory 'coverage.json') -Value @{
        tenantId=$tenant
        reports=@(@{
            reportName='AlphaReport'; status='failed'; jobId='known-job'
            retryAfterOnFailure=[DateTime]::UtcNow.AddHours(1).ToString('r',[Globalization.CultureInfo]::InvariantCulture)
        })
    }
    $caught=$null
    try { $null=Invoke-Reports -Name 'http-date-recovery' -Source $dateDirectory } catch { $caught=$_.Exception.Message }
    if ($caught -notmatch 'Retry-After remains active' -or $fixture.Posts.Count -or $fixture.Polls.Count) {
        throw 'HTTP-date Retry-After did not block recovery before requests.'
    }
    $wrongTenantDirectory=Join-Path $work 'wrong-tenant'
    Write-FixtureJson -Path (Join-Path $wrongTenantDirectory 'coverage.json') -Value @{
        tenantId='22222222-2222-2222-2222-222222222222'; reports=@()
    }
    $caught=$null
    try { $null=Invoke-Reports -Name 'wrong-tenant-recovery' -Source $wrongTenantDirectory } catch { $caught=$_.Exception.Message }
    if ($caught -notmatch 'different tenant' -or $fixture.Posts.Count) { throw 'Cross-tenant resume was accepted.' }
    Write-Output 'PASS evidence recovery: expanded actions, malformed expansions, cached configuration/reports, integrity, known/unknown jobs, Retry-After and tenant guard; no network.'
} finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
