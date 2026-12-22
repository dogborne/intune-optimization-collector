#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TenantId,
    [string[]]$ReportName,
    [string]$Filter,
    [string[]]$SelectColumn,
    [ValidateRange(1,1440)][int]$JobTimeoutMinutes = 30,
    [string]$ResumeFrom
)

$ErrorActionPreference = 'Stop'
$context = Get-MgContext
if (-not $context -or $context.TenantId -ine $TenantId) { throw 'Connect to the intended Graph tenant first.' }
if (Test-Path -LiteralPath $OutputDirectory) { throw 'OutputDirectory must be new.' }
if (-not $ReportName) {
    $ReportName = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'IntuneReportNames.json') -Raw | ConvertFrom-Json
}
if ($Filter -and $ReportName.Count -ne 1) { throw 'Specify exactly one ReportName when supplying a Filter.' }
if ($SelectColumn -and $ReportName.Count -ne 1) { throw 'Specify exactly one ReportName when selecting columns.' }
foreach ($column in $SelectColumn) {
    if ($column -notmatch '^[A-Za-z][A-Za-z0-9_]*$') { throw 'A selected column contains unexpected characters.' }
}
foreach ($name in $ReportName) {
    if ($name -notmatch '^[A-Za-z][A-Za-z0-9]+$') { throw 'A report name contains unexpected characters.' }
}
$resumeRecords = @{}
$resumeDirectory = $null
if ($ResumeFrom) {
    $prior = & (Join-Path $PSScriptRoot 'Read-IntuneEvidenceResume.ps1') -Directory $ResumeFrom -TenantId $TenantId
    if (-not $prior.manifest.PSObject.Properties['reports']) { throw 'ResumeFrom must contain report coverage, not configuration coverage.' }
    $resumeDirectory = $prior.directory
    foreach ($priorRecord in $prior.records) {
        if ($priorRecord.reportName) { $resumeRecords[[string]$priorRecord.reportName] = $priorRecord }
    }
}
$root = New-Item -ItemType Directory -Path $OutputDirectory
$records = [System.Collections.Generic.List[object]]::new()
# Absolute SDK request URLs can replace its authentication environment without preserving the sign-in endpoint.
$base = '/beta/deviceManagement/reports/exportJobs'
$started = [DateTime]::UtcNow.ToString('o')
Add-Type -AssemblyName System.IO.Compression.FileSystem

$exportThrottleStop = $false
$exportClientStop = $false
function Save-ReportCoverage {
    param([string]$RunStatus = 'in-progress')
    $failed = @($records | Where-Object status -eq 'failed').Count
    $skipped = @($records | Where-Object status -eq 'skipped').Count
    $reused = @($records | Where-Object retrieval -eq 'reused').Count
    $manifest = [ordered]@{
        tenantId = $TenantId
        startedUtc = $started
        completedUtc = if ($RunStatus -eq 'in-progress') { $null } else { [DateTime]::UtcNow.ToString('o') }
        runStatus = $RunStatus
        resumedFrom = $resumeDirectory
        catalogSource = 'https://learn.microsoft.com/intune/device-management/reports/ref-graph-available-reports'
        catalogReviewed = '2026-12-18'
        attemptedReports = $records.Count - $skipped - $reused
        submittedReports = @($records | Where-Object submissionAttempted -eq $true).Count
        reusedReports = $reused
        failedReports = $failed
        skippedReports = $skipped
        stoppedForThrottling = $exportThrottleStop
        stoppedForClientError = $exportClientStop
        limitations = @(
            'Default exports are requested without a filter or column selection. Selected columns are checked against the CSV header; that does not verify row completeness. Some reports require a policy/device/app-specific filter or a tenant feature/license.',
            'A failed report is not evidence that the feature is absent. Reconcile the error and rerun that report with documented parameters.',
            'The public report catalog is not a guarantee of API availability or visibility for this tenant.',
            'The service can restrict results by RBAC, reporting retention and scope. No portal-equivalence or transactional-snapshot guarantee is made.',
            'Reused downloads retain their original timestamps. Known prior jobs are polled, not resubmitted; an uncertain prior submission without a job ID requires operator reconciliation.'
        )
        reports = @($records.ToArray())
    }
    [IO.File]::WriteAllText((Join-Path $root.FullName 'coverage.json'),
        (ConvertTo-Json $manifest -Depth 20 -WarningAction Stop), [Text.UTF8Encoding]::new($false))
}
Save-ReportCoverage
$previousMaxRetry = [int](Get-MgRequestContext).MaxRetry
try {
Set-MgRequestContext -MaxRetry 0 -ErrorAction Stop | Out-Null
foreach ($name in @($ReportName | Select-Object -Unique)) {
    if ($exportClientStop) {
        Write-Host "Skipping Intune report after a local SDK URI error: $name" -ForegroundColor Yellow -InformationAction Continue
    } elseif ($exportThrottleStop) {
        Write-Host "Skipping Intune report after throttling: $name" -ForegroundColor Yellow -InformationAction Continue
    } else {
        Write-Host "Exporting Intune report: $name" -ForegroundColor Green -InformationAction Continue
    }
    $record = [pscustomobject][ordered]@{
        reportName = $name
        filter = $Filter
        selectedColumns = @($SelectColumn)
        startedUtc = [DateTime]::UtcNow.ToString('o')
        status = 'in-progress'
        retrieval = 'graph'
        submissionAttempted = $false
        requiresSubmissionReconciliation = $false
        sourceStartedUtc = $null
        reusedAtUtc = $null
        jobId = $null
        file = $null
        sha256 = $null
        error = $null
        completedUtc = $null
        retryAfterOnFailure = $null
    }
    $records.Add($record)
    $cached = $resumeRecords[$name]
    $matchesPriorRequest = $cached -and [string]$cached.filter -ceq [string]$Filter -and
        (@($cached.selectedColumns) -join ',') -ceq (@($SelectColumn) -join ',')
    try {
        if ($exportClientStop) {
            $record.status = 'skipped'
            $record.error = 'Not requested because the Graph SDK could not construct a request or authentication URI. Start a fresh PowerShell process before retrying.'
        } elseif ($exportThrottleStop) {
            $record.status = 'skipped'
            $record.error = 'Not requested because an earlier export encountered throttling or SDK retry exhaustion.'
        } elseif ($matchesPriorRequest -and $cached.status -eq 'downloaded') {
            if ($cached.file -cne "$name.zip" -or $cached.sha256 -notmatch '^[a-fA-F0-9]{64}$') {
                throw 'The completed resume report has invalid file or hash metadata.'
            }
            $sourceFile = Join-Path $resumeDirectory "$name.zip"
            if ((Get-FileHash -LiteralPath $sourceFile -Algorithm SHA256).Hash -ine $cached.sha256) {
                throw 'The completed resume report failed its SHA-256 check.'
            }
            $destinationFile = Join-Path $root.FullName "$name.zip"
            Copy-Item -LiteralPath $sourceFile -Destination $destinationFile -ErrorAction Stop
            if ((Get-FileHash -LiteralPath $destinationFile -Algorithm SHA256).Hash -ine $cached.sha256) {
                throw 'The resume report changed while being copied.'
            }
            $record.file = "$name.zip"
            $record.sha256 = $cached.sha256
            $record.jobId = $cached.jobId
            $record.startedUtc = $cached.startedUtc
            $record.completedUtc = $cached.completedUtc
            $record.reusedAtUtc = [DateTime]::UtcNow.ToString('o')
            $record.retrieval = 'reused'
            $record.status = 'downloaded'
        } elseif ($matchesPriorRequest -and -not $cached.jobId -and
            ($cached.status -in @('failed','in-progress') -or $cached.requiresSubmissionReconciliation)) {
            $record.status = 'skipped'
            $record.requiresSubmissionReconciliation = $true
            $record.error = 'The prior submission has no known job ID. Reconcile its outcome before explicitly starting a new export without ResumeFrom.'
            Write-Warning "$name : $($record.error)"
        } else {
        $body = @{ reportName=$name; format='csv' }
        if ($Filter) { $body.filter = $Filter }
        if ($SelectColumn) { $body.select = @($SelectColumn) }
        # This is the only POST: it creates a reporting export job, not an Intune policy or device action.
        if ($matchesPriorRequest -and $cached.jobId) {
            $record.retrieval = 'resumed-job'
            $record.sourceStartedUtc = $cached.startedUtc
            $job = [pscustomobject]@{ id=[string]$cached.jobId; status='inProgress' }
        } else {
            Start-Sleep -Seconds 8
            $record.submissionAttempted = $true
            $record.requiresSubmissionReconciliation = $true
            Save-ReportCoverage
            $job = Invoke-MgGraphRequest -Method POST -Uri $base -Body (ConvertTo-Json $body -Compress) -ContentType 'application/json' -OutputType PSObject -ErrorAction Stop
        }
        if (-not $job.id) { throw 'The export service did not return a job ID.' }
        $record.jobId = [string]$job.id
        $record.requiresSubmissionReconciliation = $false
        Save-ReportCoverage
        $jobUri = "$base/$([Uri]::EscapeDataString($record.jobId))"
        $deadline = [DateTime]::UtcNow.AddMinutes($JobTimeoutMinutes)
        while ($job.status -ne 'completed') {
            if ($job.status -eq 'failed') { throw "The export job failed. Job ID: $($record.jobId)" }
            if ([DateTime]::UtcNow -ge $deadline) { throw "Export did not finish within $JobTimeoutMinutes minutes. Job ID: $($record.jobId)" }
            Start-Sleep -Seconds 8
            $job = Invoke-MgGraphRequest -Method GET -Uri $jobUri -OutputType PSObject -ErrorAction Stop
        }
        if (-not $job.url) { throw 'The completed export has no download URL.' }
        $downloadUri = [Uri]$job.url
        if ($downloadUri.Scheme -ne 'https' -or
            -not $downloadUri.Host.EndsWith('.blob.core.windows.net', [StringComparison]::OrdinalIgnoreCase) -or
            $downloadUri.Port -ne 443 -or $downloadUri.UserInfo -or $downloadUri.Fragment) {
            throw 'The export URL is not an expected HTTPS Azure Blob endpoint; do not follow it automatically.'
        }
        $temporaryFile = Join-Path $root.FullName "$name.zip.partial"
        $archiveFile = Join-Path $root.FullName "$name.zip"
        # Do not forward the Graph bearer token to the preauthenticated export URL.
        Invoke-WebRequest -Uri $downloadUri.AbsoluteUri -UseBasicParsing -OutFile $temporaryFile -ErrorAction Stop
        $archive = [System.IO.Compression.ZipFile]::OpenRead($temporaryFile)
        try {
            if ($archive.Entries.Count -eq 0) { throw 'The export archive contains no entries.' }
            if ($SelectColumn) {
                $csvEntries = @($archive.Entries | Where-Object { $_.FullName -match '(?i)\.csv$' })
                if ($csvEntries.Count -ne 1) { throw 'The selected-column export must contain exactly one CSV file.' }
                $reader = [System.IO.StreamReader]::new($csvEntries[0].Open())
                try { $header = $reader.ReadLine() } finally { $reader.Dispose() }
                if (-not $header) { throw 'The selected-column export contains no CSV header.' }
                $columns = @($header.Split(',') | ForEach-Object { $_.Trim().Trim('"') })
                $missingColumns = @($SelectColumn | Where-Object { $_ -notin $columns })
                if ($missingColumns.Count) { throw "The export CSV is missing selected columns: $($missingColumns -join ', ')." }
            }
        } finally {
            $archive.Dispose()
        }
        Move-Item -LiteralPath $temporaryFile -Destination $archiveFile
        $record.file = "$name.zip"
        $record.sha256 = (Get-FileHash -LiteralPath $archiveFile -Algorithm SHA256).Hash
        $record.status = 'downloaded'
        }
    } catch {
        $record.status = 'failed'
        $record.error = $_.Exception.Message -replace 'https://\S+', '[URL REDACTED]'
        $exception = $_.Exception
        for ($depth = 0; $exception -and $depth -lt 8; $depth++) {
            if ($exception.Data -and $exception.Data.Contains('GraphRetryAfter')) {
                $record.retryAfterOnFailure = [string]$exception.Data['GraphRetryAfter']
            }
            if ($exception.PSObject.Properties['Response'] -and $exception.Response -and
                $exception.Response.Headers -and $exception.Response.Headers.PSObject.Methods['TryGetValues']) {
                $values = $null
                if ($exception.Response.Headers.TryGetValues('Retry-After', [ref]$values)) {
                    $record.retryAfterOnFailure = [string](@($values)[0])
                }
            }
            if ($exception -is [System.UriFormatException]) {
                $exportClientStop = $true
                break
            }
            $status = $exception.PSObject.Properties['ResponseStatusCode']
            if (-not $status) { $status = $exception.PSObject.Properties['StatusCode'] }
            if (-not $status -and $exception.PSObject.Properties['Response'] -and $exception.Response) {
                $status = $exception.Response.PSObject.Properties['StatusCode']
            }
            if (($status -and [string]$status.Value -match '^(429|TooManyRequests)$') -or
                $exception.Message -match '(?i)\b429\b|too.?many.?requests|too many retries performed|more than \d+ retries encountered') {
                $exportThrottleStop = $true
                break
            }
            $exception = $exception.InnerException
        }
        Write-Warning "$name : $($record.error)"
    } finally {
        $job = $null
        $downloadUri = $null
    }
    if ($record.retrieval -ne 'reused') { $record.completedUtc = [DateTime]::UtcNow.ToString('o') }
    [System.IO.File]::AppendAllText((Join-Path $root.FullName 'requests.jsonl'),
        ((ConvertTo-Json $record -Compress -Depth 10) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))
    Save-ReportCoverage
}
} finally {
    Set-MgRequestContext -MaxRetry $previousMaxRetry -ErrorAction Stop | Out-Null
}

$failed = @($records | Where-Object status -eq 'failed').Count
$skipped = @($records | Where-Object status -eq 'skipped').Count
Save-ReportCoverage -RunStatus $(if ($failed -or $skipped) { 'incomplete' } else { 'complete' })
$summaryColor = if ($failed -or $skipped) { 'Yellow' } else { 'Green' }
Write-Host "Report exports finished. Failed reports: $failed; skipped reports: $skipped. Read coverage.json; do not equate failures with empty reports." -ForegroundColor $summaryColor -InformationAction Continue
if ($failed -or $skipped) { exit 2 }
