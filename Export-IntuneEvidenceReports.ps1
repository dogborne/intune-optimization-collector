#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$TenantId,
    [string[]]$ReportName,
    [string]$Filter,
    [ValidateRange(1,1440)][int]$JobTimeoutMinutes = 30
)

$ErrorActionPreference = 'Stop'
$context = Get-MgContext
if (-not $context -or $context.TenantId -ine $TenantId) { throw 'Connect to the intended Graph tenant first.' }
if (Test-Path -LiteralPath $OutputDirectory) { throw 'OutputDirectory must be new.' }
if (-not $ReportName) {
    $ReportName = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'IntuneReportNames.json') -Raw | ConvertFrom-Json
}
if ($Filter -and $ReportName.Count -ne 1) { throw 'Specify exactly one ReportName when supplying a Filter.' }
foreach ($name in $ReportName) {
    if ($name -notmatch '^[A-Za-z][A-Za-z0-9]+$') { throw 'A report name contains unexpected characters.' }
}
$root = New-Item -ItemType Directory -Path $OutputDirectory
$records = [System.Collections.Generic.List[object]]::new()
$base = 'https://graph.microsoft.com/beta/deviceManagement/reports/exportJobs'
$started = [DateTime]::UtcNow.ToString('o')
Add-Type -AssemblyName System.IO.Compression.FileSystem

foreach ($name in @($ReportName | Select-Object -Unique)) {
    Write-Host "Exporting Intune report: $name" -ForegroundColor Green -InformationAction Continue
    $record = [ordered]@{
        reportName = $name
        filter = $Filter
        startedUtc = [DateTime]::UtcNow.ToString('o')
        status = 'failed'
        jobId = $null
        file = $null
        sha256 = $null
        error = $null
    }
    try {
        $body = @{ reportName=$name; format='csv' }
        if ($Filter) { $body.filter = $Filter }
        # This is the only POST: it creates a reporting export job, not an Intune policy or device action.
        $job = Invoke-MgGraphRequest -Method POST -Uri $base -Body (ConvertTo-Json $body -Compress) -ContentType 'application/json' -OutputType PSObject -ErrorAction Stop
        if (-not $job.id) { throw 'The export service did not return a job ID.' }
        $record.jobId = [string]$job.id
        $jobUri = "$base/$([Uri]::EscapeDataString($record.jobId))"
        $deadline = [DateTime]::UtcNow.AddMinutes($JobTimeoutMinutes)
        while ($job.status -ne 'completed') {
            if ($job.status -eq 'failed') { throw "The export job failed. Job ID: $($record.jobId)" }
            if ([DateTime]::UtcNow -ge $deadline) { throw "Export did not finish within $JobTimeoutMinutes minutes. Job ID: $($record.jobId)" }
            Start-Sleep -Seconds 5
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
        } finally {
            $archive.Dispose()
        }
        Move-Item -LiteralPath $temporaryFile -Destination $archiveFile
        $record.file = "$name.zip"
        $record.sha256 = (Get-FileHash -LiteralPath $archiveFile -Algorithm SHA256).Hash
        $record.status = 'downloaded'
    } catch {
        $record.error = $_.Exception.Message -replace 'https://\S+', '[URL REDACTED]'
        Write-Warning "$name : $($record.error)"
    } finally {
        $job = $null
        $downloadUri = $null
    }
    $record.completedUtc = [DateTime]::UtcNow.ToString('o')
    $records.Add([pscustomobject]$record)
    [System.IO.File]::AppendAllText((Join-Path $root.FullName 'requests.jsonl'),
        ((ConvertTo-Json $record -Compress -Depth 10) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false))
}

$failed = @($records | Where-Object status -ne 'downloaded').Count
$manifest = [ordered]@{
    tenantId = $TenantId
    startedUtc = $started
    completedUtc = [DateTime]::UtcNow.ToString('o')
    catalogSource = 'https://learn.microsoft.com/intune/device-management/reports/ref-graph-available-reports'
    catalogReviewed = '2026-12-18'
    attemptedReports = $records.Count
    failedReports = $failed
    limitations = @(
        'Each default export is requested without a filter or column selection. Some reports require a policy/device/app-specific filter or a tenant feature/license.',
        'A failed report is not evidence that the feature is absent. Reconcile the error and rerun that report with documented parameters.',
        'The public report catalog is not a guarantee of API availability or visibility for this tenant.',
        'The service can restrict results by RBAC, reporting retention and scope. No portal-equivalence or transactional-snapshot guarantee is made.'
    )
    reports = @($records.ToArray())
}
[System.IO.File]::WriteAllText((Join-Path $root.FullName 'coverage.json'),
    (ConvertTo-Json $manifest -Depth 20 -WarningAction Stop), [System.Text.UTF8Encoding]::new($false))
$summaryColor = if ($failed) { 'Yellow' } else { 'Green' }
Write-Host "Report exports finished. Failed reports: $failed. Read coverage.json; do not equate failures with empty reports." -ForegroundColor $summaryColor -InformationAction Continue
if ($failed) { exit 2 }
