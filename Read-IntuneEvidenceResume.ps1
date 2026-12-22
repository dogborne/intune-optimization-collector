#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][string]$TenantId
)

$ErrorActionPreference = 'Stop'
$directoryPath = (Resolve-Path -LiteralPath $Directory -ErrorAction Stop).ProviderPath
$manifest = Get-Content -LiteralPath (Join-Path $directoryPath 'coverage.json') -Raw | ConvertFrom-Json
if ($manifest.tenantId -ine $TenantId) { throw 'Resume evidence belongs to a different tenant.' }
if ($manifest.PSObject.Properties['requests']) {
    $records = @($manifest.requests)
    $journalPath = Join-Path $directoryPath 'requests.jsonl'
    if (Test-Path -LiteralPath $journalPath) {
        $records = @(Get-Content -LiteralPath $journalPath | ForEach-Object { $_ | ConvertFrom-Json -ErrorAction Stop })
    }
} elseif ($manifest.PSObject.Properties['reports']) {
    $records = @($manifest.reports)
} else {
    throw 'Resume coverage has neither configuration requests nor report records.'
}
foreach ($record in $records) {
    $retryAfter = [string]$record.retryAfterOnFailure
    if (-not $retryAfter) { continue }
    $seconds = 0
    $deadline = [DateTimeOffset]::MinValue
    if ([int]::TryParse($retryAfter, [ref]$seconds)) {
        if ($seconds -lt 0) { throw 'A prior Retry-After is negative; reconcile that response before resuming.' }
        $completed = [DateTimeOffset]::MinValue
        if ($record.completedUtc -is [DateTimeOffset]) {
            $completed = $record.completedUtc
        } elseif ($record.completedUtc -is [DateTime]) {
            $completed = [DateTimeOffset]$record.completedUtc
        } elseif (-not [DateTimeOffset]::TryParse([string]$record.completedUtc,
            [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$completed)) {
            throw 'Cannot determine when a prior Retry-After expires; reconcile that response before resuming.'
        }
        $deadline = $completed.AddSeconds($seconds)
    } elseif (-not [DateTimeOffset]::TryParse($retryAfter,
        [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$deadline)) {
        throw 'Cannot interpret a prior Retry-After; reconcile that response before resuming.'
    }
    if ([DateTimeOffset]::UtcNow -lt $deadline) {
        throw "A prior Retry-After remains active until $($deadline.ToString('o')). Wait before resuming."
    }
}
[pscustomobject]@{ directory=$directoryPath; manifest=$manifest; records=$records }
