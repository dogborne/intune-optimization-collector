#Requires -Version 5.1
param(
    [ValidateSet('success','export-uri-error','hash-mismatch','followup-uri-error')][string]$Scenario = 'success'
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$repository = Split-Path -Parent $PSScriptRoot
$fixture = @{
    Scenario=$Scenario; Source=(Join-Path $repository 'Export-IntuneEvidenceReports.ps1')
    Tenant='11111111-1111-1111-1111-111111111111'; ClientId='22222222-2222-2222-2222-222222222222'
    Connected=$false; Connects=0; Disconnects=0; Posts=0; Polls=0; Followups=0; SetCalls=0
    RequestContext=[pscustomobject]@{MaxRetry=3}
}
function Get-Module { param($Name,[switch]$ListAvailable) [pscustomobject]@{Name=$Name} }
function Import-Module { [CmdletBinding()]param($Name) }
function Get-MgContext {
    if ($fixture.Connected) { [pscustomobject]@{TenantId=$fixture.Tenant;ClientId=$fixture.ClientId} }
}
function Connect-MgGraph {
    param($TenantId,$ClientId,$ContextScope,[switch]$UseDeviceAuthentication,[switch]$NoWelcome,$Scopes)
    if ($TenantId -ne $fixture.Tenant -or $ClientId -ne $fixture.ClientId -or
        $ContextScope -ne 'Process' -or -not $UseDeviceAuthentication -or -not $NoWelcome -or
        ($Scopes -join ',') -ne 'DeviceManagementConfiguration.Read.All,Organization.Read.All') {
        throw 'Unexpected authentication options in recovery confirmation.'
    }
    $fixture.Connected=$true
    $fixture.Connects++
}
function Disconnect-MgGraph {
    [CmdletBinding()]param()
    $fixture.Connected=$false
    $fixture.Disconnects++
}
function Get-MgRequestContext { $fixture.RequestContext }
function Set-MgRequestContext {
    [CmdletBinding()]param([int]$MaxRetry)
    $fixture.RequestContext.MaxRetry=$MaxRetry
    $fixture.SetCalls++
}
function Start-Sleep { param([int]$Seconds) if ($Seconds -ne 8) { throw 'Unexpected pacing.' } }
function Invoke-MgGraphRequest {
    [CmdletBinding()]param($Method,$Uri,$OutputType,$Body,$ContentType)
    if ($OutputType -ne 'PSObject') { throw 'Unexpected output type.' }
    if ($Method -eq 'GET' -and $Uri -eq '/v1.0/organization?$select=id,displayName') {
        $fixture.Followups++
        if ($fixture.Posts -ne 1 -or $fixture.Polls -ne 1 -or $fixture.SetCalls -ne 2 -or $fixture.RequestContext.MaxRetry -ne 3) {
            throw 'The follow-up did not occur after a completed export and retry reset.'
        }
        if ($fixture.Scenario -eq 'followup-uri-error') { throw [UriFormatException]::new('Synthetic follow-up URI failure.') }
        return [pscustomobject]@{value=@([pscustomobject]@{id=$fixture.Tenant;displayName='Synthetic tenant'})}
    }
    if ($fixture.RequestContext.MaxRetry -ne 0) { throw 'Expected SDK retries to be disabled during the export.' }
    if ($Method -eq 'POST' -and $Uri -eq '/beta/deviceManagement/reports/exportJobs') {
        $fixture.Posts++
        if ($fixture.Scenario -eq 'export-uri-error') { throw [UriFormatException]::new('Synthetic export URI failure.') }
        return [pscustomobject]@{id='offline-job';status='inProgress'}
    }
    if ($Method -eq 'GET' -and $Uri -eq '/beta/deviceManagement/reports/exportJobs/offline-job') {
        $fixture.Polls++
        return [pscustomobject]@{id='offline-job';status='completed';url='https://mock.blob.core.windows.net/report/test.zip?sig=SYNTHETIC'}
    }
    throw 'Unexpected Graph request; this test cannot access a tenant.'
}
function Invoke-WebRequest {
    [CmdletBinding()]param($Uri,$OutFile,[switch]$UseBasicParsing)
    if ($Uri -eq 'https://raw.githubusercontent.com/dogborne/intune-optimization-collector/9e0106bea59ade0f9a606244d706f7278ce7050b/Export-IntuneEvidenceReports.ps1') {
        if ($fixture.Scenario -eq 'hash-mismatch') { [IO.File]::WriteAllText($OutFile,'corrupted'); return }
        # Reproduce GitHub's raw LF bytes rather than the Windows checkout's CRLF bytes.
        [IO.File]::WriteAllText($OutFile, [IO.File]::ReadAllText($fixture.Source).Replace("`r`n","`n"), [Text.UTF8Encoding]::new($false))
    } elseif ($Uri -eq 'https://mock.blob.core.windows.net/report/test.zip?sig=SYNTHETIC') {
        $archive=[IO.Compression.ZipFile]::Open($OutFile,[IO.Compression.ZipArchiveMode]::Create)
        try {
            $writer=[IO.StreamWriter]::new($archive.CreateEntry('report.csv').Open())
            try { $writer.WriteLine('PolicyId,PolicyName,IntuneDeviceId,DeviceName,UPN,PolicyStatus,PspdpuLastModifiedTimeUtc,UnifiedPolicyPlatformType,UnifiedPolicyType,ReportStatus') }
            finally { $writer.Dispose() }
        } finally { $archive.Dispose() }
    } else { throw 'Unexpected network request; networking is forbidden in this test.' }
}
$root = Join-Path $env:TEMP ('intune-recovery-probe-' + [Guid]::NewGuid().ToString('N'))
try {
    $failure=$null
    try {
        & ([scriptblock]::Create((Get-Content -LiteralPath (Join-Path $repository 'Test-IntuneSdkRecovery.ps1') -Raw))) `
            -TenantId $fixture.Tenant -ClientId $fixture.ClientId -OutputRoot $root 6>$null
    } catch { $failure=$_.Exception.Message }
    if ($Scenario -eq 'success') {
        if ($failure -or $fixture.Connects -ne 1 -or $fixture.Disconnects -ne 1 -or $fixture.Followups -ne 1) {
            throw "Recovery confirmation did not succeed: $failure"
        }
    } elseif ($Scenario -eq 'hash-mismatch') {
        if ($failure -notmatch 'does not match the verified revision' -or $fixture.Connects -or $fixture.Posts) {
            throw 'The source hash guard did not stop before sign-in or Graph requests.'
        }
    } else {
        if (-not $failure -or $fixture.Disconnects -ne 1 -or $fixture.RequestContext.MaxRetry -ne 3) {
            throw 'The failed recovery confirmation did not preserve the error and disconnect.'
        }
        if ($Scenario -eq 'export-uri-error' -and ($fixture.Posts -ne 1 -or $fixture.Polls -or $fixture.Followups)) {
            throw 'The failed export did not prevent subsequent Graph requests.'
        }
        if ($Scenario -eq 'followup-uri-error' -and ($failure -notmatch 'Synthetic follow-up URI failure' -or $fixture.Followups -ne 1)) {
            throw 'The follow-up error was reported as success.'
        }
    }
    Write-Output "PASS recovery probe $Scenario (offline)"
} finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
