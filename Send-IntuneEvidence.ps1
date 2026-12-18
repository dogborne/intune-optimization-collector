#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ArchivePath,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9]{3,24}$')][string]$StorageAccountName,
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$')][string]$ContainerName = 'drop'
)

$ErrorActionPreference = 'Stop'
$file = Get-Item -LiteralPath $ArchivePath
if ($file.PSIsContainer -or $file.Length -eq 0) { throw 'ArchivePath must identify a non-empty file.' }
if ($file.Length -gt 5000MB) { throw 'This single-request uploader supports files no larger than 5,000 MiB.' }

Write-Host "Archive: $($file.FullName)" -ForegroundColor Green -InformationAction Continue
Write-Host "SHA-256: $((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)" -ForegroundColor Green -InformationAction Continue
$secureUrl = Read-Host -Prompt 'Paste the short-lived, write-only blob SAS URL' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureUrl)
try {
    $sasUrl = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

try {
    $uri = $null
    if (-not [Uri]::TryCreate($sasUrl, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -ne 'https' -or $uri.Host -ne "$StorageAccountName.blob.core.windows.net" -or
        $uri.Port -ne 443 -or $uri.UserInfo -or $uri.Fragment -or
        $uri.AbsolutePath -notmatch ("^/{0}/[A-Za-z0-9][A-Za-z0-9._-]*\.zip$" -f [regex]::Escape($ContainerName))) {
        throw 'The URL must identify a blob in the designated storage account over HTTPS.'
    }
    $parameters = @{}
    foreach ($pair in $uri.Query.TrimStart('?').Split('&')) {
        $parts = $pair.Split('=', 2)
        if ($parts.Count -ne 2) { throw 'Malformed SAS query.' }
        $key = [Uri]::UnescapeDataString($parts[0])
        if ($parameters.ContainsKey($key)) { throw 'Duplicate SAS query parameter.' }
        $parameters[$key] = [Uri]::UnescapeDataString($parts[1])
    }
    if ($parameters['sr'] -ne 'b' -or $parameters['spr'] -ne 'https' -or
        $parameters['sp'] -cne 'cw') {
        throw 'A blob-scoped, HTTPS-only SAS with create and write permissions only is required.'
    }
    $expiry = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($parameters['se'], [ref]$expiry) -or
        $expiry -le [DateTimeOffset]::UtcNow -or $expiry -gt [DateTimeOffset]::UtcNow.AddHours(2)) {
        throw 'The SAS must be unexpired and expire within two hours.'
    }
    $headers = @{
        'x-ms-blob-type' = 'BlockBlob'
        'x-ms-version' = '2021-12-02'
        'If-None-Match' = '*'
    }
    try {
        $null = Invoke-RestMethod -Method Put -Uri $uri.AbsoluteUri -Headers $headers -InFile $file.FullName -ContentType 'application/octet-stream' -ErrorAction Stop
    } catch {
        $status = if ($_.Exception.Response -and $_.Exception.Response.StatusCode) { [int]$_.Exception.Response.StatusCode } else { 'unavailable' }
        $storageCode = 'unavailable'
        $requestId = 'unavailable'
        $detail = [string]$_.ErrorDetails.Message
        if ($detail -match '(?i)<Code>([A-Z0-9_]+)</Code>') { $storageCode = $Matches[1] }
        elseif ($detail -match '^\s*([A-Za-z]+)(?:This request|Server failed)') { $storageCode = $Matches[1] }
        if ($detail -match '(?i)RequestId[:>]\s*([0-9a-f-]{36})') { $requestId = $Matches[1] }
        throw "Upload failed (HTTP status: $status; storage code: $storageCode; request ID: $requestId). Check network access, SAS validity and blob name; the URL has been omitted."
    }
    Write-Host 'Upload request completed. Download the blob through the approved route and compare its SHA-256 with the value above.' -ForegroundColor Green -InformationAction Continue
} finally {
    $sasUrl = $null
    $secureUrl = $null
    $uri = $null
    $parameters = $null
}
