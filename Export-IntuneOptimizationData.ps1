#Requires -Version 5.1
# Module Microsoft.Graph.Authentication is verified/loaded at runtime or by Start-IntuneAssessment.ps1
<#
.SYNOPSIS
    Exports read-only Intune and Entra ID configuration, app protection, Conditional Access and point-of-sale inventories.

.DESCRIPTION
    This script is READ-ONLY. Every Microsoft Graph call uses Invoke-MgGraphRequest with -Method GET.
    It changes nothing in a tenant and works with the 19 delegated read-only scopes of the Intune Optimization check script.

    Areas:
      Configuration  Settings catalog, endpoint security, templates, administrative templates, compliance, Windows update profiles,
                     platform scripts/remediations (metadata only), assignment filters, scope tags, setting overlaps and conflicts.
      AppProtection  iOS, Android and Windows app protection policies, app configuration policies, managed app registration counts,
                     Conditional Access policies, named locations (counts only), authentication strengths, directory roles,
                     guest/member counts and cross-tenant inbound trust settings.
      PointOfSale    Autopilot deployment profiles and device counts, Autopilot device preparation policies, enrolment configurations,
                     kiosk and Shared PC profiles, managed device inventory counts and point-of-sale (POS) candidate matches.

    Privacy and redaction:
      - Never writes user names, UPNs, email addresses, device names, serial numbers, IMEI/MEID, phone numbers, MAC addresses,
        IP addresses, group names, partner tenant IDs, or object IDs of users, devices and groups.
      - Replaces each group with a deterministic salted SHA-256 label (Group-XXXXXX) and writes metadata to group-labels.csv.
      - Redacts values of properties whose name contains password, secret, key, token, certificate, pfx, psk, sharedkey or credential.
      - Never requests or writes script content (scriptContent, detectionScriptContent, remediationScriptContent).
      - Redacts user and device identifier literals in assignment filter rules, dynamic group rules and CA device filters.

.PARAMETER OutputFolder
    Destination folder for all exported CSV and Markdown summary files.

.PARAMETER LabelSaltPath
    Path to the salt file used to generate stable Group-XXXXXX labels across runs. Created with a new GUID if missing.

.PARAMETER Area
    Export areas to collect: Configuration, AppProtection, PointOfSale. Accepts comma-separated strings. Default: all three.

.PARAMETER TenantId
    Target tenant ID or verified domain when running standalone outside the runner.

.PARAMETER UseConsentedScopes
    Signs in without requesting new scopes when no matching Microsoft Graph context is active.

.PARAMETER UseDeviceCode
    Uses the device code flow when signing in standalone.

.EXAMPLE
    .\Export-IntuneOptimizationData_v1.0.ps1 -OutputFolder C:\IOC-Data\Test\export -LabelSaltPath C:\IOC-Data\Test\label-salt.txt -TenantId 00000000-0000-0000-0000-000000000000 -UseConsentedScopes
    Exports all three areas using pre-consented read-only scopes.

.EXAMPLE
    .\Export-IntuneOptimizationData_v1.0.ps1 -OutputFolder C:\IOC-Data\Test\export -LabelSaltPath C:\IOC-Data\Test\label-salt.txt -Area Configuration,PointOfSale
    Exports only the Configuration and PointOfSale inventories using the active Microsoft Graph session.

.NOTES
    Version 1.0 (15 December 2026): initial release for Intune Optimization assessment deep-dive exports.
    Version 1.1 (15 December 2026): removes $select on windowsAutopilotDeviceIdentities (Intune DeviceEnrollmentFE throws HTTP 500 on $select; drops personal fields immediately in memory), adds managedDevices $select fallback, and records persistent HTTP 500/501/502 endpoint errors in export-errors.csv instead of aborting the run.
    Version 1.2 (15 December 2026): excludes middle @odata.* annotation properties (such as apps@odata.context and <property>@odata.type) from config-settings.csv and app-protection-settings.csv.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputFolder,

    [Parameter(Mandatory = $true)]
    [string]$LabelSaltPath,

    [string[]]$Area = @('Configuration', 'AppProtection', 'PointOfSale'),

    [string]$TenantId,

    [switch]$UseConsentedScopes,

    [switch]$UseDeviceCode
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region Constants and state
$script:RequiredScopes = @(
    'DeviceManagementConfiguration.Read.All'
    'DeviceManagementScripts.Read.All'
    'DeviceManagementServiceConfig.Read.All'
    'DeviceManagementApps.Read.All'
    'DeviceManagementManagedDevices.Read.All'
    'DeviceManagementRBAC.Read.All'
    'Policy.Read.All'
    'Policy.Read.DeviceConfiguration'
    'User.Read.All'
    'Device.Read.All'
    'Group.Read.All'
    'Organization.Read.All'
    'LicenseAssignment.Read.All'
    'RoleManagement.Read.Directory'
    'Reports.Read.All'
    'ServiceHealth.Read.All'
    'ServiceMessage.Read.All'
    'BitlockerKey.ReadBasic.All'
    'CustomSecAttributeDefinition.Read.All'
)

$script:ValidAreas = @('Configuration', 'AppProtection', 'PointOfSale')
$script:SecretNameRegex = '(?i)(password|secret|key|token|certificate|pfx|psk|sharedkey|credential)'
$script:RuleIdentifierProps = 'userPrincipalName|mail|displayName|deviceName|deviceId|objectId|serialNumber|imei|meid|phoneNumber|employeeId'
$script:EmailRegex = '[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}'
$script:GuidRegex = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
$script:MacRegex = '\b[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}\b'
$script:Ipv4Regex = '(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])'
$script:PosCandidateRegex = '(?i)(pos|point.?of.?sale|till|register|kiosk|epos|counter|store|shop|engage|elo)'

$script:AppIdMap = @{
    '00000002-0000-0ff1-ce00-000000000000' = 'Office 365 Exchange Online'
    '00000003-0000-0ff1-ce00-000000000000' = 'Office 365 SharePoint Online'
    '00000003-0000-0000-c000-000000000000' = 'Microsoft Graph'
    '0000000a-0000-0000-c000-000000000000' = 'Microsoft Intune'
    'd4ebce55-015a-49b5-a083-c84d1797ae8c' = 'Microsoft Intune Enrollment'
    '797f4846-ba00-4fd7-ba43-dac1f8f63013' = 'Windows Azure Service Management API'
    'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe' = 'Microsoft Teams Services'
}

$script:AppProtectionColumns = @(
    'pinRequired', 'minimumPinLength', 'simplePinBlocked', 'maximumPinRetries',
    'periodOfflineBeforeAccessCheck', 'periodOfflineBeforeWipeIsEnforced', 'periodOnlineBeforeAccessCheck',
    'dataBackupBlocked', 'saveAsBlocked', 'allowedInboundDataTransferSources',
    'allowedOutboundDataTransferDestinations', 'allowedOutboundClipboardSharingLevel',
    'managedBrowser', 'managedBrowserToOpenLinksRequired', 'screenCaptureBlocked',
    'printBlocked', 'contactSyncBlocked', 'deviceComplianceRequired',
    'minimumRequiredOsVersion', 'minimumWarningOsVersion', 'minimumRequiredPatchVersion',
    'appActionIfDeviceComplianceRequired', 'appDataEncryptionType', 'encryptAppData',
    'fingerprintBlocked', 'faceIdBlocked'
)

$script:ExportErrors = [System.Collections.Generic.List[object]]::new()
$script:ReferencedGroupIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$script:GroupLabelMap = @{}
$script:SharedCache = @{}
$script:FilterNameMap = @{}
$script:ScopeTagNameMap = @{ '0' = 'Default' }
$script:SensitiveValuePhrases = @()
$script:Sha256 = [System.Security.Cryptography.SHA256]::Create()
#endregion

#region Privacy, formatting and CSV helpers
function Write-Utf8BomCsv {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory = $true)][string[]]$Columns
    )
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        $null = New-Item -Path $parent -ItemType Directory -Force
    }
    if ($Rows.Count -gt 0) {
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            $Rows | Select-Object -Property $Columns | Export-Csv -LiteralPath $Path -Encoding utf8BOM
        } else {
            $Rows | Select-Object -Property $Columns | Export-Csv -LiteralPath $Path -Encoding UTF8 -NoTypeInformation
        }
    } else {
        $header = ($Columns | ForEach-Object { '"' + ($_ -replace '"', '""') + '"' }) -join ','
        [System.IO.File]::WriteAllText($Path, $header + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($true))
    }
}

function Write-Utf8BomText {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][AllowEmptyCollection()][string[]]$Lines
    )
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        $null = New-Item -Path $parent -ItemType Directory -Force
    }
    [System.IO.File]::WriteAllText($Path, ($Lines -join [Environment]::NewLine) + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($true))
}

function Get-ShortODataType {
    param($Object)
    if ($null -eq $Object) { return '' }
    ("$($Object.'@odata.type')" -replace '^#?microsoft\.graph\.', '').Trim()
}

function Remove-TenantPhrase {
    param([string]$InputText)
    if ([string]::IsNullOrWhiteSpace($InputText) -or $script:SensitiveValuePhrases.Count -eq 0) { return $InputText }
    $out = $InputText
    foreach ($ph in $script:SensitiveValuePhrases) {
        if ($out.IndexOf($ph, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $pattern = '(?<![A-Za-z0-9_])' + [regex]::Escape($ph) + '(?![A-Za-z0-9_])'
            $out = [regex]::Replace($out, $pattern, '<redacted>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        }
    }
    $out
}

function Protect-FreeText {
    param(
        [string]$Text,
        [int]$MaxLength = 200,
        [switch]$RedactGuid
    )
    if ($null -eq $Text -or $Text -eq '') { return '' }
    $clean = ($Text -replace '\r?\n', ' ' -replace '\s+', ' ').Trim()
    $clean = $clean -replace $script:EmailRegex, '<redacted>'
    $clean = $clean -replace $script:MacRegex, '<redacted>'
    $clean = $clean -replace $script:Ipv4Regex, '<redacted>'
    $clean = $clean -replace '(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*', '$1<redacted>'
    $clean = $clean -replace 'eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+', '<redacted>'
    if ($RedactGuid) {
        $clean = $clean -replace $script:GuidRegex, '<redacted>'
    }
    $clean = Remove-TenantPhrase -InputText $clean
    if ($MaxLength -gt 0 -and $clean.Length -gt $MaxLength) {
        $clean = $clean.Substring(0, $MaxLength)
    }
    $clean
}

function Protect-PropertyValue {
    param(
        [string]$Name,
        $Value,
        [int]$MaxLength = 200,
        [switch]$RedactGuid
    )
    if ($null -eq $Value) { return '' }
    $raw = if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        (@($Value | ForEach-Object {
            if ($null -eq $_) { '' }
            elseif ($_ -is [ValueType] -or $_ -is [string]) { "$_" }
            else { ($_ | ConvertTo-Json -Depth 6 -Compress) }
        } | Where-Object { $_ -ne '' }) -join '; ')
    } elseif ($Value -is [ValueType] -or $Value -is [string]) {
        "$Value"
    } else {
        ($Value | ConvertTo-Json -Depth 6 -Compress)
    }
    if ($raw -eq '') { return '' }
    if ("$Name" -match $script:SecretNameRegex) { return '<redacted>' }
    Protect-FreeText -Text $raw -MaxLength $MaxLength -RedactGuid:$RedactGuid
}

function Protect-RuleText {
    param([string]$Rule)
    if ([string]::IsNullOrWhiteSpace($Rule)) { return '' }
    $t = ($Rule -replace '\r?\n', ' ').Trim()

    # 1. Array expressions on identifier properties: device.serialNumber -in ["A","B"]
    $patternList = "(?i)(\b(?:[A-Za-z]+\.)?(?:$($script:RuleIdentifierProps))\s+(?:-?[A-Za-z]+)\s*\[)([^\]]*)(\])"
    $t = [regex]::Replace($t, $patternList, {
        param($m)
        $inner = [regex]::Replace($m.Groups[2].Value, '("(?:[^"\\]|\\.)*"|''(?:[^''\\]|''''|\\.)*'')', '"<redacted>"')
        $m.Groups[1].Value + $inner + $m.Groups[3].Value
    })

    # 2. Standard binary expressions: user.userPrincipalName -eq "alice@contoso.com"
    $patternFwd = "(?i)(\b(?:[A-Za-z]+\.)?(?:$($script:RuleIdentifierProps))\s*(?:-?[A-Za-z]+|==|!=|=)\s*)(""(?:[^""\\]|\\.)*""|'(?:[^'\\]|''|\\.)*')"
    $t = [regex]::Replace($t, $patternFwd, { param($m) $m.Groups[1].Value + '"<redacted>"' })

    # 3. Reversed binary expressions: "alice@contoso.com" -eq user.userPrincipalName
    $patternRev = "(?i)(""(?:[^""\\]|\\.)*""|'(?:[^'\\]|''|\\.)*')\s*((?:-?[A-Za-z]+|==|!=|=)\s*\b(?:[A-Za-z]+\.)?(?:$($script:RuleIdentifierProps))\b)"
    $t = [regex]::Replace($t, $patternRev, { param($m) '"<redacted>" ' + $m.Groups[2].Value })

    # 4. Function expressions: StartsWith(user.mail, "alice")
    $patternFn = "(?i)(\b[A-Za-z]+\s*\(\s*(?:[A-Za-z]+\.)?(?:$($script:RuleIdentifierProps))\s*,\s*)(""(?:[^""\\]|\\.)*""|'(?:[^'\\]|''|\\.)*')"
    $t = [regex]::Replace($t, $patternFn, { param($m) $m.Groups[1].Value + '"<redacted>"' })

    # 5. Scrub residual emails, MACs, IPv4s, GUIDs and tenant display/device/group names
    $t = $t -replace $script:EmailRegex, '<redacted>'
    $t = $t -replace $script:MacRegex, '<redacted>'
    $t = $t -replace $script:Ipv4Regex, '<redacted>'
    $t = $t -replace $script:GuidRegex, '<redacted>'
    $t = Remove-TenantPhrase -InputText $t
    $t
}

function Get-GroupLabel {
    param([string]$GroupId)
    if ([string]::IsNullOrWhiteSpace($GroupId)) { return '' }
    $norm = $GroupId.Trim().ToLowerInvariant()
    if (-not $script:GroupLabelMap.ContainsKey($norm)) {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($script:LabelSalt + $norm)
        $hashBytes = $script:Sha256.ComputeHash($bytes)
        $hex = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').Substring(0, 6).ToUpperInvariant()
        $script:GroupLabelMap[$norm] = "Group-$hex"
    }
    [void]$script:ReferencedGroupIds.Add($norm)
    $script:GroupLabelMap[$norm]
}

function ConvertTo-SyncBucket {
    param($DateValue)
    if ($null -eq $DateValue -or "$DateValue" -eq '') { return 'over 90 days' }
    try {
        $dt = if ($DateValue -is [datetime]) { $DateValue.ToUniversalTime() } else { ([DateTimeOffset]::Parse("$DateValue", [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime }
        if ($dt.Year -lt 2000) { return 'over 90 days' }
        $days = ([datetime]::UtcNow - $dt).TotalDays
        if ($days -le 7) { return '0-7 days' }
        if ($days -le 30) { return '8-30 days' }
        if ($days -le 90) { return '31-90 days' }
        return 'over 90 days'
    } catch {
        return 'over 90 days'
    }
}

function ConvertTo-SafeHost {
    param([string]$UrlText)
    if ([string]::IsNullOrWhiteSpace($UrlText)) { return '' }
    $u = $null
    if ([uri]::TryCreate($UrlText.Trim(), [System.UriKind]::Absolute, [ref]$u) -and $u.Host) {
        $h = $u.Host
        if ($h -match $script:Ipv4Regex) { return '<redacted>' }
        return $h
    }
    Protect-FreeText -Text $UrlText -MaxLength 80 -RedactGuid
}

function ConvertTo-MarkdownCell {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    ("$Text" -replace '\r?\n', ' ' -replace '\|', '\|').Trim()
}
#endregion

#region Graph read helper (HTTP GET only)
function Get-SafeRequestPath {
    param([string]$Uri)
    $clean = "$Uri" -replace '^https://graph\.microsoft\.com/?', ''
    $clean = $clean -replace $script:GuidRegex, '{id}'
    $clean = $clean -replace $script:EmailRegex, '<redacted>'
    $clean
}

function Get-HttpErrorDetail {
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    $status = 0
    $retryAfter = 0
    $code = ''
    $resp = if ($ex.PSObject.Properties['Response']) { $ex.Response } else { $null }
    if ($resp) {
        try { $status = [int]$resp.StatusCode } catch { $status = 0 }
        try {
            $ra = $resp.Headers.RetryAfter
            if ($ra -and $ra.Delta) { $retryAfter = [int][math]::Ceiling($ra.Delta.TotalSeconds) }
            elseif ($ra -and $ra.Date) { $retryAfter = [int][math]::Max(1, [math]::Ceiling(($ra.Date - [DateTimeOffset]::UtcNow).TotalSeconds)) }
        } catch { $retryAfter = 0 }
    }
    $combined = '{0} {1}' -f $ErrorRecord.ErrorDetails.Message, $ex.Message
    if (-not $status) {
        if ($combined -match 'status code[^0-9]{0,20}(\d{3})') { $status = [int]$Matches[1] }
        elseif ($combined -match '\b(400|401|403|404|429|500|502|503|504)\b') { $status = [int]$Matches[1] }
        elseif ($combined -match 'TooManyRequests') { $status = 429 }
        elseif ($combined -match 'ServiceUnavailable') { $status = 503 }
        elseif ($combined -match 'GatewayTimeout') { $status = 504 }
        elseif ($combined -match 'Forbidden') { $status = 403 }
        elseif ($combined -match 'NotFound') { $status = 404 }
        elseif ($combined -match 'BadRequest') { $status = 400 }
    }
    if ($combined -match '"code"\s*:\s*"([^"]{1,80})"') { $code = $Matches[1] }
    $msg = Protect-FreeText -Text $combined -MaxLength 200 -RedactGuid
    [pscustomobject]@{
        Status     = $status
        RetryAfter = $retryAfter
        ErrorCode  = $code
        Message    = $msg
    }
}

function Add-ExportError {
    param(
        [string]$AreaName,
        [string]$Uri,
        [int]$HttpStatus,
        [string]$ErrorCode,
        [string]$Message
    )
    $script:ExportErrors.Add([pscustomobject][ordered]@{
        Area       = $AreaName
        Request    = Get-SafeRequestPath -Uri $Uri
        HttpStatus = $HttpStatus
        ErrorCode  = "$ErrorCode"
        Message    = Protect-FreeText -Text $Message -MaxLength 200 -RedactGuid
    })
}

function Invoke-ExporterGetRaw {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers
    )
    $fullUri = if ($Uri -match '^https://') { $Uri } else { 'https://graph.microsoft.com/' + $Uri.TrimStart('/') }
    $delays = @(2, 4, 8, 16, 32)
    for ($attempt = 0; ; $attempt++) {
        try {
            if ($Headers -and $Headers.Count -gt 0) {
                return Invoke-MgGraphRequest -Method GET -Uri $fullUri -Headers $Headers -OutputType PSObject -ErrorAction Stop
            }
            return Invoke-MgGraphRequest -Method GET -Uri $fullUri -OutputType PSObject -ErrorAction Stop
        } catch {
            $detail = Get-HttpErrorDetail -ErrorRecord $_
            if ($detail.Status -in @(429, 503, 504) -and $attempt -lt 5) {
                $wait = if ($detail.RetryAfter -gt 0) { [math]::Min($detail.RetryAfter, 120) } else { $delays[$attempt] }
                Start-Sleep -Seconds $wait
                continue
            }
            $errEx = [System.InvalidOperationException]::new($detail.Message, $_.Exception)
            $errEx.Data['HttpStatus'] = $detail.Status
            $errEx.Data['ErrorCode'] = $detail.ErrorCode
            $errEx.Data['SafeMessage'] = $detail.Message
            throw $errEx
        }
    }
}

function Read-GraphList {
    param(
        [Parameter(Mandatory = $true)][string]$AreaName,
        [Parameter(Mandatory = $true)][string]$Uri,
        [hashtable]$Headers,
        [int]$MaxRecords = 0,
        [switch]$SuppressErrorLog
    )
    $items = [System.Collections.Generic.List[object]]::new()
    $capped = $false
    $failed = $false
    $status = 0
    $next = $Uri
    try {
        while ($next) {
            $page = Invoke-ExporterGetRaw -Uri $next -Headers $Headers
            if ($null -ne $page -and $page.PSObject.Properties['value']) {
                foreach ($entry in @($page.value)) {
                    if ($null -eq $entry) { continue }
                    $items.Add($entry)
                    if ($MaxRecords -gt 0 -and $items.Count -ge $MaxRecords) {
                        $capped = $true
                        break
                    }
                }
                if ($capped) { break }
                $next = if ($page.PSObject.Properties['@odata.nextLink']) { "$($page.'@odata.nextLink')" } else { '' }
            } else {
                if ($null -ne $page) { $items.Add($page) }
                $next = ''
            }
        }
    } catch {
        $failed = $true
        $status = if ($_.Exception.Data.Contains('HttpStatus')) { [int]$_.Exception.Data['HttpStatus'] } else { 0 }
        $code = if ($_.Exception.Data.Contains('ErrorCode')) { "$($_.Exception.Data['ErrorCode'])" } else { '' }
        $msg = if ($_.Exception.Data.Contains('SafeMessage')) { "$($_.Exception.Data['SafeMessage'])" } else { $_.Exception.Message }
        if ($status -in @(400, 403, 404, 500, 501, 502)) {
            if (-not $SuppressErrorLog) {
                Add-ExportError -AreaName $AreaName -Uri $Uri -HttpStatus $status -ErrorCode $code -Message $msg
            }
        } else {
            throw
        }
    }
    [pscustomobject]@{
        Items  = $items.ToArray()
        Capped = $capped
        Failed = $failed
        Status = $status
    }
}

function Read-GraphListWithAssignment {
    param(
        [Parameter(Mandatory = $true)][string]$AreaName,
        [Parameter(Mandatory = $true)][string]$BasePath,
        [string]$ExtraExpand = ''
    )
    $expandClause = if ($ExtraExpand) { "assignments,$ExtraExpand" } else { 'assignments' }
    $sep = if ($BasePath -match '\?') { '&' } else { '?' }
    $expandUri = '{0}{1}$expand={2}' -f $BasePath, $sep, $expandClause
    $res = Read-GraphList -AreaName $AreaName -Uri $expandUri -SuppressErrorLog
    if (-not $res.Failed) { return $res.Items }

    if ($res.Status -eq 400) {
        $baseOnlyPath = ($BasePath -split '\?')[0]
        $fallbackUri = if ($ExtraExpand) { '{0}{1}$expand={2}' -f $BasePath, $sep, $ExtraExpand } else { $BasePath }
        $baseRes = Read-GraphList -AreaName $AreaName -Uri $fallbackUri
        if ($baseRes.Failed) { return @() }
        foreach ($item in $baseRes.Items) {
            if (-not $item.id) { continue }
            $assignRes = Read-GraphList -AreaName $AreaName -Uri "$baseOnlyPath/$($item.id)/assignments"
            $item | Add-Member -NotePropertyName assignments -NotePropertyValue $assignRes.Items -Force
        }
        return $baseRes.Items
    }

    # Re-run without suppression so 403 or 404 is logged once to export-errors.csv
    $logged = Read-GraphList -AreaName $AreaName -Uri $expandUri
    $logged.Items
}

function Read-GraphCount {
    param(
        [Parameter(Mandatory = $true)][string]$AreaName,
        [Parameter(Mandatory = $true)][string]$CountUri,
        [string]$FallbackUri
    )
    try {
        $raw = Invoke-ExporterGetRaw -Uri $CountUri -Headers @{ ConsistencyLevel = 'eventual' }
        $parsed = 0L
        if ($null -ne $raw -and [int64]::TryParse("$raw".Trim(), [ref]$parsed)) {
            return $parsed
        }
        if ($null -ne $raw -and $raw.PSObject.Properties['@odata.count']) {
            return [int64]$raw.'@odata.count'
        }
    } catch {
        $status = if ($_.Exception.Data.Contains('HttpStatus')) { [int]$_.Exception.Data['HttpStatus'] } else { 0 }
        $code = if ($_.Exception.Data.Contains('ErrorCode')) { "$($_.Exception.Data['ErrorCode'])" } else { '' }
        $msg = if ($_.Exception.Data.Contains('SafeMessage')) { "$($_.Exception.Data['SafeMessage'])" } else { $_.Exception.Message }
        if ($status -eq 400 -and $FallbackUri) {
            try {
                $fb = Invoke-ExporterGetRaw -Uri $FallbackUri -Headers @{ ConsistencyLevel = 'eventual' }
                if ($null -ne $fb -and $fb.PSObject.Properties['@odata.count']) {
                    return [int64]$fb.'@odata.count'
                }
            } catch {
                $fbDetail = Get-HttpErrorDetail -ErrorRecord $_
                if ($fbDetail.Status -in @(400, 403, 404, 500, 501, 502)) {
                    Add-ExportError -AreaName $AreaName -Uri $CountUri -HttpStatus $fbDetail.Status -ErrorCode $fbDetail.ErrorCode -Message $fbDetail.Message
                    return $null
                }
                throw
            }
        }
        if ($status -in @(400, 403, 404, 500, 501, 502)) {
            Add-ExportError -AreaName $AreaName -Uri $CountUri -HttpStatus $status -ErrorCode $code -Message $msg
            return $null
        }
        throw
    }
    $null
}
#endregion

#region Assignment and setting helpers
function Format-AssignmentSummary {
    param([object[]]$Assignments)
    $includes = [System.Collections.Generic.List[string]]::new()
    $excludes = [System.Collections.Generic.List[string]]::new()
    $filters = [System.Collections.Generic.List[string]]::new()
    $count = 0

    foreach ($a in @($Assignments)) {
        if ($null -eq $a -or $null -eq $a.target) { continue }
        $count++
        $target = $a.target
        $tType = Get-ShortODataType -Object $target
        switch ($tType) {
            'allDevicesAssignmentTarget' { $includes.Add('All devices') }
            'allLicensedUsersAssignmentTarget' { $includes.Add('All users') }
            'groupAssignmentTarget' {
                $lbl = Get-GroupLabel -GroupId "$($target.groupId)"
                if ($lbl) { $includes.Add($lbl) }
            }
            'exclusionGroupAssignmentTarget' {
                $lbl = Get-GroupLabel -GroupId "$($target.groupId)"
                if ($lbl) { $excludes.Add($lbl) }
            }
            default {
                if ($target.PSObject.Properties['groupId'] -and $target.groupId) {
                    $lbl = Get-GroupLabel -GroupId "$($target.groupId)"
                    if ($tType -match 'exclusion') { $excludes.Add($lbl) } else { $includes.Add($lbl) }
                }
            }
        }

        $fId = "$($target.deviceAndAppManagementAssignmentFilterId)".Trim()
        $fType = "$($target.deviceAndAppManagementAssignmentFilterType)".Trim().ToLowerInvariant()
        if ($fId -and $fId -ne '00000000-0000-0000-0000-000000000000' -and $fType -in @('include', 'exclude')) {
            $fName = if ($script:FilterNameMap.ContainsKey($fId.ToLowerInvariant())) {
                $script:FilterNameMap[$fId.ToLowerInvariant()]
            } else {
                'UnknownFilter'
            }
            $filters.Add("$fName ($fType)")
        }
    }

    [pscustomobject]@{
        AssignmentCount = $count
        IncludeList     = @($includes | Sort-Object -Unique)
        ExcludeList     = @($excludes | Sort-Object -Unique)
        IncludeTargets  = (@($includes | Sort-Object -Unique) -join '; ')
        ExcludeTargets  = (@($excludes | Sort-Object -Unique) -join '; ')
        Filters         = (@($filters | Sort-Object -Unique) -join '; ')
    }
}

function Format-ScopeTagList {
    param([object[]]$TagIds)
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($id in @($TagIds)) {
        $key = "$id".Trim().ToLowerInvariant()
        if (-not $key) { continue }
        if ($script:ScopeTagNameMap.ContainsKey($key)) {
            $names.Add($script:ScopeTagNameMap[$key])
        } else {
            $names.Add("ScopeTag-$key")
        }
    }
    (@($names | Sort-Object -Unique) -join '; ')
}

function Expand-CatalogSettingInstance {
    param(
        $Instance,
        [System.Collections.Generic.List[object]]$OutputList
    )
    if ($null -eq $Instance) { return }
    $defId = "$($Instance.settingDefinitionId)"
    $iType = Get-ShortODataType -Object $Instance

    switch ($iType) {
        'deviceManagementConfigurationChoiceSettingInstance' {
            $cv = $Instance.choiceSettingValue
            if ($cv) {
                $OutputList.Add([pscustomobject]@{ Key = $defId; Value = "$($cv.value)" })
                foreach ($child in @($cv.children)) {
                    Expand-CatalogSettingInstance -Instance $child -OutputList $OutputList
                }
            }
        }
        'deviceManagementConfigurationChoiceSettingCollectionInstance' {
            $vals = @()
            foreach ($cv in @($Instance.choiceSettingCollectionValue)) {
                if ($null -eq $cv) { continue }
                $vals += "$($cv.value)"
                foreach ($child in @($cv.children)) {
                    Expand-CatalogSettingInstance -Instance $child -OutputList $OutputList
                }
            }
            $OutputList.Add([pscustomobject]@{ Key = $defId; Value = ($vals -join '; ') })
        }
        'deviceManagementConfigurationSimpleSettingInstance' {
            $sv = $Instance.simpleSettingValue
            $val = if ($null -ne $sv) { $sv.value } else { '' }
            $OutputList.Add([pscustomobject]@{ Key = $defId; Value = $val })
        }
        'deviceManagementConfigurationSimpleSettingCollectionInstance' {
            $vals = @($Instance.simpleSettingCollectionValue | Where-Object { $null -ne $_ } | ForEach-Object { "$($_.value)" })
            $OutputList.Add([pscustomobject]@{ Key = $defId; Value = ($vals -join '; ') })
        }
        'deviceManagementConfigurationGroupSettingCollectionInstance' {
            $hadChild = $false
            foreach ($grp in @($Instance.groupSettingCollectionValue)) {
                foreach ($child in @($grp.children)) {
                    $hadChild = $true
                    Expand-CatalogSettingInstance -Instance $child -OutputList $OutputList
                }
            }
            if (-not $hadChild -and $defId) {
                $OutputList.Add([pscustomobject]@{ Key = $defId; Value = "groups:$(@($Instance.groupSettingCollectionValue).Count)" })
            }
        }
        'deviceManagementConfigurationGroupSettingInstance' {
            foreach ($child in @($Instance.groupSettingValue.children)) {
                Expand-CatalogSettingInstance -Instance $child -OutputList $OutputList
            }
        }
        default {
            if ($defId) {
                $fallback = if ($Instance.PSObject.Properties['value']) { $Instance.value } else { $iType }
                $OutputList.Add([pscustomobject]@{ Key = $defId; Value = $fallback })
            }
        }
    }
}

function Get-SharedConfigPolicyBundle {
    param([string]$AreaName)
    if ($script:SharedCache.ContainsKey('ConfigPolicies')) {
        return $script:SharedCache['ConfigPolicies']
    }
    $policiesUri = 'beta/deviceManagement/configurationPolicies?$select=id,name,platforms,technologies,templateReference,roleScopeTagIds,settingCount,createdDateTime,lastModifiedDateTime'
    $polRes = Read-GraphList -AreaName $AreaName -Uri $policiesUri
    $bundle = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $polRes.Items) {
        $setRes = Read-GraphList -AreaName $AreaName -Uri "beta/deviceManagement/configurationPolicies/$($p.id)/settings"
        $asgRes = Read-GraphList -AreaName $AreaName -Uri "beta/deviceManagement/configurationPolicies/$($p.id)/assignments"
        $p | Add-Member -NotePropertyName settingsItems -NotePropertyValue $setRes.Items -Force
        $p | Add-Member -NotePropertyName assignments -NotePropertyValue $asgRes.Items -Force
        $bundle.Add($p)
    }
    $arr = $bundle.ToArray()
    $script:SharedCache['ConfigPolicies'] = $arr
    $arr
}

function Get-SharedDeviceConfigBundle {
    param([string]$AreaName)
    if ($script:SharedCache.ContainsKey('DeviceConfigurations')) {
        return $script:SharedCache['DeviceConfigurations']
    }
    $items = Read-GraphListWithAssignment -AreaName $AreaName -BasePath 'beta/deviceManagement/deviceConfigurations'
    $script:SharedCache['DeviceConfigurations'] = $items
    $items
}
#endregion

#region Setup and connection
$selectedAreas = @($Area | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($a in $selectedAreas) {
    if ($script:ValidAreas -notcontains $a) {
        throw "Invalid -Area '$a'. Valid values: $($script:ValidAreas -join ', ')."
    }
}
$selectedAreas = @($selectedAreas | Select-Object -Unique)

$OutputFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFolder)
$LabelSaltPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LabelSaltPath)
$null = New-Item -Path $OutputFolder -ItemType Directory -Force

$saltParent = Split-Path -Path $LabelSaltPath -Parent
if ($saltParent -and -not (Test-Path -LiteralPath $saltParent)) {
    $null = New-Item -Path $saltParent -ItemType Directory -Force
}
if (-not (Test-Path -LiteralPath $LabelSaltPath -PathType Leaf)) {
    [System.IO.File]::WriteAllText($LabelSaltPath, [guid]::NewGuid().ToString(), [System.Text.UTF8Encoding]::new($false))
}
$script:LabelSalt = (Get-Content -LiteralPath $LabelSaltPath -Raw -Encoding utf8).Trim()
if (-not $script:LabelSalt) {
    throw "Label salt file '$LabelSaltPath' is empty."
}

$ctx = Get-MgContext
$needConnect = $true
if ($ctx) {
    if (-not $TenantId -or "$($ctx.TenantId)" -ieq $TenantId.Trim()) {
        $needConnect = $false
    }
}
if ($needConnect) {
    $connectArgs = @{
        ContextScope = 'Process'
        NoWelcome    = $true
    }
    if ($TenantId) { $connectArgs.TenantId = $TenantId }
    if (-not $UseConsentedScopes) { $connectArgs.Scopes = $script:RequiredScopes }
    if ($UseDeviceCode) { $connectArgs.UseDeviceCode = $true }
    Connect-MgGraph @connectArgs
    $ctx = Get-MgContext
    if (-not $ctx) { throw 'Microsoft Graph sign-in did not establish a context.' }
}

# Pre-load non-generic tenant user/device/group display names and serial numbers in memory so free-text Values and Rules never write them
$exporterSkipTerms = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($pv in @('Unknown', 'Unavailable', 'Default', 'Default string', 'System Serial Number', 'To be filled by O.E.M.', 'Not Specified', 'Not Available', 'None', 'All users', 'All devices')) {
    [void]$exporterSkipTerms.Add($pv)
}
$selfText = [System.IO.File]::ReadAllText($PSCommandPath, [System.Text.Encoding]::UTF8)
foreach ($wm in [regex]::Matches($selfText, '\b[A-Za-z]{4,30}\b')) { [void]$exporterSkipTerms.Add($wm.Value) }
$orgLoad = Read-GraphList -AreaName 'PrivacyInit' -Uri 'v1.0/organization?$select=displayName,verifiedDomains' -SuppressErrorLog
foreach ($o in $orgLoad.Items) {
    if ($o.displayName) { [void]$exporterSkipTerms.Add("$($o.displayName)".Trim()) }
    foreach ($vd in @($o.verifiedDomains)) { if ($vd.name) { [void]$exporterSkipTerms.Add("$($vd.name)".Trim()) } }
}
$hwLoad = Read-GraphList -AreaName 'PrivacyInit' -Uri 'beta/deviceManagement/managedDevices?$select=operatingSystem,manufacturer,model' -SuppressErrorLog
foreach ($hw in $hwLoad.Items) {
    foreach ($hf in @("$($hw.operatingSystem)", "$($hw.manufacturer)", "$($hw.model)")) {
        if ($hf.Trim().Length -ge 4) { [void]$exporterSkipTerms.Add($hf.Trim()) }
    }
}
$candPhrases = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$uLoad = Read-GraphList -AreaName 'PrivacyInit' -Uri 'v1.0/users?$select=displayName&$top=999' -SuppressErrorLog
foreach ($u in $uLoad.Items) {
    $dn = "$($u.displayName)".Trim()
    if ($dn.Length -ge 5 -and -not $exporterSkipTerms.Contains($dn)) { [void]$candPhrases.Add($dn) }
}
$gLoad = Read-GraphList -AreaName 'PrivacyInit' -Uri 'v1.0/groups?$select=displayName&$top=999' -SuppressErrorLog
foreach ($g in $gLoad.Items) {
    $gn = "$($g.displayName)".Trim()
    if ($gn.Length -ge 5 -and -not $exporterSkipTerms.Contains($gn)) { [void]$candPhrases.Add($gn) }
}
$dLoad = Read-GraphList -AreaName 'PrivacyInit' -Uri 'beta/deviceManagement/managedDevices?$select=deviceName,serialNumber' -SuppressErrorLog
foreach ($d in $dLoad.Items) {
    foreach ($df in @("$($d.deviceName)", "$($d.serialNumber)")) {
        $v = $df.Trim()
        if ($v.Length -ge 5 -and -not $exporterSkipTerms.Contains($v)) { [void]$candPhrases.Add($v) }
    }
}
$script:SensitiveValuePhrases = @($candPhrases | Sort-Object -Property Length -Descending)
#endregion

#region Area 1: Configuration
if ($selectedAreas -contains 'Configuration') {
    # Pre-load filters and scope tags first so policy rows resolve names cleanly
    $filterRes = Read-GraphList -AreaName 'Configuration' -Uri 'beta/deviceManagement/assignmentFilters?$select=id,displayName,platform,rule,assignmentFilterManagementType'
    foreach ($f in $filterRes.Items) {
        if ($f.id -and $f.displayName) {
            $script:FilterNameMap["$($f.id)".ToLowerInvariant()] = "$($f.displayName)"
        }
    }

    $scopeTagRes = Read-GraphList -AreaName 'Configuration' -Uri 'beta/deviceManagement/roleScopeTags?$select=id,displayName,isBuiltIn'
    foreach ($st in $scopeTagRes.Items) {
        if ($null -ne $st.id -and $st.displayName) {
            $script:ScopeTagNameMap["$($st.id)".ToLowerInvariant()] = "$($st.displayName)"
        }
    }

    $policyRows = [System.Collections.Generic.List[object]]::new()
    $settingRows = [System.Collections.Generic.List[object]]::new()
    $policyTargetLookup = @{}

    function Add-ConfigPolicyRow {
        param(
            [string]$PolicyType,
            [string]$TemplateType,
            [string]$Name,
            [string]$Platform,
            [string]$Technologies,
            [string]$TemplateFamily,
            [int]$SettingCount,
            $Created,
            $LastModified,
            [object[]]$ScopeTagIds,
            [object[]]$Assignments
        )
        $asg = Format-AssignmentSummary -Assignments $Assignments
        $safeName = if ($Name) { "$Name" } else { '(unnamed)' }
        $keyId = "$PolicyType::$safeName"
        $policyTargetLookup[$keyId] = $asg.IncludeList
        $policyRows.Add([pscustomobject][ordered]@{
            PolicyType      = $PolicyType
            TemplateType    = $TemplateType
            Name            = $safeName
            Platform        = $Platform
            Technologies    = $Technologies
            TemplateFamily  = $TemplateFamily
            SettingCount    = $SettingCount
            Created         = "$Created"
            LastModified    = "$LastModified"
            ScopeTags       = Format-ScopeTagList -TagIds $ScopeTagIds
            AssignmentCount = $asg.AssignmentCount
            IncludeTargets  = $asg.IncludeTargets
            ExcludeTargets  = $asg.ExcludeTargets
            Filters         = $asg.Filters
        })
    }

    # 1. Settings catalog and endpoint security
    $cfgPolicies = Get-SharedConfigPolicyBundle -AreaName 'Configuration'
    foreach ($p in $cfgPolicies) {
        $fam = "$($p.templateReference.templateFamily)"
        $pType = if ($fam.StartsWith('endpointSecurity', [System.StringComparison]::OrdinalIgnoreCase)) { 'EndpointSecurity' } else { 'SettingsCatalog' }
        $tDisplay = "$($p.templateReference.templateDisplayName)"
        $leaves = [System.Collections.Generic.List[object]]::new()
        foreach ($sItem in @($p.settingsItems)) {
            if ($sItem.settingInstance) {
                Expand-CatalogSettingInstance -Instance $sItem.settingInstance -OutputList $leaves
            }
        }
        $sCount = if ($null -ne $p.settingCount -and [int]$p.settingCount -gt 0) { [int]$p.settingCount } else { $leaves.Count }
        Add-ConfigPolicyRow -PolicyType $pType -TemplateType $tDisplay -Name "$($p.name)" -Platform "$($p.platforms)" `
            -Technologies "$($p.technologies)" -TemplateFamily $fam -SettingCount $sCount `
            -Created $p.createdDateTime -LastModified $p.lastModifiedDateTime -ScopeTagIds $p.roleScopeTagIds -Assignments $p.assignments

        foreach ($leaf in $leaves) {
            if (-not $leaf.Key) { continue }
            $settingRows.Add([pscustomobject][ordered]@{
                PolicyType = $pType
                PolicyName = "$($p.name)"
                SettingKey = "$($leaf.Key)"
                Value      = Protect-PropertyValue -Name "$($leaf.Key)" -Value $leaf.Value -MaxLength 200 -RedactGuid
            })
        }
    }

    # 2. Templates (deviceConfigurations)
    $skipProps = @('id', 'displayName', 'description', 'version', 'createdDateTime', 'lastModifiedDateTime', 'roleScopeTagIds', 'supportsScopeTags', 'assignments', 'scheduledActionsForRule', 'omaSettings', 'groupAssignments', 'deviceStatuses', 'userStatuses', 'deviceStatusOverview', 'userStatusOverview', 'deviceSettingStateSummaries')
    $devConfigs = Get-SharedDeviceConfigBundle -AreaName 'Configuration'
    foreach ($dc in $devConfigs) {
        $tType = Get-ShortODataType -Object $dc
        $plat = if ($tType -match '^(windows|win10|win81|editionUpgrade|sharedPC)') { 'windows10' }
        elseif ($tType -match '^(ios|apple)') { 'iOS' }
        elseif ($tType -match '^android') { 'android' }
        elseif ($tType -match '^macOS') { 'macOS' }
        else { 'unknown' }

        $thisSettings = [System.Collections.Generic.List[object]]::new()
        if ($dc.PSObject.Properties['omaSettings'] -and $dc.omaSettings) {
            foreach ($oma in @($dc.omaSettings)) {
                if ($null -eq $oma) { continue }
                $omaKey = "$tType.$($oma.omaUri)"
                $omaVal = if ($oma.isEncrypted -eq $true) { '<redacted>' } else { Protect-PropertyValue -Name "$($oma.omaUri) $($oma.displayName)" -Value $oma.value -MaxLength 200 -RedactGuid }
                $thisSettings.Add([pscustomobject][ordered]@{
                    PolicyType = 'Template'
                    PolicyName = "$($dc.displayName)"
                    SettingKey = $omaKey
                    Value      = $omaVal
                })
            }
        }
        foreach ($prop in $dc.PSObject.Properties) {
            $pName = $prop.Name
            if ($pName -match '@odata' -or $skipProps -contains $pName) { continue }
            $pVal = $prop.Value
            if ($null -eq $pVal -or "$pVal" -eq '') { continue }
            if ($pVal -is [System.Collections.ICollection] -and $pVal.Count -eq 0) { continue }
            $formatted = Protect-PropertyValue -Name $pName -Value $pVal -MaxLength 200 -RedactGuid
            if ($formatted -eq '') { continue }
            $thisSettings.Add([pscustomobject][ordered]@{
                PolicyType = 'Template'
                PolicyName = "$($dc.displayName)"
                SettingKey = "$tType.$pName"
                Value      = $formatted
            })
        }

        Add-ConfigPolicyRow -PolicyType 'Template' -TemplateType $tType -Name "$($dc.displayName)" -Platform $plat `
            -Technologies 'mdm' -TemplateFamily '' -SettingCount $thisSettings.Count `
            -Created $dc.createdDateTime -LastModified $dc.lastModifiedDateTime -ScopeTagIds $dc.roleScopeTagIds -Assignments $dc.assignments

        foreach ($sRow in $thisSettings) { $settingRows.Add($sRow) }
    }

    # 3. Administrative templates (groupPolicyConfigurations)
    $gpConfigs = Read-GraphListWithAssignment -AreaName 'Configuration' -BasePath 'beta/deviceManagement/groupPolicyConfigurations'
    foreach ($gp in $gpConfigs) {
        $defValsRes = Read-GraphList -AreaName 'Configuration' -Uri "beta/deviceManagement/groupPolicyConfigurations/$($gp.id)/definitionValues?`$expand=definition(`$select=displayName,categoryPath,classType)"
        $gpCount = 0
        foreach ($dv in $defValsRes.Items) {
            $gpCount++
            $catPath = "$($dv.definition.categoryPath)"
            $dName = "$($dv.definition.displayName)"
            $sKey = if ($catPath) { "$catPath\$dName" } else { $dName }
            $sVal = if ($dv.enabled -eq $true) { 'Enabled' } else { 'Disabled' }
            $settingRows.Add([pscustomobject][ordered]@{
                PolicyType = 'AdministrativeTemplate'
                PolicyName = "$($gp.displayName)"
                SettingKey = $sKey
                Value      = Protect-PropertyValue -Name $sKey -Value $sVal -MaxLength 200
            })
        }
        Add-ConfigPolicyRow -PolicyType 'AdministrativeTemplate' -TemplateType 'groupPolicyConfiguration' -Name "$($gp.displayName)" `
            -Platform 'windows10' -Technologies 'mdm' -TemplateFamily '' -SettingCount $gpCount `
            -Created $gp.createdDateTime -LastModified $gp.lastModifiedDateTime -ScopeTagIds $gp.roleScopeTagIds -Assignments $gp.assignments
    }

    # 4. Endpoint security older templates (intents)
    $intentRes = Read-GraphList -AreaName 'Configuration' -Uri 'beta/deviceManagement/intents'
    foreach ($intent in $intentRes.Items) {
        $iSetRes = Read-GraphList -AreaName 'Configuration' -Uri "beta/deviceManagement/intents/$($intent.id)/settings"
        $iAsgRes = Read-GraphList -AreaName 'Configuration' -Uri "beta/deviceManagement/intents/$($intent.id)/assignments"
        foreach ($is in $iSetRes.Items) {
            $sKey = if ($is.definitionId) { "$($is.definitionId)" } else { "$($is.id)" }
            $rawV = if ($null -ne $is.value) { $is.value } elseif ($is.valueJson) { $is.valueJson } else { '' }
            $settingRows.Add([pscustomobject][ordered]@{
                PolicyType = 'EndpointSecurityIntent'
                PolicyName = "$($intent.displayName)"
                SettingKey = $sKey
                Value      = Protect-PropertyValue -Name $sKey -Value $rawV -MaxLength 200 -RedactGuid
            })
        }
        Add-ConfigPolicyRow -PolicyType 'EndpointSecurityIntent' -TemplateType 'deviceManagementIntent' -Name "$($intent.displayName)" `
            -Platform 'windows10' -Technologies 'mdm' -TemplateFamily "$($intent.templateId)" -SettingCount $iSetRes.Items.Count `
            -Created $intent.createdDateTime -LastModified $intent.lastModifiedDateTime -ScopeTagIds $intent.roleScopeTagIds -Assignments $iAsgRes.Items
    }

    # 5. Compliance policies
    $compPolicies = Read-GraphListWithAssignment -AreaName 'Configuration' -BasePath 'beta/deviceManagement/deviceCompliancePolicies' -ExtraExpand 'scheduledActionsForRule($expand=scheduledActionConfigurations)'
    foreach ($cp in $compPolicies) {
        $cType = Get-ShortODataType -Object $cp
        $cPlat = if ($cType -match '^windows') { 'windows10' }
        elseif ($cType -match '^ios') { 'iOS' }
        elseif ($cType -match '^android') { 'android' }
        elseif ($cType -match '^macOS') { 'macOS' }
        else { 'unknown' }

        $cpSettings = [System.Collections.Generic.List[object]]::new()
        foreach ($prop in $cp.PSObject.Properties) {
            $pName = $prop.Name
            if ($pName -match '@odata' -or $skipProps -contains $pName) { continue }
            $pVal = $prop.Value
            if ($null -eq $pVal -or "$pVal" -eq '') { continue }
            if ($pVal -is [System.Collections.ICollection] -and $pVal.Count -eq 0) { continue }
            $formatted = Protect-PropertyValue -Name $pName -Value $pVal -MaxLength 200 -RedactGuid
            if ($formatted -eq '') { continue }
            $cpSettings.Add([pscustomobject][ordered]@{
                PolicyType = 'Compliance'
                PolicyName = "$($cp.displayName)"
                SettingKey = "$cType.$pName"
                Value      = $formatted
            })
        }
        Add-ConfigPolicyRow -PolicyType 'Compliance' -TemplateType $cType -Name "$($cp.displayName)" -Platform $cPlat `
            -Technologies 'mdm' -TemplateFamily '' -SettingCount $cpSettings.Count `
            -Created $cp.createdDateTime -LastModified $cp.lastModifiedDateTime -ScopeTagIds $cp.roleScopeTagIds -Assignments $cp.assignments
        foreach ($cs in $cpSettings) { $settingRows.Add($cs) }
    }

    # 6. Windows update profiles (Feature, Quality, Driver)
    $wuSources = @(
        @{ Type = 'FeatureUpdate'; Path = 'beta/deviceManagement/windowsFeatureUpdateProfiles'; TType = 'windowsFeatureUpdateProfile' }
        @{ Type = 'QualityUpdate'; Path = 'beta/deviceManagement/windowsQualityUpdateProfiles'; TType = 'windowsQualityUpdateProfile' }
        @{ Type = 'DriverUpdate';  Path = 'beta/deviceManagement/windowsDriverUpdateProfiles';  TType = 'windowsDriverUpdateProfile' }
    )
    foreach ($wu in $wuSources) {
        $wuRes = Read-GraphList -AreaName 'Configuration' -Uri $wu.Path
        foreach ($item in $wuRes.Items) {
            $wuAsg = Read-GraphList -AreaName 'Configuration' -Uri "$($wu.Path)/$($item.id)/assignments"
            Add-ConfigPolicyRow -PolicyType $wu.Type -TemplateType $wu.TType -Name "$($item.displayName)" -Platform 'windows10' `
                -Technologies 'mdm' -TemplateFamily '' -SettingCount 1 `
                -Created $item.createdDateTime -LastModified $item.lastModifiedDateTime -ScopeTagIds $item.roleScopeTagIds -Assignments $wuAsg.Items
        }
    }

    # 7. Platform scripts and remediations (metadata only; never read script content)
    $psRes = Read-GraphList -AreaName 'Configuration' -Uri 'beta/deviceManagement/deviceManagementScripts?$select=id,displayName,runAsAccount,enforceSignatureCheck,runAs32Bit,roleScopeTagIds,createdDateTime,lastModifiedDateTime'
    foreach ($scr in $psRes.Items) {
        $scrAsg = Read-GraphList -AreaName 'Configuration' -Uri "beta/deviceManagement/deviceManagementScripts/$($scr.id)/assignments"
        Add-ConfigPolicyRow -PolicyType 'PlatformScript' -TemplateType 'deviceManagementScript' -Name "$($scr.displayName)" -Platform 'windows10' `
            -Technologies 'mdm' -TemplateFamily '' -SettingCount 0 `
            -Created $scr.createdDateTime -LastModified $scr.lastModifiedDateTime -ScopeTagIds $scr.roleScopeTagIds -Assignments $scrAsg.Items
    }

    $remRes = Read-GraphList -AreaName 'Configuration' -Uri 'beta/deviceManagement/deviceHealthScripts?$select=id,displayName,publisher,runAsAccount,isGlobalScript,roleScopeTagIds,createdDateTime,lastModifiedDateTime'
    foreach ($rem in $remRes.Items) {
        $remAsg = Read-GraphList -AreaName 'Configuration' -Uri "beta/deviceManagement/deviceHealthScripts/$($rem.id)/assignments"
        Add-ConfigPolicyRow -PolicyType 'Remediation' -TemplateType 'deviceHealthScript' -Name "$($rem.displayName)" -Platform 'windows10' `
            -Technologies 'mdm' -TemplateFamily '' -SettingCount 0 `
            -Created $rem.createdDateTime -LastModified $rem.lastModifiedDateTime -ScopeTagIds $rem.roleScopeTagIds -Assignments $remAsg.Items
    }

    # Compute overlaps and conflicts
    $overlapRows = [System.Collections.Generic.List[object]]::new()
    $bySetting = $settingRows | Group-Object -Property SettingKey
    foreach ($grp in $bySetting) {
        $distinctPols = @($grp.Group | Group-Object -Property { "$($_.PolicyType)::$($_.PolicyName)" })
        if ($distinctPols.Count -lt 2) { continue }
        $polLabels = @($distinctPols | ForEach-Object { ($_.Name -split '::', 2)[1] } | Sort-Object -Unique)
        $distinctVals = @($grp.Group | ForEach-Object { "$($_.Value)" } | Sort-Object -Unique).Count

        # SharedTarget is Yes when two policies share the same include target, or when one targets All devices or All users
        $shared = $false
        $seenTargets = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($dp in $distinctPols) {
            $tList = @($policyTargetLookup[$dp.Name])
            foreach ($t in $tList) {
                if ($t -in @('All devices', 'All users')) { $shared = $true }
                if (-not $seenTargets.Add($t)) { $shared = $true }
            }
        }
        $sharedStr = if ($shared) { 'Yes' } else { 'No' }
        $conflictStr = if ($distinctVals -ge 2 -and $shared) { 'Yes' } else { 'No' }

        $overlapRows.Add([pscustomobject][ordered]@{
            SettingKey     = $grp.Name
            PolicyCount    = $distinctPols.Count
            Policies       = ($polLabels -join '; ')
            DistinctValues = $distinctVals
            SharedTarget   = $sharedStr
            Conflict       = $conflictStr
        })
    }
    $sortedOverlaps = @($overlapRows | Sort-Object -Property @{ Expression = 'PolicyCount'; Descending = $true }, @{ Expression = 'SettingKey'; Ascending = $true })

    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'config-policies.csv') -Rows $policyRows.ToArray() `
        -Columns @('PolicyType', 'TemplateType', 'Name', 'Platform', 'Technologies', 'TemplateFamily', 'SettingCount', 'Created', 'LastModified', 'ScopeTags', 'AssignmentCount', 'IncludeTargets', 'ExcludeTargets', 'Filters')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'config-settings.csv') -Rows $settingRows.ToArray() `
        -Columns @('PolicyType', 'PolicyName', 'SettingKey', 'Value')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'config-overlap.csv') -Rows $sortedOverlaps `
        -Columns @('SettingKey', 'PolicyCount', 'Policies', 'DistinctValues', 'SharedTarget', 'Conflict')

    # Build config-summary.md
    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add('# Configuration export summary')
    $md.Add('')
    $md.Add("## Policies by type and platform (total: $($policyRows.Count))")
    $md.Add('')
    $md.Add('| PolicyType | Platform | Count |')
    $md.Add('|---|---|---|')
    foreach ($g in ($policyRows | Group-Object PolicyType, Platform | Sort-Object Count -Descending)) {
        $parts = $g.Name -split ',\s*', 2
        $md.Add("| $($parts[0]) | $(if ($parts.Count -gt 1) { $parts[1] } else { '' }) | $($g.Count) |")
    }

    $unassigned = @($policyRows | Where-Object { $_.AssignmentCount -eq 0 })
    $md.Add('')
    $md.Add("## Policies with no assignment ($($unassigned.Count))")
    $md.Add('')
    foreach ($u in ($unassigned | Select-Object -First 50)) {
        $md.Add("- [$($u.PolicyType)] $(ConvertTo-MarkdownCell $u.Name)")
    }
    if ($unassigned.Count -eq 0) { $md.Add('None.') }

    $over100 = @($policyRows | Where-Object { [int]$_.SettingCount -gt 100 })
    $md.Add('')
    $md.Add("## Policies with more than 100 settings ($($over100.Count))")
    $md.Add('')
    foreach ($big in $over100) {
        $md.Add("- $(ConvertTo-MarkdownCell $big.Name) ($($big.PolicyType): $($big.SettingCount) settings)")
    }
    if ($over100.Count -eq 0) { $md.Add('None.') }

    $prefixes = @($policyRows | ForEach-Object { ("$($_.Name)" -split '[\-_\s]+')[0] } | Where-Object { $_ } | Group-Object | Sort-Object Count -Descending)
    $md.Add('')
    $md.Add('## Policy naming prefixes (first token)')
    $md.Add('')
    $md.Add('| Prefix | Count |')
    $md.Add('|---|---|')
    foreach ($px in ($prefixes | Select-Object -First 25)) {
        $md.Add("| $(ConvertTo-MarkdownCell $px.Name) | $($px.Count) |")
    }

    $conflicts = @($sortedOverlaps | Where-Object { $_.Conflict -eq 'Yes' })
    $md.Add('')
    $md.Add("## Top 20 setting overlaps (total overlaps: $($sortedOverlaps.Count))")
    $md.Add('')
    $md.Add('| SettingKey | PolicyCount | DistinctValues | SharedTarget | Conflict | Policies |')
    $md.Add('|---|---|---|---|---|---|')
    foreach ($ov in ($sortedOverlaps | Select-Object -First 20)) {
        $md.Add("| $(ConvertTo-MarkdownCell $ov.SettingKey) | $($ov.PolicyCount) | $($ov.DistinctValues) | $($ov.SharedTarget) | $($ov.Conflict) | $(ConvertTo-MarkdownCell $ov.Policies) |")
    }

    $md.Add('')
    $md.Add("## All setting conflicts ($($conflicts.Count))")
    $md.Add('')
    if ($conflicts.Count -gt 0) {
        $md.Add('| SettingKey | PolicyCount | DistinctValues | Policies |')
        $md.Add('|---|---|---|---|')
        foreach ($cf in $conflicts) {
            $md.Add("| $(ConvertTo-MarkdownCell $cf.SettingKey) | $($cf.PolicyCount) | $($cf.DistinctValues) | $(ConvertTo-MarkdownCell $cf.Policies) |")
        }
    } else {
        $md.Add('No conflicts detected.')
    }

    $md.Add('')
    $md.Add('## Template types in use')
    $md.Add('')
    $md.Add('| TemplateType | Count |')
    $md.Add('|---|---|')
    foreach ($tt in ($policyRows | Where-Object { $_.TemplateType } | Group-Object TemplateType | Sort-Object Count -Descending)) {
        $md.Add("| $(ConvertTo-MarkdownCell $tt.Name) | $($tt.Count) |")
    }

    $omaCandidates = @($policyRows | Where-Object { $_.TemplateType -eq 'windows10CustomConfiguration' })
    $md.Add('')
    $md.Add("## Candidate OMA-URI profiles to migrate to Settings Catalog ($($omaCandidates.Count))")
    $md.Add('')
    if ($omaCandidates.Count -gt 0) {
        foreach ($oc in $omaCandidates) {
            $md.Add("- Candidate (workshop to confirm): $(ConvertTo-MarkdownCell $oc.Name) ($($oc.SettingCount) settings)")
        }
    } else {
        $md.Add('None.')
    }

    $md.Add('')
    $md.Add('## Scope tags in use')
    $md.Add('')
    foreach ($stEntry in ($script:ScopeTagNameMap.Values | Sort-Object -Unique)) {
        $md.Add("- $(ConvertTo-MarkdownCell $stEntry)")
    }

    if ($filterRes.Items.Count -gt 0) {
        $md.Add('')
        $md.Add("## Assignment filters ($($filterRes.Items.Count))")
        $md.Add('')
        foreach ($af in $filterRes.Items) {
            $safeRule = Protect-RuleText -Rule "$($af.rule)"
            $md.Add("- $(ConvertTo-MarkdownCell $af.displayName) ($($af.platform)): ``$safeRule``")
        }
    }

    Write-Utf8BomText -Path (Join-Path $OutputFolder 'config-summary.md') -Lines $md.ToArray()
}
#endregion

#region Area 2: AppProtection
if ($selectedAreas -contains 'AppProtection') {
    $appProtRows = [System.Collections.Generic.List[object]]::new()
    $appProtExtraRows = [System.Collections.Generic.List[object]]::new()
    $baseSkip = @('id', 'displayName', 'description', 'version', 'createdDateTime', 'lastModifiedDateTime', 'roleScopeTagIds', 'isAssigned', 'deployedAppCount', 'apps', 'assignments', 'appGroupType', 'targetedAppManagementLevels') + $script:AppProtectionColumns

    function Add-AppPolicyRecord {
        param(
            [string]$Platform,
            [string]$PolicyType,
            $PolicyObject
        )
        $asg = Format-AssignmentSummary -Assignments $PolicyObject.assignments
        $appIds = @($PolicyObject.apps | ForEach-Object {
            if ($_.mobileAppIdentifier) {
                $m = $_.mobileAppIdentifier
                "$($m.bundleId)$($m.packageId)$($m.windowsAppId)"
            } elseif ($_.id) {
                "$($_.id)"
            }
        } | Where-Object { $_ } | Sort-Object -Unique)
        $appCount = if ($null -ne $PolicyObject.deployedAppCount -and [int]$PolicyObject.deployedAppCount -gt 0) { [int]$PolicyObject.deployedAppCount } else { $appIds.Count }

        $ordered = [ordered]@{
            Platform                 = $Platform
            PolicyType               = $PolicyType
            Name                     = "$($PolicyObject.displayName)"
            AppCount                 = $appCount
            Apps                     = ($appIds -join '; ')
            AppGroupType             = "$($PolicyObject.appGroupType)"
            TargetedManagementLevels = "$($PolicyObject.targetedAppManagementLevels)"
            IncludeTargets           = $asg.IncludeTargets
            ExcludeTargets           = $asg.ExcludeTargets
        }
        foreach ($col in $script:AppProtectionColumns) {
            $val = if ($PolicyObject.PSObject.Properties[$col]) {
                Protect-PropertyValue -Name $col -Value $PolicyObject.$col -MaxLength 200
            } else { '' }
            $ordered[$col] = $val
        }
        $appProtRows.Add([pscustomobject]$ordered)

        foreach ($prop in $PolicyObject.PSObject.Properties) {
            $pName = $prop.Name
            if ($pName -match '@odata' -or $baseSkip -contains $pName) { continue }
            $pVal = $prop.Value
            if ($null -eq $pVal) { continue }
            if ($pVal -isnot [ValueType] -and $pVal -isnot [string]) { continue }
            if ("$pVal" -eq '') { continue }
            $appProtExtraRows.Add([pscustomobject][ordered]@{
                PolicyName = "$($PolicyObject.displayName)"
                Property   = $pName
                Value      = Protect-PropertyValue -Name $pName -Value $pVal -MaxLength 200 -RedactGuid
            })
        }
    }

    $mamSources = @(
        @{ Platform = 'iOS';     PolicyType = 'AppProtection';        Path = 'beta/deviceAppManagement/iosManagedAppProtections';          Expand = 'apps' }
        @{ Platform = 'Android'; PolicyType = 'AppProtection';        Path = 'beta/deviceAppManagement/androidManagedAppProtections';      Expand = 'apps' }
        @{ Platform = 'Windows'; PolicyType = 'AppProtection';        Path = 'beta/deviceAppManagement/windowsManagedAppProtections';      Expand = 'apps' }
        @{ Platform = 'All';     PolicyType = 'AppConfigManagedApps'; Path = 'beta/deviceAppManagement/targetedManagedAppConfigurations'; Expand = 'apps' }
    )
    foreach ($ms in $mamSources) {
        $items = Read-GraphListWithAssignment -AreaName 'AppProtection' -BasePath $ms.Path -ExtraExpand $ms.Expand
        foreach ($it in $items) {
            Add-AppPolicyRecord -Platform $ms.Platform -PolicyType $ms.PolicyType -PolicyObject $it
        }
    }

    $mdmAppConfigs = Read-GraphListWithAssignment -AreaName 'AppProtection' -BasePath 'beta/deviceAppManagement/mobileAppConfigurations'
    foreach ($mc in $mdmAppConfigs) {
        $mcType = Get-ShortODataType -Object $mc
        $mcPlat = if ($mcType -match '^ios') { 'iOS' } elseif ($mcType -match '^android') { 'Android' } else { 'All' }
        Add-AppPolicyRecord -Platform $mcPlat -PolicyType 'AppConfigManagedDevices' -PolicyObject $mc
    }

    # App registrations (counts only, capped at 20,000)
    $regListRes = Read-GraphList -AreaName 'AppProtection' -Uri 'beta/deviceAppManagement/managedAppRegistrations?$select=appIdentifier,lastSyncDateTime' -MaxRecords 20000
    $regAgg = @{}
    foreach ($r in $regListRes.Items) {
        $rType = Get-ShortODataType -Object $r
        $rPlat = if ($rType -match '^ios') { 'iOS' } elseif ($rType -match '^android') { 'Android' } elseif ($rType -match '^windows') { 'Windows' } else { 'Other' }
        $appName = ''
        if ($r.appIdentifier) {
            $ai = $r.appIdentifier
            $appName = "$($ai.bundleId)$($ai.packageId)$($ai.windowsAppId)$($ai.appId)".Trim()
        }
        if (-not $appName) { $appName = 'UnknownApp' }
        $bucket = ConvertTo-SyncBucket -DateValue $r.lastSyncDateTime
        $aggKey = "$rPlat|$appName|$bucket"
        $regAgg[$aggKey] = 1 + [int]$regAgg[$aggKey]
    }
    $regRows = [System.Collections.Generic.List[object]]::new()
    foreach ($k in ($regAgg.Keys | Sort-Object)) {
        $parts = $k -split '\|', 3
        $regRows.Add([pscustomobject][ordered]@{
            Platform       = $parts[0]
            App            = $parts[1]
            LastSyncBucket = $parts[2]
            Count          = $regAgg[$k]
            Capped         = $regListRes.Capped
        })
    }

    # Role names, authentication strengths, named locations and Conditional Access
    $roleMap = @{}
    $roleRes = Read-GraphList -AreaName 'AppProtection' -Uri 'v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId'
    foreach ($rd in $roleRes.Items) {
        if ($rd.templateId -and $rd.displayName) { $roleMap["$($rd.templateId)".ToLowerInvariant()] = "$($rd.displayName)" }
        if ($rd.id -and $rd.displayName) { $roleMap["$($rd.id)".ToLowerInvariant()] = "$($rd.displayName)" }
    }

    $authStrengthMap = @{}
    $asRes = Read-GraphList -AreaName 'AppProtection' -Uri 'v1.0/policies/authenticationStrengthPolicies?$select=id,displayName,policyType,allowedCombinations'
    foreach ($asp in $asRes.Items) {
        if ($asp.id -and $asp.displayName) { $authStrengthMap["$($asp.id)".ToLowerInvariant()] = "$($asp.displayName)" }
    }

    $locMap = @{ 'all' = 'All'; 'alltrusted' = 'AllTrusted'; '00000000-0000-0000-0000-000000000000' = 'Multifactor authentication trusted IPs' }
    $namedLocRows = [System.Collections.Generic.List[object]]::new()
    $nlRes = Read-GraphList -AreaName 'AppProtection' -Uri 'v1.0/identity/conditionalAccess/namedLocations'
    foreach ($nl in $nlRes.Items) {
        if ($nl.id -and $nl.displayName) { $locMap["$($nl.id)".ToLowerInvariant()] = "$($nl.displayName)" }
        $nlType = Get-ShortODataType -Object $nl
        $isIp = ($nlType -match 'ipNamedLocation')
        $namedLocRows.Add([pscustomobject][ordered]@{
            Name           = "$($nl.displayName)"
            Type           = if ($isIp) { 'IP' } else { 'Country' }
            IsTrusted      = if ($isIp) { [bool]$nl.isTrusted } else { $false }
            RangeCount     = if ($isIp) { @($nl.ipRanges).Count } else { 0 }
            CountryCount   = if (-not $isIp) { @($nl.countriesAndRegions).Count } else { 0 }
            IncludeUnknown = if (-not $isIp) { [bool]$nl.includeUnknownCountriesAndRegions } else { $false }
        })
    }

    $caRows = [System.Collections.Generic.List[object]]::new()
    $caRes = Read-GraphList -AreaName 'AppProtection' -Uri 'v1.0/identity/conditionalAccess/policies'
    foreach ($ca in $caRes.Items) {
        $uCond = $ca.conditions.users
        $incParts = [System.Collections.Generic.List[string]]::new()
        $excParts = [System.Collections.Generic.List[string]]::new()
        $roleNames = [System.Collections.Generic.List[string]]::new()

        $incUsers = @($uCond.includeUsers | Where-Object { $_ })
        $specialInc = @($incUsers | Where-Object { $_ -in @('All', 'None', 'GuestsOrExternalUsers') })
        $guidIncCount = $incUsers.Count - $specialInc.Count
        foreach ($s in $specialInc) { $incParts.Add("$s") }
        if ($guidIncCount -gt 0) { $incParts.Add("Users: $guidIncCount") }
        foreach ($gid in @($uCond.includeGroups | Where-Object { $_ })) { $incParts.Add((Get-GroupLabel -GroupId "$gid")) }
        foreach ($rid in @($uCond.includeRoles | Where-Object { $_ })) {
            $rName = if ($roleMap.ContainsKey("$rid".ToLowerInvariant())) { $roleMap["$rid".ToLowerInvariant()] } else { "Role-$rid" }
            $incParts.Add($rName)
            $roleNames.Add($rName)
        }

        $excUsers = @($uCond.excludeUsers | Where-Object { $_ })
        $specialExc = @($excUsers | Where-Object { $_ -in @('All', 'None', 'GuestsOrExternalUsers') })
        $guidExcCount = $excUsers.Count - $specialExc.Count
        foreach ($s in $specialExc) { $excParts.Add("$s") }
        if ($guidExcCount -gt 0) { $excParts.Add("Users: $guidExcCount") }
        foreach ($gid in @($uCond.excludeGroups | Where-Object { $_ })) { $excParts.Add((Get-GroupLabel -GroupId "$gid")) }
        foreach ($rid in @($uCond.excludeRoles | Where-Object { $_ })) {
            $rName = if ($roleMap.ContainsKey("$rid".ToLowerInvariant())) { $roleMap["$rid".ToLowerInvariant()] } else { "Role-$rid" }
            $excParts.Add($rName)
        }

        $guestText = ''
        if ($uCond.includeGuestsOrExternalUsers) {
            $ge = $uCond.includeGuestsOrExternalUsers
            $extScope = ''
            if ($ge.externalTenants) {
                $etType = Get-ShortODataType -Object $ge.externalTenants
                $extScope = if ($etType -match 'All') { 'All' } else { "Tenants: $(@($ge.externalTenants.members).Count)" }
            }
            $guestText = "$($ge.guestOrExternalUserTypes)" + $(if ($extScope) { " ($extScope)" } else { '' })
        }

        $appsInc = @($ca.conditions.applications.includeApplications | Where-Object { $_ } | ForEach-Object {
            $k = "$_".ToLowerInvariant()
            if ($script:AppIdMap.ContainsKey($k)) { $script:AppIdMap[$k] } else { "$_" }
        })

        $locsInc = @($ca.conditions.locations.includeLocations | Where-Object { $_ } | ForEach-Object {
            $lk = "$_".ToLowerInvariant()
            if ($locMap.ContainsKey($lk)) { $locMap[$lk] } else { 'NamedLocation' }
        })
        $locsExc = @($ca.conditions.locations.excludeLocations | Where-Object { $_ } | ForEach-Object {
            $lk = "$_".ToLowerInvariant()
            $nm = if ($locMap.ContainsKey($lk)) { $locMap[$lk] } else { 'NamedLocation' }
            "exclude:$nm"
        })

        $devFilterText = ''
        if ($ca.conditions.devices.deviceFilter -and $ca.conditions.devices.deviceFilter.rule) {
            $df = $ca.conditions.devices.deviceFilter
            $devFilterText = "$($df.mode): $(Protect-RuleText -Rule "$($df.rule)")"
        }

        $authStrengthName = ''
        if ($ca.grantControls.authenticationStrength) {
            $asObj = $ca.grantControls.authenticationStrength
            if ($asObj.displayName) { $authStrengthName = "$($asObj.displayName)" }
            elseif ($asObj.id -and $authStrengthMap.ContainsKey("$($asObj.id)".ToLowerInvariant())) { $authStrengthName = $authStrengthMap["$($asObj.id)".ToLowerInvariant()] }
        }

        $sessParts = [System.Collections.Generic.List[string]]::new()
        $sc = $ca.sessionControls
        if ($sc) {
            if ($sc.signInFrequency -and $sc.signInFrequency.isEnabled -eq $true) {
                $sessParts.Add("signInFrequency=$($sc.signInFrequency.value) $($sc.signInFrequency.type)")
            }
            if ($sc.persistentBrowser -and $sc.persistentBrowser.isEnabled -eq $true) {
                $sessParts.Add("persistentBrowser=$($sc.persistentBrowser.mode)")
            }
            if ($sc.applicationEnforcedRestrictions -and $sc.applicationEnforcedRestrictions.isEnabled -eq $true) {
                $sessParts.Add('appEnforcedRestrictions=enabled')
            }
            if ($sc.cloudAppSecurity -and $sc.cloudAppSecurity.isEnabled -eq $true) {
                $sessParts.Add("cloudAppSecurity=$($sc.cloudAppSecurity.cloudAppSecurityType)")
            }
        }

        $caRows.Add([pscustomobject][ordered]@{
            Name                   = "$($ca.displayName)"
            State                  = "$($ca.state)"
            Created                = "$($ca.createdDateTime)"
            Modified               = "$($ca.modifiedDateTime)"
            UsersInclude           = ($incParts -join '; ')
            UsersExclude           = ($excParts -join '; ')
            GuestsOrExternal       = $guestText
            Roles                  = (@($roleNames | Sort-Object -Unique) -join '; ')
            Applications           = ($appsInc -join '; ')
            UserActions            = (@($ca.conditions.applications.includeUserActions) -join '; ')
            ClientAppTypes         = (@($ca.conditions.clientAppTypes) -join '; ')
            Platforms              = (@($ca.conditions.platforms.includePlatforms) -join '; ')
            Locations              = ((@($locsInc) + @($locsExc)) -join '; ')
            DeviceFilter           = $devFilterText
            UserRisk               = (@($ca.conditions.userRiskLevels) -join '; ')
            SignInRisk             = (@($ca.conditions.signInRiskLevels) -join '; ')
            GrantOperator          = "$($ca.grantControls.operator)"
            GrantControls          = (@($ca.grantControls.builtInControls) -join '; ')
            AuthenticationStrength = $authStrengthName
            TermsOfUse             = (@($ca.grantControls.termsOfUse) -join '; ')
            SessionControls        = ($sessParts -join '; ')
        })
    }

    # Guest/member counts and cross-tenant access (never write partner tenant IDs)
    $idRows = [System.Collections.Generic.List[object]]::new()
    $guestCount = Read-GraphCount -AreaName 'AppProtection' `
        -CountUri "v1.0/users/`$count?`$filter=userType eq 'Guest'" `
        -FallbackUri "v1.0/users?`$filter=userType eq 'Guest'&`$count=true&`$top=1&`$select=id"
    $memberCount = Read-GraphCount -AreaName 'AppProtection' `
        -CountUri "v1.0/users/`$count?`$filter=userType eq 'Member'" `
        -FallbackUri "v1.0/users?`$filter=userType eq 'Member'&`$count=true&`$top=1&`$select=id"
    $idRows.Add([pscustomobject][ordered]@{ Item = 'Guest user count'; Value = if ($null -ne $guestCount) { "$guestCount" } else { 'not readable' } })
    $idRows.Add([pscustomobject][ordered]@{ Item = 'Member user count'; Value = if ($null -ne $memberCount) { "$memberCount" } else { 'not readable' } })

    $xtDefRes = Read-GraphList -AreaName 'AppProtection' -Uri 'v1.0/policies/crossTenantAccessPolicy/default'
    if ($xtDefRes.Items.Count -gt 0) {
        $xtd = $xtDefRes.Items[0]
        $b2bCollabIn = if ($xtd.b2bCollaborationInbound.usersAndGroups.accessType) { "$($xtd.b2bCollaborationInbound.usersAndGroups.accessType)" } else { 'default' }
        $b2bDirectIn = if ($xtd.b2bDirectConnectInbound.usersAndGroups.accessType) { "$($xtd.b2bDirectConnectInbound.usersAndGroups.accessType)" } else { 'default' }
        $it = $xtd.inboundTrust
        $idRows.Add([pscustomobject][ordered]@{ Item = 'Default inbound B2B collaboration'; Value = $b2bCollabIn })
        $idRows.Add([pscustomobject][ordered]@{ Item = 'Default inbound B2B direct connect'; Value = $b2bDirectIn })
        $idRows.Add([pscustomobject][ordered]@{ Item = 'Default inbound trust MFA'; Value = "$([bool]$it.isMfaAccepted)" })
        $idRows.Add([pscustomobject][ordered]@{ Item = 'Default inbound trust compliant devices'; Value = "$([bool]$it.isCompliantDeviceAccepted)" })
        $idRows.Add([pscustomobject][ordered]@{ Item = 'Default inbound trust hybrid joined devices'; Value = "$([bool]$it.isHybridAzureADJoinedDeviceAccepted)" })
    }

    $xtPartnersRes = Read-GraphList -AreaName 'AppProtection' -Uri 'v1.0/policies/crossTenantAccessPolicy/partners'
    $idRows.Add([pscustomobject][ordered]@{ Item = 'Partner count'; Value = "$($xtPartnersRes.Items.Count)" })
    $pIdx = 0
    foreach ($pt in $xtPartnersRes.Items) {
        $pIdx++
        $pit = $pt.inboundTrust
        $pSummary = 'MFA={0}; CompliantDevice={1}; HybridJoined={2}; B2BCollabInbound={3}' -f `
            [bool]$pit.isMfaAccepted, [bool]$pit.isCompliantDeviceAccepted, [bool]$pit.isHybridAzureADJoinedDeviceAccepted, `
            $(if ($pt.b2bCollaborationInbound.usersAndGroups.accessType) { $pt.b2bCollaborationInbound.usersAndGroups.accessType } else { 'inherited' })
        $idRows.Add([pscustomobject][ordered]@{ Item = "Partner $pIdx inbound trust"; Value = $pSummary })
    }

    $allAppProtCols = @('Platform', 'PolicyType', 'Name', 'AppCount', 'Apps', 'AppGroupType', 'TargetedManagementLevels', 'IncludeTargets', 'ExcludeTargets') + $script:AppProtectionColumns
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'app-protection.csv') -Rows $appProtRows.ToArray() -Columns $allAppProtCols
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'app-protection-settings.csv') -Rows $appProtExtraRows.ToArray() -Columns @('PolicyName', 'Property', 'Value')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'app-registrations.csv') -Rows $regRows.ToArray() -Columns @('Platform', 'App', 'LastSyncBucket', 'Count', 'Capped')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'conditional-access.csv') -Rows $caRows.ToArray() -Columns @(
        'Name', 'State', 'Created', 'Modified', 'UsersInclude', 'UsersExclude', 'GuestsOrExternal', 'Roles',
        'Applications', 'UserActions', 'ClientAppTypes', 'Platforms', 'Locations', 'DeviceFilter',
        'UserRisk', 'SignInRisk', 'GrantOperator', 'GrantControls', 'AuthenticationStrength', 'TermsOfUse', 'SessionControls'
    )
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'named-locations.csv') -Rows $namedLocRows.ToArray() -Columns @('Name', 'Type', 'IsTrusted', 'RangeCount', 'CountryCount', 'IncludeUnknown')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'identity-summary.csv') -Rows $idRows.ToArray() -Columns @('Item', 'Value')

    # Build app-protection-summary.md
    $apMd = [System.Collections.Generic.List[string]]::new()
    $apMd.Add('# App protection and Conditional Access summary')
    $apMd.Add('')
    $mamOnly = @($appProtRows | Where-Object { $_.PolicyType -eq 'AppProtection' })
    $apMd.Add("## App protection policies ($($mamOnly.Count))")
    $apMd.Add('')
    if ($mamOnly.Count -gt 0) {
        $apMd.Add('| Platform | Name | TargetedManagementLevels | IncludeTargets | PIN | BackupBlocked | SaveAsBlocked | OfflineWipe |')
        $apMd.Add('|---|---|---|---|---|---|---|---|')
        foreach ($mp in $mamOnly) {
            $apMd.Add("| $($mp.Platform) | $(ConvertTo-MarkdownCell $mp.Name) | $($mp.TargetedManagementLevels) | $(ConvertTo-MarkdownCell $mp.IncludeTargets) | $($mp.pinRequired) ($($mp.minimumPinLength)) | $($mp.dataBackupBlocked) | $($mp.saveAsBlocked) | $($mp.periodOfflineBeforeWipeIsEnforced) |")
        }
    } else {
        $apMd.Add('No app protection policies returned.')
    }

    $caMam = @($caRows | Where-Object { $_.GrantControls -match 'compliantApplication|approvedApplication' })
    $apMd.Add('')
    $apMd.Add("## Conditional Access policies requiring app protection or approved client apps ($($caMam.Count))")
    $apMd.Add('')
    foreach ($c in $caMam) { $apMd.Add("- $(ConvertTo-MarkdownCell $c.Name) [$($c.State)] ($($c.GrantControls))") }
    if ($caMam.Count -eq 0) { $apMd.Add('None.') }

    $caGuests = @($caRows | Where-Object { $_.UsersInclude -match 'GuestsOrExternalUsers' -or $_.GuestsOrExternal })
    $apMd.Add('')
    $apMd.Add("## Conditional Access policies targeting guests or external users ($($caGuests.Count))")
    $apMd.Add('')
    foreach ($c in $caGuests) { $apMd.Add("- $(ConvertTo-MarkdownCell $c.Name) [$($c.State)]") }
    if ($caGuests.Count -eq 0) { $apMd.Add('None.') }

    $caRo = @($caRows | Where-Object { $_.State -eq 'enabledForReportingButNotEnforced' })
    $apMd.Add('')
    $apMd.Add("## Conditional Access policies in report-only state ($($caRo.Count))")
    $apMd.Add('')
    foreach ($c in $caRo) { $apMd.Add("- $(ConvertTo-MarkdownCell $c.Name)") }
    if ($caRo.Count -eq 0) { $apMd.Add('None.') }

    $apMd.Add('')
    $apMd.Add('## Candidate gaps (Prompt 04 confirms each candidate)')
    $apMd.Add('')
    $candCount = 0
    foreach ($platName in @('iOS', 'Android')) {
        $platMam = @($mamOnly | Where-Object { $_.Platform -eq $platName -and $_.IncludeTargets })
        if ($platMam.Count -eq 0) {
            $candCount++
            $apMd.Add("- Candidate: No assigned $platName app protection policy exists.")
        } elseif (@($platMam | Where-Object { $_.TargetedManagementLevels -in @('', 'unspecified', 'unmanaged') }).Count -eq 0) {
            $candCount++
            $apMd.Add("- Candidate: No assigned $platName app protection policy targets unmanaged devices.")
        }
    }
    if (@($caMam | Where-Object { $_.State -eq 'enabled' -and $_.GrantControls -match 'compliantApplication' }).Count -eq 0) {
        $candCount++
        $apMd.Add('- Candidate: No enabled Conditional Access policy requires an app protection policy.')
    }
    if ($caGuests.Count -eq 0) {
        $candCount++
        $apMd.Add('- Candidate: No Conditional Access policy explicitly targets guests or external users.')
    }
    if ($candCount -eq 0) { $apMd.Add('No candidate gaps flagged at export stage.') }

    Write-Utf8BomText -Path (Join-Path $OutputFolder 'app-protection-summary.md') -Lines $apMd.ToArray()
}
#endregion

#region Area 3: PointOfSale
if ($selectedAreas -contains 'PointOfSale') {
    # Ensure filters are available if Configuration was skipped
    if ($script:FilterNameMap.Count -eq 0) {
        $fResPos = Read-GraphList -AreaName 'PointOfSale' -Uri 'beta/deviceManagement/assignmentFilters?$select=id,displayName,platform,rule,assignmentFilterManagementType'
        foreach ($f in $fResPos.Items) {
            if ($f.id -and $f.displayName) { $script:FilterNameMap["$($f.id)".ToLowerInvariant()] = "$($f.displayName)" }
        }
    }

    # 1. Autopilot profiles
    $apProfileRows = [System.Collections.Generic.List[object]]::new()
    $apProfiles = Read-GraphListWithAssignment -AreaName 'PointOfSale' -BasePath 'beta/deviceManagement/windowsAutopilotDeploymentProfiles'
    foreach ($ap in $apProfiles) {
        $asg = Format-AssignmentSummary -Assignments $ap.assignments
        $oobe = if ($ap.outOfBoxExperienceSetting) { $ap.outOfBoxExperienceSetting } elseif ($ap.outOfBoxExperienceSettings) { $ap.outOfBoxExperienceSettings } else { $null }
        $preProv = if ($null -ne $ap.preprovisioningAllowed) { [bool]$ap.preprovisioningAllowed } elseif ($null -ne $ap.enableWhiteGlove) { [bool]$ap.enableWhiteGlove } else { $false }
        $lang = if ($ap.language) { "$($ap.language)" } elseif ($ap.locale) { "$($ap.locale)" } else { '' }
        $apProfileRows.Add([pscustomobject][ordered]@{
            Name                  = "$($ap.displayName)"
            JoinType              = Get-ShortODataType -Object $ap
            DeviceUsageType       = if ($oobe) { "$($oobe.deviceUsageType)" } else { '' }
            UserType              = if ($oobe) { "$($oobe.userType)" } else { '' }
            DeviceNameTemplate    = "$($ap.deviceNameTemplate)"
            PreProvisioning       = $preProv
            HidePrivacySettings   = if ($oobe -and $null -ne $oobe.hidePrivacySettings) { [bool]$oobe.hidePrivacySettings } else { $false }
            HideEula              = if ($oobe -and $null -ne $oobe.hideEULA) { [bool]$oobe.hideEULA } elseif ($oobe -and $null -ne $oobe.hideEula) { [bool]$oobe.hideEula } else { $false }
            SkipKeyboardSelection = if ($oobe -and $null -ne $oobe.skipKeyboardSelectionPage) { [bool]$oobe.skipKeyboardSelectionPage } else { $false }
            Language              = $lang
            IncludeTargets        = $asg.IncludeTargets
            ExcludeTargets        = $asg.ExcludeTargets
        })
    }

    # 2. Autopilot devices (counts only; Intune DeviceEnrollmentFE throws HTTP 500 when $select is passed, so aggregate only non-PII fields and discard raw objects in memory)
    $apDevRes = Read-GraphList -AreaName 'PointOfSale' -Uri 'beta/deviceManagement/windowsAutopilotDeviceIdentities'
    $apDevAgg = @{}
    foreach ($ad in $apDevRes.Items) {
        $k = '{0}|{1}|{2}|{3}|{4}' -f "$($ad.groupTag)".Trim(), "$($ad.manufacturer)".Trim(), "$($ad.model)".Trim(), "$($ad.enrollmentState)".Trim(), "$($ad.deploymentProfileAssignmentStatus)".Trim()
        $apDevAgg[$k] = 1 + [int]$apDevAgg[$k]
    }
    $apDevRes = $null
    $apDevRows = [System.Collections.Generic.List[object]]::new()
    foreach ($k in ($apDevAgg.Keys | Sort-Object)) {
        $p = $k -split '\|', 5
        $apDevRows.Add([pscustomobject][ordered]@{
            GroupTag                = $p[0]
            Manufacturer            = $p[1]
            Model                   = $p[2]
            EnrollmentState         = $p[3]
            ProfileAssignmentStatus = $p[4]
            Count                   = $apDevAgg[$k]
        })
    }

    # 3. Enrolment configurations + Autopilot device preparation policies
    $enrolRows = [System.Collections.Generic.List[object]]::new()
    $enrolConfigs = Read-GraphListWithAssignment -AreaName 'PointOfSale' -BasePath 'beta/deviceManagement/deviceEnrollmentConfigurations'
    foreach ($ec in $enrolConfigs) {
        $ecType = Get-ShortODataType -Object $ec
        $asg = Format-AssignmentSummary -Assignments $ec.assignments
        $pairs = [System.Collections.Generic.List[string]]::new()

        switch -Regex ($ecType) {
            'EnrollmentCompletionPageConfiguration' {
                foreach ($pName in @('showInstallationProgress', 'installProgressTimeoutInMinutes', 'allowLogCollectionOnInstallFailure', 'blockDeviceSetupRetryByUser', 'allowDeviceResetOnInstallFailure', 'trackInstallProgressForAutopilotOnly', 'installQualityUpdates')) {
                    if ($ec.PSObject.Properties[$pName]) { $pairs.Add("$pName=$($ec.$pName)") }
                }
                $pairs.Add("selectedMobileAppIdsCount=$(@($ec.selectedMobileAppIds | Where-Object { $_ }).Count)")
            }
            'PlatformRestrictionsConfiguration' {
                foreach ($osKey in @('windowsRestriction', 'iosRestriction', 'androidRestriction', 'androidForWorkRestriction', 'macOSRestriction', 'macRestriction')) {
                    if ($ec.PSObject.Properties[$osKey] -and $ec.$osKey) {
                        $rObj = $ec.$osKey
                        $pairs.Add("${osKey}.platformBlocked=$($rObj.platformBlocked)")
                        $pairs.Add("${osKey}.personalDeviceEnrollmentBlocked=$($rObj.personalDeviceEnrollmentBlocked)")
                        if ($rObj.osMinimumVersion) { $pairs.Add("${osKey}.osMinimumVersion=$($rObj.osMinimumVersion)") }
                        if ($rObj.osMaximumVersion) { $pairs.Add("${osKey}.osMaximumVersion=$($rObj.osMaximumVersion)") }
                    }
                }
            }
            'PlatformRestrictionConfiguration' {
                $pTypeVal = "$($ec.platformType)"
                if ($ec.platformRestriction) {
                    $rObj = $ec.platformRestriction
                    $pairs.Add("${pTypeVal}.platformBlocked=$($rObj.platformBlocked)")
                    $pairs.Add("${pTypeVal}.personalDeviceEnrollmentBlocked=$($rObj.personalDeviceEnrollmentBlocked)")
                    if ($rObj.osMinimumVersion) { $pairs.Add("${pTypeVal}.osMinimumVersion=$($rObj.osMinimumVersion)") }
                    if ($rObj.osMaximumVersion) { $pairs.Add("${pTypeVal}.osMaximumVersion=$($rObj.osMaximumVersion)") }
                }
            }
            'LimitConfiguration' {
                $pairs.Add("limit=$($ec.limit)")
            }
            'WindowsHelloForBusinessConfiguration' {
                $pairs.Add("state=$($ec.state)")
                $pairs.Add("securityDeviceRequired=$($ec.securityDeviceRequired)")
                $pairs.Add("pinMinimumLength=$($ec.pinMinimumLength)")
            }
        }

        $enrolRows.Add([pscustomobject][ordered]@{
            Type           = $ecType
            Name           = "$($ec.displayName)"
            Priority       = "$($ec.priority)"
            IncludeTargets = $asg.IncludeTargets
            Settings       = ($pairs -join '; ')
        })
    }

    $posCfgPolicies = Get-SharedConfigPolicyBundle -AreaName 'PointOfSale'
    foreach ($cp in $posCfgPolicies) {
        $fam = "$($cp.templateReference.templateFamily)"
        $tech = "$($cp.technologies)"
        if ($fam -eq 'enrollmentConfiguration' -or $tech -match '\benrollment\b') {
            $asg = Format-AssignmentSummary -Assignments $cp.assignments
            $enrolRows.Add([pscustomobject][ordered]@{
                Type           = 'AutopilotDevicePreparation'
                Name           = "$($cp.name)"
                Priority       = ''
                IncludeTargets = $asg.IncludeTargets
                Settings       = "templateFamily=$fam; technologies=$tech; settingCount=$($cp.settingCount)"
            })
        }
    }

    # 4. Kiosk and shared device profiles (never write account names; write only URL host)
    $kioskRows = [System.Collections.Generic.List[object]]::new()
    $posDevConfigs = Get-SharedDeviceConfigBundle -AreaName 'PointOfSale'
    foreach ($dc in $posDevConfigs) {
        $dcType = Get-ShortODataType -Object $dc
        $asg = Format-AssignmentSummary -Assignments $dc.assignments
        if ($dcType -eq 'windowsKioskConfiguration') {
            $kp = @($dc.kioskProfiles) | Select-Object -First 1
            $appCfg = if ($kp) { $kp.appConfiguration } else { $null }
            $kMode = Get-ShortODataType -Object $appCfg
            $appTypes = [System.Collections.Generic.List[string]]::new()
            $edgeType = if ($dc.edgeKioskEnablePublicBrowsing -eq $true) { 'PublicBrowsing' } else { '' }
            if ($dc.kioskBrowserDefaultUrl) {
                $appTypes.Add('KioskBrowserUrlHost:' + (ConvertTo-SafeHost -UrlText "$($dc.kioskBrowserDefaultUrl)"))
            }
            if ($appCfg) {
                foreach ($aObj in @($appCfg.apps)) {
                    $at = Get-ShortODataType -Object $aObj
                    if ($at) { $appTypes.Add($at) }
                    if ($aObj.edgeKioskType) { $edgeType = "$($aObj.edgeKioskType)" }
                }
                if ($appCfg.PSObject.Properties['uwpApp'] -and $appCfg.uwpApp) { $appTypes.Add('windowsKioskUWPApp') }
                if ($appCfg.PSObject.Properties['win32App'] -and $appCfg.win32App) {
                    $appTypes.Add('windowsKioskWin32App')
                    if ($appCfg.win32App.edgeKioskType) { $edgeType = "$($appCfg.win32App.edgeKioskType)" }
                }
                if ($appCfg.PSObject.Properties['kioskBrowser'] -and $appCfg.kioskBrowser) { $appTypes.Add('kioskBrowser') }
            }
            $acctTypes = @($kp.userAccountsConfiguration | ForEach-Object { Get-ShortODataType -Object $_ } | Where-Object { $_ } | Sort-Object -Unique)
            $sched = $dc.windowsKioskForceUpdateSchedule
            $maint = if ($sched -and $sched.recurrence) {
                "$($sched.recurrence)" + $(if ($sched.startDateTime) { " ($($sched.startDateTime))" } else { '' })
            } else { 'none' }

            $kioskRows.Add([pscustomobject][ordered]@{
                Source            = 'Template'
                Name              = "$($dc.displayName)"
                KioskMode         = if ($kMode) { $kMode } else { 'windowsKioskConfiguration' }
                AppType           = (@($appTypes | Sort-Object -Unique) -join '; ')
                EdgeKioskType     = $edgeType
                AccountType       = ($acctTypes -join '; ')
                MaintenanceWindow = $maint
                IncludeTargets    = $asg.IncludeTargets
            })
        } elseif ($dcType -in @('sharedPCConfiguration', 'editionUpgradeConfiguration')) {
            $acctType = if ($dcType -eq 'sharedPCConfiguration') { "allowedAccounts=$($dc.allowedAccounts)" } else { '' }
            $maint = if ($dcType -eq 'sharedPCConfiguration' -and $dc.maintenanceStartTime) { "$($dc.maintenanceStartTime)" } else { '' }
            $kioskRows.Add([pscustomobject][ordered]@{
                Source            = 'Template'
                Name              = "$($dc.displayName)"
                KioskMode         = $dcType
                AppType           = ''
                EdgeKioskType     = ''
                AccountType       = $acctType
                MaintenanceWindow = $maint
                IncludeTargets    = $asg.IncludeTargets
            })
        } elseif ($dcType -eq 'windows10CustomConfiguration' -and @($dc.omaSettings | Where-Object { "$($_.omaUri)" -match '(?i)AssignedAccess|SharedPC|Kiosk' }).Count -gt 0) {
            $kioskRows.Add([pscustomobject][ordered]@{
                Source            = 'Template'
                Name              = "$($dc.displayName)"
                KioskMode         = 'windows10CustomConfiguration (OMA-URI)'
                AppType           = 'OMA-URI'
                EdgeKioskType     = ''
                AccountType       = ''
                MaintenanceWindow = ''
                IncludeTargets    = $asg.IncludeTargets
            })
        }
    }

    foreach ($cp in $posCfgPolicies) {
        $leaves = [System.Collections.Generic.List[object]]::new()
        foreach ($sItem in @($cp.settingsItems)) {
            if ($sItem.settingInstance) { Expand-CatalogSettingInstance -Instance $sItem.settingInstance -OutputList $leaves }
        }
        $matchedLeaves = @($leaves | Where-Object { "$($_.Key)" -match '(?i)(assignedaccess|sharedpc|kiosk)' })
        if ($matchedLeaves.Count -gt 0) {
            $asg = Format-AssignmentSummary -Assignments $cp.assignments
            $modes = [System.Collections.Generic.List[string]]::new()
            if (@($matchedLeaves | Where-Object { "$($_.Key)" -match '(?i)assignedaccess' }).Count) { $modes.Add('AssignedAccess') }
            if (@($matchedLeaves | Where-Object { "$($_.Key)" -match '(?i)sharedpc' }).Count) { $modes.Add('SharedPC') }
            if (@($matchedLeaves | Where-Object { "$($_.Key)" -match '(?i)kiosk' }).Count) { $modes.Add('Kiosk') }
            $edgeLeaf = $matchedLeaves | Where-Object { "$($_.Key)" -match '(?i)kiosktype' } | Select-Object -First 1
            $kioskRows.Add([pscustomobject][ordered]@{
                Source            = 'SettingsCatalog'
                Name              = "$($cp.name)"
                KioskMode         = ($modes -join '; ')
                AppType           = "SettingsCatalog ($($matchedLeaves.Count) settings)"
                EdgeKioskType     = if ($edgeLeaf) { Protect-PropertyValue -Name $edgeLeaf.Key -Value $edgeLeaf.Value -MaxLength 80 } else { '' }
                AccountType       = ''
                MaintenanceWindow = ''
                IncludeTargets    = $asg.IncludeTargets
            })
        }
    }

    # 5. Device categories and Managed devices (counts only; drop id and never select personal identifiers)
    $catRes = Read-GraphList -AreaName 'PointOfSale' -Uri 'beta/deviceManagement/deviceCategories?$select=displayName'
    $devUri = 'beta/deviceManagement/managedDevices?$select=operatingSystem,osVersion,manufacturer,model,managedDeviceOwnerType,deviceEnrollmentType,joinType,managementAgent,complianceState,deviceCategoryDisplayName,enrollmentProfileName,autopilotEnrolled,lastSyncDateTime'
    $mdRes = Read-GraphList -AreaName 'PointOfSale' -Uri $devUri -SuppressErrorLog
    if ($mdRes.Failed) {
        $devFallbackUri = 'beta/deviceManagement/managedDevices?$select=operatingSystem,osVersion,manufacturer,model,managedDeviceOwnerType,deviceEnrollmentType,managementAgent,complianceState,deviceCategoryDisplayName,lastSyncDateTime'
        $mdRes = Read-GraphList -AreaName 'PointOfSale' -Uri $devFallbackUri
    }
    $devAgg = @{}
    foreach ($d in $mdRes.Items) {
        $verParts = @("$($d.osVersion)" -split '\.')
        $osBuild = if ($verParts.Count -ge 3) { ($verParts[0..2] -join '.') } else { "$($d.osVersion)" }
        $bucket = ConvertTo-SyncBucket -DateValue $d.lastSyncDateTime
        $rowKey = '{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}|{8}|{9}|{10}|{11}|{12}' -f `
            "$($d.operatingSystem)".Trim(), $osBuild.Trim(), "$($d.manufacturer)".Trim(), "$($d.model)".Trim(), `
            "$($d.managedDeviceOwnerType)".Trim(), "$($d.deviceEnrollmentType)".Trim(), "$($d.joinType)".Trim(), `
            "$($d.managementAgent)".Trim(), "$($d.complianceState)".Trim(), "$($d.deviceCategoryDisplayName)".Trim(), `
            "$($d.enrollmentProfileName)".Trim(), "$([bool]$d.autopilotEnrolled)", $bucket
        $devAgg[$rowKey] = 1 + [int]$devAgg[$rowKey]
    }
    $devRows = [System.Collections.Generic.List[object]]::new()
    foreach ($k in ($devAgg.Keys | Sort-Object)) {
        $p = $k -split '\|', 13
        $devRows.Add([pscustomobject][ordered]@{
            OperatingSystem   = $p[0]
            OsBuild           = $p[1]
            Manufacturer      = $p[2]
            Model             = $p[3]
            Ownership         = $p[4]
            EnrollmentType    = $p[5]
            JoinType          = $p[6]
            ManagementAgent   = $p[7]
            ComplianceState   = $p[8]
            Category          = $p[9]
            EnrollmentProfile = $p[10]
            AutopilotEnrolled = $p[11]
            LastSyncBucket    = $p[12]
            Count             = $devAgg[$k]
        })
    }

    # 6. POS candidates from device-inventory.csv and autopilot-devices.csv
    $posRows = [System.Collections.Generic.List[object]]::new()
    foreach ($dr in $devRows) {
        $matched = [System.Collections.Generic.List[string]]::new()
        foreach ($field in @('Model', 'Manufacturer', 'EnrollmentProfile', 'Category')) {
            if ("$($dr.$field)" -match $script:PosCandidateRegex) { $matched.Add($field) }
        }
        if ($matched.Count -gt 0) {
            $posRows.Add([pscustomobject][ordered]@{
                Source                  = 'device-inventory'
                MatchedOn               = ($matched -join '; ')
                GroupTag                = ''
                OperatingSystem         = $dr.OperatingSystem
                OsBuild                 = $dr.OsBuild
                Manufacturer            = $dr.Manufacturer
                Model                   = $dr.Model
                Ownership               = $dr.Ownership
                EnrollmentType          = $dr.EnrollmentType
                JoinType                = $dr.JoinType
                ComplianceState         = $dr.ComplianceState
                Category                = $dr.Category
                EnrollmentProfile       = $dr.EnrollmentProfile
                AutopilotEnrolled       = $dr.AutopilotEnrolled
                EnrollmentState         = ''
                ProfileAssignmentStatus = ''
                Count                   = $dr.Count
            })
        }
    }
    foreach ($ar in $apDevRows) {
        $matched = [System.Collections.Generic.List[string]]::new()
        foreach ($field in @('Model', 'Manufacturer', 'GroupTag')) {
            if ("$($ar.$field)" -match $script:PosCandidateRegex) { $matched.Add($field) }
        }
        if ($matched.Count -gt 0) {
            $posRows.Add([pscustomobject][ordered]@{
                Source                  = 'autopilot-devices'
                MatchedOn               = ($matched -join '; ')
                GroupTag                = $ar.GroupTag
                OperatingSystem         = 'Windows'
                OsBuild                 = ''
                Manufacturer            = $ar.Manufacturer
                Model                   = $ar.Model
                Ownership               = 'company'
                EnrollmentType          = ''
                JoinType                = ''
                ComplianceState         = ''
                Category                = ''
                EnrollmentProfile       = ''
                AutopilotEnrolled       = ''
                EnrollmentState         = $ar.EnrollmentState
                ProfileAssignmentStatus = $ar.ProfileAssignmentStatus
                Count                   = $ar.Count
            })
        }
    }

    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'autopilot-profiles.csv') -Rows $apProfileRows.ToArray() `
        -Columns @('Name', 'JoinType', 'DeviceUsageType', 'UserType', 'DeviceNameTemplate', 'PreProvisioning', 'HidePrivacySettings', 'HideEula', 'SkipKeyboardSelection', 'Language', 'IncludeTargets', 'ExcludeTargets')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'autopilot-devices.csv') -Rows $apDevRows.ToArray() `
        -Columns @('GroupTag', 'Manufacturer', 'Model', 'EnrollmentState', 'ProfileAssignmentStatus', 'Count')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'enrolment-configurations.csv') -Rows $enrolRows.ToArray() `
        -Columns @('Type', 'Name', 'Priority', 'IncludeTargets', 'Settings')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'kiosk-profiles.csv') -Rows $kioskRows.ToArray() `
        -Columns @('Source', 'Name', 'KioskMode', 'AppType', 'EdgeKioskType', 'AccountType', 'MaintenanceWindow', 'IncludeTargets')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'device-inventory.csv') -Rows $devRows.ToArray() `
        -Columns @('OperatingSystem', 'OsBuild', 'Manufacturer', 'Model', 'Ownership', 'EnrollmentType', 'JoinType', 'ManagementAgent', 'ComplianceState', 'Category', 'EnrollmentProfile', 'AutopilotEnrolled', 'LastSyncBucket', 'Count')
    Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'pos-candidates.csv') -Rows $posRows.ToArray() `
        -Columns @('Source', 'MatchedOn', 'GroupTag', 'OperatingSystem', 'OsBuild', 'Manufacturer', 'Model', 'Ownership', 'EnrollmentType', 'JoinType', 'ComplianceState', 'Category', 'EnrollmentProfile', 'AutopilotEnrolled', 'EnrollmentState', 'ProfileAssignmentStatus', 'Count')

    # Build pos-summary.md
    $posMd = [System.Collections.Generic.List[string]]::new()
    $posMd.Add('# Point-of-sale and enrolment summary')
    $posMd.Add('')
    $posMd.Add("## Autopilot deployment profiles ($($apProfileRows.Count))")
    $posMd.Add('')
    if ($apProfileRows.Count -gt 0) {
        $posMd.Add('| Name | JoinType | DeviceUsageType | UserType | PreProvisioning | IncludeTargets |')
        $posMd.Add('|---|---|---|---|---|---|')
        foreach ($r in $apProfileRows) {
            $posMd.Add("| $(ConvertTo-MarkdownCell $r.Name) | $($r.JoinType) | $($r.DeviceUsageType) | $($r.UserType) | $($r.PreProvisioning) | $(ConvertTo-MarkdownCell $r.IncludeTargets) |")
        }
    } else { $posMd.Add('None.') }

    $totalApDevs = ($apDevRows | Measure-Object -Property Count -Sum).Sum
    $posMd.Add('')
    $posMd.Add("## Autopilot devices ($([int]$totalApDevs))")
    $posMd.Add('')
    if ($apDevRows.Count -gt 0) {
        $posMd.Add('| GroupTag | Manufacturer | Model | EnrollmentState | Count |')
        $posMd.Add('|---|---|---|---|---|')
        foreach ($r in ($apDevRows | Select-Object -First 30)) {
            $posMd.Add("| $(ConvertTo-MarkdownCell $r.GroupTag) | $(ConvertTo-MarkdownCell $r.Manufacturer) | $(ConvertTo-MarkdownCell $r.Model) | $($r.EnrollmentState) | $($r.Count) |")
        }
    } else { $posMd.Add('None.') }

    $posMd.Add('')
    $posMd.Add("## Enrolment configurations and Enrollment Status Page ($($enrolRows.Count))")
    $posMd.Add('')
    foreach ($er in $enrolRows) {
        $posMd.Add("- [$($er.Type)] $(ConvertTo-MarkdownCell $er.Name): $(ConvertTo-MarkdownCell $er.Settings)")
    }
    if ($enrolRows.Count -eq 0) { $posMd.Add('None.') }

    $posMd.Add('')
    $posMd.Add("## Kiosk and shared device profiles ($($kioskRows.Count))")
    $posMd.Add('')
    if ($kioskRows.Count -gt 0) {
        $posMd.Add('| Source | Name | KioskMode | AppType | EdgeKioskType | AccountType | MaintenanceWindow |')
        $posMd.Add('|---|---|---|---|---|---|---|')
        foreach ($kr in $kioskRows) {
            $posMd.Add("| $($kr.Source) | $(ConvertTo-MarkdownCell $kr.Name) | $(ConvertTo-MarkdownCell $kr.KioskMode) | $(ConvertTo-MarkdownCell $kr.AppType) | $($kr.EdgeKioskType) | $($kr.AccountType) | $(ConvertTo-MarkdownCell $kr.MaintenanceWindow) |")
        }
    } else { $posMd.Add('None.') }

    $winDevRows = @($devRows | Where-Object { $_.OperatingSystem -match 'Windows' })
    $totalWinDevs = ($winDevRows | Measure-Object -Property Count -Sum).Sum
    $posMd.Add('')
    $posMd.Add("## Windows devices by OS build and model ($([int]$totalWinDevs))")
    $posMd.Add('')
    if ($winDevRows.Count -gt 0) {
        $posMd.Add('| OsBuild | Manufacturer | Model | Count |')
        $posMd.Add('|---|---|---|---|')
        foreach ($wg in ($winDevRows | Group-Object OsBuild, Manufacturer, Model | Sort-Object { ($_.Group | Measure-Object Count -Sum).Sum } -Descending | Select-Object -First 25)) {
            $sample = $wg.Group[0]
            $cnt = ($wg.Group | Measure-Object -Property Count -Sum).Sum
            $posMd.Add("| $($sample.OsBuild) | $(ConvertTo-MarkdownCell $sample.Manufacturer) | $(ConvertTo-MarkdownCell $sample.Model) | $cnt |")
        }
    } else { $posMd.Add('None.') }

    $posMd.Add('')
    $posMd.Add("## Device categories ($($catRes.Items.Count))")
    $posMd.Add('')
    foreach ($dcItem in $catRes.Items) { $posMd.Add("- $(ConvertTo-MarkdownCell $dcItem.displayName)") }
    if ($catRes.Items.Count -eq 0) { $posMd.Add('None.') }

    $posMd.Add('')
    $posMd.Add("## Point-of-sale / kiosk candidate rows ($($posRows.Count) - confirm during workshop)")
    $posMd.Add('')
    if ($posRows.Count -gt 0) {
        $posMd.Add('| Source | MatchedOn | GroupTag | Manufacturer | Model | Count |')
        $posMd.Add('|---|---|---|---|---|---|')
        foreach ($pr in $posRows) {
            $posMd.Add("| $($pr.Source) | $($pr.MatchedOn) | $(ConvertTo-MarkdownCell $pr.GroupTag) | $(ConvertTo-MarkdownCell $pr.Manufacturer) | $(ConvertTo-MarkdownCell $pr.Model) | $($pr.Count) |")
        }
    } else {
        $posMd.Add('No POS candidates matched automatically.')
    }

    $posMd.Add('')
    $posMd.Add('## Open questions for workshop')
    $posMd.Add('')
    $posMd.Add('- Which hardware models, Windows editions (Pro, Enterprise, IoT Enterprise) and TPM 2.0 versions run on dedicated/kiosk endpoints?')
    $posMd.Add('- Does the POS application run as a browser app in Microsoft Edge, a Universal Windows Platform (UWP) app, or a desktop Win32 application needing Shell Launcher?')
    $posMd.Add('- Which peripherals (receipt printer, cash drawer, barcode scanner, EFTPOS terminal) require drivers or COM/USB redirection in kiosk mode?')
    $posMd.Add('- What are store trading hours across time zones, and when is the daily maintenance and update restart window?')
    $posMd.Add('- Who registers hardware hashes for new or replacement store POS units (OEM/partner or store staging)?')

    Write-Utf8BomText -Path (Join-Path $OutputFolder 'pos-summary.md') -Lines $posMd.ToArray()
}
#endregion

#region Group labels and export errors
$groupLabelRows = [System.Collections.Generic.List[object]]::new()
if ($script:ReferencedGroupIds.Count -gt 0) {
    $grpLookup = @{}
    $allGrpRes = Read-GraphList -AreaName 'GroupLabels' -Uri 'v1.0/groups?$select=id,groupTypes,membershipRule&$top=999'
    foreach ($g in $allGrpRes.Items) {
        if ($g.id) { $grpLookup["$($g.id)".ToLowerInvariant()] = $g }
    }

    $sortedRefIds = @($script:ReferencedGroupIds | Sort-Object { $script:GroupLabelMap[$_] })
    foreach ($gid in $sortedRefIds) {
        $lbl = $script:GroupLabelMap[$gid]
        $gMeta = $grpLookup[$gid]
        if (-not $gMeta) {
            $singleRes = Read-GraphList -AreaName 'GroupLabels' -Uri "v1.0/groups/${gid}?`$select=id,groupTypes,membershipRule"
            if ($singleRes.Items.Count -gt 0) { $gMeta = $singleRes.Items[0] }
        }
        $isDyn = ($null -ne $gMeta -and @($gMeta.groupTypes) -contains 'DynamicMembership')
        $mType = if ($isDyn) { 'Dynamic' } else { 'Assigned' }
        $safeRule = if ($isDyn -and $gMeta.membershipRule) { Protect-RuleText -Rule "$($gMeta.membershipRule)" } else { '' }

        $memRes = Read-GraphList -AreaName 'GroupLabels' -Uri "v1.0/groups/$gid/members?`$select=id&`$top=999"
        $totalMembers = $memRes.Items.Count
        $userMembers = @($memRes.Items | Where-Object { (Get-ShortODataType -Object $_) -eq 'user' }).Count
        $deviceMembers = @($memRes.Items | Where-Object { (Get-ShortODataType -Object $_) -eq 'device' }).Count

        $groupLabelRows.Add([pscustomobject][ordered]@{
            Label          = $lbl
            MembershipType = $mType
            MemberCount    = $totalMembers
            UserCount      = $userMembers
            DeviceCount    = $deviceMembers
            MembershipRule = $safeRule
        })
    }
}

Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'group-labels.csv') -Rows $groupLabelRows.ToArray() `
    -Columns @('Label', 'MembershipType', 'MemberCount', 'UserCount', 'DeviceCount', 'MembershipRule')
Write-Utf8BomCsv -Path (Join-Path $OutputFolder 'export-errors.csv') -Rows $script:ExportErrors.ToArray() `
    -Columns @('Area', 'Request', 'HttpStatus', 'ErrorCode', 'Message')

$script:Sha256.Dispose()
#endregion
