# Microsoft Intune & Conditional Access Optimization Collector

PowerShell assessment collectors for Microsoft Intune and Microsoft Entra ID. The original `Start-IntuneAssessment.ps1` uses Graph GETs only. The expanded `Start-IntuneEvidence.ps1` also creates reporting export jobs and optionally uploads the evidence archive; neither runner changes tenant policy, assignments or devices.

Built to run seamlessly on **locked-down customer Windows Admin Servers / Jump Hosts** (`Windows Server 2016 / 2019 / 2022 / 2025`) as well as Windows 10/11 workstations under **both Windows PowerShell 5.1 (`powershell.exe`) and PowerShell 7+ (`pwsh.exe`)**.

---

## Expanded evidence collection: single command

Run in Windows PowerShell 5.1 or later on the authorised collection host, replacing the runtime tenant GUID. No Git client or manual ZIP download is required:

```powershell
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/dogborne/intune-optimization-collector/main/Start-IntuneEvidence.ps1'))) -TenantId '<tenant-guid>' -ClientId '<public-client-app-guid>' -CustomerName 'Assessment'
```

The remote launcher downloads a file-backed copy of itself and its four dependencies from one resolved Git commit, installs only `Microsoft.Graph.Authentication` if missing, uses visible device-code sign-in, and creates a uniquely named evidence ZIP under `C:\IntuneAssessmentData`. `-ClientId` selects a customer-owned **public client** app registration; device-code flow requires the app to permit public-client flows. Use a protected, non-synchronised output folder; its ACLs are the operator's responsibility. The launcher does not bypass execution policy or tenant authentication controls. Review/trust the repository before executing downloaded code. `-SkipModuleInstall` prevents installation.

The expanded collection includes policy details/settings/assignments, include/exclude targets, filters, scope tags and RBAC scope references; direct/transitive referenced and nested group membership; selected directory inventories; individual device details, hardware, attestation and per-setting states; Endpoint Analytics collections; and report export attempts for all names in `IntuneReportNames.json`. There is no device sampling limit.

Configuration collection is GET-only. The report exporter also POSTs solely to `deviceManagement/reports/exportJobs` to create report files. No policy/device action POST is made. Do not run this inside the original runner's GET-only proxy. Optional archive transfer makes an Azure Blob PUT to the explicitly supplied account/container.

For tenants where legacy configuration `deviceStatuses` requests are throttled, append `-BulkConfigurationStatus`. The runner first exports `DeviceStatusesByConfigurationProfile` with explicitly selected columns and checks the downloaded CSV header. It then skips the legacy per-policy `deviceStatuses` requests, recording each as skipped, and attempts the remaining catalog reports. The bulk export is saved separately under `bulk-configuration-status`. This is an opt-in alternative, **not a verified equivalent**: compare policy/device coverage and status semantics before relying on it. The skipped live requests make the configuration manifest incomplete and the runner returns exit code `2`; no empty status files are invented. The mode still collects other policy evidence.

For private storage transfer, append `-Upload -StorageAccountName '<approved-account>' -ContainerName 'drop'` to the single command. **No SAS belongs in that command or this repository.** Only after collection finishes, the runner prints the archive filename/hash and prompts privately for a fresh HTTPS-only, blob-scoped, create/write-only SAS expiring within two hours. Arrange that credential through the authorised storage owner; this repository neither provisions storage nor changes its network rules. Upload refuses overwrite and supports archives up to 5,000 MiB.

With `-ClientId`, the runner requests these **Microsoft Graph delegated** permissions from that app registration. Configure them under **API permissions > Microsoft Graph > Delegated permissions** and grant tenant admin consent before collection:

```text
DeviceManagementConfiguration.Read.All
DeviceManagementManagedDevices.Read.All
DeviceManagementApps.Read.All
DeviceManagementScripts.Read.All
DeviceManagementServiceConfig.Read.All
DeviceManagementRBAC.Read.All
Policy.Read.All
Group.Read.All
Member.Read.Hidden
User.Read.All
Device.Read.All
Organization.Read.All
```

`Member.Read.Hidden` supports hidden group-membership enumeration; directory role membership and Intune RBAC/scope-tag visibility still constrain what the signed-in user can read. No Microsoft Graph **application permissions**, client secret or certificate are used by this device-code mode. `Reports.Read.All` is not requested: the report-export API accepts the Intune device-management read permissions above. Add no write permissions. If these delegated grants are absent, sign-in or specific API calls will fail; the collector records request failures rather than silently treating them as empty results.

An existing Graph context must match the requested tenant and Client ID and contain every required scope; otherwise the launcher stops and asks for a fresh sign-in. Only connections created by this runner are disconnected.

Each configuration/report directory has a `coverage.json` and a request journal. The configuration manifest is checkpointed every 25 completed requests; `requests.jsonl` records each completed request, so an interrupted run remains visibly `in-progress` rather than looking complete. Exit code `2` preserves partial evidence when requests or membership visibility need review. Graph HTTP status, Graph error code/message, request ID and `Retry-After` are retained for failed configuration requests when available.

Configuration collection temporarily sets the Graph SDK's `MaxRetry` to `0` so only the collector manages retries and HTTP responses are not hidden by SDK retry-exhaustion exceptions. The previous SDK retry setting is restored on completion or failure, before report exports. The collector retries retryable HTTP/transport failures up to three additional times, using exponential backoff; for HTTP 429 it adds jitter. `Retry-After` is treated as a minimum up to 120 seconds, and a longer server delay is recorded as a failure rather than retried early. As a defensive safeguard, an unexpected SDK retry-exhaustion exception is not retried again by the collector.

The report exporter separately disables SDK retries while running and restores the previous setting afterwards. It waits eight seconds before each Graph export submission or poll and does not retry an uncertain POST. If it identifies HTTP 429 or an SDK retry-exhaustion error, it records the failure and marks remaining reports skipped. This pacing reduces request frequency but cannot guarantee avoiding tenant or shared-service limits. If the initial bulk report fails, remaining reports are skipped; if it is throttled, configuration collection is also skipped to avoid further requests, and the partial archive is preserved.

All Graph requests in the expanded collector, including export submissions and polls, use SDK-relative API paths. Absolute Graph continuation URLs are validated before converting them to relative paths, retaining the original escaped query. Preauthenticated Azure Blob downloads remain absolute and never receive the Graph bearer token.

**Recovering from repeated `Invalid URI` errors:** some `Microsoft.Graph.Authentication` versions replace their authentication environment when given an absolute request URL, losing its sign-in endpoint. Changing request retry settings clears the HTTP client; rebuilding it then fails while constructing the authentication URI, even when the next API URL is valid. This was reproduced offline with SDK versions 2.25.0 and 2.41.2. The relative-path correction covers both configuration and report requests; changing only configuration GETs does not fix report submission/polling. See the SDK's [request URI handling](https://github.com/microsoftgraph/msgraph-sdk-powershell/blob/main/src/Authentication/Authentication/Cmdlets/InvokeMgGraphRequest.cs) and [request-context setter](https://github.com/microsoftgraph/msgraph-sdk-powershell/blob/main/src/Authentication/Authentication/Cmdlets/RequestContext/SetMgRequestContext.cs).

After updating, **close the affected PowerShell process and open a fresh one**, then sign in again on the authorised collection host. Updating the scripts in an already affected process does not restore its SDK state. Keep earlier output directories; each new run creates a separate directory. A URI-format exception now stops configuration collection at the first affected request or marks remaining report exports skipped, preserving partial evidence rather than repeating the same local error across the catalog. Report manifests distinguish this as `stoppedForClientError`, not throttling. If the initial bulk report hits this error, configuration and remaining report requests are not started.

For a bounded tenant-side confirmation without copying script files, run the following from PowerShell on the authorised host, replacing the tenant and public-client GUIDs. This starts a separate, profile-free Windows PowerShell process:

```powershell
powershell.exe -NoProfile -Command "
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
& ([scriptblock]::Create((Invoke-RestMethod 'https://raw.githubusercontent.com/dogborne/intune-optimization-collector/main/Test-IntuneSdkRecovery.ps1' -ErrorAction Stop))) -TenantId '<tenant-guid>' -ClientId '<public-client-app-guid>'
"
```

`Test-IntuneSdkRecovery.ps1` requires the existing `Microsoft.Graph.Authentication` module and uses device-code sign-in with `DeviceManagementConfiguration.Read.All` and `Organization.Read.All`. It downloads the corrected exporter from a fixed revision, verifies its SHA-256, exports only `DeviceStatusesByConfigurationProfile`, then performs an organization GET after the exporter's retry-setting reset. A green `PASS` confirms this SDK lifecycle, not report-row completeness. Evidence stays in a new directory under `C:\IntuneAssessmentData` (override with `-OutputRoot`); no full collection or upload starts. Failed exports stop before the follow-up GET. The connection is disconnected on completion or failure.

`tests\Test-GraphSdkLifecycle.ps1` exercises the actual installed authentication SDK through bulk export, configuration collection, further exports and HTTP-client rebuilds using an in-memory HTTP handler. Run it in a fresh `powershell -NoProfile` or `pwsh -NoProfile` process with `-File .\tests\Test-GraphSdkLifecycle.ps1`. It does not sign in, acquire tokens or make network requests; its successful synthetic exports do not establish tenant report availability or completeness.

Three HTTP 429 request failures after bounded retry handling, or three SDK retry-exhaustion failures, open a circuit even when other requests succeed between failures: configuration collection stops with an incomplete manifest, the launcher skips report exports, and the partial evidence is archived with exit code `2`. A requested retry delay over 120 seconds also stops configuration collection rather than continuing earlier than requested. The manifest records `retryCircuitOpen`, `stopReason`, `throttleFailures` and `sdkRetryExhaustionFailures`; request records identify `sdkRetriesExhausted`. A 429 response that recovers within the retry limit does not count as a failed request. An SDK retry-exhaustion message alone is not proof of HTTP 429: an unavailable HTTP status remains null.

If a legacy device configuration `deviceStatuses` request still returns HTTP 429 with the explicit tenant report-limit message after bounded retries, the collector records that failure, waits at least eight seconds and skips the same report for remaining policies. Each skipped request appears in the manifest and journal with `status: skipped`, without a fabricated empty data file. Other configuration evidence continues subject to the normal safeguards; report exports are skipped as a precaution. `deviceStatusReportLimited` identifies this case, and the archive remains incomplete with exit code `2`. The delay honors longer valid `Retry-After` values up to 120 seconds; longer requested delays stop collection. This behavior reduces repeated calls; it does not remove a service limit or provide the missing report data.

`@odata.count` is compared only when the request explicitly asks for `$count=true`. Some reports require documented policy/device/app-specific filters; rerun those with `Export-IntuneEvidenceReports.ps1 -TenantId ... -ReportName ... -Filter ...` into a new output directory after approved sign-in.

**This is not a guaranteed 100% portal export or a conflict verdict.** Reconcile RBAC/scope visibility, independent portal counts, limited-information members, report failures, licensing/retention and portal-only evidence. Successful empty responses do not prove absence. Filters, assignment precedence and effective targeting are not evaluated. Raw output is sensitive and can include policy/script content; recovery passwords, decrypted secrets, binaries, endpoint event logs and crash dumps are not collected. Beta APIs can change and collection is not a transactional snapshot.

## Original assessment runner: security and read-only behaviour

1. **Enforced `HTTP GET`-Only Guard:** `Start-IntuneAssessment.ps1` wraps `Invoke-MgGraphRequest` in an in-memory proxy that **blocks any HTTP verb other than `GET`** before a request can leave the machine. Nothing in the tenant is created, modified, or deleted.
2. **Minimal Dependency Footprint:** Uses **only** `Microsoft.Graph.Authentication` (`Invoke-MgGraphRequest` REST calls)—no multi-gigabyte Graph sub-modules or elevation/local administrator rights required (`-Scope CurrentUser`).
3. **Windows Server & RDP Safe:** Automatically enables TLS 1.2, disables the Windows Web Account Manager (`WAM`) broker on Windows Server (preventing hidden sign-in dialog hangs in RDP sessions), and defaults to **Device Code authentication** on Windows Server so sign-in/MFA can be completed cleanly from your workstation browser.
4. **Automatic Disconnect & Local ZIP Output:** Signs out (`Disconnect-MgGraph`) immediately in a `finally` block and writes a single timestamped `.zip` archive to `C:\IntuneAssessmentData\` for offline analysis. Nothing is uploaded anywhere.

---

## Quickstart on a Customer Admin Server

### Option 1 — Download & Run Directly on an Internet-Connected Admin Server (No Git Needed)

Open **PowerShell** (`powershell.exe` or `pwsh.exe` — Administrator elevation is **not** required) on the Admin Server and run:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work = Join-Path $env:TEMP "intune-collector"
Invoke-WebRequest -Uri "https://github.com/dogborne/intune-optimization-collector/archive/refs/heads/main.zip" -OutFile "$work.zip" -UseBasicParsing
Expand-Archive -Path "$work.zip" -DestinationPath $work -Force
Set-Location (Join-Path $work "intune-optimization-collector-main")

# Run the read-only assessment (uses Device Code so you can complete MFA in your own laptop browser):
.\Start-IntuneAssessment.ps1 -CustomerName "Contoso" -AuthMode DeviceCode
```

> **If the account cannot consent to new permissions on the spot** (for example, an admin pre-consented permissions to Microsoft Graph Command Line Tools, or you are using a read-only operator account), add `-UseConsentedScopes`:
> ```powershell
> .\Start-IntuneAssessment.ps1 -CustomerName "Contoso" -TenantId "contoso.com" -AuthMode DeviceCode -UseConsentedScopes
> ```

### Option 2 — Offline / Restricted Admin Server (Copy ZIP over RDP)

1. On your laptop, download [`main.zip`](https://github.com/dogborne/intune-optimization-collector/archive/refs/heads/main.zip).
2. If the Admin Server blocks `PSGallery`, also save `Microsoft.Graph.Authentication` on your laptop (`Save-Module Microsoft.Graph.Authentication -Path .\Modules`) and copy it alongside the ZIP over RDP into `$HOME\Documents\WindowsPowerShell\Modules\`.
3. Extract the ZIP on the Admin Server and run:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
   .\Start-IntuneAssessment.ps1 -CustomerName "Contoso" -AuthMode DeviceCode -SkipModuleInstall
   ```

---

## Least-Privilege Roles & Read-Only Graph Scopes

- **Recommended Entra Roles on the Assessment Account:**
  - `Global Reader` + `Intune Read-Only Operator` *(optional: `Attribute Definition Reader` for custom security attributes)*.
- **Delegated Read-Only Microsoft Graph Scopes (`GET` only):**
  - `DeviceManagementConfiguration.Read.All`
  - `DeviceManagementScripts.Read.All`
  - `DeviceManagementServiceConfig.Read.All`
  - `DeviceManagementApps.Read.All`
  - `DeviceManagementManagedDevices.Read.All`
  - `DeviceManagementRBAC.Read.All`
  - `Policy.Read.All`
  - `Policy.Read.DeviceConfiguration`
  - `User.Read.All`
  - `Device.Read.All`
  - `Group.Read.All`
  - `Organization.Read.All`
  - `LicenseAssignment.Read.All`
  - `RoleManagement.Read.Directory`
  - `Reports.Read.All`
  - `ServiceHealth.Read.All`
  - `ServiceMessage.Read.All`
  - `BitlockerKey.ReadBasic.All` *(reads escrow existence metadata only; recovery key values are never read)*
  - `CustomSecAttributeDefinition.Read.All`

---

## What Gets Collected into `<Customer>-IntuneAssessment-<timestamp>.zip`

| File / Folder | Purpose |
|---|---|
| `access-check.json` | Verified tenant GUID, primary domain, consented scopes, and endpoint probe status codes. |
| `checks.csv` | Results across all **209** Intune & Entra optimization checks (`125` Library + `84` Microsoft/Community best-practice checks). |
| `export\` (`20` files) | Structured CSV & Markdown inventories covering Settings Catalog, Endpoint Security, Templates, GPOs, Setting Overlaps/Conflicts, App Protection (MAM), Conditional Access, Named Locations, Autopilot, Kiosk/Shared PC, and POS candidates. |
| `deep-dive.json` | Subscribed SKUs & service plans, per-device/per-setting live conflict & error drilldowns, SCCM co-management posture, Kiosk OMA-URI definitions, and resolved Conditional Access exclusions *(skip with `-IncludeDeepDive:$false` if redacted-only output is desired)*. |
| `run-manifest.json` & `collector.log` | Execution metadata, PowerShell/OS version, and total verified `GET` request count. |
