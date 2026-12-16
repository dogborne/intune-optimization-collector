# Microsoft Intune & Conditional Access Optimization Collector

A strictly **read-only (`HTTP GET` only)** PowerShell assessment collector for Microsoft Intune and Microsoft Entra ID (Conditional Access, Autopilot, App Protection / MAM, Endpoint Security, Compliance, Co-Management, and Kiosk/POS).

Built to run seamlessly on **locked-down customer Windows Admin Servers / Jump Hosts** (`Windows Server 2016 / 2019 / 2022 / 2025`) as well as Windows 10/11 workstations under **both Windows PowerShell 5.1 (`powershell.exe`) and PowerShell 7+ (`pwsh.exe`)**.

---

## Security & Read-Only Guarantees (For Change / Security Review)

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
