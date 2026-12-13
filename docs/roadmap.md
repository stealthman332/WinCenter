# WinCenter Phased Development Roadmap

This roadmap breaks WinCenter development into incremental, competition-usable releases from `v0.1.0` through the full-featured `v1.0.0` release. Every `v0.x.0` milestone targets a working, single-executable `WinCenter.exe` ready for practice environments and scrimmages.

Reference architecture and schemas:
- Architecture specification: [architecture.md](architecture.md)
- 15-Minute Plan schema: [plan.schema.json](../schemas/plan.schema.json)
- Encrypted vault schema: [plan-vault.schema.json](../schemas/plan-vault.schema.json)
- Toolkit catalog schema: [tools-manifest.schema.json](../schemas/tools-manifest.schema.json)

---

## Phase 1 (`v0.1.0`) — Foundation, Dual Entrypoint, PowerShell Runner, and Toolkit Fetcher

**Goal**: Deliver a minimal drop-in `WinCenter.exe` that immediately replaces manual `Start-BitsTransfer` one-liners and ad-hoc script execution on both Desktop Windows and Server Core.

### Scope
- **Solution & Build Pipeline**:
  - Multi-project layout (`WinCenter.Core`, `WinCenter.Modules`, `WinCenter.Cli`, `WinCenter.Gui`, `WinCenter.App`) targeting `.NET Framework 4.6.2` with explicit `TLS 1.2` startup configuration.
  - Lazy WPF assembly boundary so Server Core executes CLI/TUI paths without loading `PresentationFramework.dll`, plus Console/Desktop window handling.
  - Single-file build pipeline (`ILRepack`, no binary packers/obfuscators) with automated binary size check (target 1-4 MB).
  - Graceful runtime version check for legacy Server 2012 R2 boxes lacking .NET 4.6.2.
- **Core Infrastructure**:
  - `HostProbeEngine` (OS version/build, Desktop vs Server Core, `DomainRole`, elevation tier, `jj.exe` detection).
  - `PrivilegeManager` (elevation status display + UAC relaunch helper).
  - `AuditTrailService` and `SnapshotManager` (local backup directory and Markdown/JSONL action changelog).
- **Initial Feature Modules**:
  - **PowerShell Runner**: Bundles baseline scripts (`Shieldsup.ps1`, `wirewall.ps1`), executes any standard local `.ps1` file without requiring special metadata headers, supports `Current User` vs `Administrator` runs, and streams live output.
  - **Toolkit & Resource Downloader (`Win_Condition` + `jj.exe`)**: Embedded `data/tools-manifest.json`, local inventory detection (`Download` -> `Launch`), one-click full `Win_Condition.zip` fetch/extract, Quick Triage Pack download, individual tool downloads (direct URL + HTTP Range selective ZIP extraction with fallback), and `jj.exe` auto-deployment to `C:\Windows\System32\jj.exe`.
- **CLI Parity**: `info`, `run <script>`, `tools list|fetch <id|triage-pack|all>`.

### Exit Criteria
- Single portable `WinCenter.exe` launches cleanly on Windows 10, Windows Server 2016/2019/2022, and Windows Server Core.
- Can deploy `jj.exe`, pull individual or bundled `Win_Condition` tools, and execute `Shieldsup.ps1` / `wirewall.ps1` with local audit logging.

---

## Phase 2 (`v0.2.0`) — Windows Defender Auditor and Dynamic Registry Hotspots

**Goal**: Replace blind registry restoration scripts with a multi-layer, reversible Defender auditor and a security-focused dynamic Registry browser.

### Scope
- **Core Enhancements**:
  - `SYSTEM` elevation helper (when running as Administrator) for inspecting or repairing locked Defender keys and service SDDLs.
  - Embedded JSON `RuleProvider` for Defender checks and Registry hotspot definitions.
- **Windows Defender & Security Controls (`Modules.Defender`)**:
  - Multi-layer audit covering:
    - Services and drivers (`WinDefend`, `WdNisSvc`, `WdFilter`, `WdBoot`, `SecurityHealthService`, `wscsvc`, `mpssvc`) including `Start` type, running status, `ImagePath`, and Service SDDL/ACL tampering.
    - Policy overrides and direct keys (`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\*`, `HKLM\SOFTWARE\Microsoft\Windows Defender\*`, `EnableLUA`, `LocalAccountTokenFilterPolicy`, `NoAutoUpdate`).
    - Exclusions (`Paths`, `Processes`, `Extensions`, `IpAddresses`).
    - Blocking mechanisms (IFEO keys targeting `MsMpEng.exe`/`MpCmdRun.exe`, `hosts` file overrides, Defender firewall blocks, disabled Defender scheduled tasks).
    - Live `Get-MpComputerStatus` / `Get-MpPreference` parity and Tamper Protection status detection.
  - Pre-change backup export + selective remediation UI (including per-exclusion checkboxes).
- **Dynamic Registry Inspector (`Modules.Registry`)**:
  - Explicit `RegistryView.Registry64` and `RegistryView.Registry32` probing.
  - Dynamic **Security Hotspots** tree (`Persistence/Autoruns`, `Policies`, `IFEO/Debuggers`, `LSA/Auth`, `Services/Drivers`, `AppInit/COM`) hiding irrelevant missing keys while flagging anomalies.
  - Inline executable path parsing, file-existence check, Authenticode verification, and suspicious command flagging (`\Temp\`, `-enc`, `mshta`, `rundll32`).
  - Registry key owner and DACL inspection (`Administrators` stripped or `Deny` ACE detection) with elevated recovery helper.
  - Lazy-loaded Full Hive Browser, `HKU` enumeration, `.reg` backup export, and baseline JSON snapshot/diff.
- **CLI Parity**: `audit defender [--fix] [--backup]`, `audit registry --hotspots [--diff <snapshot>]`.

### Exit Criteria
- Reliably detects and repairs simulated Red Team Defender sabotage (policies, exclusions, disabled services, tampered SDDLs, IFEO blocks) with working rollback snapshots.

---

## Phase 3 (`v0.3.0`) — AD Privilege Path Auditor and `JJ` Integration

**Goal**: Expose hidden nested administrative access paths without requiring RSAT and integrate `jj.exe` into the WinCenter UI.

### Scope
- **User & Nested Group Privilege Path Auditor (`Modules.Users`)**:
  - Zero-RSAT LDAP enumeration via `System.DirectoryServices` (`DirectorySearcher`) resolving users, groups, computers, and MSAs.
  - In-memory directed membership graph resolving both `member`/`memberOf` and `primaryGroupID` (`512`, `513`, `515`, etc.).
  - Cycle-safe reverse BFS/DFS from Tier-0 and high-privilege groups (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`, `Account Operators`, `Backup Operators`, `DnsAdmins`, `Group Policy Creator Owners`) rendering full inheritance paths (e.g., `svc_splunk -> Splunk_Admins -> IT_Admins -> Domain Admins`).
  - Local privileged group audit (`Administrators`, `Remote Desktop Users`, `Backup Operators`) with nested domain group expansion when DC LDAP is reachable.
  - AD hygiene indicators (`AdminCount=1`, `PasswordNeverExpires`, `DoesNotRequirePreAuth`, `SIDHistory`, unexpected SPNs) plus active RDP/SMB session listing and quick disconnect/disable actions.
- **`JJ` Integration (`Modules.JJ`)**:
  - Form-driven GUI command builder for `jj` Windows subcommands (`enum`, `ports`, `elk`, `wazuh`, `clam-av`, `backup`, `check`, `check-daemon`, `stat`, `serve`, `get`).
  - Streaming console output with ANSI escape stripping.
  - Adapter layer prepared for optional `--json` output if added to `jj-rs` commands.
- **CLI Parity**: `audit users --paths [--local]`, `jj <args...>`.

### Exit Criteria
- Resolves multi-hop nested Domain Admin and Local Admin inheritance chains from both DCs and domain-joined workstations; executes and streams `jj.exe` workflows from the GUI and CLI.

---

## Phase 4 (`v0.4.0`) — 15-Minute Plans, Encrypted Vault Login, and Pregame Web Portal

**Goal**: Connect teammates' pregame plans, credentials, and custom scripts to WinCenter actions using client-side encryption and a single-fetch login flow.

### Scope
- **Pregame Static Web Portal (`portal/`)**:
  - Browser-based setup wizard targeting a separate GitHub Pages deployment.
  - Role-based plan builder conforming to `schemas/plan.schema.json` (subnets, critical hosts, `scoringEngineIps`, credentials, `{{VAR}}` templates, checklists with `linkedActions`, custom scripts, quick commands, `expectedDefenderExclusions`).
  - Client-side WebCrypto encryption producing `.plan.enc` files (`PBKDF2-HMAC-SHA256` + `AES-256-CBC` + `HMAC-SHA256` Encrypt-then-MAC) conforming to `schemas/plan-vault.schema.json`.
- **In-App Plan & Auth Module (`Modules.Plan`)**:
  - Pull-once authentication (`Username`, `Passphrase`, optional portal URL or offline `.plan.enc` file) decrypting strictly in memory with zero background polling.
  - **Customizable User Landing Page**: Provides a default landing view with pinned frequently accessed tools for quick launch alongside baseline host metrics, while allowing logged-in users to customize pinned quick-launch tools/scripts and select specific live host metric widgets via their 15-Minute Plan or portal profile.
  - Pinned **Scoring Engine IPs** safeguard banner visible across relevant tabs.
  - Credential vault cards with copy button and automatic clipboard wipe timer.
  - Interactive checklist with local-only per-host completion state (`%LocalAppData%\WinCenter\state\<hostname>.json`) and direct execution of `linkedActions`.
  - Rule override wiring (`expectedDefenderExclusions` and `extraRegistryHotspots` automatically honored by Defender and Registry audits).
- **PowerShell Runner Upgrade**:
  - Hydrates custom scripts synced from the active plan (inline or SHA-256-verified remote URL).
  - Adds dynamic parameter form generation from standard PowerShell `param(...)` blocks and optional comment tags (`# @Category:`, `# @Risk:`, `# @DefaultElevation:`).
- **Server Core Interactive TUI (`win-center tui`)**:
  - Interactive terminal menu supporting login, checklist navigation, audits, and script execution over SSH/WinRM/Server Core consoles.

### Exit Criteria
- Team members author and encrypt plans in the web portal, log into `WinCenter.exe` once on a target host, and drive checklists, variables, and custom scripts without storing plaintext credentials on disk.

---

## Phase 5 (`v0.5.0`) — Dynamic Service Security Tabs and Firewall Guard

**Goal**: Provide role-aware security audit overlays for common Windows services and pair active service detection with `wirewall.ps1` firewall safeguards.

### Scope
- **Firewall & Service Guard**:
  - Inspects Firewall profiles and active rules, flags non-`CCDC-*` Allow rules, detects disabled `CCDC-*` rules required by locally active services, provides visual rule toggles, and enforces Scoring Engine IP exemptions from the active 15-Minute Plan.
- **Dynamic `IServiceModule` Tabs** (auto-activated via `HostProbeEngine`, with `Show All` toggle):
  - **Common Base**: Service status, start mode, bound ports, binary path, Authenticode verification, service identity flags (`LocalSystem` / Domain Admin), backup + surgical hardening, and native MMC/tool launchers.
  - **IIS (`W3SVC`)**: AppPool identities, ISAPI filters/native HTTP modules, recently modified scripts in `wwwroot`, WebDAV, directory browsing, HTTP logging status.
  - **MSSQL (`MSSQLSERVER` / `MSSQL$*`)**: `xp_cmdshell`, `CLR`, `Ad Hoc Distributed Queries`, `sa` status, Mixed Mode auth, linked servers, startup stored procedures, SQL Agent jobs.
  - **DNS (`DNS`)**: Open zone transfers (`AXFR`), external recursion, insecure dynamic updates, `ServerLevelPluginDll` persistence, debug logging.
  - **Active Directory / DC (`NTDS`)**: `DsrmAdminLogonBehavior`, `krbtgt` password age, `AdminSDHolder` ACL anomalies, SYSVOL/GPO ACL checks.
  - **Cross-Cutting (`SMB`, `RDP`, `WinRM`)**: SMBv1 state, writable `Everyone` shares, RDP NLA, IFEO accessibility hijacks (`sethc.exe`, `utilman.exe`), WinRM listeners.
- **CLI Parity**: `audit services [--service <name>]`, `audit firewall`.

### Exit Criteria
- UI dynamically adapts to Workstation, Member Server, IIS/MSSQL/DNS host, or Domain Controller roles while keeping firewall rules aligned with running scored services.

---

## Phase 6 (`v0.6.0`) — Cross-System Threat Detection and Incident Triage

**Goal**: Deliver unified threat-hunting workflows across processes, network connections, persistence mechanisms, and Windows Event Logs.

### Scope
- **Process + Socket + Signature Correlator**:
  - Maps active TCP/UDP endpoints to PID, parent PID, command line, user context, SHA-256 hash, Authenticode status, and suspicious path indicators (`\Temp\`, `\ProgramData\`, `\Users\Public\`).
- **Unified Persistence Sweep**:
  - Aggregates non-Microsoft Scheduled Tasks, WMI Event Subscriptions (`__EventFilter` / `CommandLineEventConsumer`), Startup folders, and non-verified/newly created Services into one triage view.
  - Adds temporary `C:\Users\*\NTUSER.DAT` hive mounting to `Modules.Registry`.
- **Fast Event Log Triage**:
  - Pre-built XPath queries for Security/System/PowerShell/Defender logs (`4624`/`4625` grouped by source IP and logon type, `4720`/`4728`/`4732`, `7045`/`4697`, `4698`, `1102`/`104`, `4104`, `5001`/`5007`).
  - One-click helper to enable essential Audit Policies and PowerShell Script Block Logging if disabled.
- **CLI Parity**: `triage connections`, `triage persistence`, `triage events [--hours <n>]`.

### Exit Criteria
- Analysts can pivot from a suspicious network socket to its process, signature, persistence hook, and creation event in one interface across Desktop and Server Core.

---

## Phase 7 (`v0.9.0` -> `v1.0.0`) — Hardening, Field Validation, and Full Release

**Goal**: Verify stability, binary footprint, AV behavior, and multi-OS compatibility under realistic competition conditions before locking `v1.0.0`.

### Scope
- **`v0.9.0` (Release Candidate)**:
  - End-to-end scrimmage matrix across Windows 10, Windows 11, Server 2016, Server 2019, and Server 2022/2025 (Desktop and Server Core).
  - Automated integration tests: JavaScript-to-C# `PlanVault` crypto interoperability, JSON schema conformance, HTTP Range selective ZIP extraction, LDAP graph cycle/primary-group tests, and Defender rule validation.
  - Binary size verification and Windows Defender false-positive testing.
  - Polish competition Incident Report Exporter (`Markdown` / `JSONL` action log bundle) and dark/high-contrast WPF UI theme.
- **`v1.0.0` (Full Featured Release)**:
  - Tagged release workflow publishing `WinCenter.exe`, `SHA256SUMS.txt`, and `data/tools-manifest.json`.
  - Deployed static GitHub Pages pregame portal (`portal/`).
  - Contributor guide for adding future `IServiceModule` plugins, JSON rules, and bundled scripts.

---

## Version Summary

| Version | Milestone Focus | Primary Deliverable |
| :--- | :--- | :--- |
| `v0.1.0` | Foundation & Drop-In Utilities | Single `.exe` Desktop/Core bootstrap, PS runner, `Win_Condition` + `jj.exe` fetcher |
| `v0.2.0` | Endpoint Defense & Registry | Multi-layer Defender audit/fix, Dynamic Registry Hotspots, ACL & diff checks |
| `v0.3.0` | Identity & Team CLI Integration | Zero-RSAT AD/Local privilege path graph, `jj.exe` GUI command wrapper |
| `v0.4.0` | Pregame Portal & 15-Min Plans | Encrypted `.plan.enc` portal + login, linked checklists, custom scripts, TUI mode |
| `v0.5.0` | Role-Aware Service Hardening | Dynamic `IIS`/`MSSQL`/`DNS`/`AD`/`SMB`/`RDP` overlays + `wirewall` Firewall Guard |
| `v0.6.0` | Threat Hunting & Triage | Socket/process/signature correlator, WMI/Task persistence sweep, fast XPath event triage |
| `v0.9.0` | Release Candidate & QA | Multi-OS matrix testing, crypto/schema tests, size & AV audit, incident report export |
| `v1.0.0` | Full Featured Release | Production CI release (`WinCenter.exe`), live pregame portal, contributor docs |
