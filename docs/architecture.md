# WinCenter Technical Architecture Blueprint

## 1. Purpose and Design Philosophy

WinCenter is a standalone, single-executable Windows cyber-defense and auditing multitool built for rapid deployment into unfamiliar competition environments (Windows 10/11 workstations and Windows Server 2016 through latest Server, including Server Core).

### Core Engineering Principles
1. **Solve multi-system pain, do not clone native UIs**: Do not rebuild `regedit.exe`, `services.msc`, `dsa.msc`, `inetmgr`, or `wf.msc`. Focus on cross-subsystem workflows that native tools bury or make slow under pressure (e.g., nested AD privilege path resolution, multi-layer Defender tampering audits, security hotspot registry inspection, and firewall-to-service guardrail checks).
2. **Complement existing team tools**: Integrate directly with `jj.exe` (`luccdc/jj-rs`) and the `Win_Condition` toolkit rather than re-implementing SIEM beat installers, ClamAV deployment, or Sysinternals tools.
3. **Single-file, low-footprint deployment**: Target a 1-4 MB standalone portable `.exe` with zero external runtime downloads required on modern Windows.
4. **Pull-once, local-first network posture**: Authenticate once to retrieve and decrypt a user's 15-Minute Plan and custom scripts into memory. Do not poll or beacon externally during competition. Local checklist progress and action logs remain strictly on-host.
5. **Reversible mutations and full auditability**: Separate non-destructive `Audit` operations from `Remediate` actions. Back up registry keys, firewall policies, or service configs before modifying them, and record every action to an on-host incident changelog.
6. **Future upgradability**: Decouple core engine logic, data-driven rule manifests, and UI/CLI presentation behind clean module interfaces.

---

## 2. Target Platform, Footprint, and Dual GUI/CLI Strategy

### Runtime Choice: C# on `.NET Framework 4.6.2`
- **Why `.NET Framework 4.6.2`**: Pre-installed out of the box on Windows Server 2016 and Windows 10 (1607+), and compatible through Windows 11 and Server 2025. Provides native BCL access to Registry views (`Registry64`/`Registry32`), WMI/CIM, `System.DirectoryServices` (LDAP without RSAT), `ServiceController`, `EventLogReader`, ZIP extraction (`System.IO.Compression`), and DPAPI/AES/HMAC cryptography.
- **Why not `.NET 8+` self-contained WPF or WebView2/Electron**: Self-contained .NET 8+ WPF bundles exceed ~65 MB; Electron exceeds ~150 MB; WebView2 runtime is frequently missing on Windows Server builds without external downloads.
- **TLS 1.2 Requirement**: On `.NET Framework 4.6.2`, `Program.Main` must explicitly enable TLS 1.2+ (`ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12`) before any HTTPS request so GitHub releases and portals negotiate cleanly on Server 2016.
- **Server 2012 R2 Fallback Note**: Older Server 2012 R2 boxes ship with .NET 4.5.x unless patched. The entrypoint assembly checks runtime availability and emits a clear diagnostic if 4.6.2 is missing, rather than failing opaquely.

### Single-Binary Server Core + Desktop Architecture
Windows Server Core does not include WPF (`PresentationFramework.dll`). To keep both Desktop GUI and Server Core CLI/TUI inside one `WinCenter.exe`:

1. **Lazy UI Assembly Boundary**: `Program.Main` and `WinCenter.Core` contain zero static references to WPF (`System.Windows.*` / `PresentationFramework`). UI initialization lives in a separate helper class invoked only inside a `[MethodImpl(MethodImplOptions.NoInlining)]` boundary after confirming both:
   - No CLI/TUI flags were passed (`--cli`, `--tui`, or subcommands like `audit`, `run`, `tools`, `jj`).
   - An interactive window station exists and `PresentationFramework` loads successfully.
2. **Console Subsystem Hybrid**: Compile as a Console (`Exe`) target so Server Core, SSH, WinRM, and piped PowerShell invocations receive standard stdout/stderr/exit codes cleanly. When launched interactively with zero arguments on a Desktop machine, inspect `GetConsoleProcessList`; if WinCenter owns its console window (launched from Explorer/Run), call `FreeConsole()` (or hide the console handle) immediately before starting the WPF dispatcher.
3. **Single-File Packaging**: Keep third-party NuGet dependencies at zero (or near-zero) by using BCL APIs (`DataContractJsonSerializer` / `JavaScriptSerializer`, `HttpClient`, `ZipArchive`). If multiple internal assemblies are split during development, merge them into one final `WinCenter.exe` via `ILRepack` in CI without packers or obfuscators (avoiding AV/Defender heuristic false positives).

---

## 3. Repository and Solution Layout

```text
WinCenter/
├── docs/
│   └── architecture.md              # System architecture and module specifications
├── schemas/
│   ├── plan.schema.json             # Decrypted 15-Minute Plan JSON schema
│   ├── plan-vault.schema.json       # Encrypted .plan.enc envelope schema
│   ├── tools-manifest.schema.json   # Win_Condition + resource catalog schema
│   └── examples/
│       └── sample-plan.json         # Reference 15-Minute Plan example
├── data/
│   ├── rules/                       # Embedded JSON rules (Defender, Registry hotspots, Services)
│   ├── scripts/                     # Embedded baseline PowerShell scripts (offline ready)
│   └── tools-manifest.json          # Default Win_Condition and jj.exe catalog
├── src/
│   ├── WinCenter.Core/              # Host probes, crypto/vault, PS runner, AD/Registry/Defender engines
│   ├── WinCenter.Modules/           # Pluggable tool and service modules (IToolModule / IServiceModule)
│   ├── WinCenter.Cli/               # Server Core TUI and non-interactive CLI subcommands
│   ├── WinCenter.Gui/               # WPF views, dark/high-contrast competition theme, ViewModels
│   └── WinCenter.App/               # Hybrid entrypoint routing CLI vs Desktop GUI
└── portal/                          # Static pregame wizard source (deployed to separate GitHub Pages repo)
```

---

## 4. Core Engine Architecture (`WinCenter.Core`)

```text
+-----------------------------------------------------------------------+
|                         WinCenter.App (Main)                          |
|   Parses args -> detects Desktop vs Server Core -> routes UI or CLI   |
+-----------------------------------+-----------------------------------+
                                    |
         +--------------------------+--------------------------+
         v                                                     v
+------------------------+                          +------------------------+
|     WinCenter.Gui      |                          |     WinCenter.Cli      |
|  WPF Views/ViewModels  |                          |  TUI / Subcommand CLI  |
+-----------+------------+                          +-----------+------------+
            |                                                   |
            +--------------------------+------------------------+
                                       v
+-----------------------------------------------------------------------+
|                        WinCenter.Modules                              |
|  [Plan] [PS Runner] [Services] [Registry] [Defender] [Users] [JJ] [Tools]
+-----------------------------------------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------+
|                          WinCenter.Core                               |
|  HostProbeEngine | PrivilegeManager | PlanVault | AuditTrail | Rules  |
+-----------------------------------------------------------------------+
```

### Key Core Services
1. **`HostProbeEngine`**: Runs non-invasive discovery at startup (<500 ms):
   - OS edition, build number, Server Core vs Desktop detection (`InstallationType` / `ServerGuiShell` / `PresentationFramework` probe).
   - Domain membership and `DomainRole` (`Win32_ComputerSystem`: Standalone Workstation, Member Workstation, Member Server, Backup DC, Primary DC).
   - Installed/active services, listening TCP/UDP ports, and `jj.exe` presence.
2. **`PrivilegeManager`**:
   - Reports current execution tier (`Standard User`, `Administrator`, `NT AUTHORITY\SYSTEM`).
   - Provides one-click relaunch elevated (`runas`) and optional `SYSTEM` elevation helper (when already Admin, via ephemeral service or scheduled task) for inspecting/repairing locked Defender or Registry ACLs.
3. **`AuditTrailService` & `SnapshotManager`**:
   - Stores pre-change backups (`%ProgramData%\WinCenter\backups\` or user-selected path) before mutating registry keys, firewall rules, or service SDDLs.
   - Appends every audit run, script execution, and remediation change to a local Markdown/JSONL action log for competition incident reporting.
4. **`RuleProvider`**:
   - Loads embedded JSON rules compiled inside `WinCenter.exe` by default, with optional overrides loaded from the synced 15-Minute Plan or local directory.

---

## 5. Module Specifications

### 5.1 PowerShell Runner (`Modules.Scripts`)
- **Hybrid Sourcing**: Bundles core offline `.ps1` scripts as embedded assembly resources, merges custom scripts pulled via the logged-in 15-Minute Plan, and allows browsing local `.ps1` files on disk.
- **Plain Script Compatibility**: Standard `.ps1` files (e.g., `Shieldsup.ps1`, `wirewall.ps1`) execute without requiring custom headers.
- **Optional Metadata & Parameter Discovery**: Parses standard PowerShell `param(...)` blocks plus optional comment directives (`# @Name:`, `# @Category:`, `# @Risk: Audit|Mutating`, `# @DefaultElevation: User|Admin|SYSTEM`) to generate input forms and safety confirmations automatically.
- **Privilege Execution**:
  - `Current Context`: Runs directly with live stdout/stderr streaming.
  - `Administrator`: If WinCenter is already elevated, runs with live streaming; if WinCenter is unprivileged, spawns elevated with redirected IPC/temp log capture or offers to elevate WinCenter itself.
  - `SYSTEM`: Runs under `NT AUTHORITY\SYSTEM` via `PrivilegeManager` when Admin.

### 5.2 Login, Encrypted 15-Minute Plans, and Pregame Portal (`Modules.Plan`)
- **Confidentiality Model**: Competition credentials, IP topologies, and custom playbooks must never be stored in plaintext on public GitHub repositories.
- **Static GitHub Pages Portal (`portal/`)**:
  - Team members use a static web wizard hosted on a separate GitHub Pages site to build plans conforming to `schemas/plan.schema.json`.
  - Before exporting or saving, the browser encrypts the JSON payload client-side into `schemas/plan-vault.schema.json` using:
    - **KDF**: `PBKDF2-HMAC-SHA256` (configurable iterations, default `210000`, random 16-byte salt) derived from `username + passphrase`.
    - **Cipher**: `AES-256-CBC` with random 16-byte IV, authenticated via **Encrypt-then-MAC (`HMAC-SHA256`)** over `version || salt || iv || ciphertext` using split encryption/MAC subkeys. (Chosen specifically because both browser WebCrypto and `.NET Framework 4.6.2` BCL support `AES-CBC` + `HMAC-SHA256` natively without third-party native crypto libraries.)
- **Pull-Once In-App Login**:
  - User enters `Username` + `Passphrase` (plus optional custom portal URL).
  - WinCenter downloads `<username>.plan.enc` (or loads a local/USB `.plan.enc` offline), verifies the HMAC in constant time, and decrypts into memory only.
  - **No background polling**: External network requests happen only on explicit login or manual `Sync`.
  - **Interactive Plan UI**: Displays pinned **Scoring Engine IPs** (safeguard banner), quick-copy credential cards with automatic clipboard wipe timer (default 20 s), `{{VAR}}`-interpolated quick commands, and ordered checklists linked directly to WinCenter actions/scripts.
  - **Local-Only Progress**: Checklist completion ticks (`stepId -> completedUtc`) save only locally per hostname (`%LocalAppData%\WinCenter\state\<hostname>.json`), never storing plaintext credentials on disk.

### 5.3 Dynamic Service Tabs and Firewall Guard (`Modules.Services`)
- **Capability-Driven Tab Activation**: Instead of separate static "Workstation" vs "Server" modes, `IServiceModule` tabs activate automatically when matching services/roles are detected (with a `Show All Modules` toggle to inspect inactive/hidden services).
- **Four-Pillar Security Overlay per Service**:
  1. **Fingerprint**: Service state, start mode, bound ports/IPs, binary path, Authenticode signature, and running identity (flagging `LocalSystem` or Domain Admin accounts).
  2. **Security Audits**:
     - **IIS (`W3SVC`)**: AppPool identities, unexpected ISAPI filters/native HTTP modules, recent script/webshell changes under `wwwroot`, directory browsing, WebDAV, HTTP logging state.
     - **MSSQL (`MSSQLSERVER` / `MSSQL$*`)**: `xp_cmdshell`, `CLR`, `Ad Hoc Distributed Queries`, `sa` status, Mixed Mode auth, linked servers, startup stored procedures/SQL Agent jobs.
     - **DNS (`DNS`)**: Open zone transfers (`AXFR`), external recursion, insecure dynamic updates, `ServerLevelPluginDll` registry persistence check, debug logging.
     - **Active Directory / DC (`NTDS`)**: `DsrmAdminLogonBehavior`, `krbtgt` password age, `AdminSDHolder` anomalies, SYSVOL/GPO ACL sanity checks.
     - **Host / Cross-Cutting (`SMB`, `RDP`, `WinRM`)**: SMBv1 status, writable `Everyone` shares, RDP NLA (`UserAuthentication`), IFEO accessibility hijacks (`sethc.exe`, `utilman.exe`), WinRM listeners.
  3. **Surgical Hardening**: Reversible one-click remediation with pre-change backup.
  4. **Native Tool Launchers**: Direct shortcuts to `inetmgr`, `dnsmgmt.msc`, `dsa.msc`, `services.msc`, `wf.msc`, and service config/log folders.
- **Firewall & Service Guard (Complementing `wirewall.ps1`)**:
  - Parses active firewall profiles and rules, highlights non-`CCDC-*` Allow rules, detects when a running service (e.g., IIS or SMB) has its corresponding `CCDC-*` rule disabled, allows visual enable/disable toggles, and locks in Scoring Engine IP exemptions from the active 15-Minute Plan.

### 5.4 Dynamic Registry Inspector (`Modules.Registry`)
- **Dual Mode**:
  - **Security Hotspots View**: Categorized virtual tree (`Persistence/Autoruns`, `Policies`, `IFEO/Debuggers`, `LSA/Auth`, `Services/Drivers`, `AppInit/COM`) dynamically probing both `RegistryView.Registry64` and `RegistryView.Registry32` and skipping nonexistent OS paths cleanly.
  - **Full Hive Browser**: Lazy-loaded full tree with address bar jump (`HKLM\...`), multi-hive background search, and `.reg` backup export before edits.
- **Inline Anomaly & ACL Analysis**:
  - Resolves executable paths inside `REG_SZ`/`REG_EXPAND_SZ` values, checks file existence and Authenticode signatures, and flags suspicious patterns (`\Temp\`, `\Users\Public\`, `-enc`, `mshta`, `rundll32`).
  - Inspects key ownership and DACLs to surface hidden keys where `Administrators` have explicit `Deny` ACEs or lost ownership.
- **User Hives & Diffing**: Enumerates `HKU` plus optional temporary mounting of unloaded `C:\Users\*\NTUSER.DAT` hives. Captures baseline JSON snapshots and diffs against current state.

### 5.5 Windows Defender & Security Controls (`Modules.Defender`)
Upgrades blind registry reset scripts into a multi-layer **Audit -> Backup -> Selective Fix** engine:
1. **Services & Kernel Drivers**: Audits `WinDefend`, `WdNisSvc`, `WdFilter`, `WdBoot`, `SecurityHealthService`, `wscsvc`, and `mpssvc` for `Start` type, running state, `ImagePath`, and tampered Service SDDLs.
2. **Registry Policies & Local Keys**: Audits all keys from `Shieldsup.ps1` (`Policies\Microsoft\Windows Defender\*`, `Policies\System\EnableLUA`, `LocalAccountTokenFilterPolicy`, `WindowsUpdate\AU\NoAutoUpdate`) plus direct keys under `HKLM\SOFTWARE\Microsoft\Windows Defender`.
3. **Exclusions Audit**: Explicitly enumerates `Exclusions\Paths`, `Processes`, `Extensions`, and `IpAddresses` with per-item checkboxes during remediation so legitimate scoring exclusions are preserved.
4. **Blocking & Tamper Checks**: Checks runtime `Get-MpComputerStatus` / `Get-MpPreference` parity, IFEO blocks targeting `MsMpEng.exe`/`MpCmdRun.exe`, `hosts` entries blocking Microsoft updates, outbound firewall blocks, disabled Defender scheduled tasks, and **Tamper Protection** state (warning clearly when kernel protection prevents direct registry writes).

### 5.6 User & Nested Group Privilege Path Auditor (`Modules.Users`)
- **Zero-RSAT Domain Graph**: Uses `System.DirectoryServices` (`DirectorySearcher`) from any domain-joined machine or DC to pull AD users, groups, computers, and managed service accounts (`distinguishedName`, `sAMAccountName`, `member`, `primaryGroupID`, `userAccountControl`, `adminCount`, `servicePrincipalName`, `sIDHistory`).
- **Reverse Privilege Path Resolution**:
  - Builds an in-memory directed membership graph (explicitly mapping `primaryGroupID` values such as `512` Domain Admins and `513` Domain Users).
  - Performs reverse BFS/DFS from high-privilege target groups (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`, `Account Operators`, `Backup Operators`, `DnsAdmins`, `Group Policy Creator Owners`) to list every effective privileged principal alongside its shortest and full inheritance chains (e.g., `svc_splunk -> Splunk_Admins -> IT_Admins -> Domain Admins`).
- **Local Machine Privilege Expansion**: Audits local `Administrators`, `Remote Desktop Users`, and `Backup Operators`; when a domain group sits in a local privileged group, expands its nested domain members when DC LDAP is reachable.
- **Hygiene & Risk Flags**: Flags `AdminCount=1`, `PasswordNeverExpires`, `DoesNotRequirePreAuth`, `SIDHistory`, unexpected SPNs, hidden/disabled anomalies, and active RDP/SMB sessions.
- **Server Core Parity**: `WinCenter.exe audit users --paths` prints ASCII inheritance trees directly to the console.

### 5.7 `JJ` Integration Module (`Modules.JJ`)
- **Detection & Auto-Install**: Checks `C:\Windows\System32\jj.exe` and `PATH`; provides one-click download from `https://github.com/luccdc/jj-rs/releases/latest/download/jj.exe`.
- **GUI Command Wrappers**: Forms mapping directly to `jj`'s Windows commands (`enum`, `ports`, `elk`, `wazuh`, `clam-av`, `backup`, `check`, `check-daemon`, `stat`, `serve`, `get`) with flag toggles and live ANSI-stripped streaming console output.
- **Future Structured Bridge**: Ready to consume structured JSON if `--json` output is added to `jj-rs` commands later, enabling right-click triage directly from `jj enum` and `jj ports` results.

### 5.8 `Win_Condition` Toolkit & Resource Downloader (`Modules.Tools`)
- **Manifest-Driven Catalog (`data/tools-manifest.json`)**: Supports both bundle downloads and tight-bandwidth individual downloads:
  1. **Full Toolkit Pull**: One-click download and extraction of `https://github.com/luccdc/tools/releases/latest/download/Win_Condition.zip` into `C:\Win_Condition`.
  2. **Quick Triage Pack**: Preset filter that fetches only lightweight core triage tools (`jj.exe`, `Autoruns64.exe`, `procexp64.exe`, `tcpview64.exe`, `Procmon64.exe`, `ADExplorer64.exe`, `hollows_hunter64.exe`).
  3. **Individual Tool Download**: Downloads single tools via direct `downloadUrl` when provided, or via **HTTP Range selective ZIP extraction** (`archiveUrl` + `archiveEntryPath`) by reading the remote ZIP Central Directory and fetching only that entry's compressed byte range when the host supports `Accept-Ranges: bytes` (falling back cleanly with a prompt if Range requests are unsupported).
- **Local Inventory Detection**: Scans `C:\Win_Condition`, `C:\Tools`, and `PATH` so tools already present switch from `Download` to `Launch` / `Launch as Admin`.

---

## 6. Server Core CLI Surface

When run on Server Core or invoked with CLI arguments:

```text
WinCenter.exe tui                                # Interactive console menu (Server Core default)
WinCenter.exe login --user <name> [--url <url>]  # Fetch & unlock 15-Minute Plan into session
WinCenter.exe audit defender [--fix] [--backup]  # Multi-layer Defender audit and optional fix
WinCenter.exe audit users [--paths] [--local]    # Nested AD / local privilege path auditor
WinCenter.exe audit registry [--hotspots]        # Security hotspot & ACL anomaly scan
WinCenter.exe audit services [--service <name>]  # Dynamic service security audit
WinCenter.exe run <script> [--admin | --system]  # Execute bundled, synced, or local .ps1
WinCenter.exe tools list | fetch <id|all|triage> # Download individual tools, triage pack, or full zip
WinCenter.exe jj <args...>                       # Pass-through / auto-deploy wrapper for jj.exe
```

---

## 7. Operational Security Guardrails

- **In-memory secrets only**: Decrypted credentials from `.plan.enc` never touch disk; copied secrets clear from clipboard after a short configurable timeout.
- **No obfuscation or binary packers**: Standard compiled IL avoids triggering Windows Defender / EDR heuristics on competition boxes.
- **Explicit network actions**: External connections occur only on user-initiated login/sync, `jj.exe` fetch, or `Win_Condition` download.
- **Verification**: Downloaded executables/scripts verify optional SHA-256 checksums declared in the manifest or plan before execution.
