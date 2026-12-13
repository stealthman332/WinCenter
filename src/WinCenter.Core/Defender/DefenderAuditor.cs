using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;
using WinCenter.Core.Security;

namespace WinCenter.Core.Defender
{
    /// <summary>
    /// Audits Windows Defender services, service SDDLs, policy/local registry keys, exclusions, IFEO blocks, hosts file, tasks, and WMI state.
    /// </summary>
    public sealed class DefenderAuditor
    {
        private static readonly string[] DefenderScheduledTasks =
        {
            @"\Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan",
            @"\Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance",
            @"\Microsoft\Windows\Windows Defender\Windows Defender Cleanup",
            @"\Microsoft\Windows\Windows Defender\Windows Defender Verification"
        };

        public DefenderAuditReport Audit(
            DefenderRulesConfig rules,
            IEnumerable<string> expectedExclusions = null)
        {
            if (rules == null)
            {
                throw new ArgumentNullException(nameof(rules));
            }

            var report = new DefenderAuditReport
            {
                AuditedUtc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                Hostname = Environment.MachineName,
                Runtime = ProbeRuntimeWmi()
            };

            var whitelist = new HashSet<string>(
                expectedExclusions ?? Enumerable.Empty<string>(),
                StringComparer.OrdinalIgnoreCase);

            AuditRuntimeTamperProtection(report);
            AuditServicesAndDrivers(rules, report);
            AuditRegistryRules(rules, report);
            AuditExclusions(rules, whitelist, report);
            AuditIfeoBlocks(rules, report);
            AuditHostsFile(rules, report);
            AuditScheduledTasks(report);

            return report;
        }

        private static void AuditRuntimeTamperProtection(DefenderAuditReport report)
        {
            bool? regTamper = ReadTamperProtectionRegistry();
            bool? wmiTamper = report.Runtime.IsTamperProtected;
            bool isTamperOn = (wmiTamper == true) || (regTamper == true);

            report.Findings.Add(new DefenderFinding
            {
                Id = "runtime-tamper-protection",
                Layer = "TamperProtection",
                Name = "Windows Defender Tamper Protection",
                Target = @"HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection",
                Expected = "Enabled (recommended against Red Team registry edits)",
                Actual = isTamperOn ? "Enabled" : (wmiTamper == false ? "Disabled" : "Unknown"),
                Severity = isTamperOn ? DefenderSeverity.Ok : DefenderSeverity.Warning,
                CanAutoFix = false,
                IsSelectedForFix = false,
                Notes = isTamperOn
                    ? "Kernel protection active; direct Defender keys require Security UI or Set-MpPreference."
                    : "Tamper Protection is off or unavailable; Defender keys can be modified directly."
            });

            if (report.Runtime.WmiAvailable && report.Runtime.RealTimeProtectionEnabled == false)
            {
                report.Findings.Add(new DefenderFinding
                {
                    Id = "runtime-rtp-disabled",
                    Layer = "RuntimeStatus",
                    Name = "Live Real-Time Protection State",
                    Target = "MSFT_MpComputerStatus.RealTimeProtectionEnabled",
                    Expected = "True",
                    Actual = "False",
                    Severity = DefenderSeverity.Critical,
                    CanAutoFix = false,
                    IsSelectedForFix = false,
                    Notes = "Real-time monitoring is currently off in the running Defender engine."
                });
            }
        }

        private static void AuditServicesAndDrivers(DefenderRulesConfig rules, DefenderAuditReport report)
        {
            ServiceController[] winServices = SafeGetServices();
            ServiceController[] drivers = SafeGetDrivers();

            foreach (DefenderServiceRule svc in rules.services)
            {
                string regSubKey = @"SYSTEM\CurrentControlSet\Services\" + svc.serviceName;
                int? actualStart = null;
                bool regAccessDenied = false;

                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (RegistryKey key = baseKey.OpenSubKey(regSubKey, false))
                    {
                        if (key == null)
                        {
                            report.Findings.Add(new DefenderFinding
                            {
                                Id = "svc-" + svc.serviceName,
                                Layer = "Service",
                                Name = svc.displayName + " (" + svc.serviceName + ")",
                                Target = @"HKLM\" + regSubKey,
                                Expected = "Start=" + svc.expectedStart,
                                Actual = "Missing",
                                Severity = svc.critical ? DefenderSeverity.Critical : DefenderSeverity.Warning,
                                CanAutoFix = false,
                                Notes = "Service key not present on this OS build."
                            });
                            continue;
                        }

                        object startObj = key.GetValue("Start");
                        if (startObj != null)
                        {
                            actualStart = Convert.ToInt32(startObj);
                        }
                    }
                }
                catch (SecurityException)
                {
                    regAccessDenied = true;
                }
                catch (UnauthorizedAccessException)
                {
                    regAccessDenied = true;
                }

                ServiceController sc = winServices.FirstOrDefault(s => s.ServiceName.Equals(svc.serviceName, StringComparison.OrdinalIgnoreCase))
                    ?? drivers.FirstOrDefault(s => s.ServiceName.Equals(svc.serviceName, StringComparison.OrdinalIgnoreCase));
                string liveState = sc != null ? sc.Status.ToString() : "Unknown";

                bool aclTampered = false;
                string aclError;
                string sddl = ServiceSecurityProbe.TryReadSddl(svc.serviceName, out aclError);
                if (!string.IsNullOrEmpty(sddl))
                {
                    aclTampered = IsServiceSddlTampered(sddl);
                }

                bool startMismatch = actualStart.HasValue && actualStart.Value != svc.expectedStart && actualStart.Value == 4;
                bool notRunningCritical = svc.requireRunning && sc != null && sc.Status != ServiceControllerStatus.Running;
                bool issue = regAccessDenied || startMismatch || notRunningCritical || aclTampered;

                DefenderSeverity sev = DefenderSeverity.Ok;
                if (issue)
                {
                    sev = svc.critical ? DefenderSeverity.Critical : DefenderSeverity.Warning;
                }

                string actualText = regAccessDenied
                    ? "Registry Access Denied"
                    : string.Format("Start={0}; State={1}{2}",
                        actualStart.HasValue ? actualStart.Value.ToString() : "?",
                        liveState,
                        aclTampered ? "; ACL Tampered" : string.Empty);

                report.Findings.Add(new DefenderFinding
                {
                    Id = "svc-" + svc.serviceName,
                    Layer = "Service",
                    Name = svc.displayName + " (" + svc.serviceName + ")",
                    Target = svc.serviceName,
                    Expected = string.Format("Start={0}{1}; Admin ACL Intact",
                        svc.expectedStart,
                        svc.requireRunning ? "; Running" : string.Empty),
                    Actual = actualText,
                    Severity = sev,
                    CanAutoFix = issue && !regAccessDenied,
                    IsSelectedForFix = issue && !regAccessDenied,
                    FixKind = "Service",
                    ServiceName = svc.serviceName,
                    ExpectedServiceStart = svc.expectedStart,
                    RequireServiceRunning = svc.requireRunning,
                    ServiceAclTampered = aclTampered,
                    RegistryHive = "HKLM",
                    RegistrySubKey = regSubKey,
                    RegistryValueName = "Start",
                    ExpectedDwordValue = svc.expectedStart,
                    Notes = aclTampered
                        ? "Service DACL denies or restricts Administrators/SYSTEM."
                        : (startMismatch ? "Service/driver startup is disabled (Start=4)." : (notRunningCritical ? "Required service is not running." : "Healthy"))
                });
            }
        }

        private static void AuditRegistryRules(DefenderRulesConfig rules, DefenderAuditReport report)
        {
            bool tamperActive = report.Runtime.IsTamperProtected == true || ReadTamperProtectionRegistry() == true;

            foreach (DefenderRegistryRule rule in rules.registryValues)
            {
                bool accessDenied = false;
                bool keyExists = false;
                int? actualVal = null;

                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (RegistryKey key = baseKey.OpenSubKey(rule.subKey, false))
                    {
                        if (key != null)
                        {
                            keyExists = true;
                            object raw = key.GetValue(rule.valueName);
                            if (raw != null)
                            {
                                actualVal = Convert.ToInt32(raw);
                            }
                        }
                    }
                }
                catch (SecurityException)
                {
                    accessDenied = true;
                }
                catch (UnauthorizedAccessException)
                {
                    accessDenied = true;
                }

                DefenderSeverity configuredSeverity = ParseSeverity(rule.severity);
                DefenderSeverity statusSeverity = DefenderSeverity.Ok;
                string actualDisplay;
                string notes = "Matches expected value.";
                bool canFix = false;

                if (accessDenied)
                {
                    statusSeverity = DefenderSeverity.Critical;
                    actualDisplay = "Access Denied";
                    notes = "Registry key ACL blocks read access; inspect ownership or run as SYSTEM.";
                    canFix = true;
                }
                else if (!keyExists || !actualVal.HasValue)
                {
                    actualDisplay = "Not Set";
                    if (rule.createIfMissing)
                    {
                        statusSeverity = DefenderSeverity.Warning;
                        notes = "Policy value not explicitly set.";
                        canFix = true;
                    }
                }
                else
                {
                    actualDisplay = actualVal.Value.ToString();
                    if (actualVal.Value != rule.expectedValue)
                    {
                        statusSeverity = configuredSeverity;
                        notes = "Tampered or non-hardened value.";
                        canFix = true;
                    }
                }

                if (tamperActive && rule.layer == "DefenderRegistry" && statusSeverity != DefenderSeverity.Ok)
                {
                    notes += " (Tamper Protection active; direct write may be kernel-blocked.)";
                }

                report.Findings.Add(new DefenderFinding
                {
                    Id = rule.id,
                    Layer = rule.layer,
                    Name = rule.name,
                    Target = @"HKLM\" + rule.subKey + "\\" + rule.valueName,
                    Expected = rule.expectedValue.ToString(),
                    Actual = actualDisplay,
                    Severity = statusSeverity,
                    CanAutoFix = canFix,
                    IsSelectedForFix = statusSeverity != DefenderSeverity.Ok && canFix,
                    FixKind = "RegistryDword",
                    RegistryHive = rule.hive,
                    RegistrySubKey = rule.subKey,
                    RegistryValueName = rule.valueName,
                    ExpectedDwordValue = rule.expectedValue,
                    Notes = notes
                });
            }
        }

        private static void AuditExclusions(
            DefenderRulesConfig rules,
            HashSet<string> whitelist,
            DefenderAuditReport report)
        {
            foreach (DefenderExclusionKeyRule exRule in rules.exclusionKeys)
            {
                try
                {
                    using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    using (RegistryKey key = baseKey.OpenSubKey(exRule.subKey, false))
                    {
                        if (key == null)
                        {
                            continue;
                        }

                        foreach (string valueName in key.GetValueNames())
                        {
                            if (string.IsNullOrWhiteSpace(valueName))
                            {
                                continue;
                            }

                            bool expected = whitelist.Contains(valueName);
                            bool highRisk = !expected && IsHighRiskExclusion(exRule.category, valueName);

                            report.Findings.Add(new DefenderFinding
                            {
                                Id = "excl-" + exRule.category + "-" + valueName,
                                Layer = "Exclusion",
                                Name = "Defender Exclusion (" + exRule.category + ")",
                                Target = @"HKLM\" + exRule.subKey + " -> " + valueName,
                                Expected = expected ? "Whitelisted in Plan" : "No unauthorized exclusion",
                                Actual = valueName,
                                Severity = expected ? DefenderSeverity.Info : (highRisk ? DefenderSeverity.Critical : DefenderSeverity.Warning),
                                CanAutoFix = true,
                                IsSelectedForFix = !expected,
                                FixKind = "RemoveExclusion",
                                RegistryHive = "HKLM",
                                RegistrySubKey = exRule.subKey,
                                RegistryValueName = valueName,
                                Notes = expected
                                    ? "Matches plan expectedDefenderExclusions whitelist."
                                    : (highRisk ? "Broad or high-risk Defender exclusion; Defender ignores matching threats." : "Unexpected Defender exclusion.")
                            });
                        }
                    }
                }
                catch (SecurityException)
                {
                    report.Findings.Add(BuildExclusionAccessDeniedFinding(exRule));
                }
                catch (UnauthorizedAccessException)
                {
                    report.Findings.Add(BuildExclusionAccessDeniedFinding(exRule));
                }
            }
        }

        private static DefenderFinding BuildExclusionAccessDeniedFinding(DefenderExclusionKeyRule exRule)
        {
            bool elevated = PrivilegeManager.IsElevated();
            return new DefenderFinding
            {
                Id = "excl-denied-" + exRule.category,
                Layer = "Exclusion",
                Name = "Defender Exclusion (" + exRule.category + ")",
                Target = @"HKLM\" + exRule.subKey,
                Expected = elevated ? "Readable as Administrator" : "Requires Administrator Elevation",
                Actual = elevated ? "Access Denied" : "Elevation Required",
                Severity = elevated ? DefenderSeverity.Critical : DefenderSeverity.Info,
                CanAutoFix = false,
                Notes = elevated
                    ? "Exclusion key ACL blocks Administrator read; inspect permissions or run as SYSTEM."
                    : "Windows restricts Defender exclusions to Administrators/SYSTEM. Relaunch as Admin to audit."
            };
        }

        private static void AuditIfeoBlocks(DefenderRulesConfig rules, DefenderAuditReport report)
        {
            const string ifeoBase = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            foreach (string exe in rules.ifeoTargets)
            {
                foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
                {
                    string subKey = ifeoBase + "\\" + exe;
                    try
                    {
                        using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                        using (RegistryKey key = baseKey.OpenSubKey(subKey, false))
                        {
                            if (key == null)
                            {
                                continue;
                            }

                            string debugger = key.GetValue("Debugger") as string;
                            if (!string.IsNullOrWhiteSpace(debugger))
                            {
                                report.Findings.Add(new DefenderFinding
                                {
                                    Id = "ifeo-" + exe + "-" + view,
                                    Layer = "IFEO",
                                    Name = "IFEO Debugger Intercept (" + exe + ")",
                                    Target = @"HKLM\" + subKey + "\\Debugger (" + (view == RegistryView.Registry32 ? "32-bit" : "64-bit") + ")",
                                    Expected = "Not Present",
                                    Actual = debugger,
                                    Severity = DefenderSeverity.Critical,
                                    CanAutoFix = true,
                                    IsSelectedForFix = true,
                                    FixKind = "RemoveRegistryValue",
                                    RegistryHive = "HKLM",
                                    RegistrySubKey = subKey,
                                    RegistryValueName = "Debugger",
                                    Notes = "IFEO Debugger redirects or blocks execution of " + exe + "."
                                });
                            }
                        }
                    }
                    catch
                    {
                        // Ignore inaccessible views.
                    }
                }
            }
        }

        private static void AuditHostsFile(DefenderRulesConfig rules, DefenderAuditReport report)
        {
            string hostsPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                @"drivers\etc\hosts");
            if (!File.Exists(hostsPath))
            {
                return;
            }

            try
            {
                string[] lines = File.ReadAllLines(hostsPath);
                foreach (string rawLine in lines)
                {
                    string line = rawLine.Trim();
                    if (string.IsNullOrEmpty(line) || line.StartsWith("#", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    foreach (string domain in rules.blockedHostDomains)
                    {
                        if (line.IndexOf(domain, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            report.Findings.Add(new DefenderFinding
                            {
                                Id = "hosts-" + domain,
                                Layer = "HostsFile",
                                Name = "Hosts Redirect Blocking Microsoft Domain",
                                Target = hostsPath,
                                Expected = "No Microsoft update/Defender overrides",
                                Actual = line,
                                Severity = DefenderSeverity.Critical,
                                CanAutoFix = true,
                                IsSelectedForFix = true,
                                FixKind = "CleanHostsFile",
                                RegistryValueName = domain,
                                Notes = "Hosts override can prevent Defender signature updates and cloud protection."
                            });
                            break;
                        }
                    }
                }
            }
            catch
            {
                // Ignore read failure on hosts.
            }
        }

        private static void AuditScheduledTasks(DefenderAuditReport report)
        {
            foreach (string taskPath in DefenderScheduledTasks)
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = "schtasks.exe",
                        Arguments = string.Format("/Query /TN \"{0}\" /FO CSV /NH", taskPath),
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true
                    };

                    using (Process proc = Process.Start(psi))
                    {
                        string output = proc.StandardOutput.ReadToEnd().Trim();
                        proc.WaitForExit();
                        if (proc.ExitCode != 0 || string.IsNullOrEmpty(output))
                        {
                            continue;
                        }

                        if (output.IndexOf("Disabled", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            report.Findings.Add(new DefenderFinding
                            {
                                Id = "task-" + Path.GetFileName(taskPath),
                                Layer = "ScheduledTask",
                                Name = "Defender Scheduled Task (" + Path.GetFileName(taskPath) + ")",
                                Target = taskPath,
                                Expected = "Ready / Enabled",
                                Actual = "Disabled",
                                Severity = DefenderSeverity.Warning,
                                CanAutoFix = true,
                                IsSelectedForFix = true,
                                FixKind = "EnableScheduledTask",
                                RegistryValueName = taskPath,
                                Notes = "Defender maintenance/scan task has been disabled."
                            });
                        }
                    }
                }
                catch
                {
                    // Skip if Task Scheduler query fails.
                }
            }
        }

        private static DefenderRuntimeSummary ProbeRuntimeWmi()
        {
            var summary = new DefenderRuntimeSummary();
            try
            {
                using (var searcher = new ManagementObjectSearcher(
                    @"root\Microsoft\Windows\Defender",
                    "SELECT AntivirusEnabled, AntispywareEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AntivirusSignatureAge, TamperProtectionSource FROM MSFT_MpComputerStatus"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        summary.WmiAvailable = true;
                        summary.AntivirusEnabled = ToNullableBool(obj["AntivirusEnabled"]);
                        summary.AntispywareEnabled = ToNullableBool(obj["AntispywareEnabled"]);
                        summary.RealTimeProtectionEnabled = ToNullableBool(obj["RealTimeProtectionEnabled"]);
                        summary.BehaviorMonitorEnabled = ToNullableBool(obj["BehaviorMonitorEnabled"]);
                        summary.IoavProtectionEnabled = ToNullableBool(obj["IoavProtectionEnabled"]);
                        summary.IsTamperProtected = ToNullableBool(obj["IsTamperProtected"]);
                        summary.TamperProtectionSource = obj["TamperProtectionSource"] as string;
                        if (obj["AntivirusSignatureAge"] != null)
                        {
                            summary.SignatureAgeDays = Convert.ToInt32(obj["AntivirusSignatureAge"]);
                        }
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                summary.WmiAvailable = false;
                summary.ErrorMessage = ex.Message;
            }
            return summary;
        }

        private static bool? ReadTamperProtectionRegistry()
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Features", false))
                {
                    object val = key != null ? key.GetValue("TamperProtection") : null;
                    if (val == null)
                    {
                        return null;
                    }
                    int num = Convert.ToInt32(val);
                    // 5 = Enabled, 4 or 0 = Disabled.
                    return num == 5;
                }
            }
            catch
            {
                return null;
            }
        }

        public static bool IsHighRiskExclusion(string category, string entryValue)
        {
            string val = (entryValue ?? string.Empty).Trim().ToLowerInvariant();
            if (val == "*" || val == "c:\\" || val == "c:" || val == "d:\\" || val == "%systemdrive%\\")
            {
                return true;
            }

            if (category.IndexOf("Extensions", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return val == "exe" || val == ".exe" || val == "dll" || val == ".dll" ||
                       val == "ps1" || val == ".ps1" || val == "bat" || val == ".bat";
            }

            if (category.IndexOf("Processes", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return val.Contains("powershell") || val.Contains("cmd.exe") || val.Contains("wscript") ||
                       val.Contains("cscript") || val.Contains("mshta") || val.Contains("rundll32");
            }

            return val.Contains("\\temp") || val.Contains("\\users\\public") || val.Contains("\\appdata") || val.Contains("\\programdata");
        }

        public static bool IsServiceSddlTampered(string sddl)
        {
            if (string.IsNullOrWhiteSpace(sddl))
            {
                return false;
            }

            try
            {
                var sd = new RawSecurityDescriptor(sddl);
                if (sd.DiscretionaryAcl == null)
                {
                    return false;
                }

                var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                bool hasAdminAllow = false;
                bool hasSystemAllow = false;

                foreach (GenericAce ace in sd.DiscretionaryAcl)
                {
                    var known = ace as KnownAce;
                    if (known == null)
                    {
                        continue;
                    }

                    if (known.AceType == AceType.AccessDenied &&
                        (known.SecurityIdentifier.Equals(adminSid) || known.SecurityIdentifier.Equals(systemSid)))
                    {
                        return true;
                    }

                    if (known.AceType == AceType.AccessAllowed)
                    {
                        if (known.SecurityIdentifier.Equals(adminSid)) hasAdminAllow = true;
                        if (known.SecurityIdentifier.Equals(systemSid)) hasSystemAllow = true;
                    }
                }

                return !hasAdminAllow || !hasSystemAllow;
            }
            catch
            {
                return false;
            }
        }

        private static ServiceController[] SafeGetServices()
        {
            try { return ServiceController.GetServices(); }
            catch { return new ServiceController[0]; }
        }

        private static ServiceController[] SafeGetDrivers()
        {
            try { return ServiceController.GetDevices(); }
            catch { return new ServiceController[0]; }
        }

        private static DefenderSeverity ParseSeverity(string severity)
        {
            if (string.Equals(severity, "Critical", StringComparison.OrdinalIgnoreCase))
            {
                return DefenderSeverity.Critical;
            }
            if (string.Equals(severity, "Warning", StringComparison.OrdinalIgnoreCase))
            {
                return DefenderSeverity.Warning;
            }
            return DefenderSeverity.Info;
        }

        private static bool? ToNullableBool(object val)
        {
            return val == null ? (bool?)null : Convert.ToBoolean(val);
        }
    }

    internal static class ServiceSecurityProbe
    {
        private const uint ScManagerConnect = 0x0001;
        private const uint ReadControl = 0x00020000;
        private const uint DaclSecurityInformation = 0x00000004;

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(string machineName, string databaseName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenService(IntPtr hScManager, string serviceName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceObjectSecurity(
            IntPtr serviceHandle,
            uint securityInformation,
            byte[] securityDescriptor,
            int bufSize,
            out int bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr handle);

        public static string TryReadSddl(string serviceName, out string error)
        {
            error = null;
            IntPtr scm = IntPtr.Zero;
            IntPtr svc = IntPtr.Zero;

            try
            {
                scm = OpenSCManager(null, null, ScManagerConnect);
                if (scm == IntPtr.Zero)
                {
                    error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
                    return null;
                }

                svc = OpenService(scm, serviceName, ReadControl);
                if (svc == IntPtr.Zero)
                {
                    error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
                    return null;
                }

                int needed;
                QueryServiceObjectSecurity(svc, DaclSecurityInformation, null, 0, out needed);
                if (needed <= 0)
                {
                    return null;
                }

                var buffer = new byte[needed];
                if (!QueryServiceObjectSecurity(svc, DaclSecurityInformation, buffer, buffer.Length, out needed))
                {
                    error = new Win32Exception(Marshal.GetLastWin32Error()).Message;
                    return null;
                }

                var sd = new RawSecurityDescriptor(buffer, 0);
                return sd.GetSddlForm(AccessControlSections.Access);
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return null;
            }
            finally
            {
                if (svc != IntPtr.Zero) CloseServiceHandle(svc);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }
    }
}
