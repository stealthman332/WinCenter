using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using WinCenter.Core.Security;

namespace WinCenter.Core.Registry
{
    /// <summary>
    /// Dynamic Registry scanner, ACL analyzer, lazy hive browser, snapshot differ, and .reg backup helper.
    /// </summary>
    public sealed class RegistryInspector
    {
        public static RegistryHive ParseHive(string hiveName)
        {
            string norm = (hiveName ?? "HKLM").Trim().ToUpperInvariant();
            switch (norm)
            {
                case "HKLM":
                case "HKEY_LOCAL_MACHINE":
                    return RegistryHive.LocalMachine;
                case "HKCU":
                case "HKEY_CURRENT_USER":
                    return RegistryHive.CurrentUser;
                case "HKU":
                case "HKEY_USERS":
                    return RegistryHive.Users;
                case "HKCR":
                case "HKEY_CLASSES_ROOT":
                    return RegistryHive.ClassesRoot;
                case "HKCC":
                case "HKEY_CURRENT_CONFIG":
                    return RegistryHive.CurrentConfig;
                default:
                    throw new ArgumentException("Unsupported registry hive: " + hiveName, nameof(hiveName));
            }
        }

        public static string NormalizeHiveName(RegistryHive hive)
        {
            switch (hive)
            {
                case RegistryHive.LocalMachine: return "HKLM";
                case RegistryHive.CurrentUser: return "HKCU";
                case RegistryHive.Users: return "HKU";
                case RegistryHive.ClassesRoot: return "HKCR";
                case RegistryHive.CurrentConfig: return "HKCC";
                default: return hive.ToString();
            }
        }

        public static string FullRegHiveName(string hiveName)
        {
            switch (NormalizeHiveName(ParseHive(hiveName)))
            {
                case "HKLM": return "HKEY_LOCAL_MACHINE";
                case "HKCU": return "HKEY_CURRENT_USER";
                case "HKU": return "HKEY_USERS";
                case "HKCR": return "HKEY_CLASSES_ROOT";
                case "HKCC": return "HKEY_CURRENT_CONFIG";
                default: return hiveName;
            }
        }

        public static bool TryParseFullPath(string fullPath, out string hiveName, out string subKeyPath)
        {
            hiveName = null;
            subKeyPath = string.Empty;
            if (string.IsNullOrWhiteSpace(fullPath))
            {
                return false;
            }

            string trimmed = fullPath.Trim().Trim('\\');
            int slash = trimmed.IndexOf('\\');
            string rootPart = slash > 0 ? trimmed.Substring(0, slash) : trimmed;
            subKeyPath = slash > 0 ? trimmed.Substring(slash + 1) : string.Empty;

            try
            {
                hiveName = NormalizeHiveName(ParseHive(rootPart));
                return true;
            }
            catch
            {
                return false;
            }
        }

        public IList<RegistryHotspotFinding> ScanHotspots(
            RegistryHotspotConfig config,
            bool include64Bit = true,
            bool include32Bit = true,
            string categoryFilter = null)
        {
            var findings = new List<RegistryHotspotFinding>();
            if (config == null || config.hotspots == null)
            {
                return findings;
            }

            foreach (RegistryHotspotRule rule in config.hotspots)
            {
                if (!string.IsNullOrWhiteSpace(categoryFilter) &&
                    !categoryFilter.Equals("All", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(rule.category, categoryFilter, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                RegistryHive hive = ParseHive(rule.hive);
                var views = new List<RegistryView>();
                if (include64Bit)
                {
                    views.Add(RegistryView.Registry64);
                }
                if (include32Bit && rule.checkBothViews)
                {
                    views.Add(RegistryView.Registry32);
                }

                foreach (RegistryView view in views)
                {
                    ScanHotspotInView(rule, hive, view, findings);
                }
            }

            return findings;
        }

        public RegistryKeyInspection InspectKey(string hiveName, string subKeyPath, RegistryView view)
        {
            RegistryHive hive = ParseHive(hiveName);
            string normHive = NormalizeHiveName(hive);
            string viewLabel = view == RegistryView.Registry32 ? "32-bit" : "64-bit";
            string cleanPath = (subKeyPath ?? string.Empty).Trim('\\');

            var result = new RegistryKeyInspection
            {
                Hive = normHive,
                ViewLabel = viewLabel,
                SubKeyPath = cleanPath
            };

            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(hive, view))
                using (RegistryKey key = string.IsNullOrEmpty(cleanPath) ? baseKey : baseKey.OpenSubKey(cleanPath, false))
                {
                    if (key == null)
                    {
                        result.Exists = false;
                        return result;
                    }

                    result.Exists = true;
                    result.Acl = ReadAclSummary(key);
                    result.SubKeyNames.AddRange(key.GetSubKeyNames().OrderBy(n => n, StringComparer.OrdinalIgnoreCase));

                    foreach (string valueName in key.GetValueNames().OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
                    {
                        object rawVal = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                        RegistryValueKind kind = key.GetValueKind(valueName);
                        string formatted = FormatValue(rawVal, kind);
                        string binStatus = string.Empty;

                        if (kind == RegistryValueKind.String || kind == RegistryValueKind.ExpandString)
                        {
                            FileTrustAssessment trust = FileTrustHelper.AssessCommandString(formatted);
                            if (trust.ExtractedPath != null)
                            {
                                binStatus = FormatTrustSummary(trust);
                            }
                        }

                        result.Values.Add(new RegistryValueItem
                        {
                            Name = string.IsNullOrEmpty(valueName) ? "(Default)" : valueName,
                            Kind = kind.ToString(),
                            Data = formatted,
                            BinaryStatus = binStatus
                        });
                    }
                }
            }
            catch (SecurityException)
            {
                result.Exists = true;
                result.AccessDenied = true;
            }
            catch (UnauthorizedAccessException)
            {
                result.Exists = true;
                result.AccessDenied = true;
            }

            return result;
        }

        public IList<RegistryHotspotFinding> Search(
            string hiveName,
            string startSubKey,
            RegistryView view,
            string query,
            int maxResults = 200,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            var matches = new List<RegistryHotspotFinding>();
            if (string.IsNullOrWhiteSpace(query))
            {
                return matches;
            }

            string needle = query.Trim();
            RegistryHive hive = ParseHive(hiveName);
            string normHive = NormalizeHiveName(hive);
            string viewLabel = view == RegistryView.Registry32 ? "32-bit" : "64-bit";
            string rootSubKey = (startSubKey ?? string.Empty).Trim('\\');

            var stack = new Stack<string>();
            stack.Push(rootSubKey);

            using (var baseKey = RegistryKey.OpenBaseKey(hive, view))
            {
                while (stack.Count > 0 && matches.Count < maxResults)
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }

                    string currentPath = stack.Pop();
                    RegistryKey key = null;
                    try
                    {
                        key = string.IsNullOrEmpty(currentPath) ? baseKey : baseKey.OpenSubKey(currentPath, false);
                        if (key == null)
                        {
                            continue;
                        }

                        if (!string.IsNullOrEmpty(currentPath) &&
                            currentPath.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            matches.Add(new RegistryHotspotFinding
                            {
                                Category = "Search",
                                RuleName = "Key Match",
                                Hive = normHive,
                                ViewLabel = viewLabel,
                                KeyPath = currentPath,
                                ValueName = "(Key)",
                                ValueKind = "-",
                                Data = string.Empty,
                                Risk = "Info"
                            });
                        }

                        foreach (string valueName in key.GetValueNames())
                        {
                            if (matches.Count >= maxResults)
                            {
                                break;
                            }

                            object rawVal = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                            RegistryValueKind kind = key.GetValueKind(valueName);
                            string formatted = FormatValue(rawVal, kind);
                            string displayName = string.IsNullOrEmpty(valueName) ? "(Default)" : valueName;

                            if (displayName.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0 ||
                                formatted.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                matches.Add(new RegistryHotspotFinding
                                {
                                    Category = "Search",
                                    RuleName = "Value Match",
                                    Hive = normHive,
                                    ViewLabel = viewLabel,
                                    KeyPath = currentPath,
                                    ValueName = displayName,
                                    ValueKind = kind.ToString(),
                                    Data = formatted,
                                    Risk = "Info"
                                });
                            }
                        }

                        string[] children = key.GetSubKeyNames();
                        for (int i = children.Length - 1; i >= 0; i--)
                        {
                            string nextPath = string.IsNullOrEmpty(currentPath)
                                ? children[i]
                                : currentPath + "\\" + children[i];
                            stack.Push(nextPath);
                        }
                    }
                    catch (SecurityException)
                    {
                        matches.Add(new RegistryHotspotFinding
                        {
                            Category = "Search",
                            RuleName = "Access Denied",
                            Hive = normHive,
                            ViewLabel = viewLabel,
                            KeyPath = currentPath,
                            ValueName = "(Key ACL)",
                            ValueKind = "-",
                            Data = "Access Denied",
                            AccessDenied = true,
                            Risk = "Warning"
                        });
                    }
                    catch (UnauthorizedAccessException)
                    {
                        matches.Add(new RegistryHotspotFinding
                        {
                            Category = "Search",
                            RuleName = "Access Denied",
                            Hive = normHive,
                            ViewLabel = viewLabel,
                            KeyPath = currentPath,
                            ValueName = "(Key ACL)",
                            ValueKind = "-",
                            Data = "Access Denied",
                            AccessDenied = true,
                            Risk = "Warning"
                        });
                    }
                    finally
                    {
                        if (key != null && !ReferenceEquals(key, baseKey))
                        {
                            key.Dispose();
                        }
                    }
                }
            }

            return matches;
        }

        public RegistrySnapshot CaptureHotspotSnapshot(RegistryHotspotConfig config, string hostname = null)
        {
            IList<RegistryHotspotFinding> findings = ScanHotspots(config, true, true, null);
            var snapshot = new RegistrySnapshot
            {
                CreatedUtc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                Hostname = hostname ?? Environment.MachineName
            };

            foreach (RegistryHotspotFinding f in findings)
            {
                snapshot.Entries.Add(new RegistrySnapshotEntry
                {
                    Hive = f.Hive,
                    ViewLabel = f.ViewLabel,
                    KeyPath = f.KeyPath,
                    ValueName = f.ValueName,
                    ValueKind = f.ValueKind,
                    Data = f.Data
                });
            }

            return snapshot;
        }

        public static IList<RegistryDiffItem> DiffSnapshots(RegistrySnapshot baseline, RegistrySnapshot current)
        {
            var diffs = new List<RegistryDiffItem>();
            var baseMap = BuildSnapshotMap(baseline);
            var currMap = BuildSnapshotMap(current);

            foreach (KeyValuePair<string, RegistrySnapshotEntry> kvp in currMap)
            {
                RegistrySnapshotEntry oldEntry;
                if (!baseMap.TryGetValue(kvp.Key, out oldEntry))
                {
                    diffs.Add(new RegistryDiffItem
                    {
                        Kind = RegistryDiffKind.Added,
                        Hive = kvp.Value.Hive,
                        ViewLabel = kvp.Value.ViewLabel,
                        KeyPath = kvp.Value.KeyPath,
                        ValueName = kvp.Value.ValueName,
                        CurrentData = kvp.Value.Data
                    });
                }
                else if (!string.Equals(oldEntry.Data, kvp.Value.Data, StringComparison.Ordinal) ||
                         !string.Equals(oldEntry.ValueKind, kvp.Value.ValueKind, StringComparison.Ordinal))
                {
                    diffs.Add(new RegistryDiffItem
                    {
                        Kind = RegistryDiffKind.Modified,
                        Hive = kvp.Value.Hive,
                        ViewLabel = kvp.Value.ViewLabel,
                        KeyPath = kvp.Value.KeyPath,
                        ValueName = kvp.Value.ValueName,
                        BaselineData = oldEntry.Data,
                        CurrentData = kvp.Value.Data
                    });
                }
            }

            foreach (KeyValuePair<string, RegistrySnapshotEntry> kvp in baseMap)
            {
                if (!currMap.ContainsKey(kvp.Key))
                {
                    diffs.Add(new RegistryDiffItem
                    {
                        Kind = RegistryDiffKind.Removed,
                        Hive = kvp.Value.Hive,
                        ViewLabel = kvp.Value.ViewLabel,
                        KeyPath = kvp.Value.KeyPath,
                        ValueName = kvp.Value.ValueName,
                        BaselineData = kvp.Value.Data
                    });
                }
            }

            return diffs;
        }

        public string ExportKeyRegBackup(string hiveName, string subKeyPath, RegistryView view, string backupDirectory)
        {
            Directory.CreateDirectory(backupDirectory);
            RegistryHive hive = ParseHive(hiveName);
            string fullRoot = FullRegHiveName(hiveName);
            string cleanPath = (subKeyPath ?? string.Empty).Trim('\\');
            string safeName = cleanPath.Replace('\\', '_');
            if (safeName.Length > 60)
            {
                safeName = safeName.Substring(safeName.Length - 60);
            }
            string destPath = Path.Combine(backupDirectory, NormalizeHiveName(hive) + "_" + safeName + ".reg");

            var sb = new StringBuilder();
            sb.AppendLine("Windows Registry Editor Version 5.00");
            sb.AppendLine();

            using (var baseKey = RegistryKey.OpenBaseKey(hive, view))
            using (RegistryKey key = baseKey.OpenSubKey(cleanPath, false))
            {
                if (key == null)
                {
                    return null;
                }

                WriteRegKeyRecursive(sb, key, fullRoot + "\\" + cleanPath);
            }

            File.WriteAllText(destPath, sb.ToString(), Encoding.Unicode);
            return destPath;
        }

        public static RegistryAclSummary ReadAclSummary(RegistryKey key)
        {
            var summary = new RegistryAclSummary
            {
                AdminsHaveReadAccess = true,
                AdminsHaveWriteAccess = true
            };

            try
            {
                RegistrySecurity sec = key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
                IdentityReference ownerRef = sec.GetOwner(typeof(NTAccount));
                summary.Owner = ownerRef != null ? ownerRef.Value : "Unknown";

                var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                bool adminAllowRead = false;
                bool adminAllowWrite = false;

                AuthorizationRuleCollection rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier));
                foreach (RegistryAccessRule rule in rules)
                {
                    var sid = rule.IdentityReference as SecurityIdentifier;
                    if (sid == null)
                    {
                        continue;
                    }

                    bool isAdminOrSystem = sid.Equals(adminSid) || sid.Equals(systemSid);
                    if (!isAdminOrSystem)
                    {
                        continue;
                    }

                    if (rule.AccessControlType == AccessControlType.Deny)
                    {
                        if (sid.Equals(adminSid))
                        {
                            summary.HasAdminDenyAce = true;
                        }
                    }
                    else if (rule.AccessControlType == AccessControlType.Allow)
                    {
                        if ((rule.RegistryRights & RegistryRights.ReadKey) == RegistryRights.ReadKey ||
                            (rule.RegistryRights & RegistryRights.FullControl) == RegistryRights.FullControl)
                        {
                            adminAllowRead = true;
                        }

                        if ((rule.RegistryRights & RegistryRights.SetValue) == RegistryRights.SetValue ||
                            (rule.RegistryRights & RegistryRights.FullControl) == RegistryRights.FullControl)
                        {
                            adminAllowWrite = true;
                        }
                    }
                }

                summary.AdminsHaveReadAccess = adminAllowRead && !summary.HasAdminDenyAce;
                summary.AdminsHaveWriteAccess = adminAllowWrite && !summary.HasAdminDenyAce;
                summary.Summary = string.Format("Owner={0}; AdminRead={1}; AdminDeny={2}",
                    summary.Owner, summary.AdminsHaveReadAccess, summary.HasAdminDenyAce);
            }
            catch (Exception ex)
            {
                summary.AdminsHaveReadAccess = false;
                summary.Summary = "ACL Read Failed: " + ex.Message;
            }

            return summary;
        }

        public bool TakeOwnershipAndRestoreAdminAccess(string hiveName, string subKeyPath, RegistryView view, out string error)
        {
            error = null;
            if (!PrivilegeManager.IsElevated())
            {
                error = "Administrator or SYSTEM privileges are required to modify registry ownership.";
                return false;
            }

            PrivilegeManager.EnablePrivilege("SeTakeOwnershipPrivilege");
            PrivilegeManager.EnablePrivilege("SeRestorePrivilege");

            RegistryHive hive = ParseHive(hiveName);
            string cleanPath = (subKeyPath ?? string.Empty).Trim('\\');
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(hive, view))
                {
                    using (RegistryKey ownerKey = baseKey.OpenSubKey(
                        cleanPath,
                        RegistryKeyPermissionCheck.ReadWriteSubTree,
                        RegistryRights.TakeOwnership))
                    {
                        if (ownerKey == null)
                        {
                            error = "Registry key does not exist.";
                            return false;
                        }

                        RegistrySecurity ownerSec = new RegistrySecurity();
                        ownerSec.SetOwner(adminSid);
                        ownerKey.SetAccessControl(ownerSec);
                    }

                    using (RegistryKey aclKey = baseKey.OpenSubKey(
                        cleanPath,
                        RegistryKeyPermissionCheck.ReadWriteSubTree,
                        RegistryRights.ChangePermissions | RegistryRights.ReadPermissions))
                    {
                        if (aclKey == null)
                        {
                            error = "Could not reopen key to update permissions.";
                            return false;
                        }

                        RegistrySecurity sec = aclKey.GetAccessControl(AccessControlSections.Access);
                        AuthorizationRuleCollection rules = sec.GetAccessRules(true, false, typeof(SecurityIdentifier));
                        foreach (RegistryAccessRule rule in rules)
                        {
                            if (rule.AccessControlType == AccessControlType.Deny &&
                                rule.IdentityReference.Equals(adminSid))
                            {
                                sec.RemoveAccessRuleSpecific(rule);
                            }
                        }

                        sec.AddAccessRule(new RegistryAccessRule(
                            adminSid,
                            RegistryRights.FullControl,
                            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                            PropagationFlags.None,
                            AccessControlType.Allow));

                        aclKey.SetAccessControl(sec);
                    }
                }

                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private void ScanHotspotInView(
            RegistryHotspotRule rule,
            RegistryHive hive,
            RegistryView view,
            List<RegistryHotspotFinding> findings)
        {
            string normHive = NormalizeHiveName(hive);
            string viewLabel = view == RegistryView.Registry32 ? "32-bit" : "64-bit";
            string cleanPath = (rule.subKey ?? string.Empty).Trim('\\');

            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(hive, view))
                using (RegistryKey key = baseKey.OpenSubKey(cleanPath, false))
                {
                    if (key == null)
                    {
                        return;
                    }

                    RegistryAclSummary acl = ReadAclSummary(key);
                    if (acl.IsTampered)
                    {
                        findings.Add(new RegistryHotspotFinding
                        {
                            Category = rule.category,
                            RuleName = rule.name,
                            Hive = normHive,
                            ViewLabel = viewLabel,
                            KeyPath = cleanPath,
                            ValueName = "(Key ACL)",
                            ValueKind = "-",
                            Data = acl.Summary,
                            AclStatus = acl.Summary,
                            AclTampered = true,
                            Risk = "Warning"
                        });
                    }

                    CollectMatchingValues(rule, normHive, viewLabel, cleanPath, key, acl, findings);

                    if (rule.includeSubKeys)
                    {
                        foreach (string subName in key.GetSubKeyNames())
                        {
                            string subPath = cleanPath + "\\" + subName;
                            try
                            {
                                using (RegistryKey subKey = key.OpenSubKey(subName, false))
                                {
                                    if (subKey != null)
                                    {
                                        RegistryAclSummary subAcl = ReadAclSummary(subKey);
                                        CollectMatchingValues(rule, normHive, viewLabel, subPath, subKey, subAcl, findings);
                                    }
                                }
                            }
                            catch (SecurityException)
                            {
                                findings.Add(BuildAccessDeniedFinding(rule, normHive, viewLabel, subPath));
                            }
                            catch (UnauthorizedAccessException)
                            {
                                findings.Add(BuildAccessDeniedFinding(rule, normHive, viewLabel, subPath));
                            }
                        }
                    }
                }
            }
            catch (SecurityException)
            {
                findings.Add(BuildAccessDeniedFinding(rule, normHive, viewLabel, cleanPath));
            }
            catch (UnauthorizedAccessException)
            {
                findings.Add(BuildAccessDeniedFinding(rule, normHive, viewLabel, cleanPath));
            }
        }

        private static void CollectMatchingValues(
            RegistryHotspotRule rule,
            string hive,
            string viewLabel,
            string keyPath,
            RegistryKey key,
            RegistryAclSummary acl,
            List<RegistryHotspotFinding> findings)
        {
            bool filterValues = rule.targetValueNames != null && rule.targetValueNames.Count > 0;
            foreach (string valueName in key.GetValueNames())
            {
                string displayName = string.IsNullOrEmpty(valueName) ? "(Default)" : valueName;
                if (filterValues && !rule.targetValueNames.Any(t => t.Equals(valueName, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                object rawVal = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                RegistryValueKind kind = key.GetValueKind(valueName);
                string data = FormatValue(rawVal, kind);

                string binStatus = string.Empty;
                string risk = "Info";

                if (rule.inspectBinaryValues && (kind == RegistryValueKind.String || kind == RegistryValueKind.ExpandString))
                {
                    FileTrustAssessment trust = FileTrustHelper.AssessCommandString(data);
                    binStatus = FormatTrustSummary(trust);
                    if (trust.HasSuspiciousIndicator ||
                        trust.SignatureStatus == SignatureStatus.Unsigned ||
                        trust.SignatureStatus == SignatureStatus.MissingFile ||
                        trust.SignatureStatus == SignatureStatus.SignedUntrusted)
                    {
                        risk = "Warning";
                    }
                }

                if (rule.category == "IFEO" && valueName.Equals("Debugger", StringComparison.OrdinalIgnoreCase))
                {
                    risk = "Critical";
                }

                if (acl != null && acl.IsTampered)
                {
                    risk = "Critical";
                }

                findings.Add(new RegistryHotspotFinding
                {
                    Category = rule.category,
                    RuleName = rule.name,
                    Hive = hive,
                    ViewLabel = viewLabel,
                    KeyPath = keyPath,
                    ValueName = displayName,
                    ValueKind = kind.ToString(),
                    Data = data,
                    BinaryStatus = binStatus,
                    AclStatus = acl != null ? acl.Summary : string.Empty,
                    AclTampered = acl != null && acl.IsTampered,
                    Risk = risk
                });
            }
        }

        private static RegistryHotspotFinding BuildAccessDeniedFinding(
            RegistryHotspotRule rule,
            string hive,
            string viewLabel,
            string keyPath)
        {
            return new RegistryHotspotFinding
            {
                Category = rule.category,
                RuleName = rule.name,
                Hive = hive,
                ViewLabel = viewLabel,
                KeyPath = keyPath,
                ValueName = "(Access Denied)",
                ValueKind = "-",
                Data = "Administrator read denied or key locked by ACL",
                AclStatus = "Access Denied",
                AccessDenied = true,
                AclTampered = true,
                Risk = "Critical"
            };
        }

        private static string FormatTrustSummary(FileTrustAssessment trust)
        {
            if (trust == null)
            {
                return string.Empty;
            }

            if (string.IsNullOrEmpty(trust.ExtractedPath) && string.IsNullOrEmpty(trust.IndicatorNotes))
            {
                return string.Empty;
            }

            string baseStatus = trust.SignatureStatus.ToString();
            if (!string.IsNullOrEmpty(trust.SignerSubject))
            {
                int cnIdx = trust.SignerSubject.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
                string cn = cnIdx >= 0 ? trust.SignerSubject.Substring(cnIdx + 3) : trust.SignerSubject;
                int comma = cn.IndexOf(',');
                if (comma > 0)
                {
                    cn = cn.Substring(0, comma);
                }
                baseStatus += " (" + cn.Trim('"') + ")";
            }

            return string.IsNullOrEmpty(trust.IndicatorNotes)
                ? baseStatus
                : baseStatus + " | " + trust.IndicatorNotes;
        }

        public static string FormatValue(object rawVal, RegistryValueKind kind)
        {
            if (rawVal == null)
            {
                return string.Empty;
            }

            if (kind == RegistryValueKind.MultiString)
            {
                var arr = rawVal as string[];
                return arr != null ? string.Join("; ", arr) : rawVal.ToString();
            }

            if (kind == RegistryValueKind.Binary)
            {
                var bytes = rawVal as byte[];
                if (bytes == null)
                {
                    return string.Empty;
                }
                int take = Math.Min(bytes.Length, 32);
                string hex = BitConverter.ToString(bytes, 0, take).Replace("-", " ");
                return bytes.Length > 32 ? hex + " ... (" + bytes.Length + " bytes)" : hex;
            }

            return rawVal.ToString();
        }

        private static Dictionary<string, RegistrySnapshotEntry> BuildSnapshotMap(RegistrySnapshot snap)
        {
            var map = new Dictionary<string, RegistrySnapshotEntry>(StringComparer.OrdinalIgnoreCase);
            if (snap == null || snap.Entries == null)
            {
                return map;
            }

            foreach (RegistrySnapshotEntry e in snap.Entries)
            {
                string key = string.Format("{0}|{1}|{2}|{3}", e.Hive, e.ViewLabel, e.KeyPath, e.ValueName);
                map[key] = e;
            }
            return map;
        }

        private static void WriteRegKeyRecursive(StringBuilder sb, RegistryKey key, string fullPath)
        {
            sb.AppendLine("[" + fullPath + "]");
            foreach (string valueName in key.GetValueNames())
            {
                object rawVal = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                RegistryValueKind kind = key.GetValueKind(valueName);
                string quotedName = string.IsNullOrEmpty(valueName) ? "@" : "\"" + EscapeRegString(valueName) + "\"";

                if (kind == RegistryValueKind.String)
                {
                    sb.AppendLine(quotedName + "=\"" + EscapeRegString(rawVal as string ?? string.Empty) + "\"");
                }
                else if (kind == RegistryValueKind.DWord)
                {
                    uint dw = unchecked((uint)Convert.ToInt32(rawVal));
                    sb.AppendLine(string.Format("{0}=dword:{1:x8}", quotedName, dw));
                }
                else
                {
                    sb.AppendLine(string.Format("; {0} ({1})={2}", quotedName, kind, FormatValue(rawVal, kind)));
                }
            }
            sb.AppendLine();

            foreach (string child in key.GetSubKeyNames())
            {
                try
                {
                    using (RegistryKey sub = key.OpenSubKey(child, false))
                    {
                        if (sub != null)
                        {
                            WriteRegKeyRecursive(sb, sub, fullPath + "\\" + child);
                        }
                    }
                }
                catch
                {
                    sb.AppendLine("; Skipped inaccessible subkey: " + fullPath + "\\" + child);
                }
            }
        }

        private static string EscapeRegString(string s)
        {
            return (s ?? string.Empty).Replace("\\", "\\\\").Replace("\"", "\\\"");
        }
    }
}
