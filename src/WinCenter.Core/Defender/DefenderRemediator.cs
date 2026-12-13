using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using WinCenter.Core.Logging;
using WinCenter.Core.Registry;
using WinCenter.Core.Runtime;

namespace WinCenter.Core.Defender
{
    /// <summary>
    /// Creates pre-change backups and selectively repairs tampered Defender services, registry keys, exclusions, IFEO blocks, hosts, and tasks.
    /// </summary>
    public sealed class DefenderRemediator
    {
        private const string StandardServiceSddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

        public DefenderRemediationResult ApplyFixes(
            IEnumerable<DefenderFinding> selectedFindings,
            SnapshotManager snapshots)
        {
            if (selectedFindings == null)
            {
                throw new ArgumentNullException(nameof(selectedFindings));
            }
            if (snapshots == null)
            {
                throw new ArgumentNullException(nameof(snapshots));
            }

            List<DefenderFinding> toFix = selectedFindings
                .Where(f => f != null && f.CanAutoFix && f.IsSelectedForFix)
                .ToList();

            string backupDir = snapshots.CreateBackupDirectory("defender");
            var result = new DefenderRemediationResult
            {
                BackupDirectory = backupDir,
                AttemptedCount = toFix.Count
            };

            if (toFix.Count == 0)
            {
                result.Messages.Add("No auto-fixable findings selected.");
                return result;
            }

            CreateBackupManifest(toFix, backupDir, result);

            foreach (DefenderFinding finding in toFix)
            {
                try
                {
                    ApplySingleFix(finding, result);
                    result.SucceededCount++;
                }
                catch (Exception ex)
                {
                    result.FailedCount++;
                    result.Messages.Add(string.Format("[FAIL] {0}: {1}", finding.Name, ex.Message));
                }
            }

            return result;
        }

        public string RunSignatureUpdate(Action<string> onOutput = null, CancellationToken cancellationToken = default(CancellationToken))
        {
            string mpCmdRun = FindMpCmdRunPath();
            if (string.IsNullOrEmpty(mpCmdRun))
            {
                throw new FileNotFoundException("MpCmdRun.exe was not found on this host.");
            }

            if (onOutput != null)
            {
                onOutput("Using: " + mpCmdRun);
                onOutput("Running -SignatureUpdate...");
            }

            int exitCode = RunProcessStreaming(mpCmdRun, "-SignatureUpdate", onOutput, cancellationToken, out string fullOutput);
            return "Using: " + mpCmdRun + Environment.NewLine + fullOutput +
                   (exitCode != 0 ? Environment.NewLine + "ExitCode=" + exitCode : string.Empty);
        }

        public string RunQuickScan(Action<string> onOutput = null, CancellationToken cancellationToken = default(CancellationToken))
        {
            string mpCmdRun = FindMpCmdRunPath();
            if (string.IsNullOrEmpty(mpCmdRun))
            {
                throw new FileNotFoundException("MpCmdRun.exe was not found on this host.");
            }

            if (onOutput != null)
            {
                onOutput("Using: " + mpCmdRun);
                onOutput("Running -Scan -ScanType 1 (Quick Scan typically takes 1-10+ minutes depending on disk size)...");
            }

            int exitCode = RunProcessStreaming(mpCmdRun, "-Scan -ScanType 1", onOutput, cancellationToken, out string fullOutput);
            return "Using: " + mpCmdRun + Environment.NewLine + fullOutput +
                   (exitCode != 0 ? Environment.NewLine + "ExitCode=" + exitCode : string.Empty);
        }

        public string TriggerSignatureUpdateAndQuickScan(Action<string> onOutput = null, CancellationToken cancellationToken = default(CancellationToken))
        {
            var output = new StringBuilder();
            output.AppendLine(RunSignatureUpdate(onOutput, cancellationToken));
            output.AppendLine(RunQuickScan(onOutput, cancellationToken));
            return output.ToString();
        }

        private static void CreateBackupManifest(
            IList<DefenderFinding> findings,
            string backupDir,
            DefenderRemediationResult result)
        {
            try
            {
                var backupEntries = new List<Dictionary<string, string>>();
                var inspector = new RegistryInspector();
                var exportedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (DefenderFinding f in findings)
                {
                    var item = new Dictionary<string, string>
                    {
                        { "Id", f.Id },
                        { "Layer", f.Layer },
                        { "Target", f.Target },
                        { "PreviousActual", f.Actual }
                    };

                    if (!string.IsNullOrEmpty(f.ServiceName))
                    {
                        string sddl = ServiceSecurityProbe.TryReadSddl(f.ServiceName, out _);
                        if (!string.IsNullOrEmpty(sddl))
                        {
                            item["PreviousServiceSddl"] = sddl;
                        }
                    }

                    backupEntries.Add(item);

                    if (!string.IsNullOrEmpty(f.RegistrySubKey) && exportedKeys.Add(f.RegistrySubKey))
                    {
                        try
                        {
                            inspector.ExportKeyRegBackup("HKLM", f.RegistrySubKey, RegistryView.Registry64, backupDir);
                        }
                        catch
                        {
                            // Best-effort .reg export; JSON backup still captures values.
                        }
                    }
                }

                string hostsPath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.System),
                    @"drivers\etc\hosts");
                if (findings.Any(f => f.FixKind == "CleanHostsFile") && File.Exists(hostsPath))
                {
                    File.Copy(hostsPath, Path.Combine(backupDir, "hosts.bak"), true);
                }

                File.WriteAllText(
                    Path.Combine(backupDir, "defender-pre-fix.json"),
                    JsonHelper.Serialize(backupEntries),
                    Encoding.UTF8);

                result.Messages.Add("Saved backup snapshot to: " + backupDir);
            }
            catch (Exception ex)
            {
                result.Messages.Add("Warning: backup creation encountered an error: " + ex.Message);
            }
        }

        private static void ApplySingleFix(DefenderFinding finding, DefenderRemediationResult result)
        {
            switch (finding.FixKind)
            {
                case "RegistryDword":
                    FixRegistryDword(finding);
                    result.Messages.Add(string.Format("[OK] Restored {0} = {1}", finding.Target, finding.ExpectedDwordValue));
                    break;

                case "RemoveExclusion":
                case "RemoveRegistryValue":
                    DeleteRegistryValue(finding.RegistrySubKey, finding.RegistryValueName);
                    result.Messages.Add(string.Format("[OK] Removed {0}", finding.Target));
                    break;

                case "Service":
                    FixService(finding, result);
                    break;

                case "CleanHostsFile":
                    CleanHostsDomain(finding.RegistryValueName);
                    result.Messages.Add(string.Format("[OK] Cleaned hosts entries matching {0}", finding.RegistryValueName));
                    break;

                case "EnableScheduledTask":
                    RunProcess("schtasks.exe", string.Format("/Change /TN \"{0}\" /ENABLE", finding.RegistryValueName));
                    result.Messages.Add(string.Format("[OK] Enabled scheduled task {0}", finding.RegistryValueName));
                    break;

                default:
                    throw new NotSupportedException("Unsupported remediation action: " + finding.FixKind);
            }
        }

        private static void FixRegistryDword(DefenderFinding finding)
        {
            using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey key = baseKey.CreateSubKey(finding.RegistrySubKey))
            {
                if (key == null)
                {
                    throw new InvalidOperationException("Failed to open or create key: " + finding.RegistrySubKey);
                }
                key.SetValue(finding.RegistryValueName, finding.ExpectedDwordValue, RegistryValueKind.DWord);
            }
        }

        private static void DeleteRegistryValue(string subKey, string valueName)
        {
            foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (RegistryKey key = baseKey.OpenSubKey(subKey, true))
                {
                    if (key != null && key.GetValueNames().Any(v => v.Equals(valueName, StringComparison.OrdinalIgnoreCase)))
                    {
                        key.DeleteValue(valueName, false);
                    }
                }
            }
        }

        private static void FixService(DefenderFinding finding, DefenderRemediationResult result)
        {
            if (finding.ServiceAclTampered)
            {
                string sdOut = RunProcess("sc.exe", string.Format("sdset {0} {1}", finding.ServiceName, StandardServiceSddl));
                result.Messages.Add(string.Format("[OK] Reset SDDL for service {0}: {1}", finding.ServiceName, sdOut.Trim()));
            }

            using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey key = baseKey.OpenSubKey(finding.RegistrySubKey, true))
            {
                if (key != null)
                {
                    key.SetValue("Start", finding.ExpectedServiceStart, RegistryValueKind.DWord);
                }
            }

            if (finding.RequireServiceRunning)
            {
                using (var sc = new ServiceController(finding.ServiceName))
                {
                    if (sc.Status != ServiceControllerStatus.Running &&
                        sc.Status != ServiceControllerStatus.StartPending)
                    {
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15));
                    }
                }
            }

            result.Messages.Add(string.Format("[OK] Repaired service {0} (Start={1})",
                finding.ServiceName, finding.ExpectedServiceStart));
        }

        private static void CleanHostsDomain(string domain)
        {
            string hostsPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                @"drivers\etc\hosts");
            if (!File.Exists(hostsPath))
            {
                return;
            }

            string[] lines = File.ReadAllLines(hostsPath, Encoding.UTF8);
            var filtered = new List<string>(lines.Length);
            foreach (string line in lines)
            {
                string trimmed = line.Trim();
                if (!string.IsNullOrEmpty(trimmed) &&
                    !trimmed.StartsWith("#", StringComparison.Ordinal) &&
                    trimmed.IndexOf(domain, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    continue;
                }
                filtered.Add(line);
            }

            File.WriteAllLines(hostsPath, filtered, Encoding.UTF8);
        }

        private static string FindMpCmdRunPath()
        {
            string defaultPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                @"Windows Defender\MpCmdRun.exe");
            if (File.Exists(defaultPath))
            {
                return defaultPath;
            }

            string platformRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                @"Microsoft\Windows Defender\Platform");
            if (Directory.Exists(platformRoot))
            {
                string latest = Directory.GetDirectories(platformRoot)
                    .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                    .Select(d => Path.Combine(d, "MpCmdRun.exe"))
                    .FirstOrDefault(File.Exists);
                if (!string.IsNullOrEmpty(latest))
                {
                    return latest;
                }
            }

            return null;
        }

        public static int RunProcessStreaming(
            string fileName,
            string arguments,
            Action<string> onOutput,
            CancellationToken cancellationToken,
            out string fullOutput)
        {
            var sb = new StringBuilder();
            object sync = new object();

            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using (var outputDone = new ManualResetEventSlim(false))
            using (var errorDone = new ManualResetEventSlim(false))
            using (var proc = new Process { StartInfo = psi, EnableRaisingEvents = true })
            {
                proc.OutputDataReceived += (s, e) =>
                {
                    if (e.Data == null)
                    {
                        outputDone.Set();
                        return;
                    }
                    lock (sync) { sb.AppendLine(e.Data); }
                    if (onOutput != null) onOutput(e.Data);
                };

                proc.ErrorDataReceived += (s, e) =>
                {
                    if (e.Data == null)
                    {
                        errorDone.Set();
                        return;
                    }
                    string errLine = "[STDERR] " + e.Data;
                    lock (sync) { sb.AppendLine(errLine); }
                    if (onOutput != null) onOutput(errLine);
                };

                proc.Start();
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();

                while (!proc.WaitForExit(150))
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        try { proc.Kill(); } catch { }
                        lock (sync) { fullOutput = sb.ToString().Trim(); }
                        throw new OperationCanceledException("Process cancelled: " + Path.GetFileName(fileName), cancellationToken);
                    }
                }

                proc.WaitForExit();
                outputDone.Wait(TimeSpan.FromSeconds(5));
                errorDone.Wait(TimeSpan.FromSeconds(5));
                lock (sync) { fullOutput = sb.ToString().Trim(); }
                return proc.ExitCode;
            }
        }

        private static string RunProcess(string fileName, string arguments)
        {
            RunProcessStreaming(fileName, arguments, null, CancellationToken.None, out string output);
            return output;
        }
    }
}
