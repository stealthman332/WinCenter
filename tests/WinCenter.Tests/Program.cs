using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using WinCenter.Cli;
using WinCenter.Core.Defender;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Core.Registry;
using WinCenter.Core.Runtime;
using WinCenter.Core.Scripts;
using WinCenter.Core.Security;
using WinCenter.Core.Tools;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Defender;
using WinCenter.Modules.Registry;
using WinCenter.Modules.Scripts;
using WinCenter.Modules.Toolkit;

namespace WinCenter.Tests
{
    internal sealed class InMemoryRangeByteSource : IRangeByteSource
    {
        private readonly byte[] _data;
        public long BytesRead { get; private set; }
        public int RangeCalls { get; private set; }

        public InMemoryRangeByteSource(byte[] data)
        {
            _data = data;
        }

        public Task<long> GetTotalLengthAsync(CancellationToken cancellationToken)
        {
            return Task.FromResult((long)_data.Length);
        }

        public Task<byte[]> ReadRangeAsync(long start, long endInclusive, CancellationToken cancellationToken)
        {
            int length = (int)(endInclusive - start + 1);
            var slice = new byte[length];
            Buffer.BlockCopy(_data, (int)start, slice, 0, length);
            BytesRead += length;
            RangeCalls++;
            return Task.FromResult(slice);
        }
    }

    internal static class Program
    {
        private static int _passed;
        private static int _failed;

        private static int Main(string[] args)
        {
            RunTest("ScriptParser handles plain and metadata scripts", TestScriptParser);
            RunTest("AuditTrailService and SnapshotManager log and back up safely", TestAuditAndSnapshots);
            RunTest("RangeZipExtractor fetches single Deflate entry with minimal range bytes", TestRangeZipSelectiveExtract);
            RunTest("ToolDownloader strips top-level folder and blocks ZipSlip", TestBundleExtractAndZipSlip);
            RunTest("ToolkitModule loads manifest, packs, presence check, and CLI shell launch", TestToolkitModule);
            RunTest("ScriptsModule preserves added local scripts on Reload and executes scripts", TestScriptsExecution);
            RunTest("HostProbeEngine normalizes Windows 11 25H2 and Server names", TestHostOsNormalization);
            RunTest("FileTrustHelper verifies signed binaries and flags indicators", TestFileTrustHelper);
            RunTest("RegistryInspector scans hotspots, searches, exports .reg, and diffs snapshots", TestRegistryInspectorAndDiff);
            RunTest("DefenderModule audits host layers, exclusions, and service SDDLs", TestDefenderAuditor);
            RunTest("DefenderRemediator streams process output and supports cancellation", TestStreamingProcessRunner);
            RunTest("CliApplication handles commands cleanly", TestCliCommands);

            Console.WriteLine();
            Console.WriteLine(string.Format("Tests completed: {0} passed, {1} failed.", _passed, _failed));
            return _failed == 0 ? 0 : 1;
        }

        private static void RunTest(string name, Action test)
        {
            try
            {
                test();
                _passed++;
                Console.WriteLine("[PASS] " + name);
            }
            catch (Exception ex)
            {
                _failed++;
                Console.Error.WriteLine("[FAIL] " + name + " -> " + ex.Message);
            }
        }

        private static void Assert(bool condition, string message)
        {
            if (!condition)
            {
                throw new InvalidOperationException(message);
            }
        }

        private static string CreateTempDir()
        {
            string dir = Path.Combine(Path.GetTempPath(), "WinCenterTests_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }

        private static void DeleteTempDir(string dir)
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    Directory.Delete(dir, true);
                }
            }
            catch
            {
                // Ignore cleanup error in temp directory.
            }
        }

        private static void TestScriptParser()
        {
            ScriptDefinition plain = ScriptParser.Parse(
                "plain-1",
                "PlainCheck.ps1",
                "Get-Service WinDefend | Select-Object Name, Status",
                ScriptSourceKind.LocalFile);

            Assert(plain.Name == "PlainCheck.ps1", "Plain script name mismatch.");
            Assert(plain.Risk == ScriptRiskLevel.Mutating, "Plain default risk should be Mutating.");
            Assert(plain.DefaultElevation == ScriptElevation.Administrator, "Default elevation should be Admin.");
            Assert(plain.ParameterNames.Count == 0, "Expected no parameters.");

            string metaScript =
                "# @Name: Audit Local Admins\n" +
                "# @Category: Identity\n" +
                "# @Risk: Audit\n" +
                "# @DefaultElevation: User\n" +
                "# @Description: Checks local admin group\n" +
                "param([string]$ComputerName = 'localhost', [switch]$Detailed)\n" +
                "Write-Output $ComputerName";

            ScriptDefinition parsed = ScriptParser.Parse("meta-1", "raw.ps1", metaScript, ScriptSourceKind.LocalFile);
            Assert(parsed.Name == "Audit Local Admins", "Metadata name mismatch.");
            Assert(parsed.Category == "Identity", "Metadata category mismatch.");
            Assert(parsed.Risk == ScriptRiskLevel.Audit, "Metadata risk mismatch.");
            Assert(parsed.DefaultElevation == ScriptElevation.CurrentUser, "Metadata elevation mismatch.");
            Assert(parsed.ParameterNames.Contains("ComputerName") && parsed.ParameterNames.Contains("Detailed"),
                "Parameter extraction failed.");
        }

        private static void TestAuditAndSnapshots()
        {
            string dir = CreateTempDir();
            try
            {
                var paths = new AppPaths(dir);
                var audit = new AuditTrailService(paths, "TESTHOST");
                audit.Record("Scripts", "Execute", "Shieldsup|1.ps1", "Success", "ExitCode=0");
                audit.Record("Toolkit", "FetchTool", "jj-cli", "Success", "Saved");

                IList<AuditRecord> recent = audit.ReadRecent(10);
                Assert(recent.Count == 2, "Expected 2 audit records.");
                Assert(recent[0].Target == "jj-cli", "Expected newest record first.");

                string md = File.ReadAllText(audit.GetMarkdownLogPath(), Encoding.UTF8);
                Assert(md.Contains("Shieldsup\\|1.ps1"), "Markdown pipe escaping failed.");

                string sample = Path.Combine(dir, "sample.txt");
                File.WriteAllText(sample, "backup-data");
                var snapshots = new SnapshotManager(paths);
                string backedUp = snapshots.BackupFile(sample, "config");
                Assert(File.Exists(backedUp), "Backup file was not created.");
                Assert(File.ReadAllText(backedUp) == "backup-data", "Backup file contents mismatch.");
            }
            finally
            {
                DeleteTempDir(dir);
            }
        }

        private static void TestRangeZipSelectiveExtract()
        {
            string dir = CreateTempDir();
            try
            {
                byte[] zipBytes;
                byte[] expectedSmallPayload = Encoding.UTF8.GetBytes("WinCenter selective extraction test payload 12345.");
                var largePadding = new byte[200000];
                new Random(42).NextBytes(largePadding);

                using (var ms = new MemoryStream())
                {
                    using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, true))
                    {
                        ZipArchiveEntry bigEntry = archive.CreateEntry("Win_Condition/BigTool.bin", CompressionLevel.NoCompression);
                        using (Stream s = bigEntry.Open())
                        {
                            s.Write(largePadding, 0, largePadding.Length);
                        }

                        ZipArchiveEntry targetEntry = archive.CreateEntry("Win_Condition/Niche/TargetTool.txt", CompressionLevel.Optimal);
                        using (Stream s = targetEntry.Open())
                        {
                            s.Write(expectedSmallPayload, 0, expectedSmallPayload.Length);
                        }
                    }
                    zipBytes = ms.ToArray();
                }

                var source = new InMemoryRangeByteSource(zipBytes);
                string destPath = Path.Combine(dir, "TargetTool.txt");
                ZipCentralDirectoryEntry extracted = RangeZipExtractor.ExtractEntryAsync(
                    source,
                    "Niche/TargetTool.txt",
                    destPath,
                    CancellationToken.None).GetAwaiter().GetResult();

                Assert(extracted != null, "Expected extracted entry metadata.");
                Assert(File.Exists(destPath), "Extracted file missing.");
                byte[] actual = File.ReadAllBytes(destPath);
                Assert(actual.SequenceEqual(expectedSmallPayload), "Extracted payload does not match original bytes.");
                Assert(source.BytesRead < zipBytes.Length / 2,
                    string.Format("Expected partial range read (<{0}), actually read {1} bytes.", zipBytes.Length / 2, source.BytesRead));

                bool missingThrew = false;
                try
                {
                    RangeZipExtractor.ExtractEntryAsync(source, "DoesNotExist.exe", Path.Combine(dir, "x.exe"), CancellationToken.None)
                        .GetAwaiter().GetResult();
                }
                catch (FileNotFoundException)
                {
                    missingThrew = true;
                }
                Assert(missingThrew, "Expected FileNotFoundException for missing ZIP entry.");
            }
            finally
            {
                DeleteTempDir(dir);
            }
        }

        private static void TestBundleExtractAndZipSlip()
        {
            string dir = CreateTempDir();
            try
            {
                string normalZip = Path.Combine(dir, "bundle.zip");
                using (var archive = ZipFile.Open(normalZip, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry e1 = archive.CreateEntry("Win_Condition/Autoruns64.exe");
                    using (var w = new StreamWriter(e1.Open())) w.Write("autoruns");
                    ZipArchiveEntry e2 = archive.CreateEntry("Win_Condition/Niche/Procmon64.exe");
                    using (var w = new StreamWriter(e2.Open())) w.Write("procmon");
                }

                string extractRoot = Path.Combine(dir, "out");
                int count = ToolDownloader.ExtractZipArchiveSafely(normalZip, extractRoot, true);
                Assert(count == 2, "Expected 2 extracted files.");
                Assert(File.Exists(Path.Combine(extractRoot, "Autoruns64.exe")), "Top-level directory was not stripped.");
                Assert(File.Exists(Path.Combine(extractRoot, "Niche", "Procmon64.exe")), "Subfolder structure missing.");

                string evilZip = Path.Combine(dir, "evil.zip");
                using (var archive = ZipFile.Open(evilZip, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry bad = archive.CreateEntry("../../outside.txt");
                    using (var w = new StreamWriter(bad.Open())) w.Write("bad");
                }

                bool blocked = false;
                try
                {
                    ToolDownloader.ExtractZipArchiveSafely(evilZip, Path.Combine(dir, "safe"), false);
                }
                catch (InvalidDataException)
                {
                    blocked = true;
                }
                Assert(blocked, "ZipSlip path traversal should be rejected.");
            }
            finally
            {
                DeleteTempDir(dir);
            }
        }

        private static void TestToolkitModule()
        {
            string dir = CreateTempDir();
            try
            {
                var paths = new AppPaths(Path.Combine(dir, "data"));
                var audit = new AuditTrailService(paths, "TESTHOST");
                var toolkit = new ToolkitModule(audit);
                toolkit.RootDir = Path.Combine(dir, "Win_Condition");
                Directory.CreateDirectory(toolkit.RootDir);

                ToolsManifest manifest = toolkit.GetManifest();
                Assert(manifest.tools.Count == 27, "Expected 27 tools in baseline manifest, found " + manifest.tools.Count);
                Assert(manifest.packs.Any(p => p.id == "triage-pack"), "Missing triage-pack.");

                File.WriteAllText(Path.Combine(toolkit.RootDir, "Autoruns64.exe"), "mock");
                IList<ToolStatusItem> statuses = toolkit.GetToolStatuses();
                ToolStatusItem autoruns = statuses.First(s => s.Entry.id == "autoruns64");
                Assert(autoruns.IsInstalled, "Expected Autoruns64.exe to be detected as installed.");

                BundlePresenceReport partialPresence = toolkit.InspectBundlePresence("win-condition-full");
                Assert(partialPresence.HasAnyExistingContent, "Expected partial Win_Condition presence.");
                Assert(!partialPresence.IsComplete, "Partial folder should not be marked complete.");

                // Verify CLI tool (psexec64) drops into an interactive PowerShell shell in its directory.
                string nicheDir = Path.Combine(toolkit.RootDir, "Niche");
                Directory.CreateDirectory(nicheDir);
                string psexecPath = Path.Combine(nicheDir, "PsExec64.exe");
                File.WriteAllText(psexecPath, "mock");
                ToolEntry psexec = manifest.tools.First(t => t.id == "psexec64");
                Assert(psexec.isCli, "Expected psexec64 to be marked isCli.");
                System.Diagnostics.ProcessStartInfo psi = toolkit.BuildLaunchStartInfo(psexec, psexecPath, true);
                Assert(psi.FileName.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase), "CLI tool should open powershell shell.");
                Assert(psi.Arguments.Contains("-NoExit"), "CLI shell should stay open with -NoExit.");
                Assert(psi.Arguments.Contains(nicheDir), "CLI shell should set location and PATH to tool folder.");
                Assert(psi.Verb == "runas", "Admin launch should set Verb=runas.");

                // Verify complete bundle detection when all bundle tools exist.
                foreach (ToolEntry t in manifest.tools.Where(x => x.archiveBundleId == "win-condition-full"))
                {
                    string target = toolkit.ResolveDestinationPath(t);
                    Directory.CreateDirectory(Path.GetDirectoryName(target));
                    File.WriteAllText(target, "mock");
                }
                BundlePresenceReport fullPresence = toolkit.InspectBundlePresence("win-condition-full");
                Assert(fullPresence.IsComplete, "Expected full Win_Condition presence to report complete.");
            }
            finally
            {
                DeleteTempDir(dir);
            }
        }

        private static void TestScriptsExecution()
        {
            string dir = CreateTempDir();
            try
            {
                var paths = new AppPaths(Path.Combine(dir, "data"));
                var audit = new AuditTrailService(paths, "TESTHOST");
                var scripts = new ScriptsModule(paths, audit);

                IList<ScriptDefinition> list = scripts.GetScripts();
                Assert(list.Any(s => s.Id == "builtin-shieldsup"), "Missing embedded Shieldsup.ps1.");
                Assert(list.Any(s => s.Id == "builtin-wirewall"), "Missing embedded wirewall.ps1.");

                string testPs1 = Path.Combine(dir, "hello.ps1");
                File.WriteAllText(testPs1, "param([string]$Word = 'OK')\nWrite-Output ('WINCENTER_PS_' + $Word)");
                ScriptDefinition added = scripts.AddLocalScript(testPs1);
                Assert(added.ParameterNames.Contains("Word"), "Expected parameter 'Word'.");

                // Reload must retain externally added local scripts and re-read updates from disk.
                File.WriteAllText(testPs1, "param([string]$Word = 'OK')\nWrite-Output ('WINCENTER_PS_RELOADED_' + $Word)");
                scripts.Reload();
                ScriptDefinition reloaded = scripts.GetScripts().FirstOrDefault(s => s.Id == added.Id);
                Assert(reloaded != null, "Added local script disappeared after Reload().");
                Assert(reloaded.Content.Contains("WINCENTER_PS_RELOADED_"), "Reload() did not refresh script content.");

                // A fresh ScriptsModule instance against the same AppPaths should also restore the persisted local script.
                var freshScripts = new ScriptsModule(paths, audit);
                Assert(freshScripts.GetScripts().Any(s => s.Id == added.Id), "Local script was not persisted across reloads/sessions.");

                ScriptExecutionResult result = scripts.ExecuteAsync(
                    reloaded,
                    ScriptElevation.CurrentUser,
                    "-Word VERIFIED",
                    null,
                    CancellationToken.None).GetAwaiter().GetResult();

                Assert(result.Succeeded, "Expected test script to succeed, exit code " + result.ExitCode);
                Assert(result.Output.Contains("WINCENTER_PS_RELOADED_VERIFIED"), "Expected script output missing: " + result.Output);
                Assert(audit.ReadRecent(5).Count == 1, "Expected execution to be recorded in AuditTrail.");
            }
            finally
            {
                DeleteTempDir(dir);
            }
        }

        private static void TestHostOsNormalization()
        {
            Assert(
                HostProbeEngine.NormalizeOsDisplayName("Windows 10 Home", "26200", "25H2") == "Windows 11 Home 25H2",
                "Expected Windows 10 Home build 26200 to normalize to Windows 11 Home 25H2.");

            Assert(
                HostProbeEngine.NormalizeOsDisplayName("Microsoft Windows 11 Pro", "26100", "24H2") == "Microsoft Windows 11 Pro 24H2",
                "Expected Windows 11 Pro caption to append DisplayVersion.");

            Assert(
                HostProbeEngine.NormalizeOsDisplayName("Windows Server 2022 Standard", "20348", "21H2") == "Windows Server 2022 Standard 21H2",
                "Server name should never be rewritten to Windows 11.");

            Assert(
                HostProbeEngine.NormalizeOsDisplayName("Windows 10 Enterprise", "19045", "22H2") == "Windows 10 Enterprise 22H2",
                "Build 19045 must stay Windows 10.");
        }

        private static void TestFileTrustHelper()
        {
            string cmdPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
            FileTrustAssessment signed = FileTrustHelper.AssessCommandString("\"" + cmdPath + "\" /c echo ok");
            Assert(signed.FileExists, "Expected cmd.exe to exist.");
            Assert(signed.SignatureStatus == SignatureStatus.SignedTrusted, "Expected cmd.exe to be SignedTrusted, got " + signed.SignatureStatus);

            FileTrustAssessment suspicious = FileTrustHelper.AssessCommandString(@"C:\Users\Public\evil.exe -enc SQBFAFgA");
            Assert(suspicious.HasSuspiciousIndicator, "Expected suspicious indicator flag.");
            Assert(suspicious.SignatureStatus == SignatureStatus.MissingFile, "Expected missing file status.");
        }

        private static void TestRegistryInspectorAndDiff()
        {
            string dir = CreateTempDir();
            string tempRegSubKey = @"Software\WinCenterTest_" + Guid.NewGuid().ToString("N");
            try
            {
                var inspector = new RegistryInspector();
                RegistryKeyInspection ntInfo = inspector.InspectKey("HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", RegistryView.Registry64);
                Assert(ntInfo.Exists && !ntInfo.AccessDenied, "Expected CurrentVersion key to be readable.");
                Assert(ntInfo.Values.Any(v => v.Name.Equals("CurrentBuildNumber", StringComparison.OrdinalIgnoreCase)),
                    "Expected CurrentBuildNumber value.");

                using (RegistryKey root = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(tempRegSubKey))
                using (RegistryKey child = root.CreateSubKey("NotepadTest"))
                {
                    root.SetValue("RunEntry", @"C:\Users\Public\bad.exe");
                    child.SetValue("Debugger", @"C:\Temp\hijack.exe");
                }

                var config = new RegistryHotspotConfig
                {
                    hotspots = new List<RegistryHotspotRule>
                    {
                        new RegistryHotspotRule
                        {
                            id = "test-hotspot",
                            name = "Test Hotspot",
                            category = "IFEO",
                            hive = "HKCU",
                            subKey = tempRegSubKey,
                            includeSubKeys = true,
                            checkBothViews = false,
                            inspectBinaryValues = true
                        }
                    }
                };

                IList<RegistryHotspotFinding> findings = inspector.ScanHotspots(config, true, false, null);
                Assert(findings.Any(f => f.ValueName == "Debugger" && f.Risk == "Critical"),
                    "Expected Critical Debugger IFEO finding in test subtree.");

                IList<RegistryHotspotFinding> searchHits = inspector.Search("HKCU", tempRegSubKey, RegistryView.Registry64, "hijack", 20, CancellationToken.None);
                Assert(searchHits.Count == 1, "Expected 1 search hit for 'hijack'.");

                string regBackup = inspector.ExportKeyRegBackup("HKCU", tempRegSubKey, RegistryView.Registry64, dir);
                Assert(File.Exists(regBackup), "Expected .reg backup file.");
                string regText = File.ReadAllText(regBackup, Encoding.Unicode);
                Assert(regText.Contains("Windows Registry Editor Version 5.00"), "Invalid .reg backup header.");

                RegistrySnapshot snap1 = inspector.CaptureHotspotSnapshot(config, "TESTHOST");
                using (RegistryKey root = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(tempRegSubKey, true))
                {
                    root.SetValue("RunEntry", @"C:\Windows\System32\cmd.exe");
                    root.SetValue("ExtraValue", "new-entry");
                }
                RegistrySnapshot snap2 = inspector.CaptureHotspotSnapshot(config, "TESTHOST");
                IList<RegistryDiffItem> diffs = RegistryInspector.DiffSnapshots(snap1, snap2);
                Assert(diffs.Any(d => d.Kind == RegistryDiffKind.Modified && d.ValueName == "RunEntry"), "Expected Modified diff.");
                Assert(diffs.Any(d => d.Kind == RegistryDiffKind.Added && d.ValueName == "ExtraValue"), "Expected Added diff.");
            }
            finally
            {
                try { Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(tempRegSubKey, false); } catch { }
                DeleteTempDir(dir);
            }
        }

        private static void TestDefenderAuditor()
        {
            string dir = CreateTempDir();
            try
            {
                var paths = new AppPaths(dir);
                var audit = new AuditTrailService(paths, "TESTHOST");
                var snapshots = new SnapshotManager(paths);
                var defender = new DefenderModule(audit, snapshots);

                DefenderAuditReport report = defender.RunAudit();
                Assert(report.Findings.Any(f => f.Layer == "Service"), "Expected Defender service checks.");
                Assert(report.Findings.Any(f => f.Layer == "PolicyRegistry"), "Expected PolicyRegistry checks.");
                Assert(report.Findings.Any(f => f.Layer == "TamperProtection"), "Expected TamperProtection check.");

                Assert(DefenderAuditor.IsHighRiskExclusion("Paths", @"C:\"), "Root drive exclusion should be flagged high risk.");
                Assert(DefenderAuditor.IsHighRiskExclusion("Extensions", ".exe"), ".exe exclusion should be flagged high risk.");
                Assert(!DefenderAuditor.IsHighRiskExclusion("Paths", @"D:\ScoringApp\Data"), "Normal scoped folder should not be high risk.");

                const string healthySddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)";
                const string tamperedSddl = "D:(D;;WP;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;SY)";
                Assert(!DefenderAuditor.IsServiceSddlTampered(healthySddl), "Healthy SDDL flagged as tampered.");
                Assert(DefenderAuditor.IsServiceSddlTampered(tamperedSddl), "Tampered SDDL denying Administrators not detected.");
            }
            finally
            {
                DeleteTempDir(dir);
            }
        }

        private static void TestStreamingProcessRunner()
        {
            var lines = new List<string>();
            string fullOut;
            int exitCode = DefenderRemediator.RunProcessStreaming(
                "cmd.exe",
                "/c echo STREAM_LINE_1 && echo STREAM_ERR_1 1>&2 && echo STREAM_LINE_2",
                line => { lock (lines) { lines.Add(line); } },
                CancellationToken.None,
                out fullOut);

            Assert(exitCode == 0, "Expected exitCode 0, got " + exitCode);
            Assert(lines.Any(l => l.Contains("STREAM_LINE_1")), "Missing streamed stdout line 1.");
            Assert(lines.Any(l => l.Contains("[STDERR]") && l.Contains("STREAM_ERR_1")), "Missing streamed stderr line.");
            Assert(fullOut.Contains("STREAM_LINE_2"), "Missing line 2 in captured full output.");

            bool cancelled = false;
            using (var cts = new CancellationTokenSource(200))
            {
                try
                {
                    string unused;
                    DefenderRemediator.RunProcessStreaming(
                        "powershell.exe",
                        "-NoProfile -Command \"Start-Sleep -Seconds 30\"",
                        null,
                        cts.Token,
                        out unused);
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                }
            }
            Assert(cancelled, "Expected OperationCanceledException when process cancellation requested.");
        }

        private static void TestCliCommands()
        {
            string dir = CreateTempDir();
            try
            {
                var session = new WinCenterSession(new AppPaths(dir));
                Assert(CliApplication.RunWithSession(session, new[] { "--help" }) == 0, "--help failed.");
                Assert(CliApplication.RunWithSession(session, new[] { "info" }) == 0, "info failed.");
                Assert(CliApplication.RunWithSession(session, new[] { "scripts", "list" }) == 0, "scripts list failed.");
                Assert(CliApplication.RunWithSession(session, new[] { "tools", "list" }) == 0, "tools list failed.");
                Assert(CliApplication.RunWithSession(session, new[] { "audit", "defender" }) == 0, "audit defender failed.");
                Assert(CliApplication.RunWithSession(session, new[] { "audit", "registry", "--hotspots", "--category", "Policies" }) == 0, "audit registry failed.");
                Assert(CliApplication.RunWithSession(session, new[] { "unknown-cmd" }) == 2, "Expected exit code 2 for unknown command.");
            }
            finally
            {
                DeleteTempDir(dir);
            }
        }
    }
}
