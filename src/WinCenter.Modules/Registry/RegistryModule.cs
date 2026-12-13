using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Core.Registry;
using WinCenter.Core.Runtime;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Internal;

namespace WinCenter.Modules.Registry
{
    /// <summary>
    /// Provides dynamic Registry hotspot scanning, hive browsing, ACL recovery, and baseline snapshot diffing.
    /// </summary>
    public sealed class RegistryModule : IToolModule
    {
        private readonly AppPaths _paths;
        private readonly AuditTrailService _auditTrail;
        private readonly SnapshotManager _snapshots;
        private readonly RegistryInspector _inspector = new RegistryInspector();
        private readonly RegistryHotspotConfig _config;

        public string Id { get { return "registry"; } }
        public string DisplayName { get { return "Registry Inspector"; } }
        public string Description { get { return "Browse security hotspots, inspect binary trust and key ACLs, and diff baseline snapshots."; } }
        public int SortOrder { get { return 40; } }

        public RegistryModule(
            AppPaths paths,
            AuditTrailService auditTrail,
            SnapshotManager snapshots,
            string hotspotsJsonOverride = null)
        {
            _paths = paths ?? throw new ArgumentNullException(nameof(paths));
            _auditTrail = auditTrail ?? throw new ArgumentNullException(nameof(auditTrail));
            _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));

            string json = string.IsNullOrWhiteSpace(hotspotsJsonOverride)
                ? EmbeddedAssets.ReadText("WinCenter.Modules.Assets.Rules.registry-hotspots.json")
                : hotspotsJsonOverride;

            _config = JsonHelper.Deserialize<RegistryHotspotConfig>(json) ?? new RegistryHotspotConfig();
        }

        public bool CanActivate(HostContext context)
        {
            return true;
        }

        public RegistryHotspotConfig GetConfig()
        {
            return _config;
        }

        public IList<RegistryHotspotFinding> ScanHotspots(
            bool include64Bit = true,
            bool include32Bit = true,
            string categoryFilter = null)
        {
            IList<RegistryHotspotFinding> findings = _inspector.ScanHotspots(_config, include64Bit, include32Bit, categoryFilter);
            int critical = 0;
            int warning = 0;
            foreach (RegistryHotspotFinding f in findings)
            {
                if (f.Risk == "Critical") critical++;
                else if (f.Risk == "Warning") warning++;
            }

            _auditTrail.Record(
                "Registry",
                "ScanHotspots",
                categoryFilter ?? "All",
                "Completed",
                string.Format("Items={0}; Critical={1}; Warning={2}", findings.Count, critical, warning));
            return findings;
        }

        public Task<IList<RegistryHotspotFinding>> ScanHotspotsAsync(
            bool include64Bit = true,
            bool include32Bit = true,
            string categoryFilter = null)
        {
            return Task.Run(() => ScanHotspots(include64Bit, include32Bit, categoryFilter));
        }

        public RegistryKeyInspection InspectKey(string hiveName, string subKeyPath, RegistryView view)
        {
            return _inspector.InspectKey(hiveName, subKeyPath, view);
        }

        public Task<IList<RegistryHotspotFinding>> SearchAsync(
            string hiveName,
            string startSubKey,
            RegistryView view,
            string query,
            int maxResults = 200,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            return Task.Run(() => _inspector.Search(hiveName, startSubKey, view, query, maxResults, cancellationToken), cancellationToken);
        }

        public string SaveSnapshot(string filePath = null)
        {
            RegistrySnapshot snap = _inspector.CaptureHotspotSnapshot(_config, Environment.MachineName);
            string dest = string.IsNullOrWhiteSpace(filePath)
                ? Path.Combine(
                    _snapshots.CreateBackupDirectory("reg-snapshot"),
                    "hotspots-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + ".json")
                : filePath;

            string dir = Path.GetDirectoryName(dest);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(dest, JsonHelper.Serialize(snap), Encoding.UTF8);
            _auditTrail.Record("Registry", "SaveSnapshot", dest, "Success", "Entries=" + snap.Entries.Count);
            return dest;
        }

        public IList<RegistryDiffItem> DiffAgainstSnapshotFile(string baselineSnapshotPath)
        {
            if (string.IsNullOrWhiteSpace(baselineSnapshotPath) || !File.Exists(baselineSnapshotPath))
            {
                throw new FileNotFoundException("Baseline snapshot file not found.", baselineSnapshotPath);
            }

            string json = File.ReadAllText(baselineSnapshotPath, Encoding.UTF8);
            RegistrySnapshot baseline = JsonHelper.Deserialize<RegistrySnapshot>(json);
            RegistrySnapshot current = _inspector.CaptureHotspotSnapshot(_config, Environment.MachineName);
            IList<RegistryDiffItem> diffs = RegistryInspector.DiffSnapshots(baseline, current);

            _auditTrail.Record(
                "Registry",
                "DiffSnapshot",
                baselineSnapshotPath,
                "Completed",
                "Differences=" + diffs.Count);
            return diffs;
        }

        public string BackupKeyToReg(string hiveName, string subKeyPath, RegistryView view)
        {
            string backupDir = _snapshots.CreateBackupDirectory("reg-key");
            string path = _inspector.ExportKeyRegBackup(hiveName, subKeyPath, view, backupDir);
            _auditTrail.Record("Registry", "BackupKey", hiveName + "\\" + subKeyPath, path != null ? "Success" : "Missing", path ?? string.Empty);
            return path;
        }

        public bool TakeOwnershipAndRestoreAdminAccess(string hiveName, string subKeyPath, RegistryView view, out string error)
        {
            bool ok = _inspector.TakeOwnershipAndRestoreAdminAccess(hiveName, subKeyPath, view, out error);
            _auditTrail.Record(
                "Registry",
                "RestoreAdminAcl",
                hiveName + "\\" + subKeyPath,
                ok ? "Success" : "Failed",
                error ?? "Restored Administrators ownership and FullControl");
            return ok;
        }
    }
}
