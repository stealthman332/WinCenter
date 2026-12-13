using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Core.Runtime;
using WinCenter.Core.Tools;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Internal;

namespace WinCenter.Modules.Toolkit
{
    public sealed class ToolStatusItem
    {
        public ToolEntry Entry { get; set; }
        public bool IsInstalled { get; set; }
        public string ResolvedPath { get; set; }
        public string DeliveryMethod { get; set; }
    }

    public sealed class BundlePresenceReport
    {
        public string BundleId { get; set; }
        public string TargetDir { get; set; }
        public bool DirectoryExists { get; set; }
        public int InstalledToolCount { get; set; }
        public int TotalToolCount { get; set; }
        public bool HasOtherFiles { get; set; }

        public bool IsComplete
        {
            get { return TotalToolCount > 0 && InstalledToolCount >= TotalToolCount; }
        }

        public bool HasAnyExistingContent
        {
            get { return InstalledToolCount > 0 || HasOtherFiles; }
        }
    }

    /// <summary>
    /// Manages Win_Condition and jj.exe download modes (full bundle, triage pack, or single tool) and launching.
    /// </summary>
    public sealed class ToolkitModule : IToolModule
    {
        private readonly AuditTrailService _auditTrail;
        private readonly ToolDownloader _downloader = new ToolDownloader();
        private readonly ToolsManifest _manifest;

        public string Id { get { return "toolkit"; } }
        public string DisplayName { get { return "Toolkit & Resources"; } }
        public string Description { get { return "Download full Win_Condition, lightweight packs, or individual tools and jj.exe."; } }
        public int SortOrder { get { return 20; } }

        public string RootDir { get; set; }

        public ToolkitModule(AuditTrailService auditTrail, string manifestJsonOverride = null)
        {
            _auditTrail = auditTrail ?? throw new ArgumentNullException(nameof(auditTrail));
            string json = string.IsNullOrWhiteSpace(manifestJsonOverride)
                ? EmbeddedAssets.ReadText("WinCenter.Modules.Assets.tools-manifest.json")
                : manifestJsonOverride;

            _manifest = JsonHelper.Deserialize<ToolsManifest>(json) ?? new ToolsManifest();
            RootDir = string.IsNullOrWhiteSpace(_manifest.defaultRootDir) ? @"C:\Win_Condition" : _manifest.defaultRootDir;
        }

        public bool CanActivate(HostContext context)
        {
            return true;
        }

        public ToolsManifest GetManifest()
        {
            return _manifest;
        }

        public IList<ToolStatusItem> GetToolStatuses()
        {
            var items = new List<ToolStatusItem>(_manifest.tools.Count);
            foreach (ToolEntry tool in _manifest.tools)
            {
                string resolved = ResolveInstalledPath(tool);
                string method = !string.IsNullOrWhiteSpace(tool.downloadUrl)
                    ? "Direct URL"
                    : (!string.IsNullOrWhiteSpace(tool.archiveBundleId) ? "Selective Zip" : "Manual");

                items.Add(new ToolStatusItem
                {
                    Entry = tool,
                    IsInstalled = resolved != null,
                    ResolvedPath = resolved,
                    DeliveryMethod = method
                });
            }
            return items;
        }

        public string ResolveDestinationPath(ToolEntry tool)
        {
            if (tool == null)
            {
                throw new ArgumentNullException(nameof(tool));
            }

            if (!string.IsNullOrWhiteSpace(tool.absoluteTargetPath))
            {
                return tool.absoluteTargetPath;
            }

            string rel = (tool.relativePath ?? tool.id).Replace('/', Path.DirectorySeparatorChar);
            return Path.Combine(RootDir, rel);
        }

        public string ResolveInstalledPath(ToolEntry tool)
        {
            if (tool == null)
            {
                return null;
            }

            if (!string.IsNullOrWhiteSpace(tool.absoluteTargetPath) && File.Exists(tool.absoluteTargetPath))
            {
                return tool.absoluteTargetPath;
            }

            string rel = (tool.relativePath ?? string.Empty).Replace('/', Path.DirectorySeparatorChar);
            if (!string.IsNullOrEmpty(rel))
            {
                string rootCandidate = Path.Combine(RootDir, rel);
                if (File.Exists(rootCandidate))
                {
                    return rootCandidate;
                }
            }

            if (tool.id.Equals("jj-cli", StringComparison.OrdinalIgnoreCase))
            {
                return HostProbeEngine.FindExecutableInPathOrSystem32("jj.exe");
            }

            return null;
        }

        public async Task<string> FetchSingleToolAsync(
            string toolId,
            IProgress<DownloadProgressInfo> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            ToolEntry tool = _manifest.tools.FirstOrDefault(t =>
                t.id.Equals(toolId, StringComparison.OrdinalIgnoreCase));
            if (tool == null)
            {
                throw new ArgumentException("Unknown tool id: " + toolId, nameof(toolId));
            }

            string destination = ResolveDestinationPath(tool);
            try
            {
                if (!string.IsNullOrWhiteSpace(tool.downloadUrl))
                {
                    await _downloader.DownloadFileAsync(
                        tool.downloadUrl,
                        destination,
                        tool.sha256,
                        progress,
                        cancellationToken).ConfigureAwait(false);
                }
                else if (!string.IsNullOrWhiteSpace(tool.archiveBundleId))
                {
                    BundleEntry bundle = _manifest.bundles.FirstOrDefault(b =>
                        b.id.Equals(tool.archiveBundleId, StringComparison.OrdinalIgnoreCase));
                    if (bundle == null)
                    {
                        throw new InvalidOperationException("Referenced archive bundle not found: " + tool.archiveBundleId);
                    }

                    await _downloader.DownloadSingleFromBundleAsync(
                        bundle,
                        tool,
                        destination,
                        progress,
                        cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    throw new InvalidOperationException("Tool has neither downloadUrl nor archiveBundleId: " + tool.id);
                }

                _auditTrail.Record("Toolkit", "FetchTool", tool.id, "Success", "Saved to " + destination);
                return destination;
            }
            catch (Exception ex)
            {
                _auditTrail.Record("Toolkit", "FetchTool", tool.id, "Failed", ex.Message);
                throw;
            }
        }

        public async Task<int> FetchPackAsync(
            string packId,
            IProgress<DownloadProgressInfo> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            PackEntry pack = _manifest.packs.FirstOrDefault(p =>
                p.id.Equals(packId, StringComparison.OrdinalIgnoreCase));
            if (pack == null)
            {
                throw new ArgumentException("Unknown pack id: " + packId, nameof(packId));
            }

            int fetched = 0;
            foreach (string toolId in pack.toolIds)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ToolEntry tool = _manifest.tools.FirstOrDefault(t => t.id.Equals(toolId, StringComparison.OrdinalIgnoreCase));
                if (tool == null)
                {
                    continue;
                }

                if (ResolveInstalledPath(tool) != null)
                {
                    continue;
                }

                await FetchSingleToolAsync(toolId, progress, cancellationToken).ConfigureAwait(false);
                fetched++;
            }

            _auditTrail.Record("Toolkit", "FetchPack", pack.id, "Success", string.Format("Fetched {0} missing tool(s)", fetched));
            return fetched;
        }

        public BundlePresenceReport InspectBundlePresence(string bundleId = "win-condition-full")
        {
            BundleEntry bundle = _manifest.bundles.FirstOrDefault(b =>
                b.id.Equals(bundleId, StringComparison.OrdinalIgnoreCase));
            string targetDir = !string.IsNullOrWhiteSpace(RootDir)
                ? RootDir
                : (bundle != null ? bundle.targetDir : @"C:\Win_Condition");

            List<ToolEntry> bundleTools = _manifest.tools
                .Where(t => string.Equals(t.archiveBundleId, bundleId, StringComparison.OrdinalIgnoreCase))
                .ToList();

            int installed = 0;
            foreach (ToolEntry tool in bundleTools)
            {
                if (ResolveInstalledPath(tool) != null)
                {
                    installed++;
                }
            }

            bool dirExists = Directory.Exists(targetDir);
            bool hasOtherFiles = false;
            if (dirExists)
            {
                try
                {
                    hasOtherFiles = Directory.EnumerateFileSystemEntries(targetDir).Any();
                }
                catch
                {
                    hasOtherFiles = false;
                }
            }

            return new BundlePresenceReport
            {
                BundleId = bundleId,
                TargetDir = targetDir,
                DirectoryExists = dirExists,
                InstalledToolCount = installed,
                TotalToolCount = bundleTools.Count,
                HasOtherFiles = hasOtherFiles
            };
        }

        public async Task<int> FetchFullBundleAsync(
            string bundleId = "win-condition-full",
            IProgress<DownloadProgressInfo> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            BundleEntry bundle = _manifest.bundles.FirstOrDefault(b =>
                b.id.Equals(bundleId, StringComparison.OrdinalIgnoreCase));
            if (bundle == null)
            {
                throw new ArgumentException("Unknown bundle id: " + bundleId, nameof(bundleId));
            }

            try
            {
                int extracted = await _downloader.DownloadAndExtractBundleAsync(
                    bundle,
                    RootDir,
                    progress,
                    cancellationToken).ConfigureAwait(false);

                _auditTrail.Record("Toolkit", "FetchBundle", bundle.id, "Success",
                    string.Format("Extracted {0} file(s) to {1}", extracted, RootDir));
                return extracted;
            }
            catch (Exception ex)
            {
                _auditTrail.Record("Toolkit", "FetchBundle", bundle.id, "Failed", ex.Message);
                throw;
            }
        }

        public ProcessStartInfo BuildLaunchStartInfo(ToolEntry tool, string path, bool asAdmin)
        {
            if (tool == null)
            {
                throw new ArgumentNullException(nameof(tool));
            }

            string ext = Path.GetExtension(path) ?? string.Empty;

            if (tool.isCli)
            {
                string toolDir = Path.GetDirectoryName(path) ?? RootDir;
                string nicheDir = Path.Combine(RootDir, "Niche");
                string exeName = Path.GetFileName(path);

                string escDir = EscapePowerShellSingleQuoted(toolDir);
                string escRoot = EscapePowerShellSingleQuoted(RootDir);
                string escNiche = EscapePowerShellSingleQuoted(nicheDir);
                string escPath = EscapePowerShellSingleQuoted(path);
                string escName = EscapePowerShellSingleQuoted(tool.name);
                string escExe = EscapePowerShellSingleQuoted(exeName);

                string psCommand =
                    "Set-Location -LiteralPath '" + escDir + "'; " +
                    "$extra = @('" + escDir + "','" + escRoot + "','" + escNiche + "') | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique; " +
                    "$env:PATH = (($extra -join ';') + ';' + $env:PATH); " +
                    "Write-Host ('WinCenter CLI Shell - ' + '" + escName + "' + ' (' + '" + escPath + "' + ')') -ForegroundColor Cyan; " +
                    "Write-Host ('Working directory: ' + (Get-Location).Path + ' | Run: .\\' + '" + escExe + "' + ' or ' + '" + escExe + "') -ForegroundColor Gray";

                if (!string.IsNullOrWhiteSpace(tool.defaultLaunchArgs))
                {
                    psCommand += "; & '" + escPath + "' " + tool.defaultLaunchArgs.Trim();
                }

                return new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = "-NoExit -NoProfile -ExecutionPolicy Bypass -Command \"" + psCommand.Replace("\"", "\\\"") + "\"",
                    WorkingDirectory = toolDir,
                    UseShellExecute = true,
                    Verb = asAdmin ? "runas" : string.Empty
                };
            }

            if (ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessStartInfo
                {
                    FileName = "powershell.exe",
                    Arguments = "-NoExit -NoProfile -ExecutionPolicy Bypass -File \"" + path + "\"",
                    UseShellExecute = true,
                    Verb = asAdmin ? "runas" : string.Empty
                };
            }

            if (ext.Equals(".msi", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessStartInfo
                {
                    FileName = "msiexec.exe",
                    Arguments = "/i \"" + path + "\"",
                    UseShellExecute = true,
                    Verb = asAdmin ? "runas" : string.Empty
                };
            }

            if (ext.Equals(".zip", StringComparison.OrdinalIgnoreCase))
            {
                return new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = "/select,\"" + path + "\"",
                    UseShellExecute = true
                };
            }

            return new ProcessStartInfo
            {
                FileName = path,
                Arguments = tool.defaultLaunchArgs ?? string.Empty,
                WorkingDirectory = Path.GetDirectoryName(path) ?? RootDir,
                UseShellExecute = true,
                Verb = asAdmin ? "runas" : string.Empty
            };
        }

        public void LaunchTool(string toolId, bool asAdmin)
        {
            ToolEntry tool = _manifest.tools.FirstOrDefault(t =>
                t.id.Equals(toolId, StringComparison.OrdinalIgnoreCase));
            if (tool == null)
            {
                throw new ArgumentException("Unknown tool id: " + toolId, nameof(toolId));
            }

            string path = ResolveInstalledPath(tool);
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                throw new FileNotFoundException("Tool is not installed locally: " + tool.name, tool.relativePath);
            }

            ProcessStartInfo startInfo = BuildLaunchStartInfo(tool, path, asAdmin);
            Process.Start(startInfo);
            _auditTrail.Record("Toolkit", "LaunchTool", tool.id, "Launched", "Path=" + path + "; Admin=" + asAdmin);
        }

        private static string EscapePowerShellSingleQuoted(string value)
        {
            return (value ?? string.Empty).Replace("'", "''");
        }
    }
}
