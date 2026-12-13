using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Core.Runtime;
using WinCenter.Core.Scripts;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Internal;

namespace WinCenter.Modules.Scripts
{
    /// <summary>
    /// Manages bundled baseline scripts and local user scripts with privilege selection and audit logging.
    /// </summary>
    public sealed class ScriptsModule : IToolModule
    {
        private readonly AppPaths _paths;
        private readonly AuditTrailService _auditTrail;
        private readonly PowerShellRunner _runner = new PowerShellRunner();
        private readonly List<ScriptDefinition> _scripts = new List<ScriptDefinition>();
        private readonly List<string> _externalScriptPaths = new List<string>();
        private bool _loadedExternalRegistry;

        public string Id { get { return "scripts"; } }
        public string DisplayName { get { return "PowerShell Scripts"; } }
        public string Description { get { return "Run bundled baseline and local PowerShell scripts as current user or Administrator."; } }
        public int SortOrder { get { return 10; } }

        public ScriptsModule(AppPaths paths, AuditTrailService auditTrail)
        {
            _paths = paths ?? throw new ArgumentNullException(nameof(paths));
            _auditTrail = auditTrail ?? throw new ArgumentNullException(nameof(auditTrail));
            Reload();
        }

        public bool CanActivate(HostContext context)
        {
            return true;
        }

        public IList<ScriptDefinition> GetScripts()
        {
            return _scripts.AsReadOnly();
        }

        public ScriptDefinition FindByIdOrName(string query)
        {
            if (string.IsNullOrWhiteSpace(query))
            {
                return null;
            }

            string trimmed = query.Trim();
            foreach (ScriptDefinition s in _scripts)
            {
                if (s.Id.Equals(trimmed, StringComparison.OrdinalIgnoreCase) ||
                    s.Name.Equals(trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    return s;
                }
            }

            if (File.Exists(trimmed))
            {
                return LoadFromFile(trimmed);
            }

            return null;
        }

        public void Reload()
        {
            if (!_loadedExternalRegistry)
            {
                LoadPersistedExternalPaths();
                _loadedExternalRegistry = true;
            }

            _scripts.Clear();
            LoadEmbeddedScripts();
            LoadLocalScriptsFromDirectory(_paths.ScriptsDirectory);
            LoadExternalLocalScripts();
        }

        public ScriptDefinition AddLocalScript(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            {
                throw new FileNotFoundException("PowerShell script file not found.", filePath);
            }

            string fullPath = Path.GetFullPath(filePath);
            ScriptDefinition existing = _scripts.FirstOrDefault(s =>
                !string.IsNullOrWhiteSpace(s.FilePath) &&
                s.FilePath.Equals(fullPath, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                return existing;
            }

            ScriptDefinition parsed = LoadFromFile(fullPath);
            _scripts.Add(parsed);

            if (!_externalScriptPaths.Any(p => p.Equals(fullPath, StringComparison.OrdinalIgnoreCase)))
            {
                _externalScriptPaths.Add(fullPath);
                SavePersistedExternalPaths();
            }

            return parsed;
        }

        public async Task<ScriptExecutionResult> ExecuteAsync(
            ScriptDefinition script,
            ScriptElevation elevation,
            string rawArguments = null,
            Action<string> onOutputLine = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (script == null)
            {
                throw new ArgumentNullException(nameof(script));
            }

            ScriptExecutionResult result = await _runner.ExecuteAsync(
                script,
                elevation,
                rawArguments,
                onOutputLine,
                cancellationToken).ConfigureAwait(false);

            string status = result.Cancelled ? "Cancelled" : (result.Succeeded ? "Success" : "Failed");
            string details = string.Format(
                "Elevation={0}; ExitCode={1}; Args={2}",
                elevation,
                result.ExitCode,
                string.IsNullOrWhiteSpace(rawArguments) ? "(none)" : rawArguments.Trim());

            _auditTrail.Record("Scripts", "Execute", script.Name, status, details);
            return result;
        }

        private string GetLocalScriptsIndexPath()
        {
            return Path.Combine(_paths.StateDirectory, "local-scripts.json");
        }

        private void LoadPersistedExternalPaths()
        {
            string indexPath = GetLocalScriptsIndexPath();
            if (!File.Exists(indexPath))
            {
                return;
            }

            try
            {
                string json = File.ReadAllText(indexPath, Encoding.UTF8);
                var paths = JsonHelper.Deserialize<List<string>>(json);
                if (paths == null)
                {
                    return;
                }

                foreach (string p in paths)
                {
                    if (!string.IsNullOrWhiteSpace(p) &&
                        !_externalScriptPaths.Any(x => x.Equals(p, StringComparison.OrdinalIgnoreCase)))
                    {
                        _externalScriptPaths.Add(p);
                    }
                }
            }
            catch
            {
                // Ignore corrupt local script index.
            }
        }

        private void SavePersistedExternalPaths()
        {
            try
            {
                _paths.EnsureDirectories();
                File.WriteAllText(
                    GetLocalScriptsIndexPath(),
                    JsonHelper.Serialize(_externalScriptPaths),
                    Encoding.UTF8);
            }
            catch
            {
                // Keep in-memory list even if state persistence is restricted.
            }
        }

        private void LoadEmbeddedScripts()
        {
            AddEmbedded(
                "builtin-shieldsup",
                "Shieldsup.ps1",
                "Security",
                "Baseline Defender, UAC, Windows Update, and LocalAccountTokenFilterPolicy registry restoration.",
                "WinCenter.Modules.Assets.Scripts.Shieldsup.ps1");

            AddEmbedded(
                "builtin-wirewall",
                "wirewall.ps1",
                "Firewall",
                "Default-block Windows Firewall reset and CCDC-* baseline allow-rule configuration.",
                "WinCenter.Modules.Assets.Scripts.wirewall.ps1");
        }

        private void AddEmbedded(string id, string displayName, string category, string description, string resourceName)
        {
            string content = EmbeddedAssets.ReadText(resourceName);
            ScriptDefinition def = ScriptParser.Parse(id, displayName, content, ScriptSourceKind.Embedded);
            if (string.IsNullOrWhiteSpace(def.Description))
            {
                def.Description = description;
            }
            if (def.Category == "Baseline")
            {
                def.Category = category;
            }
            _scripts.Add(def);
        }

        private void LoadLocalScriptsFromDirectory(string directory)
        {
            if (string.IsNullOrWhiteSpace(directory) || !Directory.Exists(directory))
            {
                return;
            }

            foreach (string file in Directory.GetFiles(directory, "*.ps1", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    string fullPath = Path.GetFullPath(file);
                    if (!_scripts.Any(s => !string.IsNullOrWhiteSpace(s.FilePath) &&
                                           s.FilePath.Equals(fullPath, StringComparison.OrdinalIgnoreCase)))
                    {
                        _scripts.Add(LoadFromFile(fullPath));
                    }
                }
                catch
                {
                    // Skip unreadable local script files without blocking startup.
                }
            }
        }

        private void LoadExternalLocalScripts()
        {
            foreach (string path in _externalScriptPaths)
            {
                if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                {
                    continue;
                }

                try
                {
                    string fullPath = Path.GetFullPath(path);
                    if (!_scripts.Any(s => !string.IsNullOrWhiteSpace(s.FilePath) &&
                                           s.FilePath.Equals(fullPath, StringComparison.OrdinalIgnoreCase)))
                    {
                        _scripts.Add(LoadFromFile(fullPath));
                    }
                }
                catch
                {
                    // Skip unreadable files.
                }
            }
        }

        private static ScriptDefinition LoadFromFile(string filePath)
        {
            string fullPath = Path.GetFullPath(filePath);
            string content = File.ReadAllText(fullPath, Encoding.UTF8);
            string id = "local-" + Path.GetFileNameWithoutExtension(fullPath).ToLowerInvariant();
            return ScriptParser.Parse(id, Path.GetFileName(fullPath), content, ScriptSourceKind.LocalFile, fullPath);
        }
    }
}
