using System;
using System.IO;

namespace WinCenter.Core.Runtime
{
    /// <summary>
    /// Resolves local writable storage paths for logs, backups, and state without touching external directories.
    /// </summary>
    public sealed class AppPaths
    {
        public string DataRoot { get; }
        public string LogsDirectory { get; }
        public string BackupsDirectory { get; }
        public string StateDirectory { get; }
        public string ScriptsDirectory { get; }

        public AppPaths(string dataRoot = null)
        {
            DataRoot = string.IsNullOrWhiteSpace(dataRoot) ? ResolveDefaultDataRoot() : dataRoot;
            LogsDirectory = Path.Combine(DataRoot, "logs");
            BackupsDirectory = Path.Combine(DataRoot, "backups");
            StateDirectory = Path.Combine(DataRoot, "state");
            ScriptsDirectory = Path.Combine(DataRoot, "scripts");
        }

        public void EnsureDirectories()
        {
            Directory.CreateDirectory(DataRoot);
            Directory.CreateDirectory(LogsDirectory);
            Directory.CreateDirectory(BackupsDirectory);
            Directory.CreateDirectory(StateDirectory);
            Directory.CreateDirectory(ScriptsDirectory);
        }

        private static string ResolveDefaultDataRoot()
        {
            string programData = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "WinCenter");

            if (CanUseDataRoot(programData))
            {
                return programData;
            }

            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WinCenter");
        }

        private static bool CanUseDataRoot(string root)
        {
            if (!CanWriteDirectory(root) ||
                !CanWriteDirectory(Path.Combine(root, "logs")) ||
                !CanWriteDirectory(Path.Combine(root, "state")))
            {
                return false;
            }

            // If an elevated session previously created log files in ProgramData,
            // verify the current user also has append access before selecting ProgramData.
            string logsDir = Path.Combine(root, "logs");
            try
            {
                foreach (string existingLog in Directory.GetFiles(logsDir, "actions-*.*"))
                {
                    using (new FileStream(existingLog, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
                    {
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool CanWriteDirectory(string path)
        {
            try
            {
                Directory.CreateDirectory(path);
                string probeFile = Path.Combine(path, ".write_" + Guid.NewGuid().ToString("N"));
                File.WriteAllText(probeFile, string.Empty);
                File.Delete(probeFile);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
