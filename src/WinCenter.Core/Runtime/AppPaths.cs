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

            if (CanWriteDirectory(programData))
            {
                return programData;
            }

            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WinCenter");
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
