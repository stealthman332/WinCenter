using System;
using System.IO;
using WinCenter.Core.Runtime;

namespace WinCenter.Core.Logging
{
    /// <summary>
    /// Creates timestamped local backup directories and file copies prior to system mutations.
    /// </summary>
    public sealed class SnapshotManager
    {
        private readonly AppPaths _paths;

        public SnapshotManager(AppPaths paths)
        {
            _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        }

        public string CreateBackupDirectory(string category)
        {
            _paths.EnsureDirectories();
            string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss");
            string safeCategory = string.IsNullOrWhiteSpace(category) ? "general" : category.Trim();
            foreach (char c in Path.GetInvalidFileNameChars())
            {
                safeCategory = safeCategory.Replace(c, '_');
            }

            string dir = Path.Combine(_paths.BackupsDirectory, stamp + "-" + safeCategory);
            Directory.CreateDirectory(dir);
            return dir;
        }

        public string BackupFile(string sourcePath, string category)
        {
            if (string.IsNullOrWhiteSpace(sourcePath) || !File.Exists(sourcePath))
            {
                return null;
            }

            string backupDir = CreateBackupDirectory(category);
            string destPath = Path.Combine(backupDir, Path.GetFileName(sourcePath));
            File.Copy(sourcePath, destPath, true);
            return destPath;
        }
    }
}
