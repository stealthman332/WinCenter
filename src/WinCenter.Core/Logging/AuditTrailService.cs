using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using WinCenter.Core.Host;
using WinCenter.Core.Runtime;
using WinCenter.Core.Security;

namespace WinCenter.Core.Logging
{
    /// <summary>
    /// Appends local JSONL and Markdown incident action logs for every WinCenter audit or change.
    /// </summary>
    public sealed class AuditTrailService
    {
        private readonly object _sync = new object();
        private readonly AppPaths _paths;
        private readonly string _hostname;

        public AuditTrailService(AppPaths paths, string hostname = null)
        {
            _paths = paths ?? throw new ArgumentNullException(nameof(paths));
            _hostname = string.IsNullOrWhiteSpace(hostname) ? Environment.MachineName : hostname;
        }

        public string GetJsonLogPath()
        {
            return Path.Combine(_paths.LogsDirectory, "actions-" + SanitizeFilePart(_hostname) + ".jsonl");
        }

        public string GetMarkdownLogPath()
        {
            return Path.Combine(_paths.LogsDirectory, "actions-" + SanitizeFilePart(_hostname) + ".md");
        }

        public AuditRecord Record(string module, string action, string target, string status, string details)
        {
            var entry = new AuditRecord
            {
                TimestampUtc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                Hostname = _hostname,
                User = PrivilegeManager.GetCurrentUserName(),
                PrivilegeTier = PrivilegeManager.GetCurrentTier().ToString(),
                Module = module ?? "Core",
                Action = action ?? string.Empty,
                Target = target ?? string.Empty,
                Status = status ?? "Unknown",
                Details = details ?? string.Empty
            };

            lock (_sync)
            {
                _paths.EnsureDirectories();
                File.AppendAllText(GetJsonLogPath(), JsonHelper.Serialize(entry) + Environment.NewLine, Encoding.UTF8);

                string mdPath = GetMarkdownLogPath();
                if (!File.Exists(mdPath))
                {
                    var header = new StringBuilder();
                    header.AppendLine("# WinCenter Action Log (" + _hostname + ")");
                    header.AppendLine();
                    header.AppendLine("| Timestamp (UTC) | User | Tier | Module | Action | Target | Status | Details |");
                    header.AppendLine("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
                    File.WriteAllText(mdPath, header.ToString(), Encoding.UTF8);
                }

                string row = string.Format(
                    "| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} |",
                    EscapeCell(entry.TimestampUtc),
                    EscapeCell(entry.User),
                    EscapeCell(entry.PrivilegeTier),
                    EscapeCell(entry.Module),
                    EscapeCell(entry.Action),
                    EscapeCell(entry.Target),
                    EscapeCell(entry.Status),
                    EscapeCell(entry.Details));

                File.AppendAllText(mdPath, row + Environment.NewLine, Encoding.UTF8);
            }

            return entry;
        }

        public IList<AuditRecord> ReadRecent(int maxCount = 50)
        {
            var results = new List<AuditRecord>();
            string path = GetJsonLogPath();

            lock (_sync)
            {
                if (!File.Exists(path))
                {
                    return results;
                }

                string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                int start = Math.Max(0, lines.Length - maxCount);
                for (int i = lines.Length - 1; i >= start; i--)
                {
                    if (string.IsNullOrWhiteSpace(lines[i]))
                    {
                        continue;
                    }

                    try
                    {
                        AuditRecord record = JsonHelper.Deserialize<AuditRecord>(lines[i]);
                        if (record != null)
                        {
                            results.Add(record);
                        }
                    }
                    catch
                    {
                        // Skip malformed lines without breaking log display.
                    }
                }
            }

            return results;
        }

        private static string EscapeCell(string value)
        {
            return (value ?? string.Empty)
                .Replace("\r", " ")
                .Replace("\n", " ")
                .Replace("|", "\\|");
        }

        private static string SanitizeFilePart(string value)
        {
            foreach (char c in Path.GetInvalidFileNameChars())
            {
                value = value.Replace(c, '_');
            }
            return value;
        }
    }
}
