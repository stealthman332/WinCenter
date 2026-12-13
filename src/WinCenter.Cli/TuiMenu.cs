using System;
using System.Collections.Generic;
using System.Threading;
using WinCenter.Core.Logging;
using WinCenter.Core.Scripts;
using WinCenter.Core.Tools;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Toolkit;

namespace WinCenter.Cli
{
    /// <summary>
    /// Interactive console menu for Windows Server Core, SSH, and WinRM sessions.
    /// </summary>
    public static class TuiMenu
    {
        public static int Run(WinCenterSession session)
        {
            while (true)
            {
                Console.WriteLine();
                Console.WriteLine("=== WinCenter v0.1.0 (Console / Server Core Mode) ===");
                Console.WriteLine(string.Format("Host: {0} | User: {1} | Tier: {2}",
                    session.Host.Hostname,
                    session.Host.CurrentUser,
                    session.Host.PrivilegeTier));
                Console.WriteLine("1. Host Overview");
                Console.WriteLine("2. Run PowerShell Script");
                Console.WriteLine("3. Toolkit & jj.exe Manager");
                Console.WriteLine("4. View Recent Action Logs");
                Console.WriteLine("0. Exit");
                Console.Write("Select option: ");

                string choice = (Console.ReadLine() ?? string.Empty).Trim();
                Console.WriteLine();

                switch (choice)
                {
                    case "1":
                        CliApplication.PrintHostInfo(session);
                        break;
                    case "2":
                        RunScriptsSubmenu(session);
                        break;
                    case "3":
                        RunToolsSubmenu(session);
                        break;
                    case "4":
                        ShowLogs(session);
                        break;
                    case "0":
                    case "q":
                    case "exit":
                        return 0;
                    default:
                        Console.WriteLine("Invalid selection.");
                        break;
                }
            }
        }

        private static void RunScriptsSubmenu(WinCenterSession session)
        {
            IList<ScriptDefinition> scripts = session.Scripts.GetScripts();
            for (int i = 0; i < scripts.Count; i++)
            {
                Console.WriteLine(string.Format("  [{0}] {1} ({2}, {3})",
                    i + 1, scripts[i].Name, scripts[i].Category, scripts[i].SourceKind));
            }
            Console.WriteLine("  [A] Add local .ps1 file path");
            Console.WriteLine("  [B] Back");
            Console.Write("Choose script: ");

            string input = (Console.ReadLine() ?? string.Empty).Trim();
            if (input.Equals("B", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(input))
            {
                return;
            }

            if (input.Equals("A", StringComparison.OrdinalIgnoreCase))
            {
                Console.Write("Enter full .ps1 path: ");
                string filePath = (Console.ReadLine() ?? string.Empty).Trim().Trim('"');
                try
                {
                    ScriptDefinition added = session.Scripts.AddLocalScript(filePath);
                    Console.WriteLine("Added: " + added.Name);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("Error: " + ex.Message);
                }
                return;
            }

            int idx;
            if (!int.TryParse(input, out idx) || idx < 1 || idx > scripts.Count)
            {
                Console.WriteLine("Invalid script index.");
                return;
            }

            ScriptDefinition selected = scripts[idx - 1];
            Console.Write("Run as Administrator? (y/n) [default: y]: ");
            string elevChoice = (Console.ReadLine() ?? string.Empty).Trim();
            ScriptElevation elevation = elevChoice.Equals("n", StringComparison.OrdinalIgnoreCase)
                ? ScriptElevation.CurrentUser
                : ScriptElevation.Administrator;

            Console.Write("Optional script arguments (Enter for none): ");
            string rawArgs = Console.ReadLine();

            try
            {
                ScriptExecutionResult result = session.Scripts.ExecuteAsync(
                    selected,
                    elevation,
                    rawArgs,
                    line => Console.WriteLine(line),
                    CancellationToken.None).GetAwaiter().GetResult();
                Console.WriteLine("Completed with exit code: " + result.ExitCode);
            }
            catch (Exception ex)
            {
                Console.WriteLine("Execution error: " + ex.Message);
            }
        }

        private static void RunToolsSubmenu(WinCenterSession session)
        {
            Console.WriteLine("Toolkit Root: " + session.Toolkit.RootDir);
            Console.WriteLine("  [1] List all tools and status");
            Console.WriteLine("  [2] Fetch jj.exe");
            Console.WriteLine("  [3] Fetch Quick Triage Pack (selective light pull)");
            Console.WriteLine("  [4] Fetch Full Win_Condition.zip bundle");
            Console.WriteLine("  [5] Fetch single tool by ID");
            Console.WriteLine("  [B] Back");
            Console.Write("Choose action: ");

            string choice = (Console.ReadLine() ?? string.Empty).Trim();
            var progress = new Progress<DownloadProgressInfo>(p =>
            {
                if (!string.IsNullOrWhiteSpace(p.Message))
                {
                    Console.WriteLine(p.PercentComplete.HasValue
                        ? string.Format("{0} ({1}%)", p.Message, p.PercentComplete.Value)
                        : p.Message);
                }
            });

            try
            {
                switch (choice)
                {
                    case "1":
                        foreach (ToolStatusItem item in session.Toolkit.GetToolStatuses())
                        {
                            Console.WriteLine(string.Format("  {0,-20} [{1,-9}] {2}",
                                item.Entry.id,
                                item.IsInstalled ? "Installed" : "Missing",
                                item.ResolvedPath ?? item.DeliveryMethod));
                        }
                        break;
                    case "2":
                        Console.WriteLine("Saved: " + session.Toolkit.FetchSingleToolAsync("jj-cli", progress, CancellationToken.None).GetAwaiter().GetResult());
                        break;
                    case "3":
                        int fetched = session.Toolkit.FetchPackAsync("triage-pack", progress, CancellationToken.None).GetAwaiter().GetResult();
                        Console.WriteLine("Fetched " + fetched + " tool(s).");
                        break;
                    case "4":
                        BundlePresenceReport presence = session.Toolkit.InspectBundlePresence("win-condition-full");
                        if (presence.HasAnyExistingContent)
                        {
                            Console.Write(string.Format(
                                "Found {0}/{1} Win_Condition tools at {2}. Re-download and overwrite? (y/n) [default: n]: ",
                                presence.InstalledToolCount,
                                presence.TotalToolCount,
                                presence.TargetDir));
                            string overwrite = (Console.ReadLine() ?? string.Empty).Trim();
                            if (!overwrite.Equals("y", StringComparison.OrdinalIgnoreCase))
                            {
                                Console.WriteLine("Skipped full Win_Condition download.");
                                break;
                            }
                        }
                        int count = session.Toolkit.FetchFullBundleAsync("win-condition-full", progress, CancellationToken.None).GetAwaiter().GetResult();
                        Console.WriteLine("Extracted " + count + " file(s).");
                        break;
                    case "5":
                        Console.Write("Enter tool ID (e.g. autoruns64): ");
                        string toolId = (Console.ReadLine() ?? string.Empty).Trim();
                        if (!string.IsNullOrEmpty(toolId))
                        {
                            Console.WriteLine("Saved: " + session.Toolkit.FetchSingleToolAsync(toolId, progress, CancellationToken.None).GetAwaiter().GetResult());
                        }
                        break;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine("Toolkit error: " + ex.Message);
            }
        }

        private static void ShowLogs(WinCenterSession session)
        {
            IList<AuditRecord> logs = session.AuditTrail.ReadRecent(15);
            if (logs.Count == 0)
            {
                Console.WriteLine("No action logs recorded yet.");
                return;
            }

            foreach (AuditRecord r in logs)
            {
                Console.WriteLine(string.Format("[{0}] {1}:{2} -> {3} ({4})",
                    r.TimestampUtc, r.Module, r.Action, r.Target, r.Status));
            }
        }
    }
}
