using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Core.Scripts;
using WinCenter.Core.Tools;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Toolkit;

namespace WinCenter.Cli
{
    /// <summary>
    /// Non-GUI command-line router and Server Core fallback host.
    /// </summary>
    public static class CliApplication
    {
        public static int Run(string[] args)
        {
            var session = new WinCenterSession();
            return RunWithSession(session, args);
        }

        public static int RunWithSession(WinCenterSession session, string[] args)
        {
            if (args == null || args.Length == 0)
            {
                return TuiMenu.Run(session);
            }

            string cmd = args[0].Trim().ToLowerInvariant();
            if (cmd == "-h" || cmd == "--help" || cmd == "help" || cmd == "/?")
            {
                PrintHelp();
                return 0;
            }

            if (cmd == "--cli" || cmd == "--tui" || cmd == "tui")
            {
                if (args.Length > 1)
                {
                    var shifted = new string[args.Length - 1];
                    Array.Copy(args, 1, shifted, 0, shifted.Length);
                    return RunWithSession(session, shifted);
                }
                return TuiMenu.Run(session);
            }

            try
            {
                switch (cmd)
                {
                    case "info":
                        PrintHostInfo(session);
                        return 0;

                    case "scripts":
                        return HandleScriptsCommand(session, args);

                    case "run":
                        return HandleRunCommand(session, args);

                    case "tools":
                        return HandleToolsCommand(session, args);

                    case "logs":
                        return HandleLogsCommand(session, args);

                    default:
                        Console.Error.WriteLine("Unknown command: " + args[0]);
                        PrintHelp();
                        return 2;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error: " + ex.Message);
                return 1;
            }
        }

        public static void PrintHelp()
        {
            Console.WriteLine("WinCenter v0.1.0 - Cyber Defense and Auditing Multitool");
            Console.WriteLine();
            Console.WriteLine("Usage:");
            Console.WriteLine("  WinCenter.exe                                Launch Desktop GUI (or TUI on Server Core)");
            Console.WriteLine("  WinCenter.exe tui                            Launch interactive console menu");
            Console.WriteLine("  WinCenter.exe info                           Show host OS, role, privilege tier, and paths");
            Console.WriteLine("  WinCenter.exe scripts list                   List embedded and local PowerShell scripts");
            Console.WriteLine("  WinCenter.exe run <id|path> [--admin] [--args \"...\"]");
            Console.WriteLine("                                               Execute a PowerShell script");
            Console.WriteLine("  WinCenter.exe tools list                     List Win_Condition tools and install status");
            Console.WriteLine("  WinCenter.exe tools fetch <id|triage-pack|ad-pack|all> [--dest <dir>] [--force]");
            Console.WriteLine("                                               Download a single tool, pack, or full bundle");
            Console.WriteLine("  WinCenter.exe tools launch <id> [--admin]    Launch an installed tool");
            Console.WriteLine("  WinCenter.exe logs [--count <n>]             Show recent action log entries");
        }

        public static void PrintHostInfo(WinCenterSession session)
        {
            HostContext h = session.Host;
            Console.WriteLine("Hostname       : " + h.Hostname);
            Console.WriteLine("OS             : " + h.OsProductName + " (Build " + h.OsBuild + ", Version " + h.OsVersion + ")");
            Console.WriteLine("Install Type   : " + (string.IsNullOrEmpty(h.InstallationType) ? "Unknown" : h.InstallationType));
            Console.WriteLine("Server Core    : " + h.IsServerCore);
            Console.WriteLine("Desktop UI     : " + h.HasDesktopUi);
            Console.WriteLine("Domain Role    : " + h.DomainRole + (h.PartOfDomain ? " (" + h.DomainName + ")" : " (Workgroup)"));
            Console.WriteLine("Current User   : " + h.CurrentUser);
            Console.WriteLine("Privilege Tier : " + h.PrivilegeTier);
            Console.WriteLine("jj.exe Path    : " + (h.JjExePath ?? "Not installed"));
            Console.WriteLine("Toolkit Root   : " + session.Toolkit.RootDir);
            Console.WriteLine("Data Root      : " + session.Paths.DataRoot);
        }

        private static int HandleScriptsCommand(WinCenterSession session, string[] args)
        {
            string sub = args.Length > 1 ? args[1].ToLowerInvariant() : "list";
            if (sub != "list")
            {
                Console.Error.WriteLine("Unknown scripts subcommand: " + sub);
                return 2;
            }

            IList<ScriptDefinition> scripts = session.Scripts.GetScripts();
            Console.WriteLine(string.Format("{0,-20} {1,-10} {2,-12} {3}", "ID", "Source", "Category", "Name"));
            Console.WriteLine(new string('-', 72));
            foreach (ScriptDefinition s in scripts)
            {
                Console.WriteLine(string.Format("{0,-20} {1,-10} {2,-12} {3}",
                    Truncate(s.Id, 20),
                    s.SourceKind,
                    Truncate(s.Category, 12),
                    s.Name));
            }
            return 0;
        }

        private static int HandleRunCommand(WinCenterSession session, string[] args)
        {
            if (args.Length < 2)
            {
                Console.Error.WriteLine("Usage: WinCenter.exe run <scriptIdOrPath> [--admin] [--args \"...\"]");
                return 2;
            }

            string target = args[1];
            bool? adminFlag = null;
            string rawArgs = null;

            for (int i = 2; i < args.Length; i++)
            {
                string opt = args[i];
                if (opt.Equals("--admin", StringComparison.OrdinalIgnoreCase))
                {
                    adminFlag = true;
                }
                else if (opt.Equals("--user", StringComparison.OrdinalIgnoreCase))
                {
                    adminFlag = false;
                }
                else if (opt.Equals("--args", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    rawArgs = args[++i];
                }
            }

            ScriptDefinition script = session.Scripts.FindByIdOrName(target);
            if (script == null)
            {
                Console.Error.WriteLine("Script not found: " + target);
                return 1;
            }

            ScriptElevation elevation = adminFlag.HasValue
                ? (adminFlag.Value ? ScriptElevation.Administrator : ScriptElevation.CurrentUser)
                : script.DefaultElevation;

            Console.WriteLine("Running " + script.Name + " (" + elevation + ")...");
            ScriptExecutionResult result = session.Scripts.ExecuteAsync(
                script,
                elevation,
                rawArgs,
                line => Console.WriteLine(line),
                CancellationToken.None).GetAwaiter().GetResult();

            if (!string.IsNullOrWhiteSpace(result.ErrorMessage))
            {
                Console.Error.WriteLine(result.ErrorMessage);
            }
            Console.WriteLine("Exit Code: " + result.ExitCode);
            return result.ExitCode;
        }

        private static int HandleToolsCommand(WinCenterSession session, string[] args)
        {
            string sub = args.Length > 1 ? args[1].ToLowerInvariant() : "list";
            string destOverride = GetOptionValue(args, "--dest");
            if (!string.IsNullOrWhiteSpace(destOverride))
            {
                session.Toolkit.RootDir = destOverride;
            }

            if (sub == "list")
            {
                IList<ToolStatusItem> items = session.Toolkit.GetToolStatuses();
                Console.WriteLine(string.Format("{0,-20} {1,-15} {2,-11} {3,-14} {4}", "ID", "Category", "Status", "Delivery", "Path"));
                Console.WriteLine(new string('-', 90));
                foreach (ToolStatusItem item in items)
                {
                    Console.WriteLine(string.Format("{0,-20} {1,-15} {2,-11} {3,-14} {4}",
                        Truncate(item.Entry.id, 20),
                        Truncate(item.Entry.category, 15),
                        item.IsInstalled ? "Installed" : "Missing",
                        item.DeliveryMethod,
                        item.ResolvedPath ?? session.Toolkit.ResolveDestinationPath(item.Entry)));
                }
                return 0;
            }

            if (sub == "fetch")
            {
                if (args.Length < 3)
                {
                    Console.Error.WriteLine("Usage: WinCenter.exe tools fetch <toolId|triage-pack|ad-pack|all> [--dest <dir>]");
                    return 2;
                }

                string target = args[2].Trim();
                int lastPercent = -1;
                var progress = new Progress<DownloadProgressInfo>(p =>
                {
                    if (p.PercentComplete.HasValue)
                    {
                        if (p.PercentComplete.Value != lastPercent && p.PercentComplete.Value % 10 == 0)
                        {
                            lastPercent = p.PercentComplete.Value;
                            Console.WriteLine(string.Format("{0}: {1}%", p.Message, p.PercentComplete.Value));
                        }
                    }
                    else if (!string.IsNullOrWhiteSpace(p.Message))
                    {
                        Console.WriteLine(p.Message);
                    }
                });

                if (target.Equals("all", StringComparison.OrdinalIgnoreCase))
                {
                    bool force = HasFlag(args, "--force");
                    BundlePresenceReport presence = session.Toolkit.InspectBundlePresence("win-condition-full");
                    if (!force && presence.HasAnyExistingContent)
                    {
                        Console.WriteLine(string.Format(
                            "Win_Condition already has {0}/{1} tools at {2}. Pass --force to re-download and overwrite.",
                            presence.InstalledToolCount,
                            presence.TotalToolCount,
                            presence.TargetDir));
                        return 0;
                    }

                    int extracted = session.Toolkit.FetchFullBundleAsync("win-condition-full", progress, CancellationToken.None)
                        .GetAwaiter().GetResult();
                    Console.WriteLine(string.Format("Extracted {0} file(s) to {1}", extracted, session.Toolkit.RootDir));
                    return 0;
                }

                if (target.Equals("triage-pack", StringComparison.OrdinalIgnoreCase) ||
                    target.Equals("ad-pack", StringComparison.OrdinalIgnoreCase))
                {
                    int fetched = session.Toolkit.FetchPackAsync(target, progress, CancellationToken.None)
                        .GetAwaiter().GetResult();
                    Console.WriteLine(string.Format("Fetched {0} missing tool(s) from {1}", fetched, target));
                    return 0;
                }

                string path = session.Toolkit.FetchSingleToolAsync(target, progress, CancellationToken.None)
                    .GetAwaiter().GetResult();
                Console.WriteLine("Saved to " + path);
                return 0;
            }

            if (sub == "launch")
            {
                if (args.Length < 3)
                {
                    Console.Error.WriteLine("Usage: WinCenter.exe tools launch <toolId> [--admin]");
                    return 2;
                }

                bool asAdmin = HasFlag(args, "--admin");
                session.Toolkit.LaunchTool(args[2], asAdmin);
                Console.WriteLine("Launched " + args[2]);
                return 0;
            }

            Console.Error.WriteLine("Unknown tools subcommand: " + sub);
            return 2;
        }

        private static int HandleLogsCommand(WinCenterSession session, string[] args)
        {
            int count = 20;
            string countStr = GetOptionValue(args, "--count");
            if (!string.IsNullOrWhiteSpace(countStr))
            {
                int.TryParse(countStr, out count);
            }

            IList<AuditRecord> records = session.AuditTrail.ReadRecent(Math.Max(1, count));
            if (records.Count == 0)
            {
                Console.WriteLine("No action log entries recorded yet.");
                Console.WriteLine("Log path: " + session.AuditTrail.GetMarkdownLogPath());
                return 0;
            }

            foreach (AuditRecord r in records)
            {
                Console.WriteLine(string.Format("[{0}] {1} | {2}:{3} | {4} | {5} | {6}",
                    r.TimestampUtc, r.PrivilegeTier, r.Module, r.Action, r.Target, r.Status, r.Details));
            }
            return 0;
        }

        private static string GetOptionValue(string[] args, string flagName)
        {
            for (int i = 0; i < args.Length - 1; i++)
            {
                if (args[i].Equals(flagName, StringComparison.OrdinalIgnoreCase))
                {
                    return args[i + 1];
                }
            }
            return null;
        }

        private static bool HasFlag(string[] args, string flagName)
        {
            foreach (string arg in args)
            {
                if (arg.Equals(flagName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static string Truncate(string value, int maxLen)
        {
            if (string.IsNullOrEmpty(value) || value.Length <= maxLen)
            {
                return value ?? string.Empty;
            }
            return value.Substring(0, maxLen - 3) + "...";
        }
    }
}
