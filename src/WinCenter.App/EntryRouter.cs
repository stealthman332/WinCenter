using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using WinCenter.Cli;
using WinCenter.Core.Host;
using WinCenter.Gui;

namespace WinCenter.App
{
    internal static class EntryRouter
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetConsoleProcessList(uint[] processList, uint processCount);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeConsole();

        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int Route(string[] args)
        {
            bool smokeGui = args != null && args.Length == 1 &&
                            args[0].Equals("--smoke-gui", StringComparison.OrdinalIgnoreCase);
            bool explicitCli = !smokeGui && args != null && args.Length > 0;

            if (explicitCli || !HostProbeEngine.CanLoadDesktopUi())
            {
                return RunCli(args);
            }

            if (!smokeGui)
            {
                HideStandaloneExplorerConsole();
            }
            return RunGui(args);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunCli(string[] args)
        {
            return CliApplication.Run(args);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunGui(string[] args)
        {
            return GuiApplication.Run(args);
        }

        private static void HideStandaloneExplorerConsole()
        {
            try
            {
                var pids = new uint[2];
                uint count = GetConsoleProcessList(pids, 2);
                if (count == 1)
                {
                    FreeConsole();
                }
            }
            catch
            {
                // Keep console intact if query is unavailable.
            }
        }
    }
}
