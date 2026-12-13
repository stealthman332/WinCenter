using System;
using System.Net;
using System.Runtime.CompilerServices;
using Microsoft.Win32;

namespace WinCenter.App
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            }
            catch
            {
                // Continue with OS default protocols if setting fails.
            }

            if (!CheckDotNetFrameworkVersion())
            {
                Console.Error.WriteLine("WinCenter requires .NET Framework 4.6.2 or newer.");
                return 1;
            }

            EmbeddedAssemblyLoader.Register();
            return Dispatch(args);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int Dispatch(string[] args)
        {
            return EntryRouter.Route(args);
        }

        private static bool CheckDotNetFrameworkVersion()
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var netKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"))
                {
                    if (netKey == null)
                    {
                        return false;
                    }
                    object releaseObj = netKey.GetValue("Release");
                    if (releaseObj is int)
                    {
                        // 394802 corresponds to .NET Framework 4.6.2.
                        return (int)releaseObj >= 394802;
                    }
                }
            }
            catch
            {
                // Assume runtime is present if registry probe is blocked.
            }

            return true;
        }
    }
}
