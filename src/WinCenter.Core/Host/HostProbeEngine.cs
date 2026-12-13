using System;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using WinCenter.Core.Security;

namespace WinCenter.Core.Host
{
    /// <summary>
    /// Runs non-invasive probes to determine OS role, Server Core vs Desktop UI, elevation, and jj.exe availability.
    /// </summary>
    public static class HostProbeEngine
    {
        public static HostContext Probe()
        {
            var context = new HostContext
            {
                Hostname = Environment.MachineName,
                OsVersion = Environment.OSVersion.Version.ToString(),
                Is64BitOs = Environment.Is64BitOperatingSystem,
                PrivilegeTier = PrivilegeManager.GetCurrentTier(),
                CurrentUser = PrivilegeManager.GetCurrentUserName(),
                DomainRole = DomainRoleType.Unknown,
                DomainName = Environment.UserDomainName
            };

            ReadRegistryOsMetadata(context);
            ReadOperatingSystemWmi(context);
            ReadComputerSystemWmi(context);

            context.OsProductName = NormalizeOsDisplayName(
                context.OsProductName,
                context.OsBuild,
                context.OsDisplayVersion);

            context.IsServerCore = string.Equals(context.InstallationType, "Server Core", StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(context.InstallationType, "Nano Server", StringComparison.OrdinalIgnoreCase);
            context.HasDesktopUi = !context.IsServerCore && CanLoadDesktopUi();
            context.JjExePath = FindExecutableInPathOrSystem32("jj.exe");

            return context;
        }

        /// <summary>
        /// Checks whether WPF desktop presentation dependencies and an interactive window station are available.
        /// </summary>
        public static bool CanLoadDesktopUi()
        {
            if (!Environment.UserInteractive)
            {
                return false;
            }

            string frameworkRoot = RuntimeEnvironment.GetRuntimeDirectory();
            string wpfAssembly = Path.Combine(frameworkRoot, "WPF", "PresentationFramework.dll");
            if (!File.Exists(wpfAssembly))
            {
                return false;
            }

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!File.Exists(Path.Combine(winDir, "explorer.exe")))
            {
                return false;
            }

            return true;
        }

        public static string FindExecutableInPathOrSystem32(string exeName)
        {
            string system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string system32Candidate = Path.Combine(system32, exeName);
            if (File.Exists(system32Candidate))
            {
                return system32Candidate;
            }

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            foreach (string dir in pathEnv.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    string candidate = Path.Combine(dir.Trim(), exeName);
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                catch
                {
                    // Ignore malformed PATH segments.
                }
            }

            return null;
        }

        public static string NormalizeOsDisplayName(string rawName, string buildNumber, string displayVersion)
        {
            string name = string.IsNullOrWhiteSpace(rawName) ? "Windows" : rawName.Trim();
            int build;
            if (int.TryParse(buildNumber, out build) &&
                build >= 22000 &&
                name.IndexOf("Server", StringComparison.OrdinalIgnoreCase) < 0)
            {
                int idx = name.IndexOf("Windows 10", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    name = name.Substring(0, idx) + "Windows 11" + name.Substring(idx + "Windows 10".Length);
                }
            }

            if (!string.IsNullOrWhiteSpace(displayVersion) &&
                name.IndexOf(displayVersion, StringComparison.OrdinalIgnoreCase) < 0)
            {
                name = name + " " + displayVersion.Trim();
            }

            return name;
        }

        private static void ReadRegistryOsMetadata(HostContext context)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var ntKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    if (ntKey != null)
                    {
                        context.OsProductName = ntKey.GetValue("ProductName") as string ?? "Windows";
                        context.OsDisplayVersion = ntKey.GetValue("DisplayVersion") as string ??
                                                   ntKey.GetValue("ReleaseId") as string ?? string.Empty;
                        context.OsBuild = ntKey.GetValue("CurrentBuildNumber") as string ?? string.Empty;
                        context.InstallationType = ntKey.GetValue("InstallationType") as string ?? string.Empty;
                    }
                }

                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var netKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full"))
                {
                    if (netKey != null)
                    {
                        object rel = netKey.GetValue("Release");
                        if (rel is int)
                        {
                            context.DotNetRelease = (int)rel;
                        }
                    }
                }
            }
            catch
            {
                // Keep defaults when registry access is constrained.
            }
        }

        private static void ReadOperatingSystemWmi(HostContext context)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT Caption, Version, BuildNumber FROM Win32_OperatingSystem"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        string caption = obj["Caption"] as string;
                        if (!string.IsNullOrWhiteSpace(caption))
                        {
                            context.OsProductName = caption.Trim();
                        }

                        string version = obj["Version"] as string;
                        if (!string.IsNullOrWhiteSpace(version))
                        {
                            context.OsVersion = version.Trim();
                        }

                        string build = obj["BuildNumber"] as string;
                        if (!string.IsNullOrWhiteSpace(build))
                        {
                            context.OsBuild = build.Trim();
                        }
                        break;
                    }
                }
            }
            catch
            {
                // Fallback to registry-based OS metadata when WMI is unavailable.
            }
        }

        private static void ReadComputerSystemWmi(HostContext context)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT DomainRole, Domain, PartOfDomain FROM Win32_ComputerSystem"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        object roleVal = obj["DomainRole"];
                        if (roleVal != null)
                        {
                            int roleInt = Convert.ToInt32(roleVal);
                            if (Enum.IsDefined(typeof(DomainRoleType), roleInt))
                            {
                                context.DomainRole = (DomainRoleType)roleInt;
                            }
                        }

                        context.DomainName = obj["Domain"] as string ?? context.DomainName;
                        object partOfDomain = obj["PartOfDomain"];
                        if (partOfDomain != null)
                        {
                            context.PartOfDomain = Convert.ToBoolean(partOfDomain);
                        }
                        break;
                    }
                }
            }
            catch
            {
                // WMI may be stopped or damaged during competition; degrade gracefully.
            }
        }
    }
}
