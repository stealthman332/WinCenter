using System;
using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using WinCenter.Core.Host;

namespace WinCenter.Core.Security
{
    /// <summary>
    /// Inspects current Windows privilege level and supports UAC elevation relaunches.
    /// </summary>
    public static class PrivilegeManager
    {
        public static PrivilegeTier GetCurrentTier()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                if (identity == null)
                {
                    return PrivilegeTier.StandardUser;
                }

                if (identity.IsSystem)
                {
                    return PrivilegeTier.System;
                }

                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator)
                    ? PrivilegeTier.Administrator
                    : PrivilegeTier.StandardUser;
            }
        }

        public static string GetCurrentUserName()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                return identity != null ? identity.Name : Environment.UserName;
            }
        }

        public static bool IsElevated()
        {
            PrivilegeTier tier = GetCurrentTier();
            return tier == PrivilegeTier.Administrator || tier == PrivilegeTier.System;
        }

        /// <summary>
        /// Launches an elevated copy of the specified executable via ShellExecute runas.
        /// Returns false if the user cancels the UAC prompt.
        /// </summary>
        public static bool RelaunchAsAdministrator(string executablePath, string[] args)
        {
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = executablePath,
                    Arguments = JoinProcessArguments(args),
                    UseShellExecute = true,
                    Verb = "runas"
                };

                Process.Start(startInfo);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static string JoinProcessArguments(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                return string.Empty;
            }

            var sb = new StringBuilder();
            for (int i = 0; i < args.Length; i++)
            {
                if (i > 0)
                {
                    sb.Append(' ');
                }
                sb.Append(QuoteArgument(args[i] ?? string.Empty));
            }
            return sb.ToString();
        }

        private static string QuoteArgument(string arg)
        {
            if (arg.Length == 0)
            {
                return "\"\"";
            }

            if (arg.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0)
            {
                return arg;
            }

            var sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;

            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(c);
                }
            }

            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }

            sb.Append('"');
            return sb.ToString();
        }
    }
}
