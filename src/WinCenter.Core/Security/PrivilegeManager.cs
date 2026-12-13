using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using WinCenter.Core.Host;

namespace WinCenter.Core.Security
{
    /// <summary>
    /// Inspects Windows privilege tier, enables token privileges, and supports UAC / SYSTEM elevation.
    /// </summary>
    public static class PrivilegeManager
    {
        private const int TokenAdjustPrivileges = 0x0020;
        private const int TokenQuery = 0x0008;
        private const int SePrivilegeEnabled = 0x00000002;

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct Luid
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct TokenPrivileges
        {
            public int PrivilegeCount;
            public Luid Luid;
            public int Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr processHandle, int desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(string systemName, string name, out Luid luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr tokenHandle,
            bool disableAllPrivileges,
            ref TokenPrivileges newState,
            int bufferLength,
            IntPtr previousState,
            IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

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
        /// Enables a Windows token privilege (for example SeTakeOwnershipPrivilege) on the current process token.
        /// </summary>
        public static bool EnablePrivilege(string privilegeName)
        {
            IntPtr token = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TokenAdjustPrivileges | TokenQuery, out token))
                {
                    return false;
                }

                Luid luid;
                if (!LookupPrivilegeValue(null, privilegeName, out luid))
                {
                    return false;
                }

                var tp = new TokenPrivileges
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = SePrivilegeEnabled
                };

                if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                {
                    return false;
                }

                return Marshal.GetLastWin32Error() == 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (token != IntPtr.Zero)
                {
                    CloseHandle(token);
                }
            }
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

        /// <summary>
        /// Executes a command under NT AUTHORITY\SYSTEM via an ephemeral scheduled task and returns captured output.
        /// Requires Administrator privileges.
        /// </summary>
        public static bool RunCommandAsSystemAndCapture(
            string executablePath,
            string arguments,
            int timeoutSeconds,
            out string capturedOutput,
            out int exitCode,
            out string errorMessage)
        {
            capturedOutput = string.Empty;
            exitCode = -1;
            errorMessage = null;

            if (!IsElevated())
            {
                errorMessage = "Administrator privileges are required before running as SYSTEM.";
                return false;
            }

            string token = Guid.NewGuid().ToString("N").Substring(0, 12);
            string taskName = "WinCenter_Sys_" + token;
            string workDir = Path.Combine(Path.GetTempPath(), "WinCenterSys_" + token);
            Directory.CreateDirectory(workDir);
            string runnerCmd = Path.Combine(workDir, "run.cmd");
            string logFile = Path.Combine(workDir, "output.log");
            string doneFile = Path.Combine(workDir, "done.txt");

            try
            {
                string cmdText = string.Format(
                    "@echo off\r\n\"{0}\" {1} > \"{2}\" 2>&1\r\necho %ERRORLEVEL% > \"{3}\"\r\n",
                    executablePath,
                    arguments ?? string.Empty,
                    logFile,
                    doneFile);
                File.WriteAllText(runnerCmd, cmdText, Encoding.ASCII);

                string createArgs = string.Format(
                    "/Create /TN \"{0}\" /TR \"cmd.exe /c \\\"{1}\\\"\" /SC ONCE /ST 00:00 /RU \"NT AUTHORITY\\SYSTEM\" /RL HIGHEST /F",
                    taskName,
                    runnerCmd);

                int createExit = RunSchtasks(createArgs, out string createOut);
                if (createExit != 0)
                {
                    errorMessage = "Failed to register SYSTEM task: " + createOut;
                    return false;
                }

                int runExit = RunSchtasks(string.Format("/Run /TN \"{0}\"", taskName), out string runOut);
                if (runExit != 0)
                {
                    errorMessage = "Failed to start SYSTEM task: " + runOut;
                    return false;
                }

                DateTime deadline = DateTime.UtcNow.AddSeconds(Math.Max(5, timeoutSeconds));
                while (DateTime.UtcNow < deadline && !File.Exists(doneFile))
                {
                    System.Threading.Thread.Sleep(200);
                }

                if (File.Exists(logFile))
                {
                    capturedOutput = File.ReadAllText(logFile, Encoding.UTF8);
                }

                if (!File.Exists(doneFile))
                {
                    errorMessage = "Timed out waiting for SYSTEM task to finish.";
                    return false;
                }

                int.TryParse(File.ReadAllText(doneFile, Encoding.ASCII).Trim(), out exitCode);
                return exitCode == 0;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }
            finally
            {
                RunSchtasks(string.Format("/Delete /TN \"{0}\" /F", taskName), out _);
                try
                {
                    if (Directory.Exists(workDir))
                    {
                        Directory.Delete(workDir, true);
                    }
                }
                catch
                {
                    // Ignore temp cleanup failures.
                }
            }
        }

        private static int RunSchtasks(string arguments, out string output)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using (var proc = Process.Start(psi))
            {
                string stdout = proc.StandardOutput.ReadToEnd();
                string stderr = proc.StandardError.ReadToEnd();
                proc.WaitForExit();
                output = (stdout + " " + stderr).Trim();
                return proc.ExitCode;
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
