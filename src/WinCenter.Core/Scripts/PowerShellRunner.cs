using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using WinCenter.Core.Security;

namespace WinCenter.Core.Scripts
{
    /// <summary>
    /// Executes embedded or local PowerShell scripts under the requested privilege context and streams output.
    /// </summary>
    public sealed class PowerShellRunner
    {
        public Task<ScriptExecutionResult> ExecuteAsync(
            ScriptDefinition script,
            ScriptElevation requestedElevation,
            string rawArguments = null,
            Action<string> onOutputLine = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (script == null)
            {
                throw new ArgumentNullException(nameof(script));
            }

            return Task.Run(() =>
                ExecuteCore(script, requestedElevation, rawArguments, onOutputLine, cancellationToken),
                cancellationToken);
        }

        private static ScriptExecutionResult ExecuteCore(
            ScriptDefinition script,
            ScriptElevation requestedElevation,
            string rawArguments,
            Action<string> onOutputLine,
            CancellationToken cancellationToken)
        {
            string tempScriptPath = null;
            try
            {
                string targetPath = script.FilePath;
                if (string.IsNullOrWhiteSpace(targetPath) || !File.Exists(targetPath))
                {
                    tempScriptPath = Path.Combine(
                        Path.GetTempPath(),
                        "WinCenter_" + Guid.NewGuid().ToString("N") + ".ps1");
                    File.WriteAllText(tempScriptPath, script.Content ?? string.Empty, new UTF8Encoding(false));
                    targetPath = tempScriptPath;
                }

                if (requestedElevation == ScriptElevation.Administrator && !PrivilegeManager.IsElevated())
                {
                    return ExecuteElevatedWithLogCapture(targetPath, rawArguments, onOutputLine, cancellationToken);
                }

                return ExecuteDirect(targetPath, requestedElevation, rawArguments, onOutputLine, cancellationToken);
            }
            finally
            {
                TryDeleteFile(tempScriptPath);
            }
        }

        private static ScriptExecutionResult ExecuteDirect(
            string scriptPath,
            ScriptElevation usedElevation,
            string rawArguments,
            Action<string> onOutputLine,
            CancellationToken cancellationToken)
        {
            var output = new StringBuilder();
            object outputLock = new object();

            string extraArgs = string.IsNullOrWhiteSpace(rawArguments) ? string.Empty : " " + rawArguments.Trim();
            string psArgs = "-NoProfile -ExecutionPolicy Bypass -File \"" + scriptPath + "\"" + extraArgs;

            var startInfo = new ProcessStartInfo
            {
                FileName = ResolvePowerShellExecutable(),
                Arguments = psArgs,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using (var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true })
            {
                process.OutputDataReceived += (sender, e) =>
                {
                    if (e.Data == null)
                    {
                        return;
                    }

                    lock (outputLock)
                    {
                        output.AppendLine(e.Data);
                    }
                    if (onOutputLine != null)
                    {
                        onOutputLine(e.Data);
                    }
                };

                process.ErrorDataReceived += (sender, e) =>
                {
                    if (e.Data == null)
                    {
                        return;
                    }

                    string line = "[STDERR] " + e.Data;
                    lock (outputLock)
                    {
                        output.AppendLine(line);
                    }
                    if (onOutputLine != null)
                    {
                        onOutputLine(line);
                    }
                };

                process.Start();
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();

                while (!process.WaitForExit(150))
                {
                    if (cancellationToken.IsCancellationRequested)
                    {
                        try
                        {
                            process.Kill();
                        }
                        catch
                        {
                            // Process may have already exited.
                        }

                        return new ScriptExecutionResult
                        {
                            ExitCode = -1,
                            Cancelled = true,
                            Output = output.ToString(),
                            ErrorMessage = "Execution cancelled.",
                            UsedElevation = usedElevation
                        };
                    }
                }

                process.WaitForExit();
                return new ScriptExecutionResult
                {
                    ExitCode = process.ExitCode,
                    Output = output.ToString(),
                    UsedElevation = usedElevation
                };
            }
        }

        private static ScriptExecutionResult ExecuteElevatedWithLogCapture(
            string scriptPath,
            string rawArguments,
            Action<string> onOutputLine,
            CancellationToken cancellationToken)
        {
            string token = Guid.NewGuid().ToString("N");
            string wrapperPath = Path.Combine(Path.GetTempPath(), "WinCenter_wrap_" + token + ".ps1");
            string logPath = Path.Combine(Path.GetTempPath(), "WinCenter_out_" + token + ".log");
            string exitPath = Path.Combine(Path.GetTempPath(), "WinCenter_exit_" + token + ".txt");

            try
            {
                string escapedScript = scriptPath.Replace("'", "''");
                string escapedLog = logPath.Replace("'", "''");
                string escapedExit = exitPath.Replace("'", "''");
                string invokeLine = string.IsNullOrWhiteSpace(rawArguments)
                    ? string.Format("& '{0}'", escapedScript)
                    : string.Format("& '{0}' {1}", escapedScript, rawArguments.Trim());

                var wrapper = new StringBuilder();
                wrapper.AppendLine("$code = 0");
                wrapper.AppendLine("try {");
                wrapper.AppendLine("    $ErrorActionPreference = 'Continue'");
                wrapper.AppendLine("    $global:LASTEXITCODE = 0");
                wrapper.AppendLine("    (" + invokeLine + " *>&1) | Out-File -FilePath '" + escapedLog + "' -Encoding UTF8");
                wrapper.AppendLine("    if ($LASTEXITCODE -is [int] -and $LASTEXITCODE -ne 0) { $code = $LASTEXITCODE }");
                wrapper.AppendLine("} catch {");
                wrapper.AppendLine("    $_ | Out-File -FilePath '" + escapedLog + "' -Append -Encoding UTF8");
                wrapper.AppendLine("    $code = 1");
                wrapper.AppendLine("} finally {");
                wrapper.AppendLine("    Set-Content -Path '" + escapedExit + "' -Value $code -Encoding ASCII");
                wrapper.AppendLine("}");

                File.WriteAllText(wrapperPath, wrapper.ToString(), new UTF8Encoding(false));

                var startInfo = new ProcessStartInfo
                {
                    FileName = ResolvePowerShellExecutable(),
                    Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + wrapperPath + "\"",
                    UseShellExecute = true,
                    Verb = "runas"
                };

                Process elevatedProcess;
                try
                {
                    elevatedProcess = Process.Start(startInfo);
                }
                catch (Exception ex)
                {
                    return new ScriptExecutionResult
                    {
                        ExitCode = -1,
                        ErrorMessage = "UAC elevation cancelled or failed: " + ex.Message,
                        UsedElevation = ScriptElevation.Administrator
                    };
                }

                if (elevatedProcess == null)
                {
                    return new ScriptExecutionResult
                    {
                        ExitCode = -1,
                        ErrorMessage = "Failed to start elevated PowerShell process.",
                        UsedElevation = ScriptElevation.Administrator
                    };
                }

                using (elevatedProcess)
                {
                    while (!elevatedProcess.WaitForExit(150))
                    {
                        if (cancellationToken.IsCancellationRequested)
                        {
                            return new ScriptExecutionResult
                            {
                                ExitCode = -1,
                                Cancelled = true,
                                ErrorMessage = "Wait cancelled by user.",
                                UsedElevation = ScriptElevation.Administrator
                            };
                        }
                    }
                }

                string capturedOutput = File.Exists(logPath)
                    ? File.ReadAllText(logPath, Encoding.UTF8)
                    : string.Empty;

                if (onOutputLine != null && !string.IsNullOrEmpty(capturedOutput))
                {
                    using (var reader = new StringReader(capturedOutput))
                    {
                        string line;
                        while ((line = reader.ReadLine()) != null)
                        {
                            onOutputLine(line);
                        }
                    }
                }

                int exitCode = 0;
                if (File.Exists(exitPath))
                {
                    int.TryParse(File.ReadAllText(exitPath, Encoding.ASCII).Trim(), out exitCode);
                }

                return new ScriptExecutionResult
                {
                    ExitCode = exitCode,
                    Output = capturedOutput,
                    UsedElevation = ScriptElevation.Administrator
                };
            }
            finally
            {
                TryDeleteFile(wrapperPath);
                TryDeleteFile(logPath);
                TryDeleteFile(exitPath);
            }
        }

        private static string ResolvePowerShellExecutable()
        {
            string sysNative = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                @"SysNative\WindowsPowerShell\v1.0\powershell.exe");

            if (!Environment.Is64BitProcess && Environment.Is64BitOperatingSystem && File.Exists(sysNative))
            {
                return sysNative;
            }

            string systemPs = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                @"WindowsPowerShell\v1.0\powershell.exe");

            return File.Exists(systemPs) ? systemPs : "powershell.exe";
        }

        private static void TryDeleteFile(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch
            {
                // Best-effort cleanup of temp artifacts.
            }
        }
    }
}
