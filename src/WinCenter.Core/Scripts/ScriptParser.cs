using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace WinCenter.Core.Scripts
{
    /// <summary>
    /// Extracts optional metadata directives and parameter names from PowerShell scripts without breaking plain .ps1 files.
    /// </summary>
    public static class ScriptParser
    {
        private static readonly Regex DirectiveRegex = new Regex(
            @"^\s*#\s*@(?<key>[A-Za-z0-9_]+)\s*:\s*(?<val>.+?)\s*$",
            RegexOptions.Compiled);

        private static readonly Regex ParamBlockRegex = new Regex(
            @"(?is)\bparam\s*\((?<params>.*?)\)",
            RegexOptions.Compiled);

        private static readonly Regex ParamNameRegex = new Regex(
            @"\$(?<name>[A-Za-z_][A-Za-z0-9_]*)\b",
            RegexOptions.Compiled);

        public static ScriptDefinition Parse(
            string id,
            string fileNameOrName,
            string content,
            ScriptSourceKind sourceKind,
            string filePath = null)
        {
            string safeContent = content ?? string.Empty;
            string defaultName = Path.GetFileName(fileNameOrName) ?? id;

            var def = new ScriptDefinition
            {
                Id = id,
                Name = defaultName,
                Category = sourceKind == ScriptSourceKind.Embedded ? "Baseline" : "Local",
                Description = string.Empty,
                Risk = ScriptRiskLevel.Mutating,
                DefaultElevation = ScriptElevation.Administrator,
                SourceKind = sourceKind,
                FilePath = filePath,
                Content = safeContent
            };

            using (var reader = new StringReader(safeContent))
            {
                string line;
                int linesChecked = 0;
                while ((line = reader.ReadLine()) != null && linesChecked < 40)
                {
                    linesChecked++;
                    Match m = DirectiveRegex.Match(line);
                    if (!m.Success)
                    {
                        continue;
                    }

                    string key = m.Groups["key"].Value.Trim();
                    string val = m.Groups["val"].Value.Trim();

                    if (key.Equals("Name", StringComparison.OrdinalIgnoreCase))
                    {
                        def.Name = val;
                    }
                    else if (key.Equals("Category", StringComparison.OrdinalIgnoreCase))
                    {
                        def.Category = val;
                    }
                    else if (key.Equals("Description", StringComparison.OrdinalIgnoreCase))
                    {
                        def.Description = val;
                    }
                    else if (key.Equals("Risk", StringComparison.OrdinalIgnoreCase))
                    {
                        def.Risk = val.Equals("Audit", StringComparison.OrdinalIgnoreCase)
                            ? ScriptRiskLevel.Audit
                            : ScriptRiskLevel.Mutating;
                    }
                    else if (key.Equals("DefaultElevation", StringComparison.OrdinalIgnoreCase))
                    {
                        def.DefaultElevation = val.Equals("User", StringComparison.OrdinalIgnoreCase) ||
                                               val.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase)
                            ? ScriptElevation.CurrentUser
                            : ScriptElevation.Administrator;
                    }
                }
            }

            Match paramMatch = ParamBlockRegex.Match(safeContent);
            if (paramMatch.Success)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (Match p in ParamNameRegex.Matches(paramMatch.Groups["params"].Value))
                {
                    string name = p.Groups["name"].Value;
                    if (seen.Add(name))
                    {
                        def.ParameterNames.Add(name);
                    }
                }
            }

            return def;
        }
    }
}
