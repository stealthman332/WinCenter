using System.Collections.Generic;

namespace WinCenter.Core.Scripts
{
    public enum ScriptSourceKind
    {
        Embedded = 0,
        LocalFile = 1,
        PlanSynced = 2
    }

    public enum ScriptRiskLevel
    {
        Audit = 0,
        Mutating = 1
    }

    public enum ScriptElevation
    {
        CurrentUser = 0,
        Administrator = 1
    }

    public sealed class ScriptDefinition
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Category { get; set; }
        public string Description { get; set; }
        public ScriptRiskLevel Risk { get; set; }
        public ScriptElevation DefaultElevation { get; set; }
        public ScriptSourceKind SourceKind { get; set; }
        public string FilePath { get; set; }
        public string Content { get; set; }
        public IList<string> ParameterNames { get; set; } = new List<string>();
    }

    public sealed class ScriptExecutionResult
    {
        public int ExitCode { get; set; }
        public bool Succeeded { get { return ExitCode == 0 && !Cancelled; } }
        public bool Cancelled { get; set; }
        public string Output { get; set; }
        public string ErrorMessage { get; set; }
        public ScriptElevation UsedElevation { get; set; }
    }
}
