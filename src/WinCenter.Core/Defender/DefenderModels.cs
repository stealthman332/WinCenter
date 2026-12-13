using System.Collections.Generic;

namespace WinCenter.Core.Defender
{
    public enum DefenderSeverity
    {
        Ok = 0,
        Info = 1,
        Warning = 2,
        Critical = 3
    }

    public sealed class DefenderRulesConfig
    {
        public string schemaVersion { get; set; }
        public List<DefenderServiceRule> services { get; set; } = new List<DefenderServiceRule>();
        public List<DefenderRegistryRule> registryValues { get; set; } = new List<DefenderRegistryRule>();
        public List<DefenderExclusionKeyRule> exclusionKeys { get; set; } = new List<DefenderExclusionKeyRule>();
        public List<string> ifeoTargets { get; set; } = new List<string>();
        public List<string> blockedHostDomains { get; set; } = new List<string>();
    }

    public sealed class DefenderServiceRule
    {
        public string serviceName { get; set; }
        public string displayName { get; set; }
        public int expectedStart { get; set; }
        public bool requireRunning { get; set; }
        public bool critical { get; set; }
    }

    public sealed class DefenderRegistryRule
    {
        public string id { get; set; }
        public string layer { get; set; }
        public string name { get; set; }
        public string hive { get; set; }
        public string subKey { get; set; }
        public string valueName { get; set; }
        public string valueKind { get; set; }
        public int expectedValue { get; set; }
        public string severity { get; set; }
        public bool createIfMissing { get; set; }
    }

    public sealed class DefenderExclusionKeyRule
    {
        public string category { get; set; }
        public string subKey { get; set; }
    }

    public sealed class DefenderFinding
    {
        public string Id { get; set; }
        public string Layer { get; set; }
        public string Name { get; set; }
        public string Target { get; set; }
        public string Expected { get; set; }
        public string Actual { get; set; }
        public DefenderSeverity Severity { get; set; }
        public bool CanAutoFix { get; set; }
        public bool IsSelectedForFix { get; set; }
        public string Notes { get; set; }

        // Metadata used by remediator
        public string FixKind { get; set; }
        public string RegistryHive { get; set; }
        public string RegistrySubKey { get; set; }
        public string RegistryValueName { get; set; }
        public int ExpectedDwordValue { get; set; }
        public string ServiceName { get; set; }
        public int ExpectedServiceStart { get; set; }
        public bool RequireServiceRunning { get; set; }
        public bool ServiceAclTampered { get; set; }
    }

    public sealed class DefenderRuntimeSummary
    {
        public bool WmiAvailable { get; set; }
        public bool? AntivirusEnabled { get; set; }
        public bool? AntispywareEnabled { get; set; }
        public bool? RealTimeProtectionEnabled { get; set; }
        public bool? BehaviorMonitorEnabled { get; set; }
        public bool? IoavProtectionEnabled { get; set; }
        public bool? IsTamperProtected { get; set; }
        public int? SignatureAgeDays { get; set; }
        public string TamperProtectionSource { get; set; }
        public string ErrorMessage { get; set; }
    }

    public sealed class DefenderAuditReport
    {
        public string AuditedUtc { get; set; }
        public string Hostname { get; set; }
        public DefenderRuntimeSummary Runtime { get; set; } = new DefenderRuntimeSummary();
        public List<DefenderFinding> Findings { get; set; } = new List<DefenderFinding>();

        public int CriticalCount
        {
            get
            {
                int c = 0;
                foreach (DefenderFinding f in Findings)
                {
                    if (f.Severity == DefenderSeverity.Critical) c++;
                }
                return c;
            }
        }

        public int WarningCount
        {
            get
            {
                int c = 0;
                foreach (DefenderFinding f in Findings)
                {
                    if (f.Severity == DefenderSeverity.Warning) c++;
                }
                return c;
            }
        }

        public int ExclusionCount
        {
            get
            {
                int c = 0;
                foreach (DefenderFinding f in Findings)
                {
                    if (f.Layer == "Exclusion") c++;
                }
                return c;
            }
        }
    }

    public sealed class DefenderRemediationResult
    {
        public string BackupDirectory { get; set; }
        public int AttemptedCount { get; set; }
        public int SucceededCount { get; set; }
        public int FailedCount { get; set; }
        public List<string> Messages { get; set; } = new List<string>();
    }
}
