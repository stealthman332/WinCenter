using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using WinCenter.Core.Defender;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Core.Runtime;
using WinCenter.Modules.Contracts;
using WinCenter.Modules.Internal;

namespace WinCenter.Modules.Defender
{
    /// <summary>
    /// Orchestrates multi-layer Windows Defender auditing, backups, and selective remediation.
    /// </summary>
    public sealed class DefenderModule : IToolModule
    {
        private readonly AuditTrailService _auditTrail;
        private readonly SnapshotManager _snapshots;
        private readonly DefenderAuditor _auditor = new DefenderAuditor();
        private readonly DefenderRemediator _remediator = new DefenderRemediator();
        private readonly DefenderRulesConfig _rules;

        public string Id { get { return "defender"; } }
        public string DisplayName { get { return "Defender & Security"; } }
        public string Description { get { return "Audit and restore Defender services, registry policies, exclusions, IFEO blocks, and tasks."; } }
        public int SortOrder { get { return 30; } }

        public DefenderModule(AuditTrailService auditTrail, SnapshotManager snapshots, string rulesJsonOverride = null)
        {
            _auditTrail = auditTrail ?? throw new ArgumentNullException(nameof(auditTrail));
            _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));

            string json = string.IsNullOrWhiteSpace(rulesJsonOverride)
                ? EmbeddedAssets.ReadText("WinCenter.Modules.Assets.Rules.defender-rules.json")
                : rulesJsonOverride;

            _rules = JsonHelper.Deserialize<DefenderRulesConfig>(json) ?? new DefenderRulesConfig();
        }

        public bool CanActivate(HostContext context)
        {
            return true;
        }

        public DefenderRulesConfig GetRules()
        {
            return _rules;
        }

        public DefenderAuditReport RunAudit(IEnumerable<string> expectedExclusions = null)
        {
            DefenderAuditReport report = _auditor.Audit(_rules, expectedExclusions);
            _auditTrail.Record(
                "Defender",
                "Audit",
                report.Hostname,
                report.CriticalCount > 0 ? "Findings" : "Ok",
                string.Format("Critical={0}; Warning={1}; Exclusions={2}",
                    report.CriticalCount, report.WarningCount, report.ExclusionCount));
            return report;
        }

        public Task<DefenderAuditReport> RunAuditAsync(IEnumerable<string> expectedExclusions = null)
        {
            return Task.Run(() => RunAudit(expectedExclusions));
        }

        public DefenderRemediationResult ApplySelectedFixes(IEnumerable<DefenderFinding> selectedFindings)
        {
            DefenderRemediationResult result = _remediator.ApplyFixes(selectedFindings, _snapshots);
            string status = result.FailedCount == 0 ? "Success" : (result.SucceededCount > 0 ? "Partial" : "Failed");
            _auditTrail.Record(
                "Defender",
                "Remediate",
                "WindowsDefender",
                status,
                string.Format("Attempted={0}; Succeeded={1}; Failed={2}; Backup={3}",
                    result.AttemptedCount, result.SucceededCount, result.FailedCount, result.BackupDirectory));
            return result;
        }

        public Task<DefenderRemediationResult> ApplySelectedFixesAsync(IEnumerable<DefenderFinding> selectedFindings)
        {
            return Task.Run(() => ApplySelectedFixes(selectedFindings));
        }

        public Task<string> UpdateSignaturesAsync(
            Action<string> onOutput = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            return Task.Run(() =>
            {
                try
                {
                    string output = _remediator.RunSignatureUpdate(onOutput, cancellationToken);
                    _auditTrail.Record("Defender", "UpdateSignatures", "MpCmdRun", "Success", "Updated Defender definitions");
                    return output;
                }
                catch (OperationCanceledException)
                {
                    _auditTrail.Record("Defender", "UpdateSignatures", "MpCmdRun", "Cancelled", "Signature update cancelled by user");
                    throw;
                }
            }, cancellationToken);
        }

        public Task<string> RunQuickScanAsync(
            Action<string> onOutput = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            return Task.Run(() =>
            {
                try
                {
                    string output = _remediator.RunQuickScan(onOutput, cancellationToken);
                    _auditTrail.Record("Defender", "QuickScan", "MpCmdRun", "Success", "Completed Defender quick scan");
                    return output;
                }
                catch (OperationCanceledException)
                {
                    _auditTrail.Record("Defender", "QuickScan", "MpCmdRun", "Cancelled", "Quick scan cancelled by user");
                    throw;
                }
            }, cancellationToken);
        }

        public Task<string> TriggerSignatureUpdateAndQuickScanAsync(
            Action<string> onOutput = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            return Task.Run(() =>
            {
                string output = _remediator.TriggerSignatureUpdateAndQuickScan(onOutput, cancellationToken);
                _auditTrail.Record("Defender", "UpdateAndScan", "MpCmdRun", "Success", "Triggered signature update and quick scan");
                return output;
            }, cancellationToken);
        }
    }
}
