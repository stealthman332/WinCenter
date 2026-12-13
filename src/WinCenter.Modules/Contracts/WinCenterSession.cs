using System.Collections.Generic;
using WinCenter.Core.Host;
using WinCenter.Core.Logging;
using WinCenter.Core.Runtime;
using WinCenter.Modules.Defender;
using WinCenter.Modules.Registry;
using WinCenter.Modules.Scripts;
using WinCenter.Modules.Toolkit;

namespace WinCenter.Modules.Contracts
{
    /// <summary>
    /// Shared session container holding host probes, storage paths, audit logger, and initialized modules.
    /// </summary>
    public sealed class WinCenterSession
    {
        public HostContext Host { get; private set; }
        public AppPaths Paths { get; }
        public AuditTrailService AuditTrail { get; }
        public SnapshotManager Snapshots { get; }
        public ScriptsModule Scripts { get; }
        public ToolkitModule Toolkit { get; }
        public DefenderModule Defender { get; }
        public RegistryModule Registry { get; }
        public IList<IToolModule> Modules { get; }

        public WinCenterSession(AppPaths paths = null)
        {
            Paths = paths ?? new AppPaths();
            Host = HostProbeEngine.Probe();
            AuditTrail = new AuditTrailService(Paths, Host.Hostname);
            Snapshots = new SnapshotManager(Paths);

            Scripts = new ScriptsModule(Paths, AuditTrail);
            Toolkit = new ToolkitModule(AuditTrail);
            Defender = new DefenderModule(AuditTrail, Snapshots);
            Registry = new RegistryModule(Paths, AuditTrail, Snapshots);

            Modules = new List<IToolModule>
            {
                Scripts,
                Toolkit,
                Defender,
                Registry
            };
        }

        public void RefreshHost()
        {
            Host = HostProbeEngine.Probe();
        }
    }
}
