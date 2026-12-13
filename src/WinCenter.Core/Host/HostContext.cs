namespace WinCenter.Core.Host
{
    public enum PrivilegeTier
    {
        StandardUser = 0,
        Administrator = 1,
        System = 2
    }

    public enum DomainRoleType
    {
        Unknown = -1,
        StandaloneWorkstation = 0,
        MemberWorkstation = 1,
        StandaloneServer = 2,
        MemberServer = 3,
        BackupDomainController = 4,
        PrimaryDomainController = 5
    }

    /// <summary>
    /// Immutable snapshot of host identity, OS capabilities, domain role, and security context.
    /// </summary>
    public sealed class HostContext
    {
        public string Hostname { get; set; }
        public string OsProductName { get; set; }
        public string OsDisplayVersion { get; set; }
        public string OsVersion { get; set; }
        public string OsBuild { get; set; }
        public string InstallationType { get; set; }
        public bool Is64BitOs { get; set; }
        public bool IsServerCore { get; set; }
        public bool HasDesktopUi { get; set; }
        public DomainRoleType DomainRole { get; set; }
        public string DomainName { get; set; }
        public bool PartOfDomain { get; set; }
        public PrivilegeTier PrivilegeTier { get; set; }
        public string CurrentUser { get; set; }
        public string JjExePath { get; set; }
        public int DotNetRelease { get; set; }

        public bool IsDomainController
        {
            get
            {
                return DomainRole == DomainRoleType.PrimaryDomainController ||
                       DomainRole == DomainRoleType.BackupDomainController;
            }
        }

        public bool IsServer
        {
            get
            {
                return DomainRole == DomainRoleType.StandaloneServer ||
                       DomainRole == DomainRoleType.MemberServer ||
                       IsDomainController;
            }
        }
    }
}
