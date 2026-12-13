using WinCenter.Core.Host;

namespace WinCenter.Modules.Contracts
{
    /// <summary>
    /// Base contract for pluggable WinCenter UI and CLI modules.
    /// </summary>
    public interface IToolModule
    {
        string Id { get; }
        string DisplayName { get; }
        string Description { get; }
        int SortOrder { get; }
        bool CanActivate(HostContext context);
    }
}
