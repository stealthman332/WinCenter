using System.Collections.Generic;

namespace WinCenter.Core.Registry
{
    public sealed class RegistryHotspotConfig
    {
        public string schemaVersion { get; set; }
        public List<RegistryHotspotRule> hotspots { get; set; } = new List<RegistryHotspotRule>();
    }

    public sealed class RegistryHotspotRule
    {
        public string id { get; set; }
        public string name { get; set; }
        public string category { get; set; }
        public string hive { get; set; }
        public string subKey { get; set; }
        public bool includeSubKeys { get; set; }
        public bool checkBothViews { get; set; }
        public bool inspectBinaryValues { get; set; }
        public List<string> targetValueNames { get; set; } = new List<string>();
    }

    public sealed class RegistryAclSummary
    {
        public string Owner { get; set; }
        public bool HasAdminDenyAce { get; set; }
        public bool AdminsHaveReadAccess { get; set; }
        public bool AdminsHaveWriteAccess { get; set; }
        public bool IsTampered { get { return HasAdminDenyAce || !AdminsHaveReadAccess; } }
        public string Summary { get; set; }
    }

    public sealed class RegistryHotspotFinding
    {
        public string Category { get; set; }
        public string RuleName { get; set; }
        public string Hive { get; set; }
        public string ViewLabel { get; set; }
        public string KeyPath { get; set; }
        public string ValueName { get; set; }
        public string ValueKind { get; set; }
        public string Data { get; set; }
        public string BinaryStatus { get; set; }
        public string AclStatus { get; set; }
        public string Risk { get; set; }
        public bool AccessDenied { get; set; }
        public bool AclTampered { get; set; }
    }

    public sealed class RegistryValueItem
    {
        public string Name { get; set; }
        public string Kind { get; set; }
        public string Data { get; set; }
        public string BinaryStatus { get; set; }
    }

    public sealed class RegistryKeyInspection
    {
        public string Hive { get; set; }
        public string ViewLabel { get; set; }
        public string SubKeyPath { get; set; }
        public bool Exists { get; set; }
        public bool AccessDenied { get; set; }
        public RegistryAclSummary Acl { get; set; }
        public List<string> SubKeyNames { get; set; } = new List<string>();
        public List<RegistryValueItem> Values { get; set; } = new List<RegistryValueItem>();
    }

    public sealed class RegistrySnapshotEntry
    {
        public string Hive { get; set; }
        public string ViewLabel { get; set; }
        public string KeyPath { get; set; }
        public string ValueName { get; set; }
        public string ValueKind { get; set; }
        public string Data { get; set; }
    }

    public sealed class RegistrySnapshot
    {
        public string CreatedUtc { get; set; }
        public string Hostname { get; set; }
        public List<RegistrySnapshotEntry> Entries { get; set; } = new List<RegistrySnapshotEntry>();
    }

    public enum RegistryDiffKind
    {
        Added = 0,
        Removed = 1,
        Modified = 2
    }

    public sealed class RegistryDiffItem
    {
        public RegistryDiffKind Kind { get; set; }
        public string Hive { get; set; }
        public string ViewLabel { get; set; }
        public string KeyPath { get; set; }
        public string ValueName { get; set; }
        public string BaselineData { get; set; }
        public string CurrentData { get; set; }
    }
}
