using System.Collections.Generic;

namespace WinCenter.Core.Tools
{
    public sealed class ToolsManifest
    {
        public string schemaVersion { get; set; }
        public string defaultRootDir { get; set; }
        public List<BundleEntry> bundles { get; set; } = new List<BundleEntry>();
        public List<PackEntry> packs { get; set; } = new List<PackEntry>();
        public List<ToolEntry> tools { get; set; } = new List<ToolEntry>();
    }

    public sealed class BundleEntry
    {
        public string id { get; set; }
        public string name { get; set; }
        public string description { get; set; }
        public string archiveUrl { get; set; }
        public string targetDir { get; set; }
        public bool stripSingleTopLevelDir { get; set; }
        public string sha256 { get; set; }
    }

    public sealed class PackEntry
    {
        public string id { get; set; }
        public string name { get; set; }
        public string description { get; set; }
        public List<string> toolIds { get; set; } = new List<string>();
    }

    public sealed class ToolEntry
    {
        public string id { get; set; }
        public string name { get; set; }
        public string category { get; set; }
        public string description { get; set; }
        public string installMode { get; set; }
        public string relativePath { get; set; }
        public string absoluteTargetPath { get; set; }
        public string downloadUrl { get; set; }
        public string archiveBundleId { get; set; }
        public string archiveEntryPath { get; set; }
        public long sizeBytes { get; set; }
        public string sha256 { get; set; }
        public bool requiresAdmin { get; set; }
        public bool isCli { get; set; }
        public string defaultLaunchArgs { get; set; }
    }
}
