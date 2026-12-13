using System;

namespace WinCenter.Core.Logging
{
    public sealed class AuditRecord
    {
        public string TimestampUtc { get; set; }
        public string Hostname { get; set; }
        public string User { get; set; }
        public string PrivilegeTier { get; set; }
        public string Module { get; set; }
        public string Action { get; set; }
        public string Target { get; set; }
        public string Status { get; set; }
        public string Details { get; set; }
    }
}
