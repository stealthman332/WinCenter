using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace WinCenter.Core.Security
{
    public enum SignatureStatus
    {
        Unknown = 0,
        SignedTrusted = 1,
        SignedUntrusted = 2,
        Unsigned = 3,
        MissingFile = 4
    }

    public sealed class FileTrustAssessment
    {
        public string ExtractedPath { get; set; }
        public bool FileExists { get; set; }
        public SignatureStatus SignatureStatus { get; set; }
        public string SignerSubject { get; set; }
        public bool HasSuspiciousIndicator { get; set; }
        public string IndicatorNotes { get; set; }
    }

    /// <summary>
    /// Extracts executable paths from command strings, checks Authenticode trust, and flags common Red Team indicators.
    /// </summary>
    public static class FileTrustHelper
    {
        private static readonly string[] SuspiciousKeywords =
        {
            "\\temp\\",
            "\\appdata\\",
            "\\users\\public\\",
            "\\programdata\\",
            "\\perflogs\\",
            "-encodedcommand",
            " -enc ",
            "frombase64string",
            "mshta",
            "regsvr32",
            "rundll32",
            "certutil",
            "bitsadmin",
            "wscript",
            "cscript",
            "invoke-expression",
            "iex(",
            "downloadstring"
        };

        private static readonly string[] ExecutableExtensions =
        {
            ".exe", ".dll", ".sys", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".cpl"
        };

        public static FileTrustAssessment AssessCommandString(string rawCommand)
        {
            var assessment = new FileTrustAssessment
            {
                SignatureStatus = SignatureStatus.Unknown
            };

            if (string.IsNullOrWhiteSpace(rawCommand))
            {
                return assessment;
            }

            string trimmed = rawCommand.Trim();
            var notes = new List<string>();
            string lower = trimmed.ToLowerInvariant();
            foreach (string keyword in SuspiciousKeywords)
            {
                if (lower.Contains(keyword))
                {
                    assessment.HasSuspiciousIndicator = true;
                    notes.Add("Pattern: " + keyword.Trim());
                }
            }

            string candidate = ExtractExecutablePath(trimmed);
            if (!string.IsNullOrEmpty(candidate))
            {
                string resolved = ResolveSystemBinaryPath(candidate);
                assessment.ExtractedPath = resolved ?? candidate;
                assessment.FileExists = !string.IsNullOrEmpty(resolved) && File.Exists(resolved);

                if (!assessment.FileExists)
                {
                    assessment.SignatureStatus = SignatureStatus.MissingFile;
                    assessment.HasSuspiciousIndicator = true;
                    notes.Add("Target binary missing on disk");
                }
                else
                {
                    InspectAuthenticode(resolved, assessment, notes);
                }
            }

            assessment.IndicatorNotes = string.Join("; ", notes);
            return assessment;
        }

        public static string ExtractExecutablePath(string rawCommand)
        {
            if (string.IsNullOrWhiteSpace(rawCommand))
            {
                return null;
            }

            string expanded = Environment.ExpandEnvironmentVariables(rawCommand.Trim());
            if (expanded.StartsWith("\\??\\", StringComparison.Ordinal))
            {
                expanded = expanded.Substring(4);
            }
            if (expanded.StartsWith("System32\\", StringComparison.OrdinalIgnoreCase))
            {
                expanded = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), expanded);
            }

            if (expanded.StartsWith("\"", StringComparison.Ordinal))
            {
                int closeQuote = expanded.IndexOf('"', 1);
                if (closeQuote > 1)
                {
                    return expanded.Substring(1, closeQuote - 1);
                }
            }

            string lower = expanded.ToLowerInvariant();
            foreach (string ext in ExecutableExtensions)
            {
                int extIdx = lower.IndexOf(ext, StringComparison.Ordinal);
                if (extIdx >= 0)
                {
                    int end = extIdx + ext.Length;
                    if (end == expanded.Length || char.IsWhiteSpace(expanded[end]) || expanded[end] == ',')
                    {
                        return expanded.Substring(0, end).Trim('"');
                    }
                }
            }

            int firstSpace = expanded.IndexOf(' ');
            return firstSpace > 0 ? expanded.Substring(0, firstSpace) : expanded;
        }

        private static string ResolveSystemBinaryPath(string candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                return null;
            }

            if (File.Exists(candidate))
            {
                return candidate;
            }

            if (!Path.IsPathRooted(candidate))
            {
                string sys32 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), candidate);
                if (File.Exists(sys32))
                {
                    return sys32;
                }

                string winDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), candidate);
                if (File.Exists(winDir))
                {
                    return winDir;
                }
            }

            return null;
        }

        private static void InspectAuthenticode(string filePath, FileTrustAssessment assessment, List<string> notes)
        {
            bool embeddedTrusted = WinVerifyTrustHelper.VerifyEmbeddedSignature(filePath);
            if (embeddedTrusted)
            {
                assessment.SignatureStatus = SignatureStatus.SignedTrusted;
                assessment.SignerSubject = TryReadCertificateSubject(filePath);
                return;
            }

            string catalogSigner;
            if (WinVerifyTrustHelper.VerifyCatalogSignature(filePath, out catalogSigner))
            {
                assessment.SignatureStatus = SignatureStatus.SignedTrusted;
                assessment.SignerSubject = !string.IsNullOrEmpty(catalogSigner)
                    ? catalogSigner
                    : "CN=Microsoft Windows (Catalog)";
                return;
            }

            string signer = TryReadCertificateSubject(filePath);
            if (!string.IsNullOrEmpty(signer))
            {
                assessment.SignatureStatus = SignatureStatus.SignedUntrusted;
                assessment.SignerSubject = signer;
                assessment.HasSuspiciousIndicator = true;
                notes.Add("Untrusted signature");
            }
            else
            {
                assessment.SignatureStatus = SignatureStatus.Unsigned;
                assessment.HasSuspiciousIndicator = true;
                notes.Add("Unsigned binary/script");
            }
        }

        private static string TryReadCertificateSubject(string filePath)
        {
            try
            {
                X509Certificate cert = X509Certificate.CreateFromSignedFile(filePath);
                return cert != null ? cert.Subject : null;
            }
            catch
            {
                return null;
            }
        }

        private static class WinVerifyTrustHelper
        {
            private static readonly Guid WintrustActionGenericVerifyV2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

            private const uint WtdUiNone = 2;
            private const uint WtdRevokeNone = 0;
            private const uint WtdChoiceFile = 1;
            private const uint WtdChoiceCatalog = 2;
            private const uint WtdStateActionVerify = 1;
            private const uint WtdStateActionClose = 2;

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            private struct WinTrustFileInfo
            {
                public uint cbStruct;
                public string pcwszFilePath;
                public IntPtr hFile;
                public IntPtr pgKnownSubject;
            }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            private struct WinTrustCatalogInfo
            {
                public uint cbStruct;
                public uint dwCatalogVersion;
                public string pcwszCatalogFilePath;
                public string pcwszMemberTag;
                public string pcwszMemberFilePath;
                public IntPtr hMemberFile;
                public IntPtr pbCalculatedFileHash;
                public uint cbCalculatedFileHash;
                public IntPtr pcCatalogContext;
            }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            private struct WinTrustData
            {
                public uint cbStruct;
                public IntPtr pPolicyCallbackData;
                public IntPtr pSIPClientData;
                public uint dwUIChoice;
                public uint fdwRevocationChecks;
                public uint dwUnionChoice;
                public IntPtr pUnionInfo;
                public uint dwStateAction;
                public IntPtr hWVTStateData;
                public string pwszURLReference;
                public uint dwProvFlags;
                public uint dwUIContext;
            }

            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            private struct CatalogInfo
            {
                public uint cbStruct;
                [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
                public string wszCatalogFile;
            }

            [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
            private static extern int WinVerifyTrust(
                IntPtr hwnd,
                [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID,
                ref WinTrustData pWVTData);

            [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern bool CryptCATAdminAcquireContext(
                out IntPtr phCatAdmin,
                IntPtr pgSubsystem,
                uint dwFlags);

            [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern bool CryptCATAdminAcquireContext2(
                out IntPtr phCatAdmin,
                IntPtr pgSubsystem,
                string pwszHashAlgorithm,
                IntPtr pStrongHashPolicy,
                uint dwFlags);

            [DllImport("wintrust.dll", SetLastError = true)]
            private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

            [DllImport("wintrust.dll", SetLastError = true)]
            private static extern bool CryptCATAdminCalcHashFromFileHandle(
                IntPtr hFile,
                ref int pcbHash,
                byte[] pbHash,
                uint dwFlags);

            [DllImport("wintrust.dll", SetLastError = true)]
            private static extern bool CryptCATAdminCalcHashFromFileHandle2(
                IntPtr hCatAdmin,
                IntPtr hFile,
                ref int pcbHash,
                byte[] pbHash,
                uint dwFlags);

            [DllImport("wintrust.dll", SetLastError = true)]
            private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
                IntPtr hCatAdmin,
                byte[] pbHash,
                int cbHash,
                uint dwFlags,
                ref IntPtr phPrevCatInfo);

            [DllImport("wintrust.dll", SetLastError = true)]
            private static extern bool CryptCATAdminReleaseCatalogContext(
                IntPtr hCatAdmin,
                IntPtr hCatInfo,
                uint dwFlags);

            [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            private static extern bool CryptCATCatalogInfoFromContext(
                IntPtr hCatInfo,
                ref CatalogInfo psCatInfo,
                uint dwFlags);

            public static bool VerifyEmbeddedSignature(string filePath)
            {
                IntPtr filePtr = IntPtr.Zero;
                try
                {
                    var fileInfo = new WinTrustFileInfo
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustFileInfo)),
                        pcwszFilePath = filePath,
                        hFile = IntPtr.Zero,
                        pgKnownSubject = IntPtr.Zero
                    };

                    filePtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WinTrustFileInfo)));
                    Marshal.StructureToPtr(fileInfo, filePtr, false);

                    var data = new WinTrustData
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustData)),
                        dwUIChoice = WtdUiNone,
                        fdwRevocationChecks = WtdRevokeNone,
                        dwUnionChoice = WtdChoiceFile,
                        pUnionInfo = filePtr,
                        dwStateAction = WtdStateActionVerify
                    };

                    int result = WinVerifyTrust(new IntPtr(-1), WintrustActionGenericVerifyV2, ref data);
                    data.dwStateAction = WtdStateActionClose;
                    WinVerifyTrust(new IntPtr(-1), WintrustActionGenericVerifyV2, ref data);

                    return result == 0;
                }
                catch
                {
                    return false;
                }
                finally
                {
                    if (filePtr != IntPtr.Zero)
                    {
                        Marshal.FreeCoTaskMem(filePtr);
                    }
                }
            }

            public static bool VerifyCatalogSignature(string filePath, out string catalogSignerSubject)
            {
                catalogSignerSubject = null;
                if (TryVerifyWithCatalogAlgorithm(filePath, "SHA256", out catalogSignerSubject))
                {
                    return true;
                }
                return TryVerifyWithCatalogAlgorithm(filePath, null, out catalogSignerSubject);
            }

            private static bool TryVerifyWithCatalogAlgorithm(string filePath, string hashAlgorithm, out string catalogSignerSubject)
            {
                catalogSignerSubject = null;
                IntPtr hCatAdmin = IntPtr.Zero;
                IntPtr hCatInfo = IntPtr.Zero;

                try
                {
                    bool acquired = hashAlgorithm != null
                        ? CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, hashAlgorithm, IntPtr.Zero, 0)
                        : CryptCATAdminAcquireContext(out hCatAdmin, IntPtr.Zero, 0);

                    if (!acquired || hCatAdmin == IntPtr.Zero)
                    {
                        return false;
                    }

                    byte[] hashBytes;
                    using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();
                        int hashLen = 0;
                        bool sized = hashAlgorithm != null
                            ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0)
                            : CryptCATAdminCalcHashFromFileHandle(hFile, ref hashLen, null, 0);

                        if (hashLen <= 0)
                        {
                            return false;
                        }

                        hashBytes = new byte[hashLen];
                        bool hashed = hashAlgorithm != null
                            ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hashBytes, 0)
                            : CryptCATAdminCalcHashFromFileHandle(hFile, ref hashLen, hashBytes, 0);
                        if (!hashed)
                        {
                            return false;
                        }
                    }

                    IntPtr prev = IntPtr.Zero;
                    hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashBytes.Length, 0, ref prev);
                    if (hCatInfo == IntPtr.Zero)
                    {
                        return false;
                    }

                    var catInfo = new CatalogInfo
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(CatalogInfo))
                    };
                    if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) ||
                        string.IsNullOrEmpty(catInfo.wszCatalogFile))
                    {
                        return false;
                    }

                    string memberTag = BitConverter.ToString(hashBytes).Replace("-", string.Empty);
                    bool verified = VerifyCatalogFileTrust(catInfo.wszCatalogFile, memberTag, filePath);
                    if (verified)
                    {
                        catalogSignerSubject = TryReadCertificateSubject(catInfo.wszCatalogFile);
                    }
                    return verified;
                }
                catch
                {
                    return false;
                }
                finally
                {
                    if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero)
                    {
                        CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                    }
                    if (hCatAdmin != IntPtr.Zero)
                    {
                        CryptCATAdminReleaseContext(hCatAdmin, 0);
                    }
                }
            }

            private static bool VerifyCatalogFileTrust(string catalogPath, string memberTag, string memberFilePath)
            {
                IntPtr catPtr = IntPtr.Zero;
                try
                {
                    var catTrust = new WinTrustCatalogInfo
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustCatalogInfo)),
                        dwCatalogVersion = 0,
                        pcwszCatalogFilePath = catalogPath,
                        pcwszMemberTag = memberTag,
                        pcwszMemberFilePath = memberFilePath,
                        hMemberFile = IntPtr.Zero,
                        pbCalculatedFileHash = IntPtr.Zero,
                        cbCalculatedFileHash = 0,
                        pcCatalogContext = IntPtr.Zero
                    };

                    catPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WinTrustCatalogInfo)));
                    Marshal.StructureToPtr(catTrust, catPtr, false);

                    var data = new WinTrustData
                    {
                        cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustData)),
                        dwUIChoice = WtdUiNone,
                        fdwRevocationChecks = WtdRevokeNone,
                        dwUnionChoice = WtdChoiceCatalog,
                        pUnionInfo = catPtr,
                        dwStateAction = WtdStateActionVerify
                    };

                    int result = WinVerifyTrust(new IntPtr(-1), WintrustActionGenericVerifyV2, ref data);
                    data.dwStateAction = WtdStateActionClose;
                    WinVerifyTrust(new IntPtr(-1), WintrustActionGenericVerifyV2, ref data);
                    return result == 0;
                }
                catch
                {
                    return false;
                }
                finally
                {
                    if (catPtr != IntPtr.Zero)
                    {
                        Marshal.FreeCoTaskMem(catPtr);
                    }
                }
            }
        }
    }
}
