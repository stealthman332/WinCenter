using System;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace WinCenter.Core.Tools
{
    public sealed class DownloadProgressInfo
    {
        public string Message { get; set; }
        public long BytesReceived { get; set; }
        public long? TotalBytes { get; set; }

        public int? PercentComplete
        {
            get
            {
                if (!TotalBytes.HasValue || TotalBytes.Value <= 0)
                {
                    return null;
                }
                return (int)Math.Min(100, (BytesReceived * 100L) / TotalBytes.Value);
            }
        }
    }

    /// <summary>
    /// Handles full bundle downloads, direct binary transfers, selective archive extractions, and SHA-256 verification.
    /// </summary>
    public sealed class ToolDownloader
    {
        public async Task DownloadFileAsync(
            string url,
            string destinationPath,
            string expectedSha256 = null,
            IProgress<DownloadProgressInfo> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(url))
            {
                throw new ArgumentException("Download URL is required.", nameof(url));
            }

            string dir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string tempPath = destinationPath + ".part_" + Guid.NewGuid().ToString("N");
            try
            {
                using (var client = CreateHttpClient())
                using (HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false))
                {
                    response.EnsureSuccessStatusCode();
                    long? totalBytes = response.Content.Headers.ContentLength;

                    using (Stream remoteStream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false))
                    using (var localStream = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true))
                    {
                        var buffer = new byte[81920];
                        long totalRead = 0;
                        int read;
                        while ((read = await remoteStream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
                        {
                            await localStream.WriteAsync(buffer, 0, read, cancellationToken).ConfigureAwait(false);
                            totalRead += read;

                            if (progress != null)
                            {
                                progress.Report(new DownloadProgressInfo
                                {
                                    Message = "Downloading " + Path.GetFileName(destinationPath),
                                    BytesReceived = totalRead,
                                    TotalBytes = totalBytes
                                });
                            }
                        }
                    }
                }

                VerifySha256IfPresent(tempPath, expectedSha256);
                ReplaceDestinationFile(tempPath, destinationPath);
            }
            catch
            {
                TryDelete(tempPath);
                throw;
            }
        }

        public async Task DownloadSingleFromBundleAsync(
            BundleEntry bundle,
            ToolEntry tool,
            string destinationPath,
            IProgress<DownloadProgressInfo> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (bundle == null)
            {
                throw new ArgumentNullException(nameof(bundle));
            }
            if (tool == null)
            {
                throw new ArgumentNullException(nameof(tool));
            }

            if (progress != null)
            {
                progress.Report(new DownloadProgressInfo
                {
                    Message = "Fetching " + tool.name + " selectively from " + bundle.name + "..."
                });
            }

            using (var source = new HttpRangeByteSource(bundle.archiveUrl))
            {
                await RangeZipExtractor.ExtractEntryAsync(
                    source,
                    tool.archiveEntryPath,
                    destinationPath,
                    cancellationToken).ConfigureAwait(false);
            }

            VerifySha256IfPresent(destinationPath, tool.sha256);

            if (progress != null)
            {
                progress.Report(new DownloadProgressInfo
                {
                    Message = "Downloaded " + tool.name,
                    BytesReceived = tool.sizeBytes,
                    TotalBytes = tool.sizeBytes > 0 ? (long?)tool.sizeBytes : null
                });
            }
        }

        public async Task<int> DownloadAndExtractBundleAsync(
            BundleEntry bundle,
            string destinationRoot,
            IProgress<DownloadProgressInfo> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            if (bundle == null)
            {
                throw new ArgumentNullException(nameof(bundle));
            }

            string targetDir = string.IsNullOrWhiteSpace(destinationRoot) ? bundle.targetDir : destinationRoot;
            Directory.CreateDirectory(targetDir);

            string tempZip = Path.Combine(
                Path.GetTempPath(),
                "WinCenter_bundle_" + Guid.NewGuid().ToString("N") + ".zip");

            try
            {
                await DownloadFileAsync(bundle.archiveUrl, tempZip, bundle.sha256, progress, cancellationToken)
                    .ConfigureAwait(false);

                if (progress != null)
                {
                    progress.Report(new DownloadProgressInfo
                    {
                        Message = "Extracting " + bundle.name + " to " + targetDir + "..."
                    });
                }

                return ExtractZipArchiveSafely(tempZip, targetDir, bundle.stripSingleTopLevelDir);
            }
            finally
            {
                TryDelete(tempZip);
            }
        }

        public static int ExtractZipArchiveSafely(string zipPath, string destinationDir, bool stripSingleTopLevelDir)
        {
            string fullDestRoot = Path.GetFullPath(destinationDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar);
            int extractedCount = 0;

            using (ZipArchive archive = ZipFile.OpenRead(zipPath))
            {
                string commonRoot = stripSingleTopLevelDir ? DetectSingleTopLevelFolder(archive) : null;

                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    if (string.IsNullOrEmpty(entry.Name))
                    {
                        continue;
                    }

                    string relativePath = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
                    if (!string.IsNullOrEmpty(commonRoot) &&
                        relativePath.StartsWith(commonRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    {
                        relativePath = relativePath.Substring(commonRoot.Length + 1);
                    }

                    if (string.IsNullOrWhiteSpace(relativePath))
                    {
                        continue;
                    }

                    string targetPath = Path.GetFullPath(Path.Combine(fullDestRoot, relativePath));
                    if (!targetPath.StartsWith(fullDestRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException("Blocked unsafe ZIP entry path: " + entry.FullName);
                    }

                    string parent = Path.GetDirectoryName(targetPath);
                    if (!string.IsNullOrEmpty(parent))
                    {
                        Directory.CreateDirectory(parent);
                    }

                    entry.ExtractToFile(targetPath, true);
                    extractedCount++;
                }
            }

            return extractedCount;
        }

        public static string ComputeSha256Hex(string filePath)
        {
            using (var sha = SHA256.Create())
            using (var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] hash = sha.ComputeHash(stream);
                return BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
            }
        }

        private static string DetectSingleTopLevelFolder(ZipArchive archive)
        {
            string root = null;
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string norm = entry.FullName.Replace('\\', '/').Trim('/');
                if (string.IsNullOrEmpty(norm))
                {
                    continue;
                }

                int slash = norm.IndexOf('/');
                if (slash <= 0)
                {
                    return null;
                }

                string candidate = norm.Substring(0, slash);
                if (root == null)
                {
                    root = candidate;
                }
                else if (!root.Equals(candidate, StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }
            }
            return root;
        }

        private static void VerifySha256IfPresent(string filePath, string expectedSha256)
        {
            if (string.IsNullOrWhiteSpace(expectedSha256))
            {
                return;
            }

            string actual = ComputeSha256Hex(filePath);
            if (!actual.Equals(expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    string.Format("SHA-256 verification failed. Expected {0}, got {1}.", expectedSha256, actual));
            }
        }

        private static void ReplaceDestinationFile(string tempPath, string destinationPath)
        {
            if (File.Exists(destinationPath))
            {
                File.Delete(destinationPath);
            }
            File.Move(tempPath, destinationPath);
        }

        private static HttpClient CreateHttpClient()
        {
            var client = new HttpClient
            {
                Timeout = TimeSpan.FromMinutes(10)
            };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("WinCenter/0.1.0");
            return client;
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch
            {
                // Ignore temp cleanup failures.
            }
        }
    }
}
