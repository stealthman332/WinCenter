using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WinCenter.Core.Tools
{
    public interface IRangeByteSource
    {
        Task<long> GetTotalLengthAsync(CancellationToken cancellationToken);
        Task<byte[]> ReadRangeAsync(long start, long endInclusive, CancellationToken cancellationToken);
    }

    public sealed class RangeNotSupportedException : Exception
    {
        public RangeNotSupportedException(string message) : base(message) { }
    }

    public sealed class ZipCentralDirectoryEntry
    {
        public string FullName { get; set; }
        public ushort CompressionMethod { get; set; }
        public ushort GeneralPurposeFlags { get; set; }
        public uint Crc32 { get; set; }
        public long CompressedSize { get; set; }
        public long UncompressedSize { get; set; }
        public long LocalHeaderOffset { get; set; }
    }

    /// <summary>
    /// Byte-range ZIP source backed by HttpClient with explicit redirect resolution so Range headers survive CDN hops.
    /// </summary>
    public sealed class HttpRangeByteSource : IRangeByteSource, IDisposable
    {
        private readonly HttpClient _client;
        private readonly string _initialUrl;
        private string _resolvedUrl;
        private long? _totalLength;

        public HttpRangeByteSource(string url, HttpMessageHandler handler = null)
        {
            _initialUrl = url ?? throw new ArgumentNullException(nameof(url));
            var clientHandler = handler ?? new HttpClientHandler
            {
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None
            };
            _client = new HttpClient(clientHandler)
            {
                Timeout = TimeSpan.FromSeconds(120)
            };
            _client.DefaultRequestHeaders.UserAgent.ParseAdd("WinCenter/0.1.0");
        }

        public async Task<long> GetTotalLengthAsync(CancellationToken cancellationToken)
        {
            if (_totalLength.HasValue)
            {
                return _totalLength.Value;
            }

            await ResolveEndpointAsync(cancellationToken).ConfigureAwait(false);
            if (_totalLength.HasValue)
            {
                return _totalLength.Value;
            }

            // Fallback probe with single-byte Range request when Content-Length was omitted on HEAD.
            var req = new HttpRequestMessage(HttpMethod.Get, _resolvedUrl);
            req.Headers.Range = new RangeHeaderValue(0, 0);
            using (HttpResponseMessage resp = await _client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false))
            {
                if (resp.StatusCode != HttpStatusCode.PartialContent || resp.Content.Headers.ContentRange == null || !resp.Content.Headers.ContentRange.Length.HasValue)
                {
                    throw new RangeNotSupportedException("Remote server does not support HTTP byte-range requests.");
                }

                _totalLength = resp.Content.Headers.ContentRange.Length.Value;
                return _totalLength.Value;
            }
        }

        public async Task<byte[]> ReadRangeAsync(long start, long endInclusive, CancellationToken cancellationToken)
        {
            if (endInclusive < start)
            {
                throw new ArgumentOutOfRangeException(nameof(endInclusive));
            }

            await ResolveEndpointAsync(cancellationToken).ConfigureAwait(false);

            var req = new HttpRequestMessage(HttpMethod.Get, _resolvedUrl);
            req.Headers.Range = new RangeHeaderValue(start, endInclusive);

            using (HttpResponseMessage resp = await _client.SendAsync(req, HttpCompletionOption.ResponseContentRead, cancellationToken).ConfigureAwait(false))
            {
                if (resp.StatusCode != HttpStatusCode.PartialContent)
                {
                    throw new RangeNotSupportedException(
                        string.Format("Expected HTTP 206 Partial Content for range {0}-{1}, received {2}.",
                            start, endInclusive, (int)resp.StatusCode));
                }

                return await resp.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
            }
        }

        private async Task ResolveEndpointAsync(CancellationToken cancellationToken)
        {
            if (_resolvedUrl != null)
            {
                return;
            }

            string currentUrl = _initialUrl;
            for (int hop = 0; hop < 8; hop++)
            {
                using (var req = new HttpRequestMessage(HttpMethod.Head, currentUrl))
                using (HttpResponseMessage resp = await _client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false))
                {
                    if (IsRedirect(resp.StatusCode) && resp.Headers.Location != null)
                    {
                        Uri nextUri = resp.Headers.Location.IsAbsoluteUri
                            ? resp.Headers.Location
                            : new Uri(new Uri(currentUrl), resp.Headers.Location);
                        currentUrl = nextUri.ToString();
                        continue;
                    }

                    if (resp.StatusCode == HttpStatusCode.MethodNotAllowed)
                    {
                        _resolvedUrl = currentUrl;
                        return;
                    }

                    resp.EnsureSuccessStatusCode();
                    _resolvedUrl = currentUrl;
                    if (resp.Content.Headers.ContentLength.HasValue)
                    {
                        _totalLength = resp.Content.Headers.ContentLength.Value;
                    }
                    return;
                }
            }

            throw new InvalidOperationException("Too many HTTP redirects resolving archive URL.");
        }

        private static bool IsRedirect(HttpStatusCode code)
        {
            int status = (int)code;
            return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
        }

        public void Dispose()
        {
            _client.Dispose();
        }
    }

    /// <summary>
    /// Extracts a single file from a remote or local ZIP using byte-range reads of EOCD, Central Directory, and the target entry.
    /// </summary>
    public static class RangeZipExtractor
    {
        private const uint EocdSignature = 0x06054b50u;
        private const uint Zip64LocatorSignature = 0x07064b50u;
        private const uint Zip64EocdSignature = 0x06064b50u;
        private const uint CentralDirSignature = 0x02014b50u;
        private const uint LocalHeaderSignature = 0x04034b50u;

        public static async Task<IList<ZipCentralDirectoryEntry>> ReadDirectoryAsync(
            IRangeByteSource source,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            long totalLength = await source.GetTotalLengthAsync(cancellationToken).ConfigureAwait(false);
            if (totalLength < 22)
            {
                throw new InvalidDataException("Archive is too small to be a valid ZIP file.");
            }

            long tailSize = Math.Min(totalLength, 65536 + 64);
            long tailStart = totalLength - tailSize;
            byte[] tail = await source.ReadRangeAsync(tailStart, totalLength - 1, cancellationToken).ConfigureAwait(false);

            int eocdRelative = FindEocdOffset(tail);
            if (eocdRelative < 0)
            {
                throw new InvalidDataException("ZIP End-of-Central-Directory record was not found.");
            }

            ushort entryCount16 = BitConverter.ToUInt16(tail, eocdRelative + 10);
            uint cdSize32 = BitConverter.ToUInt32(tail, eocdRelative + 12);
            uint cdOffset32 = BitConverter.ToUInt32(tail, eocdRelative + 16);

            long cdSize = cdSize32;
            long cdOffset = cdOffset32;

            if (entryCount16 == 0xFFFF || cdSize32 == 0xFFFFFFFFu || cdOffset32 == 0xFFFFFFFFu)
            {
                long zip64EocdOffset = await ReadZip64EocdOffsetAsync(source, tailStart, tail, eocdRelative, cancellationToken).ConfigureAwait(false);
                byte[] zip64Eocd = await source.ReadRangeAsync(zip64EocdOffset, zip64EocdOffset + 55, cancellationToken).ConfigureAwait(false);
                if (BitConverter.ToUInt32(zip64Eocd, 0) != Zip64EocdSignature)
                {
                    throw new InvalidDataException("Invalid Zip64 EOCD signature.");
                }
                cdSize = BitConverter.ToInt64(zip64Eocd, 40);
                cdOffset = BitConverter.ToInt64(zip64Eocd, 48);
            }

            if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > totalLength)
            {
                throw new InvalidDataException("ZIP Central Directory bounds are invalid.");
            }

            byte[] cdBytes;
            if (cdOffset >= tailStart && cdOffset + cdSize <= totalLength)
            {
                int localStart = (int)(cdOffset - tailStart);
                cdBytes = new byte[cdSize];
                Buffer.BlockCopy(tail, localStart, cdBytes, 0, (int)cdSize);
            }
            else
            {
                cdBytes = await source.ReadRangeAsync(cdOffset, cdOffset + cdSize - 1, cancellationToken).ConfigureAwait(false);
            }

            return ParseCentralDirectory(cdBytes);
        }

        public static async Task<ZipCentralDirectoryEntry> ExtractEntryAsync(
            IRangeByteSource source,
            string targetEntryPath,
            string destinationFilePath,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            IList<ZipCentralDirectoryEntry> entries = await ReadDirectoryAsync(source, cancellationToken).ConfigureAwait(false);
            ZipCentralDirectoryEntry match = FindMatchingEntry(entries, targetEntryPath);
            if (match == null)
            {
                throw new FileNotFoundException("ZIP archive does not contain entry: " + targetEntryPath);
            }

            if (match.CompressionMethod != 0 && match.CompressionMethod != 8)
            {
                throw new NotSupportedException(
                    string.Format("Unsupported ZIP compression method {0} for entry {1}.",
                        match.CompressionMethod, match.FullName));
            }

            long totalLength = await source.GetTotalLengthAsync(cancellationToken).ConfigureAwait(false);
            long estimatedHeaderOverhead = 30 + Encoding.UTF8.GetByteCount(match.FullName) + 2048;
            long fetchEnd = Math.Min(totalLength - 1, match.LocalHeaderOffset + estimatedHeaderOverhead + match.CompressedSize - 1);

            byte[] chunk = await source.ReadRangeAsync(match.LocalHeaderOffset, fetchEnd, cancellationToken).ConfigureAwait(false);
            if (chunk.Length < 30 || BitConverter.ToUInt32(chunk, 0) != LocalHeaderSignature)
            {
                throw new InvalidDataException("Invalid ZIP Local File Header signature.");
            }

            ushort localNameLen = BitConverter.ToUInt16(chunk, 26);
            ushort localExtraLen = BitConverter.ToUInt16(chunk, 28);
            int payloadOffsetInChunk = 30 + localNameLen + localExtraLen;
            long payloadStartAbsolute = match.LocalHeaderOffset + payloadOffsetInChunk;

            byte[] compressedBytes;
            if (payloadOffsetInChunk + match.CompressedSize <= chunk.Length)
            {
                compressedBytes = new byte[match.CompressedSize];
                Buffer.BlockCopy(chunk, payloadOffsetInChunk, compressedBytes, 0, (int)match.CompressedSize);
            }
            else
            {
                compressedBytes = match.CompressedSize == 0
                    ? new byte[0]
                    : await source.ReadRangeAsync(
                        payloadStartAbsolute,
                        payloadStartAbsolute + match.CompressedSize - 1,
                        cancellationToken).ConfigureAwait(false);
            }

            string dir = Path.GetDirectoryName(destinationFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string tempPath = destinationFilePath + ".part_" + Guid.NewGuid().ToString("N");
            try
            {
                uint computedCrc;
                using (var outStream = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    computedCrc = DecompressAndWrite(compressedBytes, match.CompressionMethod, outStream);
                }

                if (computedCrc != match.Crc32)
                {
                    throw new InvalidDataException(
                        string.Format("CRC-32 mismatch for {0}: expected 0x{1:X8}, got 0x{2:X8}.",
                            match.FullName, match.Crc32, computedCrc));
                }

                if (File.Exists(destinationFilePath))
                {
                    File.Delete(destinationFilePath);
                }
                File.Move(tempPath, destinationFilePath);
            }
            catch
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
                throw;
            }

            return match;
        }

        public static ZipCentralDirectoryEntry FindMatchingEntry(IList<ZipCentralDirectoryEntry> entries, string targetEntryPath)
        {
            string normalizedTarget = NormalizeZipPath(targetEntryPath);

            // Check exact match first.
            foreach (ZipCentralDirectoryEntry entry in entries)
            {
                if (NormalizeZipPath(entry.FullName).Equals(normalizedTarget, StringComparison.OrdinalIgnoreCase))
                {
                    return entry;
                }
            }

            // Fallback: strip a single top-level directory prefix (e.g. Win_Condition/Autoruns64.exe -> Autoruns64.exe).
            foreach (ZipCentralDirectoryEntry entry in entries)
            {
                string norm = NormalizeZipPath(entry.FullName);
                int slash = norm.IndexOf('/');
                if (slash > 0 && slash + 1 < norm.Length)
                {
                    string stripped = norm.Substring(slash + 1);
                    if (stripped.Equals(normalizedTarget, StringComparison.OrdinalIgnoreCase))
                    {
                        return entry;
                    }
                }
            }

            return null;
        }

        private static uint DecompressAndWrite(byte[] compressedBytes, ushort method, Stream output)
        {
            if (method == 0)
            {
                output.Write(compressedBytes, 0, compressedBytes.Length);
                return Crc32Helper.Compute(compressedBytes, 0, compressedBytes.Length);
            }

            var buffer = new byte[65536];
            uint crc = 0;
            using (var input = new MemoryStream(compressedBytes, false))
            using (var deflate = new DeflateStream(input, CompressionMode.Decompress))
            {
                int read;
                while ((read = deflate.Read(buffer, 0, buffer.Length)) > 0)
                {
                    output.Write(buffer, 0, read);
                    crc = Crc32Helper.Update(crc, buffer, 0, read);
                }
            }
            return crc;
        }

        private static int FindEocdOffset(byte[] tail)
        {
            for (int i = tail.Length - 22; i >= 0; i--)
            {
                if (BitConverter.ToUInt32(tail, i) == EocdSignature)
                {
                    ushort commentLen = BitConverter.ToUInt16(tail, i + 20);
                    if (i + 22 + commentLen == tail.Length)
                    {
                        return i;
                    }
                }
            }
            return -1;
        }

        private static async Task<long> ReadZip64EocdOffsetAsync(
            IRangeByteSource source,
            long tailStart,
            byte[] tail,
            int eocdRelative,
            CancellationToken cancellationToken)
        {
            long eocdAbsolute = tailStart + eocdRelative;
            long locatorOffset = eocdAbsolute - 20;
            if (locatorOffset < 0)
            {
                throw new InvalidDataException("Missing Zip64 EOCD Locator.");
            }

            byte[] locator;
            if (locatorOffset >= tailStart)
            {
                int rel = (int)(locatorOffset - tailStart);
                locator = new byte[20];
                Buffer.BlockCopy(tail, rel, locator, 0, 20);
            }
            else
            {
                locator = await source.ReadRangeAsync(locatorOffset, locatorOffset + 19, cancellationToken).ConfigureAwait(false);
            }

            if (BitConverter.ToUInt32(locator, 0) != Zip64LocatorSignature)
            {
                throw new InvalidDataException("Invalid Zip64 EOCD Locator signature.");
            }

            return BitConverter.ToInt64(locator, 8);
        }

        private static IList<ZipCentralDirectoryEntry> ParseCentralDirectory(byte[] cdBytes)
        {
            var entries = new List<ZipCentralDirectoryEntry>();
            int pos = 0;

            while (pos + 46 <= cdBytes.Length)
            {
                if (BitConverter.ToUInt32(cdBytes, pos) != CentralDirSignature)
                {
                    throw new InvalidDataException("Unexpected signature inside ZIP Central Directory.");
                }

                ushort flags = BitConverter.ToUInt16(cdBytes, pos + 8);
                ushort method = BitConverter.ToUInt16(cdBytes, pos + 10);
                uint crc32 = BitConverter.ToUInt32(cdBytes, pos + 16);
                long compressedSize = BitConverter.ToUInt32(cdBytes, pos + 20);
                long uncompressedSize = BitConverter.ToUInt32(cdBytes, pos + 24);
                ushort nameLen = BitConverter.ToUInt16(cdBytes, pos + 28);
                ushort extraLen = BitConverter.ToUInt16(cdBytes, pos + 30);
                ushort commentLen = BitConverter.ToUInt16(cdBytes, pos + 32);
                long localHeaderOffset = BitConverter.ToUInt32(cdBytes, pos + 42);

                int varStart = pos + 46;
                if (varStart + nameLen + extraLen + commentLen > cdBytes.Length)
                {
                    throw new InvalidDataException("Truncated ZIP Central Directory entry.");
                }

                Encoding encoding = (flags & 0x0800) != 0 ? Encoding.UTF8 : Encoding.GetEncoding(437);
                string fileName = encoding.GetString(cdBytes, varStart, nameLen);

                if (compressedSize == 0xFFFFFFFFu || uncompressedSize == 0xFFFFFFFFu || localHeaderOffset == 0xFFFFFFFFu)
                {
                    ApplyZip64ExtraField(
                        cdBytes,
                        varStart + nameLen,
                        extraLen,
                        ref uncompressedSize,
                        ref compressedSize,
                        ref localHeaderOffset);
                }

                if (!fileName.EndsWith("/", StringComparison.Ordinal))
                {
                    entries.Add(new ZipCentralDirectoryEntry
                    {
                        FullName = fileName,
                        CompressionMethod = method,
                        GeneralPurposeFlags = flags,
                        Crc32 = crc32,
                        CompressedSize = compressedSize,
                        UncompressedSize = uncompressedSize,
                        LocalHeaderOffset = localHeaderOffset
                    });
                }

                pos = varStart + nameLen + extraLen + commentLen;
            }

            return entries;
        }

        private static void ApplyZip64ExtraField(
            byte[] buffer,
            int offset,
            int length,
            ref long uncompressedSize,
            ref long compressedSize,
            ref long localHeaderOffset)
        {
            int pos = offset;
            int end = offset + length;

            while (pos + 4 <= end)
            {
                ushort headerId = BitConverter.ToUInt16(buffer, pos);
                ushort dataSize = BitConverter.ToUInt16(buffer, pos + 2);
                int dataPos = pos + 4;
                if (dataPos + dataSize > end)
                {
                    break;
                }

                if (headerId == 0x0001)
                {
                    int cursor = dataPos;
                    if (uncompressedSize == 0xFFFFFFFFu && cursor + 8 <= dataPos + dataSize)
                    {
                        uncompressedSize = BitConverter.ToInt64(buffer, cursor);
                        cursor += 8;
                    }
                    if (compressedSize == 0xFFFFFFFFu && cursor + 8 <= dataPos + dataSize)
                    {
                        compressedSize = BitConverter.ToInt64(buffer, cursor);
                        cursor += 8;
                    }
                    if (localHeaderOffset == 0xFFFFFFFFu && cursor + 8 <= dataPos + dataSize)
                    {
                        localHeaderOffset = BitConverter.ToInt64(buffer, cursor);
                    }
                    return;
                }

                pos = dataPos + dataSize;
            }
        }

        private static string NormalizeZipPath(string path)
        {
            return (path ?? string.Empty).Replace('\\', '/').TrimStart('/');
        }
    }
}
