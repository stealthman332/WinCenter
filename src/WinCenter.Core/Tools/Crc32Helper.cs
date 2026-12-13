namespace WinCenter.Core.Tools
{
    /// <summary>
    /// Standard IEEE 802.3 CRC-32 checksum calculator for ZIP entry verification.
    /// </summary>
    public static class Crc32Helper
    {
        private static readonly uint[] Table = BuildTable();

        public static uint Compute(byte[] data, int offset, int count)
        {
            uint crc = 0xFFFFFFFFu;
            int end = offset + count;
            for (int i = offset; i < end; i++)
            {
                crc = (crc >> 8) ^ Table[(crc ^ data[i]) & 0xFF];
            }
            return ~crc;
        }

        public static uint Update(uint currentCrc, byte[] buffer, int offset, int count)
        {
            uint crc = ~currentCrc;
            int end = offset + count;
            for (int i = offset; i < end; i++)
            {
                crc = (crc >> 8) ^ Table[(crc ^ buffer[i]) & 0xFF];
            }
            return ~crc;
        }

        private static uint[] BuildTable()
        {
            var table = new uint[256];
            const uint poly = 0xEDB88320u;
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int bit = 0; bit < 8; bit++)
                {
                    c = (c & 1) != 0 ? (poly ^ (c >> 1)) : (c >> 1);
                }
                table[i] = c;
            }
            return table;
        }
    }
}
