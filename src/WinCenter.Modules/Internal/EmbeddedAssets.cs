using System;
using System.IO;
using System.Reflection;
using System.Text;

namespace WinCenter.Modules.Internal
{
    internal static class EmbeddedAssets
    {
        public static string ReadText(string logicalResourceName)
        {
            Assembly asm = typeof(EmbeddedAssets).Assembly;
            using (Stream stream = asm.GetManifestResourceStream(logicalResourceName))
            {
                if (stream == null)
                {
                    throw new FileNotFoundException("Embedded resource not found: " + logicalResourceName);
                }

                using (var reader = new StreamReader(stream, Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
        }
    }
}
