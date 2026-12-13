using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Reflection;

namespace WinCenter.App
{
    /// <summary>
    /// Resolves embedded GZip-compressed internal assemblies directly from memory for single-file deployment.
    /// </summary>
    internal static class EmbeddedAssemblyLoader
    {
        private static readonly object Sync = new object();
        private static readonly Dictionary<string, Assembly> Loaded = new Dictionary<string, Assembly>(StringComparer.OrdinalIgnoreCase);

        public static void Register()
        {
            AppDomain.CurrentDomain.AssemblyResolve += Resolve;
        }

        private static Assembly Resolve(object sender, ResolveEventArgs args)
        {
            var requested = new AssemblyName(args.Name);
            string simpleName = requested.Name;
            if (string.IsNullOrEmpty(simpleName))
            {
                return null;
            }

            lock (Sync)
            {
                Assembly cached;
                if (Loaded.TryGetValue(simpleName, out cached))
                {
                    return cached;
                }

                string resourceName = "WinCenter.App.Embedded." + simpleName + ".dll.gz";
                Assembly self = typeof(EmbeddedAssemblyLoader).Assembly;
                using (Stream compressed = self.GetManifestResourceStream(resourceName))
                {
                    if (compressed == null)
                    {
                        return null;
                    }

                    using (var gzip = new GZipStream(compressed, CompressionMode.Decompress))
                    using (var buffer = new MemoryStream())
                    {
                        gzip.CopyTo(buffer);
                        Assembly loaded = Assembly.Load(buffer.ToArray());
                        Loaded[simpleName] = loaded;
                        return loaded;
                    }
                }
            }
        }
    }
}
