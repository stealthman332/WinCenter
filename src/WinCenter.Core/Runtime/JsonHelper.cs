using System.Web.Script.Serialization;

namespace WinCenter.Core.Runtime
{
    /// <summary>
    /// Lightweight JSON serialization helper backed by built-in .NET Framework System.Web.Extensions.
    /// </summary>
    public static class JsonHelper
    {
        private static JavaScriptSerializer CreateSerializer()
        {
            return new JavaScriptSerializer
            {
                MaxJsonLength = int.MaxValue,
                RecursionLimit = 64
            };
        }

        public static string Serialize(object value)
        {
            return CreateSerializer().Serialize(value);
        }

        public static T Deserialize<T>(string json)
        {
            return CreateSerializer().Deserialize<T>(json);
        }
    }
}
