using System;
using System.Collections.Generic;
using System.Management;
using System.Runtime.InteropServices;

namespace PcCheck.Collect
{
    internal static class Wmi
    {
        public static List<ManagementBaseObject> Query(string query, string scope = @"root\cimv2", int seconds = 25)
        {
            var result = new List<ManagementBaseObject>();
            var options = new EnumerationOptions { Timeout = TimeSpan.FromSeconds(seconds), ReturnImmediately = true, Rewindable = false };
            using (var searcher = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query), options))
            using (ManagementObjectCollection found = searcher.Get())
            {
                foreach (ManagementBaseObject item in found) result.Add(item);
            }
            return result;
        }

        /// <summary>Чем кончается вопрос к службе, которая остановлена, повреждена или не установлена.</summary>
        public static bool IsRefusal(Exception error) => error is ManagementException || error is COMException || error is UnauthorizedAccessException;

        public static DateTime? Date(object value)
        {
            if (value is DateTime ready) return ready;
            var text = value as string;
            return string.IsNullOrEmpty(text) ? (DateTime?)null : ManagementDateTimeConverter.ToDateTime(text);
        }
    }
}
