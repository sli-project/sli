using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
public static class FileServerSpnJournal
{
    internal static FileServerSpn.HeaderFields Header(EventRecord record) =>
        new(record.RecordId ?? throw new InvalidDataException(), record.LogName, record.ProviderName, record.Id,
            record.Version, record.Keywords, record.TimeCreated?.ToUniversalTime());

    public static int? FailureMask() =>
        new NativeFileAuditApi().QueryMasks([FileServerSpn.FileShare]).TryGetValue(FileServerSpn.FileShare, out int mask) ? mask : null;

    public static FileServerSpn.Snapshot Read(long after, DateTimeOffset start)
    {
        long Bound(bool reverse)
        {
            using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, "*")
                { ReverseDirection = reverse }) { BatchSize = 1 };
            using var record = reader.ReadEvent();
            return record is null ? 0 : record.RecordId ?? throw new InvalidDataException();
        }
        long last = Bound(true);
        return new FileServerSpn.Snapshot(Bound(false), last, Candidates());

        IEnumerable<FileServerSpn.HeaderFields> Candidates()
        {
            if (after == last) yield break;
            var cutoff = start.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
            string filter = FormattableString.Invariant(
                $"*[System[Provider[@Name='{FileAuditPolicy.Provider}'] and EventID=5168 and EventRecordID>{after} and EventRecordID<={last} and TimeCreated[@SystemTime>='{cutoff}']]]");
            using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, filter)) { BatchSize = 16 };
            while (true)
            {
                using var record = reader.ReadEvent();
                if (record is null) yield break;
                yield return Header(record);
            }
        }
    }
}
