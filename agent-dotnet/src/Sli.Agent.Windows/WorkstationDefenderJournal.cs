using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
public static class WorkstationDefenderJournal
{
    public static WorkstationDefender.Journal Read(DateTimeOffset start, DateTimeOffset end)
    {
        using var configuration = new EventLogConfiguration(WorkstationDefender.Channel);
        return new(configuration.IsEnabled, Headers(start,end));
    }

    private static IEnumerable<WorkstationDefender.EventHeader> Headers(DateTimeOffset start, DateTimeOffset end)
    {
        static string Utc(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        // Keep each Windows XPath short, and let the event API merge both filters in reverse order.
        var queries = WorkstationDefender.Events.Chunk(9).Select(ids =>
            $"<Select Path='{WorkstationDefender.Channel}'>*[System[Provider[@Name='{WorkstationDefender.Provider}'] and " +
            $"TimeCreated[@SystemTime&gt;='{Utc(start)}' and @SystemTime&lt;='{Utc(end)}'] and " +
            $"({string.Join(" or ", ids.Select(id => FormattableString.Invariant($"EventID={id}")) )})]]</Select>");
        var query = new EventLogQuery(WorkstationDefender.Channel, PathType.LogName,
            $"<QueryList><Query Id='0'>{string.Concat(queries)}</Query></QueryList>") { ReverseDirection = true };
        using var reader = new EventLogReader(query) { BatchSize = 16 };
        while (true)
        {
            using var record = reader.ReadEvent();
            if (record is null) yield break;
            yield return new(record.LogName, record.ProviderName, record.Id, record.TimeCreated?.ToUniversalTime());
        }
    }
}
