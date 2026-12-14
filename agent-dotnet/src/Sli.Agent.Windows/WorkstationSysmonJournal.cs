using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using static Sli.Agent.Core.WorkstationSysmon;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
public sealed class WorkstationSysmonJournal : IJournal
{
    private static readonly Guid ProviderId = new("5770385f-c22a-43e0-bf4c-06f5698ffbd9");

    public string Inspect()
    {
        try
        {
            using var config = new EventLogConfiguration(Channel);
            if (!config.IsEnabled) return "disabled";
            using var metadata = new ProviderMetadata(Provider);
            if (config.LogName != Channel || metadata.Name != Provider || metadata.Id != ProviderId
                || metadata.Events.Where(e => e.Id == EventId && e.Version == WorkstationSysmon.Version && e.LogLink?.LogName == Channel)
                    .Take(2).ToArray() is not [var schema] || !KnownTemplate(schema.Template)) return "unsupported";
            using var access = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, "*"));
            return "available";
        }
        catch (EventLogNotFoundException) { return "missing"; }
    }

    // Check the exact previous record before moving past it. A clear, rollback or
    // reused number requires fresh approval. A rolled-out record leaves an explicit gap.
    public string Continuity(long after, DateTimeOffset since)
    {
        using var reader = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, "*")) { BatchSize = 1 };
        using var first = reader.ReadEvent();
        if (first is null) return after == 0 ? "read" : "changed";
        if (first.RecordId is not > 0 || first.TimeCreated is null) return "changed";
        if (after == 0) return first.RecordId > 1 && first.TimeCreated.Value.ToUniversalTime() > since ? "gap" : "read";
        if (first.RecordId > after) return "gap";
        var query = $"*[System[EventRecordID={after.ToString(CultureInfo.InvariantCulture)}]]";
        using var check = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, query)) { BatchSize = 1 };
        using var previous = check.ReadEvent();
        return previous?.Id == EventId && previous.RecordId == after && previous.ProviderId == ProviderId
            && previous.Version == WorkstationSysmon.Version && previous.TimeCreated is { } stamp
            && Iso8601.Truncate(stamp.ToUniversalTime()) == since ? "read" : "changed";
    }

    public IEnumerable<Entry> Read(long after, DateTimeOffset from, DateTimeOffset to)
    {
        static string Utc(DateTimeOffset stamp) => stamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        var filter = $"*[System[Provider[@Name='{Provider}'] and EventID=1 and EventRecordID>{after.ToString(CultureInfo.InvariantCulture)} " +
            $"and TimeCreated[@SystemTime>='{Utc(from)}' and @SystemTime<='{Utc(to)}']]]";
        var local = IPGlobalProperties.GetIPGlobalProperties();
        var fqdn = local.HostName + "." + local.DomainName;
        using var reader = new EventLogReader(new EventLogQuery(Channel, PathType.LogName, filter)) { BatchSize = 16 };
        using var fields = new EventLogPropertySelector(["Event/EventData/Data[@Name='Image']",
            "Event/EventData/Data[@Name='ProcessGuid']", "Event/EventData/Data[@Name='Hashes']"]);
        while (true)
        {
            using var entry = reader.ReadEvent();
            if (entry is null) yield break;
            if (entry is not EventLogRecord native || entry.Id != EventId || entry.Version != WorkstationSysmon.Version
                || entry.LogName != Channel || entry.ProviderName != Provider || entry.ProviderId != ProviderId
                || entry.RecordId is not { } number || entry.TimeCreated is not { } created
                || !string.Equals(entry.MachineName, local.HostName, StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(entry.MachineName, fqdn, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException();
            var data = native.GetPropertyValues(fields);
            if (data.Count != 3 || data[2] is not (null or string)) throw new InvalidDataException();
            yield return new(number, created.ToUniversalTime(), data[0] as string,
                data[1] is Guid id ? id.ToString() : data[1] as string, data[2] as string);
        }
    }
}
