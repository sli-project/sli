using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.Versioning;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

[SupportedOSPlatform("windows")]
public sealed class WorkstationAppControlJournal(Func<bool> current) : WorkstationAppControl.IJournal
{
    private readonly WindowsAuditApi _api = new();

    private static void RequireKnown(WorkstationAppControl.Log log)
    {
        if (!WorkstationAppControl.Logs.Contains(log)) throw new NotSupportedException();
    }

    public WorkstationAppControl.Check Inspect(WorkstationAppControl.Log log)
    {
        RequireKnown(log);
        using var channel = new EventLogConfiguration(log.Channel);
        using var provider = new ProviderMetadata(log.Provider);
        bool ntlm = log.Key == WorkstationOutlookNtlm.Key;
        var ids = provider.Events.Where(item => log.Ids.Any(id => id == item.Id)
            && string.Equals(item.LogLink?.LogName, log.Channel, StringComparison.OrdinalIgnoreCase))
            .GroupBy(item => (int)item.Id)
            .Where(group => !ntlm || group.ToArray() is [var item] && item.Version == 0
                && WorkstationOutlookNtlm.HasProcessField(item.Template))
            .Select(group => group.Key).ToHashSet();
        return new(channel.IsEnabled, _api.IsSystem ? _api.WorkstationLogOwnership(log.Channel) : "denied",
            log.Ids.Where(ids.Contains).ToArray(), ntlm ? NtlmLoggingPolicy.Read() : null);
    }

    public void Change(WorkstationAppControl.Log log, bool expected, bool enabled)
    {
        RequireKnown(log);
        if (expected == enabled || !_api.IsSystem || _api.WorkstationLogOwnership(log.Channel) != "ok"
            || enabled && log.Key == WorkstationOutlookNtlm.Key && NtlmLoggingPolicy.Read() != true)
            throw new UnauthorizedAccessException();
        using var channel = new EventLogConfiguration(log.Channel);
        if (channel.IsEnabled != expected || !current()) throw new InvalidDataException();
        channel.IsEnabled = enabled;
        channel.SaveChanges();
    }

    public IEnumerable<WorkstationAppControl.Entry> Read(WorkstationAppControl.Log log, int[] ids, DateTimeOffset start, DateTimeOffset end)
    {
        RequireKnown(log);
        if (ids.Length == 0 || ids.Except(log.Ids).Any()) throw new InvalidDataException();
        static string Utc(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
        var select = $"*[System[Provider[@Name='{log.Provider}'] and TimeCreated[@SystemTime>='{Utc(start)}' and @SystemTime<='{Utc(end)}']" +
            $" and ({string.Join(" or ", ids.Select(id => FormattableString.Invariant($"EventID={id}")))})]]";
        var query = new EventLogQuery(log.Channel, PathType.LogName, select) { ReverseDirection = true };
        using var reader = new EventLogReader(query) { BatchSize = 16 };
        using var process = log.Key == WorkstationOutlookNtlm.Key
            ? new EventLogPropertySelector(["Event/EventData/Data[@Name='ProcessName']"]) : null;
        while (true)
        {
            using var entry = reader.ReadEvent();
            if (entry is null) yield break;
            // Do not render event XML. The manifest must declare exactly one ProcessName.
            string? match = process is not null && entry is EventLogRecord native && entry.LogName == log.Channel
                && entry.ProviderName == log.Provider && native.GetPropertyValues(process) is [string value]
                ? WorkstationOutlookNtlm.Match(entry.Id, entry.Version, entry.Level, value) : null;
            yield return new(entry.LogName, entry.ProviderName, entry.Id, entry.RecordId, entry.TimeCreated?.ToUniversalTime(),
                process is null ? entry.ActivityId : null, match);
        }
    }
}
