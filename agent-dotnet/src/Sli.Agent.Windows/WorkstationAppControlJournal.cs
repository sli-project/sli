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
        if (log.Key == WorkstationSmbClient.Key)
        {
            int? version = provider.Name == log.Provider && WorkstationSmbClient.SameChannel(channel.LogName)
                ? WorkstationSmbClient.ManifestVersion(provider.Events.Where(item => item.Id == WorkstationSmbClient.Rejected).Select(item =>
                    ((long)item.Id, item.LogLink?.LogName, (int?)item.Version, (int?)item.Level?.Value))) : null;
            return new(channel.IsEnabled, _api.IsSystem ? _api.WorkstationLogOwnership(log.Channel) : "denied",
                version.HasValue ? [WorkstationSmbClient.Rejected] : [], Version: version);
        }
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

    public void Change(WorkstationAppControl.Log log, bool expected, bool enabled, int? version)
    {
        RequireKnown(log);
        if (expected == enabled || !_api.IsSystem || _api.WorkstationLogOwnership(log.Channel) != "ok"
            || enabled && log.Key == WorkstationOutlookNtlm.Key && NtlmLoggingPolicy.Read() != true)
            throw new UnauthorizedAccessException();
        if (log.Key == WorkstationSmbClient.Key && enabled
            && (version is null || Inspect(log).Version != version)) throw new InvalidDataException();
        using var channel = new EventLogConfiguration(log.Channel);
        if (channel.IsEnabled != expected || !current()) throw new InvalidDataException();
        if (log.Key == WorkstationSmbClient.Key && (!WorkstationSmbClient.SameChannel(channel.LogName)
            || _api.WorkstationLogOwnership(log.Channel) != "ok" || !current())) throw new UnauthorizedAccessException();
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
            if (log.Key == WorkstationSmbClient.Key)
            {
                // Keep only the System header. Do not read SMB event payloads or activity identifiers.
                yield return new(WorkstationSmbClient.SameChannel(entry.LogName) ? log.Channel : null,
                    entry.ProviderName, entry.Id, entry.RecordId, entry.TimeCreated?.ToUniversalTime(), null,
                    Version: entry.Version, Level: entry.Level);
                continue;
            }
            // Do not render event XML. The manifest must declare exactly one ProcessName.
            string? match = process is not null && entry is EventLogRecord native && entry.LogName == log.Channel
                && entry.ProviderName == log.Provider && native.GetPropertyValues(process) is [string value]
                ? WorkstationOutlookNtlm.Match(entry.Id, entry.Version, entry.Level, value) : null;
            yield return new(entry.LogName, entry.ProviderName, entry.Id, entry.RecordId, entry.TimeCreated?.ToUniversalTime(),
                process is null ? entry.ActivityId : null, match);
        }
    }
}
