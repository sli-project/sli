using System.ComponentModel;
using System.Globalization;
using System.Xml.Linq;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Agent.Windows;

/// <summary>
/// Reads a Windows Event Log channel with <see cref="EventLogReader"/> and resumes from a saved <see cref="EventBookmark"/>
/// (<c>sli_collect/bookmarked_eventlog.py: read_local</c>). The public API cannot make the bookmark seek strict, so the anchor
/// event is read back and its record id compared: a mismatch is a lost anchor, answered by resuming from the record id and
/// saying so (<see cref="SourceBatch.BookmarkRecovered"/>). Failures become allowlisted diagnostics, never event content.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EventLogBookmarkSource(EventCatalog catalog, bool filterSecurity = true,
    WorkstationPolicy? workstation = null, IReadOnlySet<int>? firewallSecurity = null) : IEventLogSource
{
    /// <summary>The Python agent waits 1 s at the tail and 5 s while scanning a time-bounded first read.</summary>
    private static readonly TimeSpan TailWait = TimeSpan.FromSeconds(1);

    internal static string LogonQuery(ulong luid, DateTimeOffset start, DateTimeOffset end, long before)
    {
        // A startup between the logon and read invalidates even a recently reused LUID.
        string range = FormattableString.Invariant($"EventRecordID < {before} and TimeCreated[@SystemTime >= '{start.UtcDateTime:O}' and @SystemTime <= '{end.AddTicks(1).UtcDateTime:O}']");
        return $"*[System[{range}] and (System[EventID=4608] or (System[EventID=4624] and EventData[Data[@Name='TargetLogonId']='0x{luid:x}']))]";
    }

    public static string? FindLogon(ulong luid, DateTimeOffset start, DateTimeOffset end, long before)
    {
        string query = LogonQuery(luid, start, end, before);
        using var reader = new EventLogReader(new EventLogQuery("Security", PathType.LogName, query)
            { ReverseDirection = true, TolerateQueryErrors = false }) { BatchSize = 1 };
        using var row = reader.ReadEvent();
        return row?.Id == 4624 ? row.ToXml() : null;
    }

    private static (AgentShutdownStop.NeighbourRecord? Before, AgentShutdownStop.NeighbourRecord? After) FindShutdownNeighbours(long recordId, DateTimeOffset stopTimeUtc) =>
        (ReadShutdownNeighbour(AgentShutdownStop.BeforeQuery(recordId, stopTimeUtc), reverse: true),
         ReadShutdownNeighbour(AgentShutdownStop.AfterQuery(recordId, stopTimeUtc), reverse: false));

    private static AgentShutdownStop.NeighbourRecord? ReadShutdownNeighbour(string query, bool reverse)
    {
        using var reader = new EventLogReader(new EventLogQuery(AgentShutdownStop.Channel, PathType.LogName, query)
            { ReverseDirection = reverse, TolerateQueryErrors = false }) { BatchSize = 1 };
        using var row = reader.ReadEvent();
        if (row?.RecordId is not long id || row.TimeCreated is not DateTime time) return null;
        return new AgentShutdownStop.NeighbourRecord(row.Id, row.ProviderName, id,
            new DateTimeOffset(time.ToUniversalTime(), TimeSpan.Zero));
    }

    private static readonly TimeSpan ScanWait = TimeSpan.FromSeconds(5);

    public SourceBatch Read(string channel, ChannelProgress progress, int limit)
    {
        var stage = "query";
        try
        {
            if (progress.Bookmark.Length == 0) return new SourceBatch(ReadRows(channel, progress, limit, ref stage, anchor: null)!);
            var rows = ReadRows(channel, progress, limit, ref stage, progress.RecordId);
            if (rows is not null) return new SourceBatch(rows);
            // The anchor is gone: resume by record id, without the first-read time bound, and declare an unknown gap.
            var loss = Probe(channel, progress);
            var retry = progress with { Bookmark = string.Empty, SinceUtc = null };
            stage = "query";
            return new SourceBatch(ReadRows(channel, retry, limit, ref stage, anchor: null) ?? [], BookmarkRecovered: true, Loss: loss);
        }
        catch (EventLogReadException)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new EventLogReadException(Diagnose(exception, channel, progress, stage));
        }
    }

    private static string? Timestamp(EventRecord record)
    {
        try { return record.TimeCreated?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture); }
        catch (EventLogException) { return null; }
    }

    private static JournalBoundary? Probe(string channel, ChannelProgress anchor)
    {
        JournalBoundary? Oldest()
        {
            var info = EventLogSession.GlobalSession.GetLogInformation(channel, PathType.LogName);
            using var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName, "*")
                { TolerateQueryErrors = false }) { BatchSize = 1 };
            using var row = reader.ReadEvent(TailWait);
            return row?.RecordId is long id && id == info.OldestRecordNumber && row.TimeCreated is DateTime time
                && info.CreationTime is DateTime created && row.LogName == channel
                ? new(id, time.ToUniversalTime(), created.ToUniversalTime()) : null;
        }

        bool Cleared()
        {
            if (channel != "Security") return false;
            using var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName,
                "*[System[EventID=1102]]") { ReverseDirection = true, TolerateQueryErrors = false }) { BatchSize = 1 };
            using var row = reader.ReadEvent(TailWait);
            return row is not null && (row.TimeCreated is not DateTime time || time.ToUniversalTime() >= Iso8601.ParseUtc(anchor.RecordUtc));
        }

        // Failure to inspect the log must never prevent the ordinary record-id retry.
        try { return JournalBoundary.Confirm(anchor, Oldest, Cleared); }
        catch (Exception e) when (e is EventLogException or UnauthorizedAccessException or Win32Exception
            or InvalidOperationException or ArgumentException or System.Security.SecurityException) { return null; }
    }

    /// <summary>Returns null when the saved anchor cannot be confirmed.</summary>
    private List<EventRow>? ReadRows(string channel, ChannelProgress progress, int limit, ref string stage, long? anchor)
    {
        var selector = workstation is not null ? EventQueries.BuildWorkstation(channel, progress, workstation)
            : filterSecurity ? EventQueries.BuildWindows(channel, progress, catalog, firewallSecurity)
            : progress.RecordId is { } id ? $"*[System[EventRecordID {(progress.Bookmark.Length > 0 ? ">=" : ">")} {id.ToString(System.Globalization.CultureInfo.InvariantCulture)}]]" : "*";
        var query = new EventLogQuery(channel, PathType.LogName, selector) { TolerateQueryErrors = false };
        using var reader = new EventLogReader(query) { BatchSize = Math.Clamp(limit, 1, 1024) };
        var wait = progress.SinceUtc is not null || progress.BeforeUtc is not null ? ScanWait : TailWait;
        if (progress.Bookmark.Length > 0)
        {
            stage = "bookmark";
            var bookmark = new EventBookmark(progress.Bookmark);
            stage = "seek";
            try
            {
                reader.Seek(bookmark, 0);
            }
            catch (EventLogException)
            {
                // Whatever the reason the anchor cannot be reached, the recovery read decides: if the log itself is
                // unreadable it fails the same way and is reported as a read error, never as a silent gap.
                return null;
            }
            stage = "anchor";
            using var first = reader.ReadEvent(wait);
            if (first is null || (anchor is { } expected ? first.RecordId != expected : first.Bookmark.BookmarkXml != progress.Bookmark)) return null;
        }
        stage = "read";
        var rows = new List<EventRow>();
        // Never render a full optional log record. A DNS value or a
        // provider message can contain arbitrary confidential text.
        string[] names = channel switch {
            DcCursor.DnsAudit => ["Zone", "Type"],
            DcCursor.Ntlm => ["SChannelName", "WorkstationName", "RemoteClientMachine", "AccountMachine", "ServerName", "NegotiatedFlags"],
            DcFirewallAudit.Channel => ["ErrorCode"],
            "Security" when firewallSecurity?.Count > 0 => ["ErrorCode", "Direction", "Protocol"],
            _ => []
        };
        using var fieldsSelector = names.Length == 0 ? null : new EventLogPropertySelector(
            names.Select(name => $"Event/EventData/Data[@Name='{name}']"));
        using var sessionSelector = workstation is not null && channel == HostIntegrityAudit.Channel
            && WorkstationSessions.EventIds.Any(workstation.SessionEnabled)
            ? new EventLogPropertySelector(["Event/EventData/Data[@Name='SessionName']"]) : null;
        while (rows.Count < limit)
        {
            using var record = reader.ReadEvent(wait);
            if (record is null) break;
            stage = "render";
            if (channel == "Security" && record.Id == 5156 && filterSecurity && workstation is null)
            {
                if (firewallSecurity?.Contains(5156) == true)
                {
                    try
                    {
                        if (DcFirewallAudit.Minimize(EventXml.ParseBounded(record.ToXml())) is { } connection)
                            rows.Add(new EventRow(connection, record.Bookmark.BookmarkXml, record.RecordId, Timestamp(record)));
                    }
                    catch (EventXmlException)
                    {
                        // Pass only the failed position to the capture loop, never the unminimized body.
                        rows.Add(new EventRow(string.Empty, record.Bookmark.BookmarkXml, record.RecordId, Timestamp(record)));
                    }
                }
                continue;
            }
            var xml = DcCursor.Optional(channel) || channel == "Security" && DcFirewallAudit.SecurityIds.Contains(record.Id)
                ? OptionalXml(record, fieldsSelector, names)
                : EventRecordProjection.RenderRecord(channel, record.Id, () => (record.LogName, record.ProviderName, record.Version, record.RecordId,
                    record.TimeCreated, record.Keywords), record.ToXml,
                    () => record.MachineName, () => sessionSelector is not null && record is EventLogRecord session
                        && session.GetPropertyValues(sessionSelector) is [string label] ? label : null);
            if (string.Equals(channel, AgentShutdownStop.Channel, StringComparison.OrdinalIgnoreCase)
                && record.Id == AgentShutdownStop.ServiceStateEventId)
                xml = AgentShutdownStop.MarkXml(xml, FindShutdownNeighbours);
            rows.Add(new EventRow(xml, record.Bookmark.BookmarkXml, record.RecordId, Timestamp(record)));
            stage = "read";
        }
        return rows;
    }

    private static string OptionalXml(EventRecord record, EventLogPropertySelector? selector, string[] names)
    {
        XNamespace ns = EventXml.Namespace;
        var system = new XElement(ns + "System",
            new XElement(ns + "Provider", new XAttribute("Name", record.ProviderName ?? "")),
            new XElement(ns + "EventID", record.Id),
            new XElement(ns + "EventRecordID", record.RecordId),
            new XElement(ns + "TimeCreated", new XAttribute("SystemTime",
                record.TimeCreated?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture) ?? "")),
            new XElement(ns + "Channel", record.LogName),
            new XElement(ns + "Computer", record.MachineName));
        if (record.LogName == DcCursor.Ntlm && record.Version == 0)
            system.Add(new XElement(ns + "Version", "0"));
        if (DcFirewallAudit.Matches(record.Id, record.LogName, record.ProviderName) && record.Version is byte version)
            system.Add(new XElement(ns + "Version", version));
        var fields = new XElement(ns + "EventData");
        if (selector is not null && record is EventLogRecord source)
        {
            var data = source.GetPropertyValues(selector);
            if (data.Count == names.Length)
                for (int i = 0; i < names.Length; i++)
                    if (data[i] is string or byte or ushort or uint or int or long)
                        fields.Add(new XElement(ns + "Data", new XAttribute("Name", names[i]),
                            Convert.ToString(data[i], CultureInfo.InvariantCulture)));
        }
        return new XElement(ns + "Event", system, fields).ToString(SaveOptions.DisableFormatting);
    }

    private static int? WinError(Exception exception) => exception.HResult >> 16 == unchecked((short)0x8007) ? exception.HResult & 0xFFFF : null;

    private static EventLogDiagnostic Diagnose(Exception exception, string channel, ChannelProgress progress, string stage)
    {
        var name = exception.GetType().Name;
        var winError = exception is Win32Exception native ? native.NativeErrorCode : WinError(exception);
        return new EventLogDiagnostic(name.Length <= 64 ? name : "Exception", winError is >= 0 ? winError : null, exception.HResult, channel, progress.RecordId,
            progress.Bookmark.Length > 0, stage);
    }
}

internal static class EventRecordProjection
{
    internal static string RenderRecord(string channel, int id,
        Func<(string? Channel, string? Provider, byte? Version, long? RecordId, DateTime? Time, long? Keywords)> readMetadata,
        Func<string> renderBody, Func<string?>? machine = null, Func<string?>? sessionName = null)
    {
        if (channel == HostIntegrityAudit.Channel && WorkstationSessions.EventIds.Contains(id))
        {
            var metadata = readMetadata();
            var utc = metadata.Time?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
            var flags = unchecked((ulong)(metadata.Keywords ?? 0));
            if (sessionName is null || metadata.Version != 0 || metadata.RecordId is not > 0 || utc is null
                || !WorkstationSessions.Matches(id,metadata.Channel,metadata.Provider)
                || (flags & 0x0030000000000000UL) != 0x0020000000000000UL || machine?.Invoke() is not { Length: >0 and <=255 } computer)
                return DcDpapiAudit.Render(id,null,null,metadata.RecordId,utc,0);
            return WorkstationSessions.Render(id,metadata.RecordId.Value,utc,computer,WorkstationSessions.Kind(sessionName()));
        }
        if (channel != DcDpapiAudit.Channel || id is not (4692 or 4693)) return renderBody();
        var record = readMetadata();
        return DcDpapiAudit.Render(id, record.Channel == channel ? record.Provider : null, record.Version, record.RecordId,
            record.Time?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            unchecked((ulong)(record.Keywords ?? 0)));
    }
}
