using System.ComponentModel;
using System.Globalization;
using System.Xml.Linq;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

/// <summary>
/// Reads a Windows Event Log channel with <see cref="EventLogReader"/> and resumes from a saved <see cref="EventBookmark"/>
/// (<c>sli_collect/bookmarked_eventlog.py: read_local</c>). The public API cannot make the bookmark seek strict, so the anchor
/// event is read back and its record id compared: a mismatch is a lost anchor, answered by resuming from the record id and
/// saying so (<see cref="SourceBatch.BookmarkRecovered"/>). Failures become allowlisted diagnostics, never event content.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EventLogBookmarkSource(EventCatalog catalog, bool filterSecurity = true,
    WorkstationPolicy? workstation = null) : IEventLogSource
{
    /// <summary>The Python agent waits 1 s at the tail and 5 s while scanning a time-bounded first read.</summary>
    private static readonly TimeSpan TailWait = TimeSpan.FromSeconds(1);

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
            var retry = progress with { Bookmark = string.Empty, SinceUtc = null };
            stage = "query";
            return new SourceBatch(ReadRows(channel, retry, limit, ref stage, anchor: null) ?? [], BookmarkRecovered: true);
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

    /// <summary>Returns null when the saved anchor cannot be confirmed.</summary>
    private List<EventRow>? ReadRows(string channel, ChannelProgress progress, int limit, ref string stage, long? anchor)
    {
        var selector = workstation is not null ? EventQueries.BuildWorkstation(channel, progress, workstation)
            : filterSecurity ? EventQueries.Build(channel, progress, catalog)
            : progress.RecordId is { } id ? $"*[System[EventRecordID {(progress.Bookmark.Length > 0 ? ">=" : ">")} {id.ToString(System.Globalization.CultureInfo.InvariantCulture)}]]" : "*";
        var query = new EventLogQuery(channel, PathType.LogName, selector) { TolerateQueryErrors = false };
        using var reader = new EventLogReader(query) { BatchSize = Math.Clamp(limit, 1, 1024) };
        var wait = progress.SinceUtc is not null || progress.BeforeUtc is not null ? ScanWait : TailWait;
        if (anchor is { } expected)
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
            if (first?.RecordId != expected) return null;
        }
        stage = "read";
        var rows = new List<EventRow>();
        // Never render a full LAPS or DNS Audit record. A DNS value or a
        // provider message can contain arbitrary confidential text.
        using var dns = channel == DcCursor.DnsAudit ? new EventLogPropertySelector(
            ["Event/EventData/Data[@Name='Zone']", "Event/EventData/Data[@Name='Type']"]) : null;
        while (rows.Count < limit)
        {
            using var record = reader.ReadEvent(wait);
            if (record is null) break;
            stage = "render";
            var xml = DcCursor.Optional(channel) ? OptionalXml(record, dns) : record.ToXml();
            rows.Add(new EventRow(xml, record.Bookmark.BookmarkXml));
            stage = "read";
        }
        return rows;
    }

    private static string OptionalXml(EventRecord record, EventLogPropertySelector? selector)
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
        var fields = new XElement(ns + "EventData");
        if (selector is not null && record is EventLogRecord source)
        {
            var data = source.GetPropertyValues(selector);
            if (data.Count > 0 && data[0] is string zone)
                fields.Add(new XElement(ns + "Data", new XAttribute("Name", "Zone"), zone));
            if (data.Count > 1 && data[1] is not null)
                fields.Add(new XElement(ns + "Data", new XAttribute("Name", "Type"), Convert.ToString(data[1], CultureInfo.InvariantCulture)));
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
