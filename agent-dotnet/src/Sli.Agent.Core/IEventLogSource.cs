using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

/// <summary>One event as read: its XML and the bookmark that marks the position right after it.</summary>
public sealed record EventRow(string Xml, string Bookmark, long? RecordId = null, string? RecordUtc = null)
{
    // A rejected event body is never a source of cursor metadata.
    public long? SkippedId(string channel, long? previous, string rangeError, string channelError, int maxBookmark = ChannelProgress.MaxBookmarkCodePoints)
    {
        if (string.IsNullOrEmpty(Bookmark) || JsonRead.CodePoints(Bookmark) > maxBookmark)
            throw new AgentException(rangeError);
        long? id = RecordId;
        if (id is null && Bookmark.AsSpan().TrimStart().StartsWith("<"))
        {
            try
            {
                var entry = EventXml.ParseBounded(Bookmark).Element("Bookmark");
                if (entry?.Attribute("Channel") is { } name && name.Value != channel)
                    throw new AgentException(channelError);
                if (entry?.Attribute("RecordId") is { } value)
                {
                    if (!long.TryParse(value.Value, NumberStyles.None, CultureInfo.InvariantCulture, out long number))
                        throw new AgentException(rangeError);
                    id = number;
                }
            }
            catch (EventXmlException) { throw new AgentException(rangeError); }
        }
        if (id <= 0 || id <= previous) throw new AgentException(rangeError);
        return id;
    }

    internal static JsonObject MalformedMarker(string channel, long? id) =>
        new() { ["channel"] = channel, ["record_id"] = id, ["reason"] = "malformed" };
}

/// <summary>
/// A bounded read. <see cref="BookmarkRecovered"/> says the saved anchor was gone and the source resumed by record id,
/// so continuity across it is unknown (the Python <c>BookmarkRecoveryBatch</c>).
/// </summary>
public sealed record SourceBatch(IReadOnlyList<EventRow> Rows, bool BookmarkRecovered = false, JournalBoundary? Loss = null);

public sealed record JournalBoundary(long Id, DateTimeOffset Utc, DateTimeOffset Created)
{
    public const string Capability = "journal_loss_v1";
    public const string SupportHeader = "X-SLI-Journal-Loss-V1";

    public static JournalBoundary? Confirm(ChannelProgress anchor, Func<JournalBoundary?> oldest, Func<bool> cleared)
    {
        if (anchor.RecordId is not > 0 || !Iso8601.TryParseUtc(anchor.RecordUtc, out var start)) return null;
        var first = oldest();
        if (first is null || first.Id <= 1 || first.Id - 1 <= anchor.RecordId || first.Created > start
            || first.Utc <= start || cleared()) return null;
        return oldest() == first ? first : null;
    }

    public JsonObject Evidence(string channel, ChannelProgress anchor) => new()
    {
        ["channel"] = channel, ["anchor_id"] = anchor.RecordId, ["anchor_utc"] = anchor.RecordUtc,
        ["first_id"] = Id, ["first_utc"] = Utc.UtcDateTime.ToString("O", CultureInfo.InvariantCulture)
    };
}

/// <summary>Reads the next events of a channel after a saved position. Windows implements it with the Event Log API.</summary>
public interface IEventLogSource
{
    /// <exception cref="EventLogReadException">A native failure; the module turns it into a gap packet without data.</exception>
    SourceBatch Read(string channel, ChannelProgress progress, int limit);
}
