using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

/// <summary>One event as read: its XML and the bookmark that marks the position right after it.</summary>
public sealed record EventRow(string Xml, string Bookmark, long? RecordId = null)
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
public sealed record SourceBatch(IReadOnlyList<EventRow> Rows, bool BookmarkRecovered = false);

/// <summary>Reads the next events of a channel after a saved position. Windows implements it with the Event Log API.</summary>
public interface IEventLogSource
{
    /// <exception cref="EventLogReadException">A native failure; the module turns it into a gap packet without data.</exception>
    SourceBatch Read(string channel, ChannelProgress progress, int limit);
}
