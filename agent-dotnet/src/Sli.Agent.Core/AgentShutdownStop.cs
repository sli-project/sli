using System.Globalization;
using System.Xml.Linq;
using Sli.Agent.Protocol.Compatibility;

namespace Sli.Agent.Core;

/// <summary>
/// Decides whether a Service Control Manager 7036 stop of the SLI agent happened as part of a Windows shutdown,
/// using only the nearest shutdown/log-lifecycle neighbours in the System log by record number.
/// </summary>
public static class AgentShutdownStop
{
    public const string FieldName = "WindowsShutdown";
    public const string Channel = "System";
    public const string ServiceControlManager = "Service Control Manager";
    public const int ServiceStateEventId = 7036;
    public const string User32Provider = "User32";
    public const string EventLogProvider = "EventLog";
    public static readonly TimeSpan MaxRequestToStop = TimeSpan.FromMinutes(60);
    public static readonly TimeSpan MaxStopToLogStop = TimeSpan.FromSeconds(60);

    private static readonly XNamespace Ns = EventXml.Namespace;

    public sealed record StopRecord(long RecordId, DateTimeOffset TimeUtc);
    public sealed record NeighbourRecord(int EventId, string? Provider, long RecordId, DateTimeOffset TimeUtc);

    public static string BeforeQuery(long recordId, DateTimeOffset stopTimeUtc) =>
        FormattableString.Invariant(
            $"*[System[EventRecordID < {recordId} and TimeCreated[@SystemTime >= '{(stopTimeUtc - MaxRequestToStop).UtcDateTime:O}' and @SystemTime <= '{stopTimeUtc.UtcDateTime:O}'] and (EventID=1074 or EventID=1075 or EventID=6005 or EventID=6006)]]");

    public static string AfterQuery(long recordId, DateTimeOffset stopTimeUtc) =>
        FormattableString.Invariant(
            $"*[System[EventRecordID > {recordId} and TimeCreated[@SystemTime >= '{stopTimeUtc.UtcDateTime:O}' and @SystemTime <= '{(stopTimeUtc + MaxStopToLogStop).UtcDateTime:O}'] and (EventID=1074 or EventID=1075 or EventID=6005 or EventID=6006)]]");

    public static bool IsWindowsShutdown(StopRecord stop, NeighbourRecord? before, NeighbourRecord? after)
    {
        if (before is null || after is null) return false;
        if (stop.RecordId <= 0 || before.RecordId <= 0 || before.RecordId >= stop.RecordId || after.RecordId <= stop.RecordId)
            return false;
        if (before.EventId != 1074 || !string.Equals(before.Provider, User32Provider, StringComparison.OrdinalIgnoreCase))
            return false;
        if (after.EventId != 6006 || !string.Equals(after.Provider, EventLogProvider, StringComparison.OrdinalIgnoreCase))
            return false;
        if (before.TimeUtc > stop.TimeUtc || stop.TimeUtc - before.TimeUtc > MaxRequestToStop)
            return false;
        if (after.TimeUtc < stop.TimeUtc || after.TimeUtc - stop.TimeUtc > MaxStopToLogStop)
            return false;
        return true;
    }

    public static string MarkXml(string xml, Func<long, DateTimeOffset, (NeighbourRecord? Before, NeighbourRecord? After)> lookup)
    {
        if (string.IsNullOrEmpty(xml)) return xml;
        string text = xml.StartsWith('\uFEFF') ? xml[1..] : xml;
        XElement root;
        try
        {
            root = EventXml.ParseBounded(text);
        }
        catch (EventXmlException)
        {
            return xml;
        }

        if (root.Name != Ns + "Event") return xml;
        var system = root.Element(Ns + "System");
        if (system is null) return xml;
        if (!string.Equals(EventXml.NativeChannel(root), Channel, StringComparison.OrdinalIgnoreCase)) return xml;
        string? eventIdText = system.Element(Ns + "EventID") is { HasElements: false } eventIdElement
            ? eventIdElement.Value.Trim() : null;
        if (!int.TryParse(eventIdText, NumberStyles.None, CultureInfo.InvariantCulture, out int eventId) || eventId != ServiceStateEventId)
            return xml;

        bool cleaned = StripExistingMarks(root);
        string CleanXml() => cleaned ? root.ToString(SaveOptions.DisableFormatting) : xml;

        string? provider = (string?)system.Element(Ns + "Provider")?.Attribute("Name");
        if (!string.Equals(provider, ServiceControlManager, StringComparison.OrdinalIgnoreCase))
            return CleanXml();

        string? service = ReadField(root, "ServiceName") ?? ReadField(root, "param1");
        if (!IsAgentService(service))
            return CleanXml();

        string? state = ReadField(root, "param2") ?? ReadField(root, "State");
        if (!IsStopState(state))
            return CleanXml();

        string? recordIdText = system.Element(Ns + "EventRecordID") is { HasElements: false } recordElement
            ? recordElement.Value.Trim() : null;
        if (!long.TryParse(recordIdText, NumberStyles.None, CultureInfo.InvariantCulture, out long recordId) || recordId <= 0)
            return CleanXml();

        string? timeText = (string?)system.Element(Ns + "TimeCreated")?.Attribute("SystemTime");
        if (!PythonIsoDateTime.TryParse(timeText, out var parsedTime) || !parsedTime.IsAware || !parsedTime.TryToUtc(out var stopTime))
            return CleanXml();
        if (DateTimeOffset.TryParse(timeText, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal, out var exactTime)
            && Math.Abs(exactTime.UtcTicks - stopTime.UtcTicks) < 10)
            stopTime = exactTime;

        NeighbourRecord? before;
        NeighbourRecord? after;
        try
        {
            (before, after) = lookup(recordId, stopTime);
        }
        catch
        {
            return CleanXml();
        }

        if (!IsWindowsShutdown(new StopRecord(recordId, stopTime), before, after))
            return CleanXml();

        var eventData = root.Element(Ns + "EventData") ?? root.Descendants(Ns + "EventData").FirstOrDefault();
        if (eventData is null)
        {
            eventData = new XElement(Ns + "EventData");
            root.Add(eventData);
        }
        eventData.Add(new XElement(Ns + "Data", new XAttribute("Name", FieldName), "true"));
        return root.ToString(SaveOptions.DisableFormatting);
    }

    private static bool StripExistingMarks(XElement root)
    {
        bool removed = false;
        foreach (var eventData in root.Descendants(Ns + "EventData").ToArray())
        {
            foreach (var data in eventData.Descendants().ToArray())
            {
                if (data.Parent is null) continue;
                if (data.Name.LocalName.Equals("Data", StringComparison.OrdinalIgnoreCase)
                    && string.Equals((string?)data.Attribute("Name"), FieldName, StringComparison.OrdinalIgnoreCase))
                {
                    data.Remove();
                    removed = true;
                }
            }
        }
        foreach (var userData in root.Descendants(Ns + "UserData").ToArray())
        {
            foreach (var element in userData.Descendants().ToArray())
            {
                if (element.Parent is null) continue;
                if (element.Name.LocalName.Equals(FieldName, StringComparison.OrdinalIgnoreCase)
                    || string.Equals((string?)element.Attribute("Name"), FieldName, StringComparison.OrdinalIgnoreCase))
                {
                    element.Remove();
                    removed = true;
                }
            }
        }
        return removed;
    }

    private static string? ReadField(XElement root, string name) =>
        root.Descendants(Ns + "EventData").Elements(Ns + "Data")
            .Where(e => !e.HasElements && string.Equals((string?)e.Attribute("Name"), name, StringComparison.Ordinal))
            .Select(e => e.Value.Trim())
            .FirstOrDefault(v => v.Length > 0);

    private static bool IsAgentService(string? service) =>
        service is not null && (
            service.Equals("SLIAgentNet", StringComparison.OrdinalIgnoreCase)
            || service.Equals("SLI Agent .NET", StringComparison.OrdinalIgnoreCase));

    private static bool IsStopState(string? state)
    {
        if (string.IsNullOrWhiteSpace(state)) return false;
        return state.Trim().ToLowerInvariant() is "stopped" or "остановлена" or "остановлено" or "1";
    }
}
