using System.Text.Json;
using System.Text.Json.Serialization;
using Sli.Server.Domains;

namespace Sli.Server.Notifications;

internal sealed record WeeklyTelegramWire(string Language, string Zone, DateTimeOffset From, DateTimeOffset To, string Payload)
{
    private static readonly JsonSerializerOptions Serialization = new(JsonSerializerDefaults.Web)
        { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };

    internal static string Encode(WeeklyTelegramJob job) => JsonSerializer.Serialize(new WeeklyTelegramWire(
        job.Schedule.Input.Language, job.Schedule.Input.Timezone, job.Period.From, job.Period.To, job.Payload), Serialization);

    internal static string Render(byte[] raw, DateTimeOffset now)
    {
        if (raw.Length > 8192) throw new FormatException();
        var wire = JsonSerializer.Deserialize<WeeklyTelegramWire>(raw, Serialization) ?? throw new FormatException();
        if (wire.Language is not ("ru" or "en") || wire.Zone is not { Length: > 0 and <= 100 } ||
            wire.Zone != "UTC" && !TimeZoneInfo.TryConvertIanaIdToWindowsId(wire.Zone, out _) ||
            wire.Payload is not { Length: > 0 and <= 4096 } || wire.To > now || wire.To <= wire.From)
            throw new FormatException();
        var zone = TimeZoneInfo.FindSystemTimeZoneById(wire.Zone);
        var end = TimeZoneInfo.ConvertTime(wire.To, zone).Date;
        if (wire.To != ReportScheduleCalendar.Instant(end, zone) || wire.From != ReportScheduleCalendar.Instant(end.AddDays(-7), zone))
            throw new FormatException();
        return WeeklyTelegramSummary.Load(wire.Payload).Render(wire.Language, zone, new HomeWindow(wire.From, wire.To));
    }
}
