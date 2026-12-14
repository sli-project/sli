using System.Globalization;
using System.Text.Json;
using Sli.Server.Domains;

namespace Sli.Server.Notifications;

internal sealed record WeeklyTelegramInput(long Domain, Guid Subscription, string Timezone, string LocalTime,
    int Weekday, string Language, bool Enabled, long Revision)
{
    internal static WeeklyTelegramInput Parse(JsonElement value)
    {
        try
        {
            if (value.ValueKind != JsonValueKind.Object || !value.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal)
                .SequenceEqual(new[] { "domain_id", "enabled", "language", "local_time", "revision", "subscription_id", "timezone", "weekday" }))
                throw new FormatException();
            long domain = value.GetProperty("domain_id").GetInt64(), revision = value.GetProperty("revision").GetInt64();
            var subscription = value.GetProperty("subscription_id").GetGuid();
            var zone = value.GetProperty("timezone").GetString() ?? "";
            var time = value.GetProperty("local_time").GetString() ?? "";
            var day = value.GetProperty("weekday").GetInt32();
            string language = value.GetProperty("language").GetString() ?? "";
            if (domain is <=0 or >9007199254740991 || subscription == Guid.Empty || revision is <0 or long.MaxValue ||
                zone.Length is 0 or >100 || zone != "UTC" && !TimeZoneInfo.TryConvertIanaIdToWindowsId(zone, out _) ||
                !TimeOnly.TryParseExact(time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) ||
                day is <0 or >6 || language is not ("en" or "ru")) throw new FormatException();
            _ = TimeZoneInfo.FindSystemTimeZoneById(zone);
            return new(domain, subscription, zone, time, day, language, value.GetProperty("enabled").GetBoolean(), revision);
        }
        catch (Exception error) when (error is FormatException or InvalidOperationException or KeyNotFoundException or ArgumentException
            or TimeZoneNotFoundException or InvalidTimeZoneException or OverflowException)
        { throw new ReportScheduleException("invalid_notification_request"); }
    }
}

internal sealed record WeeklyTelegramSchedule(long Owner, WeeklyTelegramInput Input, long SubscriptionRevision, long ChannelRevision,
    Guid BindingRevision, DateTimeOffset ActivatedAt)
{
    internal (DateTimeOffset Slot, HomeWindow Period)? Due(DateTimeOffset now)
    {
        var schedule = JsonSerializer.SerializeToElement(new { timezone = Input.Timezone, local_time = Input.LocalTime,
            weekday = Input.Weekday, created_at = ActivatedAt });
        if (!Input.Enabled || ReportScheduleCalendar.Latest(schedule, now) is not { } slot || slot <= ActivatedAt) return null;
        var zone = TimeZoneInfo.FindSystemTimeZoneById(Input.Timezone);
        var end = TimeZoneInfo.ConvertTime(slot, zone).Date;
        return (slot, new(ReportScheduleCalendar.Instant(end.AddDays(-7), zone), ReportScheduleCalendar.Instant(end, zone)));
    }
}

internal sealed record WeeklyTelegramJob(WeeklyTelegramSchedule Schedule, DateTimeOffset Slot, HomeWindow Period, string Payload);
