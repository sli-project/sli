using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Reporting.V2;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static partial class AdInfrastructure
{
    internal static string[] Visible(JsonObject row, bool english, string zone)
    {
        string Local(string field) => row["presentation_messages"]?[field] is JsonObject message &&
            message.Text("code") is {} key ? ReportPresentation.Message(key, english, message["params"] as JsonObject)!.Text("text")!
            : row.Text(field) ?? "—";
        string Copy(string key) => (english ? ReportPresentation.English : ReportPresentation.Russian)["reports.ad.state." + key];
        string Stamp(DateTimeOffset at) => TimeZoneInfo.ConvertTime(at, TimeZoneInfo.FindSystemTimeZoneById(zone))
            .ToString("dd.MM, HH:mm", CultureInfo.InvariantCulture);
        string Quantity(string unit, long count)
        {
            var form = english ? count == 1 ? "one" : "many" : DayForm(count) switch { "_one" => "one", "_few" => "few", _ => "many" };
            return Copy($"{unit}.{form}").Replace("{count}", count.ToString(CultureInfo.InvariantCulture));
        }
        var id = row.Text("control_id");
        var value = row.Text("actual_value");
        string Fact()
        {
            if (id == "replication.pair" && AdInventoryRows.Date(row["last_success_utc"]) is { } success && value is "since" or "success")
                return value == "since" ? ReportPresentation.Message("reports.v2.ad.infrastructure.controls.replication.pair.fact.since",
                    english, Obj(new { time = Stamp(success) }))!.Text("text")! : Stamp(success);
            if (value == "single_controller" || value == "not_required") return Copy(value);
            if (value is "passed" or "failed")
                return id switch
                {
                    "dc.dns" => Copy(value == "passed" ? "dns_registered" : "dns_missing"),
                    "dc.services" => Copy(value == "passed" ? "running" : "service_check_failed"),
                    "dc.advertising" when value == "passed" => Copy("advertised"),
                    "dc.connectivity" when value == "passed" => Copy("responding"),
                    "dc.sysvol" or "dc.netlogon" => Copy(value == "passed" ? "accessible" : "share_check_failed"),
                    _ => Copy("check_" + value)
                };
            if (long.TryParse(value, out long n))
                return id switch
                {
                    "password.minimum_length" => Quantity("characters", n),
                    "password.history_length" => Quantity("passwords", n),
                    "password.lockout_threshold" => n == 0 ? Copy("disabled") : Quantity("attempts", n),
                    "password.properties" => Copy(n % 2 == 1 ? "enabled" : "disabled"),
                    "domain.functional_level" or "forest.functional_level" when n is >= 0 and <= 7 or 10 =>
                        "Windows Server " + (n == 10 ? "2025" : FunctionalVersions[n]),
                    _ => Local("actual_text")
                };
            if (id is "password.minimum_age" or "password.maximum_age" or "password.lockout_duration" or "password.lockout_observation_window"
                && TimeSpan.TryParseExact(value, "c", CultureInfo.InvariantCulture, out var span))
            {
                if (span == TimeSpan.Zero && id == "password.maximum_age") return Copy("never_expires");
                if (span == TimeSpan.Zero && id == "password.lockout_duration") return Copy("manual_unlock");
                return span.TotalMinutes % 1440 == 0 && id.EndsWith("age", StringComparison.Ordinal)
                    ? Quantity("days", span.Days) : Quantity("minutes", (long)span.TotalMinutes);
            }
            return Local("actual_text");
        }
        var name = row.Text(row.Text("entity_type") == "password_policy" ? "domain_name" : "entity_name") ?? "—";
        var fact = Fact();
        if (AdInventoryRows.Date(row["previous_at_utc"]) is {} previous) fact += " · " + Stamp(previous);
        return [Local("label"), ControllerName(name), fact];
    }

    internal static (string Csv, JsonArray Rows) Export(JsonObject result, AdV2Request request)
    {
        if (request.Params.Text("row_id") is { } id && id.EndsWith(":domain.spn", StringComparison.Ordinal))
        {
            var owners = result["items"]!.AsArray().OfType<JsonObject>()
                .FirstOrDefault(r => r.Text("row_id") == id)?["owners"] as JsonArray ?? [];
            return (CsvSpn(owners, request.English), owners);
        }
        var rows = ReportPresentation.Apply(result, request.English)["items"]!.AsArray();
        foreach (var row in rows.OfType<JsonObject>())
        {
            var cells = Visible(row, request.English, request.Timezone);
            row["label"] = cells[0];
            row["entity_name"] = cells[1];
            row["actual_value"] = cells[2];
        }
        return (CsvControls(rows, request.English, request.Timezone), rows);
    }

    internal static string CsvSpn(JsonArray owners, bool english)
    {
        var output = new System.Text.StringBuilder();
        var dictionary = english ? ReportPresentation.English : ReportPresentation.Russian;
        output.Append("SPN;").Append(dictionary["reports.v2.ad.infrastructure.controls.domain.spn.owner"]).Append("\r\n");
        foreach (var owner in owners)
            output.Append(AdV2Endpoints.CsvCell(owner.Text("spn") ?? "", ';')).Append(';')
                .Append(AdV2Endpoints.CsvCell(owner.Text("entity_name") ?? "—", ';')).Append("\r\n");
        return output.ToString();
    }
}
