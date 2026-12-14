using System.Globalization;
using System.Text.Json.Nodes;
using Sli.Server.Access;

namespace Sli.Server.Reporting.V2;

public sealed partial class EventsJournalReader
{
    private static readonly string[] ValidationCapabilities = ["events.view", "field.security", "field.technical", "field.raw_evidence", "evidence.exact"];
    private static readonly IReadOnlySet<string> ValidationFields = new HashSet<string> { "security", "technical", "raw_evidence" };

    internal async Task<JsonObject> ValidationEvidenceAsync(ReportQueryContext context, CancellationToken ct)
    {
        if (Options(context)?.Domain is not { } domain || domain <= 0) return new() { ["state"] = "choose_domain" };
        var period = context.Params["period"]!.AsObject();
        DateTimeOffset Stamp(string key) => DateTimeOffset.Parse(period.Text(key), CultureInfo.InvariantCulture).ToUniversalTime();
        var from = Stamp("from_utc");
        var to = Stamp("to_utc");
        static DateTimeOffset Hour(DateTimeOffset time) => new(time.Year, time.Month, time.Day, time.Hour, 0, 0, TimeSpan.Zero);
        var firstHour = Hour(from);
        if (firstHour != from) firstHour = firstHour.AddHours(1);
        var lastHour = Hour(to < context.RequestTime ? to : context.RequestTime);
        if (to - from > TimeSpan.FromDays(1) || firstHour >= lastHour || firstHour < ShortRetentionBoundary)
            return new() { ["state"] = "outside_window" };

        bool globalEvidence = ValidationCapabilities.All(cap => context.Access.Capabilities.Decide(cap).Allowed)
            && ResourceAccessDecisions.ReportAction(context.Access, "events.explorer", "view", null, ValidationFields).Allowed;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMilliseconds(1800));
        try
        {
            var token = deadline.Token;
            await using var session = await database.OpenAsync(write: false, token);
            var recorders = (await session.QueryAsync("""
                select id from public.servers where domain_id=$1 and role='domain_controller' order by id limit 4097
                """, token, domain)).OfType<JsonObject>().Select(row =>
                row["id"] is JsonValue id && id.TryGetValue<long>(out var value) ? value : 0L).ToArray();
            if (recorders.Length > 4096)
            {
                if (globalEvidence) return new() { ["state"] = "unavailable" };
                throw new ReportRequestException("report_access_denied", 403);
            }
            var readable = recorders.Where(server => server > 0 && CanReadExact(context.Access, domain, server, "Security")
                && context.Access.Capabilities.DecideForResourceGroups("events.view", [[new("server", server), new("domain", domain), new("channel", Value: "Security")]]).Allowed).ToArray();
            if (readable.Length == 0) throw new ReportRequestException("report_access_denied", 403);

            // Count rows predate exact source ACLs. The historical bucket key
            // can merge identically named recorders and keep only one server ID.
            // Require global, unqualified access before reading these totals.
            bool fullAccess = globalEvidence && readable.Length == recorders.Length;
            bool includeCounted = fullAccess && (await session.QueryAsync("""
                select has_table_privilege(to_regclass('public.failed_logon_counts'),'select') as present
                """, token))[0]?.AsObject().Flag("present") == true;
            var rows = await session.QueryAsync(ValidationEvidenceSql(includeCounted), token, domain, readable, firstHour, lastHour);
            await session.CommitAsync(token);
            return new() { ["state"] = "available", ["from_utc"] = firstHour, ["to_utc"] = lastHour, ["as_of_utc"] = context.RequestTime,
                ["readable_recorders"] = readable.Length, ["counted_state"] = !fullAccess ? "restricted" : includeCounted ? "included" : "unavailable",
                ["buckets"] = rows };
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException("validation_evidence_timeout"); }
    }

    private static string ValidationEvidenceSql(bool includeCounted) => $$"""
        with exact as (
            select date_trunc('hour',h.time_created_utc,'UTC') as hour,lower(btrim(h.outcome->>'Status')) as status
            from public.event_hot h
            where h.domain_id=$1 and h.time_created_utc>=$3 and h.time_created_utc<$4
              and h.event_kind=4776 and h.source_sha256 is not null and h.event_record_id is not null
              and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
              and h.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
              and (h.method->>'$server_id')=any($2::bigint[]::text[])
        ), totals as (
            select hour,count(*) filter(where status in ('0xc000006a','3221225578'))::numeric as wrong_password,
                count(*) filter(where status in ('0xc0000064','3221225572'))::numeric as unknown_account,
                0::numeric as counted_unknown
            from exact where status in ('0xc000006a','3221225578','0xc0000064','3221225572') group by hour
            {{(includeCounted ? """
            union all
            select hour,0::numeric,0::numeric,sum(attempts)
            from public.failed_logon_counts
            where domain_id=$1 and hour>=$3 and hour<$4 and event_kind=4776
            group by hour
            """ : "")}}
        )
        select hour as at,sum(wrong_password)::text as wrong_password,sum(unknown_account)::text as exact_unknown,
            {{(includeCounted ? "sum(counted_unknown)::text" : "null::text")}} as counted_unknown
        from totals group by hour order by hour desc
        """;
}
