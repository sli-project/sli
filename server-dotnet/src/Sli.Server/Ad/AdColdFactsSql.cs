using System.Globalization;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;

namespace Sli.Server.Ad;

internal static class AdColdFactsSql
{
    // Adjacent report readers still call this admission hook. Ad always uses the new layer.
    internal static bool Enabled(IConfiguration? configuration) => true;

    // Individual reads share the retention boundary and routing identity with
    // the event reader. Daily authentication groups remain explicitly marked.
    internal static string Joins(IConfiguration? config = null, bool authentication = false, bool includeRecordId = false,
        string? countedFailures = null, (string Domain, string Start, string End)? indexedChanges = null,
        bool includeColdChanges = true)
    {
        string boundary = "timestamptz '" + EventReadService.ShortBoundary(config).ToString("O",CultureInfo.InvariantCulture) + "'";
        const string signIn = "s.event_id in (4624,4625,4771,4776)";
        string target = $"(case when {signIn} then s.actor else s.target end)";
        string source = indexedChanges is { } window
            ? IndexedChangeSource(boundary, window.Domain, window.Start, window.End, includeColdChanges)
            : EntityShortSql.Source(boundary, daily:authentication, includeRecordId:includeRecordId);
        if (countedFailures is not null) source += "\nunion all\n" + countedFailures;
        return $"""
            from (select s.*,
                0::bigint as channel_id,0::bigint as provider_id{(includeRecordId ? "" : ",null::bigint as event_record_id")},
                null::bytea as source_core_sha256,
                case when {signIn} then s.method->'$principals'->>'SubjectUserSid'
                     when s.actor ilike 'S-1-%' then s.actor end as subject_user_sid,
                case when {signIn} then s.method->'$principals'->>'SubjectUserName'
                     when s.actor not ilike 'S-1-%' then s.actor end as subject_user_name,
                case when {target} ilike 'S-1-%' then {target} end as target_user_sid,
                case when {target} not ilike 'S-1-%' then {target} end as target_user_name,
                s.source as ip_address,null::text as workstation_name
              from ({source}) s) event
            join servers server on server.id=event.server_id and server.domain_id=event.domain_id
            cross join lateral (select event.channel as value) channel
            cross join lateral (select event.provider_name as value) provider
            left join lateral (select event.outcome->>'keywords' as value) keywords on true
            left join lateral (select
                null::text as account_target_sid,null::text as account_target_name,
                event.fields->>'MemberSid' as membership_member_sid,event.fields->>'MemberName' as membership_member_name,
                event.fields->>'OldTargetUserName' as account_name_before,event.fields->>'NewTargetUserName' as account_name_after,
                coalesce(event.outcome->>'ResultCode',event.outcome->>'Status',event.outcome->>'SubStatus') as result_code,
                null::bytea as source_facts_sha256) facts on true
            """;
    }

    private static string IndexedChangeSource(string boundary, string domain, string start, string end, bool includeCold)
    {
        // Read hot payloads by their full key. The projection is maintained with
        // event_hot and the cold condition matches the partial index from migration 550.
        string hot = EventReadService.ShortIndividualSource($"""
            public.journal_domain_changes550 change
            cross join lateral (
                select h.* from public.event_hot h
                where h.time_created_utc=change.time_created_utc and h.event_id=change.event_id
                  and h.time_created_utc>={start} and h.time_created_utc<{end}
                offset 0
            ) h
            """, $"""
            change.domain_id={domain} and change.time_created_utc>=greatest({boundary},{start}) and change.time_created_utc<{end}
            and h.time_created_utc>={boundary}
            """, includeRecordId: true);
        if (!includeCold) return hot;
        string cold = EventReadService.ShortIndividualSource("event_cold_facts h", $"""
            h.domain_id={domain} and h.time_created_utc>={start} and h.time_created_utc<{end}
            and public.journal_domain_change_kind550(h.event_kind)
            and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
            and {EntityShortSql.ColdFactVisibility(boundary)}
            """, includeRecordId: true);
        return hot + "\nunion all\n" + cold;
    }
}
