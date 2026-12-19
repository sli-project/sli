using System.Text.Json.Nodes;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

public sealed partial class DetectionProducer
{
    private static async Task<IReadOnlyList<JsonObject>> TicketSignals(IDetectionSql sql, PasswordScope scope,
        DateTimeOffset now, IdentityAttackPolicy policy, CancellationToken ct)
    {
        var since = now - IdentityAttacks.TicketTail;
        var domains = await sql.Rows("""
            select distinct domain_id from public.semantic_event_source355
            where source_origin-'agent_id'-'log_source_id'=@scope::jsonb
              and time_created_utc between @since and @now and event_id in (4769,4624)
              and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
            limit 2
            """, ct, ("scope", scope.Document), ("since", since), ("now", now));
        if (domains.Count != 1 || domains[0].Number("domain_id") <= 0) return [];
        long domain = domains[0].Number("domain_id");
        var snapshot = new PasswordScope(scope.InstallationId, "sli.ad-snapshot", $"domain:{domain}", "directory-v1", "");
        var directory = await sql.Rows("""
            with admitted as materialized (
                select @scope::jsonb as scope where public.finding_evidence_scope_allowed(
                    (@scope::jsonb->>'installation_id')::uuid,'sli.ad-snapshot',@scope::jsonb->>'source_instance_id',
                    'directory-v1','','ad_directory_observation'))
            select attributes_json#>>'{identity,kind}' as kind, attributes_json#>>'{identity,object_sid}' as sid,
                attributes_json#>>'{attributes,sam_account_name}' as sam,
                attributes_json#>>'{attributes,user_principal_name}' as upn,
                attributes_json#>>'{attributes,user_account_control}' as uac,
                attributes_json#>>'{attributes,primary_group_id}' as group_id,
                attributes_json#>>'{attributes,dns_host_name}' as dns,
                attributes_json#>'{attributes,ip_addresses}' as addresses,
                attributes_json#>>'{attributes,msds_supported_encryption_types}' as encryption
            from admitted a cross join lateral public.read_identity_attack_snapshot_v301(a.scope,null)
            """, ct, ("scope", snapshot.Document));
        // The snapshot reader returns a sentinel row on overflow. Never infer
        // the DC inventory from a prefix of the directory or from active agents.
        if (directory.Count is 0 or > 10000) return [];

        var input = await sql.Rows("""
            with native as materialized (
                select id,event_id,time_created_utc,normalized_hash,lower(rtrim(computer,'.')) as computer,
                       source_origin-'agent_id'-'log_source_id' as origin,
                       case when event_id=4768 or time_created_utc>=@pairs then event_data_json end as fields
                from public.semantic_event_source355
                where domain_id=@domain and source_origin->>'installation_id'=@installation
                  and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
                  and time_created_utc between @start and @now
                  and (event_id in (4768,4769) or (event_id in (4624,4627) and time_created_utc>=@pairs
                       and source_origin-'agent_id'-'log_source_id'=@scope::jsonb))
            ), origins as materialized (
                select origin, public.finding_evidence_scope_allowed(@installation::uuid,'sli.windows.ad-dc',
                    origin->>'source_instance_id',origin->>'source_generation','','core_event') as allowed
                from (select distinct origin from native) sources
            ), reports as (
                select computer,event_id,time_created_utc,allowed,
                    time_created_utc-lag(time_created_utc) over(partition by computer order by time_created_utc) as gap
                from native join origins using(origin) where event_id in (4768,4769)
            )
            select computer,min(time_created_utc) as first_at,max(time_created_utc) as last_at,
                bool_and(allowed is true) and bool_or(event_id=4768) and bool_or(event_id=4769)
                    and max(gap)<=interval '1 hour' as continuous,
                null::bigint as id,null::integer as event_id,null::timestamptz as at_utc,
                null::text as sha256,null::jsonb as origin,null::jsonb as fields
            from reports group by computer
            union all
            select computer,null,null,null,id,event_id,time_created_utc,encode(normalized_hash,'hex'),origin,fields
            from native join origins using(origin)
            where allowed and fields is not null
              and split_part(coalesce(fields->>'TargetUserName',''),'@',1) not like '%$'
            limit 10001
            """, ct, ("domain", domain), ("installation", scope.InstallationId), ("scope", scope.Document),
            ("start", since - IdentityAttacks.Lifetime - TimeSpan.FromHours(1)),
            ("pairs", since - IdentityAttacks.Reuse), ("now", now));
        if (input.Count > 10000) return [];
        var rows = input.Where(e => e["id"] != null).Select(e => new DetectionRow(
            new(PasswordScope.Read(e["origin"]), "core_event", e["id"]!.ToString(), D.Text(e["sha256"])),
            D.Time(e["at_utc"]), (int)e.Number("event_id"), D.Text(e["computer"]), e["fields"]!.AsObject())
            { Channel = "Security", Provider = "Microsoft-Windows-Security-Auditing" }).ToArray();
        return IdentityAttacks.EvaluateTickets(scope, domain, rows, directory,
            input.Where(e => e["id"] == null).ToArray(), now, policy);
    }
}
