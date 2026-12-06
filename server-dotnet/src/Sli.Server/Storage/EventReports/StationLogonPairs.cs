namespace Sli.Server.Storage.EventReports;

internal static class StationLogonPairs
{
    // Both readers use the native identities, even when the caller cannot see them.
    internal static string Fields(string alias, string account)
    {
        string id = $"{alias}.fields->>'TargetLogonId'";
        string token = $"case when {id} is not null then ";
        return $$"""
        {{id}} as target_logon_id,
        {{token}}{{alias}}.fields->>'TargetLinkedLogonId' end as linked_logon_id,
        {{token}}{{alias}}.method#>>'{$origin,source_instance_id}' end as source_instance,
        {{token}}{{alias}}.method->'$principals' end as pair_principals,
        {{token}}{{account}} end as pair_account,
        {{token}}{{alias}}.source end as pair_source
        """;
    }

    // A legacy match has to be within one second of another raw 4624 on the
    // station. This window lets the station page sort only the event keys.
    internal const string CandidateTimes = """
        , pair_times as (
            select *, lag(stamp) over station_time as previous_stamp, lead(stamp) over station_time as next_stamp
            from pair_entries
            where target_logon_id is not null and (linked_logon_id is null or linked_logon_id not in ('','-','0','0x0'))
            window station_time as (partition by station_key order by stamp,id)
        ), possible_pairs as (
            select * from pair_times
            where linked_logon_id is not null or stamp-previous_stamp<interval '1 second' or next_stamp-stamp<interval '1 second'
        )
        """;

    internal const string FromEntries = CandidateTimes + ", pair_input as (select * from possible_pairs)" + Sql;

    // Group explicit links by unordered token IDs and legacy records by account,
    // type and both source dimensions. Consume adjacent matches oldest first so
    // a record can belong to only one pair.
    internal const string Sql = """
        , pair_ids as not materialized (
            select station_key,id,stamp,source_instance,logon_type,
                   lower(ltrim(target_logon_id,'0xX')) as target_id,
                   lower(ltrim(linked_logon_id,'0xX')) as linked_id,
                   lower(coalesce(nullif(nullif(nullif(pair_principals->>'TargetUserSid','-'),'S-1-0-0'),''),
                                  pair_account) collate pg_catalog.pg_unicode_fast) as account,
                   lower(coalesce(nullif(nullif(pair_principals->>'WorkstationName','-'),''),
                                  nullif(nullif(pair_principals->>'Workstation','-'),''))
                         collate pg_catalog.pg_unicode_fast) as workstation,
                   coalesce(nullif(nullif(pair_principals->>'IpAddress','-'),''),
                            nullif(nullif(pair_principals->>'ClientAddress','-'),''),
                            nullif(nullif(pair_principals->>'SourceNetworkAddress','-'),''),
                            case when coalesce(nullif(nullif(pair_principals->>'WorkstationName','-'),''),
                                               nullif(nullif(pair_principals->>'Workstation','-'),'')) is null
                                 then nullif(nullif(pair_source,'-'),'') end) as address
            from pair_input
        ), pair_pool as (
            select station_key,id,stamp,source_instance,target_id,linked_id,
                   case when linked_id is not null then least(target_id,linked_id) else account end as key1,
                   case when linked_id is not null then greatest(target_id,linked_id) else logon_type end as key2,
                   case when linked_id is null then workstation end as key3,
                   case when linked_id is null then address end as key4
            from pair_ids
            where target_id not in ('','-')
              and (linked_id not in ('','-',target_id) or linked_id is null and account is not null and logon_type is not null)
        ), neighbors as (
            select *, row_number() over nearby as position, lag(id) over nearby as older_id,
                   lag(stamp) over nearby as older_stamp,
                   lag(target_id) over nearby as older_target, lag(linked_id) over nearby as older_link
            from pair_pool
            window nearby as (partition by station_key,source_instance,(linked_id is not null),key1,key2,key3,key4 order by stamp,id)
        ), adjacent_pairs as (
            select *, position-row_number() over (
                partition by station_key,source_instance,(linked_id is not null),key1,key2,key3,key4 order by position) as run
            from neighbors
            where (linked_id=older_target and target_id=older_link)
               or (linked_id is null and target_id<>older_target and stamp-older_stamp<interval '1 second')
        ), disjoint_pairs as (
            select station_key,id,stamp,older_id,older_stamp,
                   position-min(position) over (
                       partition by station_key,source_instance,(linked_id is not null),key1,key2,key3,key4,run) as edge
            from adjacent_pairs
        ), logon_pairs as (
            select station_key,id,stamp,older_id,older_stamp from disjoint_pairs where edge%2=0
        )
        """;
}
