using Npgsql;
using Sli.Server.Agents.Consumer;

namespace Sli.Server.Storage.Direct;

// Prepared under agent admission; hot writes need no open inbox transaction.
internal sealed record DirectAdDcBatch(DirectRuntimeAuthorization Authorization,NpgsqlDataSource Worker,
    IReadOnlyList<DirectBatchProjection> Events,long Server,long Domain,IReadOnlyDictionary<string,short> Roles,
    Action<AdDcProjectionStep>? ReportStep,Guid PacketId,IReadOnlyList<int> PacketOrdinals,bool GenericEventLog,
    IReadOnlySet<Guid>? BackupKeys = null, IReadOnlySet<Guid>? LapsAttributes = null)
{
    internal Task WriteAsync(CancellationToken ct)
    {
        ReportStep?.Invoke(AdDcProjectionStep.Publication);
        return Direct4624Publication.PublishBatchAsync(Authorization,Worker,Events,Roles,ct,ReportStep);
    }
    internal async Task FinalizeAsync(NpgsqlConnection db,NpgsqlTransaction tx,CancellationToken ct)
    {
        // A crash after hot commit retries the same identities and recreates jobs.
        ReportStep?.Invoke(AdDcProjectionStep.StateProjection);
        await DirectStateProjection.EnqueueAsync(db,tx,Events,ct);
        ReportStep?.Invoke(AdDcProjectionStep.HotEvents);
        // The inbox marker and all short layers commit together. A failed
        // admission rolls the marker back and leaves the packet retryable.
        await using var mark = new NpgsqlCommand("update sli_agent_packet_inbox set imported_at=clock_timestamp() where packet_id=@packet",db,tx);
        mark.Parameters.AddWithValue("packet",PacketId);
        if (await mark.ExecuteNonQueryAsync(ct)!=1) throw new InvalidOperationException("agent_inbox_marker_conflict");
        var rows = Events.Select((item,index) => {
            var row = ShortEventRow.Create(item.Reservation.Id,Domain,item.Row,item.Projection,Server,backupKeys:BackupKeys,lapsAttributes:LapsAttributes);
            return row is null ? null : row with { PacketId=PacketId, PacketOrdinal=PacketOrdinals[index] };
        }).OfType<ShortEventRow>().ToArray();
        if (!GenericEventLog) await BindBackupKeyController(db, tx, rows, Server, Domain, ct);
        await ShortEventWriter.WriteAsync(db,tx,rows,ct,genericEventLog:GenericEventLog);
    }

    // Only the admitted importer can read domain_health. The semantic worker's
    // v301 snapshot reader is restricted to directory_accounts. Keep the
    // observation with the event, never a decision supplied by the packet.
    internal static async Task BindBackupKeyController(NpgsqlConnection db, NpgsqlTransaction tx,
        ShortEventRow[] rows, long server, long domain, CancellationToken ct)
    {
        var hosts = rows.Where(r => r.Kind == 4662 && r.Fields.ContainsKey("NativeComputer"))
            .Select(r => r.Fields["NativeComputer"]!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (hosts is not [var host]) return;
        await using var command = new NpgsqlCommand("""
            with latest as (
                select r.run_id,r.observed_at_utc,r.status,s.status as section_status
                from public.ad_context_runs r join public.ad_context_sections s using(run_id)
                where r.domain_id=@domain and r.source_pack_id='sli.windows.ad-context'
                  and s.section_name='domain_health' and r.observed_at_utc<=statement_timestamp()
                order by r.observed_at_utc desc,r.created_at desc,r.run_id desc limit 1
            ), controllers as materialized (
                select v.attributes_json#>>'{identity,object_sid}' as sid,
                       v.attributes_json#>>'{attributes,dns_host_name}' as dns,
                       v.attributes_json#>>'{attributes,sam_account_name}' as account,
                       v.attributes_json#>>'{attributes,infrastructure_role}' as role
                from latest r join public.ad_context_entity_versions v on v.last_observed_at_utc=r.observed_at_utc
                join public.entities_v2 e on e.id=v.entity_id and e.domain_id=@domain
                where r.status='completed' and r.section_status='complete' and v.source_section='domain_health'
                  and v.valid_to_utc is null and v.attributes_json#>>'{identity,kind}'='ad_computer'
            )
            select jsonb_build_object('sid',c.sid,'dns',c.dns,'domain',d.fqdn,'netbios',d.netbios_name,
                'account',c.account,'domain_id',d.id,'addresses',(
                    select case when count(*)=1 then (jsonb_agg(v.attributes_json#>'{attributes,ip_addresses}')->0) end
                    from (
                        select r.observed_at_utc,r.status,a.status as section_status
                        from public.ad_context_runs r join public.ad_context_sections a using(run_id)
                        where r.domain_id=@domain and r.source_pack_id='sli.windows.ad-context'
                          and a.section_name='directory_accounts' and r.observed_at_utc<=statement_timestamp()
                        order by r.observed_at_utc desc,r.created_at desc,r.run_id desc limit 1
                    ) latest_directory
                    join public.ad_context_entity_versions v on v.last_observed_at_utc=latest_directory.observed_at_utc
                    join public.entities_v2 e on e.id=v.entity_id and e.domain_id=@domain
                    where latest_directory.status='completed' and section_status='complete'
                      and v.source_section='directory_accounts' and v.valid_to_utc is null
                      and v.attributes_json#>>'{identity,kind}'='ad_computer'
                      and v.attributes_json#>>'{identity,object_sid}'=c.sid
                      and lower(v.attributes_json#>>'{attributes,dns_host_name}')=lower(c.dns)
                ))::text
            from controllers c join public.domains d on d.id=@domain
            join public.servers s on s.domain_id=d.id and s.id=@server and s.is_active and s.role='domain_controller'
            where lower(c.dns)=lower(@host) and c.role='domain_controller'
              and (d.domain_sid is null or left(c.sid,length(d.domain_sid)+1)=d.domain_sid||'-')
              and lower(s.hostname) in (lower(c.dns),lower(split_part(c.dns,'.',1)))
              and (nullif(s.fqdn,'') is null or lower(s.fqdn)=lower(c.dns))
              and (select count(*) from controllers x where lower(x.dns)=lower(c.dns) or x.sid=c.sid
                   or lower(x.account)=lower(c.account))=1
            """, db, tx);
        command.Parameters.AddWithValue("domain", domain);
        command.Parameters.AddWithValue("server", server);
        command.Parameters.AddWithValue("host", host);
        if (await command.ExecuteScalarAsync(ct) is not string proof || proof.Length > 1024) return;
        for (int i = 0; i < rows.Length; ++i)
            if (rows[i].Kind == 4662 && rows[i].DomainId == domain && rows[i].Fields.ContainsKey("NativeComputer"))
                rows[i] = rows[i] with { Fields = new Dictionary<string,string?>(rows[i].Fields) { ["DcSnapshot"] = proof } };
    }
}
