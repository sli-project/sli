using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;

namespace Sli.Server.Workstations;

internal static class WorkstationSoftwareInventory
{
    internal static async Task<bool> AvailableAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select to_regclass('public.workstation_software_checks566') is not null and exists(
                select 1 from pg_catalog.pg_attribute
                where attrelid=to_regclass('public.workstation_software_scopes566')
                  and attname='profile_name' and not attisdropped)
            """, db, tx);
        return await command.ExecuteScalarAsync(ct) is true;
    }

    internal static JsonObject Validate(Envelope envelope, JsonObject packet, WorkstationPolicy policy, Guid host)
    {
        var snapshot = WorkstationHardwareInventory.ValidateSnapshot(envelope, packet, policy, host);
        if (!WorkstationSoftware.IsPacket(envelope, packet) || !WorkstationSoftware.IsValid(snapshot)
            || Iso8601.ParseUtc(snapshot.Text("checked_at_utc")) > Iso8601.ParseUtc(envelope.ObservedAtUtc))
            throw new ProtocolException("agent_workstations_packet_invalid");
        var continuity = packet["continuity"]!.AsObject();
        if (!continuity.ContainsKey(WorkstationSoftware.ProfileNamesExtension)) return snapshot;
        var scopes = snapshot["scopes"]!.AsArray();
        if (continuity[WorkstationSoftware.ProfileNamesExtension] is not JsonArray labels || labels.Count != scopes.Count
            || WorkstationSoftware.SnapshotLength(snapshot, labels) > WorkstationSoftware.MaxBytes)
            throw new ProtocolException("agent_workstations_packet_invalid");

        snapshot = (JsonObject)snapshot.DeepClone();
        scopes = snapshot["scopes"]!.AsArray();
        for (var i = 0; i < labels.Count; i++)
        {
            if (labels[i] is null) continue;
            var scope = scopes[i]!.AsObject();
            if (scope.Text("scope") == "machine" || !JsonRead.TryString(labels[i], out var label)
                || WorkstationSoftware.CleanProfileName(label) != label)
                throw new ProtocolException("agent_workstations_packet_invalid");
            scope["profile_name"] = label;
        }
        return snapshot;
    }

    internal static void BindStation(NpgsqlCommand command, long server, long domain, Guid source)
    {
        command.Parameters.AddWithValue("server", server);
        command.Parameters.AddWithValue("domain", domain);
        command.Parameters.AddWithValue("source", source);
    }

    internal static async Task<bool> StoreAsync(NpgsqlConnection db, NpgsqlTransaction tx, WorkstationJournalScope station,
        Guid source, DateTimeOffset receivedAt, JsonObject snapshot, CancellationToken ct)
    {
        var checkedAt = Iso8601.ParseUtc(snapshot.Text("checked_at_utc")).UtcDateTime;
        var scopes = snapshot["scopes"]!.AsArray();
        NpgsqlCommand Command(string sql)
        {
            var command = new NpgsqlCommand(sql, db, tx);
            BindStation(command, station.ServerId, station.DomainId, source);
            command.Parameters.AddWithValue("checked", checkedAt);
            return command;
        }

        // A replacement agent and its predecessor can share a station identity.
        await using (var fence = Command("""
            select pg_advisory_xact_lock(hashtextextended('workstation-software:'||@server||':'||@domain||':'||@source,0))
            """))
            await fence.ExecuteNonQueryAsync(ct);
        await using (var read = Command("""
            select checked_at>=@checked from public.workstation_software_checks566
            where server_id=@server and domain_id=@domain and source_id=@source
            """))
            if (await read.ExecuteScalarAsync(ct) is true) return true;

        int part = (int)Ws.Number(snapshot, "part");
        int parts = (int)Ws.Number(snapshot, "parts");
        long staged;
        await using (var status = Command("""
            select count(*),coalesce(bool_and(parts=@parts),true),
                   bool_or(part=@part),bool_or(part=@part and scopes=@scopes)
            from public.workstation_software_parts566
            where server_id=@server and domain_id=@domain and source_id=@source and checked_at=@checked
            """))
        {
            status.Parameters.AddWithValue("parts", parts);
            status.Parameters.AddWithValue("part", part);
            status.Parameters.AddWithValue("scopes", NpgsqlDbType.Jsonb, scopes.ToJsonString());
            await using var row = await status.ExecuteReaderAsync(ct);
            await row.ReadAsync(ct);
            staged = row.GetInt64(0);
            if (!row.GetBoolean(1)) return false;
            if (staged > 0 && row.GetBoolean(2)) return row.GetBoolean(3);
        }
        if (part != 0)
        {
            if (staged + 1 < parts)
            {
                await using var stage = Command("""
                    insert into public.workstation_software_parts566(server_id,domain_id,source_id,checked_at,part,parts,received_at,scopes)
                    values(@server,@domain,@source,@checked,@part,@parts,@received,@scopes)
                    """);
                stage.Parameters.AddWithValue("part", part);
                stage.Parameters.AddWithValue("parts", parts);
                stage.Parameters.AddWithValue("received", receivedAt.UtcDateTime);
                stage.Parameters.AddWithValue("scopes", NpgsqlDbType.Jsonb, scopes.ToJsonString());
                await stage.ExecuteNonQueryAsync(ct);
                return true;
            }
            await using var read = Command("""
                select scopes::text,received_at from public.workstation_software_parts566
                where server_id=@server and domain_id=@domain and source_id=@source and checked_at=@checked
                """);
            await using var rows = await read.ExecuteReaderAsync(ct);
            var all = new List<JsonObject> { scopes[0]!.AsObject() };
            while (await rows.ReadAsync(ct))
            {
                all.Add(JsonNode.Parse(rows.GetString(0))![0]!.AsObject());
                var received = rows.GetFieldValue<DateTimeOffset>(1);
                if (received > receivedAt) receivedAt = received;
            }
            if (all.Count != parts || MergeScopes(all) is not { } merged) return false;
            scopes = merged;
        }
        await using (var apply = Command(ApplySql))
        {
            apply.Parameters.AddWithValue("received", receivedAt.UtcDateTime);
            apply.Parameters.AddWithValue("scopes", NpgsqlDbType.Jsonb, scopes.ToJsonString());
            await apply.ExecuteNonQueryAsync(ct);
        }
        await using var prune = Command("""
            delete from public.workstation_software_parts566
            where server_id=@server and domain_id=@domain and source_id=@source and checked_at<=@checked
            """);
        await prune.ExecuteNonQueryAsync(ct);
        return true;
    }

    private static JsonArray? MergeScopes(List<JsonObject> parts)
    {
        var scopes = new JsonArray();
        foreach (var group in parts.GroupBy(part => part.Text("scope"), StringComparer.Ordinal))
        {
            var status = group.First().Text("status");
            var profileName = group.Select(part => part.Text("profile_name")).FirstOrDefault(name => name is not null);
            if (group.Any(part => part.Text("status") != status || part.Text("profile_name") is { } name && name != profileName)
                || status != "complete" && group.Count() > 1) return null;
            var entries = new JsonArray();
            var ids = new HashSet<string>(StringComparer.Ordinal);
            foreach (var entry in group.SelectMany(part => part["entries"]!.AsArray()))
            {
                if (!ids.Add(entry.Text("id")!)) return null;
                entries.Add(entry!.DeepClone());
            }
            scopes.Add(new JsonObject { ["scope"] = group.Key, ["status"] = status, ["entries"] = entries, ["profile_name"] = profileName });
        }
        return scopes;
    }

    private const string ApplySql = """
        with observed as materialized (
            select s.scope,s.status,s.entries,s.profile_name,old.successful_at,old.previous_at
            from jsonb_to_recordset(@scopes) s(scope text,status text,entries jsonb,profile_name text)
            left join public.workstation_software_scopes566 old
                on old.server_id=@server and old.domain_id=@domain and old.source_id=@source and old.scope=s.scope
        ), incoming as (
            select s.scope,e.value->>'id' as entry_id,e.value as entry
            from observed s cross join lateral jsonb_array_elements(s.entries) e
            where s.status='complete'
        ), existing as (
            select e.scope,e.entry_id,e.entry
            from observed s join public.workstation_software_entries566 e
                on e.server_id=@server and e.domain_id=@domain and e.source_id=@source and e.scope=s.scope
            where s.status='complete'
        ), differences as materialized (
            select scope,entry_id,e.entry as before_entry,i.entry as after_entry,
                case when e.entry is null then 'appeared' when i.entry is null then 'not_found'
                    when e.entry->>'version' is distinct from i.entry->>'version' then 'version_changed' end as kind
            from existing e full join incoming i using(scope,entry_id)
            where e.entry is distinct from i.entry
        ), changes as (
            insert into public.workstation_software_changes566
                (server_id,domain_id,source_id,scope,entry_id,kind,before_entry,after_entry,previous_at,checked_at)
            select @server,@domain,@source,d.scope,d.entry_id,d.kind,d.before_entry,d.after_entry,s.successful_at,@checked
            from differences d join observed s using(scope)
            where d.kind is not null and s.successful_at is not null
            returning id,scope,entry_id
        ), updated as (
            insert into public.workstation_software_entries566 as existing
                (server_id,domain_id,source_id,scope,entry_id,entry,latest_change)
            select @server,@domain,@source,d.scope,d.entry_id,d.after_entry,c.id
            from differences d left join changes c using(scope,entry_id)
            where d.after_entry is not null
            on conflict(server_id,domain_id,source_id,scope,entry_id) do update
                set entry=excluded.entry,latest_change=coalesce(excluded.latest_change,existing.latest_change)
        ), removed as (
            delete from public.workstation_software_entries566 e using differences d
            where e.server_id=@server and e.domain_id=@domain and e.source_id=@source and e.scope=d.scope and e.entry_id=d.entry_id
                and d.after_entry is null
        ), scopes as (
            insert into public.workstation_software_scopes566
                (server_id,domain_id,source_id,scope,status,attempted_at,successful_at,previous_at,profile_name)
            select @server,@domain,@source,scope,status,@checked,
                case when status='complete' then @checked else successful_at end,
                case when status='complete' then successful_at else previous_at end,profile_name
            from observed
            on conflict(server_id,domain_id,source_id,scope) do update set status=excluded.status,
                attempted_at=excluded.attempted_at,successful_at=excluded.successful_at,previous_at=excluded.previous_at,
                profile_name=excluded.profile_name
        ), compared as (
            select min(successful_at) as previous_at from observed where status='complete'
        )
        insert into public.workstation_software_checks566 as prior
            (server_id,domain_id,source_id,checked_at,received_at,compared_at,previous_at)
        select @server,@domain,@source,@checked,@received,case when previous_at is not null then @checked end,previous_at
        from compared
        on conflict(server_id,domain_id,source_id) do update set checked_at=excluded.checked_at,received_at=excluded.received_at,
            compared_at=coalesce(excluded.compared_at,prior.compared_at),previous_at=coalesce(excluded.previous_at,prior.previous_at)
        """;
}
