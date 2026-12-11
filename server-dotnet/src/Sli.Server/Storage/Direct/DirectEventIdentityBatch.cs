using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Protocol.Compatibility;

namespace Sli.Server.Storage.Direct;

internal sealed record DirectEventRequest(int ChannelId,long RecordId,DateTime TimeUtc,JsonObject Row,string IdentityHash);

internal static partial class DirectEventIdentityStore
{
    internal const string AllocationBatchSql="""
        insert into storage_v2_event_identity_allocations(id,server_id,channel_id,event_record_id,time_created_utc,normalized_hash)
        with allocated as materialized (
            select nextval('storage_v2_event_id_seq') as id,w.*
            from unnest(@channels,@records,@times,@hashes) with ordinality w(channel_id,event_record_id,time_created_utc,normalized_hash,ordinal)
            order by w.ordinal
        )
        select id,@server,channel_id,event_record_id,time_created_utc,normalized_hash from allocated
        order by channel_id,event_record_id,time_created_utc
        on conflict(server_id,channel_id,event_record_id,time_created_utc) do nothing
        """;

    internal static async Task<IReadOnlyList<DirectEventReservation>> ReserveBatchAsync(DirectRuntimeAuthorization authorization,
        NpgsqlDataSource workerDataSource,long serverId,IReadOnlyList<DirectEventRequest> inputs,CancellationToken ct,
        bool localSourceAliases=false,bool allowCountedReplay=false)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        if(inputs.Count==0)return [];
        var hashes=inputs.Select(x=>Convert.FromHexString(x.IdentityHash)).ToArray();
        if(hashes.Any(x=>x.Length!=32) || inputs.Any(x=>x.TimeUtc.Kind!=DateTimeKind.Utc || x.RecordId<=0))
            throw new InvalidDataException("storage_v2_event_identity_invalid");
        await using var db=await workerDataSource.OpenConnectionAsync(ct);
        await using var tx=await db.BeginTransactionAsync(ct);
        await using(var role=new NpgsqlCommand("set local role adlog_storage_worker",db,tx))await role.ExecuteNonQueryAsync(ct);
        await using(var check=new NpgsqlCommand("select current_user",db,tx))
            if((string?)await check.ExecuteScalarAsync(ct)!="adlog_storage_worker")throw new InvalidOperationException("storage_v2_worker_role_required");
        bool compactProofs = false;
        if (allowCountedReplay)
        {
            await using var capability = new NpgsqlCommand(
                "select to_regprocedure('public.guard_failed_logon_representation555()') is not null", db, tx);
            compactProofs = await capability.ExecuteScalarAsync(ct) is true;
        }
        if (compactProofs)
        {
            // Match short-event publication: take 548 admission before the
            // per-server counting lock, even when every identity is a replay.
            // Synchronize the replay proof lookup with the short writer that
            // replaces full source representations with their replay digests.
            await using var guard = new NpgsqlCommand("""
                set local lock_timeout='5s';
                select pg_advisory_xact_lock_shared(hashtext('sli_hot_processing_admission548'));
                select pg_advisory_xact_lock(hashtextextended('failed-logon-counts:'||@server::text,0));
                """, db, tx);
            guard.Parameters.AddWithValue("server", serverId);
            await guard.ExecuteNonQueryAsync(ct);
        }
        void Wanted(NpgsqlCommand command) {
            command.Parameters.AddWithValue("server",serverId);
            command.Parameters.AddWithValue("channels",inputs.Select(x=>x.ChannelId).ToArray());
            command.Parameters.AddWithValue("records",inputs.Select(x=>x.RecordId).ToArray());
            command.Parameters.AddWithValue("times",inputs.Select(x=>x.TimeUtc).ToArray());
            command.Parameters.AddWithValue("hashes",NpgsqlDbType.Array|NpgsqlDbType.Bytea,hashes);
        }
        await using(var insert=new NpgsqlCommand(AllocationBatchSql,db,tx)) {
            Wanted(insert);await insert.ExecuteNonQueryAsync(ct);
        }
        var result=new DirectEventReservation[inputs.Count];
        var retiredEvent = authorization.SupportsShortEventRetirement
            ? """
                hot.event_id is null and exists(
                    select 1 from public.short_event_retirement524 published
                    join public.short_event_generation524 g using(generation)
                    where g.day=(w.time_created_utc at time zone 'UTC')::date and g.retired
                      and published.event_ids @> allocation.id
                )
                """
            : "false";
        string countedEvent = compactProofs ? "allocation.failed_logon_representation_sha555 is not null" : "false";
        await using(var lookup=new NpgsqlCommand($$"""
            select w.ordinal,allocation.id,allocation.normalized_hash,allocation.normalized_hash,
                hot.event_record_id is not null,
                allocation.normalized_hash,
                {{retiredEvent}}, {{countedEvent}}
            from unnest(@channels,@records,@times,@hashes) with ordinality w(channel_id,event_record_id,time_created_utc,normalized_hash,ordinal)
            left join storage_v2_event_identity_allocations allocation on allocation.server_id=@server and allocation.channel_id=w.channel_id
                and allocation.event_record_id=w.event_record_id and allocation.time_created_utc=w.time_created_utc
            left join public.event_hot hot on hot.event_id=allocation.id and hot.time_created_utc=w.time_created_utc
                and hot.time_created_utc between @first_time and @last_time
            order by w.ordinal
            """,db,tx)) {
            // Give the planner the packet's time bounds before joining its rows.
            lookup.Parameters.AddWithValue("first_time", inputs.Min(x => x.TimeUtc));
            lookup.Parameters.AddWithValue("last_time", inputs.Max(x => x.TimeUtc));
            Wanted(lookup);await using var reader=await lookup.ExecuteReaderAsync(ct);
            while(await reader.ReadAsync(ct)) {
                int ordinal=checked((int)reader.GetInt64(0)-1);
                if(reader.IsDBNull(1))throw new InvalidOperationException("storage_v2_identity_unresolved");
                byte[] retained=reader.GetFieldValue<byte[]>(2);
                bool retired=reader.GetBoolean(6), counted=reader.GetBoolean(7), published=reader.GetBoolean(4) || retired || counted;
                if((!reader.IsDBNull(3) && !reader.GetFieldValue<byte[]>(3).AsSpan().SequenceEqual(retained)) ||
                    (published && !reader.GetFieldValue<byte[]>(5).AsSpan().SequenceEqual(retained)))throw new DirectSourceConflict(published,ordinal);
                result[ordinal]=new(reader.GetInt64(1),retained,published,retired,counted);
            }
        }
        if(result.Any(x=>x is null))throw new InvalidOperationException("storage_v2_identity_unresolved");
        var representationRows = inputs.Select(x => SourceJson.Serialize(x.Row)).ToArray();
        int[] countedOrdinals = Enumerable.Range(0, result.Length).Where(i => result[i].Counted).ToArray();
        if (countedOrdinals.Length > 0)
        {
            await using var proofs = new NpgsqlCommand("""
                select w.ordinal, case when @aliases then
                    a.failed_logon_alias_sha555=sha256(convert_to((w.doc-'computer_name'-'connect_address')::text,'UTF8'))
                    else a.failed_logon_representation_sha555=sha256(convert_to(w.doc::text,'UTF8'))
                    end as matches
                from unnest(@ids,@representations,@ordinals) w(id,doc,ordinal)
                join public.storage_v2_event_identity_allocations a on a.id=w.id
                """, db, tx);
            proofs.Parameters.AddWithValue("ids", countedOrdinals.Select(i => result[i].Id).ToArray());
            proofs.Parameters.AddWithValue("representations", NpgsqlDbType.Array | NpgsqlDbType.Jsonb,
                countedOrdinals.Select(i => representationRows[i]).ToArray());
            proofs.Parameters.AddWithValue("ordinals", countedOrdinals);
            proofs.Parameters.AddWithValue("aliases", localSourceAliases);
            await using var reader = await proofs.ExecuteReaderAsync(ct);
            int verified = 0;
            while (await reader.ReadAsync(ct))
            {
                if (reader.IsDBNull(1) || !reader.GetBoolean(1))
                    throw new DirectSourceConflict(true, reader.GetInt32(0));
                verified++;
            }
            if (verified != countedOrdinals.Length) throw new InvalidOperationException("event_retained_source_unavailable");
        }
        var ids=result.Select(x=>x.Id).ToArray();
        await using(var insert=new NpgsqlCommand("""
            insert into event_source_representations_v2(event_id,normalized_hash,identity_version,canonical_hash,representation,representation_sha256)
            select w.id,w.retained,2,w.canonical,w.representation,w.digest
            from unnest(@ids,@retained,@canonical,@representations,@digests,@allowed) w(id,retained,canonical,representation,digest,allowed)
            where w.allowed on conflict(event_id) do nothing
            """,db,tx)) {
            insert.Parameters.AddWithValue("ids",ids);
            insert.Parameters.AddWithValue("retained",NpgsqlDbType.Array|NpgsqlDbType.Bytea,result.Select(x=>x.NormalizedHash).ToArray());
            insert.Parameters.AddWithValue("canonical",NpgsqlDbType.Array|NpgsqlDbType.Bytea,hashes);
            insert.Parameters.AddWithValue("representations",NpgsqlDbType.Array|NpgsqlDbType.Jsonb,representationRows);
            insert.Parameters.AddWithValue("digests",NpgsqlDbType.Array|NpgsqlDbType.Bytea,inputs.Select(x=>Convert.FromHexString(RepresentationDigest(x.Row))).ToArray());
            insert.Parameters.AddWithValue("allowed",result.Select((x,i)=>!x.Published && x.NormalizedHash.AsSpan().SequenceEqual(hashes[i])).ToArray());
            await insert.ExecuteNonQueryAsync(ct);
        }
        var representations=new Dictionary<long,(byte[] Normalized,short Version,byte[] Canonical,JsonObject? Row,byte[] Digest)>();
        await using(var rep=new NpgsqlCommand("""
            select event_id,normalized_hash,identity_version,canonical_hash,representation::text,representation_sha256
            from event_source_representations_v2 where event_id=any(@ids) order by event_id for update
            """,db,tx)) {
            rep.Parameters.AddWithValue("ids",result.Where(x => !x.Counted).Select(x => x.Id).ToArray());await using var reader=await rep.ExecuteReaderAsync(ct);
            while(await reader.ReadAsync(ct))representations.Add(reader.GetInt64(0),(reader.GetFieldValue<byte[]>(1),reader.GetInt16(2),reader.GetFieldValue<byte[]>(3),JsonNode.Parse(reader.GetString(4)) as JsonObject,reader.GetFieldValue<byte[]>(5)));
        }
        for(int i=0;i<inputs.Count;i++) {
            var reservation=result[i];
            if (reservation.Counted) continue;
            if(!representations.TryGetValue(reservation.Id,out var rep))throw new InvalidOperationException("event_retained_source_unavailable");
            var stored=rep.Row ?? throw new InvalidOperationException("event_retained_hash_differs");
            if(rep.Version!=2 || !rep.Normalized.AsSpan().SequenceEqual(reservation.NormalizedHash) ||
                !rep.Digest.AsSpan().SequenceEqual(Convert.FromHexString(RepresentationDigest(stored))))throw new DirectSourceConflict(reservation.Published,i);
            var storedCanonical=Convert.FromHexString(DirectEventIdentity.Hash(stored));
            if(!rep.Canonical.AsSpan().SequenceEqual(storedCanonical) || !storedCanonical.AsSpan().SequenceEqual(hashes[i]) ||
                DirectRepresentationConflict.IsProven(stored,inputs[i].Row))throw new DirectSourceConflict(reservation.Published,i);
            if(!JsonNode.DeepEquals(stored,inputs[i].Row))
            {
                // AD/DC resolves both transport names to this server before calling.
                // Retain the original proof; XML, identity hashes and event fields
                // still have to match in full, including on a retry after upgrade.
                var previous=(JsonObject)stored.DeepClone(); var incoming=(JsonObject)inputs[i].Row.DeepClone();
                foreach(string key in new[] { "computer_name","connect_address" }) { previous.Remove(key); incoming.Remove(key); }
                if(!localSourceAliases || !JsonNode.DeepEquals(previous,incoming))throw new InvalidOperationException("event_representation_pending");
            }
        }
        await tx.CommitAsync(ct);
        return result;
    }
}
