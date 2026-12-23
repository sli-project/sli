using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using System.Data;
using System.Text.Json.Nodes;
using Npgsql;
using static Sli.Server.Storage.Lifecycle.LifecyclePostgres;

namespace Sli.Server.Storage.Lifecycle;

internal sealed class InboxRetention(NpgsqlDataSource maintenance, LifecycleFiles files, Action<bool>? waiting = null)
{
    internal Task<JsonObject> RunAsync(DateTime cutoff, Guid after, int limit, CancellationToken ct, DateTime? afterReceivedAt = null) =>
        RetryDeadlock(() => RunBatchAsync(cutoff, afterReceivedAt ?? DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc), after, limit, ct), ct);

    async Task<JsonObject> RunBatchAsync(DateTime cutoff, DateTime afterReceivedAt, Guid after, int limit, CancellationToken ct)
    {
        if (cutoff.Kind != DateTimeKind.Utc || afterReceivedAt.Kind != DateTimeKind.Utc || limit is < 1 or > 1000) throw new ArgumentException("inbox_retention_batch_invalid");
        var result = new JsonObject { ["status"] = "blocked", ["schema_ready"] = false,
            ["selected_count"] = 0L, ["deleted_count"] = 0L, ["payloads_cleared"] = 0L, ["held_count"] = 0L, ["held_reasons"] = new JsonObject(),
            ["last_scanned_packet_id"] = after.ToString(),
            ["last_scanned_received_at"] = LifecycleJson.Iso(afterReceivedAt),
            ["physical_reclaim_performed"] = false, ["tables"] = new JsonObject { ["sli_agent_packet_inbox"] = Table() } };
        var audit = files.StartPurge("agent_inbox");
        await using var db = await maintenance.OpenConnectionAsync(ct);
        await using var tx = await db.BeginTransactionAsync(IsolationLevel.ReadCommitted, ct);
        bool pending = false;
        try {
            // Allocations retain exact event ids after core deletion. Until the
            // narrow read grants are installed, never infer safety from absence.
            var ready = await Rows(db, tx, """
                select has_table_privilege(current_user,'public.sli_agent_stream_receipts','SELECT') as streams,
                  to_regprocedure('public.expire_action_journal673()') is not null as journal_available,
                  to_regprocedure('public.expire_file_server_spn594()') is not null as spn_available,
                  to_regprocedure('public.expire_weekly_telegram595()') is not null as weekly_telegram_available,
                  to_regprocedure('public.expire_certificate_authority609()') is not null as ca_available,
                  to_regprocedure('public.expire_workstation_sysmon610()') is not null as sysmon_available,
                  to_regprocedure('public.expire_workstation_app_control604()') is not null as app_control_available,
                  to_regprocedure('public.expire_workstation_defender597()') is not null as defender_available,
                  has_table_privilege(current_user,'public.storage_v2_event_identity_allocations','SELECT')
                  and has_table_privilege(current_user,'public.sli_agent_packet_quarantine','SELECT') as ready
                """, ct);
            if (ready[0]["ready"]?.GetValue<bool>() != true) {
                result["reason"] = "inbox_retention_schema_not_ready";
                result["message"] = "Очистка пакетов ожидает обновления прав схемы хранения.";
                await tx.RollbackAsync(ct); result["transaction"] = "rolled_back";
                files.PurgeReceipt(audit, result); return result;
            }
            result["schema_ready"] = true;
            if (ready[0]["journal_available"]?.GetValue<bool>() == true)
                await Execute(db, tx, "select public.expire_action_journal673()", ct);
            if (ready[0]["spn_available"]?.GetValue<bool>() == true)
                await Execute(db, tx, "select public.expire_file_server_spn594()", ct);
            if (ready[0]["weekly_telegram_available"]?.GetValue<bool>() == true)
            {
                var expired = await Rows(db, tx, "select public.expire_weekly_telegram595() as deleted", ct);
                result["weekly_telegram_jobs_deleted"] = LifecycleJson.Number(expired[0], "deleted");
            }
            if (ready[0]["ca_available"]?.GetValue<bool>() == true)
                await Execute(db, tx, "select public.expire_certificate_authority609()", ct);
            if (ready[0]["sysmon_available"]?.GetValue<bool>() == true)
                await Execute(db, tx, "select public.expire_workstation_sysmon610()", ct);
            if (ready[0]["app_control_available"]?.GetValue<bool>() == true)
                await Execute(db, tx, "select public.expire_workstation_app_control604()", ct);
            if (ready[0]["defender_available"]?.GetValue<bool>() == true)
                await Execute(db, tx, "select public.expire_workstation_defender597()", ct);
            var page = new List<Guid>();
            var verified = new List<Guid>();
            var hashes = new List<string>();
            await using (var command = new NpgsqlCommand(PageSql, db, tx) { CommandTimeout = 0 }) {
                command.Parameters.AddWithValue("after_received", afterReceivedAt);
                command.Parameters.AddWithValue("after", after);
                command.Parameters.AddWithValue("limit", limit);
                command.Parameters.AddWithValue("cutoff", cutoff);
                await using var reader = await command.ExecuteReaderAsync(ct);
                while (await reader.ReadAsync(ct)) {
                    page.Add(reader.GetGuid(0));
                    if (!reader.IsDBNull(1) && VerifyFile(reader) is string hash) {
                        verified.Add(reader.GetGuid(0));
                        hashes.Add(hash);
                    }
                }
            }
            // File evidence can be attached without referencing inbox directly.
            // Keep its fences, but never lock agents across the packet batch.
            List<JsonObject> rows;
            waiting?.Invoke(true);
            try {
                await Execute(db, tx, "select public.lock_storage_lifecycle_tables_v319('file_actions'); select public.lock_storage_lifecycle_tables_v319('file')", ct);
                var dependencies = await Rows(db, tx, "select conrelid::regclass::text as relation,confdeltype::text as action from pg_constraint where contype='f' and confrelid='public.sli_agent_packet_inbox'::regclass", ct);
                if (dependencies.Any(d => !DependencyAllowed(LifecycleJson.Text(d, "relation").Split('.').Last().Trim('"'), LifecycleJson.Text(d, "action"))))
                    throw new LifecycleBlocked("unknown_inbox_dependency");
                rows = await Rows(db, tx, ready[0]["streams"]!.GetValue<bool>() ? ShortPacketSql : LegacySql, ct,
                    ("page", page.ToArray()), ("verified", verified.ToArray()), ("hashes", hashes.ToArray()), ("cutoff", cutoff));
            } finally { waiting?.Invoke(false); }
            result["selected_count"] = (long)rows.Count;
            result["last_scanned_packet_id"] = rows.Count == 0 ? after.ToString() : LifecycleJson.Text(rows[^1], "packet_id");
            if (rows.Count > 0) result["last_scanned_received_at"] = rows[^1]["received_at"]!.DeepClone();
            var eligible = rows.Where(r => LifecycleJson.Text(r, "classification") == "eligible").ToArray();
            var payloads = rows.Where(r => LifecycleJson.Text(r, "classification") == "payload_only").ToArray();
            foreach (var group in rows.Where(r => LifecycleJson.Text(r, "classification") is not ("eligible" or "payload_only")).GroupBy(r => LifecycleJson.Text(r, "classification")))
                result["held_reasons"]![group.Key] = group.LongCount();
            result["held_count"] = (long)(rows.Count - eligible.Length - payloads.Length);
            Guid[] clearIds = payloads.Where(r => r["needs_clear"]!.GetValue<bool>()).Select(r => Guid.Parse(LifecycleJson.Text(r, "packet_id"))).ToArray();
            var cleared = await Rows(db, tx,
                "update public.sli_agent_packet_inbox set packet=null,event_rows=null where packet_id=any(@ids) and (packet is not null or event_rows is not null) and imported_at is not null returning packet_id", ct, ("ids", clearIds));
            VerifyChanges(clearIds, cleared);
            Guid[] streamIds = rows.Where(r => LifecycleJson.Text(r, "classification") == "stream_metadata" && r["needs_metadata"]!.GetValue<bool>())
                .Select(r => Guid.Parse(LifecycleJson.Text(r, "packet_id"))).ToArray();
            var compacted = await Rows(db, tx, """
                with metadata as materialized (
                  select packet_id, jsonb_build_object('header',jsonb_build_object('channel',collection_channel)) ||
                    case when collection_read_error then '{"context":{"ad_dc":{"read_error":true}}}'::jsonb else '{}'::jsonb end as packet
                  from public.sli_agent_packet_inbox where packet_id=any(@ids) and packet is not null
                )
                update public.sli_agent_packet_inbox i set packet=m.packet,event_rows='[]'::jsonb
                from metadata m where i.packet_id=m.packet_id and i.imported_at is not null and (i.packet,i.event_rows) is distinct from (m.packet,'[]'::jsonb)
                returning i.packet_id
                """, ct, ("ids", streamIds));
            VerifyChanges(streamIds, compacted);
            result["payloads_cleared"] = (long)(cleared.Count + compacted.Count);
            Guid[] ids = eligible.Select(r => Guid.Parse(LifecycleJson.Text(r, "packet_id"))).ToArray();
            var deleted = await Rows(db, tx, "delete from public.sli_agent_packet_inbox where packet_id=any(@ids) and imported_at is not null returning packet_id", ct, ("ids", ids));
            if (!deleted.Select(r => Guid.Parse(LifecycleJson.Text(r, "packet_id"))).Order().SequenceEqual(ids.Order()))
                throw new LifecycleBlocked("inbox_retention_delete_mismatch");
            if ((await Rows(db, tx, "select packet_id from public.sli_agent_packet_inbox where packet_id=any(@ids)", ct, ("ids", ids))).Count != 0)
                throw new LifecycleBlocked("inbox_retention_readback_mismatch");
            var readback = await Rows(db, tx, """
                select packet_id from public.sli_agent_packet_inbox where imported_at is not null and (
                  (packet_id=any(@clear) and packet is null and event_rows is null) or
                  (packet_id=any(@streams) and event_rows='[]'::jsonb and packet=
                    jsonb_build_object('header',jsonb_build_object('channel',collection_channel)) ||
                    case when collection_read_error then '{"context":{"ad_dc":{"read_error":true}}}'::jsonb else '{}'::jsonb end))
                """, ct, ("clear", clearIds), ("streams", streamIds));
            VerifyChanges([..clearIds, ..streamIds], readback);
            result["deleted_count"] = (long)deleted.Count;
            result["tables"]!["sli_agent_packet_inbox"]!["selected_count"] = (long)rows.Count;
            result["tables"]!["sli_agent_packet_inbox"]!["deleted_count"] = (long)deleted.Count;
            result["status"] = "verified_pending_commit"; files.PurgeReceipt(audit, result);
            pending = true; await tx.CommitAsync(ct); pending = false;
            result["status"] = rows.Count == limit ? "partial" : "complete"; result["transaction"] = "committed";
        } catch (Exception error) {
            try { await tx.RollbackAsync(CancellationToken.None); } catch { }
            result["status"] = "blocked"; result["reason"] = LifecycleJson.Failure(error);
            result["transaction"] = pending ? "commit_unconfirmed" : "rolled_back";
            result["deleted_count"] = 0L; result["tables"]!["sli_agent_packet_inbox"]!["deleted_count"] = 0L;
            result["payloads_cleared"] = 0L;
            if (result.ContainsKey("weekly_telegram_jobs_deleted")) result["weekly_telegram_jobs_deleted"] = 0L;
            files.PurgeReceipt(audit, result); throw;
        }
        files.PurgeReceipt(audit, result); return result;
    }

    internal static bool DependencyAllowed(string relation, string action) =>
        relation == "sli_agent_stream_receipts" && action == "c" ||
        relation is "sli_agent_packet_quarantine" or "retention_holds" && action is "a" or "r";

    static void VerifyChanges(Guid[] expected, List<JsonObject> actual)
    {
        if (!actual.Select(r => Guid.Parse(LifecycleJson.Text(r, "packet_id"))).Order().SequenceEqual(expected.Order()))
            throw new LifecycleBlocked("inbox_retention_update_mismatch");
    }

    static readonly string PageSql = """
        with page as materialized (
          select packet_id,envelope,packet,event_rows,
            envelope->>'module_id'='sli.file-audit' and imported_at<@cutoff
              and received_at<@cutoff and module_disabled_at is null as verify
          from public.sli_agent_packet_inbox
          where (received_at,packet_id)>(@after_received,@after)
          order by received_at,packet_id limit @limit for update skip locked
        )
        select packet_id,case when verify then envelope::text end,
          case when verify then packet::text end,case when verify then event_rows::text end from page
        """;

    // imported_at is the consumers' transactional success record. Reconcile the
    // stored projection input with the authenticated body before trusting it.
    static string? VerifyFile(NpgsqlDataReader reader)
    {
        if (reader.IsDBNull(2) || reader.IsDBNull(3)) return null;
        try {
            var data = JsonNode.Parse(reader.GetString(1))!.AsObject();
            var e = Envelope.Parse(data);
            var body = JsonNode.Parse(reader.GetString(2))!.AsObject();
            var rows = JsonNode.Parse(reader.GetString(3))!.AsArray();
            if (e.PacketId != reader.GetGuid(0).ToString() || e.ModuleId != "sli.file-audit"
                || e.Channel != "Security" || e.ModuleVersion != "1.0.0" || e.PayloadContract != CollectionPacket.Contract
                || body["header"]?["channel"]?.ToString() != e.Channel || rows.Count > 256
                || !AgentFileAuditValidator.MatchesHost(e, Guid.Parse(e.SourceInstanceId))
                || body["header"]?["generation"]?.ToString() != e.Generation
                || body["context"]?["policy_revision"]?.ToString() != e.PolicyRevision
                || e.RecordCount != rows.Count || e.PayloadSha256 != Packets.Digest(body)
                || e.PayloadBytes != CanonicalJson.Length(body)) return null;
            CollectionPacket.Validate(body);
            var records = body["records"]!.AsArray();
            if (records.Count != rows.Count) return null;
            if (AgentFileAuditValidator.NativeEventsOnly(body)) {
                if (!PythonMetadataEquality.Equal(AgentCollectionRows.ExtractEvents(body), rows)) return null;
            } else {
                for (int n = 0; n < rows.Count; n++)
                    if (records[n]?["format"]?.ToString() != "file_action"
                        || !JsonNode.DeepEquals(records[n]?["record_id"], rows[n]?["record_id"])
                        || !PythonMetadataEquality.Equal(records[n]?["payload"], rows[n])) return null;
            }
            foreach (var row in rows)
                if (row?["record_id"]?.GetValue<long>() is not > 0 || row["event_id"]?.GetValue<int>() is not > 0)
                    return null;
            return Packets.Digest(data);
        } catch (Exception ex) when (ex is ProtocolException or InvalidOperationException or ArgumentException
            or FormatException or OverflowException or System.Text.Json.JsonException or NullReferenceException or InvalidDataException) {
            return null;
        }
    }

    const string Candidates = """
        select s.packet_id from public.sli_agent_stream_receipts s
        where s.agent_id=k.agent_id and s.module_id=k.module_id and s.collection_revision=k.collection_revision
          and (s.collection_channel is null)=(k.collection_channel is null)
          and coalesce(s.collection_channel,'')=coalesce(k.collection_channel,'')
        order by s.received_at desc,s.sequence desc limit 32
        """;

    // Separate ranges for null revisions keep the leading index columns fixed.
    // Include the page itself so a run of invalid heads cannot mask a valid
    // successor on the page. Older installations can use page witnesses alone.
    static readonly string StreamSql = """
        union
        select c.packet_id from (
          select distinct agent_id,module_id,collection_revision,collection_channel from packets
          where module_id in ('sli.windows.ad-dc','sli.windows.ad-dc-history')
            and imported_at is not null and (received_at>=@cutoff or imported_at>=@cutoff)
            and has_payload
        ) k cross join lateral (
        """ + "(" + Candidates + ") union all (" + Candidates.Replace("s.collection_revision=k.collection_revision",
            "k.collection_revision is null and s.collection_revision is null") + ")) c";

    // Missing stream access cannot establish the file-action attestation.
    static readonly string LegacySql = Classification.Replace("/*missing_stream*/", "true");
    internal static readonly string ShortPacketSql = Classification.Replace("/*streams*/", StreamSql)
        .Replace("/*missing_stream*/", """
            not exists(select 1 from public.sli_agent_stream_receipts s where s.packet_id=i.packet_id
              and s.agent_id=i.agent_id and s.module_id=i.module_id and s.sequence=i.sequence
              and s.received_at=i.receipt_time and s.collection_channel='Security'
              and s.collection_revision is not distinct from i.collection_revision)
            """);
    const string Classification = """
        with packets as materialized (
          select i.packet_id,i.received_at,i.imported_at,i.module_disabled_at,i.envelope,i.event_rows,
            i.collection_revision,i.collection_channel,i.packet is not null as has_payload,
            i.packet is not null or i.event_rows is not null as needs_clear,
            (i.packet,i.event_rows) is distinct from (jsonb_build_object('header',jsonb_build_object('channel',i.collection_channel)) ||
              case when i.collection_read_error then '{"context":{"ad_dc":{"read_error":true}}}'::jsonb else '{}'::jsonb end,'[]'::jsonb) as needs_metadata,
            r.agent_id,r.module_id,r.received_at as receipt_time,r.sequence,r.receipt,r.envelope_sha256,
            r.envelope=i.envelope as matching
          from unnest(@page) id
          cross join lateral (select * from public.sli_agent_packet_inbox where packet_id=id offset 0) i
          left join lateral (select * from public.sli_agent_receipts where packet_id=id offset 0) r on true
        ), candidates as (
          select packet_id from packets where module_id in ('sli.windows.ad-dc','sli.windows.ad-dc-history')
            and imported_at is not null and (received_at>=@cutoff or imported_at>=@cutoff)
          /*streams*/
        ), witnesses as materialized (
          select distinct on (r.agent_id,r.module_id,n.collection_revision,n.collection_channel)
            r.agent_id,r.module_id,n.collection_revision,n.collection_channel,r.received_at,r.sequence
          from candidates c
          cross join lateral (select * from public.sli_agent_receipts where packet_id=c.packet_id offset 0) r
          cross join lateral (select * from public.sli_agent_packet_inbox where packet_id=c.packet_id offset 0) n
          where (n.received_at>=@cutoff or n.imported_at>=@cutoff)
            and n.imported_at is not null and n.module_disabled_at is null and n.packet is not null
            and r.receipt->>'status'='committed' and r.envelope=n.envelope
            and not exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=c.packet_id)
          order by r.agent_id,r.module_id,n.collection_revision,n.collection_channel,r.received_at desc,r.sequence desc
        )
        select i.packet_id,i.received_at,i.needs_clear,i.has_payload and i.needs_metadata as needs_metadata,case
          when i.imported_at is null then 'not_imported'
          when exists(select 1 from public.sli_agent_packet_quarantine q where q.packet_id=i.packet_id) then 'quarantine'
          when exists(select 1 from sli_plugin_file_audit.retention_holds h where h.packet_id=i.packet_id) then 'evidence_reference'
          when i.receipt->>'status' is distinct from 'committed' or i.matching is not true
            or i.module_id is distinct from i.envelope->>'module_id'
            or i.agent_id::text is distinct from i.envelope->>'agent_id' then 'receipt_unconfirmed'
          when i.module_id='sli.file-audit' then case
            when i.module_disabled_at is not null or i.received_at>=@cutoff or i.imported_at>=@cutoff
              or proof.hash is distinct from i.envelope_sha256 or proof.hash is null
              or i.collection_channel is distinct from 'Security' or /*missing_stream*/
              or i.receipt->>'contract_id' is distinct from 'sli.agent-receipt.v1'
              or i.receipt->>'evidence_ref' is distinct from ('agent-packet:' || i.packet_id::text)
              or i.receipt->>'error_code' is not null
              or i.receipt->>'packet_id' is distinct from i.packet_id::text
              or i.receipt->>'payload_sha256' is distinct from i.envelope->>'payload_sha256'
              or i.receipt->'committed_cursor' is distinct from i.envelope->'cursor_after'
              or i.envelope->>'sequence' is distinct from i.sequence::text then 'file_payload_pending'
            when exists(
              select 1 from (select distinct (v->>'record_id')::bigint as id from jsonb_array_elements(i.event_rows) v) keys
              cross join lateral (select evidence_key from sli_plugin_file_audit.observations o
                where o.agent_id=i.agent_id and o.source_instance_id=i.envelope->>'source_instance_id'
                  and o.generation=i.envelope->>'generation' and o.record_id=keys.id offset 0) o
              cross join lateral (select action_id from sli_plugin_file_audit.action_evidence ae
                where ae.evidence_key=o.evidence_key offset 0) ae
              cross join lateral (select 1 from sli_plugin_file_audit.rule_actions ra
                where ra.action_id=ae.action_id limit 1) ra
            ) then 'evidence_reference' else 'eligible' end
          when i.received_at<@cutoff and i.imported_at<@cutoff then 'eligible'
          when i.module_id in ('sli.windows.ad-dc','sli.windows.ad-dc-history') then
            case when i.has_payload and (w.received_at,w.sequence)>(i.receipt_time,i.sequence)
              then 'eligible' else 'stream_metadata' end
          else 'payload_only' end as classification
        from packets i left join unnest(@verified,@hashes) proof(packet_id,hash) using(packet_id)
        left join witnesses w on w.agent_id=i.agent_id and w.module_id=i.module_id
          and w.collection_revision is not distinct from i.collection_revision
          and w.collection_channel is not distinct from i.collection_channel
        order by i.received_at,i.packet_id
        """;
}
