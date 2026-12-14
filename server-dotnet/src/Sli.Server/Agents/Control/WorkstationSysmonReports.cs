using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using static Sli.Agent.Core.WorkstationSysmon;

namespace Sli.Server.Agents.Control;

internal static partial class WorkstationSysmonControl
{
    internal static async Task OfferAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent, JsonObject response,
        bool capable, DateTimeOffset? agentClock, CancellationToken ct)
    {
        if (!await AvailableAsync(db, tx, ct)) return;
        var id = Guid.Parse(agent["id"]!.ToString());
        if (!capable)
        {
            await using var stop = new NpgsqlCommand("""
                update public.sli_workstation_sysmon610 set enabled=false,probe=false,offered=null,after_record=0,anchor=null,
                    received_at=null,summary=null,generation=generation+1 where agent_id=@id
                """, db, tx);
            stop.Parameters.AddWithValue("id", id);
            await stop.ExecuteNonQueryAsync(ct);
            return;
        }
        if (agentClock is null) return;
        var sent = Iso8601.Truncate(agentClock.Value);
        var now = AgentControlJson.Now();
        if ((sent - now).Duration() > TimeSpan.FromSeconds(90)) return;
        // No metadata probe or event query without an explicit single-machine request.
        await using var read = new NpgsqlCommand("""
            select binding_sha256,generation,probe,changed_at,after_record,anchor,received_at
            from public.sli_workstation_sysmon610 where agent_id=@id
                and (enabled or probe and changed_at>=statement_timestamp()-interval '15 minutes')
                and (offered is null or (offered->>'issued_at')::timestamptz<statement_timestamp()-interval '2 minutes')
            for update
            """, db, tx);
        read.Parameters.AddWithValue("id", id);
        string binding;
        long generation, after;
        bool probe;
        DateTimeOffset from;
        DateTimeOffset? anchor, last;
        await using (var r = await read.ExecuteReaderAsync(ct))
        {
            if (!await r.ReadAsync(ct)) return;
            binding = r.GetString(0);
            generation = r.GetInt64(1);
            probe = r.GetBoolean(2);
            from = new DateTimeOffset(r.GetDateTime(3));
            after = r.GetInt64(4);
            anchor = r.IsDBNull(5) ? null : new DateTimeOffset(r.GetDateTime(5));
            last = r.IsDBNull(6) ? null : new DateTimeOffset(r.GetDateTime(6));
        }
        if (await ResolveAsync(db, tx, agent, ct) is not { Blocker: null } target || binding != target.Binding) return;
        var delay = target.Policy.Value["rate_limits"]?["4688"] is not null ? target.Policy.RateWindowSeconds : 15;
        if (last.HasValue && now - last.Value < TimeSpan.FromSeconds(delay)) return;
        var request = new JsonObject
        {
            ["agent_id"] = id.ToString(), ["source_id"] = target.Source.ToString(), ["revision"] = target.Revision,
            ["client_at"] = Iso8601.Format(sent), ["issued_at"] = Iso8601.Format(now), ["challenge"] = Guid.NewGuid().ToString(),
            ["command"] = probe ? "probe" : "read", ["from_utc"] = Iso8601.Format(from),
            ["after"] = after.ToString(CultureInfo.InvariantCulture), ["anchor"] = anchor.HasValue ? Iso8601.Format(anchor.Value) : null,
            ["limit"] = Limit(target.Policy),
        };
        await using var offer = new NpgsqlCommand("""
            update public.sli_workstation_sysmon610 set offered=@request::jsonb where agent_id=@id and generation=@generation
            """, db, tx);
        offer.Parameters.AddWithValue("id", id);
        offer.Parameters.AddWithValue("request", request.ToJsonString());
        offer.Parameters.AddWithValue("generation", generation);
        if (await offer.ExecuteNonQueryAsync(ct) == 1) response[Request] = request;
    }

    private static JsonObject Validate(JsonObject observation, JsonObject request, WorkstationPolicy policy,
        DateTimeOffset sent, DateTimeOffset now)
    {
        if (!JsonRead.HasExactly(observation, "observed_at", "channel", "provider", "id", "version", "events", "status",
                "cursor", "anchor", "omitted", "more")
            || observation["channel"]?.ToString() != Channel || observation["provider"]?.ToString() != Provider
            || !JsonRead.TryInteger(observation["id"], out var code) || code != WorkstationSysmon.EventId
            || !JsonRead.TryInteger(observation["version"], out var version) || version != WorkstationSysmon.Version
            || !JsonRead.TryString(observation["observed_at"], out var stamp) || !Iso8601.TryParseUtc(stamp, out var observed)
            || stamp != Iso8601.Format(observed) || observed < sent || observed - sent > TimeSpan.FromMinutes(2)
            || observed > now.AddSeconds(90) || !JsonRead.TryString(observation["status"], out var status)
            || status is not ("read" or "gap" or "changed" or "available" or "denied" or "unavailable" or "unsupported"
                or "disabled" or "missing" or "clock")
            || observation["events"] is not JsonArray events || events.Count > Limit(policy)
            || !JsonRead.TryInteger(observation["omitted"], out var omitted) || omitted < 0 || omitted + events.Count > ScanLimit
            || observation["more"] is not JsonValue flag || !flag.TryGetValue<bool>(out var more)) throw Invalid();

        bool probe = request["command"]!.ToString() == "probe";
        bool read = status is "read" or "gap";
        var from = Iso8601.ParseUtc(request["from_utc"]!.ToString());
        Record(request["after"], out var after);
        long cursor = after;
        DateTimeOffset anchor = default;
        if (!read)
        {
            if (events.Count != 0 || omitted != 0 || more || observation["cursor"] is not null || observation["anchor"] is not null
                || status == "available" && !probe || probe && status is "changed" or "clock") throw Invalid();
        }
        else if (probe || from > observed || !Record(observation["cursor"], out cursor) || cursor < after
            || (cursor == after) != (events.Count + omitted == 0) || cursor - after < events.Count + omitted
            || more && events.Count < Limit(policy) && events.Count + omitted < ScanLimit
            || cursor == after && !JsonNode.DeepEquals(observation["anchor"], request["anchor"])
            || (cursor == 0 ? observation["anchor"] is not null
                : !Iso8601.TryParseUtc(observation["anchor"]?.ToString(), out anchor)
                    || observation["anchor"]!.ToString() != Iso8601.Format(anchor) || anchor < from || anchor > observed))
            throw Invalid();

        long previous = after;
        int present = 0;
        var guids = new HashSet<string>();
        foreach (var value in events)
        {
            if (value is not JsonObject entry || !JsonRead.HasExactly(entry, "record", "at", "process_guid", "image", "sha256", "hash_status")
                || !Record(entry["record"], out var record) || record <= previous || record > cursor
                || !JsonRead.TryString(entry["at"], out var at) || !Iso8601.TryParseUtc(at, out var time)
                || at != Iso8601.Format(time) || time < from || time > observed || record == cursor && time != anchor
                || !Uuid(entry["process_guid"]) || !guids.Add(entry["process_guid"]!.ToString())
                || !JsonRead.TryString(entry["image"], out var image) || !Allowed(policy, image)
                || !JsonRead.TryString(entry["hash_status"], out var kind)
                || kind is not ("present" or "missing" or "invalid" or "other")) throw Invalid();
            if (kind == "present")
            {
                if (!JsonRead.TryString(entry["sha256"], out var hash) || hash.Length != 64
                    || !hash.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f')) throw Invalid();
                present++;
            }
            else if (entry["sha256"] is not null) throw Invalid();
            previous = record;
        }
        if (omitted == 0 && previous != cursor) throw Invalid();
        return new JsonObject
        {
            ["status"] = status, ["observed_at"] = stamp, ["count"] = events.Count,
            ["present"] = present, ["omitted"] = (int)omitted, ["more"] = more,
        };
    }

    internal static async Task<JsonObject> ReceiveAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id,
        JsonObject packet, ECDsa? key, CancellationToken ct)
    {
        var now = AgentControlJson.Now();
        if (key is null || !JsonRead.HasExactly(packet, Report, "signature")
            || packet[Report] is not JsonObject report || !JsonRead.HasExactly(report, "request", "observation")
            || report["request"] is not JsonObject request || report["observation"] is not JsonObject observation
            || !JsonRead.TryString(packet["signature"], out var signature) || signature.Length > 128
            || !Iso8601.TryParseUtc(request["client_at"]?.ToString(), out var sent)
            || !Iso8601.TryParseUtc(request["issued_at"]?.ToString(), out var issued)
            || issued > now || now - issued > TimeSpan.FromMinutes(2)) throw Invalid();
        byte[] digest;
        try
        {
            if (CanonicalJson.Length(packet) > MaxBytes) throw Invalid();
            digest = SHA256.HashData(CanonicalJson.ToBytes(report));
            if (!key.VerifyHash(digest, Convert.FromBase64String(signature), DSASignatureFormat.Rfc3279DerSequence)) throw Invalid();
        }
        catch (Exception error) when (error is FormatException or CryptographicException or ProtocolException) { throw Invalid(); }

        var agent = await LoadAsync(db, tx, id, true, ct);
        if (await ResolveAsync(db, tx, agent, ct) is not { Blocker: null } target
            || !ValidRequest(request, id.ToString(), target.Source.ToString(), target.Revision, sent, target.Policy)
            || !await AvailableAsync(db, tx, ct)) throw Conflict();
        var summary = Validate(observation, request, target.Policy, sent, now);
        bool probe = request["command"]!.ToString() == "probe";
        await using var save = new NpgsqlCommand("""
            update public.sli_workstation_sysmon610 set offered=null,probe=false,enabled=enabled and not @changed,
                summary=@result::jsonb,received_at=clock_timestamp(),
                after_record=coalesce((@sample::jsonb->>'cursor')::bigint,after_record),
                anchor=coalesce((@sample::jsonb->>'anchor')::timestamptz,anchor)
            where agent_id=@id and binding_sha256=@binding and offered=@request::jsonb and probe=@probe
                and (@probe and changed_at>=statement_timestamp()-interval '15 minutes' or enabled)
                and (received_at is null or received_at<=@issued)
            returning generation
            """, db, tx);
        save.Parameters.AddWithValue("result", summary.ToJsonString());
        save.Parameters.AddWithValue("sample", new JsonObject
        {
            ["cursor"] = observation["cursor"]?.DeepClone(), ["anchor"] = observation["anchor"]?.DeepClone(),
        }.ToJsonString());
        save.Parameters.AddWithValue("id", id);
        save.Parameters.AddWithValue("binding", target.Binding);
        save.Parameters.AddWithValue("request", request.ToJsonString());
        save.Parameters.AddWithValue("probe", probe);
        save.Parameters.AddWithValue("issued", issued);
        save.Parameters.AddWithValue("changed", summary["status"]!.ToString() == "changed");
        if (await save.ExecuteScalarAsync(ct) is not long generation) throw Conflict();
        var events = observation["events"]!.AsArray();
        if (events.Count > 0)
        {
            // A reused ProcessGuid on a later page must neither replace a hash
            // nor block the cursor forever. Discard the entire page and require
            // a new check. Retries of an old challenge were rejected above.
            await tx.SaveAsync("sysmon_page", ct);
            await using var insert = new NpgsqlCommand("""
                insert into public.workstation_sysmon_events610(agent_id,source_id,domain_id,server_id,generation,revision,
                    challenge,report_sha256,process_guid,record_id,occurred_at,image,hash_status,file_sha256)
                select @id,@source,@domain,@server,@generation,@revision,@challenge,@digest,
                    (v->>'process_guid')::uuid,(v->>'record')::bigint,(v->>'at')::timestamptz,v->>'image',
                    v->>'hash_status',decode(v->>'sha256','hex')
                from jsonb_array_elements(@events::jsonb) v on conflict do nothing
                """, db, tx);
            insert.Parameters.AddWithValue("id", target.Id);
            insert.Parameters.AddWithValue("source", target.Source);
            insert.Parameters.AddWithValue("domain", target.Domain);
            insert.Parameters.AddWithValue("server", target.Server);
            insert.Parameters.AddWithValue("generation", generation);
            insert.Parameters.AddWithValue("revision", target.Revision);
            insert.Parameters.AddWithValue("challenge", Guid.Parse(request["challenge"]!.ToString()));
            insert.Parameters.AddWithValue("digest", digest);
            insert.Parameters.AddWithValue("events", events.ToJsonString());
            if (await insert.ExecuteNonQueryAsync(ct) != events.Count)
            {
                await tx.RollbackAsync("sysmon_page", ct);
                await using var suspend = new NpgsqlCommand("""
                    update public.sli_workstation_sysmon610 set enabled=false,after_record=0,anchor=null,
                        summary=jsonb_build_object('status','changed','observed_at',summary->>'observed_at',
                            'count',0,'present',0,'omitted',0,'more',false)
                    where agent_id=@id and generation=@generation
                    """, db, tx);
                suspend.Parameters.AddWithValue("id", target.Id);
                suspend.Parameters.AddWithValue("generation", generation);
                if (await suspend.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
                return new JsonObject { ["accepted"] = false };
            }
            await tx.ReleaseAsync("sysmon_page", ct);
        }
        return new JsonObject { ["accepted"] = true };
    }
}
