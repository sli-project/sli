using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using static Sli.Agent.Core.CertificateAuthorityAudit;

namespace Sli.Server.Agents.Control;

internal static partial class CertificateAuthorityControl
{
    internal static async Task OfferAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent, JsonObject response,
        bool capable, DateTimeOffset? agentClock, CancellationToken ct)
    {
        if (!await AvailableAsync(db, tx, ct)) return;
        var id = Guid.Parse(agent["id"]!.ToString());
        // Old clients and role changes invalidate consent, including any request in flight.
        if (!capable)
        {
            await using var stop = new NpgsqlCommand("""
                update public.sli_certificate_authority609 set authority=null,probe=false,offered=null,
                    observation=null,received_at=null,generation=generation+1 where agent_id=@id
                """, db, tx);
            stop.Parameters.AddWithValue("id", id);
            await stop.ExecuteNonQueryAsync(ct);
            return;
        }
        if (agentClock is null || Resolve(agent) is not { Blocker: null } target) return;
        var sent = Iso8601.Truncate(agentClock.Value);
        var now = AgentControlJson.Now();
        if ((sent - now).Duration() > TimeSpan.FromSeconds(90)) return;
        var request = new JsonObject
        {
            ["agent_id"] = id.ToString(), ["source_id"] = target.Source, ["revision"] = target.Revision,
            ["client_at"] = Iso8601.Format(sent), ["issued_at"] = Iso8601.Format(now), ["challenge"] = Guid.NewGuid().ToString(),
        };
        await using var offer = new NpgsqlCommand("""
            update public.sli_certificate_authority609 set offered=@request::jsonb ||
                jsonb_build_object('command',case when probe then 'probe' else 'read' end,'authority',authority)
            where agent_id=@id and binding_sha256=@binding
                and (probe and changed_at>=statement_timestamp()-interval '15 minutes'
                    or authority is not null and (received_at is null or received_at<=statement_timestamp()-interval '5 minutes'))
                and (offered is null or (offered->>'issued_at')::timestamptz<statement_timestamp()-interval '2 minutes')
            returning offered::text
            """, db, tx);
        offer.Parameters.AddWithValue("id", id);
        offer.Parameters.AddWithValue("binding", target.Binding);
        offer.Parameters.AddWithValue("request", request.ToJsonString());
        if (await offer.ExecuteScalarAsync(ct) is string json) response[Request] = JsonNode.Parse(json);
    }

    internal static void ValidateObservation(JsonObject observation, JsonObject request, DateTimeOffset sent)
    {
        string[] fields = ["observed_at", "from_utc", "channel", "provider", "authority", "events", "status"];
        if (observation.ContainsKey("configuration"))
        {
            if (observation["configuration"] is not JsonObject config ||
                !JsonRead.HasExactly(config, "applicant_san", "broad_management", "unsafe_web") ||
                config.Any(p => p.Value is not null && (p.Value is not JsonValue v || !v.TryGetValue<bool>(out _))) ||
                observation["status"]?.ToString() is not ("available" or "read" or "partial")) throw Invalid();
            fields = [.. fields, "configuration"];
        }
        if (!JsonRead.HasExactly(observation, fields)
            || observation["channel"]?.ToString() != Channel || observation["provider"]?.ToString() != Provider
            || !JsonRead.TryString(observation["observed_at"], out var stamp) || !Iso8601.TryParseUtc(stamp, out var observed)
            || stamp != Iso8601.Format(observed) || observed < sent || observed - sent > TimeSpan.FromMinutes(2)
            || observation["from_utc"]?.ToString() != Iso8601.Format(observed.AddHours(-24))
            || !JsonRead.TryString(observation["status"], out var status)
            || status is not ("read" or "partial" or "available" or "changed" or "denied" or "unavailable" or "unconfirmed" or "stopped" or "missing")
            || observation["events"] is not JsonArray events || events.Count > Limit) throw Invalid();

        bool success = status is "read" or "partial";
        if (success && (request["command"]!.ToString() != "read" || !JsonNode.DeepEquals(observation["authority"], request["authority"]))
            || !success && events.Count > 0
            || status == "available" && request["command"]!.ToString() != "probe"
            || (success || status == "available" ? !Fingerprint(observation["authority"]) : observation["authority"] is not null))
            throw Invalid();
        long previous = long.MaxValue;
        foreach (var node in events)
        {
            if (node is not JsonObject item || !JsonRead.HasExactly(item, "id", "record", "at")
                || !JsonRead.TryInteger(item["id"], out var code) || code != 4882 && code != 4885
                || !JsonRead.TryString(item["record"], out var text)
                || !long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long record)
                || record <= 0 || record >= previous || text != record.ToString(CultureInfo.InvariantCulture)
                || !JsonRead.TryString(item["at"], out var at) || !Iso8601.TryParseUtc(at, out var time)
                || at != Iso8601.Format(time) || time < observed.AddHours(-24) || time > observed) throw Invalid();
            previous = record;
        }
    }

    internal static async Task<JsonObject> ReceiveAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id,
        JsonObject packet, ECDsa? key, IAgentControlAudit audit, CancellationToken ct)
    {
        var now = AgentControlJson.Now();
        if (key is null || !JsonRead.HasExactly(packet, Report, "signature")
            || packet[Report] is not JsonObject report || !JsonRead.HasExactly(report, "request", "observation")
            || report["request"] is not JsonObject request || report["observation"] is not JsonObject observation
            || !JsonRead.TryString(packet["signature"], out var signature) || signature.Length > 128
            || !Iso8601.TryParseUtc(request["client_at"]?.ToString(), out var sent)
            || !Iso8601.TryParseUtc(request["issued_at"]?.ToString(), out var issued)
            || issued > now || now - issued > TimeSpan.FromMinutes(2)) throw Invalid();
        try
        {
            if (!key.VerifyData(CanonicalJson.ToBytes(report), Convert.FromBase64String(signature), HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence)) throw Invalid();
        }
        catch (Exception error) when (error is FormatException or CryptographicException or ProtocolException) { throw Invalid(); }

        var target = Resolve(await LoadAsync(db, tx, id, true, ct));
        if (target.Blocker is not null || !ValidRequest(request, id.ToString(), target.Source, target.Revision, sent)
            || !await AvailableAsync(db, tx, ct)) throw Conflict();
        ValidateObservation(observation, request, sent);
        bool probe = request["command"]!.ToString() == "probe";
        await using var save = new NpgsqlCommand("""
            update public.sli_certificate_authority609 set offered=null,probe=false,
                observation=@result::jsonb,received_at=clock_timestamp()
            where agent_id=@id and binding_sha256=@binding and offered=@request::jsonb and probe=@probe
                and (@probe or authority=(@request::jsonb->>'authority'))
                and (received_at is null or received_at<=@issued)
            """, db, tx);
        save.Parameters.AddWithValue("result", observation.ToJsonString());
        save.Parameters.AddWithValue("id", id);
        save.Parameters.AddWithValue("binding", target.Binding);
        save.Parameters.AddWithValue("request", request.ToJsonString());
        save.Parameters.AddWithValue("probe", probe);
        save.Parameters.AddWithValue("issued", issued);
        if (await save.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
        if (probe) await audit.AppendAsync(db, tx, "policy_ack", "agent:" + id, id.ToString(),
            new { kind = "certificate_authority", revision = target.Revision }, ct);
        return new JsonObject { ["accepted"] = true };
    }
}
