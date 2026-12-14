using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;

namespace Sli.Server.Agents.Control;

internal static partial class WorkstationAppControlService
{
    // Only one bounded observation is offered per check-in, with commands ahead of routine reads.
    internal static async Task OfferAsync(NpgsqlConnection db, NpgsqlTransaction tx, JsonObject agent, JsonObject response,
        bool capable, bool outlookCapable, bool smbCapable, DateTimeOffset? agentClock, CancellationToken ct)
    {
        if (!await AvailableAsync(db, tx, ct)) return;
        if (!capable || !outlookCapable && agent["rights_probe"]?[WorkstationOutlookNtlm.Capability]?.GetValue<bool>() == true
            || !smbCapable && agent["rights_probe"]?[WorkstationSmbClient.Capability]?.GetValue<bool>() == true)
        {
            // An older MSI cannot acknowledge a pending write. Keep its restore lease, discard stale commands.
            await using var stop = new NpgsqlCommand("""
                update public.sli_workstation_app_control604 set offered=null,command=null,observation=null,
                    subscribed=false,generation=generation+1
                where agent_id=@id and (@all or not @outlook and log_key='outlook_ntlm' or not @smb and log_key='smb_client')
                    and (command is not null or subscribed or observation is not null)
                """, db, tx);
            stop.Parameters.AddWithValue("id", Guid.Parse(agent["id"]!.ToString()));
            stop.Parameters.AddWithValue("all", !capable);
            stop.Parameters.AddWithValue("outlook", outlookCapable);
            stop.Parameters.AddWithValue("smb", smbCapable);
            await stop.ExecuteNonQueryAsync(ct);
            if (!capable) return;
        }
        if (agentClock is null) return;
        var sent = Iso8601.Truncate(agentClock.Value);
        if (await ResolveAsync(db, tx, agent, ct, checkingIn: true) is not { Blocker: null } target) return;
        await using var candidate = new NpgsqlCommand("""
            select log_key,coalesce(command,'read'),lease,event_ids,changed_at,generation,
                case when log_key='smb_client' then (to_jsonb(s)->>'smb_version')::integer end
            from public.sli_workstation_app_control604 s
            where agent_id=@id and binding_sha256=@binding
                and (@outlook or log_key<>'outlook_ntlm')
                and (@smb or log_key<>'smb_client')
                and (command is not null and changed_at>=statement_timestamp()-interval '15 minutes'
                    or subscribed and (received_at is null or received_at<=statement_timestamp()-interval '5 minutes'))
                and (offered is null or (offered->>'issued_at')::timestamptz<statement_timestamp()-interval '2 minutes')
            order by command is null, received_at nulls first, changed_at, log_key limit 1
            """, db, tx);
        candidate.Parameters.AddWithValue("id", target.Id);
        candidate.Parameters.AddWithValue("binding", target.Binding);
        candidate.Parameters.AddWithValue("outlook", outlookCapable);
        candidate.Parameters.AddWithValue("smb", smbCapable);
        var now = AgentControlJson.Now();
        var difference = sent - now;
        if (difference.Duration() > TimeSpan.FromSeconds(90)) return;
        JsonObject request;
        long generation;
        await using (var reader = await candidate.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct)) return;
            var log = WorkstationAppControl.Logs.Single(row => row.Key == reader.GetString(0));
            string command = reader.GetString(1);
            if (command is "read" or "enable" && !WorkstationAppControl.Allowed(target.Profile, log)) return;
            var ids = reader.GetFieldValue<int[]>(3);
            generation = reader.GetInt64(5);
            request = new JsonObject
            {
                ["agent_id"] = target.Id.ToString("D"), ["source_id"] = target.Source,
                ["revision"] = target.Revision, ["log"] = log.Key, ["command"] = command,
                ["lease"] = reader.IsDBNull(2) ? null : reader.GetGuid(2).ToString("D"),
                ["event_ids"] = new JsonArray(ids.Select(value => (JsonNode?)JsonValue.Create(value)).ToArray()),
                // Both bounds of the native query must use the workstation's clock.
                ["from_utc"] = Iso8601.Format(new DateTimeOffset(reader.GetDateTime(4)) + difference),
                ["issued_at"] = Iso8601.Format(now), ["client_at"] = Iso8601.Format(sent),
                ["challenge"] = Guid.NewGuid().ToString("D"),
            };
            if (log.Key == WorkstationSmbClient.Key)
                request["event_version"] = command is "read" or "enable" && !reader.IsDBNull(6) ? reader.GetInt32(6) : null;
        }
        await using var offer = new NpgsqlCommand("""
            update public.sli_workstation_app_control604 set offered=@request::jsonb
            where agent_id=@id and log_key=@log and generation=@generation and binding_sha256=@binding
            """, db, tx);
        offer.Parameters.AddWithValue("request", request.ToJsonString());
        offer.Parameters.AddWithValue("id", target.Id);
        offer.Parameters.AddWithValue("log", request["log"]!.ToString());
        offer.Parameters.AddWithValue("generation", generation);
        offer.Parameters.AddWithValue("binding", target.Binding);
        if (await offer.ExecuteNonQueryAsync(ct) == 1) response[WorkstationAppControl.Request] = request;
    }

    internal static async Task<JsonObject> ReceiveAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid id,
        JsonObject packet, ECDsa? key, IAgentControlAudit audit, CancellationToken ct)
    {
        var now = AgentControlJson.Now();
        if (key is null || !JsonRead.HasExactly(packet, WorkstationAppControl.Report, "signature")
            || packet[WorkstationAppControl.Report] is not JsonObject report || !JsonRead.HasExactly(report, "request", "observation")
            || report["request"] is not JsonObject request || report["observation"] is not JsonObject result
            || !JsonRead.TryString(packet["signature"], out var signature) || signature.Length > 128
            || !WorkstationAppControl.RequestShape(request, out var version)
            || !WorkstationAppControl.Uuid(request["agent_id"], out _) || !WorkstationAppControl.Uuid(request["source_id"], out _)
            || !WorkstationAppControl.Uuid(request["challenge"], out _)
            || request["lease"] is not null && !WorkstationAppControl.Uuid(request["lease"], out _)
            || !JsonRead.TryString(request["log"], out var name)
            || WorkstationAppControl.Logs.SingleOrDefault(row => row.Key == name) is not { } log
            || !JsonRead.TryString(request["command"], out var command) || command is not ("probe" or "read" or "enable" or "restore")
            || !Iso8601.TryParseUtc(request["issued_at"]?.ToString(), out var issued)
            || issued > now || now - issued > TimeSpan.FromMinutes(2)
            || !Iso8601.TryParseUtc(request["from_utc"]?.ToString(), out var start)
            || !Iso8601.TryParseUtc(result["observed_at"]?.ToString(), out var observed)
            // The report is bound to the exact mTLS identity request. Both clocks independently enforce the same TTL.
            || !Iso8601.TryParseUtc(request["client_at"]?.ToString(), out var sent)
            || (sent - issued).Duration() > TimeSpan.FromSeconds(90)
            || observed < sent || observed - sent > TimeSpan.FromMinutes(2)
            || !Iso8601.TryParseUtc(result["from_utc"]?.ToString(), out var from)
            || from != (start > observed.AddHours(-24) ? start : observed.AddHours(-24)) || from > observed
            || request["event_ids"] is not JsonArray ids || !WorkstationAppControl.ValidateIds(log, ids, out var selected)
            || log.Key == WorkstationOutlookNtlm.Key && selected.Length == 1
            || (command is "read" or "enable") != (selected.Length > 0))
            throw Invalid();
        try
        {
            if (!key.VerifyData(CanonicalJson.ToBytes(report), Convert.FromBase64String(signature), HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence)) throw Invalid();
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ProtocolException) { throw Invalid(); }
        ValidateObservation(log, command, selected, result, from, observed, version);
        var agent = await LoadAsync(db, tx, id, true, ct);
        if (await ResolveAsync(db, tx, agent, ct, log: name) is not { Blocker: null } target
            || request["agent_id"]?.ToString() != id.ToString("D") || request["source_id"]?.ToString() != target.Source
            || !JsonRead.TryInteger(request["revision"], out var revision) || revision != target.Revision
            || command is "read" or "enable" && !WorkstationAppControl.Allowed(target.Profile, log)) throw Conflict();
        string management = result["management"]!.ToString();
        if (management is "applied" or "restored" && request["lease"] is null) throw Invalid();
        bool release = (management == "restored" || management == "none"
            && (command == "enable" || result["enabled"]?.GetValue<bool>() == false))
            && result["status"]!.ToString() is not ("denied" or "unavailable");
        var stored = result.DeepClone().AsObject();
        stored["clock_difference_seconds"] = (int)Math.Round((sent - issued).TotalSeconds);
        await using var save = new NpgsqlCommand("""
            update public.sli_workstation_app_control604 set observation=@observation::jsonb, received_at=clock_timestamp(),
                lease=case when @release then null else lease end, command=null, offered=null
            where agent_id=@id and log_key=@log and binding_sha256=@binding and offered=@request::jsonb
                and (subscribed or command is not null) and (received_at is null or received_at<=@observed)
            """, db, tx);
        save.Parameters.AddWithValue("observation", stored.ToJsonString());
        save.Parameters.AddWithValue("release", release);
        save.Parameters.AddWithValue("id", id);
        save.Parameters.AddWithValue("log", name);
        save.Parameters.AddWithValue("binding", target.Binding);
        save.Parameters.AddWithValue("request", request.ToJsonString());
        save.Parameters.AddWithValue("observed", issued);
        if (await save.ExecuteNonQueryAsync(ct) != 1) throw Conflict();
        if (command != "read")
            await audit.AppendAsync(db, tx, "policy_ack", "agent:" + id.ToString("D"), id.ToString("D"),
                new { revision = target.Revision, kind = "workstation_app_control", log = name, command,
                    status = result["status"]!.ToString(), management }, ct);
        return new JsonObject { ["accepted"] = true };
    }

    internal static void ValidateObservation(WorkstationAppControl.Log log, string command, int[] selected,
        JsonObject result, DateTimeOffset from, DateTimeOffset observed, int? version = null)
    {
        bool ntlm = log.Key == WorkstationOutlookNtlm.Key;
        bool smb = log.Key == WorkstationSmbClient.Key;
        string[] fields = ["observed_at", "from_utc", "channel", "provider", "enabled", "owner",
            "management", "supported", "status", "events"];
        if (!JsonRead.HasExactly(result, ntlm ? [.. fields, "enhanced_logging"] : smb ? [.. fields, "event_version"] : fields)
            || !WorkstationSmbClient.Version(result["event_version"], out var observedVersion)
            || result["enhanced_logging"] is { } enhanced && (enhanced is not JsonValue value || !value.TryGetValue<bool>(out _))
            || result["observed_at"]?.ToString() != Iso8601.Format(observed) || result["from_utc"]?.ToString() != Iso8601.Format(from)
            || result["channel"]?.ToString() != log.Channel || result["provider"]?.ToString() != log.Provider
            || result["owner"]?.ToString() is not ("ok" or "managed_by_gpo" or "unknown" or "denied")
            || result["management"]?.ToString() is not ("unknown" or "none" or "applied" or "restored" or "conflict")
            || result["supported"] is not JsonArray allowed || !WorkstationAppControl.ValidateIds(log, allowed, out var supported)
            || smb && observedVersion.HasValue != (supported.Length == 1)
            || !JsonRead.TryString(result["status"], out var status)
            || status is not ("available" or "disabled" or "read" or "partial" or "denied" or "unavailable" or "unsupported"
                or "changed" or "policy_unknown" or "policy_disabled")
            || result["events"] is not JsonArray events || events.Count > WorkstationAppControl.Limit
            || status is not ("read" or "partial") && events.Count != 0
            || result["enabled"] is not null && (result["enabled"] is not JsonValue flag || !flag.TryGetValue<bool>(out _))) throw Invalid();
        bool? enabled = result["enabled"]?.GetValue<bool>();
        if (status is not ("unavailable" or "denied"))
        {
            string expected = WorkstationAppControl.Status(log, enabled == true, result["enhanced_logging"]?.GetValue<bool>(),
                supported, command, selected.SequenceEqual(supported) && (!smb || version == observedVersion));
            if (expected == "read" && status == "partial") expected = "partial";
            if (enabled is null || status != expected || result["management"]?.ToString() == "unknown"
                || result["management"]?.ToString() == "applied" && enabled != true
                || result["management"]?.ToString() == "restored" && enabled != false) throw Invalid();
        }
        var seen = new HashSet<long>();
        foreach (var node in events)
        {
            if (node is not JsonObject row || !(smb ? JsonRead.HasExactly(row, "id", "record", "at")
                : JsonRead.HasExactly(row, "id", "record", "at", ntlm ? "process_match" : "activity"))
                || ntlm && (!JsonRead.TryString(row["process_match"], out var match) || !WorkstationOutlookNtlm.IsMatch(match))
                || !JsonRead.TryInteger(row["id"], out var id) || !selected.Any(item => item == id)
                || !JsonRead.TryString(row["record"], out var record)
                || !long.TryParse(record, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                || number <= 0 || record != number.ToString(CultureInfo.InvariantCulture) || !seen.Add(number)
                || !JsonRead.TryString(row["at"], out var text) || !Iso8601.TryParseUtc(text, out var time)
                || text != Iso8601.Format(time) || time < from || time > observed
                || row["activity"] is not null && (log.Key != "integrity" || !WorkstationAppControl.Uuid(row["activity"], out _)))
                throw Invalid();
        }
    }
}
