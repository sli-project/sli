using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Agents.SnapshotPublication;
using Sli.Server.Problems;
using Sli.Server.Infrastructure;

namespace Sli.Server.Notifications;

internal static class NotificationAlert
{
    internal static async Task<ProblemAccess?> QueueAccessAsync(IPostgresConnectionFactory database, long userId, CancellationToken ct)
    {
        var principal = await new AccessReadService(database).FindUserAsync(userId, ct);
        if (principal is null) return null;
        var facts = await new AccessFactsRepository(database).LoadAsync(principal, ct);
        var reports = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        return NotificationAccess.Queue(reports) ? new(reports) : null;
    }

    internal static async Task<bool> SystemStatusAccessAsync(NotificationDatabase database, long userId, CancellationToken ct)
    {
        var principal = await new AccessReadService(database).FindUserAsync(userId, ct);
        if (principal is null) return false;
        var facts = await new AccessFactsRepository(database).LoadAsync(principal, ct);
        return new CapabilityComposer().Compose(facts).Decide("operations.view").Allowed;
    }

    internal static async Task<string> FormatAsync(NpgsqlConnection db, NpgsqlTransaction tx, NotificationJob job,
        string baseUrl, ProblemAccess? access, TelegramSettings? telegram, CancellationToken ct) =>
        (await RenderAsync(db, tx, job, baseUrl, access, telegram, ct)).Text;

    internal static async Task<(string Text, bool Custom, TelegramProblemActions? Actions)> RenderAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        NotificationJob job, string baseUrl, ProblemAccess? access, TelegramSettings? telegram, CancellationToken ct)
    {
        if (job.Digest.Length > 0)
        {
            var lines = new List<string>();
            bool custom = false;
            int budget = (NotificationTemplate.Limit - 2 * job.Digest.Length) / (job.Digest.Length + 1);
            foreach (var member in job.Digest.Prepend(job with { Digest = [] }))
            {
                var rendered = await RenderAsync(db, tx, member, baseUrl, access, telegram, ct);
                custom |= rendered.Custom;
                string[] parts = rendered.Text.Split('\n');
                lines.Add(rendered.Custom ? NotificationTemplate.Bound(rendered.Text, budget) :
                    NotificationMessage.Line(parts[0], 320) + "\n" + parts[^1]);
            }
            return (NotificationTemplate.Bound(string.Join("\n\n", lines)), custom, null);
        }
        if (job.Kind == "report_schedule") return (NotificationMessage.Format(job, baseUrl, null, null), false, null);

        string language = await NotificationLanguages.ReadAsync(db, tx, job.Recipient, telegram, ct);
        if (job.Kind == "test_problem") return (NotificationMessage.Format(job, baseUrl, null, null, language), false, null);
        var (finding, zone, resumed) = job.Kind == "system_status"
            ? await StatusAsync(db, tx, job, ct)
            : await LoadAsync(db, tx, job, access, ct);
        string? template = await NotificationTemplate.ReadAsync(db, tx, finding, language, ct);
        string text = NotificationMessage.Format(job with { Resumed = resumed }, baseUrl, finding, access, language, zone, template);
        var actions = telegram is not null && job.Kind == "semantic_finding" && job.Digest.Length == 0
            ? new TelegramProblemActions(ProblemJson.Long(finding["id"]), language) : null;
        return (NotificationTemplate.Bound(text), template is not null, actions);
    }

    internal static async Task<(JsonObject Finding, TimeZoneInfo? Zone, bool Resumed)> StatusAsync(NpgsqlConnection db, NpgsqlTransaction tx, NotificationJob job, CancellationToken ct)
    {
        await using var status = new NpgsqlCommand("""
            select system_status, public.notification_server_zone() from public.notification_outbox
            where id=@job and lease_token=@lease and object_kind='system_status'
            """, db, tx);
        status.Parameters.AddWithValue("job", job.Id);
        status.Parameters.AddWithValue("lease", job.Lease);
        await using var rows = await status.ExecuteReaderAsync(ct);
        if (!await rows.ReadAsync(ct) || rows.IsDBNull(0)) throw new FormatException();
        var zone = rows.IsDBNull(1) ? null : AdSnapshotSchedule.FindIanaZone(rows.GetString(1));
        return (JsonNode.Parse(rows.GetString(0))!.AsObject(), zone, false);
    }

    internal static async Task<(JsonObject Finding, TimeZoneInfo? Zone, bool Resumed)> LoadAsync(
        NpgsqlConnection db, NpgsqlTransaction tx, NotificationJob job, ProblemAccess? access, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            with alert as materialized (
                select public.notification_alert_finding(@job,@lease) as finding
            ), events as materialized (
                select * from public.notification_alert_events(@job,@lease)
            ), delivery as (
                select to_jsonb(j) as data from public.notification_outbox j where j.id=@job and j.lease_token=@lease
            )
            select finding, public.notification_password_facts395(@job,@lease) as password_facts,
                case when f.rule_code not in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
                    then (select min(hostname) from events where hostname not in ('','-') having count(distinct hostname)=1) end as computer,
                (select min(ip_address) from events where ip_address not in ('','-','::','0.0.0.0')
                    having count(distinct ip_address)=1) as source_address,
                public.notification_server_zone(),
                delivery.data->>'evidence_at',coalesce((delivery.data->>'resumed')::boolean,false),
                kerberos.facts,coalesce((delivery.data->>'severity_raised')::boolean,false),
                (select min(hostname) from events where hostname not in ('','-') having count(distinct hostname)=1)
            from alert cross join lateral jsonb_to_record(finding) as f(id bigint,rule_code text)
            cross join delivery
            left join lateral (
                select jsonb_build_object(
                    'account',left(min(concat_ws('\',nullif(target_domain_name,'-'),nullif(target_user_name,'-'))),256),
                    'source',case when count(distinct ip_address)=1 then min(nullif(ip_address,'-')) end,
                    'count',count(distinct lower(btrim(service_name))) filter(where event_id=4769),
                    'minutes',greatest(1,ceil(extract(epoch from (max(time_created_utc)-min(time_created_utc)))/60)),
                    'time',to_char(max(time_created_utc) at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')) as facts
                from events
                where (f.rule_code='semantic.qw.kerberoasting' and event_id=4769
                       and time_created_utc >= (delivery.data->>'evidence_at')::timestamptz - (@kerberos_window * interval '1 second')
                       and time_created_utc <= (delivery.data->>'evidence_at')::timestamptz)
                   or (f.rule_code='semantic.qw.asrep-roasting' and event_id=4768
                       and time_created_utc = (delivery.data->>'evidence_at')::timestamptz)
                having count(*) > 0
            ) kerberos on true
            where finding is not null
            """, db, tx);
        command.Parameters.AddWithValue("job", job.Id);
        command.Parameters.AddWithValue("lease", job.Lease);
        command.Parameters.AddWithValue("kerberos_window", new Semantic.Detections.IdentityAttackPolicy().KerberoastSeconds);
        await using var rows = await command.ExecuteReaderAsync(ct);
        if (!await rows.ReadAsync(ct)) throw new FormatException();
        var finding = JsonNode.Parse(rows.GetString(0))!.AsObject();
        if (!rows.IsDBNull(1)) finding["presentation_facts"] = JsonNode.Parse(rows.GetString(1));
        if (!rows.IsDBNull(2)) finding["computer"] = rows.GetString(2);
        if (!rows.IsDBNull(3)) finding["source"] = rows.GetString(3);
        else if (!System.Net.IPAddress.TryParse(ProblemJson.Text(finding["source"]), out _)) finding.Remove("source");
        var zone = rows.IsDBNull(4) ? null : AdSnapshotSchedule.FindIanaZone(rows.GetString(4));
        if (!rows.IsDBNull(5)) finding["notification_evidence_at"] = rows.GetString(5);
        job = job with { Resumed = rows.GetBoolean(6) };
        if (!rows.IsDBNull(7)) finding["presentation_facts"] = JsonNode.Parse(rows.GetString(7));
        finding["severity_raised"] = rows.GetBoolean(8);
        if (!rows.IsDBNull(9)) finding["controller"] = rows.GetString(9);
        await rows.DisposeAsync();
        string rule = ProblemJson.Text(finding["rule_code"]);
        await using var available = new NpgsqlCommand(
            "select to_regprocedure('public.notification_audit723(uuid,uuid)') is not null", db, tx);
        if (rule == "semantic.qw.audit-disabled" && await available.ExecuteScalarAsync(ct) is true)
        {
            await using var audit = new NpgsqlCommand("select public.notification_audit723(@job,@lease)", db, tx);
            audit.Parameters.AddWithValue("job", job.Id);
            audit.Parameters.AddWithValue("lease", job.Lease);
            if (await audit.ExecuteScalarAsync(ct) is string factsJson)
                finding["presentation_facts"] = JsonNode.Parse(factsJson);
        }
        if (rule == "semantic.qw.dc-sacl-changed")
        {
            await using var present = new NpgsqlCommand(
                "select to_regprocedure('public.notification_sacl752(uuid,uuid)') is not null", db, tx);
            if (await present.ExecuteScalarAsync(ct) is true)
            {
                await using var objects = new NpgsqlCommand("select public.notification_sacl752(@job,@lease)", db, tx);
                objects.Parameters.AddWithValue("job", job.Id);
                objects.Parameters.AddWithValue("lease", job.Lease);
                if (await objects.ExecuteScalarAsync(ct) is string counted)
                    finding["presentation_facts"] = JsonNode.Parse(counted);
            }
        }
        if (ProblemPresentation.IsSigmaProcessFinding(rule))
        {
            if (access is null) throw new UnauthorizedAccessException();
            long[]? domains;
            try { domains = access.Scope("security.queue").Domains(); }
            catch (ProblemException error) { throw new UnauthorizedAccessException("notification_domain_denied", error); }
            await using var evidence = new NpgsqlCommand(
                "select public.notification_sigma_process_facts544(@job,@lease,@domains,@include_command)", db, tx);
            evidence.Parameters.AddWithValue("job", job.Id);
            evidence.Parameters.AddWithValue("lease", job.Lease);
            evidence.Parameters.AddWithValue("domains", NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Bigint, (object?)domains ?? DBNull.Value);
            evidence.Parameters.AddWithValue("include_command", access.Fields("technical", "raw_evidence"));
            if (await evidence.ExecuteScalarAsync(ct) is not string payload) throw new UnauthorizedAccessException();
            var facts = JsonNode.Parse(payload);
            finding["computer"] = facts?["computer"]?.DeepClone();
            finding["sigma_process_command"] = facts?["command"]?.DeepClone();
        }
        if (ProblemPresentation.IsDcCatalogFinding(rule))
        {
            if (access is null) throw new UnauthorizedAccessException();
            long[]? domains;
            try { domains = access.Scope("security.queue").Domains(); }
            catch (ProblemException error) { throw new UnauthorizedAccessException("notification_domain_denied", error); }
            await using var domain = new NpgsqlCommand("select public.dc_catalog_notification_domain401(@job,@lease,@domains)", db, tx);
            domain.Parameters.AddWithValue("job", job.Id);
            domain.Parameters.AddWithValue("lease", job.Lease);
            domain.Parameters.AddWithValue("domains", NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Bigint, (object?)domains ?? DBNull.Value);
            if (await domain.ExecuteScalarAsync(ct) is not true) throw new UnauthorizedAccessException();
        }
        if (ProblemPresentation.IsCanonicalActionFinding(rule))
        {
            await using var installed = new NpgsqlCommand(
                "select to_regprocedure('public.notification_canonical_domain758(uuid,uuid,bigint[])') is not null", db, tx);
            // Without the 758 check the domain of these problems cannot be verified.
            if (await installed.ExecuteScalarAsync(ct) is not true || access is null) throw new UnauthorizedAccessException();
            long[]? domains;
            try { domains = access.Scope("security.queue").Domains(); }
            catch (ProblemException error) { throw new UnauthorizedAccessException("notification_domain_denied", error); }
            await using var domain = new NpgsqlCommand("select public.notification_canonical_domain758(@job,@lease,@domains)", db, tx);
            domain.Parameters.AddWithValue("job", job.Id);
            domain.Parameters.AddWithValue("lease", job.Lease);
            domain.Parameters.AddWithValue("domains", NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Bigint, (object?)domains ?? DBNull.Value);
            if (await domain.ExecuteScalarAsync(ct) is not true) throw new UnauthorizedAccessException();
        }
        // Only names are added here: a problem without them goes with the general text, never blocked.
        if (rule == "semantic.qw.file-ransom" && access is not null)
        {
            long[]? domains = null;
            bool allowed = true;
            try { domains = access.Scope("security.queue").Domains(); }
            catch (ProblemException) { allowed = false; }
            if (allowed)
            {
                await using var names = new NpgsqlCommand(
                    "select public.notification_file_ransom_facts_714(@job,@lease,@domains,@identity,@technical)", db, tx);
                names.Parameters.AddWithValue("job", job.Id);
                names.Parameters.AddWithValue("lease", job.Lease);
                names.Parameters.AddWithValue("domains", NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Bigint, (object?)domains ?? DBNull.Value);
                names.Parameters.AddWithValue("identity", access.Fields("identity_basic"));
                names.Parameters.AddWithValue("technical", access.Fields("technical"));
                if (await names.ExecuteScalarAsync(ct) is string payload)
                {
                    var facts = JsonNode.Parse(payload)!.AsObject();
                    finding["computer"] = facts["computer"]?.DeepClone();
                    facts.Remove("computer");
                    if (ProblemJson.Text(finding["actor"]).Length == 0) finding["actor"] = facts["actor"]?.DeepClone();
                    finding["file_ransom_facts"] = facts;
                }
            }
        }
        return (finding, zone, job.Resumed);
    }
}
