using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Ad;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Diagnostics;
using Sli.Server.Agents.Ingress;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;

namespace Sli.Server.Workstations;

// AD supplies the fleet. Current bindings and the canonical journal enrich it.
public sealed class WorkstationWorkspaceReader(IPostgresConnectionFactory connections,
    IAccessFactsRepository facts, EventsJournalReader journal, IReportDefinitionRegistry definitions) : IReportV2Reader
{
    internal const string Key = "workstations.overview";
    public string OwnerId => "sli.workstations";
    public bool Handles(string reportKey) => reportKey == Key;

    internal const string Population = AdAgentRegistrySql.Bindings + $$"""
        , registered as materialized (
            select coalesce(a.source_agent_id,a.id)::text as agent_key,a.id::text as transport_agent_id,
                   coalesce(a.source_host_id,a.host_id)::text as source_instance_id,
                   a.status as agent_status,a.last_seen,a.policy_revision,a.applied_policy_revision,
                   a.registration_host_name,assignment.module,b.entity_id,entity.domain_id as directory_domain_id,
                   a.rights_probe->'windows_product' as windows_product,
                   (a.rights_probe->>'windows_product_type'='WinNT') is true as reported_workstation,
                   coalesce(nullif(a.rights_probe->>'agent_version',''),version.version,
                            (select v.details->>'agent_version' from sli_agent_audit v
                             where v.target=a.id::text and v.action='issue' order by v.id desc limit 1)) as agent_version
            from sli_agents a
            left join unique_bindings b on b.agent_id=a.id
            left join lateral (
                select min(m::text)::jsonb as module
                from jsonb_array_elements(a.assigned_modules) m where m->>'module_id'='sli.workstations'
                having count(*)=1
            ) assignment on true
            left join lateral (
                select v.version from sli_agent_update_results v where v.agent_id=a.id and v.status='updated'
                order by v.observed_at desc,v.package_sha256 limit 1
            ) version on true
            left join entities_v2 entity on entity.id=b.entity_id
            where a.status<>'replaced' and coalesce(a.rights_probe->>'windows_product_type','WinNT')='WinNT'
                and not exists(
                select 1 from sli_agents other where other.status<>'replaced' and other.id<>a.id
                    and coalesce(other.source_agent_id,other.id)=coalesce(a.source_agent_id,a.id))
                and not exists(select 1 from sli_agent_removals r where r.agent_id=a.id and r.state='state_cleaned')
        ), agents as materialized (
            select a.*,binding.server_id,binding.domain_id,binding.computer,
                   server.hostname as host_name,server.updated_at as metadata_observed_at,
                   (nullif(domain.fqdn,'{{WorkstationJournalAdmission.InstallerDomain}}') is null
                     and a.directory_domain_id is null) as outside_ad,
                   coalesce(case when domain.fqdn<>'{{WorkstationJournalAdmission.InstallerDomain}}' then domain.id end,directory_domain.id) as ad_domain_id,
                   coalesce(nullif(domain.fqdn,'{{WorkstationJournalAdmission.InstallerDomain}}'),directory_domain.fqdn) as domain_name,
                   coalesce(binding.computer,a.registration_host_name) as display_name,
                   case when a.module is null then 'unbound'
                        when a.module->'enabled' is distinct from 'true'::jsonb then 'disabled'
                        when binding.server_id is null then 'unbound' else 'enabled' end as collection_state
            from registered a
            left join lateral public.workstation_journal_scope412(a.transport_agent_id::uuid,null,null) binding on true
            left join servers server on server.id=binding.server_id and server.domain_id=binding.domain_id
            left join domains domain on domain.id=binding.domain_id
            left join domains directory_domain on directory_domain.id=a.directory_domain_id
        ), directory as materialized (
            select 'ws:ad:'||i.ad_computer_id as station_id,i.ad_computer_id as entity_id,i.domain_id,i.ad_snapshot_metadata as metadata
            from sli_plugin_workstations.station_inventory i where i.ad_snapshot_metadata is not null
        ), matched as (
            select i.station_id,min(a.agent_key) as agent_key
            from directory i join agents a on a.entity_id=i.entity_id
            where a.domain_id is null or a.domain_id=i.domain_id
            group by i.station_id having count(*)=1
        ), bound as materialized (
            select i.station_id,i.entity_id,i.domain_id,d.fqdn as domain_name,i.domain_id as ad_domain_id,false as outside_ad,
                   a.agent_key,a.transport_agent_id,a.source_instance_id,
                   case when lower(a.computer)=lower(i.metadata->>'dns_host_name') then a.server_id end as server_id,
                   a.module,a.agent_version,
                   a.agent_status,a.last_seen,a.policy_revision,a.applied_policy_revision,
                   case when a.collection_state='disabled' then 'disabled'
                        when lower(a.computer)=lower(i.metadata->>'dns_host_name') then 'enabled'
                        else 'unbound' end as collection_state,
                   i.metadata->>'display_name' as display_name,
                   case when lower(a.computer)=lower(i.metadata->>'dns_host_name') then a.host_name
                        else i.metadata->>'dns_host_name' end as host_name,
                   coalesce(a.windows_product->>'name',i.metadata->>'operating_system') as operating_system,
                   case when a.windows_product is not null then a.windows_product->>'version'
                        else i.metadata->>'operating_system_version' end as operating_system_version,
                   (i.metadata->>'observed_at')::timestamptz as metadata_observed_at,
                   i.metadata->>'ou_path' as ou_path
            from directory i join domains d on d.id=i.domain_id
            left join matched m using(station_id) left join agents a using(agent_key)
            union all
            select a.agent_key,null,a.domain_id,a.domain_name,a.ad_domain_id,a.outside_ad,
                   a.agent_key,a.transport_agent_id,a.source_instance_id,a.server_id,a.module,a.agent_version,
                   a.agent_status,a.last_seen,a.policy_revision,a.applied_policy_revision,a.collection_state,
                   a.display_name,a.host_name,a.windows_product->>'name',a.windows_product->>'version',a.metadata_observed_at,null
            from agents a
            where not exists(select 1 from matched m where m.agent_key=a.agent_key)
                and (a.reported_workstation or a.module is not null and not exists(
                    select 1 from sli_plugin_workstations.ad_inventory_checkpoints436 c
                    where a.domain_id is null or c.domain_id=a.domain_id))
        ), resources as (
            select a.station_id,a.agent_key,'sli.workstations'::text as plugin_id,a.source_instance_id,a.entity_id,
                   case when a.server_id is not null then 'server:'||a.server_id::text end as device_id,
                   case when a.domain_id is not null then 'ad-domain:'||a.domain_id::text end as collection_scope_id,
                   a.ou_path
            from bound a
        )
        """;

    private const string StationLogons = """
        , logons as (
            select p.station_id,h.time_created_utc as logon_at
            from event_hot h join page p on h.domain_id=p.domain_id and h.method->>'$server_id'=p.server_id::text
                and h.method#>>'{$origin,source_instance_id}'=p.source_instance_id
            where h.event_kind=4624 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
                and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                and coalesce(h.outcome->>'LogonType',h.method->>'LogonType',h.fields->>'LogonType') in ('2','10','11')
            union all
            select p.station_id,d.last_seen_utc
            from event_cold_daily d join page p on d.domain_id=p.domain_id and d.method->>'$server_id'=p.server_id::text
                and d.method#>>'{$origin,source_instance_id}'=p.source_instance_id
            where d.event_kind=4624 and d.method#>>'{$origin,plugin_id}'='sli.workstations'
                and d.method->>'$channel'='Security' and d.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                and coalesce(d.outcome->>'LogonType',d.method->>'LogonType') in ('2','10','11')
        ), latest_logons as (select station_id,max(logon_at) as last_logon_utc from logons group by station_id)
        """;

    private static string StationProjection(bool hardware) => $$"""
        select p.*,{{(hardware ? WorkstationHardwareInventory.ModelSql : "null")}} as model,l.last_logon_utc
        from page p left join latest_logons l on l.station_id=p.station_id order by p.station_id
        """;

    private static string FleetProjection(bool hardware) => $$"""
        select p.*,{{(hardware ? WorkstationHardwareInventory.ModelSql : "null")}} as model,greatest(
            (select h.time_created_utc from event_hot h
             where h.domain_id=p.domain_id and h.event_kind=4624 and h.method->>'$server_id'=p.server_id::text
               and h.method#>>'{$origin,source_instance_id}'=p.source_instance_id and h.method#>>'{$origin,plugin_id}'='sli.workstations'
               and h.method->>'$channel'='Security' and h.method->>'$provider'='Microsoft-Windows-Security-Auditing'
               and coalesce(h.outcome->>'LogonType',h.method->>'LogonType',h.fields->>'LogonType') in ('2','10','11')
             order by h.time_created_utc desc limit 1),
            (select d.last_seen_utc from event_cold_daily d
             where d.domain_id=p.domain_id and d.event_kind=4624 and d.method->>'$server_id'=p.server_id::text
               and d.method#>>'{$origin,source_instance_id}'=p.source_instance_id and d.method#>>'{$origin,plugin_id}'='sli.workstations'
               and d.method->>'$channel'='Security' and d.method->>'$provider'='Microsoft-Windows-Security-Auditing'
               and coalesce(d.outcome->>'LogonType',d.method->>'LogonType') in ('2','10','11')
             order by d.last_seen_utc desc limit 1)) as last_logon_utc
        from page p order by p.station_id
        """;

    public Task<JsonObject> QueryAsync(ReportQueryContext context, CancellationToken ct) => ReadAsync(context, null, ct);
    public Task<JsonObject> DetailAsync(ReportQueryContext context, string rowId, CancellationToken ct) => ReadAsync(context, rowId, ct);

    private async Task<JsonObject> ReadAsync(ReportQueryContext original, string? rowId, CancellationToken ct)
    {
        var subject = await facts.LoadAsync(original.Principal, ct);
        var access = new ReportEligibility().Compose(subject, new CapabilityComposer().Compose(subject));
        WorkstationPredicate scope;
        try
        {
            WorkstationReportContract.Admit(access, Key);
            scope = WorkstationAgentScope.Build(subject, access, reportKey: Key, workspace: true);
        }
        catch (WorkstationException error) { throw new ReportRequestException(error.Message, error.Status); }
        catch (AgentControlException error) { throw new ReportRequestException(error.Message, error.Status); }
        var c = original with { Access = access };
        Validate(c, rowId);
        if (Id(rowId)) rowId = Guid.Parse(rowId!).ToString("D");
        string? cursor = rowId is null && !string.IsNullOrEmpty(c.Paging.Cursor)
            ? ReportCursor.Decode(c.Paging.Cursor, Binding(c, "stations")) : null;
        if (cursor is not null && !StationId(cursor)) throw new ReportRequestException("invalid_cursor");
        var selected = Selection(c, scope, rowId);
        string? part = Ws.Text(c.Params, "detail_part");
        JsonObject result;
        JsonObject? station = null;
        JsonObject? hardware = null;
        WorkstationActivity? activity = null;
        var failedParts = new List<string>();
        string? eventCursor = null;
        try
        {
            await using var db = await connections.OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead, ct);
            const string setup = "set transaction read only; set local statement_timeout='5000ms'; set local jit=off";
            // The activity queries prune declarative partitions by time. Avoid
            // checking the storage constraints again on each retained partition.
            await Ws.Exec(db, part == "activity" ? setup + "; set local constraint_exclusion=off" : setup, ct);
            bool hardwareAvailable = part is null && await WorkstationHardwareInventory.AvailableAsync(db, tx, ct);
            string basis = Population + ", selected as materialized (select a.* from bound a where " + selected.Sql + ") ";
            string pageSql = basis + ", page as materialized (select * from selected where @p0::text is null or station_id>@p0 order by station_id limit @p1) ";
            List<JsonObject> rows;
            JsonObject total;
            JsonArray domains = [];
            string? previous = null;
            if (rowId is null)
            {
                var candidates = await Query(db, basis + """
                    select station_id,host_name,display_name,domain_id,server_id,source_instance_id from selected
                    where server_id is not null and source_instance_id is not null
                    """, selected, ct);
                var counts = new JsonObject();
                var reporting = candidates.Where(candidate => CanReadEvents(access, candidate)).ToList();
                if (reporting.Count > 0)
                {
                    foreach (var (id, count) in await HighCountsAsync(db, c, reporting, ct))
                        counts[id] = count;
                }

                const string rankedPage = """
                    , ranked as materialized (
                        select selected.*,(@p2::jsonb->>station_id)::int as high_count,
                            row_number() over (order by (@p2::jsonb->>station_id)::int desc nulls last,station_id) as position
                        from selected
                    ), anchor as (select coalesce((select position from ranked where station_id=@p0::text),0) as position),
                    page as materialized (
                        select r.* from ranked r cross join anchor
                        where r.position>anchor.position order by r.position limit @p1
                    )
                    """;
                var page = (await Query(db, basis + rankedPage + ", station_rows as (" + FleetProjection(hardwareAvailable) + ") " + $$"""
                    select (select count(*) from selected) as total,
                           anchor.position as preceding,
                           (select station_id from ranked where position=anchor.position-(@p1-1)) as previous,
                           coalesce((select jsonb_agg(r order by r.position) from station_rows r),'[]') as rows,
                           coalesce((select jsonb_agg(d order by d.label,d.value) from (
                               select distinct a.ad_domain_id as value,a.domain_name as label from bound a
                               where {{scope.Sql}} and a.ad_domain_id is not null and not a.outside_ad order by label,value limit 100
                           ) d),'[]') as domains
                    from anchor
                    """, selected, ct, cursor, c.Paging.Limit + 1, counts)).Single();
                total = page;
                rows = page["rows"]!.AsArray().OfType<JsonObject>().ToList();
                domains = page["domains"]!.AsArray();
                if (page.Text("previous") is { } previousId) previous = ReportCursor.Encode(Binding(c, "stations"), previousId);
            }
            else
            {
                rows = await Query(db, pageSql + (part is null ? StationLogons + StationProjection(hardwareAvailable) : "select * from page"),
                    selected, ct, null, 2);
                if (rows.Count != 1) throw new ReportRequestException("workstation_not_found", 404);
                total = new() { ["total"] = 1, ["preceding"] = 0 };
            }
            bool more = rowId is null && rows.Count > c.Paging.Limit;
            rows = rows.Take(c.Paging.Limit).Select(row => Present(row, access)).ToList();
            if (rowId is null && hardwareAvailable)
                await WorkstationHardwareInventory.AddChangeFlagsAsync(db, tx, c, rows, ct);
            result = ReportResult.Create(Key, rows.Count > 0 ? "ok" : "empty", Ws.Array(rows),
                coverage: new() { ["source"] = "ad_workstation_inventory", ["scope_unresolved"] = scope.UnresolvedScope },
                collections: new() { ["paging"] = new JsonArray(new JsonObject
                {
                    ["start"] = Ws.Number(total, "preceding") + 1,
                    ["has_previous"] = Ws.Number(total, "preceding") > 0, ["previous_cursor"] = previous
                }) });
            result["filtered_count"] = total["total"]!.DeepClone();
            result["has_more"] = more;
            result["next_cursor"] = more ? ReportCursor.Encode(Binding(c, "stations"), Ws.Text(rows[^1], "station_id")!) : null;
            result["window"] = c.Params["period"]!.DeepClone();
            result["window"]!["timezone"] = c.Paging.Timezone;
            result["window"]!["generated_at_utc"] = c.RequestTime.ToString("O", CultureInfo.InvariantCulture);
            if (rowId is null) result["filter_options"]!["domain"] = domains.DeepClone();
            else
            {
                station = rows.Single();
                if (part != "activity" && station["journal_available"]!.GetValue<bool>()
                    && Ws.Text(c.Params, "event_cursor") is { Length: > 0 } token)
                    eventCursor = ReportCursor.Decode(token, Binding(c, "events", station));
                if (part == "activity")
                {
                    // Keep one read-only snapshot. A PostgreSQL statement error aborts
                    // only its savepoint, leaving the other card parts readable.
                    async Task ReadPart(string key, Func<Task> read)
                    {
                        const string savepoint = "workstation_card_part";
                        await tx.SaveAsync(savepoint, ct);
                        try { await read(); }
                        catch (PostgresException) when (!ct.IsCancellationRequested)
                        {
                            await tx.RollbackAsync(savepoint, ct);
                            failedParts.Add(key);
                        }
                        // The next savepoint shadows this one. Commit releases them
                        // together without a separate round trip for each read.
                    }
                    await ReadPart("hardware", async () =>
                    {
                        if (await WorkstationHardwareInventory.AvailableAsync(db, tx, ct))
                            hardware = await WorkstationHardwareInventory.ReadAsync(db, tx, c, station, ct);
                    });
                    if (station["journal_available"]!.GetValue<bool>())
                        activity = await WorkstationActivityReader.ReadDetailAsync(db, c, station, journal.ShortRetentionBoundary, ReadPart, ct);
                }
                else
                {
                    if (hardwareAvailable) hardware = await WorkstationHardwareInventory.ReadAsync(db, tx, c, station, ct);
                    if (station["journal_available"]!.GetValue<bool>() && (part != "events" || c.Params["failed_logons"] is not null))
                        activity = await WorkstationActivityReader.ReadAsync(db, c, station, journal.ShortRetentionBoundary, ct,
                            logonsOnly: part == "events");
                }
                if (part == "activity" && activity is { HasObservations: true }
                    && failedParts.All(key => key == "hardware"))
                {
                    int highCount = activity.Notable.Count(fact => fact.Severity == "high");
                    station["high_count"] = highCount;
                    result["items"]![0]!["high_count"] = highCount;
                }
            }
            await tx.CommitAsync(ct);
        }
        catch (PostgresException error) when (error.SqlState == "57014")
        { return ReportResult.Create(Key, "error", coverage: new() { ["reason"] = "source_timeout", ["source"] = "ad_workstation_inventory" }); }
        catch (PostgresException error) when (error.SqlState is "42883" or "42P01" or "42501")
        { return ReportResult.Create(Key, "error", coverage: new() { ["reason"] = "source_unavailable", ["source"] = "ad_workstation_inventory" }); }
        catch (NpgsqlException)
        { return ReportResult.Create(Key, "error", coverage: new() { ["reason"] = "source_unavailable", ["source"] = "ad_workstation_inventory" }); }
        if (station is null) return result;
        var events = part == "activity" && station["journal_available"]!.GetValue<bool>()
            ? ReportResult.Create("events.journal", activity is null ? "not_collected" : "empty")
            : await EventsAsync(c, station, activity, eventCursor, ct);
        var detail = new JsonObject
        {
            ["station"] = station.DeepClone(), ["events"] = events, ["hardware"] = hardware,
            ["activity"] = part != "events" && Ws.Text(events, "state") is "ok" or "empty"
                ? activity?.ToJson(DomainHttp.SelectEnglish(c.Language)) : null,
            ["related"] = new JsonObject
            {
                ["journal"] = new JsonObject
                {
                    ["allowed"] = station["journal_available"]!.DeepClone(),
                    ["params"] = station["journal_available"]!.GetValue<bool>() ? JournalParameters(c, station, url: true) : null
                },
                // Finding links are emitted only per admitted journal row.
                ["problems"] = new JsonObject { ["allowed"] = CanReadProblems(access, station) }
            }
        };
        if (failedParts.Count > 0) detail["failed_parts"] = JsonSerializer.SerializeToNode(failedParts);
        if (Ws.Text(c.Params, "activity_page") is { } activityPage)
            PageActivity(detail, activityPage, c.Params["activity_limit"] is null ? c.Paging.Limit : (int)Ws.Number(c.Params, "activity_limit"));
        result["detail"] = detail;
        return result;
    }

    private static void PageActivity(JsonObject detail, string page, int limit)
    {
        var parts = page.Split(':');
        int Offset(string tab) => parts.Length == 2 && parts[0] == tab
            ? int.Parse(parts[1], CultureInfo.InvariantCulture) : 0;

        var totals = new JsonObject();
        detail["activity_totals"] = totals;
        var activity = detail["activity"] as JsonObject;
        foreach (string tab in new[] { "programs", "logons", "devices" })
        {
            if (activity?[tab] is not JsonArray rows) continue;
            totals[tab] = rows.Count;
            activity[tab] = Ws.Array(rows.OfType<JsonObject>().Skip(Offset(tab)).Take(limit));
        }

        var hardware = detail["hardware"] as JsonObject;
        var changes = hardware?["changes"] as JsonArray ?? [];
        if (hardware is not null)
        {
            totals["hardware"] = changes.Count;
            hardware["changes"] = Ws.Array(changes.OfType<JsonObject>().Skip(Offset("hardware")).Take(limit));
        }

        // Important is ordered across event facts and groups of matching hardware changes.
        // Page the merged order before sending each group's evidence to the drawer.
        var notable = activity?["notable"] as JsonArray ?? [];
        var hardwareGroups = changes.OfType<JsonObject>().Where(row => row.Text("severity") is "medium" or "low")
            .GroupBy(row => (Section: row.Text("section"), Component: row.Text("component_id"), Field: row.Text("field"),
                Kind: row.Text("kind"), Severity: row.Text("severity")))
            .Select(group => (Fact: (JsonObject?)null, Changes: (IEnumerable<JsonObject>)group, group.Key.Severity,
                Last: group.Max(row => Ws.Time(row.Text("time")).ToUnixTimeMilliseconds())));
        var important = notable.OfType<JsonObject>().Select(row => (Fact: (JsonObject?)row, Changes: Enumerable.Empty<JsonObject>(),
                Severity: row.Text("severity"), Last: Ws.Time(row.Text("last")).ToUnixTimeMilliseconds()))
            .Concat(hardwareGroups).ToArray();
        totals["important"] = important.Length;
        var visible = important.OrderBy(row => row.Severity switch { "high" => 0, "medium" => 1, _ => 2 })
            .ThenByDescending(row => row.Last).Skip(Offset("important")).Take(limit).ToArray();
        if (activity is not null) activity["notable"] = Ws.Array(visible.Select(row => row.Fact).OfType<JsonObject>());
        detail["important_hardware_changes"] = Ws.Array(visible.SelectMany(row => row.Changes));
    }

    private async Task<Dictionary<string, int>> HighCountsAsync(NpgsqlConnection db, ReportQueryContext context,
        List<JsonObject> stations, CancellationToken ct)
    {
        var ranked = await WorkstationActivityReader.ReadPageAsync(db, context, stations, journal.ShortRetentionBoundary, ct, highOnly: true);
        return ranked.ToDictionary(pair => pair.Key, pair => pair.Value.Notable.Count(fact => fact.Severity == "high"));
    }

    private static bool Id(string? value) => Guid.TryParseExact(value, "D", out var id) && id != Guid.Empty;
    private static bool StationId(string value) => Id(value) || value.StartsWith("ws:ad:", StringComparison.Ordinal)
        && long.TryParse(value.AsSpan(6), NumberStyles.None, CultureInfo.InvariantCulture, out long id) && id > 0;

    internal static async Task<JsonObject> ResolveStationAsync(NpgsqlConnection db, NpgsqlTransaction tx, AccessFacts subject,
        string rowId, CancellationToken ct)
    {
        if (!StationId(rowId)) throw new ReportRequestException("workstation_not_found", 404);
        if (Id(rowId)) rowId = Guid.Parse(rowId).ToString("D");
        var access = new ReportEligibility().Compose(subject, new CapabilityComposer().Compose(subject));
        WorkstationReportContract.Admit(access, Key);
        var scope = WorkstationAgentScope.Build(subject, access, reportKey: Key, workspace: true);
        await using var command = new NpgsqlCommand(Population + $$"""

            select jsonb_build_object('station_id',a.station_id,'server_id',a.server_id,'domain_id',a.domain_id,
                'ad_domain_id',a.ad_domain_id,'source_instance_id',a.source_instance_id,'last_seen',a.last_seen)::text
            from bound a where {{scope.Sql}} and (a.station_id=@station or a.agent_key=@station)
            limit 2
            """, db, tx);
        command.Parameters.AddWithValue("station", rowId);
        foreach (var parameter in scope.Parameters) command.Parameters.Add(parameter);
        var rows = await Ws.Rows(command, ct);
        return rows.Count == 1 ? rows[0] : throw new ReportRequestException("workstation_not_found", 404);
    }

    internal static void Validate(ReportQueryContext c, string? rowId)
    {
        if (rowId is not null && !StationId(rowId)) throw new ReportRequestException("workstation_not_found", 404);
        if (c.Params["source_instance_id"] is { } source && !Id(source.ToString()))
            throw new ReportRequestException("report_parameter_invalid:source_instance_id");
        foreach (string key in new[] { "domain", "domain_id" })
            if (c.Params[key] is { } selected && (!long.TryParse(selected.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out long value) || value <= 0))
                throw new ReportRequestException("report_parameter_invalid:" + key);
        if (c.Params["domain"] is { } domain && c.Params["domain_id"] is { } alias && !JsonNode.DeepEquals(domain, alias))
            throw new ReportRequestException("domain_scope_invalid");
        if (c.Params["failed_logons"] is { } filter && (rowId is null || !Ws.IsHash(filter.ToString())))
            throw new ReportRequestException("report_parameter_invalid:failed_logons");
        if (c.Params["detail_part"] is not null && rowId is null)
            throw new ReportRequestException("report_parameter_invalid:detail_part");
        if (Ws.Text(c.Params, "activity_page") is { } page)
        {
            var parts = page.Split(':');
            if (rowId is null || Ws.Text(c.Params, "detail_part") != "activity" || (page != "0"
                && (parts.Length != 2 || parts[0] is not ("important" or "programs" or "logons" or "devices" or "hardware")
                    || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out _))))
                throw new ReportRequestException("report_parameter_invalid:activity_page");
        }
        if (c.Params["activity_limit"] is not null && (c.Params["activity_page"] is null
            || Ws.Number(c.Params, "activity_limit") is < 1 or > 200))
            throw new ReportRequestException("report_parameter_invalid:activity_limit");
        if (c.Params["event_limit"] is { } limit && (!int.TryParse(limit.ToString(), out int size) || size is < 1 or > 200))
            throw new ReportRequestException("report_limit_invalid");
        if (c.Paging.Limit is < 1 or > 200) throw new ReportRequestException("report_limit_invalid");
    }

    private static WorkstationPredicate Selection(ReportQueryContext c, WorkstationPredicate scope, string? rowId)
    {
        string predicate = scope.Sql;
        var parameters = scope.Parameters.ToList();
        string Add(object value) { string name = "selection" + parameters.Count; parameters.Add(new(name, value)); return "@" + name; }
        if ((c.Params["domain"] ?? c.Params["domain_id"]) is { } selectedDomain)
            predicate += " and (a.ad_domain_id=" + Add(long.Parse(selectedDomain.ToString(), CultureInfo.InvariantCulture)) + " or a.outside_ad)";
        if (Ws.Text(c.Params, "search") is { Length: > 0 } search)
        {
            string text = Add(search.ToLowerInvariant());
            predicate += " and (strpos(lower(coalesce(a.display_name,'') collate pg_catalog.pg_unicode_fast)," + text
                + ")>0 or strpos(lower(coalesce(a.domain_name,''))," + text + ")>0)";
        }
        if (Ws.Text(c.Params, "source_instance_id") is { Length: > 0 } source) predicate += " and a.source_instance_id=" + Add(Guid.Parse(source).ToString("D"));
        if (Ws.Text(c.Params, "collection") is { Length: > 0 } collection && collection != "all") predicate += " and a.collection_state=" + Add(collection);
        if (rowId is not null)
        {
            string id = Add(rowId);
            predicate += " and (a.station_id=" + id + " or a.agent_key=" + id + ")";
        }
        return new(predicate, parameters) { UnresolvedScope = scope.UnresolvedScope };
    }

    private static async Task<List<JsonObject>> Query(NpgsqlConnection db, string sql, WorkstationPredicate scope, CancellationToken ct, params object?[] args)
    {
        await using var command = Ws.Command(db, "select to_jsonb(workstation_row)::text from (" + sql + ") workstation_row", args);
        foreach (var parameter in scope.Parameters) command.Parameters.Add(new NpgsqlParameter(parameter.ParameterName, parameter.Value));
        return await Ws.Rows(command, ct);
    }

    internal static JsonObject Present(JsonObject row, AccessDecision access)
    {
        var result = Ws.Pick(row, "station_id", "agent_key", "transport_agent_id", "source_instance_id", "display_name", "host_name", "domain_id", "ad_domain_id", "domain_name", "server_id",
            "operating_system", "operating_system_version", "model", "last_logon_utc", "agent_version", "metadata_observed_at",
            "agent_status", "last_seen", "policy_revision", "applied_policy_revision", "collection_state", "high_count");
        result["profile"] = Profile(row["module"]?["config"] as JsonObject);
        result["journal_available"] = CanReadEvents(access, result);
        return result;
    }

    internal static JsonObject Profile(JsonObject? config)
    {
        var profile = new JsonObject { ["state"] = "unbound", ["event_ids"] = new JsonArray(), ["channels"] = new JsonArray() };
        if (config is null) return profile;
        profile["state"] = "unsupported";
        try
        {
            if (!WorkstationJournalAdmission.SupportsConfig(config, WorkstationJournalAdmission.FirewallEventIds)) return profile;
            var policy = WorkstationPolicy.Parse(config);
            bool Allows(JsonNode? filter, int id) => (filter?["allow_event_ids"] is not JsonArray allow || allow.Any(v => v?.ToString() == id.ToString(CultureInfo.InvariantCulture)))
                && (filter?["deny_event_ids"] is not JsonArray deny || !deny.Any(v => v?.ToString() == id.ToString(CultureInfo.InvariantCulture)));
            var ids = WorkstationJournalAdmission.FirewallEventIds.Where(id => WorkstationFirewall.IsEvent(id) ? policy.FirewallEventEnabled(id)
                : Allows(config, id) && WorkstationPolicy.FamilyEvents.Any(f => f.Value.Contains(id)
                    && policy.FamilyEnabled(f.Key) && Allows(config["family_filters"]?[f.Key], id))).ToArray();
            profile["state"] = "supported";
            profile["event_ids"] = new JsonArray(ids.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray());
            profile["channels"] = new JsonArray(policy.RotationChannels.Where((_, index) => WorkstationPolicy.ChannelEvents[index].Intersect(ids).Any())
                .Select(channel => (JsonNode?)JsonValue.Create(channel)).ToArray());
        }
        catch (AgentException) { }
        return profile;
    }

    internal static readonly string[] JournalChannels = ["Security", "System", WorkstationDefender.Channel,
        DcFirewallAudit.Channel, .. WorkstationAppControl.JournalLogs.Select(log => log.Channel)];

    internal static bool CanReadEvents(AccessDecision access, JsonObject station)
    {
        if (Ws.Number(station, "server_id") <= 0 || Ws.Number(station, "domain_id") <= 0 || !Id(Ws.Text(station, "source_instance_id"))) return false;
        // One source channel can be readable even when another is denied.
        return JournalChannels
            .Any(channel => CanReadChannel(access, station, channel));
    }

    internal static bool CanReadChannel(AccessDecision access, JsonObject station, string channel, bool identities = false)
    {
        IReadOnlyList<IReadOnlyList<AccessResource>> resources = [[new("server", Ws.Number(station, "server_id")),
            new("domain", Ws.Number(station, "domain_id")), new("channel", Value: channel)]];
        var fields = identities ? new HashSet<string> { "security", "technical", "identity_basic" } : ["security", "technical"];
        return ResourceAccessDecisions.ReportAction(access, "events.explorer", "view", resources, new HashSet<string> { "security", "technical" }).Allowed
            && fields.All(field => ResourceAccessDecisions.Capability(access.Capabilities, "field." + field, resources).Allowed)
            && (!identities || ResourceAccessDecisions.ReportAction(access, Key, "view", resources, new HashSet<string> { "identity_basic" }).Allowed);
    }

    // events.v2 declares both subject and target as security fields. The
    // workstation identity grant and exact journal grant must cover the same source.
    internal static bool CanReadLocalAccounts(AccessDecision access, JsonObject station)
    {
        long server = station.Number("server_id"), domain = station.Number("domain_id");
        IReadOnlyList<IReadOnlyList<AccessResource>> resources = [[new("server", server), new("domain", domain),
            new("channel", Value: "Security")]];
        return server > 0 && domain > 0 && EventsJournalReader.CanReadExact(access, domain, server, "Security")
            && ResourceAccessDecisions.ReportAction(access, Key, "view", resources, WorkstationReportContract.Fields.ToHashSet()).Allowed
            && ResourceAccessDecisions.Capability(access.Capabilities, "field.identity_basic", resources).Allowed;
    }

    private static bool CanReadProblems(AccessDecision access, JsonObject station)
    {
        try { return new ProblemAccess(access).Scope("security.queue").Domains() is not { } domains || domains.Contains(Ws.Number(station, "domain_id")); }
        catch (ProblemException) { return false; }
    }

    private static JsonObject JournalParameters(ReportQueryContext c, JsonObject station, bool url = false)
    {
        var parameters = new JsonObject
        {
            ["domain"] = station["domain_id"]!.DeepClone(), ["server"] = station["host_name"]!.DeepClone(),
            ["source_instance_id"] = station["source_instance_id"]!.DeepClone(), ["source_plugin"] = "sli.workstations",
            ["collapse"] = "on", ["view"] = Ws.Text(c.Params, "view") ?? "all"
        };
        if (url)
        {
            parameters["domain"] = (station["ad_domain_id"] ?? c.Params["domain"] ?? c.Params["domain_id"])?.DeepClone();
            parameters["period"] = "custom"; parameters["from"] = c.Params["period"]!["from_utc"]!.DeepClone();
            parameters["to"] = c.Params["period"]!["to_utc"]!.DeepClone(); parameters["tz"] = c.Paging.Timezone;
        }
        else parameters["period"] = c.Params["period"]!.DeepClone();
        return parameters;
    }

    private async Task<JsonObject> EventsAsync(ReportQueryContext c, JsonObject station, WorkstationActivity? activity, string? cursor, CancellationToken ct)
    {
        if (!station["journal_available"]!.GetValue<bool>())
            return ReportResult.Create("events.journal", station["server_id"] is null ? "not_collected" : "denied",
                coverage: new() { ["reason"] = station["server_id"] is null ? "workstation_binding_unavailable" : "report_access_denied" });
        var definition = definitions.Get("events.journal") ?? throw new ReportRequestException("report_reader_unavailable", 503);
        var projection = new ReportAccess(definition, c.Access);
        int limit = c.Params["event_limit"] is null ? 50 : int.Parse(c.Params["event_limit"]!.ToString(), CultureInfo.InvariantCulture);
        var binding = Binding(c, "events", station);
        var parameters = JournalParameters(c, station);
        bool pageOnly = Ws.Text(c.Params, "detail_part") == "events";
        if (pageOnly) parameters.Remove("server"); // The native binding already selects the exact server ID.
        var query = new ReportQueryContext(definition, c.Access, c.Principal, parameters,
            new(cursor, limit, c.Paging.Timezone, null, "desc", null), ReportScope.None, [Ws.Number(station, "domain_id")], "view",
            projection.FieldsAllowed, c.Access.Reports.Single(r => r.ReportKey == "events.explorer").Grants)
        {
            RequestTime = c.RequestTime, Language = c.Language, WorkstationServerId = Ws.Number(station, "server_id"),
            StationActivity = activity, WorkstationProgram = Ws.Text(c.Params, "program"),
            WorkstationPageChannels = pageOnly ? JournalChannels
                .Where(channel => CanReadChannel(c.Access, station, channel)).ToArray() : null,
            WorkstationFailures = Ws.Text(c.Params, "failed_logons") is { } failureKey
                ? activity?.Failures(failureKey) ?? new([], []) : null,
        };
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var page = await journal.QueryAsync(query, deadline.Token);
            bool english = DomainHttp.SelectEnglish(c.Language);
            await FileEventsAsync(page, station, c.Access, english, deadline.Token);
            foreach (var row in (page["items"] as JsonArray ?? []).OfType<JsonObject>())
            {
                if (row["station_event"] is not JsonObject details || !row.ContainsKey("journal_account")) continue;
                long code = row.Number("event_id");
                if (row.Text("channel") == "Security" && code is 4720 or 4722 or 4725 or 4726 or 4781 or 4697 or >= 4698 and <= 4702
                    || row.Text("channel") == WorkstationDefender.Channel && code is 5001 or 5004 or 5007 or 5010 or 5012)
                {
                    details["initiator"] = row["journal_initiator"]?.DeepClone();
                    if (WorkstationPolicy.LocalAccountIds.Contains((int)code))
                        details["account"] = row["journal_account"]?.DeepClone();
                    else
                    {
                        details.Remove("account");
                        details["object"] = (row["journal_account"] ?? row["target"])?.DeepClone();
                    }
                }
            }
            var result = projection.Project(page);
            EventsJournalReader.Localize(result, english);
            if (Ws.Text(result, "next_cursor") is { Length: > 0 } next) result["next_cursor"] = ReportCursor.Encode(binding, next);
            return result;
        }
        catch (ReportRequestException error) when (error.Status == 403)
        { return ReportResult.Create("events.journal", "denied", coverage: new() { ["reason"] = error.Message }); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        { return ReportResult.Create("events.journal", "error", coverage: new() { ["reason"] = "source_timeout" }); }
        catch (PostgresException error) when (error.SqlState == "57014")
        { return ReportResult.Create("events.journal", "error", coverage: new() { ["reason"] = "source_timeout" }); }
        catch (NpgsqlException)
        { return ReportResult.Create("events.journal", "error", coverage: new() { ["reason"] = "source_unavailable" }); }
    }

    private async Task FileEventsAsync(JsonObject page, JsonObject station, AccessDecision access, bool english, CancellationToken ct)
    {
        var rows = (page["items"] as JsonArray ?? []).OfType<JsonObject>().Where(row =>
            row.Text("channel") == "Security" && row.Number("event_id") is 4660 or 4663 or 4670
            && row.Number("id") > 0 && row.Text("time_created_utc") is not null
            && row["station_event"] is JsonObject && row.ContainsKey("journal_account")).ToArray();
        if (rows.Length == 0) return;
        // The generic journal can classify ObjectName as a target principal. Never display that
        // guess, even if the fact has expired or exact event details are restricted.
        foreach (var row in rows)
            WorkstationEventDetails.SetFileAccount(row, row["station_event"].Text("account"));
        if (!CanReadChannel(access, station, "Security", identities: true)
            || !EventsJournalReader.CanReadExact(access, station.Number("domain_id"), station.Number("server_id"), "Security")) return;

        // Only re-read the visible page's exact facts. Keep the same workstation binding on both tiers.
        const string match = """
            h.event_id = p.id and h.time_created_utc = p.stamp and h.event_kind = p.kind
            and h.domain_id = @p3 and h.method->>'$server_id' = @p4
            and h.method#>>'{$origin,source_instance_id}' = @p5
            and h.method#>>'{$origin,plugin_id}' = 'sli.workstations'
            and h.method->>'$channel' = 'Security'
            and h.method->>'$provider' = 'Microsoft-Windows-Security-Auditing'
            """;
        await using var db = await connections.OpenAsync(ct);
        var facts = await Ws.Rows(db, $$"""
            select p.ordinality-1 as position, f.fields
            from unnest(@p0::bigint[],@p1::timestamptz[],@p2::int[]) with ordinality p(id,stamp,kind,ordinality)
            cross join lateral (
                select h.fields from event_hot h where {{match}}
                union all
                select h.fields from event_cold_facts h where {{match}}
                limit 1
            ) f
            """, ct, rows.Select(row => row.Number("id")).ToArray(),
            rows.Select(row => Ws.Time(row.Text("time_created_utc"))).ToArray(),
            rows.Select(row => (int)row.Number("event_id")).ToArray(), station.Number("domain_id"),
            station.Number("server_id").ToString(CultureInfo.InvariantCulture), station.Text("source_instance_id"));
        foreach (var fact in facts)
            WorkstationEventDetails.PresentFile(rows[(int)fact.Number("position")], fact["fields"]?.AsObject() ?? new(), english);
    }

    internal static JsonObject Binding(ReportQueryContext c, string kind, JsonObject? station = null)
    {
        var selection = new JsonObject();
        foreach (string key in kind == "events" ? new[] { "period", "view", "event_limit", "program", "failed_logons" } : new[] { "period", "domain", "domain_id", "search", "source_instance_id", "collection" })
            selection[key] = c.Params[key]?.DeepClone();
        return new JsonObject
        {
            ["report"] = Key, ["kind"] = kind, ["params"] = selection, ["limit"] = kind == "events" ? null : c.Paging.Limit,
            ["station_id"] = station?["station_id"]?.DeepClone(), ["source_instance_id"] = station?["source_instance_id"]?.DeepClone(),
            ["server_id"] = station?["server_id"]?.DeepClone(), ["principal"] = JsonSerializer.SerializeToNode(c.Principal),
            ["policy"] = JsonSerializer.SerializeToNode(c.Access)
        };
    }
}
