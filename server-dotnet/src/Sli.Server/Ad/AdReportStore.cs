using System.Data;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Infrastructure;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

public sealed class AdReportStore(IPostgresConnectionFactory connections,IEventReadService details,IConfiguration? config=null, ILogger<AdReportStore>? logger=null) : IAdReportStore
{
    internal const string SecurityProvider = "Microsoft-Windows-Security-Auditing";
    internal const string PowerProvider = "Microsoft-Windows-PowerShell";
    internal const string PowerChannel = "Microsoft-Windows-PowerShell/Operational";
    internal static int[] EventIds(string kind) => kind switch
    {
        "account" => AdHistory.Map("_AD_ACCOUNT_CHANGE_KIND_BY_EVENT_ID").Select(p => int.Parse(p.Key)).Order().ToArray(),
        "membership" => AdHistory.Map("_GROUP_MEMBERSHIP_CHANGE_BY_EVENT_ID").Select(p => int.Parse(p.Key)).Order().ToArray(),
        "powershell" => [4103, 4104], _ => AdHistory.Ids("SECURITY_EVENTS_REPORT_EXPLICIT_QUERY_EVENT_IDS")
    };
    internal static int[] DiscoveryEventIds(string kind) => kind == "security"
        ? EventIds(kind).Concat(new[] { 4697, 4698, 4699, 4700, 4701, 4702, 7045 }).Distinct().Order().ToArray()
        : EventIds(kind);
    internal static string SecurityPresenceSql => PresenceSql("security",null);
    private static string PresenceSql(string kind,IConfiguration? config,bool scoped = false) =>
        "select exists(select 1 " + AdColdFactsSql.Joins(config,authentication:kind=="security") + "\n" + $"""
            where event.domain_id=$1 and server.role='domain_controller' and event.event_id=any($2)
            {(scoped ? "and event.server_id=any($5)" : "")}
            and ((event.event_id=7045 and channel.value='System' and provider.value='Service Control Manager')
            or (event.event_id<>7045 and channel.value=$3
            and ((event.event_id=1102 and provider.value='Microsoft-Windows-Eventlog')
            or (event.event_id<>1102 and provider.value=$4))))) as present
            """;
    public async Task<IReadOnlyList<long>> DomainsAsync(long after, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct);
        return (await AdJson.ReadAsync(db, "select id from domains where id>$1 order by id limit 256", ct, after)).Select(r => r.Int("id")).ToArray();
    }
    public async Task<bool> HasSourceAsync(string kind, long domain, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct);
        return await Presence(db,kind,domain,ct,config:config);
    }
    public async Task<bool> HasScopedSecuritySourceAsync(long domain, AccessDecision access, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        var security = await SecurityChainScope.ReadAsync(db, access, domain, "Security", false, ct);
        var system = await SecurityChainScope.ReadAsync(db, access, domain, "System", false, ct);
        bool present = security.Servers is null && system.Servers is null
            ? await Presence(db, "security", domain, ct, config: config)
            : !security.Denied && await Presence(db, "security", domain, ct,
                DiscoveryEventIds("security").Where(code => code != 7045).ToArray(), config, security.Servers)
              || !system.Denied && await Presence(db, "security", domain, ct, [7045], config, system.Servers);
        await tx.CommitAsync(ct);
        return present;
    }

    internal static async Task<bool> Presence(NpgsqlConnection db, string kind, long domain, CancellationToken ct,int[]? selected=null,IConfiguration? config=null,long[]? securityServers=null)
    {
        if (kind == "powershell") {
            var present = await AdJson.ReadAsync(db,"with short_events as (" + EventReadService.ShortSource("$4") + ") " + """
                select exists(select 1 from short_events e
                join servers s on s.id=e.server_id and s.domain_id=e.domain_id and s.role='domain_controller'
                where e.domain_id=$1 and e.event_id in (4103,4104) and e.channel=$2 and e.provider_name=$3) as present
                """, ct,domain,PowerChannel,PowerProvider,EventReadService.ShortBoundary(config));
            return present[0]["present"]!.GetValue<bool>();
        }
        string sql = PresenceSql(kind, config, securityServers is not null);
        object?[] args = [domain, selected ?? DiscoveryEventIds(kind), "Security", SecurityProvider];
        if (securityServers is not null) args = [.. args, securityServers];
        var rows = await AdJson.ReadAsync(db,sql,ct,args);
        return rows[0]["present"]!.GetValue<bool>();
    }

    internal const string RegisteredServerId = """
        coalesce(
            (select details->>'server_id' from public.sli_agent_audit
             where target=agent.id::text and action='issue' order by id desc limit 1),
            (select details->>'server_id' from public.sli_agent_audit
             where target=agent.id::text and action='module_assign' and actor='system:agent-registration'
               and details->>'module_id'='sli.windows.ad-dc' and details->>'source'='agent_reported'
             order by id desc limit 1))
        """;
    internal const string RegisteredDc = """
        server.role='domain_controller' and server.is_active and coalesce(
            server.id::text=registration.server_id,
            lower(registration.source_name) in (lower(server.hostname),lower(server.fqdn))
            or strpos(registration.source_name,'.')=0
               and lower(registration.source_name)=split_part(lower(coalesce(nullif(server.fqdn,''),server.hostname)),'.',1)
            or strpos(coalesce(nullif(server.fqdn,''),server.hostname),'.')=0
               and lower(server.hostname)=split_part(lower(registration.source_name),'.',1))
        """;

    internal static async Task<bool> SecurityStreamDelivering(NpgsqlConnection db, long domain, CancellationToken ct)
    {
        // Resolve the registered DC before checking its domain. An ambiguous
        // short hostname must not count as delivery for either domain.
        var rows = await AdJson.ReadAsync(db, $"""
            select exists (
                select 1
                from public.sli_agent_module_bindings binding
                join public.sli_agents agent on agent.id=binding.agent_id
                cross join lateral jsonb_array_elements(agent.assigned_modules) assignment
                cross join lateral (
                    select binding.source_name, {RegisteredServerId} as server_id
                ) registration
                cross join lateral (
                    select min(server.domain_id) as domain_id from public.servers server
                    where {RegisteredDc}
                    having count(*)=1
                ) dc
                cross join lateral (
                    select r.received_at,r.collection_read_error
                    from public.sli_agent_stream_receipts r
                    where r.agent_id=agent.id and r.module_id=binding.module_id
                      and r.collection_revision=binding.policy_revision
                      and (r.collection_channel is null)=false and coalesce(r.collection_channel,'')='Security'
                    order by r.received_at desc,r.sequence desc limit 1
                ) latest
                where dc.domain_id=$1 and binding.module_id='sli.windows.ad-dc'
                  and agent.status='active' and not agent.rights_probe ? 'identity_conflict'
                  and coalesce(agent.collection_policy->>'state','active')='active'
                  and assignment->>'module_id'=binding.module_id and assignment->'enabled'='true'::jsonb
                  and coalesce(assignment->'config'->>'policy_revision','1')=binding.policy_revision
                  and assignment->'config'->'paused' is distinct from 'true'::jsonb
                  and assignment->'config'->'channels'->'Security' is distinct from 'false'::jsonb
                  and latest.collection_read_error is false
                  and latest.received_at between statement_timestamp() - make_interval(secs => greatest(900,
                      coalesce((agent.collection_policy->>'interval_seconds')::integer,60) * 3 * (
                          select count(*) from unnest(array['Security','System','Directory Service']) channel
                          where (assignment->'config'->'channels'->channel) is distinct from 'false'::jsonb)))
                      and statement_timestamp()
            ) as delivering
            """, ct, domain);
        return rows[0]["delivering"]!.GetValue<bool>();
    }

    // Probe each controller independently, including quiet ones. The daily
    // constraint keeps last_seen_utc within day, so the newest day wins.
    internal static string SecurityClocksSql(bool countedFailures) => $"""
        select dc.server_id, greatest(
            (select h.time_created_utc from event_hot h
             where h.domain_id=$1 and (h.method->>'$server_id')::bigint=dc.server_id
               and h.method->>'$channel'='Security' and h.time_created_utc>=$3
             order by h.time_created_utc desc limit 1),
            (select d.last_seen_utc from event_cold_daily d
             where d.domain_id=$1 and (d.method->>'$server_id')::bigint=dc.server_id
               and d.method->>'$channel'='Security' and d.day<($3::timestamptz at time zone 'UTC')::date
             order by d.day desc,d.last_seen_utc desc limit 1),
            (select h.time_created_utc from event_cold_facts h
             where h.domain_id=$1 and (h.method->>'$server_id')::bigint=dc.server_id
               and h.method->>'$channel'='Security'
               -- Keep the hot duplicate check correlated. A hashed NOT EXISTS
               -- under OR can build a set of every retained event ID.
               and (h.time_created_utc<$3 or (select 1 from event_hot hot
                    where hot.event_id=h.event_id and hot.time_created_utc>=$3 limit 1) is null)
             order by h.time_created_utc desc limit 1)
            {(countedFailures ? """
            ,(select c.last_at from public.failed_logon_counts c
              where c.domain_id=$1 and c.server_id=dc.server_id order by c.last_at desc limit 1)
            """ : "")}
        ) as last_security_event_utc
        from unnest($2::bigint[]) dc(server_id)
        """;

    internal static async Task<JsonObject> DomainChangesCollectionAsync(NpgsqlConnection db, long domain, IConfiguration? config, CancellationToken ct)
    {
        var registrations = await AdJson.ReadAsync(db, $"""
            select distinct dc.id as server_id, dc.hostname
            from public.sli_agents agent
            left join public.sli_agent_module_bindings binding
              on binding.agent_id=agent.id and binding.module_id='sli.windows.ad-dc'
            cross join lateral (
                select coalesce(binding.source_name, nullif(agent.registration_host_name,'')) as source_name,
                       {RegisteredServerId} as server_id
            ) registration
            left join lateral (
                select min(server.id) as id, min(server.hostname) as hostname, min(server.domain_id) as domain_id
                from public.servers server
                where {RegisteredDc}
                having count(*)=1
            ) dc on true
            where agent.status in ('active','disabled') and (dc.domain_id=$1 or dc.id is null)
              and (dc.id is not null or binding.agent_id is not null or registration.server_id is not null
                   or agent.machine_role='domain_controller' or exists (
                       select 1 from jsonb_array_elements(agent.assigned_modules) assignment
                       where assignment->>'module_id' in ('sli.windows.ad-dc','sli.windows.ad-dc-history')))
            order by dc.hostname, dc.id
            """, ct, domain);
        var controllers = registrations.Where(row => row["server_id"] is not null).ToArray();
        if (controllers.Length > 0)
        {
            var ids = controllers.Select(row => row.Int("server_id")).ToArray();
            var countedFailures = await AdJson.ReadAsync(db, "select to_regclass('public.failed_logon_counts') is not null as present", ct);
            var clocks = await AdJson.ReadAsync(db, SecurityClocksSql(countedFailures[0]["present"]!.GetValue<bool>()),
                ct, domain, ids, EventReadService.ShortBoundary(config).UtcDateTime);
            var lastEvents = clocks.ToDictionary(row => row.Int("server_id"));
            foreach (var controller in controllers)
            {
                controller["last_security_event_utc"] = lastEvents.GetValueOrDefault(controller.Int("server_id"))?["last_security_event_utc"]?.DeepClone();
                controller.Remove("server_id");
            }
        }
        // An unresolved registration cannot prove absence in this domain.
        bool? present = controllers.Length > 0 ? true : registrations.Count == 0 ? false : null;
        return new JsonObject { ["agent_present"] = JsonValue.Create(present), ["controllers"] = Array(controllers) };
    }

    public async Task<JsonObject> ReadAsync(AdReportRequest request, bool sensitive, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        await using (var readOnly = new NpgsqlCommand("set transaction read only", db, tx)) await readOnly.ExecuteNonQueryAsync(ct);
        if (request.Kind == "security")
        {
            var result = await AdSecurity.ReadAsync(db, request, ct, details,config,logger);
            await tx.CommitAsync(ct); return result;
        }
        var p = request.Period!;
        if (request.Kind == "powershell") {
            var rows = await AdJson.ReadAsync(db,AdHistorySql.ShortPowerShellRows,ct,request.Domain,PowerChannel,PowerProvider,
                p.Start.UtcDateTime,p.End.UtcDateTime,request.Limit+1,EventReadService.ShortBoundary(config),sensitive);
            if (rows.Count > request.Limit) throw new AdInputException("dc_powershell_activity_input_bound_exceeded");
            bool present = await Presence(db,request.Kind,request.Domain,ct,config:config);
            var report = AdHistory.Compose(request.Kind,request.Domain,p,rows.Where(r => r["day"] is null).ToArray(),present,sensitive);
            report["daily_summaries"] = AdJson.Array(rows.Where(r => r["day"] is not null)
                .GroupBy(r => (Day:r.Text("day"),Computer:r.Text("domain_controller"),Actor:r.Text("actor")))
                .Select(g => new { day=g.Key.Day,computer=g.Key.Computer,user=g.Key.Actor,event_count=g.Sum(r => r.Int("event_count")) }));
            if (rows.Count > 0) report["state"] = "available";
            await tx.CommitAsync(ct); return report;
        }
        string sql = AdHistorySql.ChangeRows(request.Kind,config);
        object?[] args = [request.Domain, EventIds(request.Kind), "Security", SecurityProvider, p.Start.UtcDateTime, p.End.UtcDateTime, request.Limit + 1];
        var events = await AdJson.ReadAsync(db, sql, ct, args);
        if (events.Select(e => e.Int("event_db_id")).Distinct().Count() > request.Limit) throw new AdInputException(AdHistory.Prefix(request.Kind) + "_input_bound_exceeded");
        bool history = await Presence(db, request.Kind, request.Domain, ct,config:config);
        var payload = AdHistory.Compose(request.Kind, request.Domain, p, events, history, sensitive);
        await tx.CommitAsync(ct); return payload;
    }
}

