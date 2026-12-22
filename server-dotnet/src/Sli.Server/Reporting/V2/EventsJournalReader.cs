using System.Text.Json;
using System.Text.Json.Nodes;
using System.Globalization;
using System.Net;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Ad;
using Sli.Server.Domains;
using Sli.Server.Semantic;
using Sli.Server.Storage.EventReports;
using Sli.Server.Entities;
using Sli.Server.Problems;
using Sli.Server.Workstations;

namespace Sli.Server.Reporting.V2;

public sealed partial class EventsJournalReader(ReportRunner runner, IAccessFactsRepository facts, ISemanticDatabase database,
    BuiltinReportExports exports, IConfiguration? configuration = null) : IReportV2Reader
{
    private static readonly HashSet<int> DomainChangeCodes = AdSecurity.ChangeEventIds().ToHashSet();

    public string OwnerId => "sli.core";
    internal DateTimeOffset ShortRetentionBoundary => runner.ShortRetentionBoundary;
    public bool Handles(string key) => key == "events.journal";
    public Task<ReportExport> ExportAsync(ReportQueryContext c, CancellationToken ct) => exports.ExportAsync(c, ct);
    public async Task<JsonObject> QueryAsync(ReportQueryContext c, CancellationToken ct)
    {
        if (c.Params.Text("q").Trim().Length == 0) return await ReadAsync(c, ct);
        // Interactive search has a response budget. Cancel the SQL work as well
        // as the HTTP wait, and return the existing report timeout response.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMilliseconds(1800));
        try { return await ReadAsync(c, deadline.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new TimeoutException("journal_search_timeout"); }
    }

    private async Task<JsonObject> ReadAsync(ReportQueryContext c, CancellationToken ct)
    {
        var options = Options(c);
        if (options?.Overview is { } overview)
            options = options with { Overview = overview with { Configuration = configuration } };
        var journal = await AuthorizeFindingAsync(database, c, options, ct);
        var subject = await facts.LoadAsync(c.Principal, ct);
        var projection = JsonSerializer.SerializeToNode(AccessReadProjection.Compose(c.Principal, subject, c.Access.Capabilities, c.Access, false))!.AsObject();
        var filters = new Dictionary<string, string> { ["time_from"] = c.Params["period"]!["from_utc"]!.ToString(), ["time_to"] = c.Params["period"]!["to_utc"]!.ToString() };
        foreach (string key in new[] { "view", "q", "server" }) if (c.Params[key]?.ToString() is { Length: > 0 } value && (key != "view" || value != "all")) filters[key] = value;
        if (!string.IsNullOrEmpty(c.Paging.Cursor)) filters["cursor"] = c.Paging.Cursor;
        JsonObject raw;
        if (journal?.Finding is { } finding && c.Params["period"]!["preset"]?.ToString() != "custom")
        {
            filters["time_from"] = finding.From.ToString("O", CultureInfo.InvariantCulture);
            filters["time_to"] = finding.To.ToString("O", CultureInfo.InvariantCulture);
            var parameters = c.Params.Copy();
            parameters["period"] = new JsonObject { ["from_utc"] = filters["time_from"], ["to_utc"] = filters["time_to"] };
            c = c with { Params = parameters };
        }
        try { raw = await runner.ExecuteAsync(new(c.Principal, subject, c.Access.Capabilities, projection), "events.explorer", Math.Min(c.Paging.Limit, 200), null, "view", filters, ct, journal); }
        catch (ReportException e) { throw new ReportRequestException(e.Message, e.Status); }
        var rows = raw.Objects("items");
        bool linksResolved = raw.Flag("_journal_links_resolved");
        raw.Remove("_journal_links_resolved");
        // Dependencies belong to one projected row, never a union of grant branches.
        var identities = rows.Select(Identity).Where(i => i.HasValue).Select(i => i!.Value).ToHashSet();
        var titles = new Dictionary<(string Key, long EventId, string Channel), JsonObject>();
        var localizedTitles = new Dictionary<(long EventId, string Channel, string Provider, string Module), JsonObject?>();
        var exactAccess = new HashSet<long>();
        var directoryEvents = new List<(JsonObject Source, JsonObject Item)>();
        var evidence = new Dictionary<JsonObject, HashSet<long>>(ReferenceEqualityComparer.Instance);
        var exactScopes = new Dictionary<(long Domain, long Server, string Channel), bool>();
        bool CanReadExact(long domain, long server, string channel)
        {
            if (domain <= 0 || server <= 0) return false;
            var scope = (domain, server, channel);
            if (exactScopes.TryGetValue(scope, out bool allowed)) return allowed;
            allowed = EventsJournalReader.CanReadExact(c.Access, domain, server, channel);
            exactScopes.Add(scope, allowed);
            return allowed;
        }
        void AdmitTitle(JsonObject source)
        {
            if (Identity(source) is not {} identity || !identities.Contains(identity)
                || !Integer(source["domain_id"], out long domain) || !Integer(source["server_id"], out long server)
                || !CanReadExact(domain, server, identity.Channel)) return;
            if (Integer(source["id"], out long eventId)) exactAccess.Add(eventId);
            string provider = source["provider_name"]?.ToString().Trim() ?? "";
            if (provider.Length == 0) return;
            var catalogKey = (identity.EventId, Channel: identity.Channel.Trim(), Provider: provider, Module: source.Text("module_id"));
            if (!localizedTitles.TryGetValue(catalogKey, out var title))
            {
                var lookup = source.Copy();
                lookup["provider_name"] = catalogKey.Provider;
                lookup["channel"] = catalogKey.Channel;
                var names = EventListProjection.LocalizedTitle(lookup);
                string? russian = names?.Russian ?? EventListProjection.ExactTitleEntry(lookup)?["title"]?.ToString();
                if (!string.IsNullOrWhiteSpace(russian))
                {
                    title = ReportResult.Message("events.catalog_title");
                    title["params"] = new JsonObject
                    {
                        ["en"] = names?.English ?? ReportResult.Message("events.unknown_type", true).Text("text"),
                        ["ru"] = russian
                    };
                    title["text"] = russian;
                }
                localizedTitles.Add(catalogKey, title);
            }
            if (title is not null) titles[identity] = title;
        }

        if (journal is not null)
        {
            var accounts = new List<(long Domain, JsonObject Event, string Field, string Account)>();
            var countedFindings = new Dictionary<JsonObject, long>();
            foreach (var row in rows)
            {
                if (row["journal_problem"] is JsonObject problem && problem["finding"] is JsonObject problemFinding)
                {
                    problem["title"] = ProblemPresentation.HasRuleMessage(problemFinding.Text("rule_code"), "title", c.Language)
                        ? ProblemPresentation.RuleMessage(problemFinding, "title", c.Language, new ProblemAccess(c.Access)).Text("text")
                        : problemFinding.Text("title");
                    problem.Remove("finding");
                    continue;
                }
                var countedFinding = row["_journal_failed_logon_finding"];
                row.Remove("_journal_failed_logon_finding");
                var resolvedFinding = row["_journal_finding_id"];
                row.Remove("_journal_finding_id");
                var workstationEvent = row["_workstation_event"] as JsonObject;
                row.Remove("_workstation_event");
                var stationDetails = row["_station_event"] as JsonObject;
                row.Remove("_station_event");
                if (stationDetails is { } details)
                    row["station_event"] = WorkstationEventDetails.Present(details, DomainHttp.SelectEnglish(c.Language));
                if (workstationEvent is not null && Integer(row["event_id"], out long workstationCode))
                    row["workstation_event"] = PresentWorkstationEvent(row, workstationEvent, workstationCode, false);
                var members = row["_journal_members"] as JsonArray;
                row.Remove("_journal_members");
                if (c.StationActivity is { } activity)
                {
                    int priority = activity.Priority(Integer(row["id"], out long sourceId) ? sourceId : null,
                        row.Text("summary_key") is { Length: > 0 } summary ? summary : null);
                    foreach (var member in (members ?? []).OfType<JsonArray>())
                        if (member.Count == 2 && Integer(member[0], out long memberId))
                            priority = Math.Max(priority, activity.Priority(memberId, null));
                    if (WorkstationActivity.Severity(priority) is { } severity) row["station_importance"] = severity;
                }
                if (row["_journal_origin"] is not JsonObject origin) continue;
                row.Remove("_journal_origin");
                foreach (string field in new[] { "id", "event_id", "day", "summary_key", "channel" })
                    origin[field] = row[field]?.DeepClone();
                AdmitTitle(origin);
                if (row.Flag("journal_failed_logon_count"))
                {
                    if (Integer(countedFinding, out long findingId) && Integer(origin["domain_id"], out long countedDomain)
                        && Integer(origin["server_id"], out long countedServer) && CanReadExact(countedDomain, countedServer, "Security"))
                        countedFindings.Add(row, findingId);
                    continue;
                }
                if (Identity(origin) is not {} identity || !Integer(row["id"], out long id)
                    || !Integer(origin["domain_id"], out long domain) || !Integer(origin["server_id"], out long server)) continue;
                var ids = new HashSet<long>();
                bool exact = CanReadExact(domain, server, identity.Channel);
                if (exact && journal.SourcePlugin == "sli.workstations" && domain == journal.Domain
                    && row["station_event"] is JsonObject stationEvent && stationEvent.Text("account").StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                    accounts.Add((domain, stationEvent, "account", stationEvent.Text("account")));
                if (exact && workstationEvent is not null)
                {
                    var presented = PresentWorkstationEvent(row, workstationEvent, identity.EventId, true);
                    row["workstation_event"] = presented;
                    if (identity.EventId == 4688 && journal.SourcePlugin == "sli.workstations" && domain == journal.Domain)
                        accounts.Add((domain, presented, "account", workstationEvent.Text("stored_account")));
                }
                if (exact)
                {
                    ids.Add(id);
                    if (identity is { EventId: 4912, Channel: "Security" }
                        && origin.Text("provider_name") == "Microsoft-Windows-Security-Auditing")
                        accounts.Add((domain, row, "journal_account", row.Text("journal_account")));
                    if (identity is { EventId: 7045, Channel: "System" } && origin.Text("provider_name") == "Service Control Manager")
                        accounts.Add((domain, row, "journal_initiator", row.Text("journal_initiator")));
                    if (origin["directory_object"] is not null || origin["template_cn"] is not null || origin["policy_guid"] is not null)
                        directoryEvents.Add((origin, row));
                    if (DomainChangeDomain(c.Access, origin) is { } changeDomain
                        && !(AdSecurity.IsDirectoryChange(identity.EventId)
                            && Guid.TryParse(row.Text("target"), out var target)
                            && target == AdSecurity.OwnAuditGpo(configuration, changeDomain)))
                        row["journal_change_domain"] = changeDomain;
                }
                else row.Remove("journal_action");
                if (members is not null)
                    foreach (var member in members.OfType<JsonArray>())
                        if (member.Count == 2 && Integer(member[0], out long memberId) && memberId > 0
                            && Integer(member[1], out long memberServer) && CanReadExact(domain, memberServer, identity.Channel))
                            ids.Add(memberId);
                if (exact && journal.Finding is { } linkedFinding) row["journal_finding_id"] = linkedFinding.Id;
                else if (linksResolved)
                {
                    if (Integer(resolvedFinding, out long resolvedId) && resolvedId > 0)
                        row["journal_finding_id"] = resolvedId;
                }
                else if (ids.Count > 0) evidence.Add(row, ids);
            }
            foreach (var group in accounts.GroupBy(item => item.Domain))
                await ResolveAccountsAsync(group, group.Key, c.Access.Capabilities, ct);
            if (countedFindings.Count > 0) await LinkCountedFindingsAsync(c, countedFindings, ct);
        }
        else if (identities.Count > 0)
        {
            long[] ids = identities.Where(i => !i.Key.Contains(':')).Select(i => long.Parse(i.Key,CultureInfo.InvariantCulture)).Distinct().Order().ToArray();
            string[] groups = identities.Where(i => i.Key.Contains(':')).Select(i => i.Key).ToArray();
            try
            {
                await using var db = await database.OpenAsync(false, ct);
                var sources = await db.QueryAsync($"""
                    with short_events as ({EntityShortSql.Source("$3")})
                    select e.id,e.event_id,e.server_id,e.domain_id,e.channel,e.provider_name,
                        e.method->'$origin'->>'plugin_id' as module_id,e.day,e.summary_key,e.target as directory_target,
                        {DomainChangeNames.Projection.Replace("event.", "e.")}
                    {EventReadService.ShortJoins}
                    where s.id is not null and (e.id=any($1) or (e.day::text || ':' || e.summary_key)=any($4)) limit $2
                    """, ct, ids, identities.Count, runner.ShortRetentionBoundary, groups);
                foreach (var source in sources.OfType<JsonObject>())
                {
                    AdmitTitle(source);
                    if ((source["directory_object"] is not null || source["template_cn"] is not null || source["policy_guid"] is not null)
                        && Integer(source["id"], out var eventId) && exactAccess.Contains(eventId))
                        foreach (var item in rows.Where(r => r.Number("id") == eventId && r.ContainsKey("target_user_name")))
                            directoryEvents.Add((source, item));
                }
            }
            catch (Npgsql.PostgresException e) when (e.SqlState == "57014") { }
            catch (TimeoutException) { }
        }
        foreach (var (item, name) in await DomainChangeNames.EventNamesAsync(database, c.Access, directoryEvents, ct))
        {
            item["target_user_name"] = name;
            item["journal_account"] = name;
        }
        foreach (var row in rows)
        {
            if (row["journal_problem"] is not null) continue;
            string? Clean(string key) => row[key]?.ToString().Trim() is { Length: > 0 } s && s is not ("-" or "—") ? s : null;
            string? target = Clean("target_user_name"), actor = Clean("subject_user_name");
            if(target is null && actor is null)
                actor=Clean("actor")??Clean("target");
            var title = Identity(row) is {} identity && titles.TryGetValue(identity, out var admitted) ? admitted.Copy() : ReportResult.Message("events.unknown_type");
            row["title_text"] = title["text"]!.DeepClone(); row["participant"] = target ?? actor ?? ReportResult.Message("events.participant_unknown").Text("text");
            row["on_behalf"] = actor is not null && actor != (target ?? actor) ? actor : null;
            row["presentation_messages"] = new JsonObject { ["title_text"] = title };
            if (row.ContainsKey("journal_account") && row["event_id"]?.ToString() == "4719" &&
                row.Text("channel") == "Security" && title.Text("code") == "events.catalog_title")
            {
                var policy = ReportResult.Message("events.journal.audit_policy");
                row["journal_account"] = policy["text"]?.DeepClone();
                row["presentation_messages"]!["journal_account"] = policy;
            }
            if (row.ContainsKey("journal_account"))
            {
                row["participant"] = row["journal_account"]?.DeepClone() ?? JsonValue.Create(target ?? "—");
                if (row["journal_initiator"] is { } initiator) row["on_behalf"] = initiator.DeepClone();
            }
            else if (target is null && actor is null) row["presentation_messages"]!["participant"] = ReportResult.Message("events.participant_unknown");
            if (journal is not null || c.WorkstationServerId is not null)
                row["journal_evidence_available"] = (c.WorkstationServerId is null || !row.Flag("journal_expandable"))
                    && row["event_link_available"]?.GetValue<bool>() != false
                    && Integer(row["id"], out long eventId) && exactAccess.Contains(eventId);
        }
        await RemoveOwnAuditLinksAsync(rows, ct);
        if (evidence.Count > 0) await LinkProblemsAsync(c, evidence, ct);
        return Render(c, raw, rows);
    }

    private async Task RemoveOwnAuditLinksAsync(JsonObject[] rows, CancellationToken ct)
    {
        var audit = rows.Where(row => row["journal_change_domain"] is not null && Integer(row["event_id"], out long code) && code == 4719)
            .ToLookup(row => row.Number("id"));
        if (audit.Count == 0) return;
        await using var db = await database.OpenAsync(false, ct);
        var available = await db.QueryAsync(
            "select to_regprocedure('public.sli_audit_apply421(bigint,timestamptz)') is not null as available", ct);
        if (available.Count == 0 || !available[0].Flag("available")) return;
        var own = await db.QueryAsync("""
            select event_id from unnest($1::bigint[],$2::timestamptz[]) events(event_id,occurred_at)
            where public.sli_audit_apply421(event_id,occurred_at) is not null
            """, ct, audit.Select(group => group.Key).ToArray(), audit.Select(group => DateTimeOffset.Parse(group.First().Text("time_created_utc"),
                CultureInfo.InvariantCulture).ToUniversalTime()).ToArray());
        foreach (var row in own.OfType<JsonObject>())
            if (Integer(row["event_id"], out long id))
                foreach (var item in audit[id]) item.Remove("journal_change_domain");
    }
    internal static JsonObject PresentWorkstationEvent(JsonObject row, JsonObject fields, long code, bool exact)
    {
        var result = new JsonObject();
        if (code == 4688)
        {
            foreach (string field in new[] { "image_path", "parent_image_path" })
                if (fields.Text(field) is { Length: > 0 } path) result[field] = path;
            if (exact && fields.Text("command_line") is { Length: > 0 } line) result["command_line"] = line;
            if (row.Text("journal_account") is { Length: > 0 } account) result["account"] = account;
            if (row.Text("journal_initiator") is { Length: > 0 } initiator) result["initiator"] = initiator;
        }
        if (code is 4778 or 4779 && fields.Text("session_kind") is "console" or "rdp_label" or "unknown")
            result["session_kind"] = fields.Text("session_kind");
        if (exact && code is > 0 and <= 65535 && (Sli.Agent.Core.WorkstationPolicy.DefenderIds.Contains((int)code)
            || Sli.Agent.Core.WorkstationPolicy.AppIds.Contains((int)code)))
            foreach (string key in new[] { "source_file", "threat", "account" })
                if (fields.Text(key) is { Length: > 0 } detail) result[key] = detail;
        if (code == 6416)
            foreach (string field in new[] { "device_name", "device_class" })
                if (fields.Text(field) is { Length: > 0 } value) result[field] = value;
        return result;
    }

    private async Task ResolveAccountsAsync(IEnumerable<(long Domain, JsonObject Event, string Field, string Account)> rows,
        long domain, CapabilityDecisionSet access, CancellationToken ct)
    {
        var accounts = rows.Where(row => row.Account.Length > 5 &&
                row.Account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) &&
                row.Account.AsSpan(4).IndexOfAnyExcept("0123456789-") < 0)
            .GroupBy(row => row.Account.ToLowerInvariant(), row => (row.Event, row.Field), StringComparer.Ordinal)
            .ToDictionary(group => group.Key);
        if (accounts.Count == 0) return;

        await using var db = await database.OpenAsync(false, ct);
        var matches = await db.QueryAsync("""
            select distinct alias.normalized_value as sid,alias.entity_id,
                   left(coalesce(nullif(d.netbios_name,''),d.fqdn)||chr(92)||
                        nullif(btrim(v.attributes_json#>>'{attributes,sam_account_name}'),''),256) as name
            from ad_context_entity_aliases alias
            join domains d on d.id=alias.domain_id and not d.is_archived
            join ad_context_entity_versions v on v.entity_id=alias.entity_id and v.valid_to_utc is null
            join ad_context_runs run on run.run_id=v.source_run_id and run.domain_id=alias.domain_id and run.status='completed'
            where alias.domain_id=$1 and alias.alias_type='object_sid' and alias.normalized_value=any($2)
              and v.source_section='directory_accounts' and v.attributes_json#>>'{identity,kind}'='ad_user'
            """, ct, domain, accounts.Keys.ToArray());
        foreach (var match in matches.OfType<JsonObject>().GroupBy(row => row.Text("sid")))
        {
            if (match.Count() != 1 || !accounts.TryGetValue(match.Key, out var events)) continue;
            var account = match.Single();
            if (account.Text("name") is not { Length: > 0 } name || !Integer(account["entity_id"], out long entity)) continue;
            IReadOnlyList<IReadOnlyList<AccessResource>> resources = [[new("entity", entity) { DomainId = domain }]];
            if (!ResourceAccessDecisions.Capability(access, "field.identity_basic", resources).Allowed) continue;
            foreach (var (row, field) in events) row[field] = name;
        }
    }

    internal static bool CanReadExact(AccessDecision access, long domain, long server, string channel)
    {
        IReadOnlyList<IReadOnlyList<AccessResource>> resources = [[new("server", server), new("domain", domain), new("channel", Value: channel)]];
        return ResourceAccessDecisions.ReportAction(access, "events.explorer", "view", resources, new HashSet<string> { "security", "technical", "raw_evidence" }).Allowed
            && new[] { "field.security", "field.technical", "field.raw_evidence", "evidence.exact" }.All(cap => ResourceAccessDecisions.Capability(access.Capabilities, cap, resources).Allowed);
    }

    internal static JournalOptions? Options(ReportQueryContext c)
    {
        long? Id(string key) => c.Params[key] is null ? null : long.TryParse(c.Params[key]!.ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out long id) && id > 0
            ? id : throw new ReportRequestException("report_parameter_invalid:" + key);
        long? expand = Id("expand"), before = Id("before"), domain = Id("domain"), finding = Id("finding");
        long? eventCode = Id("event_code");
        string reason = c.Params.Text("failure_reason");
        if (eventCode > int.MaxValue) throw new ReportRequestException("report_parameter_invalid:event_code");
        string? computer = c.Params["computer"]?.ToString().Trim();
        string? sourceIp = c.Params["source_ip"]?.ToString().Trim();
        if (!string.IsNullOrEmpty(sourceIp))
        {
            bool ipv6 = sourceIp.Contains(':');
            if (sourceIp.Contains('%') || !IPAddress.TryParse(sourceIp, out var address) ||
                !ipv6 && sourceIp != address.ToString())
                throw new ReportRequestException("report_parameter_invalid:source_ip");
            sourceIp = (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
        }
        if (c.Action == "export" && (expand.HasValue || before.HasValue)) throw new ReportRequestException("report_parameter_invalid:expand");
        string view = c.Params.Text("view", "all"), result = c.Params.Text("result"), pivot = c.Params.Text("pivot");
        if (expand.HasValue && before.HasValue) throw new ReportRequestException("report_parameter_invalid:before");
        string? source = c.Params["source_instance_id"]?.GetValue<string>();
        if (source is not null && (!Guid.TryParseExact(source, "D", out var sourceId) || sourceId == Guid.Empty))
            throw new ReportRequestException("report_parameter_invalid:source_instance_id");
        if (source is not null) source = Guid.Parse(source).ToString("D");
        string? plugin = c.Params["source_plugin"]?.GetValue<string>();
        if (plugin is not null && (plugin != "sli.workstations" || source is null))
            throw new ReportRequestException("report_parameter_invalid:source_plugin");
        var part = c.Params.Text("journal_part") switch
        {
            "rows" => JournalPart.Rows,
            "summary" => JournalPart.Summary,
            "overview" => JournalPart.Overview,
            "overview_summary" => JournalPart.OverviewSummary,
            _ => JournalPart.Full,
        };
        if (part != JournalPart.Full && (c.Action != "view" || expand.HasValue || before.HasValue ||
            c.WorkstationServerId.HasValue || source is not null || part != JournalPart.Overview && c.Paging.Cursor is not null))
            throw new ReportRequestException("report_parameter_invalid:journal_part");
        if (finding.HasValue && (c.WorkstationServerId.HasValue || source is not null))
            throw new ReportRequestException("report_parameter_invalid:finding");
        bool defaultOverview = c.Action == "view" && view == "all" && !finding.HasValue && !expand.HasValue && !before.HasValue
            && c.WorkstationServerId is null && source is null && part is JournalPart.Overview or JournalPart.OverviewSummary
            && c.Params["hide_open_problem_evidence"] is null && c.Params.Text("q").Trim().Length == 0 && pivot.Length == 0
            && reason.Length == 0 && !eventCode.HasValue && string.IsNullOrEmpty(computer) && string.IsNullOrEmpty(sourceIp);
        if (part == JournalPart.OverviewSummary && !defaultOverview) throw new ReportRequestException("report_parameter_invalid:journal_part");
        bool interactive = reason.Length > 0 || defaultOverview || finding.HasValue || eventCode.HasValue || !string.IsNullOrEmpty(computer) || !string.IsNullOrEmpty(sourceIp) ||
            c.Params["hide_open_problem_evidence"] is not null || part != JournalPart.Full;
        bool useJournal = c.Params.Text("q").Trim().Length > 0 || interactive || source is not null || c.WorkstationServerId.HasValue || c.Params["collapse"] is not null || expand.HasValue || before.HasValue || result.Length > 0 ||
            pivot.Length > 0 || view is "groups" or "audit" or "failures" or "service";
        return useJournal || domain.HasValue
            ? new(useJournal && c.Action == "view" && c.Params.Text("collapse") != "off", expand, before, view, result, pivot, domain)
                {
                    ServerId = c.WorkstationServerId, SourceInstanceId = source, SourcePlugin = plugin, StationProgram = c.WorkstationProgram,
                    StationPageChannels = c.WorkstationPageChannels,
                    WorkstationFailures = c.WorkstationFailures,
                    SourceExport = c.Action == "export",
                    FailureReason = reason, EventCode = eventCode, Computer = string.IsNullOrEmpty(computer) ? null : computer,
                    SourceIp = string.IsNullOrEmpty(sourceIp) ? null : sourceIp,
                    IncludePeriodMetadata = interactive, Part = part,
                    Overview = defaultOverview ? new(c.Access, c.Params.Text("show_problem_attempts") == "on") : null,
                    HideOpenEvidenceFor = !finding.HasValue && c.Params.Text("hide_open_problem_evidence") == "on" ? c.Access : null,
                    PageOnly = c.WorkstationPageChannels is not null ||
                        c.Action == "view" && c.WorkstationServerId is null && source is null && before is null
                            && (!interactive || expand.HasValue || c.Paging.Cursor is not null || part == JournalPart.Rows),
                } : null;
    }

    internal static async Task<JournalOptions?> AuthorizeFindingAsync(ISemanticDatabase database, ReportQueryContext c,
        JournalOptions? options, CancellationToken ct)
    {
        if (options is null || c.Params["finding"] is null) return options;
        long id = long.Parse(c.Params["finding"]!.ToString(), CultureInfo.InvariantCulture);
        long[]? domains;
        try { domains = new ProblemAccess(c.Access).Scope("security.queue").Domains(); }
        catch (ProblemException e) { throw new ReportRequestException(e.Code, e.Status); }
        if (options.Domain is { } domain && domains is not null && !domains.Contains(domain))
            throw new ReportRequestException("report_row_not_found", 404);

        await using var db = await database.OpenAsync(false, ct);
        var membership = await db.QueryAsync($"""
            select id from findings_active findings where id=$1 and {ProblemLinkVisibility("$2")}
            """, ct, id, domains);
        if (membership.Count == 0) throw new ReportRequestException("report_row_not_found", 404);

        var origins = (await db.QueryAsync("""
            select server.id as server_id,server.domain_id,channel.value as channel
            from servers server cross join storage_v2_channel channel
            where ($1::bigint[] is null or server.domain_id=any($1))
              and ($2::bigint is null or server.domain_id=$2)
            """, ct, domains, options.Domain)).OfType<JsonObject>()
            .Where(row => CanReadExact(c.Access, row.Number("domain_id"), row.Number("server_id"), row.Text("channel")))
            .Select(row => FormattableString.Invariant($"{row.Number("server_id")}:{row.Text("channel")}")).ToArray();
        // The primary key leads with finding and time. Take the bookends
        // without counting or returning the intervening evidence records.
        var bounds = (await db.QueryAsync($"""
            select
                (select h.time_created_utc from finding_event_copies337 h
                 where h.finding_id=$1 and {JournalPage.FindingOrigin("$2")}
                 order by h.time_created_utc limit 1) as first_at,
                (select h.time_created_utc from finding_event_copies337 h
                 where h.finding_id=$1 and {JournalPage.FindingOrigin("$2")}
                 order by h.time_created_utc desc limit 1) as last_at
            """, ct, id, origins)).Single()!;
        var from = DateTimeOffset.TryParse(bounds["first_at"]?.ToString(), CultureInfo.InvariantCulture, out var first)
            ? first.ToUniversalTime() : c.RequestTime;
        var to = DateTimeOffset.TryParse(bounds["last_at"]?.ToString(), CultureInfo.InvariantCulture, out var last)
            ? last.ToUniversalTime().AddTicks(10) : from.AddSeconds(1);
        return options with { Finding = new(id, origins, from, to) };
    }

    private async Task LinkProblemsAsync(ReportQueryContext c, Dictionary<JsonObject, HashSet<long>> evidence, CancellationToken ct)
    {
        long[]? domains;
        try { domains = new ProblemAccess(c.Access).Scope("security.queue").Domains(); }
        catch (ProblemException) { return; }

        long[] ids = evidence.Values.SelectMany(group => group).Distinct().ToArray();
        await using var db = await database.OpenAsync(false, ct);
        var links = await db.QueryAsync(ProblemLinksSql, ct, ids, domains);
        var byId = links.OfType<JsonObject>().Where(link => Integer(link["event_db_id"], out _) && Integer(link["finding_id"], out _))
            .ToDictionary(link => link["event_db_id"]!.GetValue<long>(), link => (Id: link["finding_id"]!.GetValue<long>(), Priority: link["priority"]!.GetValue<int>()));
        foreach (var (row, group) in evidence)
        {
            var link = group.Where(byId.ContainsKey).Select(id => byId[id])
                .DefaultIfEmpty().MinBy(link => (link.Priority, -link.Id));
            if (link.Id > 0) row["journal_finding_id"] = link.Id;
        }
    }

    private async Task LinkCountedFindingsAsync(ReportQueryContext c, Dictionary<JsonObject, long> counted, CancellationToken ct)
    {
        long[]? domains;
        try { domains = new ProblemAccess(c.Access).Scope("security.queue").Domains(); }
        catch (ProblemException) { return; }

        await using var db = await database.OpenAsync(false, ct);
        var visible = await db.QueryAsync($"""
            select id from findings_active findings where id=any($1) and {ProblemLinkVisibility("$2")}
            """, ct, counted.Values.Distinct().ToArray(), domains);
        var ids = visible.OfType<JsonObject>().Select(row => row.Number("id")).ToHashSet();
        foreach (var (row, id) in counted)
            if (ids.Contains(id)) row["journal_finding_id"] = id;
    }

    internal static readonly string ProblemLinksSql = $"""
            with linked as materialized (
                select distinct event_db_id,finding_id from finding_event_details337 where event_db_id=any($1)
            ), visible_findings as materialized (
                select finding.*
                from (select distinct finding_id from linked) ids
                cross join lateral (
                    select findings.id,
                           case findings.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end as priority
                    from findings_active findings
                    where findings.id=ids.finding_id and {ProblemLinkVisibility("$2")}
                    offset 0
                ) finding
            )
            select distinct on (linked.event_db_id) linked.event_db_id,visible.id as finding_id,visible.priority
            from linked join visible_findings visible on visible.id=linked.finding_id
            order by linked.event_db_id,visible.priority,visible.id desc
            """;

    internal static string ProblemLinkVisibility(string domains) => $"""
        is_semantic_finding_published_v1(findings.id)
          and (findings.rule_code<>'semantic.qw.file-acl-broad-write' or semantic_finding_in_domains_v265(findings.id,null))
          and ({domains}::bigint[] is null or semantic_finding_in_domains_v265(findings.id,{domains}::bigint[]))
          and not ({ProblemRepository.Suppressed})
          and not exists(select 1 from semantic_suppressions risk where risk.finding_id=findings.id
              and risk.kind='risk_acceptance' and risk.state='active' and risk.expires_at>statement_timestamp())
        """;

    internal static long? DomainChangeDomain(AccessDecision access, JsonObject origin) =>
        origin.Text("server_role") == "domain_controller" && origin.Text("channel") == "Security" &&
        Integer(origin["event_id"], out long code) && code is > 0 and <= int.MaxValue && DomainChangeCodes.Contains((int)code) &&
        origin.Text("provider_name") == "Microsoft-Windows-Security-Auditing" &&
        Integer(origin["domain_id"], out long domain) && domain > 0 && Integer(origin["server_id"], out long server) && server > 0
        && AdReportEndpoints.Allowed(access, "security", domain) && SecurityChainScope.CanRead(access, domain, server, "Security") ? domain : null;
    internal static JsonObject Render(ReportQueryContext c, JsonObject raw, JsonObject[] rows)
    {
        string state = ReportResult.SourceState(raw.Text("state")); if (state == "ok" && rows.Length == 0) state = "empty";
        var result = ReportResult.Create(c.Definition.Key, state, new JsonArray(rows.Select(r => (JsonNode?)r.DeepClone()).ToArray()), raw["coverage"] as JsonObject,
            limitations: new JsonArray(new JsonObject { ["code"] = "no_risk_in_slice", ["text"] = "Оценка риска не входит в этот срез. Название показывается только при точном совпадении источника и разрешённом доступе к доказательству; неизвестный участник не восстанавливается." }));
        result["has_more"] = raw["has_more"]?.DeepClone() ?? JsonValue.Create(false); result["next_cursor"] = raw["next_cursor"]?.DeepClone();
        foreach (string field in new[] { "filtered_count", "journal_event_count", "journal_counts", "journal_facets", "journal_summary_pending", "journal_change_count", "histogram" })
            if (raw[field] is { } value) result[field] = value.DeepClone();
        result["window"] = new JsonObject { ["from_utc"] = c.Params["period"]!["from_utc"]!.DeepClone(), ["to_utc_exclusive"] = c.Params["period"]!["to_utc"]!.DeepClone() };
        return result;
    }
    static bool Integer(JsonNode? node, out long value)
    {
        value = 0;
        return node is JsonValue && node.GetValueKind() == JsonValueKind.Number
            && long.TryParse(node.ToJsonString(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
    }
    static (string Key, long EventId, string Channel)? Identity(JsonObject row) =>
        Integer(row["event_id"], out long eventId)
        && row["channel"] is JsonValue channel && channel.TryGetValue<string>(out var text) && !string.IsNullOrWhiteSpace(text)
        && (Integer(row["id"], out long id) && id > 0 ? id.ToString(CultureInfo.InvariantCulture) : DateTimeOffset.TryParse(row["day"]?.ToString(),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var day) && row["summary_key"]?.ToString() is { Length:64 } key && key.All(Uri.IsHexDigit) ? day.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture)+":"+key : null) is {} identity
            ? (identity, eventId, text) : null;

    internal static void Localize(JsonObject payload, bool english)
    {
        foreach (var row in payload.Objects("items"))
        {
            if (row["presentation_messages"] is not JsonObject messages) continue;
            foreach (string field in new[] { "title_text", "participant", "journal_account" })
            {
                if (messages[field] is not JsonObject envelope) continue;
                string code = envelope.Text("code");
                if (code == "events.catalog_title" && field == "title_text")
                    envelope["text"] = envelope["params"]?[english ? "en" : "ru"]?.DeepClone();
                else if (code is "events.unknown_type" or "events.participant_unknown" or "events.journal.audit_policy")
                    envelope["text"] = ReportResult.Message(code, english)["text"]!.DeepClone();
                else continue;
                row[field] = envelope["text"]?.DeepClone();
                if (field == "journal_account") row["participant"] = row[field]?.DeepClone();
            }
        }
    }
}
