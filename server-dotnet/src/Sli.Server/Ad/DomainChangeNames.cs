using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using Sli.Server.Access;
using EventsJournalReader = Sli.Server.Reporting.V2.EventsJournalReader;
using ISemanticDatabase = Sli.Server.Semantic.ISemanticDatabase;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class DomainChangeNames
{
    internal static string? Operation(string? value) => value switch
    {
        "%%14674" => "added",
        "%%14675" => "removed",
        _ => null,
    };

    internal static string? AttributeKey(string attribute) => attribute.ToLowerInvariant() switch
    {
        "ntsecuritydescriptor" => "permissions",
        "serviceprincipalname" => "service_principal_names",
        "msds-keycredentiallink" => "sign_in_keys",
        "sidhistory" => "sid_history",
        "member" => "members",
        "msds-allowedtoactonbehalfofotheridentity" or "msds-allowedtodelegateto" => "delegation",
        "pwdlastset" => "password_last_set",
        "scriptpath" => "script_path",
        "ms-mcs-admpwdexpirationtime" or "mslaps-passwordexpirationtime" => "laps_expiry",
        "versionnumber" => "version_number",
        "displayname" => "display_name",
        "description" => "description",
        "samaccountname" => "sam_account_name",
        "userprincipalname" => "user_principal_name",
        "useraccountcontrol" => "user_account_control",
        "grouptype" => "group_type",
        "gplink" => "gpo_links",
        "gpoptions" => "gpo_options",
        _ => null,
    };

    internal static string? DisplayText(string? value)
    {
        if (value is null) return null;
        string bounded = string.Concat(value.EnumerateRunes().Take(4096).Select(rune => rune.ToString()));
        string decoded = Regex.Replace(bounded, @"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))", match =>
        {
            if (match.Groups[1].Success)
                return ((char)int.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToString();
            int codePoint = int.Parse(match.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return Rune.TryCreate(codePoint, out var rune) ? rune.ToString() : "\uFFFD";
        });
        string result = string.Concat(decoded.EnumerateRunes().Where(rune => Rune.GetUnicodeCategory(rune)
            is not (UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator))
            .Take(512).Select(rune => rune.ToString())).Trim();
        return result is "" or "-" or "—" ? null : result;
    }

    internal static void AddDisplayName(JsonObject principal)
    {
        string? name = DisplayText(principal.Text("name"));
        if (name is null) return;
        var dn = Regex.Match(name, @"^\s*(?:CN|OU|DC)=((?:\\.|[^,\\])+)(?:,\s*(?:CN|OU|DC)=.+)?$", RegexOptions.IgnoreCase);
        if (dn.Success)
        {
            principal["distinguished_name"] = principal.Text("name");
            name = Regex.Replace(dn.Groups[1].Value, @"\\([,=+<>#;""\\ ])", "$1");
        }
        if (Guid.TryParse(name, out _))
        {
            principal["object_guid"] = name;
            return;
        }
        if (Regex.IsMatch(name, @"^(?:S-1-(?:\d+-)*\d+|%%\d+)$", RegexOptions.IgnoreCase)) return;
        if (name.All(c => c == '?') || name.Contains('\uFFFD') || Regex.IsMatch(name, @"^[Ïï]»¿|(?:[ÐÑ][\u0080-\u00bf\u2010-\u203f]){2}|[ÃÂ][\u0080-\u00bf]"))
        {
            principal["display_name_unreadable"] = true;
            return;
        }
        principal["display_name"] = name;
    }

    internal const string ObjectDn = """
        case when event.event_id in (5136,5137,5139,5141) then coalesce(
            nullif(nullif(event.method#>>'{$principals,ObjectDN}','-'),''),
            nullif(nullif(event.fields->>'ObjectDN','-'),''),
            nullif(nullif(event.fields->>'NewObjectDN','-'),'')) end
        """;
    // Keep the object GUID (event target) separate from the policy GUID (DN).
    // An empty CN still marks a template whose name was not retained.
    internal const string Projection = $$"""
        {{ObjectDn}} as directory_object,
        case when event.event_id in (5136,5137,5139,5141) then event.method#>>'{$gpo,ids,0}' end as policy_guid,
        case when event.event_id in (5136,5137,5139,5141) and (event.method ? '$template_cn'
             or event.method ? '$certificate_template' or lower(coalesce(nullif(nullif(event.method#>>'{$principals,ObjectClass}','-'),''),event.fields->>'ObjectClass'))='pkicertificatetemplate')
             then coalesce(event.method->>'$template_cn','') end as template_cn
        """;

    internal static async Task AddAsync(NpgsqlConnection db, AdReportRequest request, JsonObject[] rows,
        Dictionary<long, JsonObject> sources, CancellationToken ct)
    {
        long domain = request.Domain;
        string[] roles = ["actor", "affected_account", "member", "group"];
        var principals = rows.SelectMany(row => roles.Select(role => row[role])).OfType<JsonObject>().ToArray();
        foreach (var principal in principals) AddDisplayName(principal);
        if (request.IncludeChangeSnapshotValues)
        {
            var unnamed = principals.Where(principal => principal["display_name"] is null
                && principal.Int("entity_id") > 0 && principal.Text("sid") is not (null or "S-1-5-18"))
                .ToLookup(principal => principal.Int("entity_id"));
            if (unnamed.Count > 0)
            {
                var matches = await ReadAsync(db, """
                    select id, display_name from entities_v2 where domain_id=$1 and id=any($2)
                    """, ct, domain, unnamed.Select(group => group.Key).ToArray());
                foreach (var match in matches)
                {
                    var observed = Obj(new { name = match.Text("display_name") });
                    AddDisplayName(observed);
                    if (observed.Text("display_name") is not {} display) continue;
                    foreach (var principal in unnamed[match.Int("id")])
                    {
                        principal["display_name"] = display;
                        principal.Remove("display_name_unreadable");
                    }
                }
            }
        }

        var changes = rows.Where(row => AdSecurity.IsDirectoryChange(row.Int("event_id")))
            .Select(row => (Source: sources[row.Int("event_db_id")], Item: row["affected_account"]!.AsObject())).ToArray();
        await ResolveAsync(changes.Select(e => e.Source), domain, request.SecurityServers, request.IncludeChangeGpoNames,
            (sql, args) => ReadAsync(db, sql, ct, args));
        foreach (var (source, item) in changes)
        {
            if (source.Text("directory_display") is { } display) item["display_name"] = display;
            if (source["policy_guid"] is not null && item["distinguished_name"] is not null
                && source.Text("directory_target") is { } target && Guid.TryParse(target, out _))
                item["name"] = target;
        }

        if (request.IncludeChangeSnapshotValues)
            await DirectoryPermissions.AddAsync(db, domain, rows, sources, ct);

        if (!request.IncludeChangeGpoNames && !request.IncludeChangeSnapshotValues) return;
        var objects = changes.Where(change => change.Source["template_cn"] is null && change.Item["display_name"] is null)
            .Select(change => change.Item)
            .Where(principal => principal.Text("object_guid") is not null)
            .ToLookup(principal => Guid.Parse(principal.Text("object_guid")!).ToString("D"));
        if (objects.Count == 0) return;
        var names = await ReadAsync(db, """
            select alias.normalized_value as guid,min(entity.display_name) as name
            from ad_context_entity_aliases alias
            join entities_v2 entity on entity.id=alias.entity_id and entity.domain_id=alias.domain_id
            join storage_v2_entity_type kind on kind.id=entity.entity_type_id
                and (($3 and kind.value='gpo') or ($4 and kind.value in ('ad_user','user','group','ad_group')))
            where alias.domain_id=$1 and alias.alias_type='object_guid' and alias.normalized_value=any($2)
            group by alias.normalized_value having count(distinct entity.id)=1
            """, ct, domain, objects.Select(group => group.Key).ToArray(),
            request.IncludeChangeGpoNames, request.IncludeChangeSnapshotValues);
        foreach (var match in names)
            foreach (var principal in objects[match.Text("guid")!])
                if (DisplayText(match.Text("name")) is {} name && !Guid.TryParse(name, out _))
                    principal["display_name"] = name;
    }

    internal static async Task<List<(JsonObject Item, string Name)>> EventNamesAsync(ISemanticDatabase database, AccessDecision access,
        List<(JsonObject Source, JsonObject Item)> events, CancellationToken ct)
    {
        if (events.Count == 0) return [];
        var result = new List<(JsonObject, string)>();
        await using var db = await database.OpenAsync(false, ct);
        foreach (var group in events.GroupBy(e => e.Source.Int("domain_id")))
        {
            long domain = group.Key;
            var controllers = await db.QueryAsync("select id from servers where domain_id=$1 and role='domain_controller'", ct, domain);
            var allowed = controllers.Select(s => s.Int("id")).Where(server =>
                EventsJournalReader.CanReadExact(access, domain, server, "Security")
                && access.Capabilities.DecideForResourceGroups("events.view",
                    [[new("domain", domain), new("server", server), new("channel", Value: "Security")]]).Allowed).ToArray();
            bool snapshots = ResourceAccessDecisions.ReportAction(access, "ad.gpo.v2", "view", [[new("domain", domain)]],
                new HashSet<string> { "identity_basic" }).Allowed;
            var admitted = group.Where(e => allowed.Contains(e.Source.Int("server_id"))).ToArray();
            await ResolveAsync(admitted.Select(e => e.Source), domain, allowed, snapshots,
                async (sql, args) => (await db.QueryAsync(sql, ct, args)).OfType<JsonObject>().ToList());
            foreach (var (source, item) in admitted)
            {
                if (source.Text("directory_display") is { } name) result.Add((item, name));
                else if (source.Text("directory_object") is { } dn && source["template_cn"] is null)
                {
                    var principal = Obj(new { name = dn });
                    AddDisplayName(principal);
                    if (principal.Text("display_name") is { } display) result.Add((item, display));
                }
                else if (source.Text("directory_target") is { } target && Guid.TryParse(target, out _)) result.Add((item, target));
            }
        }
        return result;
    }

    private static async Task ResolveAsync(IEnumerable<JsonObject> changes, long domain,
        long[]? servers, bool snapshots, Func<string, object?[], Task<List<JsonObject>>> read)
    {
        static string? Key(string? value) => Guid.TryParse(value, out var id) && id != Guid.Empty ? id.ToString("D") : null;
        var objects = changes.Where(e => e["template_cn"] is not null || e["policy_guid"] is not null)
            .Select(e => (Item: e, Target: Key(e.Text("directory_target")), Policy: Key(e.Text("policy_guid")),
                Template: e.Text("template_cn"))).ToArray();
        if (objects.Length == 0) return;
        var targets = objects.Select(o => o.Target).OfType<string>().Distinct().ToArray();
        var observed = new Dictionary<(string Target, string? Policy), string>();
        // All three event kinds are individual facts, copied on admission even
        // while hot. Search retention independently of the visible page/window.
        if (targets.Length > 0)
        {
            var names = await read("""
                with names as (
                    select lower(btrim(e.target,'{}')) as target,e.method#>>'{$gpo,ids,0}' as policy,
                        case when e.method ? '$certificate_template' then e.method->>'$template_display'
                             when e.method->'$gpo' ? 'display_name' then e.method#>>'{$gpo,display_name}'
                             else e.fields->>'AttributeValue' end as name,
                        e.fields->>'OperationType'='%%14675' as removed,e.time_created_utc,e.event_id
                    from event_cold_facts e
                    join servers s on s.id=(e.method->>'$server_id')::bigint and s.domain_id=e.domain_id and s.role='domain_controller'
                    where e.domain_id=$1 and e.event_kind=5136 and ($3::bigint[] is null or s.id=any($3))
                      and e.method->>'$channel'='Security' and e.method->>'$provider'='Microsoft-Windows-Security-Auditing'
                      and (e.method ? '$certificate_template' or e.method ? '$gpo')
                      and lower(e.fields->>'AttributeLDAPDisplayName')='displayname'
                      and lower(btrim(e.target,'{}'))=any($2)
                )
                select distinct on (target,policy) target,policy,name from names
                where nullif(btrim(name),'') is not null and name not in ('-','—')
                order by target,policy,coalesce(removed,false),time_created_utc desc,event_id desc
                """, [domain, targets, servers]);
            foreach (var row in names)
                if (DisplayText(row.Text("name")) is { } name)
                    observed[(row.Text("target")!, Key(row.Text("policy")))] = name;
        }
        var missing = new Dictionary<string, List<JsonObject>>();
        foreach (var obj in objects)
        {
            string? display = obj.Target is null ? null : observed.GetValueOrDefault((obj.Target, obj.Policy));
            if ((display ?? obj.Template) is { } name) obj.Item["directory_display"] = name;
            else if (snapshots && obj.Policy is { } policy)
            {
                if (!missing.TryGetValue(policy, out var items)) missing[policy] = items = [];
                items.Add(obj.Item);
            }
        }
        if (missing.Count == 0) return;
        var policies = await read("""
            select distinct on (guid) guid,policy->>'display_name' as name
            from gpo_report_v2_source_snapshots snapshot
            cross join lateral jsonb_array_elements(snapshot.payload_json->'gpos') policy
            cross join lateral (select lower(btrim(policy->>'guid','{}')) as guid) identity
            where snapshot.domain_id=$1 and snapshot.import_status='completed' and snapshot.collection_status<>'failed'
              and snapshot.schema_version='sli.ad-gpo.snapshot/1.0' and guid=any($2)
              and nullif(btrim(policy->>'display_name'),'') is not null
            order by guid,snapshot.source_completed_at_utc desc,snapshot.source_run_id desc
            """, [domain, missing.Keys.ToArray()]);
        foreach (var row in policies)
            if (DisplayText(row.Text("name")) is { } name && !Guid.TryParse(name, out _))
                foreach (var item in missing[row.Text("guid")!]) item["directory_display"] = name;
    }
}
