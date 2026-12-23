using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Entities;
using Sli.Server.Storage.EventReports;
using Sli.Server.Storage.Lifecycle;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class AdSnapshotChanges
{
    static readonly JsonObject UserFields=AdV2Store.Resource("user-change-fields");
    internal static List<JsonObject> CompareUsers(JsonObject current,JsonObject previous)
    {
        string Key(JsonObject u)=>u.Text("objectGuid")??u.Text("sid")??u.Text("id")??"None";
        var before=previous["users"]!.AsArray().OfType<JsonObject>().ToDictionary(Key);var after=current["users"]!.AsArray().OfType<JsonObject>().ToDictionary(Key);var rows=new List<JsonObject>();
        void Push(JsonObject user,string kind,string label,string field,JsonNode? old,JsonNode? value,string group,string note="")
        {rows.Add(new JsonObject{["user_id"]=user["id"]?.DeepClone(),["entity_id"]=user["entityId"]?.DeepClone(),["display_name"]=user["displayName"]?.DeepClone()??user["name"]?.DeepClone(),["sam"]=user["samAccountName"]?.DeepClone(),["type"]=kind,["label"]=label,["field"]=field,["before"]=old?.DeepClone(),["after"]=value?.DeepClone(),["change_group"]=UserFields["groups"]?[group]?.DeepClone()??JsonValue.Create(group),["note"]=note});}
        foreach(var(key,user)in after)if(!before.ContainsKey(key))Push(user,"new_object","Новый объект","object",null,JsonValue.Create("Присутствует в текущем снимке"),"lifecycle");
        foreach(var(key,user)in before)if(!after.ContainsKey(key))Push(user,"missing_current","Отсутствует в текущем снимке","object",JsonValue.Create("Присутствовал в предыдущем"),null,"lifecycle","Причина не установлена: объект мог быть удалён, выйти из SearchBase или не попасть в неполный сбор.");
        Dictionary<string,string> Ids(JsonNode? value)
        {
            var map=new Dictionary<string,string>();foreach(var item in value is JsonArray array?array:value is null?new JsonArray():new JsonArray(value.DeepClone()))
                if(item is JsonObject obj)map[obj.Text("id")??obj.Text("sid")??obj.Text("distinguishedName")??"None"]=obj.Text("name")??obj.Text("id")??"None";else map[item?.ToString()??"None"]=item?.ToString()??"None";return map;
        }
        foreach(var(key,user)in after)
        {
            if(!before.TryGetValue(key,out var old))continue;
            foreach(var(field,kind,label,group)in new[]{("enabled","enabled_changed","Enabled","identity"),("lockedOut","locked_changed","LockedOut","authentication")})
            {string a=AdInventoryRows.Bool(old[field])==true?"True":"False",b=AdInventoryRows.Bool(user[field])==true?"True":"False";if(a!=b)Push(user,kind,$"{label}: {a} → {b}",field,JsonValue.Create(a),JsonValue.Create(b),group);}
            foreach(var entry in UserFields["fields"]!.AsArray())
            {string field=entry![0]!.ToString();if(!JsonNode.DeepEquals(old[field],user[field]))Push(user,field+"_changed",entry[1]!.ToString(),field,old[field],user[field],entry[2]!.ToString());}
            string? aManager=old["manager"]?.Text("distinguishedName")??old["manager"]?.Text("name"),bManager=user["manager"]?.Text("distinguishedName")??user["manager"]?.Text("name");
            if(aManager!=bManager)Push(user,"manager_changed","Руководитель","manager",JsonValue.Create(old["manager"]?.Text("name")??aManager),JsonValue.Create(user["manager"]?.Text("name")??bManager),"organization");
            foreach(var(relation,added,removed)in new[]{("direct","Добавлено прямое членство","Удалено прямое членство"),("effective","Добавлено эффективное членство","Удалено эффективное членство")})
            {var a=Ids(old["memberships"]?[relation]);var b=Ids(user["memberships"]?[relation]);foreach(string id in b.Keys.Except(a.Keys).Order(StringComparer.Ordinal))Push(user,relation+"_group_added",added,b[id],null,JsonValue.Create(b[id]),"groups");foreach(string id in a.Keys.Except(b.Keys).Order(StringComparer.Ordinal))Push(user,relation+"_group_removed",removed,a[id],JsonValue.Create(a[id]),null,"groups");}
            var aPrimary=Ids(old["memberships"]?["primary"]);var bPrimary=Ids(user["memberships"]?["primary"]);
            if(!aPrimary.Keys.ToHashSet().SetEquals(bPrimary.Keys))Push(user,"primary_group_changed","Изменена основная группа","primaryGroupID",JsonValue.Create(aPrimary.Values.FirstOrDefault()),JsonValue.Create(bPrimary.Values.FirstOrDefault()),"groups");
            foreach(string name in (old["sourceStates"] as JsonObject??new()).Select(p=>p.Key).Union((user["sourceStates"] as JsonObject??new()).Select(p=>p.Key)).Order(StringComparer.Ordinal))
                if(old["sourceStates"]?[name]?.Text("status")!=user["sourceStates"]?[name]?.Text("status"))Push(user,"source_status_changed","Состояние источника",name,old["sourceStates"]?[name]?["status"],user["sourceStates"]?[name]?["status"],"quality");
        }
        return rows;
    }
    internal static List<JsonObject> CompareComputers(JsonObject current,JsonObject previous,long domain,string? name,DateTimeOffset at)
    {
        Dictionary<string,JsonObject> Objects(JsonObject source)=>source["objects"]!.AsArray().OfType<JsonObject>().Where(r=>r.Text("objectGuid") is not null).ToDictionary(r=>r.Text("objectGuid")!,r=>AdComputerPosture.ReviewObject(r,at));
        var before=Objects(previous);var after=Objects(current);var rows=new List<JsonObject>();
        foreach(string guid in before.Keys.Union(after.Keys).Order(StringComparer.Ordinal))
        {
            before.TryGetValue(guid,out var old);after.TryGetValue(guid,out var value);var obj=value??old!;
            void Push(string kind,string field,JsonNode? a,JsonNode? b)
            {var row=(JsonObject)obj.DeepClone();row["row_id"]=$"{domain}:{guid}:{kind}:{field}";row["domain_id"]=domain;row["domain_name"]=name;row["change_type"]=kind;row["field"]=field;row["before"]=a?.DeepClone();row["after"]=b?.DeepClone();row["observed_at_utc"]=AdInventoryRows.PythonIso(at);row["actor"]=null;row["account_state"]=AdInventoryRows.Bool(obj["enabled"]) switch{true=>"enabled",false=>"disabled",_=>"unknown"};rows.Add(row);}
            if(old is null||value is null){Push(value is null?"missing_current":"new_object","presence",JsonValue.Create(old is not null),JsonValue.Create(value is not null));continue;}
            foreach(var(field,kind)in new[]{("enabled","enabled_changed"),("ou_path","ou_changed"),("operating_system","os_changed"),("computer_type","classification_changed"),("laps_password_expiration_utc","laps_changed")})if(old[field] is not null&&value[field] is not null&&!JsonNode.DeepEquals(old[field],value[field]))Push(kind,field,old[field],value[field]);
            foreach(string field in new[]{"unconstrained","constrained","resource_based"})if(AdInventoryRows.Bool(old["delegation"]?[field]) is {} a&&AdInventoryRows.Bool(value["delegation"]?[field]) is {} b&&a!=b)Push("delegation_changed",field,JsonValue.Create(a),JsonValue.Create(b));
        }
        return rows;
    }
    static readonly JsonObject FieldCategories=AdV2Store.Resource("user-field-categories");
    static bool Visible(JsonObject row,Func<IEnumerable<string>,bool> fields)
    {
        string type=row.Text("type")??"",field=row.Text("field")??"";
        if(type is "source_status_changed")return fields(["identity_basic","technical","security","privilege","contact","hr"])||
            fields(["security"])&&field is "directory" or "exact_last_logon" or "password_last_set" or "last_logon_timestamp";
        if(type.StartsWith("direct_group_",StringComparison.Ordinal)||type.StartsWith("effective_group_",StringComparison.Ordinal)||type=="primary_group_changed")return fields(["privilege"]);
        return FieldCategories.All(p=>fields([p.Key])||!p.Value!.AsArray().Any(k=>k!.ToString()==field));
    }
    internal static bool Comparable(JsonObject current, JsonObject previous, bool users)
    {
        // The caller binds the domain and family. Collector updates do not change the population.
        string collection = users ? "users" : "objects";
        return current[collection] is JsonArray && previous[collection] is JsonArray
            && current["metadata"] is JsonObject now && previous["metadata"] is JsonObject prior
            && previous.Text("schema_version") == current.Text("schema_version")
            && prior.Text("schema_version") == now.Text("schema_version")
            && prior.Text("contract_id") == now.Text("contract_id")
            && string.Equals(prior.Text("search_base"), now.Text("search_base"), StringComparison.OrdinalIgnoreCase);
    }

    static async Task<JsonObject?> LoadSnapshot(NpgsqlConnection db, long domain, string manifest, string family, CancellationToken ct)
    {
        bool users = family == "users_v2";
        string table = users ? "users_report_v2_snapshots" : "computers_v6_source_snapshots";
        string id = users ? "snapshot_id" : "snapshot_uuid";
        var rows = await AdJson.ReadAsync(db, $"""
            select snap.payload_json::text as payload, encode(s.payload_sha256,'hex') as hash
            from ad_snapshot_manifest_sources s
            join {table} snap on snap.domain_id=$1 and snap.{id}::text=s.source_id and snap.payload_sha256=s.payload_sha256
            where s.manifest_id=$2 and s.family=$3
            """, ct, domain, Guid.Parse(manifest), family);
        if (rows.SingleOrDefault()?.Text("payload") is not {} text) return null;
        var snapshot = JsonNode.Parse(text)!.AsObject();
        if (AdJobPlugin.Digest(snapshot) != rows[0].Text("hash")) throw new InvalidDataException("ad_snapshot_hash_mismatch");
        return snapshot;
    }

    // Select neighbours before applying the window. The first observation can have a
    // predecessor outside the window. Confirmations survive expiry of the raw snapshots.
    static Task<List<JsonObject>> Pairs(NpgsqlConnection db, long domain, string family, AdPeriod period, CancellationToken ct)
        => AdJson.ReadAsync(db, """
            with live as (
                select m.manifest_id, s.observed_at_utc, s.source_state,
                    lag(m.manifest_id) over slots as prior_id,
                    lag(s.observed_at_utc) over slots as prior_at,
                    lag(s.source_state) over slots as prior_state
                from ad_snapshot_manifests m
                left join ad_snapshot_manifest_sources s on s.manifest_id=m.manifest_id and s.family=$2
                where m.domain_id=$1
                window slots as (order by m.slot_start_utc,m.manifest_id)
            ), retained as (
                select manifest_id,previous_manifest_id,coalesce(family_coverage_state,coverage_state) as coverage_state,observed_at,batch_id
                from ad_snapshot_history_confirmations
                where domain_id=$1 and family=$2 and previous_manifest_id is not null
            )
            select coalesce(l.manifest_id,h.manifest_id)::text as manifest_id,
                l.observed_at_utc,l.source_state,case when h.previous_manifest_id is not null and not exists (
                    select from ad_snapshot_manifests prior where prior.manifest_id=h.previous_manifest_id
                ) then null else l.prior_id::text end as prior_id,l.prior_at,l.prior_state,
                h.previous_manifest_id::text as published_prior,h.coverage_state
            from live l full join retained h using(manifest_id)
            where (l.observed_at_utc >= $3 and l.observed_at_utc < $4)
               or (l.manifest_id is null and exists (
                   select 1 from ad_snapshot_change_history header
                   where header.manifest_id=h.manifest_id and header.domain_id=$1 and header.family=$2
                     and header.batch_id=h.batch_id and header.observed_at=h.observed_at and header.record_kind='changes_header'
                     and (header.payload_json::jsonb->>'to_utc' is null
                          or (header.payload_json::jsonb->>'to_utc')::timestamptz >= $3
                         and (header.payload_json::jsonb->>'to_utc')::timestamptz < $4)
               ))
            order by l.observed_at_utc desc nulls last,manifest_id
            """, ct, domain, family, period.Start, period.End);

    public static async Task<JsonObject> ReadAsync(NpgsqlConnection db,AdV2Request request,List<JsonObject> sources,Func<IEnumerable<string>,bool> fields,CancellationToken ct,IConfiguration? config=null)
    {
        bool users=request.Key=="ad.users.v2";var changes=new List<JsonObject>();var missing=new List<string>();bool partial=false;
        Guid? computer = null;
        if (!users && request.Params.Text("object_guid") is {} rawGuid)
            computer = Guid.TryParse(rawGuid, out var guid) ? guid : throw new AdInputException("report_parameter_invalid:object_guid");
        var end = AdInventoryRows.Date(request.Params["period"]?["to_utc"]) ?? DateTimeOffset.UtcNow;
        var start = AdInventoryRows.Date(request.Params["period"]?["from_utc"]) ?? end.AddDays(users ? -7 : -30);
        var period = new AdPeriod(start, end);
        string family = users ? "users_v2" : "computers_v6";
        bool readStored = config is not null && SnapshotChangeStore.PostgresReads(config);
        foreach(var source in sources)
        {
            if (computer is {} target && request.Action == "view" && source["snapshot"]?["objects"] is JsonArray currentObjects)
            {
                var account = currentObjects.OfType<JsonObject>()
                    .FirstOrDefault(row => Guid.TryParse(row.Text("objectGuid"), out var candidate) && candidate == target);
                long domain = source.Int("domain_id");
                if (account?.Text("sid") is {} sid)
                    changes.AddRange(await ComputerMembershipAsync(db, request, target, account, sid, domain, period, ct, config));
                if (account?.Text("dnsHostName") is { Length: > 0 } hostname)
                    changes.AddRange(await ComputerHostChangesAsync(db, request.Access, target, hostname, domain, period, ct, config));
            }
            long domainId = source.Int("domain_id");
            var pairs = await Pairs(db, domainId, family, period, ct);
            bool compared = false, unavailable = false;
            string? cachedId = source.Text("manifest_id");
            JsonObject? cached = source["snapshot"] as JsonObject;
            foreach (var pair in pairs)
            {
                string id = pair.Text("manifest_id")!;
                string? priorId = pair.Text("prior_id");
                var at = AdInventoryRows.Date(pair["observed_at_utc"]);
                var previousAt = AdInventoryRows.Date(pair["prior_at"]);
                if (priorId is not null && (previousAt is null || previousAt >= at)) { unavailable = true; continue; }
                var stored = readStored ? await SnapshotChangeStore.DisplayAsync(db, Guid.Parse(id), domainId, family, ct) : null;
                if (stored is not null && pair.Text("published_prior") is {} predecessor && priorId is not null && priorId != predecessor)
                    stored = null;
                at ??= AdInventoryRows.Date(stored?.Header["to_utc"]) ?? AdInventoryRows.Date(stored?.Items.FirstOrDefault()?["observed_at_utc"]);
                if (at is null || at < start || at >= end) continue;
                bool? compatible = AdInventoryRows.Bool(stored?.Header["comparable"]);
                if (compatible == false) { unavailable = true; continue; }

                List<JsonObject> items;
                if (stored is {} set && (compatible == true || priorId is null && pair.Text("published_prior") is not null))
                    items = set.Items;
                else
                {
                    // Pending publication or a legacy header with no compatibility decision.
                    if (priorId is null) { unavailable = true; continue; }
                    var now = id == cachedId ? cached : await LoadSnapshot(db, domainId, id, family, ct);
                    var prior = await LoadSnapshot(db, domainId, priorId, family, ct);
                    cached = prior;
                    cachedId = priorId;
                    if (now is null || prior is null || !Comparable(now, prior, users)) { unavailable = true; continue; }
                    if (stored is {} legacy) items = legacy.Items;
                    else if (users)
                    {
                        if (!fields(["identity_basic", "technical", "security", "privilege", "contact", "hr"]))
                        {
                            var redact = AdInventoryRows.UserRedactor(fields);
                            now = now.DeepClone().AsObject();
                            prior = prior.DeepClone().AsObject();
                            foreach (var snapshot in new[] { now, prior })
                                foreach (var user in snapshot["users"]!.AsArray().OfType<JsonObject>()) redact(user);
                        }
                        items = CompareUsers(now, prior).Select(SnapshotChangeStore.DisplayItem).ToList();
                    }
                    else items = CompareComputers(now, prior, domainId, source.Text("fqdn"), at.Value)
                        .Select(SnapshotChangeStore.DisplayItem).ToList();
                }

                compared = true;
                partial |= priorId is null ? pair.Text("coverage_state") != "complete"
                    : pair.Text("source_state") != "complete" || pair.Text("prior_state") != "complete";
                foreach (var row in items.Where(r => !users || Visible(r, fields)))
                {
                    row["domain_id"] = source["domain_id"]!.DeepClone();
                    row["domain_name"] = source.Text("fqdn");
                    row["observed_at_utc"] = Iso(at.Value);
                    if (!users) row["row_id"] = id + ":" + row.Text("row_id");
                    changes.Add(row);
                }
            }
            if (!compared && (unavailable || source["snapshot"] is null || source["observed_at_utc"] is null))
                missing.Add(source.Text("fqdn") ?? domainId.ToString());
        }
        if (computer is {} selected)
            changes = changes.Where(row => Guid.TryParse(row.Text("object_guid"), out var candidate) && candidate == selected).ToList();
        string? q=request.Params.Text("q");if(q is not null)changes=changes.Where(r=>new[]{"display_name","sam","domain_name","computer_type","operating_system","ou_path"}.Any(k=>r.Text(k)?.Contains(q,StringComparison.OrdinalIgnoreCase)==true)).ToList();
        bool noPair = missing.Count == sources.Count && changes.Count == 0;
        bool hasSnapshot = sources.Any(s => s["snapshot"] is JsonObject);
        string state = noPair && !hasSnapshot ? "not_collected" : partial || missing.Count > 0 ? "partial"
            : sources.Any(s=>AdInventoryRows.Date(s["observed_at_utc"])<DateTimeOffset.UtcNow.AddDays(-1)) ? "stale" : changes.Count>0 ? "ok" : "empty";
        var coverage=AdV2Store.Coverage(sources);
        coverage["comparison_missing_domains"]=Array(missing);
        coverage["history_mode"]="period_compatible_pairs";
        if (noPair) coverage["reason"] = hasSnapshot ? "history_missing" : "snapshot_history_not_collected";
        changes = changes.OrderByDescending(r => r.Time("observed_at_utc"))
            .ThenByDescending(r => r.Text("row_id"), StringComparer.Ordinal).ToList();
        var result = AdV2Store.Result(request.Key, state, coverage: coverage);
        result["window"] = period.Bounds;
        result["window"]!["to_utc"] = Iso(end);
        if (users) AdV2Store.Page(result, request, changes);
        else
        {
            int offset=0;
            if(request.Cursor is {} cursor){int index=changes.FindIndex(r=>r.Text("row_id")==cursor);if(index<0)throw new AdInputException("computer_changes_cursor_invalid");offset=index+1;}
            var page=changes.Skip(offset).Take(request.Limit).ToArray();bool more=offset+page.Length<changes.Count;result["items"]=Array(page);result["filtered_count"]=changes.Count;result["has_more"]=more;result["next_cursor"]=more?page[^1].Text("row_id"):null;
        }
        if (noPair) result["filtered_count"] = null;
        result["collections"]!["changes"]=result["items"]!.DeepClone();return result;
    }

    internal static async Task<IEnumerable<JsonObject>> ComputerHostChangesAsync(NpgsqlConnection db, AccessDecision? access,
        Guid computer, string hostname, long domain, AdPeriod period, CancellationToken ct, IConfiguration? config)
    {
        if (access is null) return [];
        var controllers = await AdJson.ReadAsync(db, """
            select id from servers where domain_id=$1 and role='domain_controller'
                and (lower(trim(trailing '.' from fqdn))=$2 or lower(trim(trailing '.' from hostname))=$2)
            limit 2
            """, ct, domain, hostname.Trim().TrimEnd('.').ToLowerInvariant());
        if (controllers.Count != 1) return [];
        long server = controllers[0].Int("id");
        var channels = new[] { "Security", "System" }.Where(channel =>
        {
            IReadOnlyList<IReadOnlyList<AccessResource>> resources = [[new("server", server), new("domain", domain), new("channel", Value: channel)]];
            return ResourceAccessDecisions.ReportAction(access, "events.explorer", "view", resources, new HashSet<string> { "security", "technical" }).Allowed
                && ResourceAccessDecisions.Capability(access.Capabilities, "events.view", resources).Allowed;
        }).ToArray();
        if (channels.Length == 0) return [];
        bool ownActions = (await AdJson.ReadAsync(db,
            "select to_regprocedure('public.sli_service_install421(bigint,timestamptz)') is not null as available", ct))
            .Single()["available"]!.GetValue<bool>();
        string excludeAgent = ownActions
            ? "and case when event_id in (4697,7045) then public.sli_service_install421(id,time_created_utc) is null else true end"
            : "";
        string source = EntityShortSql.Source("$6", daily: false);
        var events = await AdJson.ReadAsync(db, $"""
            with short_events as ({source})
            select id,event_id,time_created_utc,
                left(nullif(fields->>'ServiceName',''),256) as service_name,
                left(nullif(fields->>'TaskName',''),256) as task_name,
                case when channel='Security' then left(nullif(method->'$principals'->>'SubjectUserName',''),256) end as initiator
            from short_events
            where domain_id=$1 and server_id=$2 and channel=any($3) and time_created_utc>=$4 and time_created_utc<$5
                and ((event_id=7045 and channel='System' and provider_name='Service Control Manager')
                  or (event_id in (4697,4698,4699,4700,4701,4702) and channel='Security'
                      and provider_name='Microsoft-Windows-Security-Auditing'))
                {excludeAgent}
            order by time_created_utc desc,id desc
            """, ct, domain, server, channels, period.Start, period.End, EventReadService.ShortBoundary(config));
        return events.Select(row => Obj(new
        {
            row_id = $"{domain}:{computer}:host:{row.Int("id")}",
            object_guid = computer.ToString(),
            display_name = hostname,
            domain_id = domain,
            change_type = "host_event",
            event_id = row.Int("event_id"),
            observed_at_utc = Iso(row.Time("time_created_utc")),
            actor = row.Text("initiator"),
            host_object = row.Text("service_name") ?? row.Text("task_name"),
            source_event_id = row.Int("id"),
        }));
    }

    static async Task<List<JsonObject>> ComputerMembershipAsync(NpgsqlConnection db, AdV2Request request, Guid computer,
        JsonObject account, string sid, long domain, AdPeriod period, CancellationToken ct, IConfiguration? config)
    {
        if (request.Access is not {} access) return [];
        var controllers = await AdJson.ReadAsync(db, "select id from servers where domain_id=$1 and role='domain_controller'", ct, domain);
        var servers = controllers.Select(row => row.Int("id")).Where(server =>
        {
            IReadOnlyList<IReadOnlyList<AccessResource>> resources = [[new("server", server), new("domain", domain), new("channel", Value: "Security")]];
            return ResourceAccessDecisions.ReportAction(access, "events.explorer", "view", resources, new HashSet<string> { "security", "technical" }).Allowed
                && ResourceAccessDecisions.Capability(access.Capabilities, "events.view", resources).Allowed;
        }).ToArray();
        if (servers.Length == 0) return [];
        int[] eventIds = [4728, 4729, 4732, 4733, 4756, 4757];
        var events = await AdJson.ReadAsync(db, AdAccountEvents.Source(config, daily: false) + """
            select event_db_id, event_id, time_created_utc,
                   coalesce(nullif(fields->>'TargetUserName',''), case when target not ilike 'S-1-%' then target end) as group_name,
                   coalesce(nullif(fields->>'SubjectUserName',''), case when actor not ilike 'S-1-%' then actor end) as initiator
            from account_events
            where event_id=any($1) and time_created_utc>=$2 and time_created_utc<$3 and domain_id=$4
              and membership_member_sid=$5 and server_id=any($6)
            order by time_created_utc desc, event_db_id desc
            limit 200
            """, ct, eventIds, period.Start, period.End, domain, sid, servers);
        return events.Select(row => Obj(new
        {
            row_id = $"{domain}:{computer}:membership:{row.Int("event_db_id")}",
            object_guid = computer.ToString(),
            display_name = account.Text("name"),
            domain_id = domain,
            change_type = row.Int("event_id") is 4728 or 4732 or 4756 ? "membership_added" : "membership_removed",
            observed_at_utc = Iso(row.Time("time_created_utc")),
            actor = row.Text("initiator"),
            group_name = row.Text("group_name"),
            source_event_id = row.Int("event_db_id"),
        })).ToList();
    }
}
