using System.Buffers;
using System.Data;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Caching.Memory;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Sli.Server.Storage.EventReports;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

public sealed class AdV2Store(IPostgresConnectionFactory connections, IConfiguration configuration) : IAdV2Store
{
    internal static JsonObject Resource(string name) => JsonNode.Parse(new StreamReader(typeof(AdV2Store).Assembly.GetManifestResourceStream("Sli.Server.Ad." + name + ".json")!).ReadToEnd())!.AsObject();
    static readonly JsonObject Messages = Resource("state-messages");
    internal const long VerifiedSnapshotCacheLimitBytes = 64L * 1024 * 1024;
    private static readonly MemoryCache VerifiedSnapshots = new(new MemoryCacheOptions { SizeLimit = VerifiedSnapshotCacheLimitBytes });
    private readonly record struct SnapshotCacheKey(string Family, long Domain, string? ExpectedDigest, string RawSha256);
    internal static readonly AsyncLocal<Action<bool>?> SnapshotCacheObserver = new();
    public async Task<IReadOnlyList<JsonObject>> DomainsAsync(DomainGrant grant, CancellationToken ct)
    {
        await using var db = await connections.OpenAsync(ct);
        return await AdJson.ReadAsync(db, """
            with effective as (select d.id from domains d
                left join lateral(select max(observed_at_utc) as stamp from ad_context_runs where domain_id=d.id and status='completed' and observed_at_utc<=now()) o on true
                where not d.is_archived and (lower(d.fqdn)=lower((select value from platform_settings where key='reports.domain_fqdn')) or o.stamp is not null)
                order by (lower(d.fqdn)=lower((select value from platform_settings where key='reports.domain_fqdn'))) desc nulls last,o.stamp desc nulls last,d.id limit 1)
            select d.id,d.fqdn as display_name,d.is_archived,observed.observed_at_utc,
                   lower(d.fqdn)=lower((select value from platform_settings where key='reports.domain_fqdn')) as is_preferred,
                   d.id=(select id from effective) as is_report_domain,(select id from effective) as report_domain_id
            from domains d left join lateral(select max(observed_at_utc) as observed_at_utc from ad_context_runs where domain_id=d.id and status='completed') observed on true
            where ($1 or d.id=any($2)) order by d.fqdn,d.id
            """, ct, grant.Kind == DomainGrantKind.All, grant.DomainIds.ToArray());
    }
    internal static JsonObject Result(string key, string state, IEnumerable<JsonObject>? items = null, JsonObject? coverage = null)
    {
        coverage ??= new(); string reason = state switch { "ok" => "query_completed", "empty" => "query_completed_zero_rows", "not_collected" => "collection_not_confirmed", "partial" => "coverage_incomplete", "stale" => "freshness_exceeded", "processing" => "import_or_projection_pending", "denied" => "access_denied", _ => "source_or_storage_error" };
        return new JsonObject { ["contract_id"] = "sli.report-result.v2", ["report_key"] = key, ["state"] = state, ["state_message"] = Messages[state]!.DeepClone(),
            ["state_details"] = Obj(new { reason = coverage.Text("reason") ?? reason, source = coverage["source"]?.DeepClone(), stage = coverage.Text("stage") ?? "query", limitations = new object[0], missing_sources = new object[0], missing_domains = new object[0], observed_at_utc = coverage["observed_at_utc"]?.DeepClone(), stale_since_utc = (string?)null, source_issues = new object[0] }),
            ["items"] = Array(items ?? []), ["has_more"] = false, ["next_cursor"] = null, ["filtered_count"] = null, ["metrics"] = new JsonArray(), ["series"] = new JsonObject(), ["coverage"] = coverage, ["filter_options"] = new JsonObject(), ["limitations"] = new JsonArray(), ["window"] = new JsonObject(), ["collections"] = new JsonObject() };
    }
    public async Task<JsonObject> ReadAsync(AdV2Request request, Func<IEnumerable<string>, bool> fields, CancellationToken ct)
    {
        if (request.Key == "ad.infrastructure" && !fields(AdV2Endpoints.Strings(AdV2Endpoints.Definitions[request.Key]!["required_fields"])))
            return Result(request.Key, "denied");
        bool checks=request.Tab=="checks"&&request.Key is "ad.users.v2" or "ad.computers.v6";
        if(checks&&!fields(AdV2Endpoints.Strings(AdV2Endpoints.Definitions[request.Key]!["view_fields"]!["checks"])))return Result(request.Key,"denied");
        try{return await ReadCoreAsync(request,fields,ct);}
        catch(Exception error)when(checks&&error is NpgsqlException or IOException or InvalidDataException or InvalidOperationException or System.Text.Json.JsonException or FormatException)
        {return Result(request.Key,"error",coverage:Obj(new{reason="ad_review_unavailable"}));}
        catch(PostgresException error) when (request.Key == "ad.users.v2" && request.Tab == "disabled_active"
            && error.SqlState is "42P01" or "42703" or "42501")
        {return Result(request.Key,"error",coverage:Obj(new{reason="activity_unavailable"}));}
    }
    async Task<JsonObject> ReadCoreAsync(AdV2Request request, Func<IEnumerable<string>, bool> fields, CancellationToken ct)
    {
        if (request.Domains.Length == 0 && request.WorkgroupDomains.Length == 0) return Empty(request);
        await using var db = await connections.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);
        await using (var command = new NpgsqlCommand("set transaction read only", db, tx)) await command.ExecuteNonQueryAsync(ct);
        JsonObject result;
        if (request.Key == "ad.infrastructure") result = request.Tab switch
        {
            "controls" when request.Action == "detail" => await AdParameterHistory.DetailAsync(db, request, ct),
            "parameter_changes"=>await AdParameterHistory.ChangesAsync(db,request,ct),
            _=>await Infrastructure(db,request,fields,ct)
        };
        else if (request.Key == "ad.new-logon-pairs") result = await AdLogonPairs.ReadAsync(db, request, configuration, ct);
        else if (request.Key == "ad.computer-logons")
        {
            var computers = request.Domains.Length == 0 ? [] : await Snapshots(db, "computers_v6", request.Domains, ct, computerDirectoryFacts: true);
            var users = request.Domains.Length == 0 ? [] : await Snapshots(db, "users_v2", request.Domains, ct);
            result = await AdLogonReports.ReadStoredAsync(db, request, computers, users, ct, EventReadService.ShortBoundary(configuration));
        }
        else if (request.Key == "ad.users.v2" && request.Tab == "disabled_active")
            result = await AdDisabledAccountActivity.QueryAsync(db, request, fields, ct, configuration);
        else
        {
            bool users = request.Key == "ad.users.v2";
            var sources = await Snapshots(db, users ? "users_v2" : "computers_v6", request.Domains, ct,
                computerDirectoryFacts: request.Key == "ad.computers.v6" && request.Tab != "changes");
            if (users && request.Action == "detail") result = await AdUserCard.ReadAsync(db, request, sources, fields, configuration, ct);
            else if(users&&request.Tab=="temporary_memberships") result=await AdUsersActivity.QueryAsync(db,request,sources,fields,ct,configuration);
            else result = await Inventory(db, request, sources, fields, ct);
        }
        if(result.Text("state")=="error")await tx.RollbackAsync(ct);else await tx.CommitAsync(ct);return result;
    }
    internal static JsonObject Empty(AdV2Request request)
    {
        var result = Result(request.Key, "empty", coverage: Coverage([]));
        result["filtered_count"] = 0;
        if (request.Tab == "changes") result["collections"]![request.Tab] = new JsonArray();
        return result;
    }
    internal static async Task<List<JsonObject>> Snapshots(NpgsqlConnection db, string family, long[] domains, CancellationToken ct,
        bool computerDirectoryFacts = false)
    {
        string table = family == "users_v2" ? "users_report_v2_snapshots" : "computers_v6_source_snapshots", identifier = family == "users_v2" ? "snapshot_id" : "snapshot_uuid",scope=family=="users_v2"?"scope_json":"source_options_json";
        var rows = await AdJson.ReadAsync(db, $"""
            select d.id as domain_id,d.fqdn,m.manifest_id::text,m.coverage_state,s.source_state,s.observed_at_utc,
                   encode(s.payload_sha256,'hex') as payload_sha256,snap.payload_json::text as payload,snap.{scope}::text as scope,
                   $3 and exists(select 1 from ad_snapshot_manifest_sources member
                       where member.manifest_id=m.manifest_id and member.family='ad_context_base') as has_directory_context
            from domains d left join lateral(
                select latest.manifest_id, latest.coverage_state
                from (select manifest_id, coverage_state from ad_snapshot_manifests where domain_id=d.id
                      order by slot_start_utc desc fetch first 1 row with ties) latest
                left join ad_snapshot_manifest_sources member on member.manifest_id=latest.manifest_id and member.family=$2
                order by member.observed_at_utc desc nulls last, latest.manifest_id desc limit 1
            ) m on true
            left join ad_snapshot_manifest_sources s on s.manifest_id=m.manifest_id and s.family=$2
            left join {table} snap on snap.domain_id=d.id and snap.{identifier}::text=s.source_id and snap.payload_sha256=s.payload_sha256
            where d.id=any($1) order by d.id
            """, ct, domains, family, computerDirectoryFacts);
        foreach (var row in rows) if (row.Text("payload") is {} text)
        {
            JsonObject payload;
            try
            {
                payload = ParseAndVerifySnapshot(family, row.Int("domain_id"), text, row.Text("payload_sha256"), validateStructure: true);
            }
            catch (Exception error) when (error is InvalidDataException or System.Text.Json.JsonException or InvalidOperationException)
            {
                row["source_state"] = "unavailable";
                row.Remove("payload");
                continue;
            }
            row["snapshot"] = payload;
            if(family=="computers_v6")
            {
                var aliases=await AdJson.ReadAsync(db,"select normalized_value,entity_id from ad_context_entity_aliases where domain_id=$1 and alias_type='object_guid' and normalized_value=any($2)",ct,row.Int("domain_id"),payload["objects"]!.AsArray().Select(o=>o!.Text("objectGuid")!.ToLowerInvariant()).ToArray());
                var ids=new JsonObject(); foreach(var alias in aliases) ids[alias.Text("normalized_value")!]=alias["entity_id"]!.DeepClone(); row["entity_ids"]=ids;
                if (aliases.Count > 0 && row["has_directory_context"]!.GetValue<bool>())
                    row["computer_directory_attributes"] = await ComputerDirectoryAttributes(db, row, aliases.Select(a => a.Int("entity_id")).ToArray(), ct);
            }
        }
        return rows;
    }

    internal static JsonObject ParseAndVerifySnapshot(string family, long domain, string text, string? expected,
        bool validateStructure = false) =>
        ParseAndVerifySnapshot(family, domain, text, expected, validateStructure, out _);

    internal static JsonObject ParseAndVerifySnapshot(string family, long domain, string text, string? expected,
        bool validateStructure, out bool cacheHit, MemoryCache? cache = null)
    {
        // Key by (family, domain, expected digest, exact UTF-8 payload SHA-256) so any DB tamper
        // misses the cache and undergoes full parsing + canonical digest verification.
        // Store an unmaterialized template and return DeepClone() so callers never share mutable state.
        var targetCache = cache ?? VerifiedSnapshots;
        string rawSha256 = HashUtf8Text(text, out int utf8ByteCount);
        var key = new SnapshotCacheKey(family, domain, expected, rawSha256);
        if (targetCache.TryGetValue<JsonObject>(key, out var cached) && cached is not null)
        {
            var cloned = (JsonObject)cached.DeepClone();
            if (validateStructure) ValidateSnapshotStructure(family, cloned);
            cacheHit = true;
            SnapshotCacheObserver.Value?.Invoke(true);
            return cloned;
        }
        cacheHit = false;
        SnapshotCacheObserver.Value?.Invoke(false);
        var template = JsonNode.Parse(text)!.AsObject();
        var candidate = (JsonObject)template.DeepClone();
        if (validateStructure) ValidateSnapshotStructure(family, candidate);
        if (AdJobPlugin.Digest(candidate) != expected) throw new InvalidDataException("ad_snapshot_hash_mismatch");
        targetCache.Set(key, template, new MemoryCacheEntryOptions
        {
            Size = Math.Max(1, utf8ByteCount),
            SlidingExpiration = TimeSpan.FromMinutes(30)
        });
        return candidate;
    }

    private static void ValidateSnapshotStructure(string family, JsonObject payload)
    {
        if (payload[family == "users_v2" ? "users" : "objects"] is not JsonArray || payload["metadata"] is not JsonObject)
            throw new InvalidDataException("ad_snapshot_invalid");
    }

    internal static string HashUtf8Text(string text, out int utf8ByteCount)
    {
        if (text.Length <= 16_384)
        {
            byte[] small = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetMaxByteCount(text.Length));
            try
            {
                utf8ByteCount = Encoding.UTF8.GetBytes(text, small);
                Span<byte> hash = stackalloc byte[32];
                SHA256.HashData(small.AsSpan(0, utf8ByteCount), hash);
                return Convert.ToHexString(hash);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(small);
            }
        }
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var encoder = Encoding.UTF8.GetEncoder();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(65_536);
        try
        {
            int offset = 0;
            int total = 0;
            while (offset < text.Length)
            {
                int chunkChars = Math.Min(16_384, text.Length - offset);
                bool isLast = offset + chunkChars == text.Length;
                encoder.Convert(text.AsSpan(offset, chunkChars), buffer, flush: isLast, out int charsUsed, out int bytesUsed, out _);
                if (bytesUsed > 0)
                {
                    hasher.AppendData(buffer, 0, bytesUsed);
                    total += bytesUsed;
                }
                if (charsUsed == 0) throw new InvalidOperationException("utf8_encoder_stalled");
                offset += charsUsed;
            }
            utf8ByteCount = total;
            Span<byte> digest = stackalloc byte[32];
            hasher.GetHashAndReset(digest);
            return Convert.ToHexString(digest);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    static async Task<JsonObject> ComputerDirectoryAttributes(NpgsqlConnection db, JsonObject source, long[] entities, CancellationToken ct)
    {
        // Use the directory-account observation from the same authorized manifest, including unchanged entity versions.
        var facts = await AdJson.ReadAsync(db, """
            select distinct on (v.entity_id) v.attributes_json#>>'{identity,object_guid}' as object_guid,
                   jsonb_build_object('operating_system',v.attributes_json#>'{attributes,operating_system}',
                       'object_class',v.attributes_json#>'{attributes,object_class}',
                       'dns_host_name',v.attributes_json#>'{attributes,dns_host_name}',
                       'operating_system_version',v.attributes_json#>'{attributes,operating_system_version}',
                       'operating_system_service_pack',v.attributes_json#>'{attributes,operating_system_service_pack}',
                       'user_account_control',v.attributes_json#>'{attributes,user_account_control}',
                       'primary_group_id',v.attributes_json#>'{attributes,primary_group_id}',
                       'exact_last_logon_utc',v.attributes_json#>'{attributes,exact_last_logon_utc}',
                       'last_logon_timestamp_utc',v.attributes_json#>'{attributes,last_logon_timestamp_utc}',
                       'last_logon_utc',v.attributes_json#>'{attributes,last_logon_utc}')::text as facts
            from ad_snapshot_manifest_sources member
            join ad_context_runs run on run.run_id::text=member.source_id and run.bundle_sha256=member.payload_sha256
                and run.domain_id=$1 and run.status='completed'
            join ad_context_entity_versions v on v.entity_id=any($3) and v.source_section='directory_accounts'
                and v.valid_from_utc<=run.observed_at_utc and v.last_observed_at_utc>=run.observed_at_utc
                and (v.valid_to_utc is null or v.valid_to_utc>run.observed_at_utc or v.source_run_id=run.run_id)
            join ad_context_evidence evidence on evidence.source_run_id=run.run_id
                and evidence.evidence_key='adctx:' || run.run_id::text || ':' || (v.attributes_json->>'record_key')
            where member.manifest_id=$2::uuid and member.family='ad_context_base'
              and v.attributes_json#>>'{identity,kind}'='ad_computer'
            order by v.entity_id,(v.source_run_id=run.run_id) desc,v.valid_from_utc desc,v.id desc
            """, ct, source.Int("domain_id"), source.Text("manifest_id"), entities);
        var byGuid = new JsonObject();
        foreach (var fact in facts)
            if (fact.Text("object_guid") is {} guid) byGuid[guid.ToLowerInvariant()] = JsonNode.Parse(fact.Text("facts")!);
        return byGuid;
    }
    internal static async Task<JsonObject?> PreviousSnapshot(NpgsqlConnection db,JsonObject source,string family,CancellationToken ct,DateTimeOffset? at=null,bool forChanges=false)
    {
        if(source["manifest_id"] is null)return null;
        bool users=family=="users_v2";string table=users?"users_report_v2_snapshots":"computers_v6_source_snapshots",identifier=users?"snapshot_id":"snapshot_uuid",scope=users?"scope_json":"source_options_json";
        var rows=await AdJson.ReadAsync(db,$"""
            select m.manifest_id::text,m.domain_id,snap.payload_json::text as payload,encode(s.payload_sha256,'hex') as hash,s.source_state,s.observed_at_utc,snap.{scope}::text as scope
            from (select * from ad_snapshot_manifests where domain_id=$1
                  and (($4::timestamptz is null and slot_start_utc<(select slot_start_utc from ad_snapshot_manifests where manifest_id=$3::uuid))
                       or ($4::timestamptz is not null and slot_start_utc<=$4 and assembled_at_utc<=$4))
                  and slot_start_utc>=now()-interval '365 days'
                  order by slot_start_utc desc,manifest_id desc limit 1)m
            left join ad_snapshot_manifest_sources s on s.manifest_id=m.manifest_id and s.family=$2
            left join {table} snap on snap.domain_id=m.domain_id and snap.{identifier}::text=s.source_id and snap.payload_sha256=s.payload_sha256
            """,ct,source.Int("domain_id"),family,source.Text("manifest_id"),at);
        if(rows.Count==0||rows[0].Text("payload") is not {} payload)return null;
        if(!forChanges && rows[0].Text("scope")!=source.Text("scope"))return null;
        var snapshot=ParseAndVerifySnapshot(family,rows[0].Int("domain_id"),payload,rows[0].Text("hash"));
        if (forChanges && (source["snapshot"] is not JsonObject current || !AdSnapshotChanges.Comparable(current, snapshot, users))) return null;
        rows[0]["snapshot"]=snapshot;rows[0]["fqdn"]=source["fqdn"]?.DeepClone();rows[0]["entity_ids"]=source["entity_ids"]?.DeepClone();return rows[0];
    }
    async Task<JsonObject> Inventory(NpgsqlConnection db, AdV2Request request, List<JsonObject> sources, Func<IEnumerable<string>, bool> fields, CancellationToken ct)
    {
        bool users = request.Key == "ad.users.v2";
        if (request.Tab == "checks") return await AdReviewChecks.ReadAsync(db, request, sources, ct, configuration, fields(["privilege"]), fields(["hr"]));
        if (request.Tab == "changes") return await AdSnapshotChanges.ReadAsync(db, request, sources, fields, ct,configuration);
        JsonObject? activity=null;
        if(users&&request.Tab is "users" or "all"&&fields(["technical","security","privilege"]))
        {
            var watchGroups = AdUsersActivity.WatchGroups(sources).ToArray();
            if (watchGroups.Length > 0)
                activity = await AdUsersActivity.LoadAsync(db, AdUsersActivity.Users(sources), watchGroups,
                    request.Domains, request.Params, ct, configuration, includeUnmatchedLogonCount: request.Tab != "all");
        }
        var policy=AdInventoryRows.DefaultHygienePolicy.DeepClone().AsObject();var exceptions=new JsonObject();
        if(users)
        {
            var settings=await AdJson.ReadAsync(db,"select key,value from platform_settings where key=any($1)",ct,(object)new[]{"ad.password_max_age_days","ad.inactivity_days","ad.service_account_exceptions"});
            foreach(var setting in settings)
            {
                string key=setting.Text("key")!;
                if(key=="ad.service_account_exceptions")
                {foreach(var entry in JsonNode.Parse(setting.Text("value")??"[]")!.AsArray()){var value=entry is JsonObject obj?obj:new JsonObject{["sid"]=entry?.DeepClone()};if(value.Text("sid") is {} sid)exceptions[sid.ToUpperInvariant()]=value.DeepClone();}}
                else {if(!int.TryParse(setting.Text("value"),out int days)||days is <1 or >3650)throw new InvalidDataException("value_must_be_days_1_3650");policy[key=="ad.inactivity_days"?"inactivity":"password_age"]=days;}
            }
            if(request.Tab=="privileged"&&request.Params.Text("as_of") is {} rawDate)
            {
                var zone=TimeZoneInfo.FindSystemTimeZoneById(request.Timezone);var today=DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow,zone).Date);
                if(!DateOnly.TryParseExact(rawDate,"yyyy-MM-dd",CultureInfo.InvariantCulture,DateTimeStyles.None,out var day)||day>today||day<today.AddDays(-365))throw new AdInputException("report_as_of_invalid");
                var wall=DateTime.SpecifyKind(day.AddDays(1).ToDateTime(TimeOnly.MinValue),DateTimeKind.Unspecified);var cutoff=new DateTimeOffset(TimeZoneInfo.ConvertTimeToUtc(wall,zone)).AddTicks(-10);
                var historical=new List<JsonObject>();
                foreach(var source in sources)
                {
                    var previous=await PreviousSnapshot(db,source,"users_v2",ct,cutoff);
                    if(previous?["snapshot"] is JsonObject saved)
                    {
                        // A dated slice uses the saved observation, including an unknown time.
                        saved["metadata"]!["observed_at"]=previous["observed_at_utc"]?.DeepClone();
                        if(AdInventoryRows.Date(previous["observed_at_utc"]) is null)
                        {
                            previous["source_state"]="partial";
                            saved["metadata"]!["coverage"]??=new JsonObject();
                            saved["metadata"]!["coverage"]!["state"]="partial";
                        }
                        foreach(var user in saved["users"]!.AsArray())
                        {
                            user!["sourceStates"]??=new JsonObject();
                            user["sourceStates"]!["directory"]??=new JsonObject();
                            user["sourceStates"]!["directory"]!["observed_at"]=previous["observed_at_utc"]?.DeepClone();
                        }
                    }
                    historical.Add(previous??new JsonObject{["domain_id"]=source["domain_id"]?.DeepClone(),["fqdn"]=source["fqdn"]?.DeepClone()});
                }
                sources=historical;
            }
        }
        if (users)
        {
            bool workplaceAllowed = fields(["security", "technical"]) && !(request.Tab == "privileged" && request.Params["as_of"] is not null);
            var workplaceUsers = sources.Where(s => s["snapshot"] is not null)
                .SelectMany(s => s["snapshot"]!["users"]!.AsArray().OfType<JsonObject>()
                    .Select(u => (SourceDomain: s.Int("domain_id"), Domain: u.Int("domainId"), Sid: u.Text("sid")?.ToLowerInvariant() ?? ""))).ToArray();
            var workplaceAccounts = workplaceUsers.GroupBy(u => (u.Domain, u.Sid)).ToDictionary(g => g.Key, g => g.Count());
            var eligibleWorkplaces = workplaceUsers.GroupBy(u => (u.SourceDomain, u.Sid))
                .Where(g => g.Count() == 1 && g.First().Domain == g.Key.SourceDomain && workplaceAccounts[(g.First().Domain, g.Key.Sid)] == 1)
                .Select(g => g.Key).ToHashSet();
            async Task<JsonObject> WithWorkplaces(JsonObject result)
            {
                if (!workplaceAllowed || result["items"] is not JsonArray items || items.Count == 0) return result;
                var accounts = items.OfType<JsonObject>().Select(row => (Row: row,
                    Key: (row.Int("domain_id"), row.Text("sid")?.ToLowerInvariant() ?? "")))
                    .Where(account => account.Key.Item2.Length > 0 && eligibleWorkplaces.Contains(account.Key)).ToArray();
                var workplaces = await AdLastWorkplace.ReadAsync(db, request.Domains,
                    accounts.Select(account => account.Key.Item2).Distinct().ToArray(), ct, configuration, request.Facts, request.Access, request.Action);
                foreach (var (row, key) in accounts)
                {
                    if (!workplaces.TryGetValue(key, out var workplace)) continue;
                    row["last_workplace"] = workplace.DeepClone();
                    AdInventoryRows.PreferNewerLogon(row, workplace);
                }
                return result;
            }
            if (request.Tab == "semantic")
            {
                try
                {
                    var ids = sources.Where(s => s["snapshot"] is not null).SelectMany(s => s["snapshot"]!["users"]!.AsArray()).Select(u => u.Int("entityId")).Where(id => id > 0).ToArray();
                    var findings = await AdJson.ReadAsync(db, AdUsersSemanticSql, ct, ids);
                    var workers = await AdJson.ReadAsync(db, "select status,heartbeat_at,expected_interval_seconds,details_json::text as details from runtime_worker_heartbeats where worker_name='semantic'", ct);
                    var worker = workers.FirstOrDefault();
                    if (worker is not null) worker["details_json"] = JsonNode.Parse(worker.Text("details") ?? "{}");
                    return await WithWorkplaces(AdUsersTabs.Query(request, sources, policy, fields, exceptions,
                        findings: findings.ToDictionary(r => r.Int("entity_id"), r => r.Int("finding_count")), semanticState: AdUsersTabs.SemanticState(worker)));
                }
                catch (PostgresException e) when (e.SqlState == "42501") { return Result(request.Key, "denied"); }
                catch (NpgsqlException) { return Result(request.Key, "error", coverage: Obj(new { reason = "semantic_unavailable" })); }
            }
            var episodes = (activity?["temporary_memberships"] as JsonArray)?.OfType<JsonObject>().ToLookup(row => row.Int("entity_id"));
            var userResult = AdUsersTabs.Query(request, sources, policy, fields, exceptions, episodes: episodes);
            if (activity is not null) AdUsersActivity.ApplyCoverage(userResult, activity, false);
            return await WithWorkplaces(userResult);
        }
        var rows = new List<JsonObject>();
        var allRows=new List<JsonObject>();
        long entityFilter = request.Params.Int("entity_id");
        var agents=new AdComputerPosture.AgentIndex(await AdComputerPosture.AgentsAsync(db,request.Domains,ct));
        var semantic=await AdJson.ReadAsync(db,AdComputersSemanticSql,ct,entityFilter > 0 ? new[] { entityFilter } : sources.Where(s=>s["entity_ids"] is JsonObject).SelectMany(s=>s["entity_ids"]!.AsObject()).Select(p=>p.Value!.GetValue<long>()).Take(5000).ToArray());
        var semanticIndex=semantic.GroupBy(s=>s.Int("entity_id")).ToDictionary(g=>g.Key,g=>g.ToArray());
        bool inputTruncated = entityFilter == 0 && ComputerInventoryTruncated(sources);
        foreach (var source in sources.Where(s => s["snapshot"] is not null))
        {
            var snapshot = source["snapshot"]!; string observed = snapshot["metadata"]!.Text("completed_at")!;
            foreach (var node in snapshot["objects"]!.AsArray())
            {
                if (allRows.Count >= ComputerInventoryLimit) break;
                if (entityFilter > 0 && source["entity_ids"].Int((node.Text("objectGuid") ?? "").ToLowerInvariant()) != entityFilter)
                    continue;
                var raw = (JsonObject)node!.DeepClone();
                var row = AdInventoryRows.Computer(raw, source, observed, request.Params);
                row["dns_ip"] = AdComputerPosture.Dns(raw);
                row["sli_agent"] = AdComputerPosture.Agent(row, source.Int("domain_id"), agents);
                row["semantic_findings"]=Array(semanticIndex.GetValueOrDefault(row.Int("entity_id"),[]));if(request.QualifyNames)row["display_name"]=source.Text("fqdn")+"\\"+row.Text("display_name");
                allRows.Add(row);if (AdInventoryRows.Matches(request, raw, row, false)) rows.Add(row);
            }
        }
        string state = SourceState(sources, rows.Count);
        if(inputTruncated&&state is "ok" or "empty")state="partial";
        var result = Result(request.Key, state, rows, Coverage(sources));
        result["coverage"]!["truncated"]=inputTruncated;
        result["coverage"]!["population"]=allRows.Count;
        result["summary"] = Obj(new { total_computers = allRows.Count });
        result["metrics"]=ComputerMetrics(allRows);
        var enabled = allRows.Where(row => AdInventoryRows.Bool(row["enabled"]) == true).ToArray();
        result["coverage"]!["agents"] = Obj(new {
            enabled = enabled.Length,
            installed = enabled.Count(row => row["sli_agent"].Text("state") == "installed"),
            silent = enabled.Count(row => row["sli_agent"].Text("state") == "silent"),
            absent = enabled.Count(row => row["sli_agent"].Text("state") == "absent"),
            roles = enabled.GroupBy(row => row.Text("computer_type")).Select(group => new { role = group.Key, count = group.Count() })
        });
        foreach (var (key, field) in new[] { ("type", "computer_type"), ("enabled", "account_state") })
            result["filter_options"]![key] = Array(allRows.GroupBy(row => row.Text(field)).Where(group => group.Key is not null)
                .Select(group => new { value = group.Key, label = group.Key, count = group.Count() }));
        var activityParameter = AdV2Endpoints.Definitions[request.Key]!["declaration"]!["params"]!.AsArray()
            .OfType<JsonObject>().Single(parameter => parameter.Text("key") == "activity");
        long threshold = request.Params.Int("threshold_days");
        result["filter_options"]!["activity"] = Array(activityParameter["options"]!.AsArray().OfType<JsonObject>().Select(option =>
        {
            string? value = option.Text("value");
            return new { value, label = value, count = allRows.Count(row => AdInventoryRows.MatchesComputerActivity(row, value, threshold)) };
        }));
        foreach (var (key, field) in new[] { ("os", "operating_system"), ("os_version", "operating_system_version"),
            ("os_family", "operating_system_family"), ("ou", "ou_path"), ("ad_site", "site_text") })
        {
            bool os = key is "os" or "os_version" or "os_family";
            result["filter_options"]![key] = Array(allRows.Select(row => row.Text(field) ?? "__missing__")
                .Where(value => !os || value != "__missing__" && !value.Equals("unknown", StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)
                .Select(value => new { value, label = value == "__missing__" ? "Нет данных" : value }));
        }
        result["filter_options"]!["reason_code"] = Array(allRows.SelectMany(row => ((JsonArray)row["reasons"]!).OfType<JsonObject>())
            .GroupBy(reason => reason.Text("code")).Select(group => new { value = group.Key, label = group.First().Text("label"), count = group.Count() }));
        if (request.Params["period"] is {} period) result["window"] = period.DeepClone();
        Page(result, request, rows);
        return result;
    }
    internal const int ComputerInventoryLimit = 5000;
    internal static bool ComputerInventoryTruncated(List<JsonObject> sources) =>
        sources.Sum(source => (source["snapshot"]?["objects"] as JsonArray)?.Count ?? 0) > ComputerInventoryLimit;

    internal static JsonArray ComputerMetrics(List<JsonObject> rows) => Array(new[]
    {
        ("all", "Всего в AD", rows.Count, Obj(new { view = "all" })),
        ("attention", "Требуют внимания", rows.Count(r => r["reasons"] is JsonArray { Count: > 0 }), Obj(new { view = "attention" })),
        ("ws", "Рабочие станции (вкл.)", rows.Count(r => r.Text("computer_type") == "workstation" && AdInventoryRows.Bool(r["enabled"]) == true), Obj(new { view = "workstation_enabled" })),
        ("srv", "Серверы (вкл.)", rows.Count(r => r.Text("computer_type") is "server" or "domain_controller" && AdInventoryRows.Bool(r["enabled"]) == true), Obj(new { view = "server_enabled" })),
        ("unknown", "Тип не определён (вкл.)", rows.Count(r => r.Text("computer_type") == "unknown" && AdInventoryRows.Bool(r["enabled"]) == true), Obj(new { view = "all", type = "unknown", enabled = "enabled" })),
        ("disabled", "Отключены (все типы)", rows.Count(r => AdInventoryRows.Bool(r["enabled"]) == false), Obj(new { view = "all", enabled = "disabled" })),
        ("unknown_state", "Состояние учётной записи не определено", rows.Count(r => AdInventoryRows.Bool(r["enabled"]) is null), Obj(new { view = "all", enabled = "unknown" }))
    }.Select(m => Obj(new { key = m.Item1, label = m.Item2, value = m.Item3, filter = m.Item4 })));

    internal static string SourceState(List<JsonObject> sources, int count)
    {
        // Keep collection failures and pending work distinct even for zero rows.
        var statuses = sources.Select(s => s["snapshot"]?["metadata"]?.Text("collection_status") ?? s.Text("source_state")).ToArray();
        if (statuses.Any(s => s is "failed" or "error" or "unavailable"))
            return sources.Any(s => s["snapshot"] is not null && s.Text("source_state") is not ("failed" or "error" or "unavailable")) ? "partial" : "error";
        if (statuses.Contains("processing")) return "processing";
        if (!sources.Any(s => s["snapshot"] is not null)) return "not_collected";
        if (statuses.All(s => s == "not_collected")) return "not_collected";
        if (statuses.Any(s => s is not ("complete" or "completed"))) return "partial";
        if (sources.Any(s => s["snapshot"] is null)) return "partial";
        if (sources.Any(s => s.Time("observed_at_utc") < DateTimeOffset.UtcNow.AddDays(-1))) return "stale";
        return count == 0 ? "empty" : "ok";
    }
    internal static JsonObject Coverage(List<JsonObject> sources) => Obj(new { domains = sources.Select(s => new { domain_id = s.Int("domain_id"), domain_name = s.Text("fqdn"), state = s.Text("source_state") ?? "not_collected", observed_at_utc = s.Text("observed_at_utc") }), observed_at_utc = sources.Select(s => s.Text("observed_at_utc")).Where(s => s is not null).Order().FirstOrDefault(), freshness_threshold_seconds = 86400,
        stale_domain_count = sources.Count(s => AdInventoryRows.Date(s["observed_at_utc"]) is {} at && at < DateTimeOffset.UtcNow.AddDays(-1)) });
    internal static void Page(JsonObject result, AdV2Request request, List<JsonObject> rows, Func<JsonObject, JsonObject>? materialize = null)
    {
        bool computer=request.Key=="ad.computers.v6"&&request.Tab=="computers";string? sort=request.Sort??(computer?"display_name":null);string direction=request.Descending?"desc":"asc";
        if (sort is not null)
        {
            string path = AdV2Endpoints.Definitions[request.Key]!["declaration"]!["columns"]!.AsArray().First(c => c!.Text("key") == sort)!.Text("path") ?? sort;
            bool userInventory = request.Key == "ad.users.v2" && request.Tab is "all" or "privileged";
            string[] segments = path.Split('.');
            JsonNode? Value(JsonObject row)
            {
                if (computer && sort == "enabled")
                    return AdInventoryRows.Bool(row["enabled"]) is {} enabled ? JsonValue.Create(enabled ? 0 : 1) : null;
                if (userInventory && sort == "name" && !request.QualifyNames)
                    return row["sam"] ?? row["display_name"];
                return segments.Aggregate((JsonNode?)row, (value, segment) => value?[segment]);
            }
            var present = rows.Where(r => Value(r) is not null).ToArray();
            int Compare(JsonNode? left,JsonNode? right)
            {if(left is JsonValue a&&right is JsonValue b&&a.TryGetValue<decimal>(out var x)&&b.TryGetValue<decimal>(out var y))return x.CompareTo(y);return StringComparer.OrdinalIgnoreCase.Compare(left?.ToString(),right?.ToString());}
            var comparer=Comparer<JsonNode?>.Create(Compare);IOrderedEnumerable<JsonObject> ordered=request.Descending?present.OrderByDescending(Value,comparer):present.OrderBy(Value,comparer);
            if(computer)ordered=request.Descending?ordered.ThenByDescending(r=>r.Text("display_name"),StringComparer.OrdinalIgnoreCase).ThenByDescending(r=>r.Int("entity_id")):ordered.ThenBy(r=>r.Text("display_name"),StringComparer.OrdinalIgnoreCase).ThenBy(r=>r.Int("entity_id"));
            if (userInventory)
                ordered = ordered.ThenBy(row => row.Int("entity_id")).ThenBy(row => row.Text("id"), StringComparer.Ordinal);
            var missing = rows.Where(row => Value(row) is null)
                .OrderBy(row => computer ? row.Text("display_name") : null, StringComparer.OrdinalIgnoreCase)
                .ThenBy(row => computer || userInventory ? row.Int("entity_id") : 0)
                .ThenBy(row => userInventory ? row.Text("id") : null, StringComparer.Ordinal);
            rows = ordered.Concat(missing).ToList();
        }
        string Anchor(JsonObject row) => row.Text("object_guid") is {} guid
            ? row.Int("domain_id") + ":" + guid.ToLowerInvariant() : "entity:" + row.Int("entity_id");
        int offset = 0;
        if (request.Cursor is {} cursor)
        {
            if (computer)
            {
                string anchor = AdCursors.ComputerDecode(cursor, sort!, direction);
                int index = rows.FindIndex(row => Anchor(row) == anchor || "entity:" + row.Int("entity_id") == anchor);
                if (index < 0) throw new AdInputException("invalid_computers_v6_cursor");
                offset = index + 1;
            }
            else if (!int.TryParse(cursor, out offset) || offset < 0) throw new AdInputException("report_cursor_invalid");
        }
        var page = rows.Skip(offset).Take(request.Limit).ToArray();
        bool more = offset + page.Length < rows.Count;
        result["items"] = Array(materialize is null ? page : page.Select(materialize));
        result["filtered_count"] = rows.Count;
        result["has_more"] = more;
        result["next_cursor"] = !more ? null : computer ? AdCursors.ComputerEncode(sort!, direction, Anchor(page[^1]))
            : (offset + page.Length).ToString(CultureInfo.InvariantCulture);
    }
    internal const string AdComputersSemanticSql = $"""
        select distinct finding.id as finding_id,finding.entity_id,computer.display_name,finding.title,finding.status,finding.summary,finding.why_it_matters,finding.recommended_action,finding.last_seen_utc
        from ({Problems.ProblemRepository.OpenObjectFindings}) finding join entities_v2_active computer on computer.id=finding.entity_id
        join storage_v2_entity_type entity_type on entity_type.id=computer.entity_type_id where finding.entity_id=any($1) and entity_type.value='ad_computer'
        order by finding.last_seen_utc desc,finding.id desc limit 201
        """;
    internal const string AdUsersSemanticSql = $"""
        select entity_id,count(distinct id) as finding_count from ({Problems.ProblemRepository.OpenObjectFindings}) finding
        where entity_id=any($1) group by entity_id
        """;
    async Task<JsonObject> Infrastructure(NpgsqlConnection db, AdV2Request request, Func<IEnumerable<string>, bool> fields, CancellationToken ct)
    {
        var required = AdV2Endpoints.Strings(AdV2Endpoints.Definitions[request.Key]!["required_fields"]).ToHashSet();
        var allowed = request.Domains.Where(id => request.Access is null ? fields(required) :
            ResourceAccessDecisions.ReportAction(request.Access, "ad.state", request.Action == "export" ? "export" : "view",
                [[new AccessResource("domain", id) { DomainId = id }]], required).Allowed).ToArray();
        if (allowed.Length == 0) return Result(request.Key, "denied");
        request = request with { Domains = allowed };
        var rows = await AdJson.ReadAsync(db, """
            with latest as (
                select distinct on (r.domain_id) r.domain_id,r.observed_at_utc,r.scope_json
                from ad_context_runs r join ad_context_sections s using(run_id)
                where r.domain_id=any($1) and r.status='completed' and s.section_name='domain_health'
                order by r.domain_id,r.observed_at_utc desc,r.created_at desc,r.run_id desc)
            select latest.observed_at_utc as latest_utc,
            case when t.value='ad_computer' and v.source_section='domain_health'
                and latest.scope_json->>'dc_enumeration_complete'='true'
                then jsonb_array_length(latest.scope_json->'expected_dc_ids') end as expected_dc_count,
            case when t.value='ad_computer' and v.source_section='domain_health' then (
                select max(prior.last_observed_at_utc)
                from ad_context_entity_versions prior join ad_context_runs valid on valid.run_id=prior.source_run_id
                where prior.entity_id=e.id and prior.source_section='domain_health' and valid.status='completed'
                  and prior.valid_to_utc is not null
                  and prior.attributes_json#>>'{attributes,connectivity_state}' is distinct from 'failed'
                  and not ((prior.attributes_json#>'{attributes,health_error_codes}') ?|
                    array['replication_unavailable','replication_budget_exhausted','replication_limit','replication_no_neighbors'])
            ) end as last_complete_utc,e.id as entity_id,e.domain_id,d.fqdn as domain_name,e.display_name,t.value as entity_type,
            v.source_section,v.last_observed_at_utc as observed_at_utc,v.attributes_json::text as record
            from ad_context_entity_versions v join entities_v2 e on e.id=v.entity_id
            join storage_v2_entity_type t on t.id=e.entity_type_id join domains d on d.id=e.domain_id
            join ad_context_runs r on r.run_id=v.source_run_id
            left join latest on latest.domain_id=e.domain_id
            where (t.value <> 'ad_computer' or v.source_section <> 'domain_health'
                or latest.scope_json->>'dc_enumeration_complete' is distinct from 'true'
                or latest.scope_json->'expected_dc_ids' is null
                or latest.scope_json->'expected_dc_ids' ? lower(v.attributes_json#>>'{identity,object_guid}'))
            and e.domain_id=any($1) and v.valid_to_utc is null and v.source_section in ('domain_posture','domain_health')
            and (t.value <> 'certificate_template' or not exists (
                select 1 from ad_context_runs newer join ad_context_sections s using(run_id)
                where newer.domain_id=e.domain_id and newer.status='completed' and s.section_name='domain_posture'
                  and newer.observed_at_utc > v.last_observed_at_utc))
            and r.status='completed' and entity_v2_is_active(e.id) order by e.id
            """, ct, request.Domains);
        await DcPatchLevel.AddReportsAsync(db, rows, request.Domains, ct);
        await AdDcHygiene.AddAsync(db, rows, request, configuration, ct);
        if(request.QualifyNames)foreach(var row in rows)row["display_name"]=row.Text("domain_name")+"\\"+row.Text("display_name");
        var setting = (await AdJson.ReadAsync(db, "select value from platform_settings where key=$1", ct,
            InstallationSettings.AdPasswordMaxAgeKey)).SingleOrDefault();
        int? days = setting is null ? null : int.Parse(
            InstallationSettings.Normalize(InstallationSettings.AdPasswordMaxAgeKey, setting.Text("value")!), CultureInfo.InvariantCulture);
        var observations = rows.ToArray();
        var history = await PreviousFacts(db, observations, request.Domains, ct);
        var named = allowed.Where(id => request.Access is null ? fields(["identity_basic"]) :
            request.Access.Capabilities.DecideForResourceGroups("field.identity_basic",
                [[new AccessResource("domain", id) { DomainId = id }]]).Allowed).ToArray();
        var spn = named.Length == 0 ? [] : await AdInfrastructureExtras.SpnAsync(db, named, ct);
        var allControls = AdInfrastructure.Compose(observations,
            Obj(new { view = request.Params.Text("view") ?? "overview" }), days, history: history, spn: spn);
        var controls = AdInfrastructure.Filter(allControls, request.Params, request.English, request.Timezone);
        bool overview = request.Tab == "controls" && request.Action == "view" && request.Params.Text("view") is null or "overview";
        if (overview)
        {
            controls.RemoveAll(row => !AdInfrastructure.VisibleInOverview(row));
            allControls.RemoveAll(row => !AdInfrastructure.VisibleInOverview(row));
        }
        if (request.Tab == "controls" && request.Action == "view" && request.Params.Text("include_previous") == "true")
            await AdParameterHistory.AddPreviousAsync(db, request, controls, ct);
        var coverageRows=await AdJson.ReadAsync(db,"""
            with expected_domains as(select id as domain_id,fqdn as domain_name from domains where id=any($1)),required_sections(section_name) as(values('domain_posture'),('domain_health')),
            latest_section as(select distinct on(run.domain_id,section.section_name)run.domain_id,section.section_name,run.status as run_status,section.status as section_status,section.record_count,run.observed_at_utc
                from ad_context_runs run join expected_domains expected on expected.domain_id=run.domain_id join ad_context_sections section on section.run_id=run.run_id
                where section.section_name in ('domain_posture','domain_health') order by run.domain_id,section.section_name,run.observed_at_utc desc,run.created_at desc,run.run_id desc)
            select expected.domain_id,expected.domain_name,required.section_name,latest.run_status,latest.section_status,latest.record_count,latest.observed_at_utc
            from expected_domains expected cross join required_sections required left join latest_section latest on latest.domain_id=expected.domain_id and latest.section_name=required.section_name order by expected.domain_id,required.section_name
            """,ct,request.Domains);
        string Id(JsonObject r)=>r.Int("domain_id")+":"+r.Text("section_name");
        var missing=coverageRows.Where(r=>r["observed_at_utc"] is null).Select(Id).Order(StringComparer.Ordinal).ToArray();var stale=coverageRows.Where(r=>AdInventoryRows.Date(r["observed_at_utc"]) is not {} at||at<DateTimeOffset.UtcNow.AddDays(-1)).Select(Id).Order(StringComparer.Ordinal).ToArray();var failed=coverageRows.Where(r=>r.Text("run_status") is "failed" or "cancelled"||r.Text("section_status")=="failed").Select(Id).Order(StringComparer.Ordinal).ToArray();var partial=coverageRows.Where(r=>r.Text("run_status")=="partial"||r.Text("section_status")=="partial").Select(Id).Order(StringComparer.Ordinal).ToArray();
        string state=coverageRows.Count==0?"not_collected":failed.Length+partial.Length+missing.Length>0?"partial":stale.Length>0?"stale":controls.Count==0?"empty":"ok";
        var coverage=Obj(new{expected_sections=new[]{"domain_posture","domain_health"},missing,stale,failed,partial,domains=coverageRows,state=state=="ok"?"available":state,freshness_threshold_seconds=86400,observed_at_utc=coverageRows.Select(r=>r.Text("observed_at_utc")).Where(t=>t is not null).Order().FirstOrDefault(),missing_sources=missing.Concat(failed).Concat(partial)});
        var result = Result(request.Key,state,controls,coverage);
        result["filtered_count"]=controls.Count;
        if (overview) result["overview_total"] = allControls.Count;
        result["metrics"]=Array(new[]{("failed","Не пройдено","danger"),("not_evaluated","Не оценено","warning"),("policy_not_defined","Требование не задано","neutral"),("passed","Пройдено","success")}.Select(p=>Obj(new{key=p.Item1,label=p.Item2,value=allControls.Count(r=>r.Text("qualification")==p.Item1),tone=allControls.Any(r=>r.Text("qualification")==p.Item1)?p.Item3:"neutral",filter=new{qualification=p.Item1}})));
        result["limitations"]=AdInfrastructure.Limitations(coverage);
        return result;
    }

    static async Task<Dictionary<(long, string, string), JsonObject>> PreviousFacts(
        NpgsqlConnection db, JsonObject[] observations, long[] domains, CancellationToken ct)
    {
        var accounts = observations.Where(o => o["krbtgt_account_id"] is not null)
            .ToLookup(o => o.Int("krbtgt_account_id"));
        var templates = observations.Where(o => o.Text("entity_type") == "certificate_template")
            .Select(o => o.Int("entity_id")).ToArray();
        var ids = observations.Select(o => o.Int("entity_id")).Concat(accounts.Select(g => g.Key)).Distinct().ToArray();
        // The entity history index starts with entity_id. Only expand versions of the selected objects.
        var previous = await AdJson.ReadAsync(db, """
            select distinct on (v.entity_id,v.source_section,f.key,
                    case when f.key in ('template','dc_patch','password_last_set_utc') then v.last_observed_at_utc end)
                v.entity_id,v.source_section,f.key as field,f.value::text as previous_json,
                v.last_observed_at_utc as previous_at_utc
            from ad_context_entity_versions v
            join entities_v2 e on e.id=v.entity_id and e.domain_id=any($3)
            join ad_context_runs r on r.run_id=v.source_run_id and r.domain_id=e.domain_id and r.status='completed'
            cross join lateral jsonb_each(case when v.entity_id=any($4) then
                jsonb_build_object('template',v.attributes_json->'attributes') else v.attributes_json->'attributes' end) f
            where v.entity_id=any($1) and v.valid_to_utc is not null
              and v.last_observed_at_utc between now()-interval '31 days' and now()
              and ((v.source_section in ('domain_health','domain_posture') and f.key=any($2))
                or (v.source_section='directory_accounts' and f.key='password_last_set_utc'
                    and (v.attributes_json#>>'{identity,object_sid}' like '%-502'
                      or (v.attributes_json#>>'{identity,object_sid}' is null
                          and lower(v.attributes_json#>>'{attributes,sam_account_name}')='krbtgt'))))
              and case when f.key='template' then v.entity_id=any($4) and jsonb_typeof(f.value)='object'
                  when f.key='dc_patch' then jsonb_typeof(f.value->'build')='number'
                    and jsonb_typeof(f.value->'ubr')='number' and f.value->>'ubr' ~ '^[0-9]+$'
                  else jsonb_typeof(f.value) in ('string','number','boolean')
                    and lower(f.value #>> '{}') not in ('','unknown','unavailable','timeout','not_collected','not_evaluated','partial','—') end
            order by v.entity_id,v.source_section,f.key,
                case when f.key in ('template','dc_patch','password_last_set_utc') then v.last_observed_at_utc end desc,
                v.last_observed_at_utc desc,v.id desc
            """, ct, ids, AdInfrastructure.ControlTemplates().Select(c => c.Field)
                .Except(["spooler_state", "krbtgt_password_days"]).Append("template").ToArray(), domains, templates);
        var history = new Dictionary<(long, string, string), JsonObject>();
        foreach (var dc in observations)
            if (dc["previous_spooler"] is JsonObject service)
                history[(dc.Int("entity_id"), "domain_health", "spooler_state")] = service;
        // Derived facts can span several incomplete versions. A measured, resolved template
        // must stop the search even when it produces no finding.
        var measured = new HashSet<(long, string, string)>();
        foreach (var prior in previous)
        {
            long id = prior.Int("entity_id");
            string field = prior.Text("field")!;
            string section = prior.Text("source_section")!;
            if (history.ContainsKey((id, section, field))) continue;
            if (field == "template")
            {
                var attrs = JsonNode.Parse(prior.Text("previous_json")!)!.AsObject();
                AdInfrastructure.CertificateTemplateChecks(attrs);
                foreach (var check in AdInfrastructure.ControlTemplates().Where(c => c.Kind == "certificate_template"))
                    if (AdInfrastructure.TemplateMeasured(attrs, check.Field) && measured.Add((id, section, check.Field))
                        && attrs[check.Field] is { } trustees)
                        history[(id, section, check.Field)] = Obj(new
                            { previous_json = trustees.ToJsonString(), previous_at_utc = prior["previous_at_utc"] });
                continue;
            }
            if (field == "password_last_set_utc")
            {
                var password = new JsonObject { ["observed"] = prior["previous_at_utc"]?.DeepClone(), ["changed"] = JsonNode.Parse(prior.Text("previous_json")!) };
                if (AdDcHygiene.PasswordDays(password) is not int age) continue;
                prior["previous_json"] = age.ToString(CultureInfo.InvariantCulture);
                foreach (var domain in accounts[id])
                    history.TryAdd((domain.Int("entity_id"), domain.Text("source_section")!, "krbtgt_password_days"), prior);
                continue;
            }
            if (field == "dc_patch")
            {
                var fact = DcPatchLevel.Evaluate(JsonNode.Parse(prior.Text("previous_json")!) as JsonObject, DcPatchLevel.Shipped).Fact;
                if (fact is null or "—") continue;
                prior["previous_json"] = JsonValue.Create(fact)!.ToJsonString();
            }
            history[(id, section, field)] = prior;
        }
        return history;
    }
}
