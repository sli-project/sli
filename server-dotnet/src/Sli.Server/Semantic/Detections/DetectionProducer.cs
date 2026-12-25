using System.Globalization;
using System.Data;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Protocol;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

internal interface IDetectionSql
{
    Task<List<JsonObject>> Rows(string query,CancellationToken ct,params (string,object?)[] args);
    Task Execute(string query,CancellationToken ct,params (string,object?)[] args);
    // The leading rows of a backlog that one pass accepts; Cut says that more is waiting.
    async Task<(List<JsonObject> Rows,bool Cut)> Page(string query,CancellationToken ct,params (string,object?)[] args)
    {
        var rows=await Rows(query,ct,args);int taken=0;long size=0;
        while(taken<rows.Count&&DetectionPage.Admits(taken,size+=CanonicalJson.Length(rows[taken])))taken++;
        return (rows.GetRange(0,taken),taken<rows.Count);
    }
}
internal static class DetectionPage
{
    // At least one row, so that one oversized event can never stop a source.
    internal static bool Admits(int taken,long size)=>taken==0||taken<10000&&size<=16777216;
}
internal sealed class DetectionSql(NpgsqlConnection db,NpgsqlTransaction tx,DetectionDiagnostics? diagnostics=null):IDetectionSql
{
    private static NpgsqlCommand Command(string query,NpgsqlConnection db,NpgsqlTransaction tx,(string,object?)[] args)
    {
        SemanticWork.Query(db,query);var cmd=new NpgsqlCommand(query,db,tx){CommandTimeout=0};foreach(var (key,value) in args){if(value is null)cmd.Parameters.AddWithValue(key,NpgsqlDbType.Array|NpgsqlDbType.Bigint,DBNull.Value);else if(value is JsonNode n)cmd.Parameters.AddWithValue(key,NpgsqlDbType.Jsonb,CanonicalJson.Serialize(n));else cmd.Parameters.AddWithValue(key,value);}return cmd;
    }
    public async Task<List<JsonObject>> Rows(string query,CancellationToken ct,params (string,object?)[] args) =>
        (await Read(query,false,ct,args)).Rows;
    public async Task<(List<JsonObject> Rows,bool Cut)> Page(string query,CancellationToken ct,params (string,object?)[] args)
    {
        var page=await Read(query,true,ct,args);
        // Migration 754 cuts the page in the database; older schemas leave the setting empty.
        var database=await Rows("select coalesce(current_setting('sli.t109_page_cut',true),'')='1' as cut",ct);
        return (page.Rows,page.Cut||database[0].Flag("cut"));
    }
    private async Task<(List<JsonObject> Rows,bool Cut)> Read(string query,bool page,CancellationToken ct,(string,object?)[] args)
    {
        diagnostics?.Query(query);await using var cmd=Command(query,db,tx,args);await using var reader=await cmd.ExecuteReaderAsync(ct);var result=new List<JsonObject>();long bytes=0;
        while(await reader.ReadAsync(ct)){D.Require(page||result.Count<10001,"detection_reader_bound");var row=new JsonObject();for(int i=0;i<reader.FieldCount;i++){
            if(await reader.IsDBNullAsync(i,ct)){row[reader.GetName(i)]=null;continue;}object v=reader.GetValue(i);row[reader.GetName(i)]=reader.GetDataTypeName(i) is "jsonb" or "json"?JsonNode.Parse((string)v):v switch{DateTime t=>JsonValue.Create(D.Stamp(new(t))),long l=>JsonValue.Create(l),int n=>JsonValue.Create(n),bool b=>JsonValue.Create(b),string s=>JsonValue.Create(s),_=>throw new DetectionFailure("detection_reader_type")};
        }bytes+=CanonicalJson.Length(row);if(page&&!DetectionPage.Admits(result.Count,bytes))return (result,true);
            D.Require(page||bytes<=33554432,"detection_reader_bound");result.Add(row);}return (result,false);
    }
    public async Task Execute(string query,CancellationToken ct,params (string,object?)[] args){diagnostics?.Query(query);await using var cmd=Command(query,db,tx,args);await cmd.ExecuteNonQueryAsync(ct);}
}

public sealed record DetectionBatch(int Sources=0,int Jobs=0,int Failed=0)
{
    public int Completed {get;init;}
    [System.Text.Json.Serialization.JsonPropertyName("failure_reasons")]
    public JsonObject FailureReasons {get;init;} = new();
    public JsonObject ImportSummary {get;init;} = new();
    internal JsonArray? DefaultSources { get; init; }
}

// Runs with the same restricted, non-pooled semantic login as PasswordProducer.
public sealed class IdentityAttackProducer
{
    internal Task<int> RunAsync(IDetectionSql sql, JsonObject source, DateTimeOffset now, CancellationToken ct, bool skipFreshKerberos = false) =>
        DetectionProducer.RunIdentity(sql, source, now, ct, skipFreshKerberos: skipFreshKerberos);
}
public sealed class AttackPrecursorProducer
{
    internal Task<int> RunAsync(IDetectionSql sql,JsonObject source,DateTimeOffset now,CancellationToken ct,Action? moreWork=null)=>DetectionProducer.RunPrecursors(sql,source,now,ct,moreWork);
}
public sealed partial class DetectionProducer(IdentityAttackProducer identities,AttackPrecursorProducer precursors)
{
    internal SemanticWork? Work { get; init; }
    internal Func<NpgsqlConnection, Task>? PublishFresh { get; init; }
    internal PasswordProducerRuntime? Runtime { get; init; }
    // A source committed a cut page: its next pass must not wait for the poll.
    internal Action? MoreWork { get; init; }
    public Task<DetectionBatch> RunOnceAsync(NpgsqlConnection db,CancellationToken ct,JsonArray? discovered=null,bool refreshImport=true) =>
        RunOnceAsync(db,ct,discovered,refreshImport,live:null);

    internal async Task<DetectionBatch> RunOnceAsync(NpgsqlConnection db,CancellationToken ct,JsonArray? discovered,bool refreshImport,bool? live)
    {
        if(ct.IsCancellationRequested)return new();var diagnostics=new DetectionDiagnostics();D.Require(db.FullState==ConnectionState.Open,"detection_connection_not_idle");var sources=new List<(JsonObject Source,bool Identity)>();JsonObject importSummary=refreshImport?await RefreshImportSummary(db,ct):new();
        bool passwordThresholds, kerberosLive;
        JsonArray defaultSources;
        try { await using(var tx=await db.BeginTransactionAsync(ct)){
            var sql=new DetectionSql(db,tx,diagnostics);
            var schema = (await sql.Rows("""
                select to_regprocedure('public.password_threshold_pass418(jsonb,text,timestamptz)') is not null as password_thresholds,
                       to_regprocedure('public.read_live_kerberos530(jsonb,timestamptz,timestamptz)') is not null as kerberos_live,
                       to_regprocedure('public.workstation_claim724(jsonb)') is not null as workstation_queue
                """, ct)).Single();
            passwordThresholds = schema.Flag("password_thresholds");
            kerberosLive = schema.Flag("kerberos_live");
            defaultSources = discovered ?? new JsonArray((await sql.Rows("select source from public.default_detection_sources()", ct)).ToArray());
            foreach(var row in defaultSources){var source=row!["source"]!.AsObject();var plugin=D.Text(source["scope"]?["plugin_id"]);if(plugin=="sli.windows.ad-dc" || live!=false && plugin=="sli.ad-snapshot")sources.Add((source,true));}
            if (live != false)
            {
                // Both readers use short_detection_sources337. Discovering twice would
                // rotate workstation scopes without ever evaluating the second page.
                if (schema.Flag("workstation_queue"))
                {
                    foreach (var row in defaultSources)
                        if (row!["source"]!["scope"].Text("plugin_id") == "sli.windows.ad-dc")
                            sources.Add((row["source"]!.AsObject(), false));
                }
                else
                    foreach (var row in await sql.Rows("select source from public.t109_detection_sources()", ct))
                        sources.Add((row["source"]!.AsObject(), false));
            }
            importSummary=await ReadImportProgress(sql,ct);await tx.CommitAsync(ct);
        }}catch(OperationCanceledException)when(ct.IsCancellationRequested){throw;}
        catch(Exception error){diagnostics.Add(error);diagnostics.Write("detections");D.Require(db.FullState==ConnectionState.Open,"detection_session_lost");return new(0,0,1){FailureReasons=diagnostics.Counts,ImportSummary=importSummary};}
        bool HasLiveKerberos(JsonObject source, bool identity) => kerberosLive && identity && source["scope"].Text("plugin_id") == "sli.windows.ad-dc";
        async Task<int> RunKerberos(NpgsqlConnection connection, JsonObject source, DetectionDiagnostics sourceDiagnostics)
        {
            await using var tx = await connection.BeginTransactionAsync(ct);
            var sql = new DetectionSql(connection, tx, sourceDiagnostics);
            await sql.Execute("set local lock_timeout='1s'", ct);
            int jobs = await RunIdentity(sql, source, DateTimeOffset.UtcNow, ct, kerberosLive: true);
            await tx.CommitAsync(ct);
            return jobs;
        }
        async Task<int> Run(NpgsqlConnection connection,JsonObject source,bool identity,DetectionDiagnostics sourceDiagnostics) {
            int passwordJobs = 0;
            Exception? passwordFailure = null;
            var scope = PasswordScope.Read(source["scope"]);
            if (passwordThresholds && identity && scope.PluginId == "sli.windows.ad-dc")
                foreach (string rule in PasswordAttacks.Rules)
                {
                    try { passwordJobs += await RunPasswordThreshold(connection, scope, rule, DateTimeOffset.UtcNow, ct, live==true, separateNtlm: Work is not null && Runtime is not null); }
                    catch (Exception error) when (error is not OperationCanceledException && connection.FullState == ConnectionState.Open && !SemanticWork.ConnectionWait(error)) { passwordFailure = error; }
                }
            if (identity && scope.PluginId=="sli.windows.ad-dc" && live==false)
            {
                if (passwordFailure is not null) { sourceDiagnostics.Step = "password_threshold"; System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(passwordFailure); }
                return passwordJobs;
            }
            int jobs = 0;
            bool more = false;
            await using (var tx = await connection.BeginTransactionAsync(ct))
            {
                var sql = new DetectionSql(connection, tx, sourceDiagnostics);
                await sql.Execute("set local statement_timeout=0", ct);
                await sql.Execute("set local lock_timeout='1s'", ct);
                string key = "sli.attack-source:" + PasswordJson.Hash(scope.Document) + ":" + identity;
                var lease = (await sql.Rows("select pg_try_advisory_xact_lock(hashtextextended(@key,0)) as acquired",
                    ct, ("key", key))).Single();
                if (lease["acquired"]!.GetValue<bool>())
                    jobs = identity ? await identities.RunAsync(sql, source, DateTimeOffset.UtcNow, ct, skipFreshKerberos: HasLiveKerberos(source, identity))
                        : await precursors.RunAsync(sql, source, DateTimeOffset.UtcNow, ct, () => more = true);
                sourceDiagnostics.Step = "source_commit";
                await tx.CommitAsync(ct);
            }
            if (more) MoreWork?.Invoke();
            // The source pass committed; the failure belongs to the password rules, not to that commit.
            if (passwordFailure is not null) { sourceDiagnostics.Step = "password_threshold"; System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(passwordFailure); }
            return jobs + passwordJobs;
        }
        if(Work is null || Runtime is null) {
            var result=await RunSources(sources, async (source, identity) =>
            {
                int kerberosJobs = live != false && HasLiveKerberos(source, identity) ? await RunKerberos(db, source, diagnostics) : 0;
                return kerberosJobs + await Run(db, source, identity, diagnostics);
            }, ()=>db.FullState==ConnectionState.Open,ct,diagnostics);
            return result with {ImportSummary=importSummary, DefaultSources=defaultSources};
        }
        int added=0,failed=0,completed=0;
        // Queue the DC change reader before the heavier identity passes.
        foreach(var (source,identity) in sources.OrderBy(item => item.Identity)) {
            string key = PasswordJson.Hash(source["scope"]);
            async Task<DetectionBatch> RunSource(Func<NpgsqlConnection, DetectionDiagnostics, Task<int>> run)
            {
                var sourceDiagnostics=new DetectionDiagnostics();
                try {
                    await using var sourceDb = await Runtime.OpenAsync(ct);
                    int jobs = await run(sourceDb, sourceDiagnostics);
                    // The source transaction has committed. Reuse its slot and connection
                    // so publication cannot lose a race with the coordinator's risk poll.
                    if (!identity && jobs > 0 && PublishFresh is not null) await PublishFresh(sourceDb);
                    return new DetectionBatch(1,jobs){Completed=1};
                }
                catch(OperationCanceledException)when(ct.IsCancellationRequested){throw;}
                catch(Exception error)when(SemanticWork.ConnectionWait(error)){throw;}
                catch(Exception error){sourceDiagnostics.Add(error);sourceDiagnostics.Write("detections");return new DetectionBatch(1,0,1){FailureReasons=sourceDiagnostics.Counts};}
            }
            // A long identity or password pass must not occupy the Kerberos source's work key.
            var kerberos = live != false && HasLiveKerberos(source, identity)
                ? await Work.Run("live_kerberos:" + key, () => RunSource((connection, diagnostic) => RunKerberos(connection, source, diagnostic)), ct, live: live == true)
                : null;
            var batch = await Work.Run($"attack_source:{key}:{identity}:{live}",
                () => RunSource((connection, diagnostic) => Run(connection, source, identity, diagnostic)), ct, live: live == true);
            var ntlm = passwordThresholds && identity && source["scope"].Text("plugin_id") == "sli.windows.ad-dc"
                ? await Work.Run($"ntlm_history:{key}:{live}", () => RunSource((connection, _) =>
                    RunNtlmStep(connection, PasswordScope.Read(source["scope"]), live == true, ct)), ct)
                : null;
            added += ntlm?.Jobs ?? 0;
            failed += ntlm?.Failed ?? 0;
            if (ntlm is not null)
                foreach (var reason in ntlm.FailureReasons)
                    for (int i = 0; i < reason.Value!.GetValue<int>(); i++) diagnostics.Add(new JsonObject { ["reason"] = reason.Key });
            added += (batch?.Jobs ?? 0) + (kerberos?.Jobs ?? 0);
            failed += Math.Max(batch?.Failed ?? 0, kerberos?.Failed ?? 0);
            completed += Math.Max(batch?.Completed ?? 0, kerberos?.Completed ?? 0);
            foreach (var reason in (batch?.FailureReasons ?? []).Concat(kerberos?.FailureReasons ?? []))
                for (int i = 0; i < reason.Value!.GetValue<int>(); i++) diagnostics.Add(new JsonObject { ["reason"] = reason.Key });
        }
        return new(sources.Count,added,failed){Completed=completed,FailureReasons=diagnostics.Counts,ImportSummary=importSummary,DefaultSources=defaultSources};
    }
    internal static async Task<JsonObject> RefreshImportSummary(NpgsqlConnection db,CancellationToken ct)
    {
        // Detections read only short events; the former import refresh was retired with migration 372.
        await Task.CompletedTask;
        return new();
    }
    internal static async Task<JsonObject> ReadImportProgress(IDetectionSql sql,CancellationToken ct)
    {
        // Older installed schemas remain executable during staged upgrades.
        var ready=await sql.Rows("select to_regprocedure('public.semantic_import_progress320()') is not null as ready",ct);
        return ready[0]["ready"]!.GetValue<bool>() ? (await sql.Rows("select public.semantic_import_progress320() as progress",ct))[0]["progress"]!.DeepClone().AsObject() : new();
    }
    internal static async Task<DetectionBatch> RunSources(IReadOnlyList<(JsonObject Source,bool Identity)> sources,Func<JsonObject,bool,Task<int>> run,Func<bool> idle,CancellationToken ct,DetectionDiagnostics? diagnostics=null)
    {
        if(ct.IsCancellationRequested)return new();diagnostics??=new();int jobs=0,failed=0,completed=0;
        try { foreach(var (source,identity) in sources){if(ct.IsCancellationRequested)break;diagnostics.Step="source";try{int committed=await run(source,identity);D.Require(idle(),"detection_session_lost");jobs+=committed;completed++;}catch(OperationCanceledException)when(ct.IsCancellationRequested){throw;}catch(Exception error){diagnostics.Add(error);D.Require(idle(),"detection_session_lost");failed++;}} }
        finally { diagnostics.Write("detections"); }
        return new(sources.Count,jobs,failed){Completed=completed,FailureReasons=diagnostics.Counts};
    }
    internal static async Task<bool> Admit(IDetectionSql sql,JsonObject definition,CancellationToken ct)
    {
        var execution=definition["source_selector"]!["execution"]!.AsObject();var rows=await sql.Rows("select public.ensure_default_qw_policy(@id,1,@definition) as enabled",ct,("id",DetectionSignal.PolicyId(execution)),("definition",CanonicalJson.Serialize(definition,ensureAscii:false)));
        D.Require(rows.Count==1&&rows[0]["enabled"] is JsonValue v&&v.TryGetValue<bool>(out _),"detection_admission_unconfirmed");return rows[0]["enabled"]!.GetValue<bool>();
    }
    private static async Task<Dictionary<string, PasswordAttacks.Episode>> PasswordEpisodes(IDetectionSql sql,
        PasswordScope scope, string rule, DateTimeOffset from, bool liveSpray, CancellationToken ct,
        HashSet<string>? historyEntities = null)
    {
        var active = (await sql.Rows("select * from public.read_password_threshold_episodes418(@scope,@rule,@from)", ct,
            ("scope", scope.Document), ("rule", rule), ("from", from.AddSeconds(-PasswordAttacks.QuietSeconds))))
            .ToDictionary(row => D.Text(row["entity_key"]), row => PasswordAttacks.Episode.Read(D.Text(row["episode_key"]), row["facts"]!.AsObject()) with
            { ClosedAt = row["closed_at"] is { } closed ? D.Time(closed) : null });
        historyEntities?.UnionWith(active.Keys);
        if (liveSpray)
        {
            var saved = await sql.Rows("select * from public.read_live_spray721(@scope,@from)", ct,
                ("scope", scope.Document), ("from", from.AddSeconds(-PasswordAttacks.QuietSeconds)));
            foreach (var row in saved)
            {
                string entity = D.Text(row["entity_key"]);
                var prior = PasswordAttacks.Episode.Read(D.Text(row["episode_key"]), row["facts"]!.AsObject());
                if (!active.TryGetValue(entity, out var history) ||
                    history.ClosedAt is null && (prior.LastFailure > history.LastFailure ||
                        prior.LastFailure == history.LastFailure && prior.Attempts > history.Attempts))
                {
                    historyEntities?.Remove(entity);
                    active[entity] = prior;
                }
            }
        }
        return active;
    }

    private static async Task<int> PublishThresholds(IDetectionSql sql, PasswordScope scope, string rule,
        PasswordThresholdPolicy policy, IEnumerable<JsonObject> signals, Dictionary<JsonObject, JsonObject> fullStates,
        JsonArray states, bool live, bool liveSpray, bool lanes, bool batched, CancellationToken ct)
    {
        int jobs = 0;
        foreach (var batch in signals.Chunk(batched ? 64 : 1))
        {
            var episodes = new JsonArray();
            foreach (var signal in batch)
            {
                var facts = PasswordAttacks.Validate(signal);
                if (liveSpray && fullStates.Remove(signal, out var full)) facts = full;
                episodes.Add(new JsonObject { ["entity_key"] = signal["entity_key"]!.DeepClone(),
                    ["episode_key"] = signal["episode_key"]!.DeepClone(), ["facts"] = facts.DeepClone(), ["policy"] = policy.Document });
            }
            if (lanes)
            {
                var keys = await sql.Rows("select * from public.password_threshold_episodes519(@scope,@rule,@live,@episodes) order by ordinal", ct,
                    ("scope", scope.Document), ("rule", rule), ("live", live), ("episodes", episodes));
                for (int i=0;i<batch.Length;i++)
                {
                    batch[i]["episode_key"] = keys[i]["episode_key"].Copy();
                    episodes[i]!["episode_key"] = keys[i]["episode_key"].Copy();
                }
            }
            if (!live)
                for (int i = 0; i < batch.Length; i++)
                {
                    var state = episodes[i].Copy();
                    if (fullStates.Remove(batch[i], out var full)) state!["facts"] = full;
                    states.Add(state);
                }
            if (batched)
            {
                await ResolveThresholdBatch(sql, batch, ct);
                if (lanes) jobs += await EnqueueThresholdBatch(sql, batch, ct);
                else foreach (var signal in batch) jobs += await EnqueueResolved(sql, signal, ct);
            }
            else jobs += await Enqueue(sql, batch[0], ct);
        }
        return jobs;
    }

    internal static async Task<int> RunPasswordThreshold(NpgsqlConnection db, PasswordScope scope, string rule, DateTimeOffset now, CancellationToken ct,
        bool live = false, bool separateNtlm = false)
    {
        try
        {
            var policy = new PasswordThresholdPolicy();
            var definition = PasswordAttacks.PolicyDefinition(scope, rule, policy);
            var policyId = DetectionSignal.PolicyId(definition["source_selector"]!["execution"]!.AsObject());
            // Admission locks the policy row and its family. A history pass commits after
            // minutes on a backlog, and live job inserts would wait on that row lock, so
            // admission commits on its own. The live lane only reads the admitted policy;
            // risk evaluation rechecks the policy for every job.
            if (!live)
            {
                bool admitted;
                await using (var admission = await db.BeginTransactionAsync(ct))
                {
                    var admit = new DetectionSql(db, admission);
                    await admit.Execute("set local lock_timeout='1s'", ct);
                    admitted = (await admit.Rows("select public.admit_password_threshold418(@id,@definition) as enabled", ct,
                        ("id", policyId), ("definition", CanonicalJson.Serialize(definition, ensureAscii: false)))).Single().Flag("enabled");
                    if (!admitted) await RecordPasswordPass(admit, scope, rule, 0, "disabled", [], ct);
                    await admission.CommitAsync(ct);
                }
                if (!admitted) return 0;
            }
            await using var tx = await db.BeginTransactionAsync(ct);
            var sql = new DetectionSql(db, tx);
            // The live lane never shares a lock with a history pass. Its waits are short;
            // a long one is a defect and fails this poll instead of hiding it.
            await sql.Execute(live ? "set local lock_timeout='20s'" : "set local lock_timeout='1s'", ct);
            var schema = (await sql.Rows("""
                select to_regprocedure('public.password_live_pass721(jsonb,text,timestamptz)') is not null as bounded,
                       to_regprocedure('public.write_password_threshold_pass517(jsonb,text,bigint,text,jsonb)') is not null as batched,
                       to_regprocedure('public.password_threshold_pass519(jsonb,text,timestamptz,boolean)') is not null as lanes,
                       to_regprocedure('public.password_threshold_pass539(jsonb,text,timestamptz,boolean)') is not null as windowed,
                       to_regclass('public.failed_logon_cleanup535') is not null as failed_logon_counts,
                       to_regprocedure('public.ntlm_history620(jsonb,text[],timestamptz,timestamptz,bigint,boolean,text[],bigint)') is not null as ntlm,
                       to_regprocedure('public.ntlm_resume702(jsonb,boolean)') is not null as ntlm_pages,
                       to_regprocedure('public.read_ntlm_openings716(jsonb,timestamptz)') is not null as ntlm_openings,
                       to_regprocedure('public.verify_password_success574(bigint,jsonb)') is not null as standalone_success
                """, ct)).Single();
            bool batched = schema.Flag("batched"), lanes = schema.Flag("lanes");
            bool windowed = schema.Flag("windowed"), bounded = schema.Flag("bounded");
            bool liveSpray = bounded && live && rule == PasswordAttacks.Spray;
            if (live && !lanes) return 0;
            if (live)
            {
                if ((await sql.Rows(LiveAdmission, ct, ("id", policyId))).Single().Flag("enabled") != true)
                {
                    await tx.CommitAsync(ct);
                    return 0;
                }
            }
            JsonObject? progress = null;
            if (!bounded && rule == PasswordAttacks.Spray && schema.Flag("ntlm_pages"))
            {
                progress = (await sql.Rows("select * from public.ntlm_resume702(@scope,@live)", ct,
                    ("scope", scope.Document), ("live", live))).Single();
                if (progress["pass_at"] is { } passAt) now = D.Time(passAt);
                await sql.Execute("savepoint ntlm_pass", ct);
            }
            bool initialDue = bounded && !live && rule == PasswordAttacks.Spray &&
                (await sql.Rows("select public.ntlm_initial721(@s,@now,null) as due", ct,
                    ("s", scope.Document), ("now", now))).Single().Flag("due");
            bool queuedNtlm = false;
            (string, object?)[] passArgs = [("scope", scope.Document), ("rule", rule), ("now", now)];
            string passQuery = bounded && live ? "select * from public.password_live_pass721(@scope,@rule,@now)"
                : windowed ? "select * from public.password_threshold_pass539(@scope,@rule,@now,@live)"
                : lanes ? "select * from public.password_threshold_pass519(@scope,@rule,@now,@live)"
                : "select * from public.password_threshold_pass418(@scope,@rule,@now)";
            var pass = (await sql.Rows(passQuery, ct, lanes && !(bounded && live) ? [..passArgs, ("live", live)] : passArgs)).Single();
            long cursor = pass["cursor_id"]!.GetValue<long>(), end = pass["end_id"]!.GetValue<long>();
            var liveFloor = pass["floor_at"] is { } floor ? D.Time(floor) : now - PasswordAttacks.LiveWindow;
            var span = TimeSpan.FromSeconds(policy.WindowSeconds);
            var windows = new List<(DateTimeOffset From, DateTimeOffset Through)>();
            var freshIds = windowed ? new HashSet<long>() : null;
            long[]? selected = null;
            if (pass["seeds"] is JsonArray seeds)
            {
                if (live && seeds.Count > 0)
                {
                    if (bounded)
                    {
                        if (seeds.Count == 8192)
                            selected = seeds.Select(seed => seed![0]!.GetValue<long>()).ToArray();
                        // Do not read the empty intervals between distant seeds after a pause.
                        foreach (var seed in seeds)
                        {
                            var at = D.Time(seed![1]);
                            windows.Add((at - span, at));
                            if (liveSpray) freshIds!.Add(seed[0]!.GetValue<long>());
                        }
                    }
                    else windows.Add((D.Time(seeds[0]![1]) - span, D.Time(seeds[^1]![1])));
                }
                else if (!live)
                {
                    // A late failure can also make already-seen neighbors after it actionable.
                    foreach (var seed in seeds)
                    {
                        var at = D.Time(seed![1]);
                        windows.Add(((cursor == 0 ? now : at) - span, now - at <= span ? now : at + span));
                        freshIds!.Add(seed[0]!.GetValue<long>());
                    }
                }
            }
            else if (pass["first_at"] is { } first)
                windows.Add(((live || cursor != 0 ? D.Time(first) : now) - span, lanes ? D.Time(pass["last_at"]) : now));
            int jobs = 0;
            var states = new JsonArray();
            if (windows.Count > 0)
            {
                IReadOnlyDictionary<string, PasswordAttacks.SprayContinuity>? continuity = null;
                if (rule == PasswordAttacks.Spray && schema.Flag("failed_logon_counts"))
                {
                    var retained = await sql.Rows("select * from public.read_spray_continuity535(@scope,@now)", ct,
                        ("scope", scope.Document), ("now", now));
                    continuity = retained.ToDictionary(row => D.Text(row["entity_key"]), row => new PasswordAttacks.SprayContinuity(
                        D.Text(row["episode_key"]), D.Time(row["first_at"]), D.Time(row["last_failure"])));
                    // Older schemas have only the dates of a live episode.
                    if (!bounded)
                    {
                        foreach (var (opening, last) in ReachableEpisodes(windows, retained.Where(row => !row.Flag("history"))
                            .Select(row => (D.Time(row["first_at"]).AddTicks(-10), D.Time(row["last_failure"])))))
                        {
                            if (windowed && !live)
                                windows.Add((opening, last));
                            else if (opening < windows[0].From)
                                windows[0] = (opening, windows[0].Through);
                        }
                    }
                }
                var rows = new List<DetectionRow>();
                int pageSize = batched ? 8192 : 4000;
                int scanned = 0;
                string query = windowed
                    ? "select * from public.read_password_threshold_events539(@scope,@rule,@live,@from,@after,@id,@now,@end,@limit)"
                    : batched ? "select * from public.read_password_threshold_events517(@scope,@rule,@from,@after,@id,@now,@end,@limit)"
                    : "select * from public.read_password_threshold_events418(@scope,@rule,@from,@after,@id,@now,@end)";
                foreach (var (start, through) in MergePasswordWindows(windows))
                {
                    if (bounded)
                        await sql.Execute("select public.open_password_window721(@scope,@rule,@live,@from,@through,@end,@seen,@selected)", ct,
                            ("scope", scope.Document), ("rule", rule), ("live", live), ("from", start),
                            ("through", through), ("end", Math.Max(end, cursor)),
                            ("seen", pass["seen_id"]?.GetValue<long>() ?? cursor), ("selected", selected));
                    var after = start;
                    long id = 0;
                    while (true)
                    {
                        (string, object?)[] args = [("scope", scope.Document), ("rule", rule), ("from", start),
                            ("after", after), ("id", id), ("now", through), ("end", windowed ? Math.Max(end, cursor) : end)];
                        if (batched) args = [..args, ("limit", pageSize)];
                        if (windowed) args = [..args, ("live", live)];
                        var page = bounded ? await sql.Rows("fetch forward 8192 from password_window721", ct)
                            : await sql.Rows(query, ct, args);
                        foreach (var row in page)
                        {
                            id = row["native_id"]!.GetValue<long>();
                            after = D.Time(row["occurred_at_utc"]);
                            if (windowed && row.Flag("pending")) continue;
                            // Live facts cover work that history has not yet absorbed.
                            if (windowed && live && !liveSpray && (id > cursor || row.Flag("history_pending"))) freshIds!.Add(id);
                            rows.Add(new(new(scope, "core_event", id.ToString(System.Globalization.CultureInfo.InvariantCulture), D.Text(row["sha256"])),
                                after, row["event_id"]!.GetValue<int>(), Fields: row["fields"]!.AsObject()));
                        }
                        scanned += page.Count;
                        SemanticWork.Progress(new JsonObject { ["cursor"] = new JsonObject { ["rule"] = rule, ["scanned"] = scanned,
                            ["occurred_at_utc"] = D.Stamp(after) }, ["heartbeat"] = D.Stamp(DateTimeOffset.UtcNow) });
                        if (page.Count < pageSize) break;
                    }
                    if (bounded) await sql.Execute("close password_window721", ct);
                }
                var from = windows.Min(window => window.From);
                bool ntlm = rule == PasswordAttacks.Spray && schema.Flag("ntlm") &&
                    rows.Any(row => row.EventId == 4776 && PasswordAttacks.Station(row) is not null);
                if (ntlm) from -= PasswordAttacks.SlowWindow;
                var active = await PasswordEpisodes(sql, scope, rule, from, liveSpray, ct);
                IReadOnlyDictionary<string, PasswordAttacks.SprayContinuity>? openings = null;
                if (!bounded && live && ntlm && schema.Flag("ntlm_openings"))
                {
                    var retained = await sql.Rows("select * from public.read_ntlm_openings716(@scope,@now)", ct,
                        ("scope", scope.Document), ("now", now));
                    openings = retained.ToDictionary(row => D.Text(row["entity_key"]), row => new PasswordAttacks.SprayContinuity(
                        D.Text(row["episode_key"]), D.Time(row["first_at"]), D.Time(row["last_failure"])));
                }
                if (ntlm && bounded)
                    queuedNtlm = await QueueNtlm(sql, scope, policy, rows, freshIds!, active, cursor, Math.Max(end, cursor), live, now, liveFloor, ct);
                else if (ntlm && freshIds is not null && !await PasswordAttacks.WarmNtlm(sql, scope, policy, rows,
                    freshIds, active, Math.Max(end, cursor), live, ct, progress, now, openings))
                {
                    await tx.CommitAsync(ct);
                    return 0;
                }
                var successes = new List<JsonObject>();
                var fullStates = new Dictionary<JsonObject, JsonObject>(ReferenceEqualityComparer.Instance);
                var signals = PasswordAttacks.Evaluate(scope, rule, policy, rows, cursor, active, now,
                    prioritizeLive: batched, excludeUnknown: schema.Flag("failed_logon_counts"), continuity: continuity, freshIds: freshIds,
                    publishSuccess: schema.Flag("standalone_success") ? successes.Add : null,
                    saveState: live && !liveSpray ? null : fullStates.Add, openings: openings, fastNtlm: bounded);
                if (live) signals = signals.Where(signal => D.Time(signal["occurred_at_utc"]) >= liveFloor);
                // The episode locks are shared with the live lane only for its short commit.
                // Losing a whole history pass to a one-second wait would cost far more.
                else if (lanes) await sql.Execute("set local lock_timeout='30s'", ct);
                jobs += await PublishThresholds(sql, scope, rule, policy, signals, fullStates, states, live, liveSpray, lanes, batched, ct);
                if (live) successes.RemoveAll(signal => D.Time(signal["occurred_at_utc"]) < liveFloor);
                if (successes.Count > 0 && await Admit(sql, PasswordAttacks.PolicyDefinition(scope, PasswordAttacks.Success, policy), ct))
                {
                    foreach (var batch in successes.Chunk(64))
                    {
                        foreach (var signal in batch) PasswordAttacks.ValidateSuccess(signal);
                        await ResolveThresholdBatch(sql, batch, ct);
                        jobs += await EnqueueThresholdBatch(sql, batch, ct);
                    }
                }
            }
            if (progress?["page"] is not null)
                await PasswordAttacks.ClearNtlmPages(sql, scope, live, ct);
            if (live && bounded)
                await sql.Execute("select public.complete_password_live721(@scope,@rule,@end,@now)", ct,
                    ("scope", scope.Document), ("rule", rule), ("end", end), ("now", now));
            else if (live && (windows.Count > 0 || windowed && pass.Flag("advanced")))
                await sql.Execute("select public.complete_password_threshold_live519(@scope,@rule,@end)", ct,
                    ("scope", scope.Document), ("rule", rule), ("end", end));
            bool pendingInitial = initialDue && cursor == 0 && queuedNtlm && jobs == 0 && states.Count == 0;
            if (initialDue)
                await sql.Execute("select public.ntlm_initial721(@s,null,@end)", ct,
                    ("s", scope.Document), ("end", pendingInitial ? end : -1L));
            if (!live && !pendingInitial) await RecordPasswordPass(sql, scope, rule, end, "current", states, ct, batched);
            await tx.CommitAsync(ct);
            // Sequential callers also drain one background step after the fast commit.
            if (bounded && rule == PasswordAttacks.Spray && !separateNtlm)
                jobs += await RunNtlmStep(db, scope, live, ct);
            return jobs;
        }
        catch (Exception error) when (!live && error is not OperationCanceledException && !ct.IsCancellationRequested && db.FullState == ConnectionState.Open && !SemanticWork.ConnectionWait(error))
        {
            try
            {
                await using var tx = await db.BeginTransactionAsync(ct);
                var sql = new DetectionSql(db, tx);
                await sql.Execute("set local lock_timeout='1s'", ct);
                await RecordPasswordPass(sql, scope, rule, 0, "failed", [], ct);
                await tx.CommitAsync(ct);
            }
            catch (PostgresException) when (!ct.IsCancellationRequested) { }
            throw;
        }
    }

    // Rows of a published episode are read again only when this pass can continue it.
    // No rule joins failures more than the slow window apart. Without this limit one
    // finished attack makes every later pass read all events since that attack began.
    internal static (DateTimeOffset From, DateTimeOffset Through)[] ReachableEpisodes(
        IReadOnlyCollection<(DateTimeOffset From, DateTimeOffset Through)> windows,
        IEnumerable<(DateTimeOffset From, DateTimeOffset Through)> episodes)
    {
        var from = windows.Min(window => window.From) - PasswordAttacks.SlowWindow;
        var through = windows.Max(window => window.Through) + PasswordAttacks.SlowWindow;
        return episodes.Where(episode => episode.Through >= from && episode.From <= through).ToArray();
    }

    private static IEnumerable<(DateTimeOffset From, DateTimeOffset Through)> MergePasswordWindows(
        List<(DateTimeOffset From, DateTimeOffset Through)> windows)
    {
        windows.Sort((left, right) => left.From.CompareTo(right.From));
        var current = windows[0];
        foreach (var window in windows.Skip(1))
        {
            if (window.From <= current.Through)
            {
                if (window.Through > current.Through) current.Through = window.Through;
                continue;
            }
            yield return current;
            current = window;
        }
        yield return current;
    }

    private static Task RecordPasswordPass(IDetectionSql sql, PasswordScope scope, string rule, long cursor, string state, JsonArray episodes, CancellationToken ct, bool batched = false) =>
        sql.Execute(batched ? "select public.write_password_threshold_pass517(@scope,@rule,@cursor,@state,@episodes)"
            : "select public.write_password_threshold_pass418(@scope,@rule,@cursor,@state,@episodes)", ct,
            ("scope", scope.Document), ("rule", rule), ("cursor", cursor), ("state", state), ("episodes", episodes));
    internal static async Task<IReadOnlyList<DetectionRow>> ReadIdentity(IDetectionSql sql,PasswordScope scope,CancellationToken ct,long[]? refs=null)
    {
        bool snapshot=scope.PluginId=="sli.ad-snapshot";string query=snapshot?"select * from public.read_identity_attack_snapshot_v301(@scope::jsonb,@refs::bigint[])":"select * from public.read_identity_attack_events_v301(@scope::jsonb,@refs::bigint[])";
        var rows=await sql.Rows(query,ct,("scope",scope.Document),("refs",refs));return snapshot?DetectionNative.Snapshots(scope,rows):DetectionNative.ParseEvents(scope,rows,true);
    }
    internal static async Task<int> RunIdentity(IDetectionSql sql,JsonObject source,DateTimeOffset now,CancellationToken ct,
        bool kerberosLive = false, bool skipFreshKerberos = false)
    {
        var scope=PasswordScope.Read(source["scope"]);bool snapshot=scope.PluginId=="sli.ad-snapshot";var policy=new IdentityAttackPolicy();var enabled=new HashSet<string>();
        // Migration 633 extends the policy allowlist. Earlier schemas reject these rules and abort the transaction.
        var defaults = snapshot || kerberosLive ? null : (await sql.Rows("""
            select exists(select 1 from public.schema_migrations where version=633 and name='directory_defaults') as directory_defaults,
                   exists(select 1 from public.schema_migrations where version=664 and name='kerberos_tickets') as ticket_defaults
            """, ct)).Single();
        foreach (var rule in IdentityAttacks.Rules.Keys.Where(rule => kerberosLive ? IdentityAttacks.IsRoasting(rule)
            : (rule == "qw.ad-preauth-disabled") == snapshot))
        {
            if (defaults?.Flag("ticket_defaults") != true && IdentityAttacks.IsTicket(rule)) continue;
            if (defaults?.Flag("directory_defaults") != true && rule is IdentityAttacks.DcSync or IdentityAttacks.NewAdmin) continue;
            var definition = IdentityAttacks.PolicyDefinition(scope, rule, policy);
            bool admitted = skipFreshKerberos && IdentityAttacks.IsRoasting(rule)
                ? (await sql.Rows(LiveAdmission, ct, ("id", DetectionSignal.PolicyId(definition["source_selector"]!["execution"]!.AsObject())))).Single().Flag("enabled")
                : await Admit(sql, definition, ct);
            if (admitted) enabled.Add(rule);
        }
        if (enabled.Count == 0) return 0;
        var fresh = now.AddMinutes(-5);
        var rows = kerberosLive
            ? DetectionNative.ParseEvents(scope, await sql.Rows("select * from public.read_live_kerberos530(@scope,@from,@through)", ct,
                ("scope", scope.Document), ("from", fresh.AddSeconds(-policy.KerberoastSeconds)), ("through", now)), identity: true)
            : await ReadIdentity(sql, scope, ct);
        var signals = snapshot ? IdentityAttacks.EvaluateSnapshot(scope, rows, now, policy) : IdentityAttacks.Evaluate(scope, rows, now, policy);
        bool replication = enabled.Contains(IdentityAttacks.DcSync), membership = enabled.Contains(IdentityAttacks.NewAdmin);
        if (replication || membership)
        {
            var directory = await DirectorySignals(sql, scope, now, policy, replication, membership, null, ct);
            // The same grant must not also open the generic group-addition problem.
            var grants = directory.Where(s => s.Text("rule_id") == IdentityAttacks.NewAdmin)
                .Select(s => D.Text(s["entity_key"])).ToHashSet();
            signals = signals.Where(s => s.Text("rule_id") != "qw.privileged-group-addition" ||
                !grants.Contains(D.Text(s["entity_key"]))).Concat(directory).ToArray();
        }
        if (enabled.Any(IdentityAttacks.IsTicket))
            signals = signals.Concat(await TicketSignals(sql, scope, now, policy, ct)).ToArray();
        int jobs = 0;
        IReadOnlyList<JsonObject>? ticketProof = null;
        foreach (var signal in signals)
        {
            string rule = D.Text(signal["rule_id"]);
            var at = D.Time(signal["occurred_at_utc"]);
            if (!enabled.Contains(rule) || kerberosLive && at < fresh || skipFreshKerberos && IdentityAttacks.IsRoasting(rule) && at >= fresh)
                continue;
            if (!IdentityAttacks.IsTicket(rule) && rule is not (IdentityAttacks.DcSync or IdentityAttacks.NewAdmin) &&
                (!IdentityAttacks.IsRoasting(rule) || !(kerberosLive || skipFreshKerberos)))
            {
                var episode = await sql.Rows("select public.identity_attack_episode_v301(@scope::jsonb,@rule,@entity,@at,@seed) as episode", ct,
                    ("scope", scope.Document), ("rule", rule), ("entity", D.Text(signal["entity_key"])), ("at", at), ("seed", D.Text(signal["episode_key"])));
                D.Require(episode.Count == 1 && PasswordJson.Hex(D.Text(episode[0]["episode"])), "identity_attack_episode_invalid");
                signal["episode_key"] = episode[0]["episode"]!.DeepClone();
            }
            if (IdentityAttacks.IsTicket(rule))
            {
                // Recheck the whole domain, including late TGTs, once for this batch.
                ticketProof ??= await TicketSignals(sql, scope, now, policy, ct);
                IdentityAttacks.Validate(signal);
                if (!ticketProof.Any(item => JsonNode.DeepEquals(item, signal))) continue;
            }
            else await VerifyIdentity(sql, signal, ct);
            jobs += await Enqueue(sql, signal, ct);
        }return jobs;
    }
    private static async Task<IReadOnlyList<JsonObject>> DirectorySignals(IDetectionSql sql, PasswordScope scope,
        DateTimeOffset now, IdentityAttackPolicy policy, bool replication, bool membership, long[]? refs, CancellationToken ct)
    {
        // The v301 window is only 20 minutes and omits replication events. Read
        // attested DC rows with the same origin binding used for disabled logons.
        var native = await sql.Rows("""
            select id,event_id,time_created_utc,encode(normalized_hash,'hex') as sha256,
                computer,channel,provider_name,event_data_json,domain_id
            from public.semantic_event_source355
            where source_origin-'agent_id'-'log_source_id'=@scope::jsonb
              and channel='Security' and provider_name='Microsoft-Windows-Security-Auditing'
              and (@refs::bigint[] is null or id=any(@refs))
              and time_created_utc between @start and @now
              and (@replication and event_id=4662 and event_data_json ? 'replication_rights'
                   or @membership and event_id in (4720,4728,4732,4756))
              and (event_id=4720 or time_created_utc>=@since)
            limit 10001
            """, ct, ("scope", scope.Document), ("refs", refs), ("start", now.AddHours(-2)), ("now", now),
            ("since", now.AddHours(-1)), ("replication", replication), ("membership", membership));
        D.Require(native.Count <= 10000, "identity_attack_window_truncated");
        if (native.Count == 0) return [];
        var rows = native.Select(e => new DetectionRow(
            new(scope, "core_event", e["id"]!.ToString(), D.Text(e["sha256"])), D.Time(e["time_created_utc"]),
            (int)e.Number("event_id"), D.Text(e["computer"]), e["event_data_json"]!.AsObject())
            { Channel = D.Text(e["channel"]), Provider = D.Text(e["provider_name"]) }).ToArray();
        var domains = native.Select(e => e.Number("domain_id")).Distinct().ToArray();
        D.Require(domains.Length == 1 && domains[0] > 0, "identity_attack_source_invalid");
        List<JsonObject> computers = [];
        if (rows.Any(r => r.EventId == 4662))
        {
            var directory = new PasswordScope(scope.InstallationId, "sli.ad-snapshot", $"domain:{domains[0]}", "directory-v1", "");
            computers = await sql.Rows("""
                with admitted as materialized (
                    select @scope::jsonb as scope where public.finding_evidence_scope_allowed(
                        (@scope::jsonb->>'installation_id')::uuid,'sli.ad-snapshot',@scope::jsonb->>'source_instance_id',
                        'directory-v1','','ad_directory_observation'))
                select jsonb_build_object('identity',jsonb_build_object('kind','ad_computer',
                    'object_sid',r.attributes_json#>'{identity,object_sid}'),
                    'attributes',jsonb_build_object('sam_account_name',r.attributes_json#>'{attributes,sam_account_name}',
                        'user_account_control',r.attributes_json#>'{attributes,user_account_control}',
                        'primary_group_id',r.attributes_json#>'{attributes,primary_group_id}')) as attributes_json
                from admitted a
                cross join lateral public.read_identity_attack_snapshot_v301(a.scope,null) r
                where r.attributes_json#>>'{identity,kind}'='ad_computer'
                  and (lower(r.attributes_json#>>'{attributes,sam_account_name}')=any(@names)
                       or r.attributes_json#>>'{identity,object_sid}'=any(@sids))
                """, ct, ("scope", directory.Document),
                ("names", rows.Where(r => r.EventId == 4662).Select(r => r.Get("SubjectUserName").ToLowerInvariant()).Distinct().ToArray()),
                ("sids", rows.Where(r => r.EventId == 4662).Select(r => r.Get("SubjectUserSid").ToUpperInvariant()).Distinct().ToArray()));
        }
        return IdentityAttacks.EvaluateDirectory(scope, rows, now, computers.Select(c => c["attributes_json"]!.AsObject()), policy);
    }

    internal static async Task VerifyIdentity(IDetectionSql sql,JsonObject signal,CancellationToken ct)
    {
        var policy=IdentityAttacks.Validate(signal);var refs=signal["evidence_refs"]!.AsArray().Select(DetectionRef.Read).ToArray();var scope=refs[0].Scope;
        string rule = D.Text(signal["rule_id"]);
        if (IdentityAttacks.IsTicket(rule))
        {
            var matches = await TicketSignals(sql, scope, D.Time(signal["received_at_utc"]), policy, ct);
            D.Require(matches.Any(item => JsonNode.DeepEquals(item, signal)), "identity_attack_native_proof_invalid");
            return;
        }
        if (rule is IdentityAttacks.DcSync or IdentityAttacks.NewAdmin)
        {
            var rebuilt = await DirectorySignals(sql, scope, D.Time(signal["received_at_utc"]), policy,
                rule == IdentityAttacks.DcSync, rule == IdentityAttacks.NewAdmin, refs.Select(r => long.Parse(r.NativeId)).ToArray(), ct);
            D.Require(rebuilt.Count == 1 && JsonNode.DeepEquals(rebuilt[0], signal), "identity_attack_native_proof_invalid");
            return;
        }
        var rows=await ReadIdentity(sql,scope,ct,refs.Select(r=>long.Parse(r.NativeId)).ToArray());
        var candidates=scope.PluginId=="sli.ad-snapshot"?IdentityAttacks.EvaluateSnapshot(scope,rows,D.Time(signal["occurred_at_utc"]),policy):IdentityAttacks.Evaluate(scope,rows,D.Time(signal["occurred_at_utc"]),policy);
        var matching=candidates.FirstOrDefault(s=>new[]{"rule_id","entity_key","evidence_refs","identity_context","occurred_at_utc","severity_reasons"}.All(key=>JsonNode.DeepEquals(s[key],signal[key])));D.Require(matching!=null,"identity_attack_native_proof_invalid");
        if(!JsonNode.DeepEquals(matching!["episode_key"],signal["episode_key"])){
            var known=await sql.Rows("select public.identity_attack_episode_known_v301(@scope::jsonb,@rule,@entity,@episode) as known",ct,("scope",scope.Document),("rule",D.Text(signal["rule_id"])),("entity",D.Text(signal["entity_key"])),("episode",D.Text(signal["episode_key"])));D.Require(known.Count==1&&known[0]["known"]?.GetValue<bool>()==true,"identity_attack_episode_invalid");
        }
    }
    internal static IReadOnlyList<DetectionRow> FileRows(PasswordScope scope,IEnumerable<JsonObject> rows,string host)=>rows.Select(row=>new DetectionRow(new(scope with{CollectionScopeId=D.Text(row["collection_scope_id"])},"file_audit_observation",D.Text(row["native_id"]),D.Text(row["sha256"])),D.Time(row["occurred_at_utc"]),Host:host,Record:row["document"]!.AsObject())).ToArray();
    internal static async Task<int> RunPrecursors(IDetectionSql sql,JsonObject source,DateTimeOffset now,CancellationToken ct,Action? moreWork=null)
    {
        var scope=PasswordScope.Read(source["scope"]);var policies=await sql.Rows("select public.read_t109_policy() as policy",ct);var policy=PrecursorPolicy.Read(policies.Single()["policy"]);var (rows,cut)=await sql.Page("select * from public.read_t109_native(@scope::jsonb)",ct,("scope",scope.Document));
        IReadOnlyList<JsonObject> signals;
        var pendingStops = new HashSet<string>(StringComparer.Ordinal);
        if(scope.PluginId=="sli.file-audit"){
            var exclusions=(source["config"]?["service_account_exclusions"]?.AsArray()??[]).Select(n=>n!.GetValue<string>());policy=policy with{BackupSids=(policy.BackupSids??[]).Concat(exclusions).Distinct().Order(StringComparer.Ordinal).ToArray()};policy.Validate();var context=new List<JsonObject>();
            if(rows.Count>0){var start=rows.Min(r=>D.Time(r["occurred_at_utc"]));var end=rows.Max(r=>D.Time(r["occurred_at_utc"]));int padding=Math.Max(policy.FastSeconds,policy.ReadSeconds);var ranges=end-start+TimeSpan.FromSeconds(2*padding)>TimeSpan.FromDays(2)?new[]{(start.AddSeconds(-padding),start.AddSeconds(padding)),(end.AddSeconds(-padding),end.AddSeconds(padding))}:new[]{(start.AddSeconds(-padding),end.AddSeconds(padding))};
                foreach(var (from,to) in ranges)context.AddRange(await sql.Rows("select * from public.read_t109_native(@scope::jsonb,@from,@to)",ct,("scope",scope.Document),("from",from),("to",to)));
            }
            signals=AttackPrecursors.DetectFiles(FileRows(scope,context.Take(10000).Concat(rows),D.Text(source["host_name"])),now,policy);if(context.Count>10000)foreach(var s in signals)s["quality"]="degraded";
        }else{
            string instance=D.Text(source["instance_name"]);var services=AttackPrecursors.AgentServices.Concat(new[]{instance==""?"sliagent":"sli-agent-"+instance.ToLowerInvariant(),instance==""?"sli agent":"sli agent ("+instance+")"});
            var healthRows=await sql.Rows("select public.read_t109_agent_health(@scope::jsonb) as context",ct,("scope",scope.Document));var context=healthRows.Single()["context"];
            var events = DetectionNative.ParseEvents(scope, rows).Where(row => !WindowsOwnTasks.Match(row)).ToArray();
            var native = await ExcludeExpectedAgentStops(sql, scope, events,
                now, policy, context?["agent"]?["collection_policy"], pendingStops, ct);
            native = await ExcludeOwnFolderAudit(sql, scope, native, ct);
            var detected = AttackPrecursors.DetectEvents(native,now,policy,services).ToList();
            foreach (var row in native.Where(r => r.EventId == 5156 && r.At <= now && scope.PluginId == "sli.windows.ad-dc"))
            {
                var decision = (await sql.Rows("""
                    select public.adws_observe621(@scope::jsonb,@id::bigint,@at,@hash) as severity
                    """, ct, ("scope", scope.Document), ("id", row.Ref.NativeId), ("at", row.At), ("hash", row.Ref.Sha256))).Single();
                if (decision.Text("severity") is { } severity)
                    detected.Add(AttackPrecursors.AdwsSignal(row, policy, now, severity));
            }
            signals = detected;
            if(context is JsonObject healthContext){var health=DetectionHealth.Project(healthContext,now);var recent=await sql.Rows("select signal_id from public.read_t109_recent_threats(@scope::jsonb)",ct,("scope",scope.Document));var threats=signals.ToList();foreach(var r in recent){var stored=await sql.Rows("select document_json from public.semantic_qw_signals where signal_id=@id",ct,("id",D.Text(r["signal_id"])));if(stored.Count==1){var s=stored[0]["document_json"]!.AsObject();D.Require(DetectionSignal.Id(s)==D.Text(r["signal_id"]),"t109_signal_conflict");AttackPrecursors.Validate(s);threats.Add(s);}}
                signals=signals.Concat(threats.Select(t=>AttackPrecursors.SilenceSignal(t,health,now)).OfType<JsonObject>()).ToArray();
            }
        }
        int jobs = 0;
        // Operations are chained in event order, whatever the order of the rows.
        var chains = SaclChains(signals);
        foreach (var original in signals.OrderBy(s => s.Text("rule_id") == DcAuditEvents.Sacl
            ? D.Time(s["occurred_at_utc"]) : DateTimeOffset.MinValue))
        {
            var item = await BindEpisode(sql, original, ct, chains.GetValueOrDefault(original));
            if (!await Admit(sql, AttackPrecursors.PolicyDefinition(item), ct)) continue;
            await VerifyPrecursors(sql, item, source, now, ct);
            if (item.Text("rule_id") is DcAuditEvents.BackupKey or DcAuditEvents.Laps)
            {
                // Reads of different objects can arrive in
                // separate batches. Claim one verified witness per account/window.
                var claimed = await sql.Rows("""
                    insert into public.semantic_t109_episodes(execution_key,episode_key,scope_json,storage_kind,anchor_ref,first_seen,last_seen)
                    values(@entity,@episode,@scope::jsonb,'core_event',@anchor::jsonb,@at,@at)
                    on conflict(execution_key,episode_key) do nothing returning episode_key
                    """, ct, ("entity", item.Text("entity_key")), ("episode", item.Text("episode_key")),
                    ("scope", scope.Document), ("anchor", item["evidence_refs"]![0]), ("at", D.Time(item["occurred_at_utc"])));
                if (claimed.Count == 0) continue;
            }
            jobs += await Enqueue(sql, item, ct);
        }
        string kind=scope.PluginId=="sli.file-audit"?"file_audit_observation":scope.PluginId=="sli.workstations"?"workstation_observation":"core_event";
        // One statement for the page: a row at a time costs thousands of round trips.
        var read=rows.Select(r=>D.Text(r["native_id"])).Distinct().Where(id=>!pendingStops.Contains(id)).Order(StringComparer.Ordinal).ToArray();
        if(read.Length>0)await sql.Execute("insert into public.semantic_t109_seen(source_key,native_id,scope_json,storage_kind) select @key,native_id,@scope::jsonb,@kind from unnest(@natives) as native_id on conflict do nothing",ct,("key",D.Hash(scope.Document)),("natives",read),("scope",scope.Document),("kind",kind));
        // A page of nothing but stops still awaiting the agent's report is not progress.
        if(cut&&rows.Count>pendingStops.Count)moreWork?.Invoke();return jobs;
    }

    internal static async Task<IReadOnlyList<DetectionRow>> ExcludeExpectedAgentStops(IDetectionSql sql, PasswordScope scope,
        IReadOnlyList<DetectionRow> rows, DateTimeOffset now, PrecursorPolicy policy, JsonNode? collection,
        HashSet<string> pending, CancellationToken ct)
    {
        // The shipped MSI stops SLIAgentNet. Other service aliases, commands,
        // uninstalls and start-type changes keep their original rule behavior.
        string[] msiServices = ["sliagentnet", "sli agent .net"];
        var stops = rows.Where(row => row.EventId == 7036 && row.Channel == "System" &&
            row.Provider == "Service Control Manager" &&
            AttackPrecursors.EventReason(row, policy, msiServices)?.Rule == "qw.agent-tamper").ToArray();
        if (stops.Length == 0) return rows;

        var excluded = new HashSet<string>(StringComparer.Ordinal);
        var updateStops = new List<DetectionRow>(stops.Length);
        foreach (var stop in stops)
        {
            if (stop.Get("WindowsShutdown") == "true")
                excluded.Add(stop.Ref.NativeId);
            else
                updateStops.Add(stop);
        }
        if (updateStops.Count == 0)
            return rows.Where(row => !excluded.Contains(row.Ref.NativeId)).ToArray();

        var outcomes = (await sql.Rows("select * from public.read_t109_agent_update_stops581(@scope::jsonb,@stops)",
            ct, ("scope", scope.Document), ("stops", updateStops.Select(row => row.At).Distinct().ToArray())))
            .ToDictionary(row => D.Time(row["stop_at"]));
        var grace = TimeSpan.FromSeconds(DetectionHealth.ContactGraceSeconds(collection));
        foreach (var stop in updateStops)
        {
            var outcome = outcomes.GetValueOrDefault(stop.At);
            if (outcome?["installed"]?.GetValue<bool>() == true)
            {
                excluded.Add(stop.Ref.NativeId);
                continue;
            }
            // Measure the existing contact grace from the stop by comparing elapsed
            // time since the offer on each clock. Leave future-dated stops eligible.
            bool waitForReport = outcome is not null && now - D.Time(outcome["offered_at"]) -
                (stop.At - D.Time(outcome["agent_offered_at"])) <= grace;
            if (stop.At > now || waitForReport)
            {
                excluded.Add(stop.Ref.NativeId);
                pending.Add(stop.Ref.NativeId);
            }
        }
        return rows.Where(row => !excluded.Contains(row.Ref.NativeId)).ToArray();
    }
    // SLI writing its own folder audit list is not an attack. The events stay in the
    // journal; they give no signal, so detector and publication cannot disagree.
    private static async Task<IReadOnlyList<DetectionRow>> ExcludeOwnFolderAudit(IDetectionSql sql, PasswordScope scope,
        IReadOnlyList<DetectionRow> rows, CancellationToken ct)
    {
        var changes = rows.Where(row => scope.PluginId == "sli.windows.ad-dc" && row.EventId == 4907
            && row.Ref.Kind == "core_event").ToDictionary(row => long.Parse(row.Ref.NativeId, CultureInfo.InvariantCulture));
        if (changes.Count == 0) return rows;
        var installed = (await sql.Rows("""
            select to_regprocedure('public.folder_audit_own752(bigint[])') is not null as available,
                   to_regprocedure('public.folder_audit_legacy_own756(bigint[])') is not null as legacy
            """, ct)).Single();
        if (!installed.Flag("available")) return rows;
        var own = (await sql.Rows("select * from public.folder_audit_own752(@ids)", ct, ("ids", changes.Keys.ToArray())))
            .Where(command => changes.TryGetValue(command.Number("event_id"), out var row)
                && FolderAuditOwn.Ours(command.Text("action")!, row.Get("OldSd"), row.Get("NewSd"),
                    command["sacl"], command.Flag("important")))
            .Select(command => command.Number("event_id").ToString(CultureInfo.InvariantCulture)).ToHashSet(StringComparer.Ordinal);
        // Events an older release stored without the descriptors; the database tells which are ours.
        if (installed.Flag("legacy"))
            own.UnionWith((await sql.Rows("select event_id from public.folder_audit_legacy_own756(@ids)", ct, ("ids", changes.Keys.ToArray())))
                .Select(row => row.Number("event_id").ToString(CultureInfo.InvariantCulture)));
        return rows.Where(row => !own.Contains(row.Ref.NativeId)).ToArray();
    }
    internal static async Task<JsonObject> BindEpisode(IDetectionSql sql,JsonObject original,CancellationToken ct,(DateTimeOffset First,DateTimeOffset Last)? chain=null)
    {
        string rule=D.Text(original["rule_id"]);if(rule==DcAuditEvents.Sacl)return await BindSaclOperation(sql,original,chain,ct);if(rule is not ("qw.mass-file-read" or "qw.file-ransom-fast" or "qw.agent-silenced"))return original;
        var item=(JsonObject)original.DeepClone();var context=item["attack_context"]!;var policy=PrecursorPolicy.Read(context["policy"]);var execution=DetectionSignal.Execution(item);if(rule=="qw.mass-file-read")execution["scope"]!["collection_scope_id"]="";string key=D.Hash(new JsonArray(execution,JsonValue.Create(D.Text(item["entity_key"]))));var first=D.Time(context["first"]);var last=D.Time(context["last"]);int seconds=rule=="qw.file-ransom-fast"?policy.FastSeconds:policy.ReadSeconds;
        await sql.Execute("select pg_advisory_xact_lock(hashtextextended(@key,0))",ct,("key",key));var rows=await sql.Rows("select episode_key,anchor_ref from public.semantic_t109_episodes where execution_key=@key and first_seen<=@end and last_seen>=@start order by first_seen,episode_key for update",ct,("key",key),("end",last.AddSeconds(seconds)),("start",first.AddSeconds(-seconds)));D.Require(rows.Count<=1,"t109_late_episode_bridge");
        var anchor=rows.Count==0?item["evidence_refs"]![0]!.DeepClone():rows[0]["anchor_ref"]!.DeepClone();string episode=rows.Count==0?D.Text(item["episode_key"]):D.Text(rows[0]["episode_key"]);
        if(rule=="qw.mass-file-read"){
            var refs=item["evidence_refs"]!.AsArray().Select(DetectionRef.Read).Append(DetectionRef.Read(anchor)).Distinct().OrderBy(r=>!JsonNode.DeepEquals(r.Document,anchor)).ThenBy(r=>r.SortKey,StringComparer.Ordinal).ToArray();D.Require(refs.Length<=256,"t109_evidence_window_too_large");item["evidence_refs"]=D.Array(refs,r=>r.Document);item["attack_context"]!["anchor_ref"]=anchor.DeepClone();
        }
        var reference=DetectionRef.Read(item["evidence_refs"]![0]);await sql.Execute("insert into public.semantic_t109_episodes(execution_key,episode_key,scope_json,storage_kind,first_seen,last_seen,anchor_ref) values(@key,@episode,@scope::jsonb,@kind,@first,@last,@anchor::jsonb) on conflict(execution_key,episode_key) do update set first_seen=least(semantic_t109_episodes.first_seen,excluded.first_seen),last_seen=greatest(semantic_t109_episodes.last_seen,excluded.last_seen)",ct,("key",key),("episode",episode),("scope",reference.Scope.Document),("kind",reference.Kind),("first",first),("last",last),("anchor",anchor));item["episode_key"]=episode;return item;
    }
    // An event joins the operation it is within the gap of, also from a later batch.
    // The span of the operation each SACL signal of this batch belongs to, so that a
    // batch read before the events that link it to a known operation still joins it.
    private static Dictionary<JsonObject, (DateTimeOffset First, DateTimeOffset Last)?> SaclChains(IEnumerable<JsonObject> signals)
    {
        var spans = new Dictionary<JsonObject, (DateTimeOffset First, DateTimeOffset Last)?>(ReferenceEqualityComparer.Instance);
        foreach (var account in signals.Where(s => s.Text("rule_id") == DcAuditEvents.Sacl).GroupBy(s => s.Text("entity_key")))
        {
            var chain = new List<JsonObject>();
            DateTimeOffset first = default, last = default;
            foreach (var signal in account.OrderBy(s => D.Time(s["occurred_at_utc"])))
            {
                var at = D.Time(signal["occurred_at_utc"]);
                if (chain.Count > 0 && (at - last).TotalSeconds > DcAuditEvents.OperationGapSeconds)
                {
                    foreach (var item in chain) spans[item] = (first, last);
                    chain.Clear();
                }
                if (chain.Count == 0) first = at;
                last = at;
                chain.Add(signal);
            }
            foreach (var item in chain) spans[item] = (first, last);
        }
        return spans;
    }

    private static async Task<JsonObject> BindSaclOperation(IDetectionSql sql, JsonObject original,
        (DateTimeOffset First, DateTimeOffset Last)? chain, CancellationToken ct)
    {
        var item = (JsonObject)original.DeepClone();
        var at = D.Time(item["occurred_at_utc"]);
        var reference = DetectionRef.Read(item["evidence_refs"]![0]);
        string key = D.Hash(new JsonArray(DcAuditEvents.Sacl, D.Text(item["entity_key"])));
        await sql.Execute("select pg_advisory_xact_lock(hashtextextended(@key,0))", ct, ("key", key));
        var near = await sql.Rows("""
            select episode_key,anchor_ref from public.semantic_t109_episodes
            where execution_key=@key and first_seen<=@end and last_seen>=@start
            order by first_seen,episode_key limit 1 for update
            """, ct, ("key", key), ("end", (chain?.Last ?? at).AddSeconds(DcAuditEvents.OperationGapSeconds)),
            ("start", (chain?.First ?? at).AddSeconds(-DcAuditEvents.OperationGapSeconds)));
        if (near.Count == 1) item["episode_key"] = D.Text(near[0]["episode_key"]);
        await sql.Execute("""
            insert into public.semantic_t109_episodes(execution_key,episode_key,scope_json,storage_kind,first_seen,last_seen,anchor_ref)
            values(@key,@episode,@scope::jsonb,@kind,@at,@at,@anchor::jsonb)
            on conflict(execution_key,episode_key) do update set
                first_seen=least(semantic_t109_episodes.first_seen,excluded.first_seen),
                last_seen=greatest(semantic_t109_episodes.last_seen,excluded.last_seen)
            """, ct, ("key", key), ("episode", D.Text(item["episode_key"])), ("scope", reference.Scope.Document),
            ("kind", reference.Kind), ("at", at), ("anchor", reference.Document));
        return item;
    }
    internal static async Task VerifyPrecursors(IDetectionSql sql,JsonObject signal,JsonObject source,DateTimeOffset now,CancellationToken ct)
    {
        var policy=AttackPrecursors.Validate(signal);var scope=PasswordScope.Read(source["scope"]);var context=signal["attack_context"]!;string rule=D.Text(signal["rule_id"]);
        // Resolve every individually authorized root, including a retained cross-window anchor.
        await Resolve(sql,signal,ct);
        var first=D.Time(context["first"]);var last=D.Time(context["last"]);D.Require(last-first<=TimeSpan.FromDays(2),"t109_native_proof_invalid");
        var rows=await sql.Rows("select * from public.read_t109_native(@scope::jsonb,@from,@to)",ct,("scope",scope.Document),("from",first),("to",last));
        var refs=signal["evidence_refs"]!.AsArray().Select(DetectionRef.Read).ToArray();var selected=rows.Where(r=>refs.Any(w=>w.NativeId==D.Text(r["native_id"])&&w.Sha256==D.Text(r["sha256"]))).ToList();
        var native=scope.PluginId=="sli.file-audit"?FileRows(scope,selected,D.Text(source["host_name"])):DetectionNative.ParseEvents(scope,selected);
        if (rule == DcAuditEvents.Adws)
        {
            D.Require(native.Count == 1 && JsonNode.DeepEquals(signal,
                AttackPrecursors.AdwsSignal(native[0], policy, now, D.Text(signal["effective_severity"]))), "adws_native_proof_invalid");
        }
        else if(rule=="qw.agent-silenced"){
            var threats=AttackPrecursors.DetectEvents(native,now,policy);var health=(await sql.Rows("select public.read_t109_agent_health(@scope::jsonb) as context",ct,("scope",scope.Document))).Single()["context"]!.AsObject();
            D.Require(threats.Any(t=>AttackPrecursors.SilenceSignal(t,DetectionHealth.Project(health,now),now) is {} s&&JsonNode.DeepEquals(s["attack_context"],signal["attack_context"])),"t109_native_proof_invalid");
        }else{
            string instance=D.Text(source["instance_name"]);var services=AttackPrecursors.AgentServices.Concat(new[]{instance==""?"sliagent":"sli-agent-"+instance.ToLowerInvariant(),instance==""?"sli agent":"sli agent ("+instance+")"});
            var candidates=scope.PluginId=="sli.file-audit"?AttackPrecursors.DetectFiles(native,now,policy):AttackPrecursors.DetectEvents(native,now,policy,services);
            D.Require(candidates.Any(s=>D.Text(s["rule_id"])==rule&&JsonNode.DeepEquals(s["entity_key"],signal["entity_key"])&&D.Text(s["attack_context"]?["reason"])==D.Text(context["reason"])&&s["attack_context"]!["count"]!.GetValue<int>()==context["count"]!.GetValue<int>()&&s["evidence_refs"]!.AsArray().Select(DetectionRef.Read).All(refs.Contains)),"t109_native_proof_invalid");
        }
    }
    private static async Task Resolve(IDetectionSql sql,JsonObject signal,CancellationToken ct)
    {
        foreach(var r in signal["evidence_refs"]!.AsArray().Select(DetectionRef.Read)){
            var scope=r.Scope;var resolved=await sql.Rows("select public.resolve_finding_evidence_ref(@installation,@plugin,@source,@generation,@collection,@kind,@native,@sha) as resolved",ct,("installation",Guid.Parse(scope.InstallationId)),("plugin",scope.PluginId),("source",scope.SourceInstanceId),("generation",scope.SourceGeneration),("collection",scope.CollectionScopeId),("kind",r.Kind),("native",r.NativeId),("sha",r.Sha256));D.Require(resolved.Count==1&&resolved[0]["resolved"]?.GetValue<bool>()==true,"detection_evidence_unavailable");
        }
    }
    private static async Task ResolveThresholdBatch(IDetectionSql sql, IReadOnlyList<JsonObject> signals, CancellationToken ct)
    {
        var refs = signals.SelectMany(signal => signal["evidence_refs"]!.AsArray()).Select(DetectionRef.Read).Distinct();
        var result = await sql.Rows("""
            select public.qw_signal_evidence_allowed_v228(jsonb_build_object('evidence_refs',@refs::jsonb),true) as resolved
            """, ct, ("refs", D.Array(refs, reference => reference.Document)));
        D.Require(result.Single().Flag("resolved"), "detection_evidence_unavailable");
    }
    private static async Task<int> EnqueueThresholdBatch(IDetectionSql sql, IReadOnlyList<JsonObject> signals, CancellationToken ct)
    {
        var documents = D.Array(signals, signal => new JsonObject { ["id"] = DetectionSignal.Id(signal), ["document"] = signal.Copy() });
        await sql.Execute("""
            insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json)
            select item.id,'enabled',item.document from jsonb_to_recordset(@rows) item(id text,document jsonb)
            order by item.id on conflict(signal_id) do nothing
            """, ct, ("rows", documents));
        var stored = await sql.Rows("""
            select signal.signal_id,signal.document_json,signal.evaluation_mode
            from jsonb_to_recordset(@rows) item(id text)
            join public.semantic_qw_signals signal on signal.signal_id=item.id
            """, ct, ("rows", documents));
        D.Require(stored.Count == signals.Count && stored.All(row => row.Text("evaluation_mode") == "enabled"
            && DetectionSignal.Id(row["document_json"]!.AsObject()) == row.Text("signal_id")), "detection_signal_conflict");
        var policies = await EnabledPolicies(sql, signals[0], ct);
        var jobs = new JsonArray();
        foreach (var policy in policies)
            foreach (var row in stored)
            {
                string source = row.Text("signal_id")!;
                var (id, hash) = RiskJobIdentity(policy, source);
                jobs.Add(new JsonObject { ["id"] = id.ToString(), ["policy"] = policy.Text("policy_id"),
                    ["source"] = source, ["hash"] = "\\x" + hash });
            }
        if (jobs.Count == 0) return 0;
        await sql.Execute("""
            insert into public.semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,source_reference,evaluation_mode,idempotency_key,qw_signal_id)
            select item.id,item.policy,1,'qw_signal',item.source,'enabled',item.hash,item.source
            from jsonb_to_recordset(@rows) item(id uuid,policy text,source text,hash bytea)
            order by item.id on conflict(idempotency_key) do nothing
            """, ct, ("rows", jobs));
        var verified = await sql.Rows("""
            select not exists (
                select 1 from jsonb_to_recordset(@rows) item(id uuid,hash bytea)
                left join public.semantic_risk_evaluation_jobs job on job.idempotency_key=item.hash
                where job.job_id is distinct from item.id
            ) as verified
            """, ct, ("rows", jobs));
        D.Require(verified.Single().Flag("verified"), "detection_queue_identity_conflict");
        return jobs.Count;
    }
    internal static async Task<int> Enqueue(IDetectionSql sql,JsonObject signal,CancellationToken ct)
    {
        DetectionSignal.ValidateEnvelope(signal);
        await Resolve(sql, signal, ct);
        return await EnqueueResolved(sql, signal, ct);
    }
    private static async Task<int> EnqueueResolved(IDetectionSql sql,JsonObject signal,CancellationToken ct)
    {
        string id=DetectionSignal.Id(signal);
        await sql.Execute("insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json) values(@id,'enabled',@document::jsonb) on conflict(signal_id) do nothing",ct,("id",id),("document",signal));
        var persisted=await sql.Rows("select evaluation_mode,document_json from public.semantic_qw_signals where signal_id=@id",ct,("id",id));D.Require(persisted.Count==1&&D.Text(persisted[0]["evaluation_mode"])=="enabled"&&DetectionSignal.Id(persisted[0]["document_json"]!.AsObject())==id,"detection_signal_conflict");
        var policies=await EnabledPolicies(sql, signal, ct);
        foreach(var p in policies){var (job,hash)=RiskJobIdentity(p,id);
            await sql.Execute("insert into public.semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,source_reference,evaluation_mode,idempotency_key,qw_signal_id) values(@job,@policy,1,'qw_signal',@source,'enabled',@identity,@source) on conflict(idempotency_key) do nothing",ct,("job",job),("policy",D.Text(p["policy_id"])),("source",id),("identity",Convert.FromHexString(hash)));
            var existing=await sql.Rows("select job_id::text as job_id from public.semantic_risk_evaluation_jobs where idempotency_key=@identity",ct,("identity",Convert.FromHexString(hash)));D.Require(existing.Count==1&&D.Text(existing[0]["job_id"])==job.ToString(),"detection_queue_identity_conflict");
        }return policies.Count;
    }
    private const string LiveAdmission = """
        select exists (
            select 1 from public.semantic_risk_policies p
            join public.semantic_policy_admission a on a.policy_id=p.policy_id and a.policy_version=p.policy_version
            where p.policy_id=@id and p.policy_version=1 and p.source_kind='qw_signal' and a.enabled is true
              and public.semantic_policy_mode_v160(p.policy_id,p.policy_version,p.lifecycle_status)='enabled'
        ) as enabled
        """;
    private static Task<List<JsonObject>> EnabledPolicies(IDetectionSql sql, JsonObject signal, CancellationToken ct) =>
        EnabledPolicies(sql, D.Text(signal["rule_id"]), DetectionSignal.Execution(signal), ct);
    private static Task<List<JsonObject>> EnabledPolicies(IDetectionSql sql, string rule, JsonObject execution, CancellationToken ct) =>
        sql.Rows("""
            select p.policy_id,p.policy_version,encode(p.definition_sha256,'hex') as policy_sha256
            from public.semantic_risk_policy_subscriptions s join public.semantic_risk_policies p
              on p.policy_id=s.policy_id and p.policy_version=s.policy_version and p.definition_sha256=s.definition_sha256
            where s.source_kind='qw_signal' and s.selector_value=@rule
              and public.semantic_policy_mode_v160(p.policy_id,p.policy_version,p.lifecycle_status)='enabled'
              and p.policy_version=1 and p.definition_json#>'{source_selector,execution}'=@execution::jsonb
              and exists(select 1 from public.semantic_policy_admission a where a.policy_id=p.policy_id and a.policy_version=p.policy_version and a.enabled is true)
            order by p.policy_id,p.policy_version
            """,ct,("rule",rule),("execution",execution));

    private static (Guid Id,string Hash) RiskJobIdentity(JsonObject policy, string source)
    {
        var identity = new JsonObject { ["policy_id"] = policy["policy_id"].Copy(), ["policy_version"] = 1,
            ["policy_sha256"] = policy["policy_sha256"].Copy(), ["source_kind"] = "qw_signal",
            ["source_id"] = source, ["evaluation_mode"] = "enabled" };
        string hash = D.Hash(identity);
        return (AuthAudit.Uuid5("adlog:risk-evaluation:" + hash),hash);
    }
}
