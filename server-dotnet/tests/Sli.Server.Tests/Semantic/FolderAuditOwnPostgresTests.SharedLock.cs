using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

// Migration 756: reading new events and scoring share a rule; the folder-audit backlog of an older release.
public sealed partial class FolderAuditOwnPostgresTests
{
    private const string Sacled = "qw.dc-sacl-changed", Cleared = "qw.security-log-cleared",
        Privileged = "qw.privileged-group-addition";
    // The statement by which SemanticRisk holds a rule while it scores a job.
    private const string ScoringLock = "select p.*,encode(p.definition_sha256,'hex') as definition_sha256,semantic_policy_mode_v160(p.policy_id,p.policy_version,p.lifecycle_status) as effective_mode from semantic_risk_policies p where p.policy_id=$1 and p.policy_version=$2 for share";

    private static Change Foreign4907(string name) => new(name, DateTimeOffset.UtcNow.AddMinutes(-5), Set, Empty, Person, Tool);

    [Fact]
    public async Task A_scoring_in_progress_does_not_stop_the_reading_of_new_events()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        await lab.Write([Foreign4907(@"C:\Share\a")]);
        await lab.Produce();
        await lab.Publish();
        await using var scoring = await lab.Hold(Sacled);

        await lab.Write([Foreign4907(@"C:\Share\b")]);
        await lab.Event(1102);
        await lab.Produce();
        Assert.Equal(1L, await lab.Jobs(Cleared, "queued"));
        await lab.Publish();
        Assert.Equal(1L, await lab.Jobs(Cleared, "completed"));
        Assert.Equal(1L, await lab.Scalar($"select count(*) from findings where rule_code='semantic.{Cleared}'"));
        await scoring.Transaction.CommitAsync(ct);
    }

    [Fact]
    public async Task A_scoring_of_a_group_addition_does_not_stop_the_next_addition()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        await lab.Addition("1200");
        await lab.Produce();
        Assert.Equal(1L, await lab.Jobs(Privileged, "queued"));
        await lab.Publish();
        await using var scoring = await lab.Hold(Privileged);

        await lab.Addition("1201");
        await lab.Produce();
        Assert.Equal(1L, await lab.Jobs(Privileged, "queued"));
        await scoring.Transaction.CommitAsync(ct);
    }

    [Fact]
    public async Task An_open_reader_does_not_stop_the_scoring_of_the_same_rule()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        await lab.Write([Foreign4907(@"C:\Share\a")]);
        Assert.Equal(1, await lab.Run());
        await lab.Write([Foreign4907(@"C:\Share\b")]);
        await using var reader = await lab.Read();

        await lab.ScoreBeside();
        Assert.Equal(1L, await lab.Jobs(Sacled, "completed"));
        await reader.Transaction.CommitAsync(ct);
    }

    [Fact]
    public async Task Turning_a_rule_off_waits_for_the_reader_and_the_scoring_and_then_holds()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        await lab.Write([Foreign4907(@"C:\Share\a")]);
        Assert.Equal(1, await lab.Run());
        await lab.Write([Foreign4907(@"C:\Share\b")]);
        await using var reader = await lab.Read();
        await using var scoring = await lab.Hold(Sacled);
        string policy = await lab.Policy(Sacled);

        await using var admin = await lab.Connect();
        await using var change = await admin.BeginTransactionAsync(ct);
        async Task TurnOff()
        {
            Assert.NotNull(await PasswordPolicyLock.LockRowAsync(new SemanticSession(admin, change), policy, 1, ct));
            await using var off = new NpgsqlCommand(
                "update semantic_policy_admission set enabled=false,updated_by='session:1' where policy_id=@id", admin, change);
            off.Parameters.AddWithValue("id", policy);
            Assert.Equal(1, await off.ExecuteNonQueryAsync(ct));
            await change.CommitAsync(ct);
        }
        var turning = TurnOff();
        await lab.UntilLockWait(turning);
        await reader.Transaction.CommitAsync(ct);
        await lab.UntilLockWait(turning);
        await scoring.Transaction.CommitAsync(ct);
        await turning;

        await lab.Write([Foreign4907(@"C:\Share\c")]);
        Assert.Equal(0, await lab.Run());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Two_first_registrations_of_a_rule_make_one_row_without_deadlock(bool draftRow)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        await lab.Write([Foreign4907(@"C:\Share\a")]);
        string policy = await lab.Register(draftRow);
        Assert.Equal(1L, await lab.Scalar($"""
            select count(*) from semantic_risk_policies p join semantic_policy_admission a using(policy_id,policy_version)
            where p.policy_id='{policy}' and p.lifecycle_status='shadow' and a.enabled
            """));
        Assert.Equal(1L, await lab.Scalar($"select count(*) from semantic_risk_policies where policy_id='{policy}'"));
    }

    // The 18.12 server stored 4907 without the descriptors.
    private static Change Stored(string name, string? before = null, string? after = null, string sid = System18, string process = Agent)
        => new(name, DateTimeOffset.UtcNow.AddMinutes(-10), before, after, sid, process);

    [Fact]
    public async Task Own_events_stored_before_the_upgrade_make_no_signal()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, 755);
        await lab.Command("apply", DateTimeOffset.UtcNow.AddHours(-3), @"C:\Data");
        await lab.Write([Stored(@"C:\Data\own"), Stored(@"C:\Data\weakened", Set, "S:AI(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)"),
            Stored(@"C:\Data\person", sid: Person, process: Tool), Stored(@"C:\Outside\d")]);
        await lab.StoreAsBefore();
        await lab.Apply(Migration756);
        await lab.Write([Stored(@"C:\Data\after-upgrade")]);
        await lab.StoreAsBefore("C:\\Data\\after-upgrade");
        Assert.Equal(4, await lab.Run());
        await lab.Publish();
        Assert.Equal(@"C:\Data\after-upgrade|C:\Data\person|C:\Data\weakened|C:\Outside\d", await lab.Text("""
            select string_agg(fields->>'ObjectName','|' order by fields->>'ObjectName' collate "C")
            from finding_event_copies337 where event_kind=4907
            """));
    }

    [Fact]
    public async Task Upgrade_completes_queued_jobs_of_own_events_only_and_rolls_back()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, 755);
        await lab.Command("apply", DateTimeOffset.UtcNow.AddHours(-3), @"C:\Data");
        await lab.Write([Stored(@"C:\Data\queued"), Stored(@"C:\Data\leased"), Stored(@"C:\Data\failed"),
            Stored(@"C:\Data\mixed"), Stored(@"C:\Outside\foreign")]);
        await lab.StoreAsBefore();
        Assert.Equal(5, await lab.Run());
        const string Job = """
            (select j.job_id from semantic_risk_evaluation_jobs j join semantic_qw_signals s on s.signal_id=j.qw_signal_id
             join event_hot h on h.event_id::text=s.document_json#>>'{evidence_refs,0,native_id}' where h.fields->>'ObjectName'=
            """;
        await lab.Sql($@"update semantic_risk_evaluation_jobs set evaluation_status='leased',lease_token=gen_random_uuid(),lease_until=now() where job_id={Job}'C:\Data\leased')");
        await lab.Sql($@"update semantic_risk_evaluation_jobs set evaluation_status='failed',last_error_code='synthetic' where job_id={Job}'C:\Data\failed')");
        // One signal that also names the foreign event.
        await lab.Sql($$"""
            begin;
            set local session_replication_role='replica';
            update semantic_qw_signals s set document_json=jsonb_set(s.document_json,'{evidence_refs}',s.document_json->'evidence_refs'
                ||(select o.document_json#>'{evidence_refs,0}' from semantic_qw_signals o join event_hot h
                    on h.event_id::text=o.document_json#>>'{evidence_refs,0,native_id}' where h.fields->>'ObjectName'='C:\Outside\foreign'))
            where s.signal_id=(select j.qw_signal_id from semantic_risk_evaluation_jobs j where j.job_id={{Job}}'C:\Data\mixed'));
            commit;
            """);
        const string Definitions = """
            select string_agg(pg_get_functiondef(oid)||coalesce(proacl::text,'')||proowner,'' order by proname) from pg_proc
            where proname in ('ensure_default_qw_policy_v262','default_qw_policy_effective_id_v340')
            """;
        string before = await lab.Text(Definitions);
        await lab.Apply(Migration756);
        Assert.Equal(3L, await lab.Scalar("select count(*) from semantic_risk_evaluation_jobs where evaluation_status='completed' and completed_at is not null and lease_token is null and last_error_code is null"));
        Assert.Equal(2L, await lab.Scalar("select count(*) from semantic_risk_evaluation_jobs where evaluation_status='queued'"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from folder_audit_legacy_boundary756 where last_event_id=(select max(event_id) from event_hot)"));
        Assert.Equal(true, await lab.Scalar("""
            select has_function_privilege('adlog_semantic_worker','public.folder_audit_legacy_own756(bigint[])','execute')
               and not has_function_privilege('adlog_user','public.folder_audit_legacy_own756(bigint[])','execute')
               and not has_table_privilege('adlog_semantic_worker','public.folder_audit_legacy_boundary756','select,insert,update,delete')
               and (select proconfig @> array['lock_timeout=15s'] from pg_proc where proname='default_qw_policy_effective_id_v340')
            """));

        await lab.Apply(Path.ChangeExtension(Migration756, ".rollback.sql"));
        Assert.Equal(before, await lab.Text(Definitions));
        Assert.Equal(true, await lab.Scalar("""
            select to_regclass('public.folder_audit_legacy_boundary756') is null
               and to_regclass('public.detection_policy_lock_restore756') is null
               and to_regprocedure('public.folder_audit_legacy_own756(bigint[])') is null
               and not exists(select 1 from schema_migrations where version=756)
            """));
        await lab.Apply(Migration756);
        Assert.Equal(1L, await lab.Scalar("select count(*) from schema_migrations where version=756"));
    }

    private static string Migration756 => MigrationDirectory.Read(756).Single(m => m.Version == 756).Path;

    private sealed class Held(NpgsqlConnection db, NpgsqlTransaction tx) : IAsyncDisposable
    {
        internal NpgsqlTransaction Transaction => tx;
        public async ValueTask DisposeAsync()
        {
            await tx.DisposeAsync();
            await db.DisposeAsync();
        }
    }

    private sealed partial class Lab
    {
        // The whole producer pass with its own lock timeouts, as the service runs it.
        internal async Task Produce()
        {
            var batch = await new DetectionProducer(new(), new()).RunOnceAsync(worker, ct, discovered: null, refreshImport: false, live: true);
            Assert.True(batch.Failed == 0, batch.FailureReasons.ToJsonString());
        }

        // The older catalog had no descriptor fields; the current one stores a missing one as null.
        internal Task StoreAsBefore(string? only = null) => Sql($"""
            begin;
            set local session_replication_role='replica';
            update event_hot set fields=fields-'OldSd'-'NewSd' where event_kind=4907 and fields->>'NewSd' is null
                {(only is null ? "" : $"and fields->>'ObjectName'='{only}'")};
            update event_cold_facts f set fields=h.fields from event_hot h where h.event_id=f.event_id and h.event_kind=4907;
            commit;
            """);

        internal Task<string> Policy(string rule) =>
            Text($"select policy_id from semantic_risk_policies where definition_json#>>'{{source_selector,rule_id}}'='{rule}'");

        internal async Task<long> Jobs(string rule, string status) => (long)(await Scalar($"""
            select count(*) from semantic_risk_evaluation_jobs j join semantic_qw_signals s on s.signal_id=j.qw_signal_id
            where s.document_json->>'rule_id'='{rule}' and j.evaluation_status='{status}'
            """))!;

        internal async Task<Held> Hold(string rule)
        {
            string policy = await Policy(rule);
            var db = await Connect();
            var tx = await db.BeginTransactionAsync(ct);
            await using var command = new NpgsqlCommand(ScoringLock, db, tx)
                { Parameters = { new() { Value = policy }, new() { Value = 1 } } };
            Assert.NotNull(await command.ExecuteScalarAsync(ct));
            return new(db, tx);
        }

        // A reader that has admitted its rules and queued its jobs but not committed.
        internal async Task<Held> Read()
        {
            var db = await runtime.OpenAsync(ct);
            var tx = await db.BeginTransactionAsync(ct);
            var sql = new DetectionSql(db, tx);
            await sql.Execute("set local lock_timeout='1s'", ct);
            int jobs = 0;
            foreach (var row in await sql.Rows("select source from public.t109_detection_sources()", ct))
                jobs += await DetectionProducer.RunPrecursors(sql, row["source"]!.AsObject(), DateTimeOffset.UtcNow, ct);
            Assert.Equal(1, jobs);
            return new(db, tx);
        }

        internal async Task ScoreBeside()
        {
            await PostCollectionPostgres.Sql(worker, "set lock_timeout='3s'", ct);
            var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
            var result = await production.ProcessRisk(worker, ct);
            Assert.Equal(0L, result.Number("failed"));
            Assert.Equal(1L, result.Number("completed"));
        }

        internal async Task UntilLockWait(Task waiting)
        {
            for (int i = 0; i < 100; i++)
            {
                Assert.False(waiting.IsCompleted);
                if (1L.Equals(await Scalar("select count(*) from pg_stat_activity where wait_event_type='Lock'"))) return;
                await Task.Delay(50, ct);
            }
            Assert.Fail("no lock wait");
        }

        internal async Task<string> Register(bool draftRow)
        {
            var db = await runtime.OpenAsync(ct);
            await using var first = db;
            PasswordScope scope;
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                var sources = await new DetectionSql(db, tx).Rows("select source from public.t109_detection_sources()", ct);
                scope = PasswordScope.Read(sources[0]["source"]!["scope"]);
                await tx.CommitAsync(ct);
            }
            var definition = IdentityAttacks.PolicyDefinition(scope, Privileged, new IdentityAttackPolicy());
            string id = DetectionSignal.PolicyId(definition["source_selector"]!["execution"]!.AsObject());
            Assert.Equal(0L, await Scalar($"select count(*) from semantic_risk_policies where policy_id='{id}'"));
            if (draftRow)
            {
                await using var draft = new NpgsqlCommand("""
                    insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
                    values(@id,1,'qw_signal','draft',@text::jsonb,sha256(convert_to(@text,'UTF8')))
                    """, owner);
                draft.Parameters.AddWithValue("id", id);
                draft.Parameters.AddWithValue("text", Sli.Agent.Protocol.CanonicalJson.Serialize(definition, ensureAscii: false));
                await draft.ExecuteNonQueryAsync(ct);
            }
            await using var second = await runtime.OpenAsync(ct);
            await using var one = await db.BeginTransactionAsync(ct);
            await using var two = await second.BeginTransactionAsync(ct);
            var a = new DetectionSql(db, one);
            var b = new DetectionSql(second, two);
            await a.Execute("set local lock_timeout='5s'", ct);
            await b.Execute("set local lock_timeout='5s'", ct);
            Assert.True(await DetectionProducer.Admit(a, definition, ct));
            var later = DetectionProducer.Admit(b, definition, ct);
            await UntilLockWait(later);
            await one.CommitAsync(ct);
            Assert.True(await later);
            await two.CommitAsync(ct);
            return id;
        }

        internal async Task Event(int kind, Dictionary<string, string>? fields = null)
        {
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [kind], registered: (Dc, Dc, 900001, 1),
                    occurredAt: DateTimeOffset.UtcNow.AddMinutes(-4), packetId: Guid.NewGuid(), sequence: ++sequence,
                    firstRecordId: record++, includeDefaultFields: fields is null, nativeFields: fields), ct);
        }

        internal Task Addition(string member) => Event(4728, new()
        {
            ["TargetSid"] = "S-1-5-21-100000001-200000002-300000003-512", ["TargetUserName"] = "Domain Admins",
            ["MemberSid"] = "S-1-5-21-100000001-200000002-300000003-" + member, ["SubjectUserName"] = "operator",
            ["SubjectUserSid"] = Person
        });
    }
}
