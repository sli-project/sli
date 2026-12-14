using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic.Password;
using Sli.Server.Semantic.Risk;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class PasswordEpisodeRetentionPostgresTests
{
    [Fact]
    public async Task Only_complete_closed_episodes_expire_and_every_copy_and_first_job_survives()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 602);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var migration=Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/602_password_episode_retention.sql");
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        await using (var empty = new NpgsqlCommand("select to_regclass('public.password_retired602') is null and to_regprocedure('public.reject_retired_password602()') is null",owner))
            Assert.Equal(true,await empty.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-35);
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: Enumerable.Repeat(4625, 270).ToArray(),
            nativeTimestamps: Enumerable.Range(0, 270).Select(i => PasswordJson.Stamp(start.AddSeconds(i / 2.0))).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);
        await using var runtime = PasswordProducerRuntime.Create(
            name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        await using var source = new NpgsqlCommand("""
            select source::text from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'
            """, worker);
        var scope = PasswordScope.Read(JsonNode.Parse((string)(await source.ExecuteScalarAsync(ct))!)!["scope"]);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using (var bind = new NpgsqlCommand(
            "select public.provision_password_detection_domain_v2(@agent,1,null,'example.test','session:1')->>'status'", app))
        {
            bind.Parameters.AddWithValue("agent", agent);
            Assert.Equal("configured", await bind.ExecuteScalarAsync(ct));
        }

        var rule = new PasswordRule(scope, "brute");
        var producer = new PasswordProducer();
        async Task Produce()
        {
            var result = await producer.RunAsync(worker, rule, ct);
            Assert.False(result.Failed, result.Diagnostic?.ToJsonString());
            Assert.True(result.Jobs > 0);
        }
        await Produce();
        for (int i = 1; i <= 2; i++)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: i + 1, firstRecordId: 271 + (i - 1) * 12,
                eventKinds: Enumerable.Repeat(4625, 12).ToArray(),
                nativeTimestamps: Enumerable.Range(0, 12).Select(n => PasswordJson.Stamp(start.AddSeconds(i * 840 + n))).ToArray());
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            await Produce();
        }
        var processed = await new PasswordRiskConsumer(runtime, new()).RunOnceAsync(ct);
        Assert.Equal(0, processed.Failed);
        Assert.Equal(3, processed.Published);

        async Task<long> Count(string sql)
        {
            await using var query = new NpgsqlCommand(sql, owner);
            return Assert.IsType<long>(await query.ExecuteScalarAsync(ct));
        }
        Task Execute(string sql) => PostCollectionPostgres.Sql(owner, sql, ct);
        long original = await Count("select count(*) from public.semantic_qw_signals");
        long copies = await Count("select count(*) from public.finding_event_copies337");
        Assert.True(original > 3 && copies >= 270);
        await using var lifecycle = new LifecycleRuntime(name => name switch
        {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, new LifecycleFiles(fixture.Pg.Root));
        Assert.True(await lifecycle.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        await using var db = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(
            fixture.Dsn("sli_storage_lifecycle_delete_login")) { Options = "-c role=adlog_storage_lifecycle_delete" }.ConnectionString);
        await db.OpenAsync(ct);
        var cutoff = DateTime.UtcNow;
        await using (var mark = new NpgsqlCommand("select public.advance_hot_processing_retention548(@at)", db))
        {
            mark.Parameters.AddWithValue("at", cutoff);
            await mark.ExecuteNonQueryAsync(ct);
        }
        const string call = "select * from public.prune_password_episode602(clock_timestamp(),null)";
        foreach (var restricted in new[]{app,worker})
        {
            await using var denied = new NpgsqlCommand(call, restricted);
            Assert.Equal("42501", (await Assert.ThrowsAsync<PostgresException>(() => denied.ExecuteNonQueryAsync(ct))).SqlState);
        }
        await using (var invalid = new NpgsqlCommand("select * from public.prune_password_episode602(@at,null)", db))
        {
            invalid.Parameters.AddWithValue("at", cutoff);
            await PostCollectionPostgres.Sql(db, "set statement_timeout=0",ct);
            Assert.Equal("22023", (await Assert.ThrowsAsync<PostgresException>(() => invalid.ExecuteNonQueryAsync(ct))).SqlState);
            await PostCollectionPostgres.Sql(db, "set statement_timeout=1500",ct);
            invalid.Parameters["at"].Value = cutoff.AddMilliseconds(1);
            Assert.Equal("22023", (await Assert.ThrowsAsync<PostgresException>(() => invalid.ExecuteNonQueryAsync(ct))).SqlState);
            await using var stale = new NpgsqlCommand("select outcome from public.prune_password_episode602(@at,gen_random_uuid())",db);
            stale.Parameters.AddWithValue("at",cutoff);
            Assert.Equal("stale",await stale.ExecuteScalarAsync(ct));
            await PostCollectionPostgres.Sql(db, "reset statement_timeout",ct);
        }
        Assert.Equal(0L, await Count("""
            select count(*) from pg_roles p where p.rolname in ('adlog_user','adlog_semantic_worker','adlog_storage_lifecycle_delete')
               and (has_table_privilege(p.oid,'public.password_retention_cursor602','select,update,insert,delete')
                 or has_table_privilege(p.oid,'public.password_retired602','select,update,insert,delete'))
            """));
        async Task<JsonObject> Cycle(bool restart = true)
        {
            if (restart) await Execute("update public.password_retention_cursor602 set scope_digest=''::bytea,pin='',episode_key='',ticket=null,due_at='-infinity'");
            var result = new JsonObject();
            await lifecycle.PrunePasswordEpisodesAsync(db, cutoff, result, TimeSpan.FromSeconds(3), ct);
            return result["password_episode_retention"]!.AsObject();
        }
        async Task Retained(string expected="complete")
        {
            var status = await Cycle();
            Assert.Equal(expected, status["status"]!.GetValue<string>());
            Assert.Equal(0L, status["deleted"]!.GetValue<long>());
            Assert.Equal(original, await Count("select count(*) from public.semantic_qw_signals"));
        }
        // Simulate the passage of time on the private fixture's admission
        // clock only. All linked jobs, results and copies are producer output.
        await Retained();
        await Execute("""
            begin;
            alter table public.semantic_password_episode_budgets disable trigger password_v2_ledger_complete;
            update public.semantic_password_episode_budgets set last_admitted_as_of=now()-interval '31 minutes';
            alter table public.semantic_password_episode_budgets enable trigger password_v2_ledger_complete;
            commit;
            """);
        Assert.Equal(1L,(await Cycle())["held"]!.GetValue<long>()); // still open
        await Execute("update public.findings set status='closed',closed_at=now() where status<>'closed'");
        await using (var blocker = await fixture.Pg.OpenAsync(ct))
        {
            await using var tx = await blocker.BeginTransactionAsync(ct);
            await PostCollectionPostgres.Sql(blocker, "select 1 from public.semantic_password_episode_budgets for update",ct);
            await Retained("busy");
            await tx.RollbackAsync(ct);
        }

        const string nonAnchor = """
            select j.job_id from public.semantic_risk_evaluation_jobs j
            where not exists(select from public.semantic_finding_publications p where p.first_job_id=j.job_id)
            """;
        await PostCollectionPostgres.Sql(worker, $"""
            update public.semantic_risk_evaluation_jobs set evaluation_status='quarantined',attempt_count=max_attempts,
                completed_at=null,last_error_code='semantic_processing_failed' where job_id in ({nonAnchor});
            """, ct);
        await Retained();
        await PostCollectionPostgres.Sql(worker, $"""
            update public.semantic_risk_evaluation_jobs set evaluation_status='completed',completed_at=created_at,
                last_error_code=null where job_id in ({nonAnchor});
            """, ct);
        foreach (bool first in new[] {false,true})
        {
            await Execute($"""
                create temporary table absent602 as select e.* from public.finding_event_copies337 e
                join public.semantic_risk_evaluation_jobs j on (j.job_id in ({nonAnchor}))={(!first ? "true" : "false")}
                join public.semantic_qw_signals q on q.signal_id=j.qw_signal_id
                where e.event_id=(q.document_json->'evidence_refs'->0->>'native_id')::bigint
                  and q.document_json#>>array['password_context','portion_total']<>'1'
                order by e.event_id limit 1;
                delete from public.finding_event_copies337 e using absent602 a
                where e.event_id=a.event_id and e.finding_id=a.finding_id;
                """);
            Assert.Equal(copies-1,await Count("select count(*) from public.finding_event_copies337"));
            await Retained();
            await Execute("insert into public.finding_event_copies337 select * from absent602; drop table absent602");
        }
        await Execute($"""
            create temporary table archived602 as select q.signal_id,q.document_json,q.evaluation_mode
            from public.semantic_qw_signals q join public.semantic_risk_evaluation_jobs j on q.signal_id=j.qw_signal_id
            where j.job_id in ({nonAnchor});
            """);
        // Check null tokens under a temporary, more permissive fixture shape
        // between ticket issuance and execution. Restore the real constraint
        // in the same test before the normal pass.
        await Execute("update public.password_retention_cursor602 set scope_digest=''::bytea,pin='',episode_key='',ticket=null,due_at='-infinity'");
        await PostCollectionPostgres.Sql(db, "set statement_timeout=1500",ct);
        await using (var reservation = new NpgsqlCommand("select ticket from public.prune_password_episode602(@t,null)",db))
        {
            reservation.Parameters.AddWithValue("t",cutoff);
            Guid ticket = Assert.IsType<Guid>(await reservation.ExecuteScalarAsync(ct));
            await Execute("""
                begin;
                alter table public.semantic_password_checkpoints alter column last_observed_token drop not null;
                set local session_replication_role=replica;
                update public.semantic_password_checkpoints set last_observed_token=null;
                commit;
                """);
            await using var replay = new NpgsqlCommand("select outcome from public.prune_password_episode602(@t,@ticket)",db);
            replay.Parameters.AddWithValue("t",cutoff);
            replay.Parameters.AddWithValue("ticket",ticket);
            Assert.Equal("held",await replay.ExecuteScalarAsync(ct));
            Assert.Equal("stale",await replay.ExecuteScalarAsync(ct));
            await Execute("""
                begin;
                set local session_replication_role=replica;
                update public.semantic_password_checkpoints set last_observed_token=active_token;
                alter table public.semantic_password_checkpoints alter column last_observed_token set not null;
                commit;
                """);
        }
        await PostCollectionPostgres.Sql(db,"reset statement_timeout",ct);

        // A mismatched current origin must block cleanup even when the
        // native ID, event time and source SHA still match.
        await Execute("""
            create temporary table altered602 as select e.event_id,e.method from public.finding_event_copies337 e
                where e.event_id=(select (document_json->'evidence_refs'->0->>'native_id')::bigint from archived602 limit 1);
            update public.finding_event_copies337 e set method=e.method-'$origin'
                from altered602 a where a.event_id=e.event_id;
            """);
        await Retained();
        await Execute("""
            update public.finding_event_copies337 e set method=a.method from altered602 a where a.event_id=e.event_id;
            """);
        // A full page of one-part ledgers must advance to the next candidate.
        await Execute("""
            begin;
            alter table public.semantic_password_episode_budgets disable trigger password_v2_ledger_complete;
            insert into public.semantic_password_episode_budgets
            select (jsonb_populate_record(null::public.semantic_password_episode_budgets,
                to_jsonb(b)||jsonb_build_object('episode_key',lpad(i::text,64,'0'),'reserved_portions',1))).*
            from (select * from public.semantic_password_episode_budgets where reserved_portions>1 limit 1) b
            cross join generate_series(1,32) i;
            alter table public.semantic_password_episode_budgets enable trigger password_v2_ledger_complete;
            commit;
            """);
        var completed = await Cycle();
        Assert.Equal("complete",completed["status"]!.GetValue<string>());
        Assert.Equal(original-3,completed["deleted"]!.GetValue<long>());
        Assert.Equal(3,await Count("select count(*) from public.semantic_qw_signals"));
        Assert.Equal(3,await Count("""
            select count(*) from public.semantic_finding_publications p
            join public.semantic_risk_evaluation_results r on r.job_id=p.first_job_id
            join public.semantic_risk_evaluation_jobs j on j.job_id=r.job_id
            join public.semantic_qw_signals q on q.signal_id=j.qw_signal_id
            """));
        Assert.Equal(copies,await Count("select count(*) from public.finding_event_copies337"));
        Assert.Equal("idle",(await Cycle(false))["status"]!.GetValue<string>());
        Assert.Equal(0L,(await Cycle())["deleted"]!.GetValue<long>());
        Assert.Equal(0,(await new PasswordRiskConsumer(runtime, new()).RunOnceAsync(ct)).Claimed);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration,".rollback.sql"),null,ct);
        Assert.Equal(1L, await Count("select count(*) from public.password_retired602"));
        await using (var replay = new NpgsqlCommand("""
            insert into public.semantic_qw_signals(signal_id,document_json,evaluation_mode)
            values(@id,@doc::jsonb,'enabled')
            """,worker))
        {
            await using var archived = new NpgsqlCommand("select signal_id,document_json::text from archived602 limit 1",owner);
            await using var data = await archived.ExecuteReaderAsync(ct);
            Assert.True(await data.ReadAsync(ct));
            replay.Parameters.AddWithValue("id",data.GetString(0));
            replay.Parameters.AddWithValue("doc",data.GetString(1));
            var rejected = await Assert.ThrowsAsync<PostgresException>(() => replay.ExecuteNonQueryAsync(ct));
            Assert.Equal("password_episode_retired602",rejected.MessageText);
        }
        var legacy = new JsonObject();
        await lifecycle.PrunePasswordEpisodesAsync(db,cutoff,legacy,null,ct);
        Assert.Empty(legacy);
        async Task RejectChangedVault(string change, string restore)
        {
            await Execute(change);
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Pg.ApplyFileAsync(migration,null,ct));
            Assert.Contains("password_receipts_invalid602",error.Message);
            await Execute(restore);
        }
        await RejectChangedVault("grant select on public.password_retired602 to adlog_user",
            "revoke select on public.password_retired602 from adlog_user");
        await RejectChangedVault("alter table public.password_retired602 owner to current_user",
            "alter table public.password_retired602 owner to adlog_storage_owner");
        await RejectChangedVault("alter table public.password_retired602 rename column removed to changed",
            "alter table public.password_retired602 rename column changed to removed");
        await fixture.Pg.ApplyFileAsync(migration,null,ct);
        Assert.Equal(0L,(await Cycle())["deleted"]!.GetValue<long>());
        Assert.Equal(copies,await Count("select count(*) from public.finding_event_copies337"));
    }
}
