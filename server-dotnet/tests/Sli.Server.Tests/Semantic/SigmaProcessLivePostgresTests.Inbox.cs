using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class SigmaProcessLivePostgresTests
{
    [Fact]
    public async Task Denied_pages_resume_and_wrap_atomically_with_publication()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var f = await ProcessFixture.OpenAsync(ct);
        Task<JsonObject> Run() => SemanticProduction.ProcessSigma(f.Worker, ct);
        async Task<long> Pending() =>
            (await f.RowsAsync("select count(*) as n from sigma_live_inbox433")).Single().Number("n");
        Assert.False((await Run()).Flag("work_remaining"));
        await f.AddAccountAsync(10, "ordinary", 128);
        var hit = await f.AddAsync(200, "later", @"C:\Fixture\fixture.exe", Dump);
        await PostCollectionPostgres.Sql(f.Owner, """
            create temp table saved_binding as select * from finding_evidence_source_bindings
                where principal_name='sli_semantic_login';
            delete from finding_evidence_source_bindings where principal_name='sli_semantic_login';
            """, ct);
        // A denied key exposes no evidence. Even a caller asking for more
        // than one page cannot make the reader prove the entire backlog.
        await using (var tx = await f.Owner.BeginTransactionAsync(ct))
        {
            await PostCollectionPostgres.Sql(f.Owner, """
                set local track_functions='all';
                set local session authorization sli_semantic_login;
                set local role adlog_semantic_worker;
                """, ct);
            var session = new SemanticSession(f.Owner, tx);
            var keys = await session.QueryAsync("select * from read_admitted_sigma_events(1000,true)", ct);
            Assert.Equal(64, keys.Count);
            Assert.All(keys, key =>
            {
                Assert.Null(key!["source_event_id"]);
                Assert.Null(key["scope"]);
                Assert.Null(key["sha256"]);
                Assert.Null(key["representation"]);
            });
            await PostCollectionPostgres.Sql(f.Owner, "reset role; reset session authorization", ct);
            Assert.Equal(64, Assert.Single(await session.QueryAsync("""
                select calls from pg_stat_xact_user_functions
                where funcid='public.short_ref_allowed337(jsonb,text,text)'::regprocedure
                """, ct)).Number("calls"));
            await tx.RollbackAsync(ct);
        }
        for (int i = 0; i < 2; i++)
        {
            var denied = await Run();
            Assert.Equal(0, denied.Number("events"));
            Assert.Equal(0, denied.Number("rejected"));
            Assert.True(SemanticProduction.CycleHasWork(new JsonObject { ["sigma"] = denied }));
            Assert.Equal(129, await Pending());
        }
        // New keys on either side must not extend this pass.
        await f.AddAccountAsync(5, "late");
        await f.AddAccountAsync(300, "new");
        await PostCollectionPostgres.Sql(f.Owner, """
            insert into finding_evidence_source_bindings select * from saved_binding;
            create function public.fail_sigma_commit() returns trigger language plpgsql as $$
            begin raise exception 'fixture_commit_failure'; end $$;
            create constraint trigger fail_commit after update on sigma_live_position433
                deferrable initially deferred for each row execute function public.fail_sigma_commit();
            """, ct);
        var failure = await Assert.ThrowsAsync<PostgresException>(Run);
        Assert.Equal("fixture_commit_failure", failure.MessageText);
        Assert.Equal(131, await Pending());
        Assert.Empty(await f.RowsAsync("select event_id from sigma_live_hits433"));
        Assert.Empty(await f.RowsAsync("select policy_id from semantic_risk_evaluation_jobs where policy_id like 'default:sigma:%'"));
        await PostCollectionPostgres.Sql(f.Owner, "drop trigger fail_commit on sigma_live_position433", ct);
        var resumed = await Run();
        Assert.Equal(1, resumed.Number("events"));
        Assert.Equal(1, resumed.Number("jobs"));
        Assert.False(resumed.Flag("work_remaining"));
        Assert.Equal(1, (await f.Production.ProcessRisk(f.Worker, ct)).Number("published"));
        Assert.Equal(hit[0].EventId.ToString(), Assert.Single(await f.RowsAsync("""
            select document_json#>>'{evidence,native_id}' as id from semantic_detection_matches
            """)).Text("id"));

        Assert.Equal(64, (await Run()).Number("events"));
        Assert.Equal(900073, (await f.RowsAsync("select min(event_id) as id from sigma_live_inbox433")).Single().Number("id"));
        Assert.Equal(64, (await Run()).Number("events"));
        Assert.Equal(2, (await Run()).Number("events"));
        Assert.Equal(0, await Pending());
        Assert.Equal(131, (await f.RowsAsync("select processed from sigma_live_position433")).Single().Number("processed"));
        Assert.Equal(0, (await Run()).Number("events"));
        Assert.Equal(0, (await f.Production.ProcessRisk(f.Worker, ct)).Number("published"));
        Assert.Single(await f.RowsAsync("select id from findings_active where rule_code like 'semantic.sigma.%'"));
    }

    [Fact]
    public async Task Inbox_upgrade_keeps_the_collection_boundary_and_rechecks_the_source_hash()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        string migration = migrations.Single(m => m.Version == 689).Path;
        await using var f = await ProcessFixture.OpenAsync(ct, migrations.Last(m => m.Version < 689).Version);
        await f.AddAccountAsync(10, "ordinary", 2);
        async Task<JsonArray> Read()
        {
            await using var tx = await f.Worker.BeginTransactionAsync(ct);
            return await new SemanticSession(f.Worker, tx).QueryAsync("select * from public.read_admitted_sigma_events(100)", ct);
        }
        var original = await Read();
        Assert.Equal(2, original.Count);
        await f.Database.Pg.ApplyFileAsync(migration, null, ct);
        Assert.True(JsonNode.DeepEquals(original, await Read()));
        await f.Database.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.True(JsonNode.DeepEquals(original, await Read()));
        await f.Database.Pg.ApplyFileAsync(migration, null, ct);

        await using (var tx = await f.Owner.BeginTransactionAsync(ct))
        {
            await PostCollectionPostgres.Sql(f.Owner, """
                update sigma_live_inbox433 set collected_at=transaction_timestamp()-interval '24 hours'
                    -case when event_id=900010 then interval '1 microsecond' else interval '0' end;
                set local session authorization sli_semantic_login;
                set local role adlog_semantic_worker;
                """, ct);
            var rows = await new SemanticSession(f.Owner, tx).QueryAsync("select * from read_admitted_sigma_events(64)", ct);
            Assert.Equal(900011, Assert.Single(rows).Number("source_event_id"));
            await tx.RollbackAsync(ct);
        }
        await PostCollectionPostgres.Sql(f.Owner, """
            update sigma_live_inbox433 set collected_at=now()-interval '25 hours' where event_id=900010;
            update event_source_representations_v2 set normalized_hash=sha256('wrong'::bytea) where event_id=900011
            """, ct);
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("events"));
        Assert.Equal(900011, Assert.Single(await f.RowsAsync("select event_id from sigma_live_inbox433")).Number("event_id"));
        await PostCollectionPostgres.Sql(f.Owner, """
            update event_source_representations_v2 r set normalized_hash=h.source_sha256
            from event_hot h where r.event_id=h.event_id and r.event_id=900011
            """, ct);
        Assert.Equal(1, (await SemanticProduction.ProcessSigma(f.Worker, ct)).Number("events"));
        Assert.Empty(await f.RowsAsync("select event_id from sigma_live_inbox433"));
    }
}
