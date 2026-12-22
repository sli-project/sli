using System.Diagnostics;
using Npgsql;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class JournalColdMigrationTests(ITestOutputHelper output)
{
    private static string Migration => MigrationDirectory.Read(712).First().Path;

    [Fact(Explicit = true)]
    public async Task Archive_volume()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, 711);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            select create_event_storage_partitions('2026-11-01','2026-11-01');
            insert into event_cold_facts_m202611(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,journal_search)
            select n,'2026-11-01'::timestamptz+n*interval '0.74 seconds',4688,1,'user'||n%10000,'dc.example.test',
                '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$server_id":900001}',
                '{}','{}',case when n>560000 then 'user'||n%10000||chr(10)||'dc.example.test' end
            from generate_series(1,3500000) n;
            """, db) { CommandTimeout = 0 };
        await seed.ExecuteNonQueryAsync(ct);
        var watch = Stopwatch.StartNew();
        await fixture.Pg.ApplyMigrationsAsync([Migration], ct);
        output.WriteLine($"Migration 712: {watch.Elapsed.TotalSeconds:F2} s");
        await using var count = new NpgsqlCommand("select count(*) from event_cold_facts where journal_search is null", db);
        Assert.Equal(0L, await count.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Upgrade_preserves_semantic_and_workstation_tracking()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.RollbackAfterAsync(711, ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        async Task<object?> Scalar(string sql)
        {
            await using var command = new NpgsqlCommand(sql, db);
            return await command.ExecuteScalarAsync(ct);
        }
        await PostCollectionPostgres.Sql(db, """
            select create_event_storage_partitions('2026-01-01','2026-01-01');
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields)
            values(1,'2026-01-01',4688,1,'alice','pc.example.test','{"$origin":{"plugin_id":"sli.workstations"}}','{}','{}');
            delete from ws_controls_exceptions635;
            delete from semantic_source_ids516;
            """, ct);
        const string tracking = "select array[(select count(*) from semantic_source_ids516),(select count(*) from ws_controls_exceptions635)]";
        var before = (long[])(await Scalar(tracking))!;
        await fixture.Pg.ApplyMigrationsAsync([Migration], ct);
        Assert.Equal(before, (long[])(await Scalar(tracking))!);
        Assert.Equal(true, await Scalar("""
            select journal_search is not null and journal_search=journal_event_search542(row(c.*)::event_hot)
            from event_cold_facts c
            """));
        Assert.Equal(true, await Scalar("""
            select count(distinct cols)=1 from (
                select array_agg(attname||':'||atttypid order by attnum) cols from pg_attribute
                where attrelid in ('event_hot'::regclass,'event_cold_facts'::regclass)
                  and attnum>0 and not attisdropped group by attrelid) x
            """));
        await PostCollectionPostgres.Sql(db, "select create_event_storage_partitions('2032-01-01','2032-01-01')", ct);
        Assert.Equal(2L, await Scalar("""
            select count(*) from pg_inherits i join pg_index x on x.indexrelid=i.inhrelid
            where x.indrelid='event_cold_facts_m203201'::regclass and i.inhparent in
                ('event_cold_journal_search712'::regclass,'event_cold_journal_pending712'::regclass)
            """));
        await fixture.RollbackAfterAsync(711, ct);
        Assert.Equal(true, await Scalar("select to_regclass('event_cold_journal_search712') is null"));
        await PostCollectionPostgres.Sql(db, "delete from schema_migrations where version=711", ct);
        var error = await Assert.ThrowsAsync<PostgresException>(() => PostCollectionPostgres.Sql(db, File.ReadAllText(Migration), ct));
        Assert.Equal("55000", error.SqlState);
    }
}
