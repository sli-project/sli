using System.Diagnostics;
using System.Text.Json;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed class AdLastAccountLogonTests(ITestOutputHelper output)
{
    private const string Prefix = "S-1-5-21-100000001-200000002-300000003-";
    private const string Sid = Prefix + "1001", Other = Prefix + "1002";
    private const string Provider = "Microsoft-Windows-Security-Auditing";
    private static readonly DateTime At = DateTime.UtcNow.Date.AddDays(-2);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ShortEventRow Event(int id, string type = "3", string? sid = Sid, int kind = 4624,
        int domain = 71, string server = "71", string channel = "Security", string provider = Provider) =>
        new(id, At.AddSeconds(id), kind, "summary", sid, Other, "192.0.2.1", "dc.example.test", domain,
            JsonSerializer.Serialize(new Dictionary<string,string> {
                ["$server_id"] = server, ["$channel"] = channel, ["$provider"] = provider, ["LogonType"] = type
            }), "{}", new Dictionary<string,string?>());

    private static async Task Execute(NpgsqlConnection db, string sql)
    {
        await using var cmd = new NpgsqlCommand(sql, db) { CommandTimeout = 0 };
        await cmd.ExecuteNonQueryAsync(Ct);
    }

    private static async Task Seed(NpgsqlConnection db)
    {
        await db.OpenAsync(Ct);
        await Execute(db, """
            insert into forests(id,name) values(71,'forest.example.test');
            insert into domains(id,forest_id,fqdn) values(71,71,'a.example.test'),(72,71,'b.example.test');
            insert into servers(id,domain_id,hostname,role) values
                (71,71,'a.example.test','domain_controller'),(72,72,'b.example.test','domain_controller'),
                (73,71,'c.example.test','domain_controller');
            """);
    }

    private static async Task Write(NpgsqlConnection db, params ShortEventRow[] events)
    {
        await using var tx = await db.BeginTransactionAsync(Ct);
        await ShortEventWriter.WriteAsync(db, tx, events, Ct);
        await tx.CommitAsync(Ct);
    }

    private static async Task<DateTimeOffset> Latest(NpgsqlConnection db) =>
        Assert.Single(await AdLastAccountLogon.ReadAsync(db, [(71,Sid,true)], [71], Ct)).Value;

    [Fact]
    public async Task Canonical_and_padded_logons_use_the_same_validation_and_upper_bounds()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await Seed(db);
        await Write(db, Event(1, "3", Prefix+"4294967295"), Event(2, " 3", "\u3000"+Prefix+"4294967295"),
            Event(3, "11\u00a0", Prefix+"4294967295\u2009"), Event(4, "3", Prefix+"4294967296"),
            Event(5, "03", Prefix+"4294967295"), Event(6, "3", Prefix+"0001"),
            Event(7, "3", "S-1-5-21-4294967296-1-2-3"), Event(8, "3", Prefix+"0"));
        await using var query = new NpgsqlCommand("select sid,last_seen_utc from last_account_logon762", db);
        await using var rows = await query.ExecuteReaderAsync(Ct);
        Assert.True(await rows.ReadAsync(Ct));
        Assert.Equal((Prefix+"4294967295").ToLowerInvariant(), rows.GetString(0));
        Assert.Equal(At.AddSeconds(3), rows.GetDateTime(1));
        Assert.False(await rows.ReadAsync(Ct));
    }

    [Fact]
    public async Task Only_own_successes_advance_unique_authorized_users_on_current_DCs()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await Seed(db);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(Ct);
        int id = 0;
        foreach (string type in new[] { "2", "3", "4", "7", "8", "10", "11" })
        {
            await Write(db, Event(++id, "\u2002" + type + " ", Sid.ToLowerInvariant() + "\t"));
            Assert.Equal(At.AddSeconds(id), (await Latest(app)).UtcDateTime);
        }
        await Write(db, Event(10,"0"), Event(11,"5"), Event(12,"9"), Event(13,kind:4625),
            Event(14,kind:4771), Event(15,kind:4776), Event(16,provider:"other"), Event(17,channel:"System"),
            Event(18,server:"9999"), Event(19,server:"72"), Event(20,sid:"S-1-5-7"), Event(21,sid:"S-1-0-0"),
            Event(22,sid:"S-1-5-18"), Event(23,sid:"name"), Event(24,sid:Prefix+"4294967296"),
            Event(25,sid:null), Event(26,"invalid"), Event(27,server:"73"), Event(28,domain:72,server:"72"));
        // Hot admission already casts recorder IDs. Cold rows have no such guarantee.
        await using (var invalid = new NpgsqlCommand("""
            select cold_logon_recorder762(method||'{"$server_id":"wrong"}'::jsonb) is null
            from event_hot where event_id=1
            """, db))
            Assert.Equal(true, await invalid.ExecuteScalarAsync(Ct));
        Assert.Equal(At.AddSeconds(7), (await Latest(app)).UtcDateTime);
        await using (var count = new NpgsqlCommand("select count(*) from last_account_logon762", app))
            Assert.Equal(3L, await count.ExecuteScalarAsync(Ct));
        Assert.Empty(await AdLastAccountLogon.ReadAsync(app, [], [71], Ct));
        Assert.Empty(await AdLastAccountLogon.ReadAsync(app, [(71,Sid,true)], [], Ct));
        Assert.Empty(await AdLastAccountLogon.ReadAsync(app, [(71,Sid,false),(71,Other,true)], [71], Ct));
        Assert.Empty(await AdLastAccountLogon.ReadAsync(app, [(71,Sid,true),(71,Sid.ToLowerInvariant(),true)], [71], Ct));
        var isolated = await AdLastAccountLogon.ReadAsync(app, [(71,Other,true),(72,Sid,true)], [71,72,73], Ct);
        Assert.Equal(At.AddSeconds(28), Assert.Single(isolated).Value.UtcDateTime);
        await Execute(db, "update servers set role='file_server' where id=73");
        Assert.Empty(await AdLastAccountLogon.ReadAsync(app, [(71,Sid,true)], [73], Ct));
        await Write(db, Event(32,server:"73"));
        await Execute(db, "update servers set role='domain_controller' where id=73");
        Assert.Equal(At.AddSeconds(27), Assert.Single(await AdLastAccountLogon.ReadAsync(app,
            [(71,Sid,true)], [73], Ct)).Value.UtcDateTime);
        await Execute(db, "update servers set domain_id=72 where id=73; delete from servers where id=72");
        Assert.Empty(await AdLastAccountLogon.ReadAsync(app, [(71,Sid,true),(72,Sid,true)], [72,73], Ct));
        await Write(db, Event(30), Event(31,"4"));
        await Write(db, Event(31,"4"), Event(29));
        Assert.Equal(At.AddSeconds(31), (await Latest(app)).UtcDateTime);
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact]
    public async Task Generic_signed_network_logon_reaches_the_same_index()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(Ct);
        await GenericEventLogImporterTests.ImportNetworkLogonAsync(fixture, db, Sid, At, Ct);
        await using var check = new NpgsqlCommand("""
            select l.last_seen_utc from last_account_logon762 l join servers s
            on s.id=l.recorder_id and s.domain_id=l.domain_id
            where s.hostname='eventlog-fixture.example.test' and l.sid=lower($1)
            """, db);
        check.Parameters.AddWithValue(Sid);
        Assert.Equal(At, await check.ExecuteScalarAsync(Ct));
    }

    [Fact]
    public async Task Fenced_upgrade_retains_hot_facts_and_daily_maxima_across_expiry_and_replay()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct, 761);
        var file = Assert.Single(MigrationDirectory.Read(762), m => m.Version == 762).Path;
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await Seed(db);
        await Execute(db, """
            update workstation_unwanted_software_categories625
            set display_name_ru='Мой выбор', severity='high', severity_chosen=true
            where category_id='unsigned_user';
            """);
        async Task<string> Snapshot(int version)
        {
            const string sql = """
                select jsonb_build_array(
                    (select jsonb_agg(to_jsonb(c) order by category_id) from workstation_unwanted_software_categories625 c),
                    (select jsonb_agg(to_jsonb(h) order by to_jsonb(h)) from event_hot h),
                    (select jsonb_agg(to_jsonb(f) order by to_jsonb(f)) from event_cold_facts f),
                    (select jsonb_agg(to_jsonb(d) order by to_jsonb(d)) from event_cold_daily d)
                )::text
                where (select max(version) from schema_migrations)=@version
                  and exists(select 1 from schema_migrations where version=761 and name='workstation_software_categories')
                  and exists(select 1 from workstation_unwanted_software_categories625
                      where category_id='unsigned_user' and display_name_ru='Мой выбор'
                        and severity='high' and severity_chosen)
                  and (to_regclass('public.last_account_logon762') is not null)=(@version=762)
                """;
            await using var cmd = new NpgsqlCommand(sql, db);
            cmd.Parameters.AddWithValue("version", version);
            return Assert.IsType<string>(await cmd.ExecuteScalarAsync(Ct));
        }
        await Write(db, Event(1), Event(2), Event(3,sid:Other) with { Layer = "fact" },
            Event(4,sid:Prefix+"1003"), Event(5,"5"), Event(6,sid:Prefix+"1004"));
        await Execute(db, """
            delete from event_hot where event_id in (1,2,3);
            delete from event_cold_daily where actor like '%-1003';
            """);
        var original = await Snapshot(761);
        await fixture.Pg.ApplyMigrationsAsync([file], Ct);
        Assert.Equal(original, await Snapshot(762));
        async Task Check()
        {
            var rows = await AdLastAccountLogon.ReadAsync(db,
                [(71,Sid,true),(71,Other,true),(71,Prefix+"1003",true),(71,Prefix+"1004",true)], [71], Ct);
            foreach (int id in new[] { 2,3,4,6 })
                Assert.Contains(At.AddSeconds(id), rows.Values.Select(t => t.UtcDateTime));
        }
        await Check();
        await Execute(db, "select backfill_account_logon762()");
        await Check();
        Assert.Equal(file, Assert.Single(await fixture.RollbackAfterAsync(761, Ct)));
        Assert.Equal(original, await Snapshot(761));
        await fixture.Pg.ApplyMigrationsAsync([file], Ct);
        Assert.Equal(original, await Snapshot(762));
        await Check();
        await using var other = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await other.OpenAsync(Ct);
        await using (var tx = await db.BeginTransactionAsync(Ct))
        {
            await ShortEventWriter.WriteAsync(db, tx, [Event(7)], Ct);
            var backfill = Execute(other, "select backfill_account_logon762()");
            await using var blocked = new NpgsqlCommand("select pg_backend_pid()=any(pg_blocking_pids($1))", db, tx);
            blocked.Parameters.AddWithValue(other.ProcessID);
            while (await blocked.ExecuteScalarAsync(Ct) is false)
            {
                if (backfill.IsCompleted)
                {
                    await backfill;
                    Assert.Fail("Backfill finished before it encountered the uncommitted maximum.");
                }
                await Task.Delay(10, Ct);
            }
            await tx.CommitAsync(Ct);
            await backfill;
        }
        await Execute(db, $"drop table event_hot_d{At:yyyyMMdd}");
        Assert.Equal(At.AddSeconds(7), (await Latest(db)).UtcDateTime);
        Assert.Single(await AdLastAccountLogon.ReadAsync(db, [(71,Prefix+"1003",true)], [71], Ct));
        var afterExpiry = await Snapshot(762);
        Assert.Equal(file, Assert.Single(await fixture.RollbackAfterAsync(761, Ct)));
        Assert.Equal(afterExpiry, await Snapshot(761));
        await using var gone = new NpgsqlCommand("select to_regclass('public.last_account_logon762') is null", db);
        Assert.Equal(true, await gone.ExecuteScalarAsync(Ct));
        await fixture.AssertNoSqlErrorsAsync(Ct);
    }

    [Fact(Explicit = true)]
    public async Task Volume_backfill_and_index()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await Seed(db);
        await Execute(db, "select create_event_storage_partitions(current_date-14,current_date)");
        for (int day = 14; day > 0; day--)
        {
            await using var insert = new NpgsqlCommand("""
                insert into event_hot(time_created_utc,event_id,domain_id,event_kind,actor,computer,method,outcome,fields)
                select ((current_date-$1)::timestamp at time zone 'UTC') + n*interval '1 second',
                    $1*50000+n,71,4624,$2||(1000+n%5000),'dc.example.test',
                    '{"$server_id":"71","$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","LogonType":"3"}',
                    '{}','{}' from generate_series(1,50000) n
                """, db) { CommandTimeout = 0 };
            insert.Parameters.AddWithValue(day);
            insert.Parameters.AddWithValue(Prefix);
            await insert.ExecuteNonQueryAsync(Ct);
            output.WriteLine($"Loaded day -{day}");
        }
        var latest = await Latest(db);
        await Execute(db, "truncate last_account_logon762");
        var timer = Stopwatch.StartNew();
        await Execute(db, "select backfill_account_logon762()");
        output.WriteLine($"700000 successes backfilled in {timer.Elapsed.TotalSeconds:F3} s");
        Assert.Equal(latest, await Latest(db));
        await Execute(db, "analyze last_account_logon762; analyze servers; set role adlog_user");
        await using (var explain = new NpgsqlCommand("explain (analyze,buffers) " + AdLastAccountLogon.Sql, db))
        {
            explain.Parameters.AddWithValue(Enumerable.Repeat(71L, 20).ToArray());
            explain.Parameters.AddWithValue(Enumerable.Range(1000,20).Select(i => Prefix.ToLowerInvariant()+i).ToArray());
            explain.Parameters.AddWithValue(new long[] { 71 });
            await using var plan = await explain.ExecuteReaderAsync(Ct);
            List<string> lines = [];
            while (await plan.ReadAsync(Ct)) lines.Add(plan.GetString(0));
            string text = string.Join(Environment.NewLine, lines);
            output.WriteLine(text);
            Assert.Contains("last_account_logon762_pkey", text);
            Assert.DoesNotContain("event_hot", text);
        }
        await Execute(db, "reset role");
    }

    [Fact(Explicit = true)]
    public async Task Admission_cost_for_twenty_thousand_successes()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct);
        await using var db = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await Seed(db);
        // Interleave adjacent batches in opposite orders. Each side commits
        // 20,000 distinct events per round, with the same advancing accounts.
        int batch = 0;
        async Task<double> Import(bool enabled)
        {
            await Execute(db, enabled ? "alter table only event_hot enable trigger last_account_logon762"
                                      : "alter table only event_hot disable trigger last_account_logon762");
            int start = ++batch * 1000;
            var rows = Enumerable.Range(1,1000).Select(i => Event(start+i,sid:Prefix+(1000+i%127))
                with { Time = At.AddMilliseconds(start+i) }).ToArray();
            var watch = Stopwatch.StartNew();
            await Write(db,rows);
            return watch.Elapsed.TotalSeconds;
        }
        await Import(false);
        await Import(true);
        double baseline = 0, maintained = 0;
        for (int round = 0; round < 2; round++)
        {
            double off = 0, on = 0;
            for (int pair = 0; pair < 20; pair++)
            {
                if ((pair+round)%2 == 0)
                {
                    off += await Import(false);
                    on += await Import(true);
                }
                else
                {
                    on += await Import(true);
                    off += await Import(false);
                }
            }
            output.WriteLine($"20000 events without trigger {off:F3} s, with trigger {on:F3} s");
            baseline += off;
            maintained += on;
        }
        await Execute(db, "alter table only event_hot enable trigger last_account_logon762");
        output.WriteLine($"Admission overhead {(maintained/baseline-1)*100:F2}%");
        Assert.True(maintained <= baseline*1.03);
    }
}
