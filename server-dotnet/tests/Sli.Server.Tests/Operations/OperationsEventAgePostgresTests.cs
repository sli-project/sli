using System.Diagnostics;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Operations;
using Sli.Server.Tests.Agents;
using Xunit;
using static Sli.Server.Operations.OpsJson;

namespace Sli.Server.Tests.Operations;

public sealed class OperationsEventAgePostgresTests(ITestOutputHelper output)
{
    sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var connection = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await connection.OpenAsync(ct);
            return connection;
        }
    }

    [Fact]
    public async Task Security_event_age_requires_three_recent_imported_packets_in_the_current_stream()
    {
        var ct = TestContext.Current.CancellationToken;
        var now = new DateTimeOffset(2026, 12, 14, 5, 20, 0, TimeSpan.Zero);
        var agent = Guid.Parse("00000000-0000-4000-8000-000000000001");
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agents(id,host_id,key_fingerprint,assigned_modules,policy_revision,
               applied_policy_revision,applied_collection_state)
            values(@agent,@agent,repeat('a',64),'[{"module_id":"sli.windows.ad-dc","enabled":true,
                "config":{"source_name":"dc.example.test","policy_revision":"2"}}]',2,2,'active');
            insert into sli_agent_module_bindings(agent_id,module_id,source_instance_id,source_name,channel,module_version,policy_revision)
            values(@agent,'sli.windows.ad-dc',@agent::text,'dc.example.test','ad-dc','1.0.0','2');
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select @agent,case when n=6 then 'sli.windows.ad-dc-history' else 'sli.windows.ad-dc' end,
                n,md5('age:'||n)::uuid,repeat('b',64),
                jsonb_build_object('policy_revision',case when n=1 then '1' else '2' end,
                    'source_instance_id',@agent::text,'generation',@agent::text,'record_count',2,'continuity_state','not_proven'),
                '{"status":"committed"}',@now-(60-n)*interval '1 second'
            from generate_series(1,6) n;
            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at,imported_at)
            select packet_id,envelope,jsonb_build_object('contract','sli.collection-packet.v1',
                'header',jsonb_build_object('source','dc.example.test','channel',case when sequence=3 then 'System' else 'Security' end,
                    'generation',@agent::text)),
                '[{"time_created":"2026-12-14T02:00:00Z"},{"time_created":"2026-12-14T02:34:40+00:00"}]',
                received_at,received_at+interval '1 second' from sli_agent_receipts where agent_id=@agent;
            """, db))
        {
            seed.Parameters.AddWithValue("agent", agent);
            seed.Parameters.AddWithValue("now", now.UtcDateTime);
            await seed.ExecuteNonQueryAsync(ct);
        }

        var durations = new List<double>();
        async Task<JsonObject> Read()
        {
            await PostCollectionPostgres.Sql(db, "set role adlog_user; set statement_timeout='1500ms'", ct);
            await using var cmd = new NpgsqlCommand("select to_jsonb(sample)::text from (" + OperationsSql.AgentEventAge + ") sample", db);
            cmd.Parameters.AddWithValue("agent_id", agent);
            cmd.Parameters.AddWithValue("now", now.UtcDateTime);
            var timer = Stopwatch.StartNew();
            var row = (string)(await cmd.ExecuteScalarAsync(ct))!;
            durations.Add(timer.Elapsed.TotalMilliseconds);
            return JsonNode.Parse(row)!.AsObject();
        }
        async Task Change(string sql) => await PostCollectionPostgres.Sql(db, "reset role; " + sql, ct);

        var queries = new OperationsQueries(new Connections(fixture));
        var all = await queries.ReadAsync(OperationsSql.AgentEventAge, ct, ("agent_id", null), ("now", now.UtcDateTime));
        Assert.Equal("delayed", S(Assert.Single(all)!["state"]));
        Assert.Empty(await queries.ReadAsync(OperationsSql.AgentEventAge, ct, ("agent_id", Guid.NewGuid()), ("now", now.UtcDateTime)));
        var delayed = await Read();
        Assert.Equal("delayed", S(delayed["state"]));
        Assert.Equal(now.AddSeconds(-55), Time(delayed["last_received_at_utc"]));
        Assert.Equal(new DateTimeOffset(2026, 12, 14, 2, 34, 40, TimeSpan.Zero), Time(delayed["last_event_at_utc"]));
        Assert.Equal(7, delayed.Count);
        Assert.False(B(delayed["pending_limit_reached"]));
        Assert.Equal(0, N(delayed["newer_pending_packets"]));
        Assert.DoesNotContain("dc.example.test", delayed.ToJsonString());

        await Change("""
            update sli_agent_packet_inbox set packet=jsonb_set(packet,'{header,generation}','"old-generation"')
            where packet#>>'{header,channel}'='Security'
            """);
        Assert.Equal("not_assessed", S((await Read())["state"]));
        await Change("""
            update sli_agent_packet_inbox set packet=jsonb_set(packet,'{header,generation}',envelope->'generation')
            where packet#>>'{header,channel}'='Security';
            update sli_agent_packet_inbox set event_rows=jsonb_set(event_rows,'{1,time_created}','"2026-12-14T05:04:05Z"')
            where packet_id=md5('age:5')::uuid
            """);
        // The newest event in this packet was exactly fifteen minutes old.
        Assert.Equal("observed", S((await Read())["state"]));

        await Change("""
            update sli_agent_packet_inbox set event_rows=jsonb_set(event_rows,'{1,time_created}','"2026-12-14T02:00:00Z"'),
                imported_at=null where packet_id=md5('age:5')::uuid
            """);
        Assert.Equal("not_assessed", S((await Read())["state"]));

        await Change("""
            update sli_agent_packet_inbox set imported_at=received_at+interval '1 second',
                event_rows=jsonb_set(event_rows,'{1,time_created}','"2026-12-14T05:18:00Z"')
            where packet_id=md5('age:5')::uuid
            """);
        Assert.Equal("observed", S((await Read())["state"]));

        await Change("""
            update sli_agent_packet_inbox set event_rows='[]' where packet_id=md5('age:5')::uuid
            """);
        var evictedPayload = await Read();
        Assert.Equal("not_assessed", S(evictedPayload["state"]));
        Assert.Null(evictedPayload["last_event_at_utc"]);

        await Change("""
            update sli_agent_packet_inbox set event_rows=
                '[{"time_created":"2026-12-14T02:00:00Z"},{"time_created":"2026-12-14T02:34:40Z"}]'
            where packet_id=md5('age:5')::uuid;
            update sli_agent_packet_inbox set packet=jsonb_set(packet,'{header,generation}','"changed"')
            where packet_id=md5('age:2')::uuid
            """);
        Assert.Equal("not_assessed", S((await Read())["state"]));

        await Change("""
            update sli_agent_packet_inbox set packet=jsonb_set(packet,'{header,generation}',envelope->'generation')
            where packet_id=md5('age:2')::uuid;
            delete from sli_agent_packet_inbox where packet_id=md5('age:3')::uuid
            """);
        Assert.Equal("not_assessed", S((await Read())["state"]));
        // Extend the fixture with three consecutive imports,
        // followed by pending receipts. Never substitute a pending event time.
        await Change("""
            insert into sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select agent_id,module_id,n,md5('pending:'||n)::uuid,envelope_sha256,envelope,receipt,received_at+(n-5)*interval '1 second'
            from sli_agent_receipts cross join generate_series(6,17) n where packet_id=md5('age:5')::uuid;
            insert into sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at,imported_at)
            select r.packet_id,r.envelope,i.packet,
                   case when r.sequence<=8 then i.event_rows else '[{"time_created":"2026-12-14T05:18:00Z"},{"time_created":"2026-12-14T05:19:00Z"}]'::jsonb end,
                   r.received_at,case when r.sequence<=8 then r.received_at+interval '1 second' end
            from sli_agent_receipts r cross join sli_agent_packet_inbox i
            where i.packet_id=md5('age:5')::uuid and r.module_id='sli.windows.ad-dc' and r.sequence>=6
            """);
        var overflow = await Read();
        Assert.Equal("not_assessed", S(overflow["state"]));
        Assert.True(B(overflow["pending_limit_reached"]));
        Assert.Null(overflow["newer_pending_packets"]);
        Assert.Null(overflow["last_received_at_utc"]);
        Assert.Null(overflow["last_event_at_utc"]);
        await Change("""
            update sli_agent_packet_inbox set imported_at=received_at+interval '1 second',
                event_rows=(select event_rows from sli_agent_packet_inbox where packet_id=md5('age:5')::uuid)
            where packet_id=md5('pending:9')::uuid
            """);
        var busy = await Read();
        Assert.Equal("delayed", S(busy["state"]));
        Assert.Equal(8, N(busy["newer_pending_packets"]));
        Assert.Equal(now.AddSeconds(-51), Time(busy["last_received_at_utc"]));
        Assert.Equal(Time(delayed["last_event_at_utc"]), Time(busy["last_event_at_utc"]));
        await Change("""
            update sli_agent_packet_inbox set imported_at=received_at+interval '1 second',
                event_rows=(select event_rows from sli_agent_packet_inbox where packet_id=md5('age:5')::uuid)
            where packet_id in (select md5('pending:'||n)::uuid from generate_series(10,16) n)
            """);
        var singlePending = await Read();
        Assert.Equal("delayed", S(singlePending["state"]));
        Assert.Equal(1, N(singlePending["newer_pending_packets"]));
        Assert.Equal(now.AddSeconds(-44), Time(singlePending["last_received_at_utc"]));
        await Change("""
            insert into sli_agent_packet_quarantine(packet_id,reason_code,event_ordinal)
            values(md5('pending:17')::uuid,'source_event_allocation_hash_mismatch',0)
            """);
        Assert.Equal("not_assessed", S((await Read())["state"]));
        await Change("""
            delete from sli_agent_packet_quarantine where packet_id=md5('pending:17')::uuid;
            update sli_agent_packet_inbox set imported_at=null where packet_id=md5('pending:15')::uuid
            """);
        Assert.Equal("not_assessed", S((await Read())["state"]));
        await Change("""
            update sli_agent_packet_inbox set imported_at=received_at+interval '1 second' where packet_id=md5('pending:15')::uuid;
            delete from sli_agent_packet_inbox where packet_id=md5('pending:17')::uuid
            """);
        var purged = await Read();
        Assert.Equal("not_assessed", S(purged["state"]));
        Assert.False(B(purged["pending_limit_reached"]));
        Assert.Null(purged["newer_pending_packets"]);
        Assert.Null(purged["last_received_at_utc"]);
        output.WriteLine($"Single DC fixture, {durations.Count} reads, maximum {durations.Max():F1} ms");
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
