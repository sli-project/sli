using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class T109UnseenPostgresTests
{
    [Fact]
    public async Task Upgrade_rollback_and_reapply_preserve_scope_proof_replay_and_overflow()
    {
        var ct = TestContext.Current.CancellationToken;
        var migrations = MigrationDirectory.Read();
        var migration = migrations.Single(m => m.Version == 678);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: migrations.Last(m => m.Version < migration.Version).Version);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, completePolicy: true);
        var now = DateTimeOffset.UtcNow.AddMinutes(-1);
        async Task Import(int sequence, int record, DateTimeOffset at)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [5136], registered: dc,
                nativeFields: new Dictionary<string,string> { ["AttributeLDAPDisplayName"] = "nTSecurityDescriptor" },
                occurredAt: at, packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: record);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        await Import(1, 2, now);
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_semantic_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_semantic_worker", ct);
        await using var discover = new NpgsqlCommand("select source->'scope' from t109_detection_sources()", worker);
        string scope = Assert.IsType<string>(await discover.ExecuteScalarAsync(ct));
        await using (var seen = new NpgsqlCommand("""
            insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind) values
              (repeat('a',64),'900002',@scope::jsonb,'core_event'),
              (repeat('b',64),'900001',jsonb_set(@scope::jsonb,'{source_generation}','"other"'),'core_event')
            """, owner))
        {
            seen.Parameters.AddWithValue("scope", scope);
            await seen.ExecuteNonQueryAsync(ct);
        }
        // Older timestamp and lower ID than the already processed event.
        await Import(2, 1, now.AddDays(-8));
        await PostCollectionPostgres.Sql(owner, """
            begin;
            set local session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select g,h.time_created_utc,h.event_kind,h.domain_id,h.computer,
                case g when 3 then jsonb_set(h.method,'{$provider}','"other"')
                       when 4 then jsonb_set(h.method,'{$channel}','"System"')
                       when 5 then jsonb_set(h.method,'{$origin,source_generation}','"other"')
                       else h.method end,h.outcome,h.fields,case when g<>6 then h.source_sha256 end
            from event_hot h cross join generate_series(3,6) g where h.event_id=900002;
            commit;
            """, ct);

        async Task<string[]> Read(string bounds = "")
        {
            await using var command = new NpgsqlCommand($"""
                select row_to_json(r)::text from read_t109_native(@scope::jsonb{bounds}) r
                """, worker);
            command.Parameters.AddWithValue("scope", scope);
            command.Parameters.AddWithValue("at", now);
            await using var rows = await command.ExecuteReaderAsync(ct);
            var result = new List<string>();
            while (await rows.ReadAsync(ct)) result.Add(rows.GetString(0));
            return result.ToArray();
        }
        const string replay = ",@at-interval '1 second',@at+interval '1 second'";
        async Task Check()
        {
            Assert.Equal("900001", JsonNode.Parse(Assert.Single(await Read()))!["native_id"]!.GetValue<string>());
            Assert.Equal("900002", JsonNode.Parse(Assert.Single(await Read(replay)))!["native_id"]!.GetValue<string>());
            Assert.Empty(await Read(",null,@at-interval '9 days'"));
            await using var denied = new NpgsqlCommand("""
                select * from read_t109_native(jsonb_set(@scope::jsonb,'{source_generation}','"other"'))
                """, worker);
            denied.Parameters.AddWithValue("scope", scope);
            var error = await Assert.ThrowsAsync<PostgresException>(() => denied.ExecuteNonQueryAsync(ct));
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, error.SqlState);
            await using var proof = new NpgsqlCommand("""
                select resolve_finding_evidence_ref((s->>'installation_id')::uuid,s->>'plugin_id',
                    s->>'source_instance_id',s->>'source_generation','','core_event','900001',repeat('0',64))
                from (select @scope::jsonb as s) t
                """, worker);
            proof.Parameters.AddWithValue("scope", scope);
            Assert.Equal(false, await proof.ExecuteScalarAsync(ct));
            await PostCollectionPostgres.Sql(owner, "update sli_agents set status='disabled'", ct);
            Assert.Empty(await Read());
            Assert.Empty(await Read(replay));
            await PostCollectionPostgres.Sql(owner, "update sli_agents set status='active'", ct);
        }

        var normal = await Read();
        var bounded = await Read(replay);
        await Check();
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        Assert.Equal(normal, await Read());
        Assert.Equal(bounded, await Read(replay));
        await Check();
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(normal, await Read());
        Assert.Equal(bounded, await Read(replay));

        // An invalid proof sorts before the tied batch. The overflow sentinel
        // must count only allowed events and use numeric ID as the tiebreaker.
        await PostCollectionPostgres.Sql(owner, """
            begin;
            set local session_replication_role='replica';
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256)
            select g,h.time_created_utc,h.event_kind,h.domain_id,h.computer,h.method,h.outcome,h.fields,sha256(int8send(g))
            from event_hot h cross join generate_series(10001,20001) g where h.event_id=900002;
            commit;
            analyze event_hot;
            """, ct);
        async Task Boundary()
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            await using var command = new NpgsqlCommand("""
                select array_agg(native_id::bigint order by ordinality)
                from read_t109_native(@scope::jsonb) with ordinality
                """, worker, tx) { CommandTimeout = 0 };
            command.Parameters.AddWithValue("scope", scope);
            var expected = new long[] { 900001 }.Concat(Enumerable.Range(10001, 10000).Select(x => (long)x));
            Assert.Equal(expected, Assert.IsType<long[]>(await command.ExecuteScalarAsync(ct)));
            await using var mark = new NpgsqlCommand("""
                insert into semantic_t109_seen(source_key,native_id,scope_json,storage_kind)
                values (repeat('a',64),'20000',@scope::jsonb,'core_event'),(repeat('a',64),'20001',@scope::jsonb,'core_event')
                """, worker, tx);
            mark.Parameters.AddWithValue("scope", scope);
            await mark.ExecuteNonQueryAsync(ct);
            Assert.Equal(expected.Take(10000), Assert.IsType<long[]>(await command.ExecuteScalarAsync(ct)));
            await tx.RollbackAsync(ct);
        }
        await Boundary();
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        await Boundary();
    }
}
