using Npgsql;
using Sli.Server.Agents;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Operations;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class ServerTrustRolloverPostgresTests
{
    [Fact]
    public async Task MigrationFrom581OnlyWaitsForActiveAgentsAndRollsBack()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 581);
        var next = new string('b', 64);
        var first = Guid.NewGuid();
        await using var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await db.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            insert into public.sli_agents(id,host_id,key_fingerprint,registration_host_name,status)
            values(@first,gen_random_uuid(),repeat('1',64),'LAB-WS01','disabled'),
                  (@second,gen_random_uuid(),repeat('2',64),'LAB-WS02','active');
            insert into public.sli_agent_server_trust552(agent_id,accepted_sha256) values(@second,array[@next])
            """, db);
        seed.Parameters.AddWithValue("first", first);
        seed.Parameters.AddWithValue("second", Guid.NewGuid());
        seed.Parameters.AddWithValue("next", next);
        await seed.ExecuteNonQueryAsync(ct);
        await using var previous = new NpgsqlCommand("select public.server_trust_rollover_ready552(@next)", db);
        previous.Parameters.AddWithValue("next", next);
        Assert.Equal(false, await previous.ExecuteScalarAsync(ct));

        var migration = MigrationDirectory.Read().Single(item => item.Version == 582);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        async Task Check(bool ready)
        {
            await using var query = new NpgsqlCommand("select public.server_trust_rollover_ready582(@next)", db);
            query.Parameters.AddWithValue("next", next);
            Assert.Equal(ready, await query.ExecuteScalarAsync(ct));
            await using var status = new NpgsqlCommand(OperationsService.ServerTrustRolloverSql, db);
            status.Parameters.AddWithValue("fingerprint", next);
            await using var row = await status.ExecuteReaderAsync(ct);
            Assert.True(await row.ReadAsync(ct));
            Assert.Equal(ready ? 1L : 2L, row.GetInt64(0));
            Assert.Equal(1L, row.GetInt64(1));
            Assert.Equal(ready ? "[]" : "[\"LAB-WS01\"]", row.GetString(2));
        }
        await Check(true);
        await using var activate = new NpgsqlCommand("update sli_agents set status='active' where id=@id", db);
        activate.Parameters.AddWithValue("id", first);
        await activate.ExecuteNonQueryAsync(ct);
        await Check(false);
        await using var remove = new NpgsqlCommand(
            "insert into sli_agent_removals(agent_id,operation_id,command_id) values(@id,gen_random_uuid(),gen_random_uuid())", db);
        remove.Parameters.AddWithValue("id", first);
        await remove.ExecuteNonQueryAsync(ct);
        await Check(true);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        Assert.Equal(true, await previous.ExecuteScalarAsync(ct));
        await using var check = new NpgsqlCommand("""
            select to_regclass('public.server_trust_rollover_agents582') is null
               and to_regprocedure('public.server_trust_rollover_ready582(text)') is null
            """, db);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task MigrationAfterPreviousReleaseTracksTheLatestAuthenticatedReportAndRollsBack()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 555);
        var migration = MigrationDirectory.Read().Single(item => item.Version == 556);
        await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);

        var first = new AgentIdentity(Guid.NewGuid(), Guid.NewGuid(), new string('1', 64), "active");
        var second = new AgentIdentity(Guid.NewGuid(), Guid.NewGuid(), new string('2', 64), "active");
        var current = new string('a', 64);
        var next = new string('b', 64);
        await using (var db = new NpgsqlConnection(fixture.Dsn("adlog_user")))
        {
            await db.OpenAsync(ct);
            await using var tx = await db.BeginTransactionAsync(ct);
            async Task<bool> Ready()
            {
                await using var query = new NpgsqlCommand("select public.server_trust_rollover_ready552(@next)", db, tx);
                query.Parameters.AddWithValue("next", next);
                return (bool)(await query.ExecuteScalarAsync(ct))!;
            }
            Assert.True(await Ready());
            foreach (var agent in new[] { first, second })
            {
                await using var insert = new NpgsqlCommand(
                    "insert into public.sli_agents(id,host_id,key_fingerprint,registration_host_name) values(@id,@host,@pin,@name)", db, tx);
                insert.Parameters.AddWithValue("id", agent.Id);
                insert.Parameters.AddWithValue("host", agent.HostId);
                insert.Parameters.AddWithValue("pin", agent.KeyFingerprint);
                insert.Parameters.AddWithValue("name", agent == first ? "LAB-WS01" : "LAB-WS02");
                await insert.ExecuteNonQueryAsync(ct);
            }
            Assert.False(await Ready());
            await AgentServerTrust.RecordAsync(db, tx, first, $"{second.Id},{next}", ct);
            Assert.False(await Ready());
            await using (var report = new NpgsqlCommand("select agent_id,accepted_sha256,reported_at from public.sli_agent_server_trust552", db, tx))
            await using (var row = await report.ExecuteReaderAsync(ct))
            {
                Assert.True(await row.ReadAsync(ct));
                Assert.Equal(first.Id, row.GetGuid(0));
                Assert.Empty(row.GetFieldValue<string[]>(1));
                Assert.False(row.IsDBNull(2));
                Assert.False(await row.ReadAsync(ct));
            }
            await AgentServerTrust.RecordAsync(db, tx, first, $"{current},{next}", ct);
            await AgentServerTrust.RecordAsync(db, tx, second, $"{current},{next}", ct);
            Assert.True(await Ready());
            await AgentServerTrust.RecordAsync(db, tx, first, "", ct);
            Assert.False(await Ready());
            await using (var remove = new NpgsqlCommand(
                "insert into public.sli_agent_removals(agent_id,operation_id,command_id) values(@id,@operation,@command)", db, tx))
            {
                remove.Parameters.AddWithValue("id", first.Id);
                remove.Parameters.AddWithValue("operation", Guid.NewGuid());
                remove.Parameters.AddWithValue("command", Guid.NewGuid());
                await remove.ExecuteNonQueryAsync(ct);
            }
            Assert.True(await Ready());
            await tx.CommitAsync(ct);
        }

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration.Path, ".rollback.sql"), null, ct);
        await using var owner = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await owner.OpenAsync(ct);
        await using var check = new NpgsqlCommand("""
            select to_regclass('public.sli_agent_server_trust552') is null
               and to_regprocedure('public.server_trust_rollover_ready552(text)') is null
               and not exists(select 1 from public.schema_migrations where version=556)
            """, owner);
        Assert.Equal(true, await check.ExecuteScalarAsync(ct));
    }
}
