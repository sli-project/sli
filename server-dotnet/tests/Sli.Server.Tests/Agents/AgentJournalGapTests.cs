using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Ingress;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentJournalGapTests
{
    [Fact]
    public void JournalLossIsNegotiatedForEachCheckInAndNeverChangesLegacyReplies()
    {
        var agent = new JsonObject {
            ["id"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ["assigned_modules"] = new JsonArray(),
            ["policy_revision"] = 4, ["collection_policy"] = new JsonObject { ["state"] = "drain" }
        };
        var legacy = AgentClientPolicy.CheckIn(agent, true);
        Assert.False(legacy.ContainsKey(JournalBoundary.Capability));
        var current = AgentClientPolicy.CheckIn(agent, true, journalLoss: true);
        Assert.True(current[JournalBoundary.Capability]!.GetValue<bool>());
        current.Remove(JournalBoundary.Capability);
        Assert.True(JsonNode.DeepEquals(legacy, current));
        Assert.True(JsonNode.DeepEquals(legacy, AgentClientPolicy.CheckIn(agent, true)));
    }

    private static JsonObject Gap() => new()
    {
        ["channel"] = "Security", ["anchor_id"] = 100L, ["first_id"] = 120L,
        ["anchor_utc"] = "2026-12-23T10:00:00Z", ["first_utc"] = "2026-12-23T10:08:00Z"
    };

    [Fact]
    public void EvidenceBindsBothIdsAndUtcTimesToThePreviousCursor()
    {
        var previous = new JsonObject { ["record_utc"] = "2026-12-23T10:00:00Z" };
        void Validate(JsonObject gap, bool recovered = true) => AgentJournalGap.Validate(
            new JsonObject { [JournalBoundary.Capability] = gap }, "Security", previous, previous, recovered, 100, 100, []);
        Validate(Gap());
        Assert.Throws<ArgumentException>(() => Validate(Gap(), false));
        foreach (var replacement in new JsonObject {
            ["channel"] = "System", ["anchor_id"] = 99L, ["first_id"] = 101L, ["extra"] = true,
            ["first_utc"] = "2026-12-23T10:08:00+01:00", ["anchor_utc"] = "2026-12-23T09:59:59Z" })
        {
            var gap = Gap();
            gap[replacement.Key] = replacement.Value!.DeepClone();
            Assert.Throws<ArgumentException>(() => Validate(gap));
        }
        var reversed = Gap();
        reversed["first_utc"] = "2026-12-23T09:59:00Z";
        Assert.Throws<ArgumentException>(() => Validate(reversed));
    }

    [Fact]
    public async Task UpgradeReplayRollbackAndBoundedRetention()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 762);
        var path = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/763_agent_journal_gaps.sql");
        await using var db = await fixture.Pg.OpenAsync(ct);
        async Task<long> Scalar(string sql)
        {
            await using var cmd = new NpgsqlCommand(sql, db);
            return (long)(await cmd.ExecuteScalarAsync(ct))!;
        }
        await AgentDcGapTests.SeedTiedGaps(db, DateTimeOffset.UtcNow, ct);
        await using (var seed = new NpgsqlCommand("""
            insert into last_account_logon762(domain_id,sid,recorder_id,last_seen_utc)
            values(1,'s-1-5-21-1-2-3-1001',900001,'2026-12-23T10:00:00Z');
            update workstation_unwanted_software_categories625
               set display_name_ru='Мой выбор',severity='high',severity_chosen=true where category_id='unsigned_user';
            """, db))
            await seed.ExecuteNonQueryAsync(ct);
        async Task<string> History(int version)
        {
            await using var query = new NpgsqlCommand("""
                select jsonb_build_array(
                    (select jsonb_agg(to_jsonb(r) order by sequence) from sli_agent_receipts r),
                    (select jsonb_agg(to_jsonb(c) order by category_id) from workstation_unwanted_software_categories625 c),
                    (select jsonb_agg(to_jsonb(l) order by sid) from last_account_logon762 l),
                    (select jsonb_agg(jsonb_build_array(relname,relacl) order by relname)
                       from pg_class where relnamespace='public'::regnamespace
                       and relname in ('sli_agent_receipts','workstation_unwanted_software_categories625','last_account_logon762'))
                )::text
                where (select max(version) from schema_migrations)=@version
                  and to_regclass('public.sli_agent_receipts_dc_gap_list760') is not null
                  and exists (select 1 from sli_agent_receipts where dc_gap607 is not null)
                  and exists (select 1 from workstation_unwanted_software_categories625
                      where category_id='unsigned_user' and display_name_ru='Мой выбор' and severity_chosen)
                  and exists (select 1 from last_account_logon762)
                  and has_table_privilege('adlog_user','last_account_logon762','SELECT')
                  and not has_table_privilege('adlog_user','last_account_logon762','INSERT')
                """, db);
            query.Parameters.AddWithValue("version", version);
            return Assert.IsType<string>(await query.ExecuteScalarAsync(ct));
        }

        var before = await History(762);
        var forward = await File.ReadAllTextAsync(path, ct);
        foreach (string damage in new[]
        {
            "delete from schema_migrations where version=762",
            "update schema_migrations set name='other_logon' where version=762",
            "update schema_migrations set name='other_categories' where version=761",
            "update schema_migrations set name='other_gap_list' where version=760"
        })
        {
            // Only the throwaway test cluster is affected. Keep the artificial
            // history and the actual preflight in the same transaction.
            await using var isolated = await fixture.Pg.OpenAsync(ct);
            Assert.StartsWith("begin;", forward);
            await using var invalid = new NpgsqlCommand("begin; " + damage + ";" + forward["begin;".Length..], isolated);
            var failure = await Assert.ThrowsAsync<PostgresException>(() => invalid.ExecuteNonQueryAsync(ct));
            Assert.Equal("55000", failure.SqlState);
            Assert.Equal("agent_journal_gaps763_preflight", failure.MessageText);
            await using var cancel = new NpgsqlCommand("rollback", isolated);
            await cancel.ExecuteNonQueryAsync(ct);
            Assert.Equal(before, await History(762));
            Assert.Equal(0, await Scalar("select count(*) from pg_class where relname='agent_journal_gaps763'"));
        }
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.Equal(before, await History(763));
        var host = Guid.NewGuid();
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        async Task Insert(bool abort)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            await AgentJournalGap.StoreAsync(app, tx, host, Gap(), DateTimeOffset.UtcNow, ct);
            if (abort) await tx.RollbackAsync(ct); else await tx.CommitAsync(ct);
        }
        const string count = "select count(*) from public.agent_journal_gaps763";
        await Insert(true);
        Assert.Equal(0, await Scalar(count));
        await Insert(false);
        await Insert(false);
        Assert.Equal(1, await Scalar(count));
        await Scalar("""
            with added as (insert into public.agent_journal_gaps763
                select host_id,channel,anchor_id+i,anchor_utc,first_id+i,first_utc,received_at
                from public.agent_journal_gaps763 cross join generate_series(1,499) i returning 1)
            select count(*) from added
            """);
        Assert.Equal(500, await Scalar(count));
        Assert.Equal(100, await Scalar("select public.prune_agent_journal_gaps763('2026-12-24T00:00:00Z',100)"));
        Assert.Equal(400, await Scalar("select public.prune_agent_journal_gaps763('2026-12-24T00:00:00Z',1000)"));
        Assert.Equal(0, await Scalar(count));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(before, await History(762));
        Assert.Equal(0, await Scalar("select count(*) from pg_class where relname='agent_journal_gaps763'"));
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.Equal(before, await History(763));
        await Insert(false);
        await Insert(false);
        Assert.Equal(1, await Scalar(count));
    }
}
