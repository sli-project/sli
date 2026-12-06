using System.Globalization;
using Npgsql;
using Sli.Server.Semantic.Detections;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class PasswordThresholdPostgresTests
{
    [Fact]
    public async Task Spray_packet_facts_match_the_full_recount_after_retirement_restore_and_membership_change()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using (var configure = await fixture.Pg.OpenAsync(ct))
        {
            await PostCollectionPostgres.Sql(configure, "alter system set shared_preload_libraries='pg_stat_statements'", ct);
            await PostCollectionPostgres.Sql(configure, "alter system set pg_stat_statements.track='all'", ct);
        }
        await fixture.Pg.RestartExistingAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "create extension pg_stat_statements", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);

        var agent = ShortEventAdmissionPostgresTests.Agent;
        const long server = 900001;
        const string host = "dc.example.test";
        var midnight = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-2), TimeSpan.Zero);
        await OpenCampaignOnDc(fixture, owner, runtime, worker, agent, server, host, 1, midnight.AddSeconds(-45), ct);
        long first = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct)).Id;
        await using (var proof = new NpgsqlCommand("""
            with original as (
                select document_json#>'{evidence_refs,0}' as ref
                from public.semantic_qw_signals where document_json->>'rule_id'='qw.password-spray'
            ), variants as (
                select 1 as position,ref from original
                union all select 2,jsonb_set(ref,'{sha256}',to_jsonb(repeat('0',64))) from original
                union all select 3,jsonb_set(ref,'{scope,source_generation}',to_jsonb('unbound'::text)) from original
            )
            select array_agg(public.qw_signal_evidence_allowed_v228(
                    jsonb_build_object('evidence_refs',jsonb_build_array(ref)),false) order by position)
                || array_agg(public.qw_signal_evidence_allowed_v228(
                    jsonb_build_object('evidence_refs',jsonb_build_array(ref)),true) order by position)
            from variants;
            """, worker))
            Assert.Equal(new[] { true, true, false, true, false, false }, (bool[])(await proof.ExecuteScalarAsync(ct))!);

        var random = new Random(565);
        string retired = midnight.AddDays(-1).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        string next = midnight.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        string partition = "spray_finding_names_d" + midnight.AddDays(-1).ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        int sequence = 2;
        int record = 11;
        long total = 10;

        for (int packet = 0; packet < 30; packet++)
        {
            if (packet == 12)
                await PostCollectionPostgres.Sql(owner, $"""
                    begin;
                    select public.archive_spray_names535(date '{retired}');
                    alter table public.spray_finding_names detach partition public.{partition};
                    commit;
                    """, ct);
            if (packet == 18)
                await PostCollectionPostgres.Sql(owner, $"""
                    begin;
                    alter table public.spray_finding_names attach partition public.{partition}
                        for values from ('{retired}') to ('{next}');
                    update public.problem_campaigns444 set retired_spray_names535='[]' where finding_id={first};
                    commit;
                    """, ct);
            if (packet == 23)
                await PostCollectionPostgres.Sql(owner, $"""
                    update public.problem_campaign_sources444
                    set facts=facts||jsonb_build_object('account_members',
                        coalesce(facts->'account_members',facts->'accounts')||'["synthetic-new-member"]'::jsonb)
                    where finding_id={first};
                    """, ct);

            string[] names = [packet % 2 == 0 ? "Synthetic-Quiet-1" : "synthetic-quiet-1",
                $"synthetic-unique-{packet}", .. Enumerable.Range(0, 12).Select(_ => $"synthetic-repeat-{random.Next(33)}")];
            await PostCollectionPostgres.Sql(owner, "select pg_stat_statements_reset()", ct);
            var rows = await Import(names, midnight.AddSeconds(packet - 8));
            total += names.Length;
            if (packet == 25)
                await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            await using var recount = new NpgsqlCommand("""
                select coalesce(sum(calls),0)::bigint from public.pg_stat_statements
                where not toplevel and query like '%from public.spray_finding_names n where n.finding_id=p_finding%'
                    and query like '%group by name_key%';
                """, owner);
            Assert.Equal(packet is 0 or 12 or 18 or 23 ? 1L : 0L, await recount.ExecuteScalarAsync(ct));
            await AssertRecountAsync(owner, first, total, ct);
        }

        var later = midnight.AddMinutes(22);
        await ImportCampaignEvents(fixture, owner, agent, server, host, sequence++, record,
            Enumerable.Repeat(4625, 10).ToArray(), Enumerable.Repeat(later, 10).ToArray(), ct);
        record += 10;
        await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Spray, later.AddSeconds(1), ct);
        long second = Assert.Single((await Findings(owner, PasswordAttacks.Spray, ct)).Where(finding => finding.Id != first)).Id;
        for (int packet = 0; packet < 10; packet++)
        {
            await Import([$"synthetic-unique-{packet}", $"synthetic-repeat-{random.Next(33)}"], later.AddSeconds(2 + packet));
            await AssertRecountAsync(owner, first, total, ct);
            await AssertRecountAsync(owner, second, 12 + 2 * packet, ct);
        }

        async Task<ShortEventRow[]> Import(string[] names, DateTimeOffset at)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at,
                eventKinds: Enumerable.Repeat(4625, names.Length).ToArray(), nativeAccounts: names,
                nativeAddresses: Enumerable.Repeat("192.0.2.11", names.Length).ToArray(),
                nativeTargetSids: Enumerable.Repeat("S-1-0-0", names.Length).ToArray(), nativeFailureSubStatus: "0xc0000064",
                registered: (agent, agent, server, 1), packetId: Guid.NewGuid(), sequence: sequence++, firstRecordId: record,
                hostName: host);
            record += names.Length;
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
            return rows;
        }
    }

    [Fact]
    public async Task Migration_565_applies_after_the_564_install_boundary_and_can_be_rolled_back_and_reapplied()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 564);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        int predecessor = MigrationDirectory.Read().Where(item => item.Version <= 564).Max(item => item.Version);
        await using var latest = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(predecessor, await latest.ExecuteScalarAsync(ct));

        string migration = MigrationDirectory.Read(565).Single(item => item.Version == 565).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(565, await latest.ExecuteScalarAsync(ct));
        await using var acl = new NpgsqlCommand("""
            select has_function_privilege('adlog_storage_worker','public.write_short_events349(jsonb)','execute')
               and has_function_privilege('adlog_semantic_worker','public.expire_password_campaigns444()','execute')
               and not has_function_privilege('adlog_storage_worker','public.apply_spray_campaign_delta565(bigint,jsonb)','execute')
               and not has_table_privilege('adlog_user','public.spray_campaign_names565','select')
               and not has_table_privilege('adlog_semantic_worker','public.spray_campaign_totals565','update');
            """, owner);
        Assert.Equal(true, await acl.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(predecessor, await latest.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(565, await latest.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task Previous_maximum_accepts_the_spray_publication_migration_and_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 567);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        int predecessor = MigrationDirectory.Read().Where(item => item.Version < 568).Max(item => item.Version);
        string migration = MigrationDirectory.Read(568).Single(item => item.Version == 568).Path;
        await using var latest = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(predecessor, await latest.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(568, await latest.ExecuteScalarAsync(ct));
        await using var acl = new NpgsqlCommand("""
            select has_function_privilege('adlog_semantic_worker','public.publish_password_threshold_facts418(bigint,uuid)','execute')
                and has_function_privilege('adlog_semantic_worker','public.password_threshold_pass539(jsonb,text,timestamptz,boolean)','execute')
                and not has_function_privilege('adlog_semantic_worker','public.password_spray_pass568(jsonb,text,timestamptz,boolean)','execute')
                and not has_function_privilege('adlog_semantic_worker','public.password_spray_campaign_facts568(bigint,boolean)','execute')
                and not has_table_privilege('adlog_semantic_worker','public.spray_publication_restore568','select');
            """, owner);
        Assert.Equal(true, await acl.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(predecessor, await latest.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(568, await latest.ExecuteScalarAsync(ct));
        Assert.Equal(true, await acl.ExecuteScalarAsync(ct));
    }

    private static async Task AssertRecountAsync(NpgsqlConnection owner, long id, long attempts, CancellationToken ct)
    {
        await using var check = new NpgsqlCommand("""
            select password_threshold_facts418, public.password_campaign_facts444(id,true),
                public.password_spray_campaign_facts568(id,false)
            from public.findings where id=@id
            """, owner);
        check.Parameters.AddWithValue("id", id);
        await using var row = await check.ExecuteReaderAsync(ct);
        Assert.True(await row.ReadAsync(ct));
        Assert.Equal(row.GetString(1), row.GetString(0));
        Assert.Equal(row.GetString(1), row.GetString(2));
        Assert.Equal(attempts, System.Text.Json.Nodes.JsonNode.Parse(row.GetString(0))!.AsObject()["attempts"]!.GetValue<long>());
    }
}
