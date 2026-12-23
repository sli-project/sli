using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Problems;
using Sli.Server.Reporting.V2;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class ProblemQueuePagingTests
{
    [Fact]
    public async Task PasswordGuessingGroupsByFirstFailureAfterUpgradeAndKeepsItsMembers()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 575);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(admin, ct);
        await PostCollectionPostgres.Sql(admin, """
            begin;
            update findings f set rule_code=case when f.id=7 then 'semantic.qw.password-spray' else 'semantic.qw.password-brute-force' end,
                target='fixture-account-'||f.id,severity=case when f.id=2 then 'high' else 'medium' end,
                first_seen_utc=(now()-interval '2 hours')::text,last_seen_utc=(now()-interval '1 hour'+f.id*interval '1 minute')::text,
                password_threshold_facts418=jsonb_build_object('version',1,'account','fixture-account-'||f.id,'account_count',1,
                    'attempts',20+f.id,'addresses',case when f.id=6 then '[]'::jsonb else jsonb_build_array('192.0.2.1','198.51.100.8') end,
                    'address_count',case when f.id=6 then 0 else 2 end,'password_success',f.id=5)
            where f.id between 1 and 7;
            update finding_event_copies337 set time_created_utc=now()-interval '2 hours',
                method=method||jsonb_build_object('$principals',jsonb_build_object('IpAddress',case finding_id
                    when 4 then '203.0.113.4' when 6 then 'invalid <address>' else '198.51.100.8' end))
            where finding_id between 1 and 7;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,
                outcome,fields,source_sha256,evidence_role)
            select finding_id,2,time_created_utc+interval '20 minutes',4625,domain_id,computer,
                '{"$principals":{"IpAddress":"192.0.2.1"}}','{}','{}',sha256('another-failure'::bytea),evidence_role
            from finding_event_copies337 where finding_id between 1 and 3;
            commit;
            """, ct);

        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var context = Context(new() { ["queue_view"] = "open", ["rule_code"] = "semantic.qw.password-brute-force" }) with
        {
            Access = access.Decision, DomainIds = [1], Language = "en", FieldAccess = fields => access.Fields(fields.ToArray())
        };
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var reader = new SecurityProblemsReader(repository, new NoEvidence());
        async Task<JsonObject[]> Queue(ReportQueryContext input) =>
            (await reader.QueryAsync(input, ct))["items"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Equal(6, (await Queue(context)).Length);

        string migration = MigrationDirectory.Read(576).Single(item => item.Version == 576).Path;
        string rollback = Path.ChangeExtension(migration, ".rollback.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var rows = await Queue(context);
        var group = Assert.Single(rows, row => row["queue_attack"]?["guess_address_group"]?.GetValue<bool>() == true);
        Assert.Equal(2, group["id"]!.GetValue<long>());
        Assert.Equal("Password guessing from 198.51.100.8: 3 accounts", group["title_text"]!.ToString());
        Assert.Equal("high", group["severity"]!.ToString());
        Assert.Equal(3, group["occurrence_count"]!.GetValue<long>());
        Assert.Equal(66, group["queue_attack"]!["event_count"]!.GetValue<long>());
        Assert.Equal(new long[] { 4, 5, 6 }, rows.Where(row => row != group).Select(row => row["id"]!.GetValue<long>()).Order());
        Assert.Equal("critical", Assert.Single(rows, row => row["id"]!.GetValue<long>() == 5)["severity"]!.ToString());
        Assert.Equal("Подбор пароля с адреса 198.51.100.8: учётных записей — 3",
            Assert.Single(await Queue(context with { Language = "ru" }), row => row["id"]!.GetValue<long>() == 2)["title_text"]!.ToString());
        var noTechnical = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic"]);
        var limited = context with { Access = noTechnical.Decision, FieldAccess = fields => noTechnical.Fields(fields.ToArray()) };
        var redacted = Assert.Single(await Queue(limited), row => row["id"]!.GetValue<long>() == 2);
        Assert.DoesNotContain("198.51.100.8", redacted.ToJsonString());
        Assert.False(JsonNode.DeepEquals(group["problem_cohort"], redacted["problem_cohort"]));
        var restrictedParams = limited.Params.DeepClone().AsObject();
        restrictedParams["cohort"] = redacted["problem_cohort"]!.ToJsonString();
        var restrictedMembers = await Queue(limited with { Params = restrictedParams });
        Assert.Equal([1L, 2L, 3L], restrictedMembers.Select(row => row["id"]!.GetValue<long>()).Order());
        Assert.All(restrictedMembers, row => Assert.DoesNotContain("198.51.100.8", row.ToJsonString()));
        var spray = await Queue(context with { Params = new() { ["queue_view"] = "open", ["rule_code"] = "semantic.qw.password-spray" } });
        Assert.Equal(7, Assert.Single(spray)["id"]!.GetValue<long>());

        var memberParams = context.Params.DeepClone().AsObject();
        memberParams["cohort"] = group["problem_cohort"]!.ToString();
        var memberContext = context with { Params = memberParams };
        var members = (await Queue(memberContext)).OrderBy(row => row["id"]!.GetValue<long>()).ToArray();
        Assert.Equal(new long[] { 1, 2, 3 }, members.Select(row => row["id"]!.GetValue<long>()));
        Assert.Equal(group["last_seen_utc"]!.ToString(), members[2]["last_seen_utc"]!.ToString());
        Assert.Equal(new long[] { 21, 22, 23 }, members.Select(row => row["queue_attack"]!["event_count"]!.GetValue<long>()));

        await PostCollectionPostgres.Sql(admin, """
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,computer,method,
                outcome,fields,source_sha256,evidence_role)
            select finding_id,3,time_created_utc-interval '1 hour',4625,domain_id,computer,
                '{"$principals":{"IpAddress":"203.0.113.4"}}','{}','{}',sha256('late-arriving-failure'::bytea),evidence_role
            from finding_event_copies337 where event_id=1 and finding_id in (1,6);
            """, ct);
        Assert.Equal(new long[] { 1, 2, 3 }, (await Queue(memberContext)).Select(row => row["id"]!.GetValue<long>()).Order());
        Assert.Equal(4, (await Queue(context)).Length);
        await fixture.Pg.ApplyFileAsync(rollback, null, ct);
        Assert.Equal(6, (await Queue(context)).Length);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var regrouped = Assert.Single(await Queue(context), row => row["title_text"]!.ToString() == "Password guessing from 198.51.100.8: 2 accounts");
        Assert.Equal(2, regrouped["occurrence_count"]!.GetValue<long>());
        long userId = Assert.Single(await Rows(admin, "select id from auth_users where username='platform-owner'"))["id"]!.GetValue<long>();
        var actor = new Principal("session", userId, "admin", "platform-owner");
        QueueDecision Decision(string body) => QueueDecision.Parse(JsonNode.Parse(body)!.AsObject(), DateTimeOffset.UtcNow);
        await Assert.ThrowsAsync<ProblemException>(() => repository.QueueDecisionAsync(
            Decision("""{"ids":[2],"password_guess_groups":{"2":[2,4]},"state":"closed","classification":"fixed"}"""), access, actor, ct));
        Assert.Equal(2, (await Rows(admin, "select id from findings where id in (2,4) and status='new'")).Length);
        var assigned = await repository.QueueDecisionAsync(
            Decision($$"""{"ids":[2],"password_guess_groups":{"2":[2,3]},"assignee_id":{{userId}}}"""), access, actor, ct);
        Assert.Equal(2, assigned["changed"]!.GetValue<int>());
        Assert.Equal(2, (await Rows(admin, "select id from findings where id in (2,3) and assigned_to='platform-owner'")).Length);
        var closed = await repository.QueueDecisionAsync(
            Decision("""{"ids":[2],"password_guess_groups":{"2":[2,3]},"state":"closed","classification":"fixed"}"""), access, actor, ct);
        Assert.Equal(2, closed["changed"]!.GetValue<int>());
        Assert.Equal(2, (await Rows(admin, "select id from findings where id in (2,3) and status='closed'")).Length);

        await PostCollectionPostgres.Sql(admin, """
            begin;
            update findings set rule_code='semantic.qw.password-brute-force',target='fixture-account-8',
                password_threshold_facts418='{"version":1,"account":"fixture-account-8","attempts":28,"password_success":false}'
            where id=8;
            update finding_event_copies337 set fields='{"IpAddress":"::ffff:203.0.113.4"}' where finding_id=8;
            commit;
            """, ct);
        var newGroup = Assert.Single(await Queue(context), row => row["title_text"]!.ToString() == "Password guessing from 203.0.113.4: 4 accounts");
        Assert.Equal(4, newGroup["occurrence_count"]!.GetValue<long>());
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task PasswordGuessingKeepsSeparateAccountRowsForUnusableAddresses()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 576);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await SeedPopulation(admin, ct);

        async Task SetFirstFailure(int firstId, string address)
        {
            await using var seed = new NpgsqlCommand("""
                update finding_event_copies337 set event_kind=4625,
                    method=jsonb_set(method,'{$principals,IpAddress}',to_jsonb(@address::text))
                where finding_id between @first_id and @first_id+1;
                update findings f set rule_code='semantic.qw.password-brute-force',target='fixture-account-'||f.id,
                    password_threshold_facts418=jsonb_build_object('version',1,'account','fixture-account-'||f.id,
                        'account_count',1,'attempts',20,'addresses',jsonb_build_array(@address::text),
                        'address_count',1,'password_success',false)
                where f.id between @first_id and @first_id+1;
                """, admin);
            seed.Parameters.AddWithValue("first_id", firstId);
            seed.Parameters.AddWithValue("address", address);
            await seed.ExecuteNonQueryAsync(ct);
        }

        await SetFirstFailure(1, "::1");
        await SetFirstFailure(3, "198.51.100.8");

        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var context = Context(new() { ["queue_view"] = "open", ["rule_code"] = "semantic.qw.password-brute-force" }) with
        {
            Access = access.Decision, DomainIds = [1], Language = "en", FieldAccess = fields => access.Fields(fields.ToArray())
        };
        var repository = new ProblemRepository(new ReaderConnections(fixture), TimeProvider.System);
        var reader = new SecurityProblemsReader(repository, new NoEvidence());
        async Task<JsonObject[]> Queue() =>
            (await reader.QueryAsync(context, ct))["items"]!.AsArray().OfType<JsonObject>().ToArray();
        var before = await Queue();
        Assert.Equal(2, before.Length);
        Assert.All(before, row => Assert.Equal(2, row["occurrence_count"]!.GetValue<long>()));
        var publicGroup = Assert.Single(before, row =>
            row["title_text"]!.ToString() == "Password guessing from 198.51.100.8: 2 accounts");

        string migration = MigrationDirectory.Read(577).Single(item => item.Version == 577).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var after = await Queue();
        Assert.Equal(3, after.Length);
        AssertAccountRow(after, 1);
        AssertAccountRow(after, 2);
        Assert.True(JsonNode.DeepEquals(publicGroup, Assert.Single(after, row => row["id"]!.ToString() == publicGroup["id"]!.ToString())));

        int nextId = 5;
        foreach (string address in new[] { "::1", "127.0.0.1", "127.12.34.56", "::ffff:127.0.0.1", "0.0.0.0", "::", "::ffff:0.0.0.0" })
        {
            await SetFirstFailure(nextId, address);
            nextId += 2;
        }
        await SetFirstFailure(nextId, "fe80::1");
        var fresh = await Queue();
        Assert.Equal(nextId - 1, fresh.Length);
        for (int id = 5; id < nextId; id++) AssertAccountRow(fresh, id);
        Assert.Contains(fresh, row => row["title_text"]!.ToString() == "Password guessing from fe80::1: 2 accounts");

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await SetFirstFailure(nextId + 2, "::1");
        var restoredGroup = Assert.Single(await Queue(), row => row["id"]!.GetValue<long>() >= nextId + 2);
        Assert.Equal(2, restoredGroup["occurrence_count"]!.GetValue<long>());
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var reapplied = await Queue();
        AssertAccountRow(reapplied, nextId + 2);
        AssertAccountRow(reapplied, nextId + 3);

        long userId = Assert.Single(await Rows(admin, "select id from auth_users where username='platform-owner'"))["id"]!.GetValue<long>();
        var actor = new Principal("session", userId, "admin", "platform-owner");
        QueueDecision Decision(string body) => QueueDecision.Parse(JsonNode.Parse(body)!.AsObject(), DateTimeOffset.UtcNow);
        await Assert.ThrowsAsync<ProblemException>(() => repository.QueueDecisionAsync(
            Decision("""{"ids":[1],"password_guess_groups":{"1":[1,2]},"state":"closed","classification":"fixed"}"""), access, actor, ct));
        await repository.QueueDecisionAsync(
            Decision("""{"ids":[1],"state":"closed","classification":"fixed"}"""), access, actor, ct);
        var open = await Queue();
        Assert.DoesNotContain(open, row => row["id"]!.GetValue<long>() == 1);
        AssertAccountRow(open, 2);
        await fixture.AssertNoSqlErrorsAsync(ct);

        static void AssertAccountRow(JsonObject[] rows, int id)
        {
            var row = Assert.Single(rows, row => row["id"]!.GetValue<long>() == id);
            Assert.Equal(20, row["occurrence_count"]!.GetValue<long>());
            Assert.StartsWith($"Password guessing against fixture-account-{id} ·", row["title_text"]!.ToString());
        }
    }
}
