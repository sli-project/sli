using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class PasswordThresholdPostgresTests
{
    [Theory]
    [InlineData(4625)]
    [InlineData(4776)]
    public void Kerberos_failure_and_a_matching_windows_failure_count_once(int otherKind)
    {
        var scope = new PasswordScope(Guid.NewGuid().ToString(), "sli.windows.ad-dc", "test-controller", "1", "");
        var at = DateTimeOffset.UnixEpoch.AddHours(1);
        DetectionRow Row(int id, int kind, int second, string address) => new(
            new(scope, "core_event", id.ToString(), new string('a', 64)), at.AddSeconds(second), kind, Fields: new JsonObject
            {
                ["TargetUserName"] = "synthetic-target", ["domain_id"] = 1, ["IpAddress"] = address,
                ["Status"] = kind == 4771 ? "0x18" : "0xc000006a"
            });
        DetectionRow kerberos = Row(1, 4771, 0, "::ffff:192.0.2.8");
        DetectionRow matching = Row(2, otherKind, 2, "192.0.2.8");
        DetectionRow anotherClient = Row(3, otherKind, 2, "192.0.2.9");
        DetectionRow anotherKerberos = Row(4, 4771, 1, "192.0.2.8");
        var policy = new PasswordThresholdPolicy(BruteAttempts: 1);
        var signal = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy,
            [kerberos, matching, anotherClient, anotherKerberos], 0, new Dictionary<string, PasswordAttacks.Episode>(), at.AddSeconds(4)));
        Assert.Equal(3, D.Number(PasswordAttacks.Validate(signal)["attempts"]));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Kerberos_records_publish_one_named_problem(bool spray, bool success)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-2);
        const string target = "synthetic-kerberos-target";
        int count = spray ? 15 : 25;
        var accounts = Enumerable.Range(0, count).Select(i => spray && i > 0 ? $"synthetic-kerberos-{i:D2}" : target).ToArray();
        string address = spray ? "::1" : "::ffff:192.0.2.8";
        int[] kinds = Enumerable.Repeat(4771, count).ToArray();
        string[] addresses = Enumerable.Repeat(address, count).ToArray();
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: success ? [..kinds, 4624] : kinds,
            nativeTimestamps: Enumerable.Range(0, count + (success ? 1 : 0)).Select(i => D.Stamp(start.AddSeconds(i))).ToArray(),
            nativeAccounts: success ? [..accounts, target] : accounts,
            nativeAddresses: success ? [..addresses, "192.0.2.9"] : addresses,
            nativeKerberosStatus: "0x18");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        foreach (string rule in PasswordAttacks.Rules)
            await Pass(runtime, worker, scope, rule, start.AddSeconds(count + 1), ct);

        await using var query = new NpgsqlCommand("""
            select rule_code, password_threshold_facts418, exists(select 1 from public.finding_event_copies337 c
                where c.finding_id=f.id and c.event_kind=4624)
            from public.findings f where rule_code in ('semantic.qw.password-brute-force','semantic.qw.password-spray')
            """, owner);
        await using var result = await query.ExecuteReaderAsync(ct);
        Assert.True(await result.ReadAsync(ct));
        Assert.Equal(spray ? "semantic.qw.password-spray" : "semantic.qw.password-brute-force", result.GetString(0));
        var facts = JsonNode.Parse(result.GetString(1))!;
        Assert.Equal(count, D.Number(facts["attempts"]));
        if (spray) Assert.Contains(facts["accounts"]!.AsArray(), name => D.Text(name) == target);
        else Assert.Equal(target, D.Text(facts["account"]));
        Assert.Equal(success, facts["password_success"]!.GetValue<bool>());
        Assert.Equal(success, result.GetBoolean(2));
        Assert.False(await result.ReadAsync(ct));
    }

    [Fact]
    public async Task Revoked_and_expired_Kerberos_credentials_do_not_count_as_wrong_passwords()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-2);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        string[] statuses = ["0x12", "0x17", "0x00000018"];
        for (int i = 0; i < statuses.Length; i++)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start.AddSeconds(i),
                eventKinds: Enumerable.Repeat(4771, 20).ToArray(), nativeAccounts: Enumerable.Repeat($"synthetic-kerberos-{i}", 20).ToArray(),
                nativeFields: new Dictionary<string, string> { ["FailureCode"] = statuses[i] },
                registered: i == 0 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: i + 1, firstRecordId: 20 * i + 1);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Brute, start.AddSeconds(3), ct);
        var finding = Assert.Single(await Findings(owner, PasswordAttacks.Brute, ct));
        Assert.Equal("synthetic-kerberos-2", D.Text(finding.Facts["account"]));
        Assert.Equal(20, D.Number(finding.Facts["attempts"]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task New_targets_are_visible_alongside_open_brute_and_spray_campaigns(bool live)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-4);
        const string priorAccount = "synthetic-administrator";
        const string newAccount = "synthetic-new-brute";
        string[] oldSprayNames = Enumerable.Range(0, 25).Select(i => $"synthetic-established-{i:D2}").ToArray();
        string[] newSprayNames = Enumerable.Range(0, 15).Select(i => $"synthetic-new-spray-{i:D2}").ToArray();
        string[] original = [..Enumerable.Repeat(priorAccount, 20), ..oldSprayNames];
        await Import(original, 4625, start, 1, 1);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        foreach (string rule in PasswordAttacks.Rules)
            await Pass(runtime, worker, scope, rule, start.AddMinutes(1), ct);

        var (oldId, oldFacts) = Assert.Single(await Published(PasswordAttacks.Brute));
        var (sprayId, _) = Assert.Single(await Published(PasswordAttacks.Spray));
        Assert.Equal(priorAccount, D.Text(oldFacts["account"]));

        string[] fresh = [..Enumerable.Repeat(newAccount, 25), ..newSprayNames];
        await Import(fresh, 4771, start.AddMinutes(2), 2, original.Length + 1);
        foreach (string rule in PasswordAttacks.Rules)
        {
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, rule, start.AddMinutes(3), ct, live);
            Assert.Equal(1, jobs);
            await Publish(runtime, worker, jobs, ct);
        }

        var brute = await Published(PasswordAttacks.Brute);
        Assert.Equal(2, brute.Count);
        Assert.True(JsonNode.DeepEquals(oldFacts, Assert.Single(brute, finding => finding.Id == oldId).Facts));
        var newBrute = Assert.Single(brute, finding => finding.Id != oldId);
        Assert.Equal(newAccount, D.Text(newBrute.Facts["account"]));
        Assert.Equal(25, D.Number(newBrute.Facts["attempts"]));
        var spray = Assert.Single(await Published(PasswordAttacks.Spray));
        Assert.Equal(sprayId, spray.Id);
        Assert.Equal(fresh.Length + original.Length, D.Number(spray.Facts["attempts"]));
        Assert.Equal(newSprayNames.Reverse().ToArray(), spray.Facts["accounts"]!.AsArray().Take(newSprayNames.Length).Select(D.Text));

        async Task Import(string[] names, int kind, DateTimeOffset at, int sequence, int firstRecord)
        {
            var agent = ShortEventAdmissionPostgresTests.Agent;
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                eventKinds: Enumerable.Repeat(kind, names.Length).ToArray(), nativeAccounts: names,
                nativeTimestamps: Enumerable.Range(0, names.Length).Select(i => D.Stamp(at.AddSeconds(i))).ToArray(),
                nativeAddresses: Enumerable.Repeat(kind == 4771 ? "::ffff:192.0.2.8" : "192.0.2.8", names.Length).ToArray(),
                nativeKerberosStatus: "0x18", sequence: sequence, firstRecordId: firstRecord, packetId: Guid.NewGuid(),
                registered: sequence == 1 ? null : (agent, agent, 900001, 1));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }

        async Task<List<(long Id, JsonNode Facts)>> Published(string rule)
        {
            await using var command = new NpgsqlCommand("select id,password_threshold_facts418 from public.findings where rule_code=@rule", owner);
            command.Parameters.AddWithValue("rule", "semantic." + rule);
            await using var reader = await command.ExecuteReaderAsync(ct);
            var findings = new List<(long, JsonNode)>();
            while (await reader.ReadAsync(ct)) findings.Add((reader.GetInt64(0), JsonNode.Parse(reader.GetString(1))!));
            return findings;
        }
    }

    [Fact]
    public async Task Loopback_sprays_on_two_controllers_create_separate_problems()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-2);
        await Import(ShortEventAdmissionPostgresTests.Agent, 900001, "dc.example.test", "synthetic-first", "::1", 1);
        var secondAgent = Guid.NewGuid();
        await Import(secondAgent, 900002, "other-dc.example.test", "synthetic-second", "::ffff:127.0.0.1", 11);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        foreach (var agent in new[] { ShortEventAdmissionPostgresTests.Agent, secondAgent })
            await Pass(runtime, worker, await Scope(worker, ct, agent.ToString()), PasswordAttacks.Spray, start.AddSeconds(1), ct);

        var findings = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(2, findings.Count);
        foreach (string controllerPrefix in new[] { "synthetic-first", "synthetic-second" })
        {
            var finding = Assert.Single(findings, problem => problem.Facts["accounts"]!.AsArray()
                .All(name => D.Text(name).StartsWith(controllerPrefix, StringComparison.Ordinal)));
            Assert.Equal(10, D.Number(finding.Facts["attempts"]));
        }

        async Task Import(Guid agent, long server, string host, string prefix, string address, int firstRecord)
        {
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, server, 1, host, "Security", ct);
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start,
                registered: (agent, agent, server, 1), hostName: host, packetId: Guid.NewGuid(), firstRecordId: firstRecord,
                eventKinds: Enumerable.Repeat(4771, 10).ToArray(), nativeKerberosStatus: "0x18",
                nativeAccounts: Enumerable.Range(0, 10).Select(i => $"{prefix}-{i}").ToArray(),
                nativeAddresses: Enumerable.Repeat(address, 10).ToArray());
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
    }

    [Fact]
    public async Task Migration_573_applies_at_572_and_rolls_back()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 572);
        string migration = MigrationDirectory.Read(573).Single(item => item.Version == 573).Path;
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var latest = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(572, await latest.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(573, await latest.ExecuteScalarAsync(ct));
        await using var acl = new NpgsqlCommand("""
            select has_function_privilege('adlog_semantic_worker',
                    'public.password_threshold_pass539(jsonb,text,timestamptz,boolean)','execute')
                and not has_table_privilege('adlog_semantic_worker','public.password_threshold_inputs573','select')
                and not has_table_privilege('adlog_semantic_worker','public.password_kerberos_restore573','select')
            """, owner);
        Assert.Equal(true, await acl.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(572, await latest.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(573, await latest.ExecuteScalarAsync(ct));
    }
}
