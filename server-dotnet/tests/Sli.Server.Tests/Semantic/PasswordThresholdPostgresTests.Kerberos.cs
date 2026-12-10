using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class PasswordThresholdPostgresTests
{
    [Theory]
    [InlineData(15, 15)]
    [InlineData(25, 1)]
    [InlineData(0, 1)]
    [InlineData(1, 1)]
    public async Task Successful_sign_in_publishes_one_account_problem_only_after_qualified_guessing(int failures, int accounts)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-1);
        const string target = "synthetic-success-target";
        bool hasOpenSpray = accounts == 15;
        if (hasOpenSpray)
        {
            var previous = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start.AddMinutes(-2),
                eventKinds: Enumerable.Repeat(4771, 10).ToArray(), nativeKerberosStatus: "0x18",
                nativeAccounts: Enumerable.Range(0, 10).Select(i => $"synthetic-previous-{i}").ToArray(),
                nativeAddresses: Enumerable.Repeat("::1", 10).ToArray());
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, previous, ct);
        }
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [.. Enumerable.Repeat(4771, failures), 4624],
            nativeTimestamps: Enumerable.Range(0, failures + 1).Select(i => D.Stamp(start.AddMilliseconds(100 * i))).ToArray(),
            nativeAccounts: [.. Enumerable.Range(0, failures).Select(i => i % accounts == accounts - 1 ? target : $"synthetic-member-{i}"), target],
            nativeAddresses: [.. Enumerable.Repeat("::1", failures), "192.0.2.9"],
            nativeTargetSids: [.. Enumerable.Range(0, failures).Select(i => $"S-1-5-21-100000001-200000002-300000003-{1001 + i % accounts}"),
                $"S-1-5-21-100000001-200000002-300000003-{1000 + accounts}"],
            registered: hasOpenSpray ? (agent, agent, 900001, 1) : null,
            sequence: hasOpenSpray ? 2 : 1, firstRecordId: hasOpenSpray ? 11 : 1, packetId: Guid.NewGuid(),
            nativeKerberosStatus: "0x18");
        if (!hasOpenSpray) await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        if (hasOpenSpray)
        {
            await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddMinutes(-1), ct);
            Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
        foreach (string rule in PasswordAttacks.Rules)
            await Pass(runtime, worker, scope, rule, DateTimeOffset.UtcNow, ct);
        foreach (string rule in PasswordAttacks.Rules)
            await Pass(runtime, worker, scope, rule, DateTimeOffset.UtcNow, ct);

        await using var query = new NpgsqlCommand("""
            select target, source, severity, (select count(distinct c.event_kind) from public.finding_event_copies337 c
                where c.finding_id=f.id and c.event_kind in (4771,4624))
            from public.findings f where rule_code='semantic.qw.password-success'
            """, owner);
        await using var result = await query.ExecuteReaderAsync(ct);
        Assert.Equal(failures > 1, await result.ReadAsync(ct));
        if (failures <= 1) return;
        Assert.Equal(target, result.GetString(0));
        Assert.Equal("192.0.2.9", result.GetString(1));
        Assert.Equal("critical", result.GetString(2));
        Assert.Equal(2, result.GetInt64(3));
        var finding = new JsonObject { ["rule_code"] = "semantic.qw.password-success", ["target"] = result.GetString(0), ["source"] = result.GetString(1) };
        Assert.Equal($"{target} signed in from 192.0.2.9 after password guessing",
            ProblemPresentation.RuleMessage(finding, "title", "en", queueTitle: true).Text("text"));
        Assert.False(await result.ReadAsync(ct));

        if (hasOpenSpray)
        {
            await result.CloseAsync();
            string migration = MigrationDirectory.Read(574).Single(item => item.Version == 574).Path;
            await using var enabled = new NpgsqlCommand("""
                select enabled from public.semantic_policy_admission where policy_id like 'default:qw.password-success:%'
                """, owner);
            Assert.Equal(true, await enabled.ExecuteScalarAsync(ct));
            await fixture.RollbackAfterAsync(574, ct);
            await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
            Assert.Equal(false, await enabled.ExecuteScalarAsync(ct));
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
            Assert.Equal(true, await enabled.ExecuteScalarAsync(ct));
        }
    }

    [Fact]
    public async Task Live_Kerberos_brute_force_reaches_Home_while_backfill_waits()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        const string account = "synthetic-brute-timing";
        var start = DateTimeOffset.UtcNow.AddMinutes(-2);
        var revoked = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start,
            eventKinds: Enumerable.Repeat(4771, 5).ToArray(), nativeKerberosStatus: "0x12",
            nativeAccounts: Enumerable.Repeat(account, 5).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, revoked, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        foreach (string rule in PasswordAttacks.Rules)
            Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, rule, start.AddSeconds(1), ct));

        var agent = ShortEventAdmissionPostgresTests.Agent;
        var failures = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start.AddMilliseconds(200),
            registered: (agent, agent, 900001, 1), sequence: 2, firstRecordId: 6, packetId: Guid.NewGuid(),
            eventKinds: Enumerable.Repeat(4771, 20).ToArray(), nativeKerberosStatus: "0x18",
            nativeAccounts: Enumerable.Repeat(account, 20).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, failures, ct);

        await using var blocker = await fixture.Pg.OpenAsync(ct);
        await using var blocked = await blocker.BeginTransactionAsync(ct);
        await PostCollectionPostgres.Sql(blocker, "lock table public.semantic_producer_coverage in access exclusive mode", ct);
        var production = new SemanticProduction(runtime, new(true, true, false, true, true, true), SemanticRuntimeSettings.FindingsMode, 16);
        Task<JsonObject> cycle = production.RunOnceAsync(worker, ct);
        DateTimeOffset? observed = null;
        try
        {
            await using var query = new NpgsqlCommand("""
                select exists(select 1 from public.findings f
                    join public.home_published_findings424(array(select id from public.findings)) h on h.finding_id=f.id
                    where f.rule_code='semantic.qw.password-brute-force' and f.target=@account
                        and f.password_threshold_facts418->>'attempts'='20')
                """, owner);
            query.Parameters.AddWithValue("account", account);
            while (!cycle.IsCompleted && DateTimeOffset.UtcNow - start < TimeSpan.FromMinutes(4))
            {
                if (await query.ExecuteScalarAsync(ct) is true)
                {
                    observed = DateTimeOffset.UtcNow;
                    break;
                }
                await Task.Delay(100, ct);
            }
        }
        finally
        {
            await blocked.RollbackAsync(ct);
            Assert.Equal(0, (await cycle).Number("failed"));
        }
        Assert.NotNull(observed);
        double seconds = (observed.Value - start).TotalSeconds;
        output.WriteLine($"Home publication lag with two minutes of pre-worker age: {seconds:F2}s");
        Assert.InRange(seconds, 0, 240);
    }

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
    public async Task Migration_574_applies_at_573_and_rolls_back()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 573);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        string migration = MigrationDirectory.Read(574).Single(item => item.Version == 574).Path;
        await using var latest = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(573, await latest.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(574, await latest.ExecuteScalarAsync(ct));
        await using var acl = new NpgsqlCommand("""
            select has_function_privilege('adlog_semantic_worker','public.verify_password_success574(bigint,jsonb)','execute')
                and not has_function_privilege('adlog_user','public.verify_password_success574(bigint,jsonb)','execute')
            """, owner);
        Assert.Equal(true, await acl.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(573, await latest.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(574, await latest.ExecuteScalarAsync(ct));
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
