using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Semantic.Risk;
using Sli.Server.Storage.Direct;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed partial class PasswordThresholdPostgresTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task Campaign_waits_for_every_contributing_dc_to_import_through_the_quiet_deadline(bool twoControllers, bool compactProgress)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var lastFailure = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddMinutes(-31).ToUnixTimeSeconds());
        var primary = ShortEventAdmissionPostgresTests.Agent;
        var secondary = Guid.NewGuid();
        await OpenCampaignOnDc(fixture, owner, runtime, worker, primary, 900001, "dc.example.test", 1, lastFailure, ct);
        if (twoControllers)
            await OpenCampaignOnDc(fixture, owner, runtime, worker, secondary, 900002, "dc2.example.test", 101, lastFailure, ct);
        var original = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));

        await ImportCampaignEvents(fixture, owner, primary, 900001, "dc.example.test", 2, 11, [4624], [lastFailure.AddMinutes(5)], ct);
        await using var expire = new NpgsqlCommand("select public.expire_password_campaigns444()", worker);
        Assert.Equal(0, await expire.ExecuteScalarAsync(ct));

        var deadline = lastFailure.AddMinutes(20);
        await ImportCampaignEvents(fixture, owner, primary, 900001, "dc.example.test", 3, 12, [4624], [deadline], ct);
        if (twoControllers)
        {
            await ImportCampaignEvents(fixture, owner, secondary, 900002, "dc2.example.test", 2, 111, [4624], [deadline.AddSeconds(-1)], ct);
            Assert.Equal(0, await expire.ExecuteScalarAsync(ct));
            if (compactProgress)
            {
                var compact = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                    occurredAt: deadline, eventKinds: [4776], nativeAccounts: ["synthetic-unrelated"],
                    nativeAddresses: ["-"], nativeTargetSids: ["S-1-0-0"], nativeCredentialStatus: "0xc0000064",
                    registered: (secondary, secondary, 900002, 1), hostName: "dc2.example.test",
                    packetId: Guid.NewGuid(), sequence: 3, firstRecordId: 112);
                await ShortEventAdmissionPostgresTests.WriteAsync(fixture, compact, ct);
                await using var counted = new NpgsqlCommand("select count(*) from failed_logon_counts where server_id=900002 and event_kind=4776 and finding_id=0", owner);
                Assert.Equal(1L, await counted.ExecuteScalarAsync(ct));
            }
            else
                await ImportCampaignEvents(fixture, owner, secondary, 900002, "dc2.example.test", 3, 112, [4624], [deadline], ct);
        }

        Assert.Equal(1, await expire.ExecuteScalarAsync(ct));
        await using var closed = new NpgsqlCommand("select closed_at::timestamptz from findings where id=@id and status='closed'", owner);
        closed.Parameters.AddWithValue("id", original.Id);
        Assert.Equal(deadline.UtcDateTime, await closed.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Late_failures_after_a_delivery_pause_keep_the_original_campaign_and_alert()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000005531',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var source = ShortEventAdmissionPostgresTests.Agent;
        var lastFailure = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddMinutes(-31).ToUnixTimeSeconds());
        await OpenCampaignOnDc(fixture, owner, runtime, worker, source, 900001, "dc.example.test", 1, lastFailure, ct);
        var original = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        await using var alerts = new NpgsqlCommand("select count(*) from notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        Assert.Equal(1L, await alerts.ExecuteScalarAsync(ct));

        await ImportCampaignEvents(fixture, owner, source, 900001, "dc.example.test", 2, 11, [4624], [lastFailure.AddMinutes(5)], ct);
        await using var expire = new NpgsqlCommand("select public.expire_password_campaigns444()", worker);
        Assert.Equal(0, await expire.ExecuteScalarAsync(ct));

        var resumed = lastFailure.AddMinutes(30);
        await ImportCampaignEvents(fixture, owner, source, 900001, "dc.example.test", 3, 12, [4625, 4625, 4625],
            [lastFailure.AddMinutes(17), lastFailure.AddMinutes(24), resumed], ct);
        Assert.Equal(0, await expire.ExecuteScalarAsync(ct));
        await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Spray, resumed.AddSeconds(1), ct);
        Assert.Equal(0, await expire.ExecuteScalarAsync(ct));
        var continued = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(original.Id, continued.Id);
        Assert.Equal(13L, continued.Facts.Number("attempts"));
        Assert.Equal(resumed, D.Time(continued.Facts["last_failure"]));
        await using var open = new NpgsqlCommand("select status from findings where id=@id", owner);
        open.Parameters.AddWithValue("id", original.Id);
        Assert.Equal("new", await open.ExecuteScalarAsync(ct));
        Assert.Equal(1L, await alerts.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Migration_553_applies_to_548_and_rollback_restores_wall_clock_expiry()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 548);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var lastFailure = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddMinutes(-31).ToUnixTimeSeconds());
        await OpenCampaignOnDc(fixture, owner, runtime, worker, ShortEventAdmissionPostgresTests.Agent, 900001, "dc.example.test", 1, lastFailure, ct);

        string migration = MigrationDirectory.Read(553).Single(item => item.Version == 553).Path;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var expire = new NpgsqlCommand("select public.expire_password_campaigns444()", worker);
        Assert.Equal(0, await expire.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(1, await expire.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    private static async Task OpenCampaignOnDc(SqlPostgresFixture fixture, NpgsqlConnection owner,
        PasswordProducerRuntime runtime, NpgsqlConnection worker, Guid agent, long server, string host,
        int firstRecord, DateTimeOffset lastFailure, CancellationToken ct)
    {
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, server, 1, host, "Security", ct);
        var times = Enumerable.Range(-9, 10).Select(seconds => lastFailure.AddSeconds(seconds)).ToArray();
        await ImportCampaignEvents(fixture, owner, agent, server, host, 1, firstRecord, Enumerable.Repeat(4625, 10).ToArray(), times, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await Pass(runtime, worker, await Scope(worker, ct, agent.ToString()), PasswordAttacks.Spray, lastFailure.AddSeconds(1), ct);
    }

    private static async Task ImportCampaignEvents(SqlPostgresFixture fixture, NpgsqlConnection owner,
        Guid agent, long server, string host, int sequence, int firstRecord, int[] kinds, DateTimeOffset[] times, CancellationToken ct)
    {
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: kinds,
            nativeTimestamps: times.Select(D.Stamp).ToArray(), nativeAccounts: kinds.Select((_, i) => $"synthetic-quiet-{firstRecord + i}").ToArray(),
            nativeAddresses: Enumerable.Repeat("192.0.2.11", kinds.Length).ToArray(), registered: (agent, agent, server, 1),
            packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: firstRecord, hostName: host);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task Future_failures_survive_the_unrelated_higher_id(bool liveFirst, bool spray)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: liveFirst && !spray ? 538 : null);
        string? migration = liveFirst && !spray ? MigrationDirectory.Read(539).Single(item => item.Version == 539).Path : null;
        if (migration is not null) await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = DateTimeOffset.UtcNow.AddMinutes(-2);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: now.AddSeconds(-5),
                firstRecordId: 100, eventKinds: [4625]), ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        string rule = spray ? PasswordAttacks.Spray : PasswordAttacks.Brute;
        Task<int> Run(DateTimeOffset at, bool live = false) =>
            DetectionProducer.RunPasswordThreshold(worker, scope, rule, at, ct, live);
        Assert.Equal(0, await Run(now.AddSeconds(-1)));

        var input = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
            packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 101,
            eventKinds: Enumerable.Repeat(4625, 21).ToArray(),
            nativeAccounts: [..Enumerable.Range(0, 20).Select(i => spray ? $"clock-a-{i}" : "clock-a"), "clock-b"],
            nativeAddresses: spray ? [..Enumerable.Repeat("192.0.2.11", 20), "192.0.2.12"] : null,
            nativeTimestamps: [..Enumerable.Repeat(D.Stamp(now.AddSeconds(30)), 20), D.Stamp(now)]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, input, ct);
        Assert.Equal(0, await Run(now, liveFirst));
        Assert.Equal(0, await Run(now, !liveFirst));
        if (migration is not null)
        {
            await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
        }
        var mature = now.AddSeconds(31);
        Assert.True(await Run(mature, liveFirst) > 0);
        await Publish(runtime, worker, 1, ct);
        await Run(mature, !liveFirst);
        Assert.Equal(0, await Run(mature, liveFirst));
        Assert.Equal(0, await Run(mature, !liveFirst));
        var finding = Assert.Single(await Findings(owner, rule, ct));
        if (spray)
        {
            Assert.Equal("192.0.2.11", finding.Facts.Text("source"));
            Assert.Equal(20, finding.Facts.Number("account_count"));
        }
        else Assert.Equal("clock-a", finding.Facts.Text("account"));
        Assert.Equal(20, finding.Facts.Number("attempts"));
        await using var jobs = new NpgsqlCommand("select count(*) from semantic_risk_evaluation_jobs", owner);
        Assert.Equal(1L, await jobs.ExecuteScalarAsync(ct));
    }

    [Fact]
    public async Task History_reads_only_the_threshold_windows_around_separated_new_events()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var early = DateTimeOffset.UtcNow.AddHours(-3);
        var late = early.AddHours(2);
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: early.AddSeconds(-3),
            firstRecordId: 1, eventKinds: [4625], nativeAccounts: ["bootstrap"]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        Task<int> Run(DateTimeOffset at) => DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute, at, ct);
        Assert.Equal(0, await Run(early));

        async Task Write((DateTimeOffset At, string Account)[] events, int sequence, int record)
        {
            var input = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
                packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: record,
                eventKinds: events.Select(_ => 4625).ToArray(), nativeAccounts: events.Select(e => e.Account).ToArray(),
                nativeTimestamps: events.Select(e => D.Stamp(e.At)).ToArray());
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, input, ct);
        }
        var history = Enumerable.Repeat((early.AddSeconds(1), "early"), 19)
            .Concat(Enumerable.Range(0, 512).Select(i => (early.AddHours(1), $"gap-{i}")))
            .Concat(Enumerable.Repeat((late.AddSeconds(-1), "late"), 19)).ToArray();
        await Write(history, 2, 2);
        Assert.Equal(0, await Run(late));
        await Write([(early, "early"), (late, "late")], 3, 2 + history.Length);

        var work = new SemanticWork();
        int scanned = await work.Run("history", async () =>
        {
            int jobs = await Run(late.AddSeconds(2));
            Assert.Equal(2, jobs);
            return work.Snapshot()[0]!["cursor"]!["scanned"]!.GetValue<int>();
        }, ct);
        Assert.Equal(41, scanned); // Two seeds, their 38 neighbors and the bootstrap event.
        await Publish(runtime, worker, 2, ct);
        var findings = await Findings(owner, PasswordAttacks.Brute, ct);
        Assert.Equal(new[] { "early", "late" }, findings.Select(f => f.Facts.Text("account")).Order());
        Assert.All(findings, f => Assert.Equal(20, f.Facts.Number("attempts")));
    }

    [Fact]
    public void Unknown_primary_failure_does_not_suppress_an_existing_accounts_ntlm_failure()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var start = DateTimeOffset.Parse("2026-11-13T08:00:00Z", CultureInfo.InvariantCulture);
        var events = Enumerable.Range(0, 20).Select(index => Row(index + 2, 4776, index * 1000 + 800, "0xc000006a", null))
            .Prepend(Row(1, 4625, 100, "0xc000006d", "0xc0000064")).ToArray();
        var active = new Dictionary<string, PasswordAttacks.Episode>();
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, new(), events, 0, active,
            start.AddMinutes(1), excludeUnknown: false));
        var signal = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, new(), events, 0, active, start.AddMinutes(1)));
        Assert.Equal(20L, PasswordAttacks.Validate(signal).Number("attempts"));

        DetectionRow Row(int id, int kind, int milliseconds, string status, string? subStatus) => new(
            new(scope, "core_event", id.ToString(CultureInfo.InvariantCulture), new('a', 64)), start.AddMilliseconds(milliseconds), kind,
            Fields: new JsonObject { ["TargetUserName"] = "fixture-existing", ["domain_id"] = 1, ["Status"] = status, ["SubStatus"] = subStatus });
    }

    [Fact]
    public void SprayRequiresDistinctNamesWithinThePolicyWindow()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var hour = DateTimeOffset.Parse("2026-11-13T08:00:00Z", CultureInfo.InvariantCulture);
        var spread = Enumerable.Range(0, 12).Select(index => new DetectionRow(
            new(scope, "core_event", (index + 1).ToString(CultureInfo.InvariantCulture), new('a', 64)),
            hour.AddMinutes(index == 11 ? 59 : 5 * index), 4625, Fields: new JsonObject {
                ["TargetUserName"] = $"fixture-user-{index}", ["IpAddress"] = "192.0.2.11",
                ["Status"] = "0xc000006a", ["domain_id"] = 1
            })).ToArray();
        // Keep the same counts, names and hourly bounds while moving the middle ten attempts into one window.
        var burst = spread.Select((row, index) => index is 0 or 11 ? row :
            row with { At = hour.AddMinutes(24).AddSeconds(index) }).ToArray();
        var episodes = new Dictionary<string, PasswordAttacks.Episode>();
        var now = hour.AddHours(1);

        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, new(), spread, 0, episodes, now));
        var signal = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, new(), burst, 0, episodes, now));
        var facts = PasswordAttacks.Validate(signal);
        Assert.Equal(10L, facts.Number("attempts"));
        Assert.Equal(10L, facts.Number("account_count"));
    }

    [Fact]
    public void BruteForceDependsOnTimesLostByDistinctNamePrefixAndBucketCounts()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var policy = new PasswordThresholdPolicy();
        int prefixSize = Math.Max(policy.BruteAttempts, policy.SprayAccounts) + 1;
        var start = DateTimeOffset.Parse("2026-11-13T08:00:00Z", CultureInfo.InvariantCulture);
        var secondBucket = start.AddSeconds(policy.WindowSeconds);

        DetectionRow Failure(int id, DateTimeOffset at, string name) => new(
            new(scope, "core_event", id.ToString(CultureInfo.InvariantCulture), new('a', 64)),
            at, 4625, Fields: new JsonObject {
                ["TargetUserName"] = name, ["IpAddress"] = "192.0.2.11",
                ["Status"] = "0xc000006a", ["domain_id"] = 1
            });

        DetectionRow[] Prefix(DateTimeOffset bucket, int firstId) => Enumerable.Range(firstId, prefixSize)
            .Select(id => Failure(id, bucket, $"fixture-prefix-{id}")).ToArray();

        DetectionRow[] Overflow(DateTimeOffset bucket, int firstId, int count, int targetOffset) => [
            Failure(firstId, bucket.AddSeconds(1), "fixture-first"),
            .. Enumerable.Range(firstId + 1, count).Select(id => Failure(id, bucket.AddSeconds(targetOffset), "fixture-target")),
            Failure(firstId + count + 1, bucket.AddSeconds(policy.WindowSeconds - 1), "fixture-last")
        ];

        var firstPrefix = Prefix(start, 1);
        var secondPrefix = Prefix(secondBucket, prefixSize + 1);
        int firstHalf = policy.BruteAttempts / 2;
        int secondHalf = policy.BruteAttempts - firstHalf;
        int late = policy.WindowSeconds - 2;
        int firstOverflowId = 2 * prefixSize + 1;
        int secondOverflowId = firstOverflowId + firstHalf + 2;
        var firstBurst = Overflow(start, firstOverflowId, firstHalf, late);
        var secondBurst = Overflow(secondBucket, secondOverflowId, secondHalf, 2);
        var firstSpread = Overflow(start, firstOverflowId, firstHalf, 2);
        var secondSpread = Overflow(secondBucket, secondOverflowId, secondHalf, late);

        // Matching names in the overflow rows imply matching attempt, distinct-name and sample counts.
        foreach (var (burst, spread) in new[] { (firstBurst, firstSpread), (secondBurst, secondSpread) })
        {
            Assert.Equal(burst.Select(row => row.Get("TargetUserName")), spread.Select(row => row.Get("TargetUserName")));
            Assert.Equal(burst.Min(row => row.At), spread.Min(row => row.At));
            Assert.Equal(burst.Max(row => row.At), spread.Max(row => row.At));
        }

        var episodes = new Dictionary<string, PasswordAttacks.Episode>();
        var now = secondBucket.AddSeconds(policy.WindowSeconds);
        var retained = firstPrefix.Concat(secondPrefix).ToArray();
        var signal = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy,
            [.. retained, .. firstBurst, .. secondBurst], 0, episodes, now));
        var facts = PasswordAttacks.Validate(signal);
        Assert.Equal("fixture-target", D.Text(facts["account"]));
        Assert.Equal((long)policy.BruteAttempts, facts.Number("attempts"));
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy,
            [.. retained, .. firstSpread, .. secondSpread], 0, episodes, now));
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy, retained, 0, episodes, now));
    }

    [Fact]
    public void Unknown_failures_are_excluded_from_brute_force_during_an_open_spray()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var hour = DateTimeOffset.Parse("2026-11-13T08:00:00Z", CultureInfo.InvariantCulture);
        var policy = new PasswordThresholdPolicy();
        var empty = new Dictionary<string, PasswordAttacks.Episode>();
        var initial = Enumerable.Range(1, 10).Select(id => Failure(id, id, $"fixture-user-{id}")).ToArray();
        var spray = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, policy, initial, 0, empty, hour.AddSeconds(20)));
        var episode = PasswordAttacks.Episode.Read(D.Text(spray["episode_key"]), PasswordAttacks.Validate(spray));
        var open = new Dictionary<string, PasswordAttacks.Episode> { [D.Text(spray["entity_key"])] = episode };
        Assert.Null(episode.ClosedAt);
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy, initial, 0, empty, hour.AddSeconds(20)));

        // Both continuations add 21 failures for one name to the same open spray.
        // In the burst, 20 fit into the brute-force window. In the spread, 10 and 11 are over a window apart.
        var burst = Enumerable.Range(0, 21).Select(i => Failure(11 + i, i == 20 ? 690 : 30 + i, "fixture-missing")).ToArray();
        var spread = burst.Select((row, i) => i is >= 10 and < 20 ? row with { At = hour.AddSeconds(670 + i - 10) } : row).ToArray();
        Assert.Equal(Summary(burst), Summary(spread));

        foreach (var continuation in new[] { burst, spread })
        {
            var update = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, policy,
                [.. initial, .. continuation], initial.Length, open, hour.AddSeconds(700)));
            Assert.Equal(episode.Key, D.Text(update["episode_key"]));
            var facts = PasswordAttacks.Validate(update);
            Assert.Equal(31L, facts.Number("attempts"));
            Assert.Equal(11L, facts.Number("account_count"));
        }

        var brute = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy,
            [.. initial, .. burst], initial.Length, empty, hour.AddSeconds(700), excludeUnknown: false));
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy,
            [.. initial, .. burst], initial.Length, empty, hour.AddSeconds(700)));
        var bruteFacts = PasswordAttacks.Validate(brute);
        Assert.Equal("fixture-missing", D.Text(bruteFacts["account"]));
        Assert.Equal(burst[0].At, D.Time(bruteFacts["first"]));
        Assert.Equal(21L, bruteFacts.Number("attempts"));
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy,
            [.. initial, .. spread], initial.Length, empty, hour.AddSeconds(700)));
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, policy, initial, initial.Length, empty, hour.AddSeconds(700)));

        DetectionRow Failure(int id, int second, string account) => new(
            new(scope, "core_event", id.ToString(CultureInfo.InvariantCulture), new('a', 64)),
            hour.AddSeconds(second), 4625, Fields: new JsonObject {
                ["TargetUserName"] = account, ["IpAddress"] = "192.0.2.11", ["domain_id"] = 1,
                ["Status"] = "0xc000006d", ["SubStatus"] = "0xc0000064"
            });

        (string Finding, DateTimeOffset Hour, int Attempts, int DistinctNames, DateTimeOffset First, DateTimeOffset Last,
            string SampleName, int SampleCount) Summary(DetectionRow[] rows) =>
            (episode.Key, hour, rows.Length, rows.Select(row => row.Get("TargetUserName")).Distinct().Count(),
                rows[0].At, rows[^1].At, rows[0].Get("TargetUserName"), rows.Count(row => row.Get("TargetUserName") == rows[0].Get("TargetUserName")));
    }

    [Fact]
    public void Success_after_a_counted_unknown_name_does_not_change_spray_success()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var hour = DateTimeOffset.Parse("2026-11-13T08:00:00Z", CultureInfo.InvariantCulture);
        var policy = new PasswordThresholdPolicy();
        const string signedIn = "fixture-signed-in";
        const string other = "fixture-other";
        var opening = Enumerable.Range(1, policy.SprayAccounts)
            .Select(id => Attempt(id, id, $"fixture-opening-{id}")).ToArray();
        var finding = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, policy, opening, 0,
            new Dictionary<string, PasswordAttacks.Episode>(), hour.AddSeconds(20)));
        string findingKey = D.Text(finding["episode_key"]);
        var active = new Dictionary<string, PasswordAttacks.Episode> {
            [D.Text(finding["entity_key"])] = PasswordAttacks.Episode.Read(findingKey, PasswordAttacks.Validate(finding))
        };

        // The same source, domain and open finding receive both continuations.
        // Swapping two interior names preserves the hourly summary, including
        // all sample counts and their first-seen order.
        DetectionRow[] recent = [
            Attempt(11, 30, signedIn), Attempt(12, 40, other), Attempt(13, 50, other),
            Attempt(14, 690, signedIn), Attempt(15, 710, "fixture-last")
        ];
        DetectionRow[] earlier = [
            recent[0], recent[1], Attempt(13, 50, signedIn), Attempt(14, 690, other), recent[4]
        ];
        Assert.Equal(Bounds(recent), Bounds(earlier));
        Assert.Equal(Samples(recent), Samples(earlier));

        var success = Attempt(16, 720, signedIn, eventId: 4624);
        var withRecentFailure = Continue(recent);
        var withEarlierFailure = Continue(earlier);
        Assert.Equal(15L, withRecentFailure.Number("attempts"));
        Assert.Equal(withRecentFailure.Number("attempts"), withEarlierFailure.Number("attempts"));
        Assert.Equal(withRecentFailure.Number("account_count"), withEarlierFailure.Number("account_count"));
        Assert.True(withRecentFailure["password_success"]!.GetValue<bool>());
        Assert.False(withEarlierFailure["password_success"]!.GetValue<bool>());
        Assert.Equal(success.At, D.Time(withRecentFailure["last"]));
        Assert.Equal(earlier[^1].At, D.Time(withEarlierFailure["last"]));
        // The account resolves only later. Removing the earlier unknown-name
        // failures leaves no failure that can qualify this success.
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, policy,
            [success], opening.Length, active, success.At));


        DetectionRow Attempt(int id, int second, string name, int eventId = 4625) => new(
            new(scope, "core_event", id.ToString(CultureInfo.InvariantCulture), new('a', 64)),
            hour.AddSeconds(second), eventId, Fields: new JsonObject {
                ["TargetUserName"] = name, ["IpAddress"] = "192.0.2.11", ["domain_id"] = 1,
                ["Status"] = eventId == 4625 ? "0xc000006d" : "0x0", ["SubStatus"] = eventId == 4625 ? "0xc0000064" : "0x0"
            });

        static (int Attempts, DateTimeOffset First, DateTimeOffset Last) Bounds(DetectionRow[] failures) =>
            (failures.Length, failures[0].At, failures[^1].At);

        static (string Name, int Count)[] Samples(DetectionRow[] failures) => failures
            .GroupBy(row => row.Get("TargetUserName"), StringComparer.Ordinal)
            .Select(group => (group.Key, group.Count())).ToArray();

        JsonObject Continue(DetectionRow[] failures)
        {
            var update = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, policy,
                [.. failures, success], opening.Length, active, success.At));
            Assert.Equal(findingKey, D.Text(update["episode_key"]));
            return PasswordAttacks.Validate(update);
        }
    }

    [Fact]
    public void OpenSprayHourlySamplesLoseExactDistinctNameTotals()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var hour = DateTimeOffset.Parse("2026-11-13T09:00:00Z", CultureInfo.InvariantCulture);
        var policy = new PasswordThresholdPolicy();
        const string previousName = "fixture-opening-1";
        var opening = Enumerable.Range(1, policy.SprayAccounts)
            .Select(id => Failure(id, id - 30, $"fixture-opening-{id}")).ToArray();
        var signal = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, policy, opening, 0,
            new Dictionary<string, PasswordAttacks.Episode>(), hour));
        string findingKey = D.Text(signal["episode_key"]);
        var episode = PasswordAttacks.Episode.Read(findingKey, PasswordAttacks.Validate(signal));
        var active = new Dictionary<string, PasswordAttacks.Episode> { [D.Text(signal["entity_key"])] = episode };
        Assert.Null(episode.ClosedAt);

        // The same 20 names qualify as samples by frequency and by first appearance.
        // The single name outside the sample either repeats a name from the previous hour or adds a new one.
        var common = Enumerable.Range(0, 40)
            .Select(index => Failure(opening.Length + index + 1, index, $"fixture-sample-{index % 20}")).ToArray();
        var last = Failure(opening.Length + 42, 41, "fixture-sample-0");
        DetectionRow[] repeated = [.. common, Failure(opening.Length + 41, 40, previousName), last];
        DetectionRow[] novel = [.. common, Failure(opening.Length + 41, 40, "fixture-outside-sample"), last];

        Assert.Equal(BoundsAndCounts(repeated), BoundsAndCounts(novel));
        Assert.Equal(21, BoundsAndCounts(repeated).Names);
        Assert.Equal(Samples(repeated), Samples(novel));

        var repeatedFacts = Continue(repeated);
        var novelFacts = Continue(novel);
        Assert.Equal(52L, repeatedFacts.Number("attempts"));
        Assert.Equal(52L, novelFacts.Number("attempts"));
        Assert.Equal(last.At, D.Time(repeatedFacts["last"]));
        Assert.Equal(last.At, D.Time(novelFacts["last"]));
        Assert.Equal(30L, repeatedFacts.Number("account_count"));
        Assert.Equal(31L, novelFacts.Number("account_count"));

        DetectionRow Failure(int id, int second, string account) => new(
            new(scope, "core_event", id.ToString(CultureInfo.InvariantCulture), new('a', 64)),
            hour.AddSeconds(second), 4625, Fields: new JsonObject {
                ["TargetUserName"] = account, ["IpAddress"] = "192.0.2.11", ["domain_id"] = 1,
                ["Status"] = "0xc000006d", ["SubStatus"] = "0xc0000064"
            });

        static (int Attempts, int Names, DateTimeOffset First, DateTimeOffset Last) BoundsAndCounts(DetectionRow[] failures) =>
            (failures.Length, failures.Select(row => row.Get("TargetUserName")).Distinct(StringComparer.Ordinal).Count(),
                failures[0].At, failures[^1].At);

        static (string Name, int Count)[] Samples(DetectionRow[] failures) => failures
            .GroupBy(row => row.Get("TargetUserName"), StringComparer.Ordinal)
            .OrderByDescending(group => group.Count()).Take(20).Select(group => (group.Key, group.Count())).ToArray();

        JsonObject Continue(DetectionRow[] failures)
        {
            var update = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Spray, policy, failures,
                opening.Length, active, hour.AddMinutes(1)));
            Assert.Equal(findingKey, D.Text(update["episode_key"]));
            return PasswordAttacks.Validate(update);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Quiet_expiry_before_evaluation_excludes_an_already_stored_failure(bool expireBeforeEvaluation)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var start = now.AddMinutes(-21);
        const string address = "192.0.2.11";
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: Enumerable.Repeat(4625, 10).ToArray(),
            nativeTimestamps: Enumerable.Range(0, 10).Select(i => D.Stamp(start.AddSeconds(i))).ToArray(),
            nativeAccounts: Enumerable.Range(0, 10).Select(i => $"synthetic-spray-{i}").ToArray(),
            nativeAddresses: Enumerable.Repeat(address, 10).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);

        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(10), ct);
        var original = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(10, original.Facts.Number("attempts"));
        Assert.Equal(10, original.Facts.Number("account_count"));

        var failureAt = start.AddMinutes(19);
        Assert.InRange((failureAt - D.Time(original.Facts["last_failure"])).TotalSeconds, 0, 1199);
        var continuation = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            occurredAt: failureAt, eventKinds: [4625], nativeAccounts: ["synthetic-missing"],
            nativeAddresses: [address], nativeTargetSids: ["S-1-0-0"], nativeFailureSubStatus: "0xc0000064",
            registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
            packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 11);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, continuation, ct);

        if (expireBeforeEvaluation)
        {
            await using var expire = new NpgsqlCommand("select public.expire_password_campaigns444()", worker);
            Assert.Equal(0, await expire.ExecuteScalarAsync(ct));
        }
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, now, ct);
        var result = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(original.Id, result.Id);
        Assert.Equal(11L, result.Facts.Number("attempts"));
        Assert.Equal(11L, result.Facts.Number("account_count"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Fresh_success_after_twenty_failures_publishes_before_six_hour_backlog_finishes()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 517);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/519_password_threshold_live.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);

        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddHours(-6).AddMinutes(-10);
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start, eventKinds: [4625]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        foreach (var rule in PasswordAttacks.Rules)
            Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, rule, start.AddSeconds(1), ct));

        const int backlog = 9000;
        await PasswordFirstBatchPostgresTests.SeedBacklog(owner, ct, total: backlog, spacing: 21600.0 / (backlog - 1), noise: true);
        var fresh = DateTimeOffset.UtcNow.AddSeconds(-30);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [..Enumerable.Repeat(4625, 20), 4624],
            nativeTimestamps: Enumerable.Range(0, 21).Select(i => D.Stamp(fresh.AddSeconds(i))).ToArray(),
            nativeAccounts: Enumerable.Repeat("fresh-login", 21).ToArray(),
            nativeAddresses: Enumerable.Repeat("192.0.2.240", 21).ToArray(),
            allocatedAt: Enumerable.Repeat(fresh.AddMinutes(-6), 21).ToArray(),
            registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
            packetId: Guid.NewGuid(), sequence: 1000, firstRecordId: backlog + 1);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);

        var production = new SemanticProduction(runtime, new(true, true, false, true, true, true), SemanticRuntimeSettings.FindingsMode, 16);
        var watch = Stopwatch.StartNew();
        var first = await production.RunOnceAsync(worker, ct);
        output.WriteLine($"First cycle with {backlog} historical events took {watch.Elapsed.TotalSeconds:F2}s");
        Assert.Equal(0, first.Number("failed"));
        // The success remains journal context and is read directly as threshold evidence.
        Assert.Equal(20, first["producer_backfill"].Number("live_queued"));
        Assert.True(watch.Elapsed < TimeSpan.FromMinutes(5));
        Assert.Equal(2L, await Count("""
            select count(*) from semantic_identity_attack_episodes_v301
            where entity_key=repeat('0',64) and (password_state418->>'cursor')::bigint=908193
            """));
        const string freshFindings = """
            select count(*) from findings f
            join public.home_published_findings424(array(select id from findings)) h on h.finding_id=f.id
            where f.rule_code='semantic.qw.password-brute-force'
              and f.password_threshold_facts418->>'account'='fresh-login'
              and f.severity='critical' and (f.password_threshold_facts418->>'password_success')::boolean
              and (f.password_threshold_facts418->>'attempts')::integer=20
              and exists(select 1 from finding_event_copies337 c where c.finding_id=f.id and c.event_kind=4624)
            """;
        Assert.Equal(1L, await Count(freshFindings));
        Assert.Equal(0, (await production.RunOnceAsync(worker, ct)).Number("failed"));
        Assert.Equal(2L, await Count("""
            select count(*) from semantic_identity_attack_episodes_v301
            where entity_key=repeat('0',64) and (password_state418->>'cursor')::bigint=(select max(event_id) from event_hot)
            """));
        Assert.Equal(1L, await Count(freshFindings));
        Assert.Equal(1L, await Count("""
            select count(*) from findings where password_threshold_facts418->>'account'='fresh-login'
            """));
        await fixture.AssertNoSqlErrorsAsync(ct);

        async Task<long> Count(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return (long)(await command.ExecuteScalarAsync(ct))!;
        }
    }

    [Fact]
    public async Task Fresh_attack_is_queued_while_a_history_pass_holds_its_transaction()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 519);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/521_password_live_lane_locks.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);

        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddHours(-1);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start, eventKinds: [4625]), ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        foreach (var rule in PasswordAttacks.Rules)
            Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, rule, start.AddSeconds(1), ct));

        var fresh = DateTimeOffset.UtcNow.AddSeconds(-30);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: [..Enumerable.Repeat(4625, 20), 4624],
            nativeTimestamps: Enumerable.Range(0, 21).Select(i => D.Stamp(fresh.AddSeconds(i))).ToArray(),
            nativeAccounts: Enumerable.Repeat("live-login", 21).ToArray(),
            nativeAddresses: Enumerable.Repeat("192.0.2.241", 21).ToArray(),
            allocatedAt: Enumerable.Repeat(fresh.AddMinutes(-6), 21).ToArray(),
            registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
            packetId: Guid.NewGuid(), sequence: 1000, firstRecordId: 100);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);

        // A history pass on a backlog keeps its transaction open for minutes.
        await using var history = await runtime.OpenAsync(ct);
        await using var held = await history.BeginTransactionAsync(ct);
        await using (var pass = new NpgsqlCommand(
            "select * from public.password_threshold_pass519(@scope::jsonb,@rule,now(),false)", history, held))
        {
            pass.Parameters.AddWithValue("scope", scope.Document.ToJsonString());
            pass.Parameters.AddWithValue("rule", PasswordAttacks.Brute);
            await pass.ExecuteNonQueryAsync(ct);
        }

        var watch = Stopwatch.StartNew();
        int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute, DateTimeOffset.UtcNow, ct, live: true);
        output.WriteLine($"Live lane beside an open history pass took {watch.Elapsed.TotalSeconds:F2}s");
        Assert.True(jobs > 0);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10));
        await held.RollbackAsync(ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Catchup_publishes_fresh_password_findings_before_draining_account_and_risk_backlogs()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: now.AddMinutes(-22), eventKinds: [4625]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true);
            """, ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        var settings = new SemanticRuntimeSettings(true, true, false, true, true, true);
        var production = new SemanticProduction(runtime, settings, SemanticRuntimeSettings.FindingsMode, 16);
        Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute, now.AddMinutes(-21), ct));
        Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now.AddMinutes(-21), ct));
        Assert.Equal(0, (await production.ProcessDefaultDetections(worker, ct)).Result.Number("failed"));

        // Approximately 20 minutes of input at 460,000 events per day.
        await PasswordFirstBatchPostgresTests.SeedBacklog(owner, ct, total: 6400, spacing: 1200.0 / 6399, accountCount: 130);
        long accountPendingBefore = await Count("select count(*) from account_detection_pending451");
        Assert.True(accountPendingBefore > 128);
        Assert.True(await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute, now.AddMinutes(-11), ct) > 0);

        var elapsed = Stopwatch.StartNew();
        var result = await production.RunOnceAsync(worker, ct);
        elapsed.Stop();
        long accountPendingAfter = await Count("select count(*) from account_detection_pending451");
        long riskPendingAfter = await Count("select count(*) from semantic_risk_evaluation_jobs where evaluation_status='queued'");
        output.WriteLine($"First catch-up cycle: {elapsed.Elapsed.TotalSeconds:F2}s for 6400 native events. " +
            $"Account pending: {accountPendingBefore} to {accountPendingAfter}, risk pending: {riskPendingAfter}, " +
            $"semantic outbox completed: {result["processing"].Number("completed")}.");
        Assert.Equal(0, result.Number("failed"));
        Assert.True(result["detections"].Flag("account_work_remaining"));
        Assert.True(SemanticProduction.CycleHasWork(result));
        Assert.InRange(accountPendingAfter, 1, accountPendingBefore - 1);
        Assert.True(riskPendingAfter > 0);
        Assert.Equal(2, await Count("""
            select count(distinct rule_id) from semantic_identity_attack_episodes_v301
            where rule_id in ('qw.password-brute-force','qw.password-spray') and entity_key=repeat('0',64)
              and (password_state418->>'cursor')::bigint=(select max(event_id) from event_hot)
            """));
        Assert.Equal(1, await Count("""
            select count(*) from (
                select evidence_at from notification_outbox
                where channel='telegram' and state='pending' order by created_at,id limit 1
            ) first_alert where evidence_at>=now()-interval '10 minutes'
            """));
        Assert.True(elapsed.Elapsed < TimeSpan.FromMinutes(10));

        async Task<long> Count(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return (long)(await command.ExecuteScalarAsync(ct))!;
        }
    }

    [Fact]
    public void BruteForceUsesTheCollectionDomainAndFoldedAccount()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var start = DateTimeOffset.Parse("2026-11-13T08:00:00Z", CultureInfo.InvariantCulture);
        var claims = new[] { "DEMO", "", "WORKGROUP" };
        var rows = Enumerable.Range(1, 60).Select(id =>
        {
            int stream = (id - 1) / 20;
            return new DetectionRow(new(scope, "core_event", id.ToString(CultureInfo.InvariantCulture), new('a', 64)),
                start.AddSeconds(id), 4625, Fields: new JsonObject {
                    ["TargetUserName"] = stream == 0 ? "Администратор" : "АДМИНИСТРАТОР",
                    ["TargetDomainName"] = claims[stream], ["IpAddress"] = $"192.0.2.{stream + 1}",
                    ["domain_id"] = 1, ["domain_netbios"] = "EXAMPLE", ["domain_fqdn"] = "example.test"
                });
        }).ToArray();
        var signal = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, new(), rows, 0, new Dictionary<string, PasswordAttacks.Episode>(), start.AddMinutes(2)));
        var facts = PasswordAttacks.Validate(signal);
        Assert.Equal(60, facts.Number("attempts"));
        Assert.Equal(3, facts.Number("address_count"));
        Assert.Equal(new[] { "DEMO", "WORKGROUP" }, facts["reported_domains"]!.AsArray().Select(value => value!.ToString()));

        var active = new Dictionary<string, PasswordAttacks.Episode> {
            [D.Text(signal["entity_key"])] = PasswordAttacks.Episode.Read(D.Text(signal["episode_key"]), facts)
        };
        var later = rows.Take(20).Select((row, index) => row with {
            At = row.At.AddHours(25), Ref = row.Ref with { NativeId = (61 + index).ToString(CultureInfo.InvariantCulture) }
        }).ToArray();
        Assert.Empty(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, new(), later[..19], 60, active, start.AddHours(26)));
        var resumed = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, new(), later, 60, active, later[^1].At.AddSeconds(1)));
        Assert.Equal(D.Text(signal["episode_key"]), D.Text(resumed["episode_key"]));
        Assert.Equal(80, PasswordAttacks.Validate(resumed).Number("attempts"));

        foreach (var row in rows[40..]) row.Fields!["domain_id"] = 2;
        var split = PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, new(), rows, 0, new Dictionary<string, PasswordAttacks.Episode>(), start.AddMinutes(2));
        Assert.Equal(new long[] { 40, 20 }, split.Select(item => PasswordAttacks.Validate(item).Number("attempts")));
    }

    [Fact]
    public async Task Previous_maximum_accepts_the_threshold_migration_and_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 417);
        string path = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/418_password_threshold_rules.sql");
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public void Successful_logon_stays_in_the_bounded_detection_sample()
    {
        var scope = new PasswordScope("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "synthetic", "generation", "");
        var start = DateTimeOffset.Parse("2026-11-13T08:00:00Z", CultureInfo.InvariantCulture);
        const int successId = 21;
        var rows = Enumerable.Range(1, 70).Select(id =>
            new DetectionRow(new(scope, "core_event", id.ToString(CultureInfo.InvariantCulture), new('a', 64)),
                start.AddMilliseconds(100 * id), id == successId ? 4624 : 4625, Fields: new JsonObject {
                    ["TargetUserName"] = "fixture-user", ["IpAddress"] = "192.0.2.11",
                    ["domain_id"] = 1, ["domain_netbios"] = "EXAMPLE", ["domain_fqdn"] = "example.test"
                })).ToArray();
        var signal = Assert.Single(PasswordAttacks.Evaluate(scope, PasswordAttacks.Brute, new(), rows, 0,
            new Dictionary<string, PasswordAttacks.Episode>(), start.AddMinutes(1)));
        Assert.True(PasswordAttacks.Validate(signal)["password_success"]!.GetValue<bool>());
        var evidence = signal["evidence_refs"]!.AsArray().Select(DetectionRef.Read).ToArray();
        Assert.Equal(50, evidence.Length);
        Assert.Contains(evidence, item => item.NativeId == successId.ToString(CultureInfo.InvariantCulture));
    }

    [Fact]
    public async Task Previous_maximum_accepts_success_evidence_migration_and_restores_the_publication_function()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 492);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        async Task<string> Definition()
        {
            await using var command = new NpgsqlCommand(
                "select pg_get_functiondef('public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure)", owner);
            return (string)(await command.ExecuteScalarAsync(ct))!;
        }
        var original = await Definition();
        string path = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/502_password_success_evidence.sql");
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.NotEqual(original, await Definition());
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(original, await Definition());
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task UpgradeMergesThresholdFindingsAndResolvesV2WithReversibleDecisions()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 417);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddMinutes(-6).ToUnixTimeSeconds());
        var legacyAccounts = Enumerable.Repeat("synthetic-legacy", 25).Concat(Enumerable.Range(1, 15).Select(i => "legacy-user-" + i)).ToArray();
        var legacy = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start,
            eventKinds: legacyAccounts.Select(_ => 4625).ToArray(), nativeAccounts: legacyAccounts,
            nativeTargetSids: legacyAccounts.Select((_, i) => $"S-1-5-21-100000001-200000002-300000003-{(i < 25 ? 1001 : 1100 + i)}").ToArray(),
            nativeTimestamps: legacyAccounts.Select((_, i) => PasswordJson.Stamp(start.AddSeconds(i))).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, legacy, ct);
        var scope = await Scope(worker, ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            """, ct);
        foreach (string kind in new[] { "brute", "spray" }) {
            var result = await new PasswordProducer().RunAsync(worker, new(scope, kind), ct);
            Assert.False(result.Failed, result.Diagnostic?.ToJsonString());
            Assert.True(result.Jobs > 0);
        }
        var v2 = await new PasswordRiskConsumer(runtime, new()).RunOnceAsync(ct);
        Assert.Equal(0, v2.Failed);
        await using var retired = new NpgsqlCommand("select count(distinct rule_code) from findings where status='new'", owner);
        Assert.Equal(2L, await retired.ExecuteScalarAsync(ct));

        var migrations = MigrationDirectory.Read(418);
        foreach (var migration in migrations.Where(m => m.Version < 420)) await fixture.Pg.ApplyFileAsync(migration.Path, null, ct);
        string upgrade = migrations.Single(m => m.Version == 420).Path;
        var agent = ShortEventAdmissionPostgresTests.Agent;
        var ids = Enumerable.Range(0, 60).ToArray();
        var claims = new[] { "DEMO", "", "WORKGROUP" };
        var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: ids.Select(_ => 4625).ToArray(),
            registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 101,
            nativeAccounts: ids.Select(i => i < 20 ? "Администратор" : "АДМИНИСТРАТОР").ToArray(),
            nativeDomains: ids.Select(i => claims[i / 20]).ToArray(),
            nativeAddresses: ids.Select(i => $"192.0.2.{10 + i / 20}").ToArray(),
            nativeTimestamps: ids.Select(i => PasswordJson.Stamp(start.AddSeconds(60 + i))).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        await using (var tx = await worker.BeginTransactionAsync(ct)) {
            var sql = new DetectionSql(worker, tx);
            var policy = new PasswordThresholdPolicy();
            var definition = PasswordAttacks.PolicyDefinition(scope, PasswordAttacks.Brute, policy);
            Assert.True((await sql.Rows("select public.admit_password_threshold418(@id,@definition) as enabled", ct,
                ("id", DetectionSignal.PolicyId(definition["source_selector"]!["execution"]!.AsObject())),
                ("definition", CanonicalJson.Serialize(definition, ensureAscii: false)))).Single().Flag("enabled"));
            var seen = await sql.Rows("select * from public.read_password_threshold_events418(@scope,@rule,@from,@from,0,@now,9223372036854775807)", ct,
                ("scope", scope.Document), ("rule", PasswordAttacks.Brute), ("from", start.AddSeconds(59)), ("now", start.AddMinutes(3)));
            Assert.Equal(60, seen.Count);
            var episodes = new JsonArray();
            foreach (var batch in seen.Chunk(20)) {
                string entity = D.Hash(new JsonArray(batch[0]["fields"]!["TargetDomainName"]?.DeepClone(), JsonValue.Create("администратор")));
                string episode = D.Hash(JsonValue.Create(batch[0].Number("native_id")));
                var facts = new JsonObject { ["version"] = 1, ["attempts"] = 20, ["first"] = D.Stamp(D.Time(batch[0]["occurred_at_utc"])),
                    ["last_failure"] = D.Stamp(D.Time(batch[^1]["occurred_at_utc"])), ["last"] = D.Stamp(D.Time(batch[^1]["occurred_at_utc"])),
                    ["password_success"] = false, ["account"] = batch[0]["fields"]!["TargetUserName"]!.DeepClone(),
                    ["address_count"] = 1, ["addresses"] = new JsonArray(batch[0]["fields"]!["IpAddress"]!.DeepClone()) };
                var refs = batch.Select(row => new DetectionRef(scope, "core_event", row.Number("native_id").ToString(CultureInfo.InvariantCulture), D.Text(row["sha256"])));
                var signal = DetectionSignal.Create(PasswordAttacks.Brute, "threshold", D.Text(PasswordAttacks.Execution(scope, PasswordAttacks.Brute, policy)["rule_sha256"]),
                    entity, episode, refs, D.Time(batch[^1]["occurred_at_utc"]), start.AddMinutes(3), "high",
                    "password_threshold_context", new() { ["policy"] = policy.Document, ["facts"] = facts.DeepClone() });
                Assert.Equal(1, await DetectionProducer.Enqueue(sql, signal, ct));
                episodes.Add(new JsonObject { ["entity_key"] = entity, ["episode_key"] = episode, ["facts"] = facts });
            }
            await sql.Execute("select public.write_password_threshold_pass418(@scope,@rule,@cursor,'current',@episodes)", ct,
                ("scope", scope.Document), ("rule", PasswordAttacks.Brute), ("cursor", seen[^1].Number("native_id")), ("episodes", episodes));
            await tx.CommitAsync(ct);
        }
        await Publish(runtime, worker, 3, ct);
        await using var threshold = new NpgsqlCommand("select min(id) from findings where password_threshold_facts418 is not null", owner);
        long oldest = Assert.IsType<long>(await threshold.ExecuteScalarAsync(ct));
        async Task<long> Count(string sql) {
            await using var command = new NpgsqlCommand(sql, owner);
            command.Parameters.AddWithValue("oldest", oldest);
            return Assert.IsType<long>(await command.ExecuteScalarAsync(ct));
        }
        long retiredCount = await Count("select count(*) from findings where password_threshold_facts418 is null and status='new'");
        await fixture.Pg.ApplyFileAsync(upgrade, null, ct);
        Assert.Equal(retiredCount, await Count("""
            select count(*) from findings_active f join finding_status_history h on h.finding_id=f.id
            where f.status='closed' and h.new_status='closed' and h.changed_by='SLI' and h.note='password_rule_replaced420'
            """));
        Assert.Equal(2L, await Count("""
            select count(*) from findings_active f join finding_status_history h on h.finding_id=f.id
            where f.status='closed' and h.changed_by='SLI' and h.note='password_rule_merged420:'||@oldest
            """));
        Assert.Equal(1L, await Count("""
            select count(*) from findings where id=@oldest and status='new'
                and (password_threshold_facts418->>'attempts')::bigint=60
                and (password_threshold_facts418->>'address_count')::bigint=3 and evidence_count=50
                and password_threshold_facts418->'reported_domains' @> '["DEMO","WORKGROUP"]'::jsonb
            """));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(upgrade, ".rollback.sql"), null, ct);
        Assert.Equal(retiredCount, await Count("select count(*) from findings where password_threshold_facts418 is null and status='new'"));
        Assert.Equal(3L, await Count("select count(*) from findings where status='new' and password_threshold_facts418->>'attempts'='20' and evidence_count=20"));
        Assert.Equal(0L, await Count("select count(*) from finding_status_history where changed_by='SLI'"));
        await fixture.Pg.ApplyFileAsync(upgrade, null, ct);

        var secondDc = Guid.NewGuid();
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, secondDc, secondDc, 900002, 1, "dc2.example.test", "Security", ct);
        var continued = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            registered: (secondDc, secondDc, 900002, 1), packetId: Guid.NewGuid(), hostName: "dc2.example.test", firstRecordId: 201,
            occurredAt: start.AddSeconds(120), eventKinds: [4625], nativeAccounts: ["администратор"], nativeDomains: ["NEW-CLAIM"]);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, continued, ct);
        var secondScope = await Scope(worker, ct, secondDc.ToString());
        Assert.Equal(1, await DetectionProducer.RunPasswordThreshold(worker, secondScope, PasswordAttacks.Brute, start.AddMinutes(3), ct));
        await Publish(runtime, worker, 1, ct);
        Assert.Equal(1L, await Count("select count(*) from findings where status='new' and rule_code='semantic.qw.password-brute-force'"));
        Assert.Equal(61L, await Count("select (password_threshold_facts418->>'attempts')::bigint from findings where id=@oldest"));
        Assert.Equal(4L, await Count("select (password_threshold_facts418->>'address_count')::bigint from findings where id=@oldest"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Evaluation_before_expiry_of_a_live_spray_depends_on_history_progress(bool historyHasOpenedEpisode)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-22);
        const string address = "192.0.2.11";
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await AdDcImportPerformanceTests.VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await ingest.WriteAsync(Enumerable.Range(0, 10).Select(i => new AdDcImportPerformanceTests.VolumeEvent(
            4625, start.AddSeconds(i), $"synthetic-spray-{i}", address, AccountId: 1)).ToArray(), "Security", ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);

        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(-1), ct);
        if (historyHasOpenedEpisode)
            await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(10), ct);
        else
        {
            int liveJobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
                start.AddSeconds(10), ct, live: true);
            Assert.Equal(1, liveJobs);
            await Publish(runtime, worker, liveJobs, ct);
        }

        var original = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(10, original.Facts.Number("attempts"));
        Assert.Equal(10, original.Facts.Number("account_count"));
        await using var status = new NpgsqlCommand("select status from public.findings where id=@id", owner);
        status.Parameters.AddWithValue("id", original.Id);
        Assert.Equal("new", await status.ExecuteScalarAsync(ct));
        var failureAt = start.AddMinutes(19);
        Assert.True(D.Time(original.Facts["first"]) <= failureAt);
        Assert.Equal(1131, (failureAt - D.Time(original.Facts["last_failure"])).TotalSeconds);

        await ingest.WriteAsync([new(4625, failureAt, "synthetic-missing", address)], "Security", ct);

        var evaluateAt = failureAt.AddSeconds(1);
        if (!historyHasOpenedEpisode)
            Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
                evaluateAt, ct, live: true));
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, evaluateAt, ct);
        await using var expire = new NpgsqlCommand("select public.expire_password_campaigns444()", worker);
        Assert.Equal(0, await expire.ExecuteScalarAsync(ct));
        Assert.Equal("new", await status.ExecuteScalarAsync(ct));
        var result = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(original.Id, result.Id);
        Assert.Equal(11, result.Facts.Number("attempts"));
        Assert.Equal(11, result.Facts.Number("account_count"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(-1, 1, 1)]
    [InlineData(1209, 10, 2)]
    public async Task An_open_spray_counts_out_of_episode_failures_without_extending_the_open_episode(int offset, int length, int findings)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-25);
        const string address = "192.0.2.11";
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await AdDcImportPerformanceTests.VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await ingest.WriteAsync(Enumerable.Range(0, 10).Select(i => new AdDcImportPerformanceTests.VolumeEvent(
            4625, start.AddSeconds(i), $"fixture-open-{i}", address, AccountId: 1)).ToArray(), "Security", ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(10), ct);

        await ingest.WriteAsync(Enumerable.Range(offset, length).Select(i => new AdDcImportPerformanceTests.VolumeEvent(
            4625, start.AddSeconds(i), $"fixture-later-{i}", address)).ToArray(), "Security", ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(Math.Max(10, offset + length)), ct);

        await using var counts = new NpgsqlCommand("""
            select (select count(*) from public.event_hot where event_kind=4625 and event_record_id>=11),
                (select sum(attempts)::bigint from public.failed_logon_counts)
            """, owner);
        await using (var stored = await counts.ExecuteReaderAsync(ct))
        {
            Assert.True(await stored.ReadAsync(ct));
            Assert.Equal(0L, stored.GetInt64(0));
            Assert.Equal(length, stored.GetInt64(1));
        }
        var results = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(findings, results.Count);
        Assert.All(results, finding => {
            Assert.Equal(10, finding.Facts.Number("attempts"));
            Assert.Equal(10, finding.Facts.Number("account_count"));
        });
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Counted_batches_preserve_spray_totals_across_concurrent_ingest_and_retries(bool concurrent)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-6);
        const string address = "192.0.2.11";
        var opening = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            occurredAt: start, eventKinds: Enumerable.Repeat(4625, 10).ToArray(),
            nativeAccounts: Enumerable.Range(0, 10).Select(i => $"fixture-open-{i}").ToArray(),
            nativeAddresses: Enumerable.Repeat(address, 10).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, opening, ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(1), ct);

        var first = await Packet(["fixture-open-0", "Fixture-Common", "fixture-first"], 2, 11, 2);
        var second = await Packet(["fixture-common", "fixture-second", "fixture-common"], 3, 14, 3);
        if (concurrent)
            await Task.WhenAll(ShortEventAdmissionPostgresTests.WriteAsync(fixture, first, ct),
                ShortEventAdmissionPostgresTests.WriteAsync(fixture, second, ct));
        else
        {
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, first, ct);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, second, ct);
        }
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, first, ct);

        var ntlm = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            occurredAt: start.AddSeconds(4), eventKinds: [4776], nativeAccounts: ["fixture-missing"],
            nativeAddresses: ["-"], nativeTargetSids: ["S-1-0-0"], nativeCredentialStatus: "0xc0000064",
            registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
            packetId: Guid.NewGuid(), sequence: 4, firstRecordId: 17);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, ntlm, ct);
        var unusable = await Packet(["-"], 5, 18, 5);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, unusable, ct);

        var result = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(16L, result.Facts.Number("attempts"));
        Assert.Equal(13L, result.Facts.Number("account_count"));
        Assert.Equal("fixture-second", D.Text(result.Facts["accounts"]![0]));
        await using var counts = new NpgsqlCommand("select sum(attempts)::bigint from public.failed_logon_counts", owner);
        Assert.Equal(8L, await counts.ExecuteScalarAsync(ct));
        await using var rows = new NpgsqlCommand("select count(*) from public.event_hot where event_kind in (4625,4776)", owner);
        Assert.Equal(10L, await rows.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);

        Task<ShortEventRow[]> Packet(string[] names, int sequence, int record, int seconds) =>
            ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start.AddSeconds(seconds),
                eventKinds: Enumerable.Repeat(4625, names.Length).ToArray(), nativeAccounts: names,
                nativeAddresses: Enumerable.Repeat(address, names.Length).ToArray(),
                nativeTargetSids: Enumerable.Repeat("S-1-0-0", names.Length).ToArray(), nativeFailureSubStatus: "0xc0000064",
                registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
                packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: record);
    }

    [Fact]
    public async Task Counted_publication_retries_after_retention_releases_admission()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4625],
            nativeAccounts: ["fixture-retention-missing"], nativeAddresses: ["192.0.2.10"],
            nativeTargetSids: ["S-1-0-0"], nativeFailureSubStatus: "0xc0000064");

        await using (var retention = await owner.BeginTransactionAsync(ct))
        {
            await PostCollectionPostgres.Sql(owner, """
                select public.advance_hot_processing_retention548(
                    date_trunc('day', statement_timestamp()) - interval '14 days')
                """, ct);
            var error = await Assert.ThrowsAsync<PostgresException>(() =>
                ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct));
            Assert.Equal(PostgresErrorCodes.LockNotAvailable, error.SqlState);
            await retention.CommitAsync(ct);
        }

        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        await using var count = new NpgsqlCommand("select sum(attempts)::bigint from public.failed_logon_counts", owner);
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct, allowLockTimeout: true);
    }

    [Fact]
    public async Task Counted_sources_share_one_spray_and_known_account_failures_still_raise_brute()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await AdDcImportPerformanceTests.VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);
        var opening = (from index in Enumerable.Range(0, 10)
                       from source in new[] { "192.0.2.1", "192.0.2.2" }
                       select new AdDcImportPerformanceTests.VolumeEvent(4625, at.AddSeconds(index),
                           $"fixture-missing-{index}", source)).ToArray();
        await ingest.WriteAsync(opening, "Security", ct, replayOwner: owner);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, at.AddSeconds(10), ct);
        var first = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(20L, first.Facts.Number("attempts"));
        Assert.Equal(2L, first.Facts.Number("address_count"));

        await ingest.WriteAsync([new(4625, at.AddSeconds(11), "fixture-missing-0", "192.0.2.1")], "Security", ct);
        var updated = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(first.Id, updated.Id);
        Assert.Equal(21L, updated.Facts.Number("attempts"));
        Assert.Equal(2L, updated.Facts.Number("address_count"));

        await ingest.WriteAsync([.. Enumerable.Range(0, 20).Select(index =>
            new AdDcImportPerformanceTests.VolumeEvent(4625, at.AddSeconds(12 + index), "fixture-existing",
                "198.51.100.1", AccountId: 1)),
            new(4624, at.AddSeconds(32), "fixture-existing", "198.51.100.1", AccountId: 1)], "Security", ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Brute, at.AddSeconds(33), ct);
        var brute = Assert.Single(await Findings(owner, PasswordAttacks.Brute, ct));
        Assert.Equal(20L, brute.Facts.Number("attempts"));
        Assert.True(brute.Facts["password_success"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Signed_unknown_logons_are_counted_all_day_and_open_spray_problems()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await AdDcImportPerformanceTests.VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var firstHour = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1));
        var ingestTime = new Stopwatch();
        for (int hour = 0; hour < 24; hour++)
        {
            var at = firstHour.AddHours(hour);
            var events = (from source in Enumerable.Range(1, 100)
                          where (source - 1) * 24 / 100 == hour
                          from index in Enumerable.Range(0, 50)
                          from kind in new[] { 4625, 4776 }
                          select new AdDcImportPerformanceTests.VolumeEvent(kind, at.AddSeconds(index),
                              $"fixture-day-missing-{index % 10}", $"192.0.2.{source}")).ToArray();
            ingestTime.Start();
            await ingest.WriteAsync(events, "Security", ct, replayOwner: hour == 12 ? owner : null);
            ingestTime.Stop();
            await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Spray, at.AddMinutes(2), ct);
        }

        var known = firstHour.AddHours(23).AddMinutes(3);
        await ingest.WriteAsync([.. Enumerable.Range(0, 20).Select(index =>
            new AdDcImportPerformanceTests.VolumeEvent(4625, known.AddSeconds(index), "fixture-day-existing",
                "198.51.100.1", AccountId: 1)),
            new(4624, known.AddSeconds(20), "fixture-day-existing", "198.51.100.1", AccountId: 1)], "Security", ct);
        await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Brute, known.AddMinutes(1), ct);

        await using var command = new NpgsqlCommand("""
            with counts as (
                select event_kind, count(distinct hour) as hours, sum(attempts)::bigint as attempts,
                       max(jsonb_array_length(samples)) as samples
                from public.failed_logon_counts group by event_kind
            ), full_rows as (
                select event_kind, count(*) as attempts from public.event_hot
                where coalesce(outcome->>'SubStatus',outcome->>'Status')='0xc0000064' group by event_kind
            )
            select k.kind, coalesce(c.hours,0), coalesce(c.attempts,0), coalesce(h.attempts,0), coalesce(c.samples,0)
            from (values (4625),(4776)) k(kind) left join counts c on c.event_kind=k.kind
            left join full_rows h on h.event_kind=k.kind order by k.kind;
            select count(*) from public.event_hot where event_kind=4624 or outcome->>'SubStatus'='0xc000006a';
            select count(*),count(*) filter(where
                exists(select 1 from public.event_source_representations_v2 r where r.event_id=a.id)
                or exists(select 1 from public.normalized_events n where n.source_event_id=a.id)
                or exists(select 1 from public.canonical_action_evidence c
                    join public.normalized_events n using(normalized_event_id) where n.source_event_id=a.id))
            from public.storage_v2_event_identity_allocations a
            where a.failed_logon_representation_sha555 is not null;
            """, owner);
        await using var rows = await command.ExecuteReaderAsync(ct);
        foreach (int kind in new[] { 4625, 4776 })
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(kind, rows.GetInt32(0));
            Assert.Equal(24L, rows.GetInt64(1));
            Assert.Equal(5_000L, rows.GetInt64(2) + rows.GetInt64(3));
            Assert.Equal(0L, rows.GetInt64(3));
            Assert.InRange(rows.GetInt32(4), 0, 20);
        }
        Assert.True(await rows.NextResultAsync(ct));
        Assert.True(await rows.ReadAsync(ct));
        Assert.Equal(21L, rows.GetInt64(0));
        Assert.True(await rows.NextResultAsync(ct));
        Assert.True(await rows.ReadAsync(ct));
        Assert.Equal(10_000L, rows.GetInt64(0));
        Assert.Equal(0L, rows.GetInt64(1));
        await rows.CloseAsync();
        var spray = await Findings(owner, PasswordAttacks.Spray, ct);
        Assert.Equal(5_000L, spray.Sum(finding => finding.Facts.Number("attempts")));
        Assert.Equal(100L, spray.Sum(finding => finding.Facts.Number("address_count")));
        var brute = Assert.Single(await Findings(owner, PasswordAttacks.Brute, ct));
        Assert.Equal(20L, brute.Facts.Number("attempts"));
        Assert.True(brute.Facts["password_success"]!.GetValue<bool>());
        output.WriteLine(FormattableString.Invariant($"Ingested 10,000 signed attempts in {ingestTime.Elapsed.TotalSeconds:F1} s."));
    }

    [Fact(Explicit = true)]
    [Trait("Kind", "Volume")]
    public Task Synthetic_day_preserves_password_findings_and_eliminates_95_percent_of_failed_logon_rows() => CompareReplay(24, volume: true);

    [Fact]
    public Task Synthetic_three_hours_preserve_password_findings_and_eliminate_95_percent_of_failed_logon_rows() => CompareReplay(3, volume: false);

    [Theory]
    [InlineData("completed")]
    [InlineData("queued")]
    [InlineData("conflict")]
    [InlineData("document")]
    [InlineData("missing")]
    public async Task Overlapping_password_rules_preserve_the_same_risk_job_identity(string existing)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-4);
        var accounts = Enumerable.Repeat("fixture-shared", 20)
            .Concat(Enumerable.Range(0, 10).Select(i => $"fixture-peer-{i}"))
            .Append("fixture-shared").ToArray();
        async Task Seed(SqlPostgresFixture target, NpgsqlConnection db)
        {
            var events = await ShortEventAdmissionPostgresTests.SeedAsync(db, ct,
                eventKinds: Enumerable.Repeat(4625, 30).Append(4624).ToArray(), nativeAccounts: accounts,
                nativeAddresses: Enumerable.Repeat("192.0.2.42", accounts.Length).ToArray(),
                nativeTimestamps: accounts.Select((_, i) => D.Stamp(start.AddSeconds(i))).ToArray());
            await ShortEventAdmissionPostgresTests.WriteAsync(target, events, ct);
        }
        await Seed(fixture, owner);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        var now = start.AddMinutes(1);

        if (existing == "missing") await CapturePasswordJobAttempts(owner, worker, ct);
        Assert.Equal(2, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute, now, ct));
        var initial = await QueuedPasswordJobs(owner, ct);
        Assert.Equal(2, initial.Length);
        var success = Assert.Single(initial, job => job.Rule == PasswordAttacks.Success).Id;
        if (existing == "missing")
        {
            await using var remove = new NpgsqlCommand("delete from public.semantic_risk_evaluation_jobs where job_id=@id", owner);
            remove.Parameters.AddWithValue("id", success);
            Assert.Equal(1, await remove.ExecuteNonQueryAsync(ct));
            var error = await Assert.ThrowsAnyAsync<Xunit.Sdk.XunitException>(() =>
                CheckPasswordJobAttempts(worker, 2, [], ct));
            Assert.Contains("has no matching stored identity", error.Message);
            return;
        }
        if (existing == "document")
        {
            await using var read = new NpgsqlCommand("""
                select s.signal_id, s.document_json::text
                from public.semantic_qw_signals s join public.semantic_risk_evaluation_jobs j on j.qw_signal_id=s.signal_id
                where j.job_id=@id
                """, owner);
            read.Parameters.AddWithValue("id", success);
            string signalId, document;
            await using (var rows = await read.ExecuteReaderAsync(ct))
            {
                Assert.True(await rows.ReadAsync(ct));
                signalId = rows.GetString(0);
                document = rows.GetString(1);
            }
            await using var conflict = new SqlPostgresFixture();
            await conflict.StartAsync(ct);
            await using var conflictOwner = await conflict.Pg.OpenAsync(ct);
            await Seed(conflict, conflictOwner);
            await using var wrong = new NpgsqlCommand("""
                insert into public.semantic_qw_signals(signal_id,evaluation_mode,document_json)
                values(@id,'enabled',jsonb_set(@document::jsonb,'{password_success_context,account}','"fixture-incompatible"'))
                """, conflictOwner);
            wrong.Parameters.AddWithValue("id", signalId);
            wrong.Parameters.AddWithValue("document", document);
            Assert.Equal(1, await wrong.ExecuteNonQueryAsync(ct));
            await using var conflictRuntime = Runtime(conflict);
            await using var conflictWorker = await conflictRuntime.OpenAsync(ct);
            var conflictScope = await Scope(conflictWorker, ct);
            var error = await Assert.ThrowsAsync<DetectionFailure>(() =>
                DetectionProducer.RunPasswordThreshold(conflictWorker, conflictScope, PasswordAttacks.Brute, now, ct));
            Assert.Equal("detection_signal_conflict", error.Message);
            Assert.Empty(await QueuedPasswordJobs(conflictOwner, ct));
            return;
        }
        if (existing == "completed") await PublishPasswordJobs(runtime, worker, owner, initial.Select(job => job.Id).ToArray(), ct);
        if (existing == "conflict")
        {
            // Change only the synthetic fixture's job identity, leaving its idempotency key intact.
            var conflicting = new Guid("9fa89f3c-6b30-4a26-ae29-9bf37c8c528e");
            await using var change = new NpgsqlCommand("update public.semantic_risk_evaluation_jobs set job_id=@wrong where job_id=@id", owner);
            change.Parameters.AddWithValue("id", success);
            change.Parameters.AddWithValue("wrong", conflicting);
            Assert.Equal(1, await change.ExecuteNonQueryAsync(ct));
            var error = await Assert.ThrowsAsync<DetectionFailure>(() =>
                DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now, ct));
            Assert.Equal("detection_queue_identity_conflict", error.Message);
            var remaining = await QueuedPasswordJobs(owner, ct);
            Assert.Equal(2, remaining.Length);
            Assert.Equal(conflicting, Assert.Single(remaining, job => job.Rule == PasswordAttacks.Success).Id);
            Assert.DoesNotContain(remaining, job => job.Rule == PasswordAttacks.Spray);
            return;
        }

        Assert.Equal(2, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, now, ct));
        var queued = await QueuedPasswordJobs(owner, ct);
        var spray = Assert.Single(queued, job => job.Rule == PasswordAttacks.Spray).Id;
        Assert.Equal((existing == "completed" ? new[] { spray } : initial.Select(job => job.Id).Append(spray)).Order(),
            queued.Select(job => job.Id));
        await PublishPasswordJobs(runtime, worker, owner, queued.Select(job => job.Id).ToArray(), ct);
        Assert.Empty(await QueuedPasswordJobs(owner, ct));
        Assert.Single(await Findings(owner, PasswordAttacks.Brute, ct));
        Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Single(await Findings(owner, PasswordAttacks.Success, ct));
    }

    private async Task CompareReplay(int hours, bool volume)
    {
        var ct = TestContext.Current.CancellationToken;
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddDays(-1);
        const int unknownPerKind = 375000, realFailures = 7000, endOfDay = 86400;
        int endOfReplay = hours * 3600;
        // The signed volume path uses process-wide configuration. The smaller
        // replay starts at the retained-packet boundary and owns both clusters.
        var replays = volume
            ? new[] { await Replay(counted: false), await Replay(counted: true) }
            : await Task.WhenAll(Replay(counted: false), Replay(counted: true));
        var reference = replays[0];
        var candidate = replays[1];
        Assert.Equal(reference.Spray, candidate.Spray);
        Assert.Equal(reference.ExistingBrute, candidate.ExistingBrute);
        Assert.NotEmpty(candidate.Spray);
        Assert.NotEmpty(candidate.ExistingBrute);
        long before = reference.Tables["event_hot"].Rows, after = candidate.Tables["event_hot"].Rows;
        Assert.True(after * 100 <= before * 5, $"Failed logons in event_hot: {before} before and {after} after");

        async Task<(string[] Spray, string[] ExistingBrute, Dictionary<string, (long Rows, long Bytes)> Tables)> Replay(bool counted)
        {
            await using var fixture = new SqlPostgresFixture();
            await fixture.StartAsync(ct);
            if (!counted) await fixture.RollbackAfterAsync(534, ct);
            await using var owner = await fixture.Pg.OpenAsync(ct);
            using var environment = volume ? new SemanticProducerPostgresTests.Admission() : null;
            await using var ingest = environment is null ? null :
                await AdDcImportPerformanceTests.VolumeIngest.CreateAsync(fixture, owner, environment, ct);
            var fixtureAgent = ShortEventAdmissionPostgresTests.Agent;
            const long fixtureServer = 900001;
            if (ingest is null)
                await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, fixtureAgent, fixtureAgent, fixtureServer,
                    1, "dc.example.test", "Security", ct);
            await PostCollectionPostgres.Sql(owner,
                "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
            await using var runtime = Runtime(fixture);
            await using var worker = await runtime.OpenAsync(ct);
            await CapturePasswordJobAttempts(owner, worker, ct);
            var completed = new HashSet<Guid>();
            int admitted = 0, sequence = 0;
            int cursor = 0, next = 300;
            for (; cursor < endOfReplay; cursor = next,
                 next = volume ? Math.Min(endOfReplay, next + 900) : (next / 3600 + 1) * 3600)
            {
                // Keep two sources continuous after the opening pass and preserve
                // both real-account bursts at their original timestamps.
                var spray = Indices(unknownPerKind, cursor, next).Where(index =>
                    volume || index % 78 < 2 && (cursor == 0 || index / 78 % 3 == 0)).Select(index =>
                {
                    int seconds = (int)((long)index * endOfDay / unknownPerKind);
                    int address = index % 78 + 1;
                    if (address == 1 && seconds is >= 14400 and < 16200) address = 2;
                    return (At: At(index, unknownPerKind), Kind: 4625, Name: $"fixture-missing-{index / 78 % 41}",
                        Address: $"192.0.2.{address}", Station: "-");
                });
                var ntlmIndices = Indices(unknownPerKind, cursor, next);
                var ntlm = (volume ? ntlmIndices : ntlmIndices.Take(170)).Select(index =>
                    (At: At(index, unknownPerKind), Kind: 4776, Name: $"fixture-ntlm-missing-{index % 1100}",
                        Address: "-", Station: $"fixture-station-{index % 13}.example.test"));
                var wrongIndices = Indices(realFailures, cursor, next);
                var wrong = (volume ? wrongIndices : wrongIndices.Take(1)).Select(index =>
                    (At: At(index, realFailures), Kind: 4625, Name: $"fixture-real-{index % 1100}",
                        Address: "192.0.2.200", Station: "-")).ToList();
                if (cursor <= 3600 && next > 3621)
                {
                    wrong.AddRange(Enumerable.Range(0, 20).Select(index =>
                        (start.AddSeconds(3600 + index), 4625, "fixture-real-brute", "192.0.2.200", "-")));
                    wrong.Add((start.AddSeconds(3620), 4624, "fixture-real-brute", "192.0.2.200", "-"));
                }
                if (cursor <= 7200 && next > 7230)
                    wrong.AddRange(Enumerable.Range(0, 30).Select(index =>
                        (start.AddSeconds(7200 + index), 4625, $"fixture-real-spray-{index}", "192.0.2.201", "-")));
                if (volume)
                {
                    await Admit(spray, accountId: 0);
                    await Admit(ntlm, accountId: 0);
                }
                else
                {
                    await Admit(spray.Concat(ntlm).OrderBy(row => row.At), accountId: 0);
                }
                await Admit(wrong.OrderBy(row => row.At), accountId: 1);

                var scope = await Scope(worker, ct);
                foreach (string rule in PasswordAttacks.Rules)
                {
                    await PostCollectionPostgres.Sql(worker, "delete from pg_temp.password_replay_job_attempts", ct);
                    int requested = await DetectionProducer.RunPasswordThreshold(worker, scope, rule, start.AddSeconds(next), ct);
                    var queued = await CheckPasswordJobAttempts(worker, requested, completed, ct);
                    await PublishPasswordJobs(runtime, worker, owner, queued, ct);
                    completed.UnionWith(queued);
                }
                if (next / 3600 > cursor / 3600)
                    Console.WriteLine($"{(counted ? "Candidate" : "Reference")} replay published {admitted} events through fixture hour {next / 3600}.");
            }

            var tables = new Dictionary<string, (long Rows, long Bytes)>();
            foreach (string table in new[] { "event_hot", "event_cold_daily", "event_cold_facts", "failed_logon_counts",
                "spray_finding_names", "event_source_representations_v2", "storage_v2_event_identity_allocations" })
            {
                await using var exists = new NpgsqlCommand("select to_regclass(@table) is not null", owner);
                exists.Parameters.AddWithValue("table", "public." + table);
                if (await exists.ExecuteScalarAsync(ct) is not true) { tables.Add(table, (0, 0)); continue; }
                string where = table == "event_hot" ? "where event_kind in (4625,4771,4776)" : "";
                await using var size = new NpgsqlCommand($"""
                    select (select count(*) from public.{table} {where}),coalesce((select sum(pg_total_relation_size(relid))
                        from pg_partition_tree(@table::regclass) where isleaf), pg_total_relation_size(@table::regclass))::bigint
                    """, owner);
                size.Parameters.AddWithValue("table", "public." + table);
                await using var values = await size.ExecuteReaderAsync(ct);
                Assert.True(await values.ReadAsync(ct));
                tables.Add(table, (values.GetInt64(0), values.GetInt64(1)));
                output.WriteLine($"{(counted ? "candidate" : "reference")} {table} {values.GetInt64(0)} rows {values.GetInt64(1)} bytes");
            }

            string[] Totals(IEnumerable<JsonObject> rows, string memberCount) => rows.Select(facts =>
                $"{D.Text(facts["account"])}|{D.Stamp(D.Time(facts["first"]))}|{D.Stamp(D.Time(facts["last_failure"]))}|" +
                $"{facts.Number("attempts")}|{facts.Number(memberCount)}|{facts["password_success"]}").Order(StringComparer.Ordinal).ToArray();
            var sprays = (await Findings(owner, PasswordAttacks.Spray, ct)).Select(row => row.Facts).ToArray();
            // Schema 534 only detects IP sprays. Check the extra workstation findings independently.
            if (counted)
                Assert.Contains(sprays, facts => facts.Text("workstation") == "fixture-station-0.example.test"
                    && facts.Number("account_count") >= new PasswordThresholdPolicy().SprayAccounts);
            return (Totals(sprays.Where(facts => facts["workstation"] is null), "account_count"),
                Totals((await Findings(owner, PasswordAttacks.Brute, ct)).Select(row => row.Facts)
                    .Where(facts => D.Text(facts["account"]).StartsWith("fixture-real-", StringComparison.Ordinal)), "address_count"), tables);

            async Task Admit(IEnumerable<(DateTimeOffset At, int Kind, string Name, string Address, string Station)> batch, int accountId)
            {
                foreach (var packet in batch.Chunk(128))
                {
                    if (ingest is not null)
                    {
                        var events = packet.Select(row => new AdDcImportPerformanceTests.VolumeEvent(
                            row.Kind, row.At, row.Name, row.Address, row.Station, accountId)).ToArray();
                        await ingest.WriteAsync(events, "Security", ct);
                    }
                    else
                    {
                        string sid = accountId == 0 ? "S-1-0-0" : "S-1-5-21-100000001-200000002-300000003-1001";
                        var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                            registered: (fixtureAgent, fixtureAgent, fixtureServer, 1),
                            sequence: ++sequence, packetId: Guid.NewGuid(), firstRecordId: admitted + 1,
                            eventKinds: packet.Select(row => row.Kind).ToArray(),
                            nativeTimestamps: packet.Select(row => D.Stamp(row.At)).ToArray(),
                            nativeAccounts: packet.Select(row => row.Name).ToArray(),
                            nativeAddresses: packet.Select(row => row.Address).ToArray(),
                            nativeWorkstations: packet.Select(row => row.Station).ToArray(),
                            nativeTargetSids: Enumerable.Repeat(sid, packet.Length).ToArray(),
                            nativeFailureSubStatus: accountId == 0 ? "0xc0000064" : "0xc000006a",
                            nativeCredentialStatus: "0xc0000064");
                        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
                    }
                    admitted += packet.Length;
                }
            }
        }

        DateTimeOffset At(int index, int total) => start.AddTicks(TimeSpan.TicksPerDay * index / total);

        static IEnumerable<int> Indices(int total, int from, int to)
        {
            int first = (int)(((long)total * from + endOfDay - 1) / endOfDay);
            int last = (int)(((long)total * to + endOfDay - 1) / endOfDay);
            return Enumerable.Range(first, last - first);
        }
    }

    [Theory]
    [InlineData(false, 0, null, true)]
    [InlineData(false, 1, null, false)]
    [InlineData(false, 20, null, false)]
    [InlineData(true, 20, null, false)]
    [InlineData(true, 20, "fixture-existing", false)]
    [InlineData(true, 20, "fixture-other", false)]
    [InlineData(true, 0, "fixture-other", false)]
    public async Task Brute_force_retained_sample_can_omit_all_real_failures(bool incomplete,
        int realFailures, string? snapshotAccount, bool shouldClose)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.RollbackAfterAsync(534, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-30);
        const string missing = "0xc0000064", wrongPassword = "0xc000006a";
        const string account = "fixture-existing";

        // Establish a history checkpoint so the next pass reads the entire
        // admitted stream, including the opening burst outside its warm window.
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start.AddSeconds(-1),
                eventKinds: [4624]), ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Brute, start.AddSeconds(-1), ct);

        const string realSid = "S-1-5-21-100000001-200000002-300000003-1001";
        int sequence = 2;
        if (incomplete)
            await AdmitBurst(0, 20, missing, "S-1-0-0", sequence++, 2);
        if (realFailures > 0)
            await AdmitBurst(720, realFailures, wrongPassword, realSid, sequence++, 22);
        if (realFailures < 20)
            await AdmitBurst(720 + realFailures, 20 - realFailures, missing, "S-1-0-0", sequence++, 22 + realFailures);
        if (incomplete)
            await AdmitBurst(1440, 40, missing, "S-1-0-0", sequence, 42);

        // Process the history stream before running the live lane or expiry.
        var through = start.AddSeconds(1480);
        await Pass(runtime, worker, scope, PasswordAttacks.Brute, through, ct);
        Assert.Equal(0, await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Brute,
            through, ct, live: true));
        var finding = Assert.Single(await Findings(owner, PasswordAttacks.Brute, ct));
        Assert.Equal(account, finding.Facts.Text("account"));
        Assert.Equal(incomplete ? 80 : 20, finding.Facts.Number("attempts"));
        await using var evidence = new NpgsqlCommand("""
            select f.status, count(*),
                   count(*) filter (where e.outcome->>'SubStatus'='0xc000006a'),
                   count(*) filter (where e.outcome->>'SubStatus'='0xc0000064')
            from public.findings f join public.finding_event_copies337 e on e.finding_id=f.id
            where f.id=@id and e.event_kind=4625
            group by f.id
            """, owner);
        evidence.Parameters.AddWithValue("id", finding.Id);
        await using (var rows = await evidence.ExecuteReaderAsync(ct))
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal("new", rows.GetString(0));
            int copied = incomplete ? 50 : 20;
            int copiedRealFailures = incomplete ? 0 : realFailures;
            Assert.Equal(copied, rows.GetInt64(1));
            Assert.Equal(copiedRealFailures, rows.GetInt64(2));
            Assert.Equal(copied - copiedRealFailures, rows.GetInt64(3));
        }

        await using (var admitted = new NpgsqlCommand("""
            select count(*) from event_hot
            where event_kind=4625 and method#>>'{$principals,TargetUserName}'=@account
              and method#>>'{$principals,TargetUserSid}'='S-1-5-21-100000001-200000002-300000003-1001'
              and outcome->>'SubStatus'='0xc000006a'
            """, owner))
        {
            admitted.Parameters.AddWithValue("account", account);
            Assert.Equal((long)realFailures, await admitted.ExecuteScalarAsync(ct));
        }

        if (snapshotAccount is not null)
        {
            // The first directory collection is after the whole failure stream.
            // The same SID can be present under a new name with no stored former alias.
            await using var snapshot = new NpgsqlCommand("""
                insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,
                    observed_at_utc,bundle_sha256,status,completed_at)
                values(@run,'sli.ad','1',1,'full',@observed,sha256('synthetic-bundle'::bytea),'completed',@completed);
                insert into ad_context_sections(run_id,section_name,status,record_count)
                values(@run,'directory_accounts','complete',1);
                insert into storage_v2_entity_type(value) values('ad_user') on conflict(value) do nothing;
                with entity as (
                    insert into entities_v2(entity_type_id,natural_key,display_name,domain_id,
                        first_seen_utc,last_seen_utc,source_core_sha256)
                    select id,@name,@name,1,@observed,@observed,sha256(convert_to(@name,'UTF8'))
                    from storage_v2_entity_type where value='ad_user'
                    returning id
                )
                insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,
                    normalized_value,first_seen_utc,last_seen_utc,source_run_id)
                select id,1,alias.kind,alias.value,lower(alias.value),@observed,@observed,@run
                from entity
                cross join (values ('sam_account_name',@name),
                    ('object_sid','S-1-5-21-100000001-200000002-300000003-1001')) alias(kind,value)
                """, owner);
            snapshot.Parameters.AddWithValue("run", Guid.NewGuid());
            snapshot.Parameters.AddWithValue("observed", through);
            snapshot.Parameters.AddWithValue("completed", through.AddSeconds(1));
            snapshot.Parameters.AddWithValue("name", snapshotAccount);
            await snapshot.ExecuteNonQueryAsync(ct);
        }

        string upgrade = MigrationDirectory.Read(535).Single(migration => migration.Version == 535).Path;
        await using var status = new NpgsqlCommand(
            "select concat_ws('|',status,status_reason) from public.findings where id=@id", owner);
        status.Parameters.AddWithValue("id", finding.Id);
        string before = Assert.IsType<string>(await status.ExecuteScalarAsync(ct));
        await using var version = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        Assert.Equal(534, Assert.IsType<int>(await version.ExecuteScalarAsync(ct)));
        await fixture.Pg.ApplyFileAsync(upgrade, null, ct);
        Assert.Equal(535, Assert.IsType<int>(await version.ExecuteScalarAsync(ct)));
        Assert.Equal(shouldClose ? "closed|account_does_not_exist" : before, await status.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(upgrade, ".rollback.sql"), null, ct);
        Assert.Equal(534, Assert.IsType<int>(await version.ExecuteScalarAsync(ct)));
        Assert.Equal(before, await status.ExecuteScalarAsync(ct));
        await fixture.AssertNoSqlErrorsAsync(ct);

        async Task AdmitBurst(int second, int count, string subStatus, string sid, int sequence, int firstRecordId)
        {
            var rows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                eventKinds: Enumerable.Repeat(4625, count).ToArray(),
                nativeTimestamps: Enumerable.Range(second, count).Select(i => D.Stamp(start.AddSeconds(i))).ToArray(),
                nativeAccounts: Enumerable.Repeat(account, count).ToArray(),
                nativeTargetSids: Enumerable.Repeat(sid, count).ToArray(), nativeFailureSubStatus: subStatus,
                registered: (ShortEventAdmissionPostgresTests.Agent, ShortEventAdmissionPostgresTests.Agent, 900001, 1),
                packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: firstRecordId);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, rows, ct);
        }
    }

    [Fact]
    public async Task Spray_publishes_130_accounts_and_survives_three_hours_and_restart()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddHours(-4).ToUnixTimeSeconds());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start, eventKinds: [4625]), ct);
        await PasswordFirstBatchPostgresTests.SeedBacklog(owner, ct, total: 30001, spacing: 0.36, accountCount: 130);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000004180',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);

        long finding = 0;
        long attempts = 0;
        double worst = 0;
        int worstPass = 0;
        var passes = new[] { 0, 1 }.Concat(Enumerable.Range(14, 23)).ToArray();
        foreach (int pass in passes)
        {
            // Each new runtime and physical connection reads the durable cursor.
            await using var runtime = Runtime(fixture);
            await using var worker = await runtime.OpenAsync(ct);
            var scope = await Scope(worker, ct);
            var now = pass == 0 ? start.AddSeconds(215.8) : start.AddMinutes(5 * pass);
            var timer = Stopwatch.StartNew();
            await Pass(runtime, worker, scope, PasswordAttacks.Spray, now, ct);
            timer.Stop();
            if (timer.Elapsed.TotalMilliseconds > worst) worstPass = pass;
            worst = Math.Max(worst, timer.Elapsed.TotalMilliseconds);
            var observed = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
            long count = observed.Facts.Number("attempts");
            Assert.True(count > attempts);
            attempts = count;
            if (pass == 0)
            {
                finding = observed.Id;
                Assert.Equal(600, attempts);
                Assert.Equal(130, observed.Facts.Number("account_count"));
                Assert.Equal(20, observed.Facts["accounts"]!.AsArray().Count);
                Assert.Contains("130", Title(observed.Facts, PasswordAttacks.Spray, "en"));
                Assert.Contains("600", Title(observed.Facts, PasswordAttacks.Spray, "ru"));
            }
            Assert.Equal(finding, observed.Id);
            Assert.Equal(50, observed.Evidence);
        }
        Assert.Equal(30001, attempts);
        await using (var evidence = new NpgsqlCommand("select array_agg(event_id order by event_id) from public.finding_event_copies337 where finding_id=@finding", owner))
        {
            evidence.Parameters.AddWithValue("finding", finding);
            Assert.Equal(Enumerable.Range(900001, 10).Concat(Enumerable.Range(929962, 40)).Select(id => (long)id),
                (long[])(await evidence.ExecuteScalarAsync(ct))!);
        }
        output.WriteLine($"Spray: first pass 600 / 130, 3 h total {attempts}, {passes.Length} passes, maximum {worst:F0} ms on pass {worstPass} including publication, one finding after restart and an 11,000-event catch-up.");
        Assert.True(worst < 2000, $"Maximum detection + publication pass: {worst:F0} ms");
        await using var status = new NpgsqlCommand("select state from public.read_password_threshold_status418(array[1::bigint]) where rule_id=@rule", owner);
        status.Parameters.AddWithValue("rule", PasswordAttacks.Spray);
        Assert.Equal("current", await status.ExecuteScalarAsync(ct));
        await using var retired = new NpgsqlCommand("select count(*) from public.semantic_password_checkpoints", owner);
        Assert.Equal(0L, await retired.ExecuteScalarAsync(ct));
        await using var notifications = new NpgsqlCommand("select count(*) from public.notification_outbox where object_kind='semantic_finding' and channel='telegram'", owner);
        Assert.Equal(1L, await notifications.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Flood_opens_five_problems_and_upgrade_preserves_history(bool upgrade)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: upgrade ? 442 : null);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.AddHours(-7).ToUnixTimeSeconds());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start.AddSeconds(-5),
                eventKinds: [4625], nativeAddresses: ["192.0.2.250"]), ct);
        await PostCollectionPostgres.Sql(owner, """
            update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select '00000000-0000-4000-8000-000000004401',id,id,'telegram',true
                from auth_users where username='platform-owner';
            """, ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        foreach (string rule in PasswordAttacks.Rules)
            await Pass(runtime, worker, scope, rule, start, ct);

        var spray = Enumerable.Range(1, 40).SelectMany(address => Enumerable.Range(1, 18)
            .Select(user => (Account: $"spray-user-{user}", Address: $"192.0.2.{address}",
                At: start.AddMinutes(9 * (address - 1)).AddSeconds(user - 1))));
        var brute = new[] { ("ADMIN", "Admin"), ("Administrator", "ADMINISTRATOR"), ("Администратор", "АДМИНИСТРАТОР") }
            .SelectMany(names => Enumerable.Range(1, 20)
            .Select(address => (Account: address % 2 == 0 ? names.Item1 : names.Item2, Address: $"198.51.100.{address}",
                At: start.AddMinutes(350).AddSeconds(address))));
        var attacks = spray.Concat(brute).OrderBy(item => item.At).ToArray();
        var last = attacks[^1].At;
        async Task AttackInput((string Account, string Address, DateTimeOffset At)[] rows, int sequence, int record)
        {
            var input = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                eventKinds: rows.Select(_ => 4625).ToArray(), registered: (agent, agent, 900001, 1),
                packetId: Guid.NewGuid(), sequence: sequence, firstRecordId: record,
                nativeAccounts: rows.Select(row => row.Account).ToArray(),
                nativeAddresses: rows.Select(row => row.Address).ToArray(),
                nativeTimestamps: rows.Select(row => PasswordJson.Stamp(row.At)).ToArray());
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, input, ct);
        }
        await AttackInput(attacks, 2, 101);
        foreach (string rule in PasswordAttacks.Rules)
            await Pass(runtime, worker, scope, rule, last.AddMinutes(1), ct);

        var auditAt = start.AddMinutes(352);
        var audit = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: Enumerable.Repeat(4719, 16).ToArray(), registered: (agent, agent, 900001, 1),
            packetId: Guid.NewGuid(), sequence: 3, firstRecordId: 1001,
            nativeTimestamps: Enumerable.Range(0, 16).Select(i => PasswordJson.Stamp(auditAt.AddSeconds(i))).ToArray(),
            nativeFields: new Dictionary<string, string> {
                ["SubjectUserName"] = "audit-operator", ["SubjectDomainName"] = "example.test",
                ["SubjectUserSid"] = "S-1-5-21-100000001-200000002-300000003-1105",
                ["CategoryId"] = "%%8273", ["SubcategoryId"] = "%%12544",
                ["SubcategoryGuid"] = "{0cce9215-69ae-11d9-bed3-505054503030}", ["AuditPolicyChanges"] = "%%8448"
            });
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, audit, ct);
        var detection = await new DetectionProducer(new(), new()).RunOnceAsync(worker, ct, refreshImport: false);
        Assert.Equal(0, detection.Failed);
        Assert.Equal(16, detection.Jobs);
        await Publish(runtime, worker, detection.Jobs, ct);

        async Task<long> Count(string query)
        {
            await using var command = new NpgsqlCommand(query, owner);
            return (long)(await command.ExecuteScalarAsync(ct))!;
        }
        const string open = "select count(*) from findings where status='new'";
        const string notifications = "select count(*) from notification_outbox where object_kind='semantic_finding' and state='pending' and delivery_reason<>'repeat'";
        const string history = "select count(*) from finding_status_history";
        var later = last.AddMinutes(21);
        Task LaterBurst() => AttackInput(Enumerable.Range(1, 18)
            .Select(i => ($"spray-user-{i}", "192.0.2.1", later.AddSeconds(i))).ToArray(), 4, 2001);
        if (upgrade)
        {
            Assert.Equal(59L, await Count(open));
            await PostCollectionPostgres.Sql(owner, """
                update findings set password_threshold_facts418=password_threshold_facts418-'account_members'-'address_members'
                where password_threshold_facts418 is not null;
                """, ct);
            await PostCollectionPostgres.Sql(owner, """
                with retired as (
                    insert into findings(fingerprint,rule_code,title,severity,confidence,status,first_seen_utc,last_seen_utc,
                        evidence_count,status_reason,repeat_count,closed_at)
                    values('synthetic-closed-440','semantic.qw.password-spray','Reviewed campaign','high',1,'closed',
                        to_jsonb(clock_timestamp()-interval '2 days')#>>'{}',to_jsonb(clock_timestamp()-interval '2 days')#>>'{}',
                        0,'Reviewed before upgrade',0,clock_timestamp()-interval '1 day') returning id
                )
                insert into finding_status_history(finding_id,old_status,new_status,changed_by,note)
                select id,'new','closed','fixture-operator','Reviewed before upgrade' from retired
                """, ct);
            Assert.Equal(442L, await Count("select max(version)::bigint from schema_migrations"));
            await PostCollectionPostgres.Sql(owner, "revoke temporary on database postgres from public", ct);
            long before = await Count(history);
            string path = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/444_detection_campaigns.sql");
            await fixture.Pg.ApplyFileAsync(path, null, ct);
            Assert.Equal(5L, await Count(open));
            Assert.Equal(54L, await Count("select count(*) from findings where status='closed' and status_reason like 'problem_campaign_merged444:%'"));
            Assert.Equal(before + 54, await Count(history));
            Assert.Equal(1L, await Count("""
                select count(*) from finding_status_history h join findings f on f.id=h.finding_id
                where f.fingerprint='synthetic-closed-440' and f.status='closed'
                  and h.changed_by='fixture-operator' and h.note=f.status_reason and h.note='Reviewed before upgrade'
                """));
            await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
            Assert.Equal(59L, await Count(open));
            Assert.Equal(before, await Count(history));
            await fixture.Pg.ApplyFileAsync(path, null, ct);
        }
        else
        {
            Assert.Equal(5L, await Count(notifications));
            Assert.Equal(15L, await Count("""
                select count(*) from notification_outbox o
                join semantic_finding_publications p on p.scenario_id=o.object_id join findings f on f.id=p.finding_id
                where o.delivery_reason='repeat' and o.state='pending' and f.rule_code='semantic.qw.audit-disabled'
                """));
        }
        Assert.Equal(5L, await Count(open));
        Assert.Equal(5L, await Count("select count(*) from public.home_published_findings424(array(select id from findings where status='new'))"));
        Assert.Equal(1L, await Count("select count(*) from findings where status='new' and rule_code='semantic.qw.audit-disabled'"));
        await using (var command = new NpgsqlCommand("""
            select last_seen_utc::timestamptz from findings where status='new' and rule_code='semantic.qw.audit-disabled'
            """, owner))
            Assert.Equal(auditAt.AddSeconds(15).UtcDateTime, await command.ExecuteScalarAsync(ct));
        Assert.Equal(3L, await Count("""
            select count(*) from findings where status='new' and rule_code='semantic.qw.password-brute-force'
            and password_threshold_facts418->>'attempts'='20' and password_threshold_facts418->>'address_count'='20'
            """));
        await using (var command = new NpgsqlCommand("""
            select password_threshold_facts418::text from findings where status='new' and rule_code='semantic.qw.password-spray'
            """, owner))
        {
            var facts = JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)!.AsObject();
            Assert.Equal(40, facts.Number("address_count"));
            Assert.Equal(18, facts.Number("account_count"));
            Assert.Equal(720, facts.Number("attempts"));
            Assert.Equal(start, D.Time(facts["first"]));
            Assert.Equal(last, D.Time(facts["last"]));
            Assert.Contains("40 addresses", Title(facts, PasswordAttacks.Spray, "en"));
            Assert.Contains("40 адресов", Title(facts, PasswordAttacks.Spray, "ru"));
            Assert.Contains("5 h 51 min", Title(facts, PasswordAttacks.Spray, "en", queue: true));
        }

        if (!upgrade)
        {
            await LaterBurst();
            await Pass(runtime, worker, scope, PasswordAttacks.Spray, later.AddMinutes(1), ct);
            Assert.Equal(6L, await Count(notifications));
            Assert.Equal(5L, await Count(open));
            Assert.Equal(1L, await Count("select count(*) from finding_status_history where note='password_campaign_quiet444'"));
            await using var expire = new NpgsqlCommand("select public.expire_password_campaigns444()", worker);
            Assert.Equal(0, await expire.ExecuteScalarAsync(ct));
            await ImportCampaignEvents(fixture, owner, agent, 900001, "dc.example.test", 5, 3001,
                [4624], [later.AddSeconds(18).AddMinutes(20)], ct);
            Assert.Equal(1, await expire.ExecuteScalarAsync(ct));
            Assert.Equal(4L, await Count(open));
        }
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Brute_force_correlates_success_and_4776_without_crossing_subthreshold_counts()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-5);
        var rows = new List<(int Kind, string Account, string Address, int Second)>();
        for (int i = 0; i < 25; i++) rows.Add((4625, "Case-Target", $"192.0.2.{i % 4 + 1}", i));
        rows.Add((4624, "case-target", "192.0.2.4", 25));
        for (int i = 0; i < 20; i++) rows.Add((4776, "fallback", "-", i));
        for (int i = 0; i < 19; i++)
        {
            rows.Add((4625, "sub-threshold", "192.0.2.50", i));
            rows.Add((4776, "sub-threshold", "-", i));
        }
        for (int i = 0; i < 9; i++) rows.Add((4625, $"spray-target-{i}", "192.0.2.51", i));
        var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start,
            eventKinds: rows.Select(r => r.Kind).ToArray(), nativeAccounts: rows.Select(r => r.Account).ToArray(),
            nativeAddresses: rows.Select(r => r.Address).ToArray(), nativeTimestamps: rows.Select(r =>
                start.AddSeconds(r.Second).ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture)).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var detection = await new DetectionProducer(new(), new()).RunOnceAsync(worker, ct, refreshImport: false);
        Assert.Equal(0, detection.Failed);
        Assert.Equal(3, detection.Jobs);
        await Publish(runtime, worker, detection.Jobs, ct);

        var findings = await Findings(owner, PasswordAttacks.Brute, ct);
        Assert.Equal(2, findings.Count);
        var brute = Assert.Single(findings, f => f.Severity == "critical");
        Assert.Equal(25, brute.Facts.Number("attempts"));
        Assert.Equal(4, brute.Facts.Number("address_count"));
        Assert.True(brute.Facts.Flag("password_success"));
        Assert.Contains("25", Title(brute.Facts, PasswordAttacks.Brute, "en"));
        var fallback = Assert.Single(findings, f => f.Severity == "high");
        Assert.Equal(20, fallback.Facts.Number("attempts"));
        Assert.Empty(await Findings(owner, PasswordAttacks.Spray, ct));

        await using var success = new NpgsqlCommand("""
            select f.target, f.source, f.severity, array(
                select c.event_kind from finding_event_copies337 c where c.finding_id=f.id
                order by c.time_created_utc, c.event_id)
            from findings f where f.rule_code=@rule
            """, owner);
        success.Parameters.AddWithValue("rule", "semantic." + PasswordAttacks.Success);
        await using var result = await success.ExecuteReaderAsync(ct);
        Assert.True(await result.ReadAsync(ct));
        Assert.Equal("case-target", result.GetString(0));
        Assert.Equal("192.0.2.4", result.GetString(1));
        Assert.Equal("critical", result.GetString(2));
        Assert.Equal(new[] { 4625, 4624 }, result.GetFieldValue<int[]>(3));
        Assert.False(await result.ReadAsync(ct));
    }

    [Fact]
    public async Task Brute_force_publishes_only_a_success_from_a_failed_address_for_the_same_account()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-5);
        var rows = new List<(int Kind, string Account, string Address)>();
        for (int i = 0; i < 75; i++) rows.Add((4625, "Administrator", i == 12 ? "192.0.2.2" : "192.0.2.1"));
        rows.Add((4624, "administrator@example.test", "192.0.2.3"));
        rows.Add((4624, "administrator@example.test", "192.0.2.2"));
        foreach (string account in new[] { "outside", "System", "fixture-machine$" })
        {
            for (int i = 0; i < 20; i++) rows.Add((4625, account, "192.0.2.4"));
            rows.Add((4624, account, account == "outside" ? "192.0.2.5" : account == "System" ? "" : "192.0.2.4"));
        }
        var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start,
            eventKinds: rows.Select(r => r.Kind).ToArray(), nativeAccounts: rows.Select(r => r.Account).ToArray(),
            nativeAddresses: rows.Select(r => r.Address).ToArray(), nativeTimestamps: rows.Select((_, i) =>
                start.AddSeconds(i).ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture)).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Brute, DateTimeOffset.UtcNow, ct);

        var findings = await Findings(owner, PasswordAttacks.Brute, ct);
        Assert.Equal(3, findings.Count);
        var successful = Assert.Single(findings, problem => problem.Facts.Text("account") == "Administrator");
        Assert.Equal("critical", successful.Severity);
        Assert.True(successful.Facts.Flag("password_success"));
        Assert.All(findings.Where(problem => problem.Id != successful.Id), problem =>
        {
            Assert.Equal("high", problem.Severity);
            Assert.False(problem.Facts.Flag("password_success"));
        });
        await using var evidence = new NpgsqlCommand("""
            select array_agg(event_kind order by time_created_utc) from finding_event_copies337
            where finding_id=@id and method#>>'{$principals,IpAddress}'='192.0.2.2'
            """, owner);
        evidence.Parameters.AddWithValue("id", successful.Id);
        Assert.Equal(new[] { 4625, 4624 }, (int[]) (await evidence.ExecuteScalarAsync(ct))!);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Migration_557_repairs_open_findings_in_pages_and_restores_functions_on_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 548);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddMinutes(-5);
        var rows = Enumerable.Range(0, 63).Select(i => (Kind: i is 20 or 41 or 62 ? 4624 : 4625,
            Account: i < 21 ? "proven" : i < 42 ? "unproven" : "other-account",
            Address: i == 41 ? "192.0.2.2" : "192.0.2.1")).ToArray();
        var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: start,
            eventKinds: rows.Select(r => r.Kind).ToArray(), nativeAccounts: rows.Select(r => r.Account).ToArray(),
            nativeAddresses: rows.Select(r => r.Address).ToArray(), nativeTimestamps: rows.Select((_, i) =>
                start.AddSeconds(i).ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture)).ToArray());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        await PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        await Pass(runtime, worker, await Scope(worker, ct), PasswordAttacks.Brute, DateTimeOffset.UtcNow, ct);
        var findings = await Findings(owner, PasswordAttacks.Brute, ct);
        var proven = Assert.Single(findings, problem => problem.Facts.Text("account") == "proven");
        var unproven = Assert.Single(findings, problem => problem.Facts.Text("account") == "unproven");
        var other = Assert.Single(findings, problem => problem.Facts.Text("account") == "other-account");

        await PostCollectionPostgres.Sql(owner, $"""
            update findings set severity='critical', password_threshold_facts418=
                password_threshold_facts418||jsonb_build_object('password_success',true) where id={unproven.Id};
            update problem_campaign_sources444 set facts=facts||jsonb_build_object('password_success',true)
                where finding_id={unproven.Id};
            update problem_campaign_sources444 set finding_id={unproven.Id} where finding_id={other.Id};
            insert into finding_event_copies337
                select {unproven.Id},event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,
                    method,outcome,fields,source_sha256,evidence_role,note,event_record_id
                from finding_event_copies337 where finding_id={other.Id};
            insert into findings(fingerprint,rule_code,title,severity)
                select 'det34-padding-'||i,'semantic.qw.fixture','Synthetic finding','high' from generate_series(1,256) i;
            """, ct);

        const string definitions = """
            select array_agg(pg_get_functiondef(signature) order by signature)
            from unnest(array[
                'public.password_campaign_stored_facts535(bigint,boolean)'::regprocedure,
                'public.publish_password_threshold_facts418(bigint,uuid)'::regprocedure,
                'public.read_password_threshold_events517(jsonb,text,timestamptz,timestamptz,bigint,timestamptz,bigint,integer)'::regprocedure,
                'public.refresh_problem_queue_rows543(bigint[])'::regprocedure]) original(signature)
            """;
        await using var definition = new NpgsqlCommand(definitions, owner);
        var original = (string[]) (await definition.ExecuteScalarAsync(ct))!;
        string path = MigrationDirectory.Read(557).Single(item => item.Version == 557).Path;
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await using var merged = new NpgsqlCommand("select password_campaign_facts444(@id,false)->>'password_success'", owner);
        merged.Parameters.AddWithValue("id", unproven.Id);
        Assert.Equal("false", (string?) await merged.ExecuteScalarAsync(ct));
        await using var repair = new NpgsqlCommand("select public.repair_password_success557()", worker);
        Assert.Equal(256L, (long) (await repair.ExecuteScalarAsync(ct))!);
        Assert.Equal(3L, (long) (await repair.ExecuteScalarAsync(ct))!);
        Assert.Equal(0L, (long) (await repair.ExecuteScalarAsync(ct))!);

        findings = await Findings(owner, PasswordAttacks.Brute, ct);
        Assert.True(Assert.Single(findings, problem => problem.Id == proven.Id).Facts.Flag("password_success"));
        var repaired = Assert.Single(findings, problem => problem.Id == unproven.Id);
        Assert.Equal("high", repaired.Severity);
        Assert.False(repaired.Facts.Flag("password_success"));
        await using var queue = new NpgsqlCommand("select filter_severity from problem_queue_rows where id=@id", owner);
        queue.Parameters.AddWithValue("id", unproven.Id);
        Assert.Equal("high", (string?) await queue.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(original, (string[]) (await definition.ExecuteScalarAsync(ct))!);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Migration_559_allows_password_success_repair_and_restores_prior_grants(bool legacyOwner)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 558);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            create role fixture_migration login noinherit;
            create role "fixture-findings-owner" nologin;
            grant adlog_storage_owner to fixture_migration;
            grant connect on database postgres to fixture_migration;
            grant usage on schema public to fixture_migration, "fixture-findings-owner";
            grant select on public.schema_migrations to fixture_migration;
            """, ct);
        await PostCollectionPostgres.Sql(owner, legacyOwner ? """
            alter table public.findings owner to "fixture-findings-owner";
            grant "fixture-findings-owner" to fixture_migration with set false;
            revoke update(severity,updated_at,password_threshold_facts418) on public.findings from adlog_storage_owner;
            """ : """
            alter table public.findings owner to fixture_migration;
            revoke update(updated_at) on public.findings from adlog_storage_owner;
            """, ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into public.findings(fingerprint,rule_code,title,severity,updated_at,password_threshold_facts418)
            values ('repair-grants-fixture','semantic.qw.password-brute-force','Synthetic finding','critical',
                '2026-11-01 00:00 UTC','{"account":"fixture","password_success":true}');
            update public.password_success_repair557
            set end_id=(select id from public.findings where fingerprint='repair-grants-fixture');
            """, ct);

        string path = MigrationDirectory.Read(559).Single(item => item.Version == 559).Path;
        await using var version = new NpgsqlCommand("select max(version) from public.schema_migrations", owner);
        await using var privileges = new NpgsqlCommand("""
            select array(
                select has_column_privilege('adlog_storage_owner','public.findings',col,'UPDATE')
                from unnest(array['severity','updated_at','password_threshold_facts418']) as cols(col))
            """, owner);
        bool[] prior = [!legacyOwner, false, !legacyOwner];
        Assert.Equal(558, await version.ExecuteScalarAsync(ct));
        Assert.Equal(prior, (bool[])(await privileges.ExecuteScalarAsync(ct))!);
        if (legacyOwner) {
            var error = await Assert.ThrowsAsync<InvalidOperationException>(
                () => fixture.Pg.ApplyFileAsync(path, "fixture_migration", ct));
            Assert.Contains("password_success_grants559_findings_owner_required", error.Message);
            Assert.Equal(558, await version.ExecuteScalarAsync(ct));
            Assert.Equal(prior, (bool[])(await privileges.ExecuteScalarAsync(ct))!);
            await PostCollectionPostgres.Sql(owner, """grant "fixture-findings-owner" to fixture_migration with set true""", ct);
        }

        await fixture.Pg.ApplyFileAsync(path, "fixture_migration", ct);
        Assert.Equal(559, await version.ExecuteScalarAsync(ct));
        Assert.Equal(new[] { true, true, true }, (bool[])(await privileges.ExecuteScalarAsync(ct))!);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        await using var repair = new NpgsqlCommand("select public.repair_password_success557()", worker);
        Assert.Equal(1L, await repair.ExecuteScalarAsync(ct));
        await using var finding = new NpgsqlCommand("""
            select severity='high' and updated_at>'2026-11-01 00:00 UTC'
                and password_threshold_facts418='{"account":"fixture","password_success":false}'::jsonb
            from public.findings where fingerprint='repair-grants-fixture'
            """, owner);
        Assert.Equal(true, await finding.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), "fixture_migration", ct);
        Assert.Equal(558, await version.ExecuteScalarAsync(ct));
        Assert.Equal(prior, (bool[])(await privileges.ExecuteScalarAsync(ct))!);
        await fixture.Pg.ApplyFileAsync(path, "fixture_migration", ct);
        Assert.Equal(559, await version.ExecuteScalarAsync(ct));
        Assert.Equal(new[] { true, true, true }, (bool[])(await privileges.ExecuteScalarAsync(ct))!);
        output.WriteLine($"{(legacyOwner ? "Legacy" : "Fresh")} owner: 558 -> 559, worker repaired severity, updated_at and password_threshold_facts418, rollback restored prior grants, and 559 reapplied.");
    }

    private static string Title(JsonObject facts, string rule, string locale, bool queue = false) => ProblemJson.Text(ProblemPresentation.RuleMessage(
        new() { ["rule_code"] = "semantic." + rule, ["presentation_facts"] = facts.DeepClone() }, "title", locale, queueTitle: queue)["text"]);

    internal static PasswordProducerRuntime Runtime(SqlPostgresFixture fixture) => PasswordProducerRuntime.Create(
        name => name == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
        _ => throw new InvalidOperationException());

    internal static async Task<PasswordScope> Scope(NpgsqlConnection db, CancellationToken ct, string sourceInstance = "")
    {
        await using var source = new NpgsqlCommand("""
            select source::text from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'
                and (@instance='' or source#>>'{scope,source_instance_id}'=@instance)
            """, db);
        source.Parameters.AddWithValue("instance", sourceInstance);
        return PasswordScope.Read(JsonNode.Parse((string)(await source.ExecuteScalarAsync(ct))!)!["scope"]);
    }

    internal static async Task Pass(PasswordProducerRuntime runtime, NpgsqlConnection worker, PasswordScope scope, string rule, DateTimeOffset now, CancellationToken ct)
    {
        int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, rule, now, ct);
        await Publish(runtime, worker, jobs, ct);
    }

    private static async Task<(Guid Id, string Rule)[]> QueuedPasswordJobs(NpgsqlConnection db, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            select job.job_id,signal.document_json->>'rule_id'
            from public.semantic_risk_evaluation_jobs job
            join public.semantic_qw_signals signal on signal.signal_id=job.qw_signal_id
            where job.evaluation_status='queued'
              and signal.document_json->>'rule_id' in ('qw.password-brute-force','qw.password-spray','qw.password-success')
            order by job.job_id
            """, db);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var jobs = new List<(Guid, string)>();
        while (await reader.ReadAsync(ct)) jobs.Add((reader.GetGuid(0), reader.GetString(1)));
        return jobs.ToArray();
    }

    private static async Task CapturePasswordJobAttempts(NpgsqlConnection owner, NpgsqlConnection worker, CancellationToken ct)
    {
        await PostCollectionPostgres.Sql(worker, """
            create temporary table password_replay_job_attempts(
                job_id uuid, idempotency_key bytea, qw_signal_id text, policy_id text,
                policy_version int, source_kind text, source_reference text, evaluation_mode text)
            """, ct);
        await PostCollectionPostgres.Sql(owner, """
            create function public.test_capture_password_job_attempt() returns trigger
            language plpgsql set search_path=pg_catalog,pg_temp as $$
            begin
                if to_regclass('pg_temp.password_replay_job_attempts') is not null then
                    insert into pg_temp.password_replay_job_attempts values(
                        new.job_id,new.idempotency_key,new.qw_signal_id,new.policy_id,
                        new.policy_version,new.source_kind,new.source_reference,new.evaluation_mode);
                end if;
                return new;
            end $$;
            create trigger test_capture_password_job_attempt before insert on public.semantic_risk_evaluation_jobs
                for each row execute function public.test_capture_password_job_attempt()
            """, ct);
    }

    private static async Task<Guid[]> CheckPasswordJobAttempts(NpgsqlConnection worker, int requested,
        HashSet<Guid> previouslyCompleted, CancellationToken ct)
    {
        // The fixture trigger observes the submitted identity before ON CONFLICT can suppress an insert.
        await using var command = new NpgsqlCommand("""
            select attempt.job_id,attempt.qw_signal_id,job.evaluation_status,signal.document_json::text
            from pg_temp.password_replay_job_attempts attempt
            left join public.semantic_risk_evaluation_jobs job on job.job_id=attempt.job_id
                and job.idempotency_key=attempt.idempotency_key and job.qw_signal_id=attempt.qw_signal_id
                and job.policy_id=attempt.policy_id and job.policy_version=attempt.policy_version
                and job.source_kind=attempt.source_kind and job.source_reference=attempt.source_reference
                and job.evaluation_mode=attempt.evaluation_mode
            left join public.semantic_qw_signals signal on signal.signal_id=job.qw_signal_id
            """, worker);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var queued = new HashSet<Guid>();
        int observed = 0;
        while (await reader.ReadAsync(ct))
        {
            observed++;
            var job = reader.GetGuid(0);
            Assert.True(!reader.IsDBNull(2) && !reader.IsDBNull(3), $"Attempted password job {job} has no matching stored identity or signal.");
            Assert.Equal(reader.GetString(1), DetectionSignal.Id(JsonNode.Parse(reader.GetString(3))!.AsObject()));
            var status = reader.GetString(2);
            if (status == "queued") queued.Add(job);
            else
            {
                Assert.Equal("completed", status);
                Assert.Contains(job, previouslyCompleted);
            }
        }
        Assert.Equal(requested, observed);
        return queued.Order().ToArray();
    }

    private static async Task PublishPasswordJobs(PasswordProducerRuntime runtime, NpgsqlConnection worker,
        NpgsqlConnection owner, Guid[] expected, CancellationToken ct)
    {
        await Publish(runtime, worker, expected.Length, ct);
        if (expected.Length == 0) return;
        await using var command = new NpgsqlCommand("""
            select array(select job_id from public.semantic_risk_evaluation_jobs
                where job_id=any(@ids) and evaluation_status='completed' order by job_id)
            """, owner);
        command.Parameters.AddWithValue("ids", expected);
        Assert.Equal(expected.Order(), (Guid[])(await command.ExecuteScalarAsync(ct))!);
    }

    private static async Task Publish(PasswordProducerRuntime runtime, NpgsqlConnection worker, int jobs, CancellationToken ct)
    {
        var production = new SemanticProduction(runtime, new(true, true, false, true, false, false), SemanticRuntimeSettings.FindingsMode, 16);
        int completed = 0;
        do
        {
            var result = await production.ProcessRisk(worker, ct);
            if (result.Number("failed") != 0)
            {
                await using var error = new NpgsqlCommand("select last_error_detail from semantic_risk_evaluation_jobs where evaluation_status='failed' order by updated_at desc limit 1", worker);
                Assert.Fail($"Threshold risk publication failed: {await error.ExecuteScalarAsync(ct)}");
            }
            completed += (int)result.Number("completed");
            if (result.Number("completed") == 0) break;
        } while (completed < jobs);
        Assert.Equal(jobs, completed);
    }

    private static async Task<List<(long Id, string Severity, int Evidence, JsonObject Facts)>> Findings(NpgsqlConnection db, string rule, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("select id,severity,evidence_count,public.password_problem_facts395(id,rule_code)::text from findings where rule_code=@rule", db);
        command.Parameters.AddWithValue("rule", "semantic." + rule);
        await using var rows = await command.ExecuteReaderAsync(ct);
        var result = new List<(long, string, int, JsonObject)>();
        while (await rows.ReadAsync(ct)) result.Add((rows.GetInt64(0), rows.GetString(1), rows.GetInt32(2), JsonNode.Parse(rows.GetString(3))!.AsObject()));
        return result;
    }
}
