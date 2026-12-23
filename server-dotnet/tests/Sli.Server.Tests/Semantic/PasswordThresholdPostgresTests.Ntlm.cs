using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed partial class PasswordThresholdPostgresTests
{
    private static readonly PasswordScope NtlmScope = new("00000000-0000-0000-0000-000000000001",
        "sli.windows.ad-dc", "synthetic", "generation", "");
    private static readonly DateTimeOffset NtlmStart = DateTimeOffset.Parse("2026-12-01T00:00:00Z", CultureInfo.InvariantCulture);

    private static DetectionRow Validation(int id, int minutes, string account, string host = "WS-01",
        string status = "0xc000006a", int domain = 1, string? ip = null) => new(
        new(NtlmScope, "core_event", id.ToString(CultureInfo.InvariantCulture), new string('a', 64)),
        NtlmStart.AddMinutes(minutes), ip is null ? 4776 : 4625,
        Fields: new() { ["TargetUserName"] = account, [ip is null ? "Workstation" : "WorkstationName"] = host,
            ["IpAddress"] = ip, ["Status"] = status, ["domain_id"] = domain });

    private static JsonObject[] Detect(params DetectionRow[] rows) =>
        PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Spray, new(3, 3), rows, 0,
            new Dictionary<string, PasswordAttacks.Episode>(), rows.Max(r => r.At)).ToArray();

    [Theory]
    [InlineData(12, "0xC000006A")]
    [InlineData(10, "0xC000006A")]
    [InlineData(10, "3221225578")]
    [InlineData(12, "-1073741718")]
    [InlineData(10, "-1073741724")]
    public void Ntlm_default_window_reports_every_distinct_account_at_and_above_threshold(int count, string status)
    {
        var policy = new PasswordThresholdPolicy();
        var rows = Enumerable.Range(1, count).Select(i =>
            Validation(i, 0, $"fixture-{i}", status: status) with { At = NtlmStart.AddSeconds(i * 10) }).ToArray();
        JsonObject[] Evaluate(DetectionRow[] input) => PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Spray,
            policy, input, 0, new Dictionary<string, PasswordAttacks.Episode>(), rows[^1].At).ToArray();

        Assert.Empty(Evaluate(rows[..(policy.SprayAccounts - 1)]));
        var signal = Assert.Single(Evaluate(rows));
        var facts = PasswordAttacks.Validate(signal);
        Assert.Equal("medium", signal.Text("effective_severity"));
        Assert.Equal("WS-01", facts.Text("workstation"));
        Assert.Equal(count, facts.Number("account_count"));
        Assert.Equal(rows.Select(r => r.Get("TargetUserName")).Order(StringComparer.Ordinal),
            facts["accounts"]!.AsArray().Select(D.Text).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Ntlm_fast_spray_folds_station_and_account_and_attaches_a_correlated_address()
    {
        var signal = Assert.Single(Detect(Validation(1, 0, "a"), Validation(2, 1, "A", " ws-01 "),
            Validation(3, 4, "b", "Ws-01", "0xC0000064"), Validation(4, 10, "c"),
            Validation(5, 4, "b", "ws-01", ip: "192.0.2.5"), Validation(6, 3, "c", "WS-02", ip: "192.0.2.6")));
        var facts = PasswordAttacks.Validate(signal);
        Assert.Equal("medium", signal.Text("effective_severity"));
        Assert.Equal("WS-01", facts.Text("workstation"));
        Assert.Equal("192.0.2.5", facts.Text("source"));
        Assert.Equal(3, facts.Number("account_count"));
        Assert.Equal(4, facts.Number("attempts"));
    }

    [Fact]
    public void Ntlm_slow_spray_observes_rolling_day_and_attempt_cap()
    {
        var a = Validation(1, 0, "a");
        var b = Validation(2, 600, "b");
        var c = Validation(3, 1440, "c");
        var facts = PasswordAttacks.Validate(Assert.Single(Detect(a, b, c)));
        Assert.Null(facts["source"]);
        Assert.Equal(3, facts.Number("attempts"));
        Assert.Empty(Detect(a, b, Validation(3, 1441, "c")));
        Assert.Empty(Detect(a, b, c, Validation(4, 30, "A"), Validation(5, 60, "a")));
        Assert.Empty(Detect(a, b, Validation(3, 600, "c", domain: 2), Validation(4, 601, "c", "other")));
    }

    [Fact]
    public void Ntlm_typos_unrelated_statuses_and_unidentified_stations_do_not_qualify()
    {
        Assert.Empty(Detect(Validation(1, 0, "a"), Validation(2, 1, "A"), Validation(3, 2, "a"),
            Validation(4, 3, "b", status: "0x0"), Validation(5, 4, "c", status: "0xc0000072"),
            Validation(6, 5, "b", "-"), Validation(7, 6, "c", " "),
            Validation(8, 7, "b", status: "0x1c000006a"), Validation(9, 8, "c", status: "-5368709014")));
    }

    [Fact]
    public void Ntlm_requires_a_later_success_for_the_same_station_domain_and_failed_account()
    {
        DetectionRow[] attempts = [Validation(1, 0, "a", status: "0x0"), Validation(2, 1, "a"),
            Validation(3, 2, "b"), Validation(4, 3, "c"), Validation(5, 4, "other", status: "0x0"),
            Validation(6, 5, "a", "WS-02", "0x0")];
        Assert.Equal("medium", Assert.Single(Detect(attempts)).Text("effective_severity"));
        var elevated = Assert.Single(Detect([..attempts, Validation(7, 6, "A", status: "0x0")]));
        Assert.True(PasswordAttacks.Validate(elevated).Flag("password_success"));
        Assert.Equal("high", elevated.Text("effective_severity"));
    }

    [Fact]
    public void Ntlm_pairs_merge_into_the_IP_spray_without_counting_each_attempt_twice()
    {
        var events = Enumerable.Range(1, 3).SelectMany(i => new[] { Validation(i, i, $"fixture-{i}"),
            Validation(i + 3, i, $"fixture-{i}", " ws-01 ", ip: "192.0.2.5") }).ToArray();
        var signal = Assert.Single(Detect(events));
        var facts = PasswordAttacks.Validate(signal);
        Assert.Equal("192.0.2.5", facts.Text("source"));
        Assert.Equal(3, facts.Number("attempts"));
        Assert.Contains(signal["evidence_refs"]!.AsArray(), r => r!["native_id"]!.ToString() == "1");
    }

    [Fact]
    public void Ntlm_late_4625_spray_enriches_the_existing_workstation_episode()
    {
        var validations = Enumerable.Range(1, 3).Select(i => Validation(i, i, $"fixture-{i}")).ToArray();
        var initial = Assert.Single(Detect(validations));
        var active = new Dictionary<string, PasswordAttacks.Episode>
        {
            [initial.Text("entity_key")!] = PasswordAttacks.Episode.Read(initial.Text("episode_key")!, PasswordAttacks.Validate(initial))
        };
        var events = validations.Concat(Enumerable.Range(1, 3)
            .Select(i => Validation(i + 3, i, $"fixture-{i}", ip: "192.0.2.8"))).ToArray();
        var update = Assert.Single(PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Spray, new(3, 3),
            events, 3, active, NtlmStart.AddMinutes(4)));
        Assert.Equal(initial.Text("episode_key"), update.Text("episode_key"));
        var facts = PasswordAttacks.Validate(update);
        Assert.Equal("192.0.2.8", facts.Text("source"));
        Assert.Equal(3, facts.Number("attempts"));
    }

    [Fact]
    public void A_spray_over_60000_names_from_one_address_stays_within_the_signal_limit()
    {
        var active = new Dictionary<string, PasswordAttacks.Episode>();
        JsonObject? state = null, facts = null;
        foreach (var batch in Enumerable.Range(1, 60000).Chunk(30000))
        {
            var rows = batch.Select(i => Validation(i, 0, $"attacked-account-{i}", ip: "203.0.113.7") with
                { At = NtlmStart.AddMilliseconds(i * 50) }).ToArray();
            JsonObject? owner = null;
            var signal = Assert.Single(PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Spray, new(),
                rows, batch[0] - 1, active, rows[^1].At, saveState: (key, full) => (owner, state) = (key, full)));
            facts = PasswordAttacks.Validate(signal);
            Assert.InRange(PasswordJson.SpacedSize(signal), 1, 524288);
            Assert.Same(signal, owner);
            active[signal.Text("entity_key")!] = PasswordAttacks.Episode.Read(signal.Text("episode_key")!, state!);
        }
        Assert.Equal(60000, facts!.Number("attempts"));
        Assert.Equal(60000, facts.Number("account_count"));
        var members = facts["account_members"]!.AsArray();
        Assert.InRange(members.Count, 1000, 59999);
        Assert.Equal("attacked-account-60000", members[0]!.ToString());
        Assert.Equal(60000, state!["account_members"]!.AsArray().Count);
        Assert.Equal(60000, state["account_attempts"]!.AsArray().Count);
        Assert.Equal(60000, state["account_first_seen"]!.AsArray().Count);
    }

    [Fact]
    public void Guessing_from_30000_addresses_stays_within_the_signal_limit()
    {
        var rows = Enumerable.Range(1, 30000).Select(i => Validation(i, 0, "attacked", ip: $"2001:db8:aaaa:bbbb:cccc:dddd:{i:x}:1") with
            { At = NtlmStart.AddMilliseconds(i * 10) }).ToArray();
        JsonObject? state = null;
        var signal = Assert.Single(PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Brute, new(), rows, 0,
            new Dictionary<string, PasswordAttacks.Episode>(), rows[^1].At, saveState: (_, full) => state = full));
        var facts = PasswordAttacks.Validate(signal);
        Assert.InRange(PasswordJson.SpacedSize(signal), 1, 524288);
        Assert.Equal(30000, facts.Number("address_count"));
        Assert.Equal(30000, state!["address_members"]!.AsArray().Count);
    }

    [Fact]
    public void A_finished_attack_does_not_widen_a_later_live_pass()
    {
        static DateTimeOffset At(string value) => DateTimeOffset.Parse(value, CultureInfo.InvariantCulture);
        (DateTimeOffset, DateTimeOffset)[] live = [(At("2026-12-22T05:45:00Z"), At("2026-12-22T06:00:00Z"))];
        var finished = (At("2026-12-18T03:53:55Z"), At("2026-12-19T16:37:55Z"));
        var continued = (At("2026-12-20T03:00:00Z"), At("2026-12-21T05:46:00Z"));
        Assert.Equal([continued], DetectionProducer.ReachableEpisodes(live, [finished, continued]));

        // A history pass that has not reached the attack yet leaves it for later as well.
        (DateTimeOffset, DateTimeOffset)[] history = [(At("2026-12-16T00:00:00Z"), At("2026-12-16T01:00:00Z")),
            (At("2026-12-16T09:00:00Z"), At("2026-12-16T10:00:00Z"))];
        var next = (At("2026-12-17T09:00:00Z"), At("2026-12-17T11:00:00Z"));
        Assert.Equal([next], DetectionProducer.ReachableEpisodes(history, [finished, next]));
    }

    [Fact]
    public void A_small_spray_keeps_every_member_in_the_signal()
    {
        var rows = Enumerable.Range(1, 300).Select(i => Validation(i, 0, $"fixture-{i}", ip: "203.0.113.7") with
            { At = NtlmStart.AddSeconds(i) }).ToArray();
        bool saved = false;
        var signal = Assert.Single(PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Spray, new(), rows, 0,
            new Dictionary<string, PasswordAttacks.Episode>(), rows[^1].At, saveState: (_, _) => saved = true));
        Assert.Equal(300, PasswordAttacks.Validate(signal)["account_members"]!.AsArray().Count);
        Assert.False(saved);
    }

    [Fact]
    public void Ntlm_hour_at_40000_validations_keeps_exact_totals_across_pages()
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var active = new Dictionary<string, PasswordAttacks.Episode>();
        JsonObject? last = null;
        foreach (var batch in Enumerable.Range(1, 40000).Chunk(8000))
        {
            var rows = batch.Select(i => Validation(i, (i - 1) * 60 / 40000, $"fixture-{i % 1100}")).ToArray();
            JsonObject? saved = null;
            var signal = Assert.Single(PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Spray, new(),
                rows, batch[0] - 1, active, rows[^1].At, saveState: (_, state) => saved = state));
            last = PasswordAttacks.Validate(signal);
            active[signal.Text("entity_key")!] = PasswordAttacks.Episode.Read(signal.Text("episode_key")!, saved ?? last);
        }
        Assert.Equal(40000, last.Number("attempts"));
        Assert.Equal(1100, last.Number("account_count"));
        output.WriteLine($"40,000 validations, 1,100 accounts in {clock.Elapsed.TotalSeconds:F3} s.");
    }

    [Theory]
    [InlineData("0xC000006A")]
    [InlineData("-1073741718")]
    public async Task Ntlm_window_from_native_validations_publishes_one_workstation_problem(string status)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var accounts = Enumerable.Range(1, 12).Select(i => $"fixture-{i}").ToArray();
        var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
            eventKinds: accounts.Select(_ => 4776).ToArray(), nativeAccounts: accounts,
            nativeTimestamps: accounts.Select((_, i) => now.UtcDateTime.AddSeconds(-120 + 10 * i)
                .ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture)).ToArray(),
            nativeWorkstations: accounts.Select(_ => "WS-01").ToArray(),
            nativeAddresses: accounts.Select(_ => "-").ToArray(), nativeCredentialStatus: status);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await using (var read = new NpgsqlCommand("""
            select fields::text from public.read_password_threshold_events539(
                @scope::jsonb,'qw.password-spray',false,@start,@start,0,@now,9223372036854775807,8192)
            """, worker))
        {
            read.Parameters.AddWithValue("scope", scope.Document.ToJsonString());
            read.Parameters.AddWithValue("start", now.AddMinutes(-10));
            read.Parameters.AddWithValue("now", now);
            await using var reader = await read.ExecuteReaderAsync(ct);
            int seen = 0;
            while (await reader.ReadAsync(ct))
            {
                var fields = JsonNode.Parse(reader.GetString(0))!;
                Assert.Equal("WS-01", fields.Text("Workstation"));
                Assert.Equal(status, fields.Text("Status"));
                Assert.Equal(accounts[seen++], fields.Text("TargetUserName"));
            }
            Assert.Equal(accounts.Length, seen);
        }
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, now, ct);
        var finding = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal("medium", finding.Severity);
        Assert.Equal("WS-01", finding.Facts.Text("workstation"));
        Assert.Equal(accounts.Length, finding.Facts.Number("account_count"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Ntlm_compact_and_full_events_publish_one_workstation_row_and_upgrade_on_success()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = DateTimeOffset.UtcNow.AddHours(-12);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        async Task Import(int sequence, int index, int count, string status, DateTimeOffset at)
        {
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: 20 * sequence, eventKinds: Enumerable.Repeat(4776, count).ToArray(),
                nativeAccounts: Enumerable.Range(index, count).Select(i => $"fixture-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat(sequence == 1 ? "WS-01" : " ws-01 ", count).ToArray(),
                nativeAddresses: Enumerable.Repeat("-", count).ToArray(),
                nativeTargetSids: status == "0xc0000064" ? Enumerable.Repeat("S-1-0-0", count).ToArray() : null,
                nativeCredentialStatus: status, occurredAt: at);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(1, 1, 5, "0xc000006a", start);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddMinutes(1), ct);
        Assert.Empty(await Findings(owner, PasswordAttacks.Spray, ct));
        await Import(2, 6, 5, "0xc0000064", start.AddHours(10));
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddHours(10).AddMinutes(1), ct);
        var finding = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal("medium", finding.Severity);
        Assert.Equal(10, finding.Facts.Number("account_count"));
        Assert.Null(finding.Facts["source"]);
        var queue = ProblemPresentation.Finding(new JsonObject { ["rule_code"] = "semantic.qw.password-spray",
            ["deferred_until"] = null, ["status"] = "new", ["severity"] = finding.Severity, ["presentation_facts"] = finding.Facts.DeepClone() },
            ProblemLifecycleTests.Access("security.queue"), "ru", queue: true);
        output.WriteLine($"{queue["severity"]} | {queue["title_text"]} | {queue["queue_fact"]}");
        Assert.Equal("Перебор учётных записей через NTLM с компьютера WS-01", queue.Text("title_text"));
        Assert.Equal("Учётных записей: 10 · Попыток: 10 · Компьютер: WS-01", queue.Text("queue_fact"));
        Assert.Equal("NTLM password spraying from WS-01", Title(finding.Facts, PasswordAttacks.Spray, "en"));
        await Import(3, 1, 1, "0x0", start.AddHours(11));
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddHours(11).AddMinutes(1), ct);
        var elevated = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        Assert.Equal(finding.Id, elevated.Id);
        Assert.Equal("high", elevated.Severity);
        Assert.True(elevated.Facts.Flag("password_success"));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Migration_620_applies_to_the_previous_maximum_and_restores_the_reader_on_rollback()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        int prior = MigrationDirectory.Read().Where(m => m.Version < 620).Max(m => m.Version);
        await fixture.StartAsync(ct, throughVersion: prior);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        string migration = MigrationDirectory.Read(620).Single(m => m.Version == 620).Path;
        await using var probe = new NpgsqlCommand("select to_regprocedure('public.ntlm_history620(jsonb,text[],timestamptz,timestamptz,bigint,boolean,text[],bigint)') is not null", owner);
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(true, await probe.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(false, await probe.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(true, await probe.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData("0x0", 10)]
    [InlineData(null, 10)]
    [InlineData("0xc000006a", 19)]
    public async Task Ntlm_live_continuity_depends_on_the_first_new_failure(string? status, int expected)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-4));
        var agent = ShortEventAdmissionPostgresTests.Agent;
        int sequence = 0;
        async Task Import(int minute, int index, int count, string status = "0xc000006a")
        {
            sequence++;
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: 20 * sequence, eventKinds: Enumerable.Repeat(4776, count).ToArray(),
                nativeAccounts: Enumerable.Range(index, count).Select(i => $"fixture-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", count).ToArray(),
                nativeAddresses: Enumerable.Repeat("-", count).ToArray(),
                nativeCredentialStatus: status, occurredAt: start.AddMinutes(minute));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(0, 1, 10);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        // Admit the policy before the live lane sees its first event.
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(-1), ct);
        async Task Check(DateTimeOffset at, int attempts)
        {
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray, at, ct, live: true);
            await Publish(runtime, worker, jobs, ct);
            var facts = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct)).Facts;
            Assert.Equal(start, D.Time(facts["first"]));
            Assert.Equal(attempts, facts.Number("attempts"));
            Assert.Equal(attempts, facts.Number("account_count"));
        }
        await Check(start.AddMinutes(1), 10);
        // Leave history behind and process both sides of the boundary in one live pass.
        if (status is not null) await Import(1439, 11, 1, status);
        await Import(1441, 12, 8);
        await Check(start.AddMinutes(1442), expected);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Long_ntlm_live_counts_survive_a_day_and_history_catchup(bool burst, bool history)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-4));
        var agent = ShortEventAdmissionPostgresTests.Agent;
        int sequence = 0;
        async Task Import(int hour, int index, int count)
        {
            sequence++;
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: 20 * sequence, eventKinds: Enumerable.Repeat(4776, count).ToArray(),
                nativeAccounts: Enumerable.Range(index, count).Select(i => $"fixture-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", count).ToArray(),
                nativeAddresses: Enumerable.Repeat("-", count).ToArray(),
                nativeCredentialStatus: "0xc000006a", occurredAt: start.AddHours(hour));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(0, 1, 10);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        // Admit the policy before the live lane sees its first event.
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(-1), ct);
        async Task<JsonObject> Check(int hour, int attempts, int accounts, bool live = true)
        {
            int jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
                start.AddHours(hour).AddMinutes(1), ct, live);
            // History may resubmit a signal the live lane has already published.
            await Publish(runtime, worker, live ? jobs : (await QueuedPasswordJobs(owner, ct)).Length, ct);
            var facts = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct)).Facts;
            Assert.Equal(start, D.Time(facts["first"]));
            Assert.Equal(attempts, facts.Number("attempts"));
            Assert.Equal(accounts, facts.Number("account_count"));
            return facts;
        }
        await Check(0, 10, 10);
        if (history) await Check(0, 10, 10, false);
        await Import(15, 11, 1);
        await Check(15, 11, 11);
        if (history) await Check(15, 11, 11, false);
        await Import(30, burst ? 3 : 12, burst ? 10 : 1);
        var last = await Check(30, burst ? 21 : 12, 12);
        if (history)
        {
            await Import(42, 13, 1);
            await Check(42, 13, 13);
            await Import(46, 14, 1);
            await Check(46, 14, 14);
            await Check(46, 14, 14, false);
        }
        else if (!burst)
        {
            await Import(63, 21, 8);
            var unchanged = await Check(63, 12, 12);
            Assert.Equal(last.Text("last"), unchanged.Text("last"));
            await Import(64, 29, 2);
            var jobs = await DetectionProducer.RunPasswordThreshold(worker, scope, PasswordAttacks.Spray,
                start.AddHours(64).AddMinutes(1), ct, live: true);
            await Publish(runtime, worker, jobs, ct);
            var wave = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct), f => D.Time(f.Facts["first"]) == start.AddHours(63));
            Assert.Equal(10, wave.Facts.Number("attempts"));
        }

        async Task<long> Openings(DateTimeOffset through, PasswordScope? other = null)
        {
            await using var read = new NpgsqlCommand("select count(*) from public.read_ntlm_openings716(@s::jsonb,@at)", worker);
            read.Parameters.AddWithValue("s", (other ?? scope).Document.ToJsonString());
            read.Parameters.AddWithValue("at", through);
            return (long)(await read.ExecuteScalarAsync(ct))!;
        }
        if (burst)
        {
            var other = Guid.NewGuid();
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, other, other, 900002, 1, "dc2.example.test", "Security", ct);
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4776],
                nativeAccounts: ["fixture-other"], nativeWorkstations: ["WS-01"], nativeAddresses: ["-"],
                nativeCredentialStatus: "0xc000006a", registered: (other, other, 900002, 1), hostName: "dc2.example.test",
                packetId: Guid.NewGuid(), firstRecordId: 101, occurredAt: start);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
            Assert.Equal(0, await Openings(start.AddDays(3), await Scope(worker, ct, other.ToString())));
        }
        Assert.Equal(0, await Openings(start.AddSeconds(-1)));
        Assert.Equal(1, await Openings(start.AddDays(3)));
        await PostCollectionPostgres.Sql(owner, "update findings set status='closed', closed_at=now() where password_threshold_facts418 ? 'workstation'", ct);
        Assert.Equal(0, await Openings(start.AddDays(3)));
    }

    [Fact]
    public void Ntlm_batch_continues_from_the_next_failure_and_excludes_a_disconnected_prefix()
    {
        var initial = Enumerable.Range(1, 10).Select(i => Validation(i, 0, $"fixture-{i}")).ToArray();
        var signal = Assert.Single(Detect(initial));
        var active = new Dictionary<string, PasswordAttacks.Episode>
        {
            [signal.Text("entity_key")!] = PasswordAttacks.Episode.Read(signal.Text("episode_key")!, PasswordAttacks.Validate(signal))
        };
        JsonObject[] Batch(params DetectionRow[] batch) => PasswordAttacks.Evaluate(NtlmScope, PasswordAttacks.Spray,
            new(), [..initial, ..batch], 10, active, NtlmStart.AddHours(36)).ToArray();
        var continued = Assert.Single(Batch(Validation(11, 600, "a"), Validation(12, 1800, "b")));
        Assert.Equal(12, PasswordAttacks.Validate(continued).Number("attempts"));
        var wave = Enumerable.Range(11, 10).Select(i => Validation(i, 1980, $"fixture-{i}")).ToArray();
        Assert.Empty(Batch(wave[..8]));
        var next = PasswordAttacks.Validate(Assert.Single(Batch(wave)));
        Assert.Equal(10, next.Number("attempts"));
        Assert.Equal(NtlmStart.AddHours(33), D.Time(next["first"]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Only_workstation_publication_preserves_larger_prior_counts(bool workstation)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var runtime = Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var start = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1));
        var agent = ShortEventAdmissionPostgresTests.Agent;
        async Task Import(int sequence, int count)
        {
            var packet = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: sequence == 1 ? null : (agent, agent, 900001, 1), packetId: Guid.NewGuid(),
                sequence: sequence, firstRecordId: sequence * 20, eventKinds: Enumerable.Repeat(workstation ? 4776 : 4625, count).ToArray(),
                nativeAccounts: Enumerable.Range(1, count).Select(i => $"fixture-{sequence}-{i}").ToArray(),
                nativeWorkstations: Enumerable.Repeat("WS-01", count).ToArray(),
                nativeAddresses: Enumerable.Repeat(workstation ? "-" : "192.0.2.11", count).ToArray(),
                nativeCredentialStatus: "0xc000006a", occurredAt: start.AddMinutes(sequence));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, packet, ct);
        }
        await Import(1, 10);
        await PostCollectionPostgres.Sql(owner, "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        var scope = await Scope(worker, ct);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(61), ct);
        var original = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct));
        await using var adjust = new NpgsqlCommand("""
            update findings set password_threshold_facts418=password_threshold_facts418||
                jsonb_build_object('attempts',30,'account_count',20,'first',@first::text) where id=@id
            """, owner);
        adjust.Parameters.AddWithValue("first", D.Stamp(start));
        adjust.Parameters.AddWithValue("id", original.Id);
        await adjust.ExecuteNonQueryAsync(ct);
        await Import(2, 1);
        await Pass(runtime, worker, scope, PasswordAttacks.Spray, start.AddSeconds(121), ct);
        var current = Assert.Single(await Findings(owner, PasswordAttacks.Spray, ct)).Facts;
        Assert.Equal(workstation ? 30 : 11, current.Number("attempts"));
        Assert.Equal(workstation ? 20 : 11, current.Number("account_count"));
        Assert.Equal(workstation ? start : start.AddMinutes(1), D.Time(current["first"]));
        Assert.Equal(start.AddMinutes(2), D.Time(current["last"]));
        Assert.Equal(start.AddMinutes(2), D.Time(current["last_failure"]));
    }
}
