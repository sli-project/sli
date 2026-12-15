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
            Validation(6, 5, "b", "-"), Validation(7, 6, "c", " ")));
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
                rows, batch[0] - 1, active, rows[^1].At, saveNtlmState: (_, state) => saved = state));
            last = PasswordAttacks.Validate(signal);
            active[signal.Text("entity_key")!] = PasswordAttacks.Episode.Read(signal.Text("episode_key")!, saved ?? last);
        }
        Assert.Equal(40000, last.Number("attempts"));
        Assert.Equal(1100, last.Number("account_count"));
        output.WriteLine($"40,000 validations, 1,100 accounts in {clock.Elapsed.TotalSeconds:F3} s.");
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
}
