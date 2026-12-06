using System.Text.Json.Nodes;
using Sli.Agent.Protocol;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed class SemanticDefaultDetectionsTests
{
    private static readonly DateTimeOffset At = new(2026, 12, 6, 9, 9, 28, TimeSpan.Zero);
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1100";
    private const string Account = "disabled-fixture";

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void Ntlm_and_failed_logon_in_one_second_keep_two_events_for_one_attempt(string address)
    {
        var signal = Assert.Single(Signals(Event(1, 4776, At, workstation: "DC01"),
            Event(2, 4625, At.AddMilliseconds(800), domain: "EXAMPLE", address: address)));
        Assert.Equal("EXAMPLE\\" + Account, signal["disabled_account_context"].Text("target"));
        Assert.Equal("DC01", signal["disabled_account_context"].Text("source"));
        Assert.Equal(1, SemanticProduction.DisabledAttemptCount(signal["disabled_account_context"]!["events"]!.AsArray()));
        Assert.Equal(2, signal["evidence_refs"]!.AsArray().Count);
    }

    [Fact]
    public void Sid_and_domainless_events_share_an_identity_without_combining_accounts_or_buckets()
    {
        var signals = Signals(Event(1, 4625, At, domain: "example.test", sid: Sid, workstation: "CLIENT"),
            Event(2, 4776, At.AddSeconds(1), workstation: "CLIENT"),
            Event(3, 4776, At, name: "other-fixture", workstation: "CLIENT"),
            Event(4, 4776, At.AddMinutes(1), workstation: "CLIENT"));
        Assert.Equal(3, signals.Length);
        var pair = Assert.Single(signals, signal => signal["evidence_refs"]!.AsArray().Count == 2);
        Assert.Equal(2, SemanticProduction.DisabledAttemptCount(pair["disabled_account_context"]!["events"]!.AsArray()));
        var later = Assert.Single(signals, signal => signal["evidence_refs"]![0].Text("native_id") == "4");
        Assert.Equal(pair.Text("entity_key"), later.Text("entity_key"));
        Assert.NotEqual(pair.Text("episode_key"), later.Text("episode_key"));
    }

    [Fact]
    public void Pairing_is_one_to_one_and_does_not_cross_sources()
    {
        var signal = Assert.Single(Signals(Event(1, 4625, At, domain: "EXAMPLE", workstation: "CLIENT-A"),
            Event(2, 4625, At.AddMilliseconds(10), domain: "EXAMPLE", workstation: "CLIENT-A"),
            Event(3, 4776, At, workstation: "CLIENT-A"), Event(4, 4776, At, workstation: "CLIENT-B")));
        Assert.Equal(3, SemanticProduction.DisabledAttemptCount(signal["disabled_account_context"]!["events"]!.AsArray()));
        Assert.Equal("CLIENT-A, CLIENT-B", signal["disabled_account_context"].Text("source"));
    }

    [Fact]
    public void Matching_directory_account_supplies_the_name_and_resolves_a_distinct_netbios_alias()
    {
        var scope = RemainingDetectorTests.Scope("sli.windows.ad-dc");
        var snapshot = new JsonArray(new JsonObject { ["name"] = Account, ["sid"] = Sid,
            ["display_name"] = "Disabled Fixture", ["dn"] = "CN=Disabled Fixture,DC=example,DC=test" });
        var signal = Assert.Single(SemanticProduction.DisabledAccountSignals(scope,
            [Event(1, 4625, At, domain: "ORG", sid: Sid, workstation: "CLIENT"),
             Event(2, 4776, At.AddSeconds(2), workstation: "CLIENT")], At.AddMinutes(1), snapshot));
        Assert.Equal("ORG\\disabled-fixture (Disabled Fixture)", signal["disabled_account_context"].Text("target"));
        Assert.Equal(2, signal["evidence_refs"]!.AsArray().Count);
    }

    [Fact]
    public async Task Publication_supersedes_both_legacy_rows_and_retains_both_events()
    {
        const string rule = "qw.disabled-account-logon";
        var ct = TestContext.Current.CancellationToken;
        using var admission = new SemanticProducerPostgresTests.Admission();
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-2);
        at = DateTimeOffset.FromUnixTimeSeconds(at.ToUnixTimeSeconds());
        var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at, eventKinds: [4776, 4625],
            nativeAccounts: [Account, Account], nativeDomains: ["", "EXAMPLE"], nativeTargetSids: ["S-1-0-0", Sid],
            nativeWorkstations: ["dc", ""], nativeAddresses: ["-", "127.0.0.1"],
            nativeFailureSubStatus: "0xc0000072", nativeCredentialStatus: "0xc0000072");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        await using var runtime = PasswordProducerRuntime.Create(n => n == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var db = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 16);
        JsonObject scope;
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            var session = new SemanticSession(db, tx);
            var source = Assert.Single(await session.QueryAsync("""
                select source from public.default_detection_sources() where source#>>'{scope,plugin_id}'='sli.windows.ad-dc'
                """, ct));
            scope = source!["source"]!["scope"]!.AsObject();
            var definition = SemanticProduction.Definition(rule, scope);
            string policy = "default:" + rule + ":" + PasswordJson.Hash(definition["source_selector"]!["execution"])[..32];
            var admitted = Assert.Single(await session.QueryAsync("select public.ensure_default_qw_policy($1,1,$2) as admitted",
                ct, policy, CanonicalJson.Serialize(definition, ensureAscii: false)));
            Assert.True(admitted.Flag("admitted"));
            var native = await session.QueryAsync("select * from public.read_default_password_events($1::jsonb)", ct, scope);
            Assert.Equal(2, native.Count);
            foreach (var ev in native) {
                string domain = ev.Number("event_id") == 4625 ? "example" : "";
                string legacy = PasswordJson.Hash(new JsonArray(domain, Account));
                var reference = new JsonObject { ["storage_kind"] = "core_event", ["scope"] = scope.DeepClone(),
                    ["native_id"] = ev!["source_event_id"]!.ToString(), ["sha256"] = ev.Text("sha256") };
                var signal = SemanticProduction.Signal(definition, PasswordJson.Hash(JsonValue.Create(legacy)),
                    PasswordJson.Hash(new JsonArray(rule, legacy, at.ToUnixTimeSeconds() / 300)), at, DateTimeOffset.UtcNow,
                    new JsonArray(reference), total: 1);
                Assert.Equal(1, await SemanticProduction.EnqueueQW(session, signal, ct));
            }
            await tx.CommitAsync(ct);
        }
        var legacyRisk = await production.ProcessRisk(db, ct);
        Assert.Equal(0, legacyRisk.Number("failed"));
        Assert.Equal(2, legacyRisk.Number("published"));
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            Assert.Equal(1, await SemanticProduction.DisabledAccount(new SemanticSession(db, tx), scope, ct));
            await tx.CommitAsync(ct);
        }
        var risk = await production.ProcessRisk(db, ct);
        Assert.Equal(0, risk.Number("failed"));
        Assert.Equal(1, risk.Number("published"));
        await using (var tx = await db.BeginTransactionAsync(ct)) {
            await SemanticProduction.DisabledAccount(new SemanticSession(db, tx), scope, ct);
            await tx.CommitAsync(ct);
        }
        var replay = await production.ProcessRisk(db, ct);
        Assert.Equal(0, replay.Number("failed"));
        Assert.Equal(0, replay.Number("published"));
        await using var ownerTx = await owner.BeginTransactionAsync(ct);
        var findings = await new SemanticSession(owner, ownerTx).QueryAsync("""
            select status,target,source,evidence_count,
                   (select count(*) from finding_evidence_refs r where r.finding_id=f.id) as events
            from findings f where rule_code='semantic.qw.disabled-account-logon'
            """, ct);
        Assert.Equal(3, findings.Count);
        Assert.Equal(2, findings.Count(f => f.Text("status") == "closed" && f.Number("events") == 1));
        var finding = Assert.Single(findings, f => f.Text("status") == "new");
        Assert.Equal("EXAMPLE\\" + Account, finding.Text("target"));
        Assert.Equal("dc", finding.Text("source"));
        Assert.Equal(1, finding.Number("evidence_count"));
        Assert.Equal(2, finding.Number("events"));
    }

    private static JsonObject[] Signals(params JsonObject[] events)
    {
        var scope = RemainingDetectorTests.Scope("sli.windows.ad-dc");
        return SemanticProduction.DisabledAccountSignals(scope, events, At.AddMinutes(2)).ToArray();
    }

    private static JsonObject Event(int id, int kind, DateTimeOffset at, string name = Account,
        string? domain = null, string? sid = null, string? workstation = null, string? address = null)
    {
        var fields = new JsonObject { ["TargetUserName"] = name, ["Status"] = kind == 4776 ? "0xC0000072" : "0xC000006E" };
        if (kind == 4625) fields["SubStatus"] = "0xC0000072";
        if (domain is not null) fields["TargetDomainName"] = domain;
        if (sid is not null) fields["TargetUserSid"] = sid;
        if (workstation is not null) fields[kind == 4776 ? "Workstation" : "WorkstationName"] = workstation;
        if (address is not null) fields["IpAddress"] = address;
        var stamp = SemanticJson.Stamp(at);
        var payload = new JsonObject { ["version"] = "sli.short-event.1", ["scope"] = RemainingDetectorTests.Scope("sli.windows.ad-dc"),
            ["source_event_id"] = (long)id, ["event_id"] = kind, ["occurred_at_utc"] = stamp,
            ["computer"] = "DC01.example.test", ["fields"] = fields };
        return new JsonObject { ["source_event_id"] = (long)id, ["event_id"] = kind, ["occurred_at_utc"] = stamp,
            ["sha256"] = new string('a', 64), ["source_xml"] = payload.ToJsonString() };
    }
}
