using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Npgsql;
using Sli.Server.Agents.SnapshotPublication;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;
using static Sli.Server.Domains.HomeJson;

namespace Sli.Server.Tests.Domains;

public sealed partial class HomeSummaryEndpointTests
{
    private sealed class ScoreConnections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken cancellationToken) => fixture.Pg.OpenAsync(cancellationToken, "adlog_user");
    }

    [Fact]
    public async Task Domain_score_reuses_confirmed_controls_and_only_draws_retained_observations()
    {
        var test = TestContext.Current;
        var ct = test.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        var time = new DateTimeOffset(DateTime.UtcNow.Date.AddHours(22), TimeSpan.Zero);
        await ScoreSeed(db, ct, """
            insert into domains(id,forest_id,fqdn,is_archived) select 902,forest_id,'other.example.test',false from domains where id=1;
            insert into servers(id,domain_id,hostname,fqdn,role) values(99002,1,'alpha','alpha.example.test','domain_controller');
            insert into storage_v2_entity_type(value) values('ad_computer'),('domain') on conflict(value) do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select ids.id,kind.id,ids.name,ids.name,ids.domain,sha256(ids.name::bytea)
            from (values (9001,'domain','score-domain',1),(9002,'ad_computer','alpha.example.test',1),
                (9003,'ad_computer','beta.example.test',1),(9004,'domain','other-domain',902),
                (9005,'ad_computer','other-dc.example.test',902)) ids(id,kind,name,domain)
            join storage_v2_entity_type kind on kind.value=ids.kind;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select 100000+n,kind.id,'synthetic-score-computer-'||n,'synthetic-score-computer-'||n,1,sha256(n::text::bytea)
            from storage_v2_entity_type kind cross join generate_series(1,20000) n where kind.value='ad_computer';
            analyze entities_v2;
            """);

        var first = time.AddHours(-40);
        var second = time.AddHours(-17);
        await RecordScore(db, first, 1, "when_supported", true, true, ct);
        await RecordScore(db, second, 1, "always", true, true, ct);
        await RecordScore(db, time.AddHours(-2), 902, "never", false, false, ct);
        var connections = new ScoreConnections(fixture);
        var repository = new HomeSummaryRepository(connections);
        var principal = (await new Authentication().AuthenticateAsync(new DefaultHttpContext(), ct)).Principal!;
        HomeSummaryService Service(params HomeReport[] grants) => new(new Reports(grants.Select(ScoreCapabilities).ToArray()),
            new DomainRepository(connections), new(repository));
        Task<JsonObject> Read(HomeSummaryService service, string section, long? id = null, DateTimeOffset? at = null)
        {
            var values = new Dictionary<string, Microsoft.Extensions.Primitives.StringValues> { ["contract"] = "v5", ["section"] = section };
            if (id is not null) values["domain_id"] = id.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
            return service.BuildAsync(principal, HomeSummaryQuery.Parse(new QueryCollection(values), at ?? time), ct);
        }
        var scoped = Service(Report("ad.infrastructure", ids: [1]));
        await db.CloseAsync();
        await fixture.Pg.RestartExistingAsync(ct);
        var watch = Stopwatch.StartNew();
        var summary = await Read(scoped, "score");
        test.TestOutputHelper!.WriteLine($"Score current, application role, cold PostgreSQL, 20,000 unrelated computers: {watch.Elapsed.TotalMilliseconds:F1} ms.");
        Assert.Equal("available", summary.Text("state"));
        Assert.Equal(100, summary.Number("score"));
        Assert.Equal(1, summary.Number("domain_id"));
        Assert.Equal("alpha.example.test", summary.Text("ldap_controller"));
        Assert.Equal(2, summary.Number("controller_count"));
        Assert.Equal("denied", (await Read(scoped, "score", 902)).Text("state"));
        Assert.Equal("denied", (await Read(scoped, "score-history", 902)).Text("state"));
        var multi = Service(Report("ad.infrastructure", ids: [1, 902]));
        Assert.Equal("select_domain", (await Read(multi, "score")).Text("state"));
        Assert.Equal(902, (await Read(multi, "score", 902)).Number("domain_id"));
        var missingFields = Service(Report("ad.infrastructure", fields: ["security", "technical"], ids: [1]));
        Assert.Equal("denied", (await Read(missingFields, "score", 1)).Text("state"));
        var serverDeny = Policy("field.technical", "deny", new { kind = "server", ids = new[] { 99002 } });
        var channelDeny = Policy("field.security", "deny", new { kind = "channel", values = new[] { "Security" } });
        foreach (var denial in new[] { serverDeny, channelDeny })
        {
            var grant = Report("ad.infrastructure", ids: [1]);
            var restricted = Service(grant with { Capabilities = grant.Capabilities! with { Policies = [denial] } });
            Assert.Equal("denied", (await Read(restricted, "score", 1)).Text("state"));
            var historyDenied = await Read(restricted, "score-history", 1);
            Assert.Equal("denied", historyDenied.Text("state"));
            Assert.Null(historyDenied["points"]);
        }

        var disjoint = Report("ad.infrastructure", ids: [1, 902]);
        var scopedDenial = Policy("field.security", "deny", new { kind = "domain", ids = new[] { 902 } });
        var disjointService = Service(disjoint with { Capabilities = disjoint.Capabilities! with { Policies = [scopedDenial] } });
        Assert.Equal("available", (await Read(disjointService, "score", 1)).Text("state"));
        Assert.Equal("denied", (await Read(disjointService, "score", 902)).Text("state"));

        watch.Restart();
        var history = await Read(scoped, "score-history", 1);
        test.TestOutputHelper.WriteLine($"Score retained history, application role, same fixture: {watch.Elapsed.TotalMilliseconds:F1} ms.");
        var points = history["points"]!.AsArray();
        Assert.Equal(new long[] { 88, 100 }, points.Select(row => row.Number("score")));
        Assert.Equal(new[] { first, second }, points.Select(row => row.Stamp("at")!.Value));
        Assert.Equal(false, points[0].Boolean("connected"));
        Assert.Equal(true, points[1].Boolean("connected"));
        var change = Assert.Single(points[1]!["changed_checks"]!.AsArray());
        Assert.Equal("domain.ldap_channel_binding", change.Text("key"));
        Assert.Equal("passed", change.Text("state"));

        // A later snapshot removed the second controller. Its old version stays
        // open in storage but cannot contribute to the new snapshot.
        await db.OpenAsync(ct);
        await RecordScore(db, time.AddHours(1), 1, "always", true, false, ct);
        Assert.Equal(1, (await Read(scoped, "score", at: time.AddHours(2))).Number("controller_count"));
        var changedScope = (await Read(scoped, "score-history", at: time.AddHours(2)))["points"]!.AsArray();
        Assert.Equal(false, changedScope[^1].Boolean("connected"));

        await ScoreSeed(db, ct, """
            delete from ad_context_evidence where source_run_id=(select run_id from ad_context_runs
                where domain_id=1 order by observed_at_utc desc limit 1)
                and locator_json->>'record_key'='ad-infrastructure:ad_computer:alpha.example.test';
            """);
        var incomplete = await Read(scoped, "score", at: time.AddHours(2));
        Assert.Null(incomplete["score"]);
        Assert.Equal("evidence_missing", incomplete["sources"]![1].Text("state"));
        Assert.Null((await Read(scoped, "score-history", at: time.AddHours(2)))["points"]!.AsArray()[^1]!["score"]);
        var stale = await Read(scoped, "score", at: time.AddDays(3));
        Assert.Null(stale["score"]);
        Assert.All(stale["sources"]!.AsArray(), row => Assert.Equal("stale", row.Text("state")));

        static JsonNode Check(JsonObject result, string key) =>
            Assert.Single(result["checks"]!.AsArray(), row => row.Text("key") == key)!;

        var labAt = time.AddHours(3);
        await RecordScore(db, labAt, 1, null, true, true, ct, partialPosture: true, partialHealth: true,
            bindingError: "ldap_channel_binding_absent");
        var lab = await Read(scoped, "score", at: labAt);
        Assert.Equal(1, lab.Number("checked_count"));
        Assert.Null(lab["score"]);
        Assert.All(lab["sources"]!.AsArray(), row => Assert.Equal("incomplete", row.Text("state")));
        Assert.Equal("failed", Check(lab, "domain.ldap_signing").Text("state"));
        Assert.Equal("ldap_channel_binding_absent", Check(lab, "domain.ldap_channel_binding").Text("reason"));

        var standAt = labAt.AddHours(1);
        foreach (string? error in new string?[] { null, "ldap_channel_binding_unreadable", "ldap_channel_binding_invalid_type",
            "ldap_channel_binding_out_of_range", "unrecognized" })
        {
            await RecordScore(db, standAt, 1, null, true, false, ct, partialPosture: true, failedDns: true, bindingError: error);
            var stand = await Read(scoped, "score", at: standAt);
            Assert.Equal(7, stand.Number("checked_count"));
            Assert.Null(stand["score"]);
            Assert.Equal("incomplete", stand["sources"]![0].Text("state"));
            Assert.Equal("failed", Check(stand, "dc.dns").Text("state"));
            Assert.Equal("failed", Check(stand, "domain.ldap_signing").Text("state"));
            var binding = Check(stand, "domain.ldap_channel_binding");
            Assert.Equal("unknown", binding.Text("state"));
            Assert.Equal(error is null or "unrecognized" ? "not_received" : error, binding.Text("reason"));
            standAt = standAt.AddMinutes(1);
        }
        var expired = await Read(scoped, "score", at: standAt.AddDays(1));
        Assert.Equal(0, expired.Number("checked_count"));
        Assert.Null(Check(expired, "domain.ldap_channel_binding")["reason"]);

        await RecordScore(db, standAt, 1, "always", false, false, ct, partialPosture: true);
        Assert.Equal(6, (await Read(scoped, "score", at: standAt)).Number("checked_count"));
        var completeAt = standAt.AddHours(1);
        await RecordScore(db, completeAt, 1, "always", true, false, ct, failedDns: true);
        var complete = await Read(scoped, "score", at: completeAt);
        Assert.Equal(8, complete.Number("checked_count"));
        Assert.Equal(88, complete.Number("score"));
        Assert.Equal("failed", Check(complete, "dc.dns").Text("state"));

        var partialAt = completeAt.AddHours(1);
        await RecordScore(db, partialAt, 1, "always", true, false, ct, partialPosture: true, failedDns: true);
        var partial = await Read(scoped, "score", at: partialAt);
        Assert.Equal("incomplete", partial["sources"]![0].Text("state"));
        Assert.Equal(75, partial.Number("score"));
        Assert.Equal(75, (await Read(scoped, "score-history", at: partialAt))["points"]!.AsArray()[^1].Number("score"));
        await ScoreSeed(db, ct, """
            delete from ad_context_evidence where source_run_id=(select run_id from ad_context_runs
                where domain_id=1 order by observed_at_utc desc limit 1) and locator_json->>'section'='domain_posture';
            """);
        var lost = await Read(scoped, "score", at: partialAt);
        Assert.Equal(6, lost.Number("checked_count"));
        Assert.Equal("evidence_missing", lost["sources"]![0].Text("state"));
        Assert.Null(lost["score"]);

        var pairAt = partialAt.AddHours(1);
        await RecordScore(db, pairAt, 1, "always", true, true, ct);
        // Both controllers were observed, but the second one cannot be reconstructed.
        await ScoreSeed(db, ct, """
            delete from ad_context_entity_versions
            where entity_id=9003 and source_section='domain_health' and valid_to_utc is null;
            """);
        var lostController = await Read(scoped, "score", at: pairAt);
        Assert.Equal("evidence_missing", lostController["sources"]![1].Text("state"));
        Assert.Equal(2, lostController.Number("checked_count"));
        Assert.Null(lostController["score"]);

        await ScoreSeed(db, ct, """
            update domains set domain_sid='S-1-5-21-100000001-200000002-300000003' where id=1;
            insert into servers(domain_id,hostname,fqdn,role) values(1,'beta','beta.example.test','domain_controller');
            insert into sli_agents(id,host_id,key_fingerprint,assigned_modules,policy_revision,applied_policy_revision,machine_role)
            values('00000000-0000-0000-0000-000000000093','00000000-0000-0000-0000-000000000094',repeat('a',64),
                '[{"module_id":"sli.windows.ad-dc","enabled":true,"config":{"policy_revision":"1"}}]',1,1,'domain_controller');
            insert into sli_agent_module_bindings(agent_id,module_id,source_instance_id,source_name,channel,module_version,policy_revision)
            values('00000000-0000-0000-0000-000000000093','sli.windows.ad-dc','00000000-0000-0000-0000-000000000094',
                'beta.example.test','ad-dc','1.0.0','1');
            """);
        var snapshot = pairAt.AddHours(1);
        async Task<JsonObject> Collect(int? ageMinutes, bool failedDns = false, bool second = true, bool enumerated = true,
            string host = "beta.example.test", string dcId = BetaGuid, int? build = null, string? bindingError = null,
            bool remoteBuild = false)
        {
            snapshot = snapshot.AddMinutes(1);
            await RecordScore(db, snapshot, 1, bindingError is null ? "always" : null, true, second, ct,
                partialPosture: bindingError is not null, partialHealth: true, failedDns: failedDns,
                bindingError: bindingError, build: build, remoteBuild: remoteBuild,
                census: enumerated, local: ageMinutes is null ? null : Object(new
                {
                    domain_sid = ScoreSid, dc_id = dcId, host, checked_at = snapshot.AddMinutes(-ageMinutes.Value),
                    checks = new { services_state = "passed", sysvol_state = "passed", netlogon_state = "passed" }
                }));
            return await Read(scoped, "score", at: snapshot);
        }
        var absent = await Collect(null);
        Assert.Equal(5, absent.Number("checked_count"));
        Assert.Equal("passed", Check(absent, "dc.dns").Text("state"));
        Assert.Null(absent["score"]);
        Assert.Null((await Collect(1, second: false))["score"]);
        Assert.Null((await Collect(1, enumerated: false))["score"]);
        Assert.Null((await Collect(1, host: "alpha.example.test"))["score"]);
        Assert.Null((await Collect(1, dcId: AlphaGuid))["score"]);
        var old = await Collect(16);
        Assert.Null(old["score"]);
        Assert.Null((await Collect(-1))["score"]);
        var both = await Collect(15);
        foreach (var key in new[] { "dc.services", "dc.sysvol", "dc.netlogon" })
        {
            Assert.Equal("unknown", Check(old, key).Text("state"));
            Assert.Equal("passed", Check(both, key).Text("state"));
        }
        Assert.Equal(8, both.Number("checked_count"));
        Assert.Equal(100, both.Number("score"));
        Assert.Equal("incomplete", both["sources"]![1].Text("state"));
        Assert.Null((await Read(scoped, "score", at: snapshot.AddDays(1).AddMinutes(-1)))["score"]);
        const string absentBinding = "ldap_channel_binding_absent";
        foreach (var build in new[] { 14393, 17763, 20348, 26100 })
        {
            var defaults = await Collect(2, build: build, bindingError: absentBinding);
            Assert.Equal("failed", Check(defaults, "domain.ldap_channel_binding").Text("state"));
            Assert.Equal(8, defaults.Number("checked_count"));
            Assert.Equal(75, defaults.Number("score"));
        }
        foreach (var unknown in new[] {
            await Collect(2, build: 99999, bindingError: absentBinding),
            await Collect(2, build: 20348, bindingError: absentBinding, remoteBuild: true),
            await Collect(2, build: 20348, bindingError: "ldap_channel_binding_unreadable") })
        {
            Assert.Equal("unknown", Check(unknown, "domain.ldap_channel_binding").Text("state"));
            Assert.Null(unknown["score"]);
        }
        Assert.Equal(100, (await Collect(2, build: 20348)).Number("score"));
        var dns = await Collect(2, failedDns: true);
        Assert.Equal(8, dns.Number("checked_count"));
        Assert.Equal("failed", Check(dns, "dc.dns").Text("state"));
        Assert.Equal(88, dns.Number("score"));
        Assert.Equal(88, (await Read(scoped, "score-history", at: snapshot))["points"]!.AsArray()[^1].Number("score"));
        await ScoreSeed(db, ct, """
            update ad_context_evidence set integrity_sha256=sha256('changed'::bytea)
            where source_run_id=(select run_id from ad_context_runs where domain_id=1 order by observed_at_utc desc limit 1)
              and locator_json->>'record_key'='ad-infrastructure:ad_computer:beta.example.test';
            """);
        Assert.Null((await Read(scoped, "score", at: snapshot))["score"]);
    }

    private static CapabilityPolicy Policy(string capability, string effect, object scope) =>
        new(capability, effect, true, false, JsonSerializer.SerializeToElement(scope));

    private static HomeReport ScoreCapabilities(HomeReport report) => report with
    {
        Capabilities = report.Capabilities! with { Capabilities = new HashSet<string> { "field.identity_basic", "field.technical", "field.security" } }
    };

    [Fact]
    public void Domain_score_preserves_explicit_domain_field_grants_without_generalizing_them()
    {
        var report = ScoreCapabilities(Report("ad.infrastructure", ids: [1, 902]));
        var capabilities = report.Capabilities! with
        {
            Capabilities = new HashSet<string> { "field.identity_basic", "field.technical" },
            Policies = [Policy("field.security", "allow", new { kind = "domain", ids = new[] { 1 } })]
        };
        Assert.True(HomeDomainScore.AllowsDomain(report with { Capabilities = capabilities }, 1));
        Assert.False(HomeDomainScore.AllowsDomain(report with { Capabilities = capabilities }, 902));
    }

    private const string ScoreSid = "S-1-5-21-100000001-200000002-300000003";
    private const string AlphaGuid = "00000000-0000-0000-0000-000000000091";
    private const string BetaGuid = "00000000-0000-0000-0000-000000000092";

    private static async Task RecordScore(NpgsqlConnection db, DateTimeOffset at, long domain, string? cbt,
        bool ldapIdentified, bool secondController, CancellationToken ct, bool partialPosture = false,
        bool partialHealth = false, bool failedDns = false, string? bindingError = null, bool? census = null, JsonObject? local = null,
        int? build = null, bool remoteBuild = false)
    {
        var run = Guid.NewGuid();
        await using var tx = await db.BeginTransactionAsync(ct);
        await using (var seed = new NpgsqlCommand("""
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status,completed_at)
            values(@run,'synthetic-score','1',@domain,'full',@at,sha256(@run::text::bytea),'completed',@at);
            insert into ad_context_sections(run_id,section_name,status,record_count,duration_ms)
            values(@run,'domain_posture',@posture,1,0),(@run,'domain_health',@health,@controllers,0);
            """, db, tx))
        {
            seed.Parameters.AddWithValue("run", run);
            seed.Parameters.AddWithValue("domain", domain);
            seed.Parameters.AddWithValue("at", at);
            seed.Parameters.AddWithValue("controllers", secondController ? 2 : 1);
            seed.Parameters.AddWithValue("posture", partialPosture ? "partial" : "complete");
            seed.Parameters.AddWithValue("health", partialHealth ? "partial" : "complete");
            await seed.ExecuteNonQueryAsync(ct);
        }
        var bundle = new JsonObject { ["source_pack_id"] = "synthetic-score" };
        Task Write(long entity, string section, string key, object fields) => GpoEntityObservation.WriteAsync(db, tx, entity, run,
            bundle, Object(new { observed_at_utc = at, section, record_key = key, attributes = fields }), ct);
        await Write(domain == 1 ? 9001 : 9004, "domain_posture", "ad:synthetic-domain:" + domain, new
        {
            ldap_signing_requirement = partialPosture ? "not_required" : "require_signing", ldap_channel_binding_requirement = cbt,
            health_error_codes = bindingError is null ? System.Array.Empty<string>() : new[] { bindingError },
            ldap_policy_dc = ldapIdentified ? "alpha.example.test" : null
        });
        var controller = new { infrastructure_role = "domain_controller", advertising_state = "passed", connectivity_state = "passed",
            services_state = "passed", sysvol_state = "passed", netlogon_state = "passed",
            dns_state = failedDns ? "failed" : "passed", dc_diagnostic_source = "windows_dc" };
        string host = domain == 1 ? "alpha.example.test" : "other-dc.example.test";
        if (census is not null)
        {
            var audit = Object(new { policy_revision = 1, dc_health = local });
            if (audit["dc_health"] is JsonObject sample)
            {
                await AdContextStore.Execute(db, tx, "set local role adlog_user", ct);
                await AdPublicationPreparation.BindLocalHealthAsync(db, tx, Guid.Parse("00000000-0000-0000-0000-000000000093"),
                    new JsonObject(), audit, sample, ct);
                await AdContextStore.Execute(db, tx, "reset role", ct);
            }
            var scope = Object(new { search_base = "DC=example,DC=test", collection_profile = "domain_health_v1",
                expected_dc_ids = new[] { AlphaGuid, BetaGuid }, dc_enumeration_complete = census });
            await using var prepare = new NpgsqlCommand("""
                update sli_agents set windows_audit=@audit::jsonb where id='00000000-0000-0000-0000-000000000093';
                update ad_context_runs set scope_json=@scope::jsonb where run_id=@run;
                """, db, tx);
            prepare.Parameters.AddWithValue("run", run);
            prepare.Parameters.AddWithValue("scope", scope.ToJsonString());
            prepare.Parameters.AddWithValue("audit", audit.ToJsonString());
            await prepare.ExecuteNonQueryAsync(ct);
            bundle["domain"] = Object(new { sid = ScoreSid, dns_name = "example.test" });
            bundle["schema_version"] = "ad-context-bundle/v1";
            bundle["source_pack_id"] = "sli.windows.ad-context";
            bundle["source_pack_version"] = "0.9.0";
            bundle["run_id"] = run.ToString();
            bundle["mode"] = "full";
            bundle["sections"] = new JsonArray(Object(new { name = "domain_health", status = "partial",
                error_code = "collection_incomplete", record_count = secondController ? 2 : 1 }));
            bundle["scope"] = scope;
            bundle["observed_at_utc"] = AdContextBundle.Utc(JsonValue.Create(at.ToString("O")));
            JsonObject Dc(string guid, string name, bool remote) => Object(new
            {
                record_type = "entity", identity = new { kind = "ad_computer", domain_sid = ScoreSid, object_guid = guid }, section = "domain_health",
                record_key = "ad-infrastructure:ad_computer:" + name, observed_at_utc = bundle["observed_at_utc"]!.ToString(),
                attributes = new { controller.infrastructure_role, controller.advertising_state, controller.connectivity_state,
                    controller.dc_diagnostic_source, dns_host_name = name, dns_state = remote ? controller.dns_state : "passed",
                    dc_patch = remote == remoteBuild && build.HasValue ? new { build } : null,
                    services_state = remote ? null : "passed", sysvol_state = remote ? null : "passed", netlogon_state = remote ? null : "passed" }
            });
            var records = new JsonArray(Dc(AlphaGuid, host, false));
            if (secondController) records.Add(Dc(BetaGuid, "beta.example.test", true));
            bundle["records"] = records;
            bundle = AdContextBundle.Normalize(bundle);
            await AdContextStore.Execute(db, tx, "set local role adlog_context_worker", ct);
            await AdPublicationPreparation.JoinLocalHealthAsync(db, tx, bundle, domain, ct);
            await AdContextStore.Execute(db, tx, "reset role", ct);
            foreach (var dc in bundle["records"]!.AsArray().OfType<JsonObject>())
                await GpoEntityObservation.WriteAsync(db, tx, dc["identity"].Text("object_guid") == AlphaGuid ? 9002 : 9003, run, bundle, dc, ct);
            await tx.CommitAsync(ct);
            return;
        }
        await Write(domain == 1 ? 9002 : 9005, "domain_health", "ad-infrastructure:ad_computer:" + host, controller);
        if (secondController) await Write(9003, "domain_health", "ad-infrastructure:ad_computer:beta.example.test",
            partialHealth ? controller with { services_state = null!, sysvol_state = null!, netlogon_state = null! } : controller);
        await tx.CommitAsync(ct);
    }

    private static Task ScoreSeed(NpgsqlConnection db, CancellationToken ct, string sql) => PostCollectionPostgres.Sql(db, sql, ct);
}
