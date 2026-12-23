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

    [Theory]
    [InlineData("score")]
    [InlineData("score-history")]
    [InlineData("weekly-review")]
    [InlineData("weekly-print")]
    public void Retired_home_sections_are_invalid(string section)
    {
        var request = new DefaultHttpContext().Request;
        request.QueryString = new QueryString("?contract=v5&section=" + section);
        var error = Assert.Throws<HomeQueryException>(() => HomeSummaryQuery.Parse(request.Query, DateTimeOffset.UtcNow));
        Assert.Equal(400, error.Status);
        Assert.Equal("home_parameter_invalid", error.Message);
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
