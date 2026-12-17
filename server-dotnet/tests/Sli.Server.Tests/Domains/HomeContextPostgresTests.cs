using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Ad;
using Sli.Server.Domains;
using Sli.Server.Gpo;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Domains;

public sealed partial class HomeSummaryEndpointTests
{
    [Fact]
    public Task Context_payload_preserves_all_sections() => ContextAsync(false);

    [Fact(Explicit = true)]
    public Task Context_at_stand_volume() => ContextAsync(true);

    private static async Task ContextAsync(bool volume, bool securityHistory = false)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        if (securityHistory && !volume)
        {
            var rolledBack = await fixture.RollbackAfterAsync(635, ct);
            await fixture.Pg.ApplyMigrationsAsync(rolledBack.Reverse(), ct);
        }
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var end = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        int accounts = volume ? 168 : 6;
        var snapshot = AdJson.Obj(new
        {
            metadata = new { observed_at = AdJson.Iso(end), user_count = accounts, coverage = new { state = "complete" } },
            users = Enumerable.Range(1, accounts).Select(n => new {
                entityId = n, domainId = 1, sid = "S-1-5-21-100000001-200000002-300000003-" + (1000 + n),
                samAccountName = "synthetic-" + n, enabled = n != 4, doesNotRequirePreAuth = n <= 5,
                servicePrincipalNames = securityHistory && n == 6 ? new[] { "HTTP/service.example.test" } : Array.Empty<string>(),
                passwordNeverExpires = n == 3, lockedOut = n == 2, memberships = new { status = "observed" }
            })
        });
        var computerRun = Guid.NewGuid();
        var computers = AdJson.Obj(new {
            schema_version = "2.0", metadata = new { collection_status = "complete", object_count = 1, snapshot_id = computerRun },
            objects = new[] { new { objectGuid = Guid.NewGuid(), name = "synthetic-host", enabled = true, resourceBasedDelegationPresent = true } }
        });
        await using var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role) values (900001,1,'dc01','dc01.example.test','domain_controller');
            insert into auth_users(id,username,password_hash,role,previous_login_at)
                values(901,'home-test','synthetic-unusable','admin',@end-interval '3 hours');
            insert into findings(id,fingerprint,rule_code,title,status,severity,source,evidence_count,first_seen_utc,last_seen_utc,created_at)
                select n,'semantic:'||encode(sha256(n::text::bytea),'hex'),'semantic.qw.privileged-group-addition','Synthetic finding','new','high',
                       'synthetic-home',1,@end::text,@end::text,@end-interval '1 hour' from generate_series(1,@findings) n;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,evidence_role)
            select n,600000+n,@end-interval '1 hour',4625,1,'synthetic-actor','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{}','{}',sha256(n::text::bytea),'primary' from generate_series(1,@findings) n;
            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            select md5('load-scenario-'||n)::uuid,'synthetic','control_gap',sha256(('load-identity-'||n)::bytea),
                sha256(('load-scenario-'||n)::bytea),'synthetic','{}',300,'Synthetic scenario','Synthetic load',@end,@end,'low'
            from generate_series(1,@findings) n;
            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('synthetic-load',1,'control_health','disabled','{}',sha256('{}'::bytea));
            insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,reason,observed_at_utc,source_reference)
            select md5('load-observation-'||n)::uuid,sha256(('load-observation-'||n)::bytea),'synthetic','synthetic','unknown','Synthetic load',@end,'synthetic-'||n
            from generate_series(1,@findings) n;
            insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
            select md5('load-evaluation-'||n)::uuid,'synthetic-load',1,'control_health',md5('load-observation-'||n)::uuid,
                md5('load-observation-'||n)::uuid::text,'enabled',sha256(('load-evaluation-'||n)::bytea),'completed',@end
            from generate_series(1,@findings) n;
            insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
            select md5('load-evaluation-'||n)::uuid,md5('load-scenario-'||n)::uuid,'enabled','low',1,1,false,'low',1,'unknown',1
            from generate_series(1,@findings) n;
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            select md5('load-scenario-'||n)::uuid,n,md5('load-evaluation-'||n)::uuid,'semantic:'||encode(sha256(n::text::bytea),'hex'),1
            from generate_series(1,@findings) n;
            insert into users_report_v2_snapshots(snapshot_id,domain_id,contract_id,scope_json,scope_sha256,bucket_start_utc,
                captured_at_utc,source_observed_at_utc,source_state,user_count,payload_json,payload_sha256)
            values(901,1,'sli.users-report.v2','{}',sha256('{}'::bytea),date_trunc('day',@end),@end,@end,'complete',@count,@snapshot::jsonb,@hash);
            insert into computers_v6_source_snapshots(domain_id,snapshot_uuid,source_started_at_utc,source_completed_at_utc,
                captured_at_utc,query_dc,collector_version,collector_sha256,collection_status,base_inventory_status,object_count,
                source_options_json,payload_json,payload_sha256,collector_exit_code)
            values(1,@run,@end,@end,@end,'dc01.example.test','sli-agent/ad-snapshot/1',
                sha256('sli-agent/ad-snapshot/1'::bytea),'complete','observed',1,
                '{"server":"dc01.example.test","search_base":null,"skip_dns":true,"collect_ad_site":false,"collect_exact_last_logon":false}',
                @computers::jsonb,@computer_hash,0);
            insert into ad_snapshot_manifests(manifest_id,domain_id,domain_sid,domain_dns,slot_start_utc,assembled_at_utc,
                contract_version,coverage_state,manifest_sha256)
            values(@manifest,1,'S-1-5-21-100000001-200000002-300000003','example.test',date_trunc('day',@end),@end,'sli.ad-snapshot-manifest/1.0','complete',@hash);
            insert into ad_snapshot_manifest_sources(manifest_id,family,contract_id,source_id,observed_at_utc,source_state,payload_sha256)
            values(@manifest,'users_v2','sli.users-report.v2','901',@end,'complete',@hash),
                  (@manifest,'computers_v6','sli.computers-report.v6',@run::text,@end,'complete',@computer_hash);
            select create_ad_snapshot_change_partition(@end);
            select create_ad_snapshot_change_partition(@end-interval '15 days');
            select create_ad_snapshot_change_partition(@end-interval '30 days');
            insert into ad_snapshot_change_history(observed_at,record_id,batch_id,manifest_id,domain_id,family,payload_json)
                select @end-n*interval '14 minutes',encode(sha256(n::text::bytea),'hex'),repeat('a',64),gen_random_uuid(),1,'users_v2','{}'
                from generate_series(1,@changes) n;
            select create_event_storage_partitions((@end at time zone 'UTC')::date-1,(@end at time zone 'UTC')::date);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,computer,method,outcome,fields)
                select n,@end-n*interval '24 hours'/@events,
                    case when n%5520=1 then 4720 when n%55200=2 then 4740 when n=5 then 4725 when n%3=0 then 4776 else 4624 end,
                    1,case when n=4 then @sid else 'test-admin' end,case when n=5 then @sid else 'test-'||n end,'dc01.example.test',
                    '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
                from generate_series(1,@events) n;
            analyze;
            """, owner) { CommandTimeout = 0 };
        seed.Parameters.AddWithValue("run", computerRun);
        seed.Parameters.AddWithValue("computers", computers.ToJsonString());
        seed.Parameters.AddWithValue("computer_hash", Convert.FromHexString(AdJobPlugin.Digest(computers)));
        seed.Parameters.AddWithValue("sid", "S-1-5-21-100000001-200000002-300000003-1004");
        seed.Parameters.AddWithValue("count", accounts);
        seed.Parameters.AddWithValue("snapshot", snapshot.ToJsonString());
        seed.Parameters.AddWithValue("manifest", Guid.NewGuid());
        seed.Parameters.AddWithValue("hash", Convert.FromHexString(AdJobPlugin.Digest(snapshot)));
        seed.Parameters.AddWithValue("end", end);
        seed.Parameters.AddWithValue("changes", volume ? 3000 : 3);
        seed.Parameters.AddWithValue("events", securityHistory ? 0 : volume ? 552000 : 60);
        seed.Parameters.AddWithValue("findings", securityHistory ? 884 : 60);
        await seed.ExecuteNonQueryAsync(ct);

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:Sli"] = new NpgsqlConnectionStringBuilder(fixture.Dsn("adlog_user")) { Pooling = true }.ConnectionString
        }).Build();
        var context = new DefaultHttpContext();
        context.Request.QueryString = new QueryString($"?contract=v5&section=context&period=custom&domain_id=1&tz=UTC&from={HomeWindow.Iso(end.AddDays(-1))}&to={HomeWindow.Iso(end)}");
        var query = HomeSummaryQuery.Parse(context.Request.Query, end);
        string[] keys = ["security.problems", "ad.infrastructure", "ad.users.v2", "ad.computers.v6", "ad.gpo.v2", "security.events.chains", "events.journal"];
        var reports = new Reports(keys.Select(key => {
            var report = Report(key, ["security", "identity_basic", "technical", "privilege", "raw_evidence", "hr"], [1]);
            return report with { Capabilities = report.Capabilities! with { IsOwner = true } };
        }).ToArray());
        HomeSummaryService Service(IPostgresConnectionFactory db, bool original) =>
            new(reports, new DomainRepository(db), new HomeSummaryReaders(new HomeSummaryRepository(db), connections: original ? null : db),
                new GpoReadStore(db, config), config, logger: securityHistory && volume ? new ContextTimings() : null,
                ad: new AdV2Store(db, config), changes: new AdReportStore(db, null!, config));
        var connections = new PostgresConnectionFactory(config);
        var service = Service(connections, false);
        var original = Service(connections, true);
        Task<JsonObject> Read(HomeSummaryService home) => home.BuildAsync(new("session", 901, "admin"), query, ct);
        if (securityHistory)
        {
            await CheckSecurityContext(owner, connections, volume, end, () => Read(original), () => Read(service), ct);
            return;
        }
        var baseline = await Read(original);
        var actual = await Read(service);
        var output = TestContext.Current.TestOutputHelper!;
        Assert.True(JsonNode.DeepEquals(baseline, actual), $"Before {baseline}\nAfter {actual}");
        Assert.Equal(60, HomeJson.Number(actual["since_previous_login"], "new_count"));
        Assert.Equal(volume ? 101 : 2, HomeJson.Number(actual["changes"], "total"));
        Assert.Equal(volume ? 111 : 3, HomeJson.Number(actual["sidebar_counts"], "domain_changes"));
        var spots = actual["weak_spots"]!["items"]!.AsArray();
        Assert.Contains(spots, item => HomeJson.Text(item, "name") == "synthetic-host");
        Assert.Contains(spots, item => HomeJson.Text(item, "id")!.Contains("disabled_logon", StringComparison.Ordinal));
        Assert.Empty(actual["weak_spots"]!["failed"]!.AsArray());
        if (!volume) return;

        foreach (bool before in new[] { true, false })
        {
            output.WriteLine(before ? "Original" : "Home");
            await Read(Service(new HomePlans(fixture), before));
            var times = new List<double>();
            for (int i = 0; i < 7; i++)
            {
                var watch = Stopwatch.StartNew();
                var result = await Read(before ? original : service);
                watch.Stop();
                times.Add(watch.Elapsed.TotalMilliseconds);
                Assert.True(JsonNode.DeepEquals(baseline, result));
            }
            double median = times.Order().ElementAt(times.Count / 2);
            output.WriteLine($"context median {median:F2} ms, samples {string.Join(", ", times)}");
            if (!before) Assert.True(median <= 150, $"Home context took {median:F2} ms");
        }
    }

    private sealed class HomePlans(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = await fixture.Pg.OpenAsync(ct);
            await PostCollectionPostgres.Sql(db, """
                load 'auto_explain';
                set auto_explain.log_analyze=on;
                set auto_explain.log_buffers=on;
                set auto_explain.log_timing=off;
                set auto_explain.log_level='notice';
                set auto_explain.log_min_duration=0;
                set session authorization adlog_user;
                """, ct);
            var output = TestContext.Current.TestOutputHelper!;
            db.Notice += (_, args) =>
            {
                string message = args.Notice.MessageText;
                if (message.StartsWith("duration:", StringComparison.Ordinal) && message.Contains("plan:\n", StringComparison.Ordinal))
                {
                    var lines = message.Split('\n');
                    output.WriteLine(lines[0] + " " + lines[1][..Math.Min(88, lines[1].Length)]);
                    foreach (var line in lines.Where(line => line.Contains("actual rows=") || line.Contains("Buffers:")).Take(6))
                        output.WriteLine(line);
                }
            };
            return db;
        }
    }
}
