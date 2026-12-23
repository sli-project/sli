using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Auth;
using Sli.Server.Domains;
using Sli.Server.Problems;
using Sli.Server.Tests.Agents;
using Xunit;
using static Sli.Server.Domains.HomeJson;

namespace Sli.Server.Tests.Domains;

public sealed partial class HomeSummaryEndpointTests
{
    [Fact]
    public async Task Weekly_review_separates_scopes_typed_decisions_and_current_risks_for_telegram()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        var now = new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);
        await ScoreSeed(admin, ct, """
            insert into domains(id,forest_id,fqdn,is_archived) select 902,forest_id,'private.example.test',false from domains where id=1;
            insert into storage_v2_entity_type(value) values('ad_computer'),('domain') on conflict(value) do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select ids.id,kind.id,ids.name,ids.name,1,sha256(ids.name::bytea)
            from (values (9001,'domain','weekly-domain'),(9002,'ad_computer','alpha.example.test'),(9003,'ad_computer','beta.example.test')) ids(id,kind,name)
            join storage_v2_entity_type kind on kind.value=ids.kind;
            insert into findings(id,fingerprint,rule_code,title,status,severity,source,target,evidence_count,first_seen_utc,last_seen_utc,created_at)
            select id,'semantic:'||encode(sha256(('weekly:'||id)::bytea),'hex'),
                'semantic.qw.privileged-group-addition','Synthetic sensitive title',
                case when id<=4 or id=9 then 'closed' when id=5 then 'false_positive' else 'new' end,
                case when id in (7,9,10,11) then 'critical' when id=8 or id=12 then 'high' else 'medium' end,
                'synthetic','secret-object-'||id,case when id=4 then 2 else 1 end,'2026-12-07T01:00:00Z',
                ('2026-12-08T00:00:00Z'::timestamptz+id*interval '1 minute')::text,'2026-12-07T01:00:00Z'
            from generate_series(1,12) id;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,evidence_role)
            select id,id,'2026-12-07T01:00:00Z',4720,case when id=9 then 902 else 1 end,'synthetic','dc.test',
                '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}',sha256(id::text::bytea),'primary'
            from generate_series(1,12) id;
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,actor,computer,method,outcome,fields,source_sha256,evidence_role)
            values(4,444,'2026-12-07T01:00:00Z',4720,902,'synthetic','other.test','{}','{}','{}',sha256('other'::bytea),'primary');
            insert into semantic_security_scenarios(scenario_id,scenario_kind,result_class,identity_key,scenario_key,partition_key,strict_keys_json,merge_window_seconds,title,explanation,first_seen_utc,last_seen_utc,risk_class)
            select md5('weekly-scenario-'||id)::uuid,'synthetic','control_gap',sha256(('weekly-identity-'||id)::bytea),
                sha256(('weekly-scenario-'||id)::bytea),'synthetic','{}',300,'Synthetic scenario','Synthetic publication',now(),now(),'low'
            from generate_series(1,12) id;
            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('synthetic-weekly',1,'control_health','disabled','{}',sha256('{}'::bytea));
            insert into semantic_control_health_observations(observation_id,observation_key,control_id,partition_key,coverage_status,reason,observed_at_utc,source_reference)
            select md5('weekly-observation-'||id)::uuid,sha256(('weekly-observation-'||id)::bytea),'synthetic','synthetic','unknown','Synthetic publication',now(),'weekly-'||id
                from generate_series(1,12) id;
            insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,control_health_id,source_reference,evaluation_mode,idempotency_key,evaluation_status,completed_at)
            select md5('weekly-job-'||id)::uuid,'synthetic-weekly',1,'control_health',md5('weekly-observation-'||id)::uuid,
                (md5('weekly-observation-'||id)::uuid)::text,'enabled',sha256(('weekly-job-'||id)::bytea),'completed',now() from generate_series(1,12) id;
            insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms)
            select md5('weekly-job-'||id)::uuid,md5('weekly-scenario-'||id)::uuid,'enabled','low',1,1,false,'low',1,'unknown',1 from generate_series(1,12) id;
            insert into semantic_finding_publications(scenario_id,finding_id,first_job_id,finding_fingerprint,published_evidence_count)
            select md5('weekly-scenario-'||id)::uuid,id,md5('weekly-job-'||id)::uuid,fingerprint,evidence_count from findings where id between 1 and 12;
            insert into access_audit_v4(actor_type,actor_id,action,target_type,target_key,outcome,details_json,created_at)
            select 'session',123,'finding_queue_decision','finding',item.id::text,'ok',
                jsonb_build_object('from','new','to',item.state,'decision',jsonb_build_object('classification',item.class,'comment','private note')),
                item.at::timestamptz
            from (values(1,'closed','fixed','2026-12-07T00:00:00Z'),(2,'closed','expected','2026-12-11T12:00:00Z'),
                (5,'false_positive','false_positive','2026-12-11T12:00:00Z'),(3,'closed','fixed','2026-12-14T00:00:00Z'),
                (4,'closed','fixed','2026-12-11T12:00:00Z'),(9,'closed','fixed','2026-12-11T12:00:00Z')) item(id,state,class,at);
            insert into finding_status_history(finding_id,old_status,new_status,changed_at,changed_by,note)
            values(6,'new','closed','2026-12-11T12:00:00Z','untyped','sli.queue:{"classification":"fixed"}');
            """);
        var first = now.AddDays(-7).AddHours(-6);
        await RecordScore(admin, first, 1, "when_supported", true, true, ct);
        await RecordScore(admin, first.AddHours(23), 1, "always", true, true, ct);
        await RecordScore(admin, now.AddHours(-13), 1, "always", true, false, ct);
        await RecordScore(admin, now.AddHours(-12), 1, "when_supported", true, false, ct);

        var connections = new ScoreConnections(fixture);
        var principal = (await new Authentication().AuthenticateAsync(new DefaultHttpContext(), ct)).Principal!;
        var score = WithWeeklyCapabilities(Report("ad.infrastructure", ids: [1]));
        var queue = WithWeeklyCapabilities(Report("security.problems", fields: ["security", "identity_basic", "raw_evidence"], ids: [1]));
        Task<JsonObject> Read(long domain, params HomeReport[] reports)
        {
            var service = new HomeSummaryService(new Reports(reports), new DomainRepository(connections), new(new HomeSummaryRepository(connections)),
                problems: new ProblemRepository(connections, TimeProvider.System));
            return service.WeeklyTelegramAsync(principal, domain, "UTC", new(now.AddHours(-12).AddDays(-7), now.AddHours(-12)), ct);
        }

        var review = await Read(1, score, queue);
        Assert.Null(review["can_print"]);
        Assert.Equal("partial", review["score"].Text("state"));
        Assert.Null(review["score"]!["delta"]);
        Assert.Equal(88, review["score"]!["first"].Number("score"));
        Assert.Equal(100, review["score"]!["last"].Number("score"));
        Assert.True(review["decisions"].Text("state") == "available", review.ToJsonString());
        Assert.Equal(1, review["decisions"].Number("marked_fixed"));
        Assert.Equal(1, review["decisions"].Number("expected"));
        Assert.Equal(1, review["decisions"].Number("false_positive"));
        Assert.DoesNotContain("private note", review.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret-object", review.ToJsonString(), StringComparison.Ordinal);

        Assert.Equal(3, review["risks"]!["counts"].Number("critical"));
        Assert.Null(review["risks"]!["items"]);
        Assert.Equal("denied", (await Read(902, score, queue)).Text("state"));
        Assert.Equal("denied", (await Read(1, queue with { WeeklyDenied = true })).Text("state"));
        Assert.Equal("denied", (await Read(1, WithWeeklyCapabilities(Report("ad.infrastructure", ids: [1]), export: false))).Text("state"));
        var exportDenied = queue with { Capabilities = queue.Capabilities! with
        {
            Policies = [new("reports.export", "deny", true, false, JsonSerializer.SerializeToElement(new { kind = "domain", ids = new[] { 1 } }))]
        } };
        Assert.Equal("denied", (await Read(1, exportDenied)).Text("state"));
        var partialReview = await Read(1, score, queue with { WeeklyDenied = true });
        Assert.Equal("denied", partialReview["decisions"].Text("state"));
        Assert.Equal("denied", partialReview["risks"].Text("state"));
        var sourceDenied = queue with { Capabilities = queue.Capabilities! with
        {
            Policies = [new("field.security", "deny", true, false, JsonSerializer.SerializeToElement(new { kind = "channel", values = new[] { "Security" } }))]
        } };
        var restrictedReview = await Read(1, score, sourceDenied);
        Assert.Equal("partial", restrictedReview["score"].Text("state"));
        Assert.Equal("denied", restrictedReview["decisions"].Text("state"));
        Assert.Equal("denied", restrictedReview["risks"].Text("state"));
        Assert.Null(restrictedReview["risks"]!["counts"]);
    }

    private static HomeReport WithWeeklyCapabilities(HomeReport report, bool export = true) => report with
    {
        Capabilities = report.Capabilities! with { Capabilities = new HashSet<string>
            { "field.security", "field.identity_basic", "field.technical", "field.raw_evidence", "evidence.exact", "reports.export" } },
        Decision = export ? report.Decision with
        { Grants = report.Decision.Grants.Select(grant => grant with { AllowedActions = new HashSet<string> { "view", "export" } }).ToArray() }
            : report.Decision
    };

    [Fact]
    public async Task Retired_weekly_grants_are_unavailable_but_active_denials_block_telegram()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.SeedOwnerAsync(ct);
        var connections = new ScoreConnections(fixture);
        var reader = new AccessReadService(connections);
        var admin = Assert.IsType<Principal>(await reader.FindUserAsync(1, ct));
        var catalog = new HomeSummaryAccess(connections, new ReportRuleCatalog());
        Assert.DoesNotContain(await catalog.LoadWeeklyAsync(admin, ct), item => item.Key == "home.weekly-review");

        var loaded = await reader.LoadAsync(admin, ct);
        var effective = JsonSerializer.SerializeToNode(AccessReadProjection.Compose(admin, loaded.Facts,
            loaded.Capabilities, loaded.Reports, false))!;
        Assert.DoesNotContain(effective["reports"]!.AsArray(), item => item.Text("report_key") == "home.weekly-review");
        var options = JsonSerializer.SerializeToNode(await reader.GetGrantOptionsAsync(ct))!;
        Assert.DoesNotContain(options["items"]!.AsArray(), item => item.Text("report_key") == "home.weekly-review");
        var writer = new ReportAssignmentWriter(connections);
        Task<ReportAssignmentResult> Grant(object scope, string effect = "allow") => writer.CreateAsync(new(JsonSerializer.SerializeToElement(new
        {
            report_key = "home.weekly-review", subject_type = "user", subject_id = admin.Id, scope, effect,
            allowed_actions = new[] { "view", "export" }, field_categories = new[] { "security" }, business_reason = "Synthetic weekly permissions"
        })), new AssignmentActor("session", admin.Id), null, ct);
        await Assert.ThrowsAsync<AssignmentValidationException>(() => Grant(new { kind = "all" }));
        await Assert.ThrowsAsync<AssignmentValidationException>(() => Grant(new { kind = "domain", ids = new[] { 1 } }));
        Assert.NotEmpty(await catalog.LoadWeeklyAsync(admin, ct));
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into access_report_assignments(subject_type,subject_id,report_key,effect,scope_json,field_categories,allowed_actions,source_type,business_reason,created_by)
            values ('user',1,'home.weekly-review','deny','{"kind":"domain","ids":[1]}','{}','{}','direct','Synthetic denial',1)
            """, ct);
        Assert.Empty(await catalog.LoadWeeklyAsync(admin, ct));
        Assert.NotEmpty(await catalog.LoadAsync(admin, ct));
    }
}
