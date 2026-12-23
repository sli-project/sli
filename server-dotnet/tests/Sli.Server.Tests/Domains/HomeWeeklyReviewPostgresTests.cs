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
    [Theory]
    [InlineData("2026-03-09T12:00:00Z", "2026-03-02T05:00:00Z", "2026-03-09T04:00:00Z", 167)]
    [InlineData("2026-11-02T12:00:00Z", "2026-10-26T04:00:00Z", "2026-11-02T05:00:00Z", 169)]
    public void Weekly_review_uses_seven_closed_civil_days_including_dst(string now, string from, string to, int hours)
    {
        var query = HomeSummaryQuery.Parse(new QueryCollection(new Dictionary<string, StringValues>
        { ["contract"] = "v5", ["section"] = "weekly-review", ["tz"] = "America/New_York" }), DateTimeOffset.Parse(now));
        Assert.Equal(DateTimeOffset.Parse(from), query.Current.From);
        Assert.Equal(DateTimeOffset.Parse(to), query.Current.To);
        Assert.Equal(hours, query.Current.To.Subtract(query.Current.From).TotalHours);
    }

    [Fact]
    public async Task Weekly_review_separates_scopes_typed_decisions_and_current_risks_and_checks_print_grants()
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
        var queue = Report("security.problems", fields: ["security", "identity_basic", "raw_evidence"], ids: [1]);
        var printGrant = WithWeeklyCapabilities(Report(HomeWeeklyReview.PrintKey, fields: ["security"], ids: [1]), export: true);
        printGrant = printGrant with { Rule = printGrant.Rule with { RequiredFields = new HashSet<string> { "security" } } };
        Task<JsonObject> Read(string mode, long? domain, params HomeReport[] reports)
        {
            var query = new Dictionary<string, StringValues> { ["contract"] = "v5", ["section"] = mode };
            if (domain.HasValue) query["domain_id"] = domain.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
            var service = new HomeSummaryService(new Reports(reports.Select(report => WithWeeklyCapabilities(report)).ToArray()), new DomainRepository(connections), new(new HomeSummaryRepository(connections)),
                problems: new ProblemRepository(connections, TimeProvider.System));
            return service.BuildAsync(principal, HomeSummaryQuery.Parse(new QueryCollection(query), now), ct);
        }

        var review = await Read("weekly-review", null, score, queue);
        Assert.Equal(1, review.Number("domain_id"));
        Assert.Equal(false, review.Boolean("can_print"));
        Assert.Equal("partial", review["score"].Text("state"));
        Assert.Null(review["score"]!["delta"]);
        Assert.Equal(88, review["score"]!["first"].Number("score"));
        Assert.Equal(100, review["score"]!["last"].Number("score"));
        Assert.Single(review["score"]!["changes"]!.AsArray());
        Assert.True(review["decisions"].Text("state") == "available", review.ToJsonString());
        Assert.Equal(1, review["decisions"].Number("marked_fixed"));
        Assert.Equal(1, review["decisions"].Number("expected"));
        Assert.Equal(1, review["decisions"].Number("false_positive"));
        Assert.Equal(new long[] { 11, 10, 7 }, review["risks"]!["items"]!.AsArray().Select(item => item.Number("id")));
        Assert.DoesNotContain("private note", review.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain("secret-object", review.ToJsonString(), StringComparison.Ordinal);

        var print = await Read("weekly-print", 1, score, queue, printGrant);
        Assert.True(print.Text("state") == "available", print.ToJsonString());
        Assert.Equal(1, print["decisions"].Number("marked_fixed"));
        Assert.Equal(3, print["risks"]!["counts"].Number("critical"));
        Assert.Null(print["risks"]!["items"]);
        Assert.DoesNotContain("privileged-group-addition", print.ToJsonString(), StringComparison.Ordinal);
        var restricted = await Read("weekly-review", 1, Report("security.problems", fields: ["security"], ids: [1]));
        Assert.Equal("denied", restricted["score"].Text("state"));
        Assert.Equal("denied", restricted["decisions"].Text("state"));
        Assert.Equal(false, restricted.Boolean("can_print"));
        Assert.Equal("denied", (await Read("weekly-print", 1, queue, printGrant with { WeeklyDenied = true })).Text("state"));
        var exportDenied = printGrant with { Capabilities = printGrant.Capabilities! with
        {
            Policies = [new("reports.export", "deny", true, false, JsonSerializer.SerializeToElement(new { kind = "domain", ids = new[] { 1 } }))]
        } };
        Assert.Equal("denied", (await Read("weekly-print", 1, queue, exportDenied)).Text("state"));
        var partialPrint = await Read("weekly-print", 1, score, queue with { WeeklyDenied = true }, printGrant);
        Assert.Equal("denied", partialPrint["decisions"].Text("state"));
        Assert.Equal("denied", partialPrint["risks"].Text("state"));
        var sourceDenied = queue with { Capabilities = queue.Capabilities! with
        {
            Policies = [new("field.security", "deny", true, false, JsonSerializer.SerializeToElement(new { kind = "channel", values = new[] { "Security" } }))]
        } };
        var protectedPrint = await Read("weekly-print", 1, score, sourceDenied, printGrant);
        Assert.Equal("partial", protectedPrint["score"].Text("state"));
        Assert.Equal("denied", protectedPrint["decisions"].Text("state"));
        Assert.Equal("denied", protectedPrint["risks"].Text("state"));
        Assert.Null(protectedPrint["risks"]!["counts"]);
        Assert.Equal("denied", (await Read("weekly-print", 902, Report("security.problems", ids: [902]), printGrant)).Text("state"));
        Assert.Equal("denied", (await Read("weekly-review", 902, score, queue)).Text("state"));
        var other = await Read("weekly-review", 902, Report("ad.infrastructure", ids: [902]), Report("security.problems", ids: [902], fields: ["security", "identity_basic", "raw_evidence"]));
        Assert.Equal("missing", other["score"].Text("state"));
        Assert.Equal(1, other["decisions"].Number("marked_fixed"));
        Assert.Empty(other["risks"]!["items"]!.AsArray());
        Assert.Equal("select_domain", (await Read("weekly-review", null, score, Report("security.problems", ids: [902]))).Text("state"));
    }

    private static HomeReport WithWeeklyCapabilities(HomeReport report, bool export = false) => report with
    {
        Capabilities = report.Capabilities! with { Capabilities = new HashSet<string>
            { "field.security", "field.identity_basic", "field.technical", "field.raw_evidence", "evidence.exact", "reports.export" } },
        Decision = export ? report.Decision with
        { Grants = report.Decision.Grants.Select(grant => grant with { AllowedActions = new HashSet<string> { "view", "export" } }).ToArray() }
            : report.Decision
    };

    [Fact]
    public async Task Weekly_print_requires_explicit_domain_assignment_and_survives_schema_rollback_and_reapply()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await fixture.SeedOwnerAsync(ct);
        var connections = new ScoreConnections(fixture);
        var reader = new AccessReadService(connections);
        var admin = Assert.IsType<Principal>(await reader.FindUserAsync(1, ct));
        var catalog = new HomeSummaryAccess(connections, new ReportRuleCatalog());
        Assert.DoesNotContain(await catalog.LoadWeeklyAsync(admin, ct), item => item.Key == HomeWeeklyReview.PrintKey);

        var options = JsonSerializer.SerializeToNode(await reader.GetGrantOptionsAsync(ct))!;
        var option = Assert.Single(options["items"]!.AsArray(), item => item.Text("report_key") == HomeWeeklyReview.PrintKey);
        Assert.Equal(new[] { "domain" }, option!["scope_kinds"]!.AsArray().Select(item => item!.GetValue<string>()));
        Assert.Equal(new[] { "export", "view" }, option["allowed_actions"]!.AsArray().Select(item => item!.GetValue<string>()));
        var writer = new ReportAssignmentWriter(connections);
        Task<ReportAssignmentResult> Grant(object scope, string effect = "allow") => writer.CreateAsync(new(JsonSerializer.SerializeToElement(new
        {
            report_key = HomeWeeklyReview.PrintKey, subject_type = "user", subject_id = admin.Id, scope, effect,
            allowed_actions = new[] { "view", "export" }, field_categories = new[] { "security" }, business_reason = "Synthetic weekly permissions"
        })), new AssignmentActor("session", admin.Id), null, ct);
        await Assert.ThrowsAsync<AssignmentValidationException>(() => Grant(new { kind = "all" }));
        await Grant(new { kind = "domain", ids = new[] { 1 } });
        HomeReport print = Assert.Single(await catalog.LoadWeeklyAsync(admin, ct), item => item.Key == HomeWeeklyReview.PrintKey);
        Assert.True(print.Fields([1], "security"));
        Assert.False(print.Fields([902], "security"));
        Assert.DoesNotContain(await catalog.LoadAsync(admin, ct), item => item.Key == HomeWeeklyReview.PrintKey);

        await fixture.RollbackAfterAsync(592, ct);
        Assert.DoesNotContain(await catalog.LoadWeeklyAsync(admin, ct), item => item.Key == HomeWeeklyReview.PrintKey);
        await fixture.Pg.ApplyFileAsync(MigrationDirectory.Read(593).Single(item => item.Version == 593).Path, null, ct);
        Assert.Contains(await catalog.LoadWeeklyAsync(admin, ct), item => item.Key == HomeWeeklyReview.PrintKey);
        await Grant(new { kind = "domain", ids = new[] { 1 } }, "deny");
        Assert.DoesNotContain(await catalog.LoadWeeklyAsync(admin, ct), item => item.Key == HomeWeeklyReview.PrintKey);
    }
}
