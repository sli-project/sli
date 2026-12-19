using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class DcAuditEventPostgresTests
{
    private static DetectionRow Row(int kind) => new(
        new DetectionRef(new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", ""), "core_event", "1", new string('a', 64)),
        DateTimeOffset.UtcNow.AddMinutes(-1), kind, "dc.example.test",
        new JsonObject { ["Channel"] = "Application", ["CrashOnAuditFailValue"] = "0",
            ["TargetUserSid"] = "S-1-5-21-100000001-200000002-300000003-1139",
            ["PreviousTime"] = "2026-10-02T00:01:00Z", ["NewTime"] = "2026-10-02T00:11:00Z" })
    {
        Channel = kind == 104 ? "System" : "Security",
        Provider = kind is 104 or 1104 or 1108 ? "Microsoft-Windows-Eventlog" : "Microsoft-Windows-Security-Auditing"
    };

    [Theory]
    [InlineData(4794, "qw.dc-dsrm-password")]
    [InlineData(104, "qw.dc-log-cleared")]
    [InlineData(4702, "qw.dc-task-updated")]
    [InlineData(1104, "qw.dc-security-log-full")]
    [InlineData(1108, "qw.dc-eventlog-error")]
    [InlineData(4612, "qw.dc-audit-loss")]
    [InlineData(4621, "qw.dc-audit-recovery")]
    [InlineData(4906, "qw.dc-audit-fail-disabled")]
    [InlineData(4704, "qw.dc-right-assigned")]
    [InlineData(4705, "qw.dc-right-removed")]
    [InlineData(4865, "qw.dc-forest-entry-added")]
    [InlineData(4866, "qw.dc-forest-entry-removed")]
    [InlineData(4867, "qw.dc-forest-entry-changed")]
    [InlineData(4907, "qw.dc-sacl-changed")]
    [InlineData(4912, "qw.dc-user-audit-changed")]
    [InlineData(4616, "qw.dc-time-changed")]
    public void Each_rule_requires_its_own_provider_channel_and_source(int kind, string rule)
    {
        var row = Row(kind);
        var now = DateTimeOffset.UtcNow;
        var signal = Assert.Single(AttackPrecursors.DetectEvents([row], now));
        Assert.Equal(rule, signal.Text("rule_id"));
        var definition = AttackPrecursors.PolicyDefinition(signal);
        Assert.Equal("high", definition["risk"].Text("class"));
        var access = ProblemLifecycleTests.Access("security.queue");
        var restricted = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
        var finding = new JsonObject { ["id"] = 1, ["rule_code"] = "semantic." + rule, ["target"] = "private-object",
            ["actor"] = "private-actor", ["source"] = "private-host", ["severity"] = "high" };
        foreach (var language in new[] { "ru", "en" })
        {
            var card = ProblemPresentation.Finding(finding, access, language);
            foreach (var suffix in new[] { "title", "what", "why", "next", "rule" })
                Assert.True(ProblemPresentation.HasRuleMessage("semantic." + rule, suffix, language), $"{rule} {suffix} {language}");
            Assert.Contains($"({kind})", card.Text("rule_name"));
            Assert.NotEqual(card.Text("rule_name"), card.Text("title_text"));
            string headline = NotificationMessage.ProblemHeadline(finding, "high", access, language);
            Assert.Contains(card.Text("title_text")!, headline);
            Assert.DoesNotContain(card.Text("rule_name")!, headline);
            Assert.DoesNotContain("private-", NotificationMessage.ProblemHeadline(finding, "high", restricted, language));
            Assert.DoesNotContain("private-", ProblemPresentation.RuleMessage(finding, "what", language, restricted).Text("text"));
        }
        Assert.Empty(AttackPrecursors.DetectEvents([
            row with { Channel = "Application" },
            row with { Provider = "Other" },
            row with { Ref = row.Ref with { Scope = row.Ref.Scope with { PluginId = "sli.workstations" } } }
        ], now));
    }

    [Fact]
    public void Routine_time_sync_and_enabling_audit_fail_are_not_alerts_and_security_has_one_rule()
    {
        var clock = Row(4616);
        clock.Fields!["SubjectUserSid"] = "S-1-5-19";
        clock.Fields["ProcessName"] = @"C:\Windows\System32\svchost.exe";
        var policy = Row(4906);
        policy.Fields!["CrashOnAuditFailValue"] = "1";
        var cleared = Row(104);
        cleared.Fields!["Channel"] = "Security";
        Assert.Empty(AttackPrecursors.DetectEvents([clock, policy, Row(104) with { Fields = new() }], DateTimeOffset.UtcNow));
        Assert.Equal("qw.security-log-cleared", Assert.Single(AttackPrecursors.DetectEvents([cleared], DateTimeOffset.UtcNow)).Text("rule_id"));
    }

    [Fact]
    public async Task Upgrade_publishes_dc_evidence_without_sigma_once_and_preserves_it_on_downgrade()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 584);
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/585_dc_audit_detections.sql");
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true)
            """, ct);
        var dc = (Guid.NewGuid(), Guid.NewGuid(), 900001L, 1L);
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Item1, dc.Item2, dc.Item3, dc.Item4,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var at = DateTimeOffset.UtcNow.AddMinutes(-1);
        var fields = new Dictionary<string, string> {
            ["TaskName"] = @"\Operations\Nightly", ["CrashOnAuditFailValue"] = "0",
            ["TargetUserSid"] = "S-1-5-21-100000001-200000002-300000003-1139",
            ["TaskContentNew"] = "<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'><Actions><Exec><Command>synthetic.exe</Command></Exec></Actions></Task>",
            ["PreviousTime"] = "2026-10-02T00:01:00Z", ["NewTime"] = "2026-10-02T00:11:00Z",
            ["SubjectUserName"] = "operator", ["SubjectUserSid"] = "S-1-5-21-100000001-200000002-300000003-1111"
        };
        int[] security = [4794,4702,1104,1108,4612,4621,4906,4704,4705,4865,4866,4867,4907,4912,4616];
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: security, registered: dc,
                nativeFields: fields, occurredAt: at, includeDefaultFields: false), ct);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [104], registered: dc, eventChannel: "System",
                nativeFields: new Dictionary<string, string> { ["Channel"] = "Application" }, occurredAt: at,
                packetId: Guid.NewGuid(), sequence: 2, firstRecordId: 200), ct);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
        async Task<int> Run()
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            var jobs = await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }
        Assert.Equal(security.Length + 1, await Run());
        var results = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        Assert.Equal(0, results.Number("failed"));
        Assert.Equal(security.Length + 1, results.Number("published"));
        Assert.Equal(0, await Run());
        await using (var notifications = new NpgsqlCommand("""
            select count(*) from notification_outbox o
            join semantic_finding_publications p on p.scenario_id=o.publication_scenario_id
            join findings f on f.id=p.finding_id
            where o.channel='telegram' and o.state='pending' and o.object_severity='high'
              and f.rule_code like 'semantic.qw.dc-%'
              and public.semantic_finding_in_domains_v265(f.id,array[1::bigint])
              and not public.semantic_finding_in_domains_v265(f.id,array[2::bigint])
            """, owner))
            Assert.Equal((long)security.Length + 1, await notifications.ExecuteScalarAsync(ct));
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var session = new SemanticSession(worker, tx);
            var signal = (await session.QueryAsync("""
                select document_json from public.semantic_qw_signals where document_json->>'rule_id'='qw.dc-log-cleared'
                """, ct)).Single()!["document_json"]!.AsObject();
            signal["attack_context"]!["host"] = "wrong.example.test";
            await Assert.ThrowsAsync<InvalidDataException>(() => DcAuditEvents.ReadFacts(session, signal, new(), ct));
            await tx.RollbackAsync(ct);
        }
        await using var verify = new NpgsqlCommand("""
            select f.rule_code,f.target,e.event_kind,e.fields->>'task_command',target.entity_type
            from findings f join finding_event_copies337 e on e.finding_id=f.id and e.evidence_role='semantic_scenario'
            left join finding_entities target on target.finding_id=f.id and target.entity_role='target_entity'
            where f.severity='high' and f.rule_code like 'semantic.qw.dc-%'
            """, owner);
        await using (var rows = await verify.ExecuteReaderAsync(ct))
        {
            var copied = new Dictionary<int, string?>();
            while (await rows.ReadAsync(ct))
            {
                int kind = rows.GetInt32(2);
                copied.Add(kind, rows.IsDBNull(1) ? null : rows.GetString(1));
                if (kind == 4702)
                {
                    Assert.Equal("synthetic.exe", rows.GetString(3));
                    Assert.Equal("scheduled_task", rows.GetString(4));
                }
                if (kind == 104)
                {
                    Assert.Equal("log_source", rows.GetString(4));
                    var finding = new JsonObject { ["rule_code"] = rows.GetString(0), ["target"] = copied[kind] };
                    foreach (var language in new[] { "ru", "en" })
                        Assert.Contains("Application", ProblemPresentation.RuleMessage(finding, "what", language).Text("text"));
                }
            }
            Assert.Equal(security.Append(104).Order(), copied.Keys.Order());
            Assert.Equal(fields["TargetUserSid"], copied[4912]);
            var audit = new JsonObject
            {
                ["rule_code"] = "semantic.qw.dc-user-audit-changed", ["target"] = copied[4912], ["deferred_until"] = null,
                ["severity"] = "high", ["id"] = 1,
                ["evidence"] = new JsonArray(new JsonObject { ["identity_domain_min"] = 1, ["identity_domain_max"] = 1 })
            };
            await ProblemRepository.AttachQueueNames(new JsonArray(audit), (family, domains, _) =>
            {
                Assert.Equal(1, Assert.Single(domains));
                var snapshot = new JsonObject { ["users"] = new JsonArray(new JsonObject
                    { ["sid"] = fields["TargetUserSid"], ["samAccountName"] = "audited" }) };
                return Task.FromResult<List<JsonObject>>(family == "users_v2"
                    ? [new JsonObject { ["domain_id"] = 1, ["snapshot"] = snapshot }] : []);
            }, ct);
            foreach (var language in new[] { "en", "ru" })
            {
                var card = ProblemPresentation.Finding(audit, ProblemLifecycleTests.Access("security.queue"), language, queue: true);
                Assert.Equal("audited", card["queue_participant"]?.ToString());
                Assert.Equal("audited", card["entity_text"]?.ToString());
                var denied = ProblemLifecycleTests.Access("security.queue", fields: ["security"]);
                Assert.DoesNotContain("audited", ProblemPresentation.Finding(audit, denied, language, queue: true).ToJsonString());
            }
            Assert.Equal("Application", copied[104]);
            Assert.Equal(@"\Operations\Nightly", copied[4702]);
        }
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        await using var rollback = new NpgsqlCommand("""
            select exists(select 1 from findings where rule_code='semantic.qw.dc-dsrm-password')
               and not exists(select 1 from semantic_policy_admission where policy_id like 'default:qw.dc-%' and enabled)
            """, owner);
        Assert.Equal(true, await rollback.ExecuteScalarAsync(ct));
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(0, await Run());
    }
}
