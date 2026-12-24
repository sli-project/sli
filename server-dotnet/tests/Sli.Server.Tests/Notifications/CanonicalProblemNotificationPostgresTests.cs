using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access.Administration;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Notifications;

[Collection("Semantic producer environment")]
public sealed class CanonicalProblemNotificationPostgresTests
{
    private const string Subject = "S-1-5-21-100000001-200000002-300000003-1001";

    // The approved version 2 definitions, as installed by earlier releases.
    internal static async Task PolicyAsync(NpgsqlConnection owner, string id, CancellationToken ct,
        bool enabled = true, string rationale = "Bounded Stage-8 L1 SHADOW policy match")
    {
        // The scenes use changes of the last minutes: the check was switched on a day earlier.
        string switched = DateTimeOffset.UtcNow.AddDays(-1).ToString("O");
        var (action, scenario, roles, title, explanation, points) = id switch
        {
            "l1-audit-policy-changed" => ("audit.policy.changed", "security.audit_controls_changed",
                new[] { "source_host", "actor" }, "Audit policy was changed",
                "Exact named EventData from Event 4719 was observed", 75),
            "l1-privileged-group-member-added" => ("group.member.added", "security.privileged_group_member_added",
                new[] { "source_host", "container_entity", "target_entity" }, "Member was added to a privileged group",
                "Exact group and member identities were observed", 85),
            _ => ("scheduled_task.created", "security.scheduled_task_created",
                new[] { "source_host", "target_entity" }, "Scheduled task was registered",
                "Exact Task Scheduler Event 106 action was observed", 65)
        };
        var definition = new JsonObject
        {
            ["type"] = "scenario_policy", ["source_selector"] = new JsonObject { ["action_kind"] = action },
            ["scenario_kind"] = scenario, ["result_class"] = "security_incident",
            ["strict_roles"] = new JsonArray(roles.Select(x => (JsonNode?)x).ToArray()),
            ["merge_window_seconds"] = 300, ["title"] = title, ["explanation"] = explanation,
            ["expected_evidence_count"] = 1, ["required_controls"] = new JsonArray(), ["allowed_lateness_seconds"] = 60,
            ["risk"] = new JsonObject { ["class"] = points >= 70 ? "high" : "medium", ["raw_score"] = points.ToString(),
                ["display_points"] = points, ["hard_critical"] = false, ["rationale"] = rationale }
        };
        await using var insert = new NpgsqlCommand($"""
            insert into semantic_risk_policies(policy_id,policy_version,source_kind,lifecycle_status,definition_json,definition_sha256)
            values('{id}',2,'canonical_action','draft',@doc::jsonb,@hash);
            insert into semantic_risk_policy_subscriptions(policy_id,policy_version,source_kind,selector_value,definition_sha256)
            select policy_id,policy_version,source_kind,'{action}',definition_sha256 from semantic_risk_policies
            where policy_id='{id}' and policy_version=2;
            update semantic_risk_policies set lifecycle_status='shadow' where policy_id='{id}' and policy_version=2;
            insert into semantic_policy_admission(policy_id,policy_version,enabled,updated_by,updated_at)
            values('{id}',2,{(enabled ? "true" : "false")},'fixture','{switched}');
            """, owner);
        insert.Parameters.AddWithValue("doc", definition.ToJsonString());
        insert.Parameters.AddWithValue("hash", Convert.FromHexString(SemanticJson.Hash(definition)));
        await insert.ExecuteNonQueryAsync(ct);
    }

    private sealed class Factory(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private sealed class Scene : IAsyncDisposable
    {
        private readonly SemanticProducerPostgresTests.Admission environment = new();
        private PasswordProducerRuntime runtime = null!;
        private NpgsqlConnection worker = null!;
        private SemanticProduction production = null!;
        private int sequence;
        internal readonly SqlPostgresFixture Fixture = new();
        internal NpgsqlConnection Owner = null!;
        // Start of one merge window, so that close events stay in one scenario.
        internal readonly DateTimeOffset At = DateTimeOffset.FromUnixTimeSeconds(
            (DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 600) / 300 * 300);

        internal static async Task<Scene> StartAsync(CancellationToken ct, int? throughVersion = null)
        {
            var scene = new Scene();
            scene.environment.Set("SLI_PLUGIN_LOCK_DIR",
                Path.Combine(PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
            await scene.Fixture.StartAsync(ct, throughVersion: throughVersion);
            scene.Owner = await scene.Fixture.Pg.OpenAsync(ct);
            var agent = ShortEventAdmissionPostgresTests.Agent;
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(scene.Owner, agent, agent, 900001, 1,
                "dc.example.test", "Security", ct, "System", history: true, completePolicy: true);
            var fixture = scene.Fixture;
            scene.runtime = PasswordProducerRuntime.Create(
                key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
                _ => throw new InvalidOperationException());
            scene.worker = await scene.runtime.OpenAsync(ct);
            scene.production = new SemanticProduction(scene.runtime,
                SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable), SemanticRuntimeSettings.FindingsMode, 32);
            return scene;
        }

        internal async Task Event(int kind, DateTimeOffset at, Dictionary<string, string> fields, CancellationToken ct,
            bool history = false)
        {
            fields.TryAdd("SubjectUserSid", Subject);
            fields.TryAdd("SubjectUserName", "operator");
            var agent = ShortEventAdmissionPostgresTests.Agent;
            ++sequence;
            await ShortEventAdmissionPostgresTests.WriteAsync(Fixture, await ShortEventAdmissionPostgresTests.SeedAsync(
                Owner, ct, eventKinds: [kind], registered: (agent, agent, 900001, 1), nativeFields: fields,
                occurredAt: at, sequence: sequence, firstRecordId: sequence, packetId: Guid.NewGuid(),
                history: history), ct);
        }

        internal Task Audit(DateTimeOffset at, CancellationToken ct, int setting = 0, bool history = false) =>
            Event(4719, at, new()
            {
                ["CategoryId"] = "%%8273", ["SubcategoryGuid"] = $"{{0cce92{21 + setting:x2}-69ae-11d9-bed3-505054503030}}",
                ["AuditPolicyChanges"] = "%%8449"
            }, ct, history);

        internal async Task Publish(CancellationToken ct)
        {
            await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 32, ct);
            Assert.Equal(0, (await production.ProcessOutbox(worker, ct)).Number("failed"));
            var risk = await production.ProcessRisk(worker, ct);
            if (risk.Number("failed") > 0) await Fixture.AssertNoSqlErrorsAsync(ct);
            Assert.Equal(0, risk.Number("failed"));
        }

        internal async Task<long> Count(string sql, CancellationToken ct)
        {
            await using var command = new NpgsqlCommand(sql, Owner);
            return Convert.ToInt64(await command.ExecuteScalarAsync(ct));
        }

        internal Task<long> Messages(CancellationToken ct) =>
            Count("select count(*) from notification_outbox where state<>'cancelled'", ct);

        public async ValueTask DisposeAsync()
        {
            await worker.DisposeAsync();
            await runtime.DisposeAsync();
            await Owner.DisposeAsync();
            await Fixture.DisposeAsync();
            environment.Dispose();
        }
    }

    internal static Task<JsonObject> Rules(SqlPostgresFixture fixture, string action = "", JsonObject? body = null) =>
        new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub()).RulesAsync(
            new Principal("session", 1, "admin", "platform-owner"), action, body?.DeepClone().AsObject(),
            ProblemLifecycleTests.Access("security.queue"), true, "en", TestContext.Current.CancellationToken);

    internal static JsonObject Rule(string name, string channel, params string[] kinds) => new()
    {
        ["name"] = name, ["enabled"] = true, ["object_kind"] = "semantic_finding", ["minimum_severity"] = "low",
        ["kinds"] = new JsonArray(kinds.Select(x => (JsonNode?)x).ToArray()),
        ["recipients"] = new JsonArray(new JsonObject { ["channel"] = channel, ["recipient_user_id"] = 1 })
    };

    private static async Task<NotificationJob> LeaseAsync(Scene scene, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("""
            update notification_outbox set state='sending',lease_token=gen_random_uuid(),lease_until=now()+interval '5 minutes'
            where id=(select id from notification_outbox where state='pending' order by evidence_at,channel limit 1)
            returning id,lease_token,object_id
            """, scene.Owner);
        await using var row = await command.ExecuteReaderAsync(ct);
        Assert.True(await row.ReadAsync(ct));
        return new NotificationJob(row.GetGuid(0), Guid.Empty, 1, "semantic_finding", row.GetGuid(2),
            1, 0, row.GetGuid(1), scene.At.UtcDateTime, "high", "live", 0);
    }

    [Fact]
    public async Task Audit_change_reaches_matching_rules_once_per_operation_and_channel()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct);
        await PolicyAsync(scene.Owner, "l1-audit-policy-changed", ct);
        await Rules(scene.Fixture, "", Rule("Audit", "telegram", "security.audit_controls_changed"));
        await Rules(scene.Fixture, "", Rule("All", "smtp"));
        await Rules(scene.Fixture, "", Rule("Unrelated", "webhook", "qw.password-spray"));

        for (int i = 0; i < 8; i++) await scene.Audit(scene.At.AddMilliseconds(i), ct, i);
        await scene.Publish(ct);
        Assert.Equal(2, await scene.Messages(ct));
        await scene.Publish(ct);
        Assert.Equal(2, await scene.Count("select count(*) from notification_outbox where state='pending'", ct));

        // A later independent change is a new message, also after the first was sent.
        await PostCollectionPostgres.Sql(scene.Owner, "update notification_outbox set state='accepted',result_code='accepted' where state='pending'", ct);
        await scene.Audit(scene.At.AddSeconds(60), ct, 1);
        await scene.Publish(ct);
        Assert.Equal(4, await scene.Messages(ct));
        await PostCollectionPostgres.Sql(scene.Owner, "update notification_outbox set state='accepted',result_code='accepted' where state='pending'", ct);
        await scene.Audit(scene.At.AddSeconds(65), ct, 2);
        await scene.Publish(ct);
        Assert.Equal(4, await scene.Messages(ct));

        // Late evidence joins two unsent operations.
        await scene.Audit(scene.At.AddSeconds(100), ct, 3);
        await scene.Audit(scene.At.AddSeconds(128), ct, 4);
        await scene.Publish(ct);
        Assert.Equal(8, await scene.Messages(ct));
        await scene.Audit(scene.At.AddSeconds(114), ct, 5);
        await scene.Publish(ct);
        Assert.Equal(6, await scene.Messages(ct));

        // A change after the problem was closed, in a later window, notifies again.
        await PostCollectionPostgres.Sql(scene.Owner, """
            insert into finding_status_history(finding_id,old_status,new_status,changed_at,changed_by,note)
            select id,status,'closed',now(),'fixture','reviewed' from findings;
            update findings set status='closed',closed_at=now(),status_reason='reviewed'
            """, ct);
        await scene.Audit(scene.At.AddSeconds(400), ct, 6);
        await scene.Publish(ct);
        Assert.Equal(8, await scene.Messages(ct));
        Assert.Equal(0, await scene.Count("select count(*) from notification_outbox where channel='webhook'", ct));

        var job = await LeaseAsync(scene, ct);
        await using var delivery = new NotificationDatabase(scene.Fixture.Dsn("sli_notification_login"));
        await using var sender = await delivery.OpenAsync(ct);
        await using var tx = await sender.BeginTransactionAsync(ct);
        Task<string> Format(string scope) => NotificationAlert.FormatAsync(sender, tx, job, "https://sli.example.test",
            ProblemLifecycleTests.Access("security.queue", scope), null, ct);
        Assert.Contains("https://sli.example.test", await Format("{\"kind\":\"all\"}"));
        Assert.Contains("https://sli.example.test", await Format("{\"kind\":\"domain\",\"ids\":[1]}"));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => Format("{\"kind\":\"domain\",\"ids\":[2]}"));
    }

    [Theory]
    [InlineData("l1-privileged-group-member-added", 4728, "semantic.security.privileged_group_member_added")]
    [InlineData("l1-scheduled-task-created", 4698, "semantic.security.scheduled_task_created")]
    public async Task Legacy_canonical_problem_reaches_the_recipient_once(string policy, int kind, string rule)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct);
        await PolicyAsync(scene.Owner, policy, ct);
        await Rules(scene.Fixture, "", Rule("Kind", "telegram", rule["semantic.".Length..]));
        await scene.Event(kind, scene.At, kind == 4728
            ? new() { ["TargetSid"] = "S-1-5-21-100000001-200000002-300000003-512", ["TargetUserName"] = "Domain Admins",
                ["MemberSid"] = "S-1-5-21-100000001-200000002-300000003-1002", ["MemberName"] = "CN=fixture,DC=example,DC=test" }
            : new() { ["TaskName"] = "Fixture Task" }, ct);
        await scene.Publish(ct);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Count($"""
            select count(*) from notification_outbox j join semantic_finding_publications p on p.scenario_id=j.object_id
            join findings f on f.id=p.finding_id where f.rule_code='{rule}' and j.state='pending' and j.delivery_reason<>'repeat'
            """, ct));
        Assert.Equal(1, await scene.Messages(ct));
    }

    [Theory]
    [InlineData("forged")]
    [InlineData("disabled")]
    [InlineData("history")]
    public async Task Unapproved_disabled_or_imported_evidence_sends_nothing(string variant)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct);
        await PolicyAsync(scene.Owner, "l1-audit-policy-changed", ct, enabled: variant != "disabled",
            rationale: variant == "forged" ? "Edited on the server" : "Bounded Stage-8 L1 SHADOW policy match");
        await Rules(scene.Fixture, "", Rule("All", "telegram"));
        await scene.Audit(scene.At, ct, history: variant == "history");
        await scene.Publish(ct);
        Assert.Equal(0, await scene.Messages(ct));
        Assert.Equal(variant == "disabled" ? 0 : 1, await scene.Count("select count(*) from findings", ct));
        if (variant != "disabled") return;
        // Switched on after the change: it is published, only the next one is sent.
        await PostCollectionPostgres.Sql(scene.Owner,
            $"update semantic_policy_admission set enabled=true,updated_at='{scene.At.AddSeconds(600):O}'", ct);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Count("select count(*) from findings", ct));
        Assert.Equal(0, await scene.Messages(ct));
        await scene.Audit(scene.At.AddSeconds(400), ct, 1);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Messages(ct));
    }

    [Fact]
    public async Task Saving_the_same_value_keeps_the_time_of_switching_on()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct);
        await PolicyAsync(scene.Owner, "l1-audit-policy-changed", ct, enabled: false);
        await Rules(scene.Fixture, "", Rule("All", "telegram"));
        await Switch(scene, true, ct);
        // Switched on an hour ago; a later change is still waiting when the same value is saved.
        await PostCollectionPostgres.Sql(scene.Owner,
            "update semantic_policy_admission set updated_at=now()-interval '1 hour'", ct);
        await scene.Audit(DateTimeOffset.UtcNow.AddMinutes(-30), ct);
        await Switch(scene, true, ct);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Messages(ct));

        await Switch(scene, false, ct);
        await scene.Audit(DateTimeOffset.UtcNow.AddHours(-1), ct, 1);
        await Switch(scene, true, ct);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Messages(ct));
        await scene.Audit(DateTimeOffset.UtcNow, ct, 2);
        await scene.Publish(ct);
        Assert.Equal(2, await scene.Messages(ct));
    }

    [Theory]
    [InlineData(30, 1)]
    [InlineData(3600, 0)]
    public async Task Change_stamped_before_switching_on_is_sent_only_within_the_clock_tolerance(int seconds, int messages)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct);
        await PolicyAsync(scene.Owner, "l1-audit-policy-changed", ct, enabled: false);
        await Rules(scene.Fixture, "", Rule("All", "telegram"));
        var switching = DateTimeOffset.UtcNow;
        await Switch(scene, true, ct);
        await scene.Audit(switching.AddSeconds(-seconds), ct);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Count("select count(*) from findings", ct));
        Assert.Equal(messages, await scene.Messages(ct));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Upgrade_sends_nothing_about_earlier_changes(bool switchedOnBefore)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct, throughVersion: 751);
        await PolicyAsync(scene.Owner, "l1-audit-policy-changed", ct, enabled: switchedOnBefore);
        await Rules(scene.Fixture, "", Rule("All", "telegram"));
        await scene.Audit(scene.At.AddHours(-20), ct);
        await scene.Audit(scene.At, ct, 1);
        await scene.Audit(scene.At.AddSeconds(60), ct, 2);
        await scene.Publish(ct);
        // Collected before the upgrade and not processed yet.
        await scene.Audit(scene.At.AddSeconds(120), ct, 3);
        const string rows = """
            select (select count(*) from notification_outbox)+(select count(*) from notification_deferred560)
            """;
        Assert.Equal(0, await scene.Count(rows, ct));

        await scene.Fixture.Pg.ApplyFileAsync(MigrationDirectory.Read(752).First(m => m.Version == 752).Path, null, ct);
        await scene.Publish(ct);
        if (!switchedOnBefore)
        {
            Assert.Equal(0, await scene.Count(rows, ct));
            await Switch(scene, true, ct);
            await scene.Publish(ct);
        }
        await scene.Publish(ct);
        Assert.True(await scene.Count("select count(*) from findings", ct) > 0);
        Assert.Equal(0, await scene.Messages(ct));
        Assert.Equal(0, await scene.Count("select count(*) from notification_deferred560", ct));
        await scene.Audit(DateTimeOffset.UtcNow, ct, 4);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Messages(ct));
    }

    private static Task Switch(Scene scene, bool enabled, CancellationToken ct) =>
        new SemanticGovernance(new SemanticDatabase(new Factory(scene.Fixture))).ChangeAsync(new JsonObject
        {
            ["action"] = "policy_admission", ["policy_id"] = "l1-audit-policy-changed", ["policy_version"] = 2,
            ["enabled"] = enabled, ["reason"] = "fixture decision"
        }, new Principal("session", 1, "admin", "platform-owner"), "192.0.2.1", ct);

    [Theory]
    [InlineData("delete from finding_event_copies337")]
    [InlineData("update finding_event_copies337 set domain_id=2")]
    [InlineData("update finding_event_copies337 set method=jsonb_set(method,'{$provider}','\"Other\"')")]
    [InlineData("update finding_event_copies337 set fields=jsonb_set(fields,'{SubcategoryGuid}','\"{00000000-0000-0000-0000-000000000000}\"')")]
    [InlineData("update semantic_risk_evaluation_jobs set policy_id='l1-other'")]
    [InlineData("update canonical_actions set action_kind='eventlog.cleared'")]
    [InlineData("update semantic_processing_outbox set status='failed',last_error_code='fixture' where job_kind='normalize_event'", "historical_replay")]
    public async Task Proof_rejects_evidence_that_does_not_match(string change, string? reason = null)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct);
        await PolicyAsync(scene.Owner, "l1-audit-policy-changed", ct);
        await scene.Audit(scene.At, ct);
        await scene.Publish(ct);
        const string proof = """
            select string_agg(proof.reason,',') from semantic_finding_publications p
            cross join lateral canonical_problem_proof752(p.scenario_id,p.first_job_id) proof
            """;
        await using var tx = await scene.Owner.BeginTransactionAsync(ct);
        await using var read = new NpgsqlCommand(proof, scene.Owner, tx);
        Assert.Equal("live", await read.ExecuteScalarAsync(ct));
        // Superuser fixture edit of immutable records; triggers stay out of the way.
        await using (var forge = new NpgsqlCommand("set local session_replication_role=replica;" +
            (change.Contains("policy_id") ? "update semantic_finding_publications set first_job_id=gen_random_uuid()" : change),
            scene.Owner, tx))
            Assert.True(await forge.ExecuteNonQueryAsync(ct) > 0);
        Assert.Equal((object?)reason ?? DBNull.Value, await read.ExecuteScalarAsync(ct));
        await tx.RollbackAsync(ct);
    }

    [Fact]
    public async Task Upgrade_from_751_sends_nothing_old_and_rollback_reapplies()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scene = await Scene.StartAsync(ct, throughVersion: 751);
        await PolicyAsync(scene.Owner, "l1-audit-policy-changed", ct);
        await PostCollectionPostgres.Sql(scene.Owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true)
            """, ct);
        await scene.Audit(scene.At, ct);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Count("select count(*) from findings", ct));
        Assert.Equal(0, await scene.Count("select count(*) from notification_outbox", ct));

        var path = MigrationDirectory.Read(752).First(m => m.Version == 752).Path;
        await scene.Fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.Equal(0, await scene.Count("select count(*) from notification_outbox", ct));
        await scene.Audit(scene.At.AddSeconds(60), ct, 1);
        await scene.Publish(ct);
        Assert.Equal(1, await scene.Messages(ct));

        // Three queued messages of the new kind (waiting, being sent, deferred) and one of another kind.
        await scene.Audit(scene.At.AddSeconds(80), ct, 4);
        await scene.Audit(scene.At.AddSeconds(100), ct, 5);
        await scene.Publish(ct);
        Assert.Equal(3, await scene.Messages(ct));
        await LeaseAsync(scene, ct);
        await PostCollectionPostgres.Sql(scene.Owner, """
            with moved as (delete from notification_outbox where id=(
                select id from notification_outbox where state='pending' order by evidence_at desc limit 1) returning *)
            insert into notification_deferred560(id,object_kind,object_id,recipient_user_id,channel,change_key,created_at,row_json)
            select id,object_kind,object_id,recipient_user_id,channel,change_key,created_at,to_jsonb(moved) from moved;
            insert into notification_outbox
            select (jsonb_populate_record(null::notification_outbox,to_jsonb(j)||jsonb_build_object(
                'id',gen_random_uuid(),'object_id',gen_random_uuid(),'object_kind','test_problem',
                'publication_scenario_id',null,'change_key','initial','evidence_at',j.evidence_at+interval '1 day'))).*
            from notification_outbox j where j.state='pending' limit 1
            """, ct);

        await scene.Fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        const string queued = """
            select (select count(*) from notification_outbox
                    where object_kind='semantic_finding' and state in ('pending','retry','sending'))
                 + (select count(*) from notification_deferred560)
            """;
        Assert.Equal(0, await scene.Count(queued, ct));
        Assert.Equal(1, await scene.Count(
            "select count(*) from notification_outbox where object_kind='test_problem' and state='pending'", ct));
        await scene.Audit(scene.At.AddSeconds(120), ct, 2);
        await scene.Publish(ct);
        Assert.Equal(0, await scene.Count(queued, ct));

        // A server that does not find the domain check refuses such a message.
        await PostCollectionPostgres.Sql(scene.Owner,
            "update notification_outbox set state='pending' where object_kind='semantic_finding'", ct);
        var job = await LeaseAsync(scene, ct);
        await using (var delivery = new NotificationDatabase(scene.Fixture.Dsn("sli_notification_login")))
        {
            await using var sender = await delivery.OpenAsync(ct);
            await using var tx = await sender.BeginTransactionAsync(ct);
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() => NotificationAlert.FormatAsync(sender, tx, job,
                "https://sli.example.test", ProblemLifecycleTests.Access("security.queue"), null, ct));
        }
        await PostCollectionPostgres.Sql(scene.Owner, """
            update notification_outbox set state='cancelled',lease_token=null,lease_until=null
            where object_kind='semantic_finding'
            """, ct);
        await scene.Fixture.Pg.ApplyFileAsync(path, null, ct);
        await scene.Audit(scene.At.AddSeconds(180), ct, 3);
        await scene.Publish(ct);
        Assert.Equal(2, await scene.Messages(ct));
    }

    [Fact]
    public async Task Legacy_kinds_are_offered_only_while_their_policy_exists_and_saved_choices_stay()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        const string group = "security.privileged_group_member_added", task = "security.scheduled_task_created";
        async Task<string[]> Offered(string action) => (await Rules(fixture, action))["catalog"]!.AsArray()
            .Select(x => x!["kind"]!.ToString()).ToArray();
        foreach (string action in new[] { "", "templates" })
        {
            var clean = await Offered(action);
            Assert.DoesNotContain(group, clean);
            Assert.DoesNotContain(task, clean);
            Assert.Contains("qw.privileged-group-addition", clean);
            Assert.Contains("security.audit_controls_changed", clean);
        }
        var rule = Rule("Saved", "telegram", task);
        var id = (await Rules(fixture, "", rule))["id"]!.ToString();
        var saved = (await Rules(fixture))["items"]!.AsArray().Single(x => x!["id"]!.ToString() == id)!;
        Assert.Equal(task, saved["options"]!["kinds"]!.AsArray().Single()!.ToString());
        rule["revision"] = 1;
        await Rules(fixture, id, rule);
        await Rules(fixture, "templates", new JsonObject { ["kind"] = task, ["language"] = "en", ["body"] = "{object}" });

        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PolicyAsync(owner, "l1-scheduled-task-created", ct, enabled: false);
        Assert.Contains(task, await Offered(""));
        Assert.DoesNotContain(group, await Offered(""));
        await PostCollectionPostgres.Sql(owner, """
            set session_replication_role=replica;
            update semantic_risk_policies set lifecycle_status='deprecated' where policy_id='l1-scheduled-task-created'
            """, ct);
        Assert.DoesNotContain(task, await Offered(""));
    }
}
