using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Notifications;

[Collection("Semantic producer environment")]
public sealed class AuditChangePostgresTests
{
    [Fact]
    public async Task Isolated_change_reads_only_neighbouring_index_pages()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into findings(id,fingerprint,rule_code,title,severity,status,first_seen_utc,last_seen_utc,evidence_count)
            values(900001,'semantic:'||repeat('1',64),'semantic.qw.audit-disabled','Fixture','high','new',
                '2026-01-01T00:00:00Z','2026-01-04T11:19:00Z',5000);
            insert into finding_event_copies337(finding_id,event_id,time_created_utc,event_kind,domain_id,
                computer,method,outcome,fields,source_sha256,evidence_role)
            select 900001,n,timestamptz '2026-01-01 00:00Z'+n*interval '1 minute',4719,1,
                'dc.example.test','{}','{}',jsonb_build_object('CategoryId',n),decode(repeat('00',32),'hex'),'semantic_scenario'
            from generate_series(0,4999) n;
            analyze finding_event_copies337;
            """, ct);
        foreach (int? minute in new int?[] { 2500, null })
        {
            const string query = "select (settings->0->>'category')::int from audit_change723(900001,timestamptz '2026-01-01 00:00Z'+$1*interval '1 minute')";
            await using var command = new NpgsqlCommand(query, db);
            command.Parameters.AddWithValue(NpgsqlTypes.NpgsqlDbType.Integer, (object?)minute ?? DBNull.Value);
            Assert.Equal(minute ?? 4999, await command.ExecuteScalarAsync(ct));
            command.CommandText = "explain (analyze,buffers,format json) " + query;
            var plan = JsonNode.Parse((string)(await command.ExecuteScalarAsync(ct))!)![0]!["Plan"]!;
            int blocks = plan["Shared Hit Blocks"]!.GetValue<int>() + plan["Shared Read Blocks"]!.GetValue<int>();
            Assert.InRange(blocks, 1, 64);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Audit_message_uses_grouped_settings_or_the_legacy_title(bool legacy)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: legacy ? 720 : null);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
            values(gen_random_uuid(),1,1,'telegram',true)
            """, ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, 900001, 1,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var at = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds()).AddMinutes(-2);
        int sequence = 0;
        async Task Add(int i, DateTimeOffset stamp)
        {
            var fields = new Dictionary<string, string> {
                ["SubjectUserSid"] = "S-1-5-18", ["CategoryId"] = "%%8273",
                ["SubcategoryGuid"] = $"{{0cce92{21+i:x2}-69ae-11d9-bed3-505054503030}}",
                ["AuditPolicyChanges"] = i % 2 == 0 ? "%%8448" : "%%8448, %%8450"
            };
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4719],
                    registered: (agent, agent, 900001, 1), nativeFields: fields, occurredAt: stamp,
                    sequence: ++sequence, firstRecordId: sequence, packetId: Guid.NewGuid()), ct);
        }
        int[] settings = legacy ? [0] : [7, 2, 4, 5, 6, 1, 0, 3];
        foreach (int i in settings) await Add(i, at.AddTicks(i * 60));
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            Assert.Equal(settings.Length, await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct));
            await tx.CommitAsync(ct);
        }
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 16);
        var result = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        if (result.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
        Assert.Equal(settings.Length, result.Number("completed"));
        await using var count = new NpgsqlCommand("select count(*) from findings where rule_code='semantic.qw.audit-disabled'", owner);
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));
        count.CommandText = "select count(*) from notification_outbox";
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));
        count.CommandText = "select count(distinct fields->>'SubcategoryGuid') from finding_event_copies337 where event_kind=4719";
        Assert.Equal((long)settings.Length, await count.ExecuteScalarAsync(ct));
        count.CommandText = """
            update notification_outbox set state='sending',lease_token=gen_random_uuid(),lease_until=now()+interval '5 minutes'
            returning id,lease_token,object_id
            """;
        await using var delivery = await count.ExecuteReaderAsync(ct);
        Assert.True(await delivery.ReadAsync(ct));
        var job = new NotificationJob(delivery.GetGuid(0), Guid.Empty, 1, "semantic_finding", delivery.GetGuid(2),
            1, 0, delivery.GetGuid(1), at.UtcDateTime, "high", "live", 0);
        await delivery.DisposeAsync();
        var access = ProblemLifecycleTests.Access("security.queue");
        if (legacy)
        {
            async Task CheckTitle()
            {
                await using var read = await owner.BeginTransactionAsync(ct);
                var (alert, zoneId, _) = await NotificationAlert.LoadAsync(owner, read, job, access, ct);
                string title = ProblemPresentation.RuleMessage(alert, "rule", "en")["text"]!.ToString();
                Assert.NotEmpty(title);
                Assert.Equal(title, ProblemPresentation.RuleMessage(alert, "title", "en")["text"]!.ToString());
                Assert.Contains(title, NotificationMessage.Format(job, "https://sli.example.test", alert, access, "en", zoneId));
                await read.CommitAsync(ct);
            }
            await CheckTitle();
            var path = MigrationDirectory.Read(723).Single(m => m.Version == 723).Path;
            await fixture.Pg.ApplyFileAsync(path, null, ct);
            await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
            await CheckTitle();
            return;
        }
        await using var txRead = await owner.BeginTransactionAsync(ct);
        var (finding, zone, _) = await NotificationAlert.LoadAsync(owner, txRead, job, access, ct);
        foreach (string language in new[] { "en", "ru" })
        {
            string list = language == "en"
                ? "Logon, Logoff, Account Lockout, IPsec Main Mode, IPsec Quick Mode and 3 more"
                : "Вход, Выход из системы, Блокировка учётной записи, Основной режим IPsec, Быстрый режим IPsec и ещё 3";
            Assert.Contains(list, ProblemPresentation.RuleMessage(finding, "title", language)["text"]!.ToString());
            Assert.Contains(list, ProblemPresentation.RuleMessage(finding, "what", language)["text"]!.ToString());
            Assert.Contains(list, NotificationMessage.Format(job, "https://sli.example.test", finding, access, language, zone));
        }
        await txRead.CommitAsync(ct);

        async Task CheckActors(string first, string second, string? expected)
        {
            await using var tx = await owner.BeginTransactionAsync(ct);
            await using var change = new NpgsqlCommand("""
                update finding_event_copies337 set method=jsonb_set(method,'{$principals}',
                    case when time_created_utc=@at then @first::jsonb else @second::jsonb end)
                where event_kind=4719
                """, owner, tx);
            change.Parameters.AddWithValue("at", at);
            change.Parameters.AddWithValue("first", first);
            change.Parameters.AddWithValue("second", second);
            await change.ExecuteNonQueryAsync(ct);
            await using var query = new NpgsqlCommand("select to_jsonb(w) from (" +
                ProblemRepository.DetectionChangePresentationSql + ") w", owner, tx);
            query.Parameters.AddWithValue("ids", new[] { finding.Number("id") });
            var witness = JsonNode.Parse((string)(await query.ExecuteScalarAsync(ct))!)!.AsObject();
            var row = finding.DeepClone().AsObject();
            row["actor"] = "old-actor";
            ProblemRepository.AttachDetectionPresentation([row], [witness]);
            var queue = ProblemPresentation.Finding(row, access, "en", queue: true);
            Assert.Equal(expected, queue["actor_text"]?.ToString());
            var (alert, _, _) = await NotificationAlert.LoadAsync(owner, tx, job, access, ct);
            Assert.Equal("Actor=" + expected, NotificationMessage.Format(job, "https://sli.example.test", alert,
                access, "en", zone, "Actor={initiator}"));
            foreach (var item in new[] { row, alert })
            {
                var what = ProblemPresentation.RuleMessage(item, "what", "en", access)["text"]!.ToString();
                Assert.Contains("Logon, Logoff", what);
                Assert.DoesNotContain("old-actor", what);
                if (expected is null) Assert.DoesNotContain("operator", what, StringComparison.OrdinalIgnoreCase);
                else Assert.Contains(expected, what);
            }
            await tx.RollbackAsync(ct);
        }
        const string alice = """{"SubjectUserName":"operator","SubjectDomainName":"EXAMPLE","SubjectUserSid":"S-1-5-21-100000001-200000002-300000003-1001"}""";
        await CheckActors(alice, alice.Replace("1001", "1002"), null);
        await CheckActors(alice, alice, @"EXAMPLE\operator");
        await CheckActors(alice, "{}", @"EXAMPLE\operator");
        await CheckActors("""{"SubjectUserName":"OPERATOR","SubjectDomainName":"example"}""",
            """{"SubjectUserName":"operator","SubjectDomainName":"EXAMPLE"}""", @"EXAMPLE\operator");
        await CheckActors("""{"SubjectUserName":"operator"}""", """{"SubjectUserName":"operator2"}""", null);

        async Task Publish(int expected)
        {
            int jobs = 0;
            await using (var tx = await worker.BeginTransactionAsync(ct))
            {
                var sql = new DetectionSql(worker, tx);
                foreach (var row in await sql.Rows("select source from public.t109_detection_sources()", ct))
                    jobs += await DetectionProducer.RunPrecursors(sql, row["source"]!.AsObject(), DateTimeOffset.UtcNow, ct);
                await tx.CommitAsync(ct);
            }
            Assert.Equal(expected, jobs);
            Assert.Equal(expected, (await production.ProcessRisk(worker, ct)).Number("completed"));
        }

        await Publish(0);
        // The middle observation arrives last. Both 15-second links are inclusive.
        await Add(8, at.AddSeconds(46));
        await Publish(1);
        await Add(9, at.AddSeconds(16));
        await Publish(1);
        await Add(10, at.AddSeconds(31));
        await Publish(1);
        count.CommandText = "select count(*) from notification_outbox where state='pending' and delivery_reason='repeat'";
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));
        count.CommandText = """
            select to_jsonb(w) from (
            """ + ProblemRepository.DetectionChangePresentationSql + ") w";
        count.Parameters.AddWithValue("ids", new[] { finding.Number("id") });
        var observation = JsonNode.Parse((string)(await count.ExecuteScalarAsync(ct))!)!.AsObject();
        count.Parameters.Clear();
        var latest = finding.DeepClone().AsObject();
        ProblemRepository.AttachDetectionPresentation([latest], [observation]);
        Assert.Equal("File System, Registry, Kernel Object",
            ProblemPresentation.RuleParameters(latest, access, "en")["category"]!.ToString());
        await using (var read = await owner.BeginTransactionAsync(ct))
        {
            var (original, _, _) = await NotificationAlert.LoadAsync(owner, read, job, access, ct);
            Assert.EndsWith("and 3 more", ProblemPresentation.RuleParameters(original, access, "en")["category"]!.ToString());
            await read.CommitAsync(ct);
        }
        var second = Guid.NewGuid();
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, second, second, 900002, 1,
            "second.example.test", "Security", ct, "System", completePolicy: true);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4719],
                registered: (second, second, 900002, 1), hostName: "second.example.test", occurredAt: at, firstRecordId: 101,
                packetId: Guid.NewGuid(), nativeFields: new Dictionary<string, string> {
                    ["SubcategoryGuid"] = "{0cce9215-69ae-11d9-bed3-505054503030}", ["AuditPolicyChanges"] = "%%8448"
                }), ct);
        await Publish(1);
        count.CommandText = "select count(*) from findings where status='new' and severity='high'";
        Assert.Equal(2L, await count.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(owner, """
            update findings set status='closed',closed_at=now(),status_reason='Reviewed'
            where id in (select finding_id from problem_campaigns444 where group_key='audit:900001')
            """, ct);
        await Add(0, at.AddSeconds(90));
        await Add(1, at.AddSeconds(91));
        await Publish(2);
        Assert.Equal(2L, await count.ExecuteScalarAsync(ct));
        count.CommandText = "select count(*) from notification_outbox where state<>'cancelled'";
        Assert.Equal(4L, await count.ExecuteScalarAsync(ct));
        count.CommandText = """
            select public.insert_problem_notification423(p.scenario_id,'problem:'||gen_random_uuid(),'critical','live',now())
            from semantic_finding_publications p join findings f on f.id=p.finding_id
            where f.status='new' order by f.id desc limit 1
            """;
        Assert.Equal(1, await count.ExecuteScalarAsync(ct));
        Assert.Equal(0, await count.ExecuteScalarAsync(ct));
        count.CommandText = "select count(*) from notification_outbox where severity_raised";
        Assert.Equal(1L, await count.ExecuteScalarAsync(ct));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [InlineData(true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, false, false, "sending")]
    [InlineData(true, false, false, "accepted")]
    [InlineData(true, false, false, "delivery_unknown")]
    [InlineData(true, false, false, "retry")]
    [InlineData(true, false, false, "deferred")]
    [InlineData(true, false, false, "digest")]
    [InlineData(false, false, false, "digest")]
    public async Task Mixed_flags_still_disable_and_a_separate_enable_is_not_hidden(bool canonicalFirst, bool reset = false, bool rollback = false,
        string canonicalState = "pending")
    {
        var ct = TestContext.Current.CancellationToken;
        using var environment = new SemanticProducerPostgresTests.Admission();
        environment.Set("SLI_PLUGIN_LOCK_DIR", Path.Combine(PostCollectionPostgres.Repository(), "config/plugin_packages/v3"));
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        var agent = ShortEventAdmissionPostgresTests.Agent;
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, 900001, 1,
            "dc.example.test", "Security", ct, "System", completePolicy: true);
        var now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var at = now.AddMinutes(-2);
        // Clean fixtures do not seed the legacy policy present on upgraded installations.
        await CanonicalProblemNotificationPostgresTests.PolicyAsync(owner, "l1-audit-policy-changed", ct);
        if (rollback)
        {
            await fixture.RollbackAfterAsync(722, ct);
            await using var report = new NpgsqlCommand("""
                update sli_agents set windows_audit=jsonb_build_object('families',jsonb_build_object(
                    'domain_controller',jsonb_build_object('required',jsonb_build_array(jsonb_build_object(
                    'guid','0cce9215-69ae-11d9-bed3-505054503030','enabled_at',@at,'state','ok','actual_success',true)))))
                where id=@agent
                """, owner);
            report.Parameters.AddWithValue("at", at);
            report.Parameters.AddWithValue("agent", agent);
            await report.ExecuteNonQueryAsync(ct);
        }
        // Translate the fixed incident to the fixture's live delivery horizon.
        var enabled = new TimeOnly(15, 2, 15);
        var disabled = new TimeOnly(15, 7, 14);
        var enabledAt = at - (disabled - enabled);
        string[] flags = rollback ? ["%%8449", "%%8451"] : reset
            ? Enumerable.Range(0, 16).Select(i => i < 8
                ? i % 2 == 0 ? "%%8449" : "%%8449, %%8451"
                : i % 2 == 0 ? "%%8448" : "%%8448, %%8450").ToArray()
            : ["%%8449, %%8451", "%%8449, %%8450", "%%8448", "%%8451"];
        for (int i = 0; i < flags.Length; i++)
        {
            var fields = new Dictionary<string, string> {
                ["SubjectUserSid"] = !reset && i == 3 ? "S-1-5-21-100000001-200000002-300000003-1001" : "S-1-5-18",
                ["SubjectUserName"] = !reset && i == 3 ? "operator" : "DC$", ["SubjectLogonId"] = "0x3e7",
                ["CategoryId"] = "%%8273",
                ["SubcategoryGuid"] = $"{{0cce92{21 + i % 8:x2}-69ae-11d9-bed3-505054503030}}",
                ["AuditPolicyChanges"] = flags[i]
            };
            var input = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                registered: (agent, agent, 900001, 1), packetId: Guid.NewGuid(), sequence: i+1, firstRecordId: i+1,
                eventKinds: [4719], nativeFields: fields, occurredAt: rollback ? at.AddSeconds(i) : reset
                    ? (i < 8 ? enabledAt : at).AddTicks(i % 8 * 60)
                    : i == 0 ? enabledAt : at.AddSeconds(i));
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, input, ct);
        }
        if (canonicalState != "digest")
            await PostCollectionPostgres.Sql(owner, """
                insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true)
                """, ct);
        else
        {
            // Today is a day off, so the rule for the weakening waits for the morning digest.
            await PostCollectionPostgres.Sql(owner, $$"""
                insert into platform_settings(key,value,updated_by) values('security.working_time',
                    '{"timezone":"UTC","weekdays":[0,1,2,3,4,5,6],"start":"00:00","end":"23:59","excluded_dates":["{{now.UtcDateTime:yyyy-MM-dd}}"],"exceptions":[]}','test')
                """, ct);
            await CanonicalProblemNotificationPostgresTests.Rules(fixture, "",
                CanonicalProblemNotificationPostgresTests.Rule("Now", "telegram", "security.audit_controls_changed"));
            var morning = CanonicalProblemNotificationPostgresTests.Rule("Morning", "telegram", "qw.audit-disabled");
            morning["schedule"] = "working_hours";
            await CanonicalProblemNotificationPostgresTests.Rules(fixture, "", morning);
        }
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(Environment.GetEnvironmentVariable),
            SemanticRuntimeSettings.FindingsMode, 32);
        async Task Canonical()
        {
            await SemanticProducerBackfill.RunAsync(worker, SemanticRuntimeSettings.FindingsMode, 32, ct);
            Assert.Equal(0, (await production.ProcessOutbox(worker, ct)).Number("failed"));
            Assert.Equal(0, (await production.ProcessRisk(worker, ct)).Number("failed"));
        }
        if (canonicalFirst) await Canonical();
        if (canonicalState == "deferred")
            await PostCollectionPostgres.Sql(owner, """
                with moved as (delete from notification_outbox where state='pending' returning *)
                insert into notification_deferred560(id,object_kind,object_id,recipient_user_id,channel,change_key,created_at,row_json)
                select id,object_kind,object_id,recipient_user_id,channel,change_key,created_at,to_jsonb(moved) from moved
                """, ct);
        else if (canonicalState is not ("pending" or "digest"))
            await PostCollectionPostgres.Sql(owner, $"update notification_outbox set state='{canonicalState}'" + (canonicalState switch
            {
                "accepted" => ",result_code='accepted'",
                "sending" => ",lease_token=gen_random_uuid(),lease_until=now()+interval '5 minutes'",
                _ => ""
            }) + " where state='pending'", ct);
        if (rollback)
        {
            await using var check = new NpgsqlCommand("""
                select array_agg(c.fields->>'AuditPolicyChanges') from findings f
                join finding_event_copies337 c on c.finding_id=f.id
                where f.rule_code='semantic.security.audit_controls_changed'
                """, owner);
            Assert.Equal(new[] { "%%8451" }, Assert.IsType<string[]>(await check.ExecuteScalarAsync(ct)));
            return;
        }
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            Assert.Equal(reset ? 8 : 2, await DetectionProducer.RunPrecursors(sql, source, now, ct));
            await tx.CommitAsync(ct);
        }
        Assert.Equal(0, (await production.ProcessRisk(worker, ct)).Number("failed"));
        if (!canonicalFirst) await Canonical();
        await using var query = new NpgsqlCommand("""
            select f.rule_code,array_agg(c.fields->>'AuditPolicyChanges' order by c.time_created_utc)
            from findings f join finding_event_copies337 c on c.finding_id=f.id
            where c.event_kind=4719 group by f.rule_code order by f.rule_code
            """, owner);
        await using var read = await query.ExecuteReaderAsync(ct);
        Assert.True(await read.ReadAsync(ct));
        Assert.Equal("semantic.qw.audit-disabled", read.GetString(0));
        Assert.Equal(reset ? flags[8..] : new[] { flags[1], flags[2] }, read.GetFieldValue<string[]>(1));
        Assert.True(await read.ReadAsync(ct));
        Assert.Equal("semantic.security.audit_controls_changed", read.GetString(0));
        // With no confirmed report remaining, SYSTEM alone proves nothing.
        Assert.Equal(reset ? flags[..8] : new[] { flags[0], flags[3] }, read.GetFieldValue<string[]>(1));
        Assert.False(await read.ReadAsync(ct));
        await read.DisposeAsync();
        if (reset)
        {
            query.CommandText = "select count(*) from findings";
            Assert.Equal(2L, await query.ExecuteScalarAsync(ct));
        }
        // Two operations 299 seconds apart: the separate enable, then the one
        // joined operation, which the weakening check owns unless already sent.
        bool sent = canonicalState is "sending" or "accepted" or "delivery_unknown";
        query.CommandText = """
            select array_agg(f.rule_code order by j.evidence_at) from (
                select object_id,evidence_at,state from notification_outbox
                union all select object_id,(row_json->>'evidence_at')::timestamptz,'pending' from notification_deferred560) j
            join semantic_finding_publications p on p.scenario_id=j.object_id join findings f on f.id=p.finding_id
            where j.state<>'cancelled'
            """;
        Assert.Equal(new[] { "semantic.security.audit_controls_changed",
            sent && !reset || canonicalState == "digest"
                ? "semantic.security.audit_controls_changed" : "semantic.qw.audit-disabled" },
            Assert.IsType<string[]>(await query.ExecuteScalarAsync(ct)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(8)]
    public async Task Upgrade_and_rollback_preserve_individual_legacy_campaigns(int open)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 720);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var seed = new NpgsqlCommand("""
            with old as (
                insert into findings(fingerprint,rule_code,title,severity,status,first_seen_utc,last_seen_utc,evidence_count,
                    closed_at,status_reason)
                select 'semantic:'||lpad(n::text,64,'0'),'semantic.qw.audit-disabled','Fixture','high',case when n<=@open then 'new' else 'closed' end,
                    '2026-01-01T00:00:00Z',(timestamptz '2026-01-01 00:00Z'+n*interval '1 hour')::text,1,
                    case when n>@open then '2026-01-03T00:00:00Z' end,
                    case when n>@open then 'problem_autoclose:1' end
                from generate_series(1,@open+2) n returning id,fingerprint,last_seen_utc,closed_at,status_reason
            ), history as (
                insert into finding_status_history(finding_id,old_status,new_status,changed_at,changed_by,note)
                select id,'new','closed',closed_at::timestamptz,'SLI',status_reason from old where closed_at is not null
            )
            insert into problem_campaigns444
            select id,'audit:900001:0cce92'||(14+split_part(fingerprint,':',2)::int)||'-69ae-11d9-bed3-505054503030',
                last_seen_utc::timestamptz,last_seen_utc::timestamptz,null from old
            """, owner);
        seed.Parameters.AddWithValue("open", open);
        await seed.ExecuteNonQueryAsync(ct);
        await using var keys = new NpgsqlCommand("""
            select array_agg(group_key order by split_part(fingerprint,':',2)::int) from problem_campaigns444 c
            join findings f on f.id=c.finding_id
            """, owner);
        var before = Assert.IsType<string[]>(await keys.ExecuteScalarAsync(ct));
        var path = MigrationDirectory.Read(723).Single(m => m.Version == 723).Path;
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        int selected = open == 0 ? 2 : open;
        Assert.Equal(before.Select((key, i) => i < open || i + 1 == selected ? "audit:900001" : key),
            Assert.IsType<string[]>(await keys.ExecuteScalarAsync(ct)));

        await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
            await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, eventKinds: [4719],
                nativeFields: new Dictionary<string, string> {
                    ["SubjectUserSid"] = "S-1-5-18", ["CategoryId"] = "%%8273",
                    ["SubcategoryGuid"] = "{0cce9225-69ae-11d9-bed3-505054503030}", ["AuditPolicyChanges"] = "%%8448"
                }), ct);
        await using var runtime = PasswordProducerRuntime.Create(
            key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? fixture.Dsn("sli_semantic_login") : null,
            _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        await using (var tx = await worker.BeginTransactionAsync(ct))
        {
            var sql = new DetectionSql(worker, tx);
            var source = Assert.Single(await sql.Rows("select source from public.t109_detection_sources()", ct))["source"]!.AsObject();
            Assert.Equal(1, await DetectionProducer.RunPrecursors(sql, source, DateTimeOffset.UtcNow, ct));
            await tx.CommitAsync(ct);
        }
        var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 16);
        var result = await production.ProcessRisk(worker, ct, freshDetectionsOnly: true);
        if (result.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
        Assert.Equal(1, result.Number("completed"));
        await using var check = new NpgsqlCommand("""
            select fingerprint,status,last_seen_utc::timestamptz > timestamptz '2026-01-03 00:00Z',
                exists(select from finding_event_copies337 where finding_id=f.id and event_kind=4719)
            from findings f order by id
            """, owner);
        await using (var read = await check.ExecuteReaderAsync(ct))
        {
            for (int n = 1; n <= open + 2; n++)
            {
                Assert.True(await read.ReadAsync(ct));
                Assert.Equal($"semantic:{n:D64}", read.GetString(0));
                Assert.Equal(n <= open || n == selected, read.GetString(1) != "closed");
                Assert.Equal(n == selected, read.GetBoolean(2));
                Assert.Equal(n == selected, read.GetBoolean(3));
            }
            Assert.False(await read.ReadAsync(ct));
        }
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(before, Assert.IsType<string[]>(await keys.ExecuteScalarAsync(ct)));
    }
}
