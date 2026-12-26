using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Diagnostics;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

[Collection("Semantic producer environment")]
public sealed class WorkstationControlsPolishPostgresTests
{
    internal sealed class Connections(string dsn) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = new NpgsqlConnection(dsn);
            await db.OpenAsync(ct);
            return db;
        }
    }

    internal sealed class StaticEventLog(EventRow[] rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) =>
            channel == "Security" ? new(rows) : new([]);
    }

    private static string[] ParsePatterns(string? json) =>
        json is null ? [] : JsonNode.Parse(json)!.AsArray().Select(x => x!.GetValue<string>()).ToArray();

    [Fact]
    public async Task Category_upgrade_refuses_missing_agent_dc_gap_list_without_changing_categories()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 759);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        const string categories = """
            select jsonb_agg(to_jsonb(c) order by c.category_id)::text
            from public.workstation_unwanted_software_categories625 c
            """;
        var before = Assert.IsType<string>(await Ws.Scalar(owner, categories, ct));

        string migration = MigrationDirectory.Read(761).Single(m => m.Version == 761).Path;
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.Pg.ApplyFileAsync(migration, null, ct));
        Assert.Contains("workstation_software_categories761_preflight", refused.Message);
        Assert.Equal(before, await Ws.Scalar(owner, categories, ct));
        Assert.Equal(true, await Ws.Scalar(owner, """
            select exists(select from public.schema_migrations where version=759 and name='password_first_pass')
                and not exists(select from public.schema_migrations where version>759)
                and to_regclass('public.workstation_software_originals761') is null
                and to_regclass('public.workstation_software_names_restore761') is null
            """, ct));
    }

    [Fact]
    public async Task Category_upgrade_preserves_local_edits_and_missing_rows_across_rollback_and_reapply()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        int previous = MigrationDirectory.Read().Last(m => m.Version < 761).Version;
        await fixture.StartAsync(ct, throughVersion: previous);
        string migration = MigrationDirectory.Read(761).Single(m => m.Version == 761).Path;
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await Ws.Exec(owner, """
            delete from public.workstation_unwanted_software_categories625 where category_id='ai';
            update public.workstation_unwanted_software_categories625
            set display_name_ru='Локальное имя',patterns='["Local"]',enabled=false where category_id='cloud';
            update public.workstation_unwanted_software_categories625
            set display_name_en='Software in the user profile (AppData / Temp)',
                display_name_ru='ПО в профиле пользователя (AppData / Temp)',severity='low'
            where category_id='unsigned_user';
            """, ct);

        async Task CheckUpgrade()
        {
            await fixture.Pg.ApplyFileAsync(migration, null, ct);
            await using var db = await fixture.Pg.OpenAsync(ct, "adlog_user");
            Assert.Equal(true, await Ws.Scalar(db, """
                select deleted_at is not null and patterns ?& array['Ollama','ChatGPT','Claude']
                    and not exists(select from public.workstation_unwanted_software_categories625 where category_id='ai')
                from public.workstation_software_originals761 where category_id='ai'
                """, ct));
            Assert.Equal(true, await Ws.Scalar(db, """
                select display_name_en='Personal Cloud & Messengers (DLP)' and display_name_ru='Локальное имя'
                    and patterns='["Local"]' and not enabled
                from public.workstation_unwanted_software_categories625 where category_id='cloud'
                """, ct));
            Assert.Equal(true, await Ws.Scalar(db, """
                select display_name_en='Programs in user folders' and display_name_ru='Программы из папок пользователя'
                    and severity_chosen and severity='low' and version=1
                from public.workstation_unwanted_software_categories625 where category_id='unsigned_user'
                """, ct));
            Assert.Equal(true, await Ws.Scalar(db, """
                select bool_and(has_column_privilege(table_schema||'.'||table_name,column_name,'UPDATE')
                                = (column_name in ('deleted_at','deleted_by')))
                from information_schema.columns where table_schema='public' and table_name='workstation_software_originals761'
                """, ct));
        }

        await CheckUpgrade();
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(true, await Ws.Scalar(owner, """
            select display_name_en='Software in the user profile (AppData / Temp)'
                and display_name_ru='ПО в профиле пользователя (AppData / Temp)' and severity='low'
                and to_regclass('public.workstation_software_originals761') is null
                and not (to_jsonb(c) ?| array['version','severity_chosen'])
            from public.workstation_unwanted_software_categories625 c where category_id='unsigned_user'
            """, ct));
        Assert.Equal("Remote Access (RMM)", await Ws.Scalar(owner, """
            select display_name_en from public.workstation_unwanted_software_categories625 where category_id='rmm'
            """, ct));
        await CheckUpgrade();
        await owner.CloseAsync();
        await fixture.Pg.RestartExistingAsync(ct);
        await using var restarted = await fixture.Pg.OpenAsync(ct, "adlog_user");
        Assert.Equal(true, await Ws.Scalar(restarted, """
            select o.deleted_at is not null and c.category_id is null
            from public.workstation_software_originals761 o
            left join public.workstation_unwanted_software_categories625 c using(category_id)
            where o.category_id='ai'
            """, ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Theory]
    [InlineData("read committed", null)]
    [InlineData("read committed", "Local profile rule")]
    [InlineData("repeatable read", "Local profile rule")]
    [InlineData("serializable", "Local profile rule")]
    public async Task Category_rollback_waits_for_a_concurrent_explicit_high_before_checking_the_row(
        string isolation, string? customName)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 761);
        string migration = MigrationDirectory.Read(761).Single(m => m.Version == 761).Path;
        string rollback = await File.ReadAllTextAsync(Path.ChangeExtension(migration, ".rollback.sql"), ct);
        await using var writer = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using var attempt = await fixture.Pg.OpenAsync(ct);
        // Commit the local label first, so the rollback's name restoration cannot update this row.
        if (customName is not null)
            Assert.Equal(customName, await Ws.Scalar(writer, """
                update public.workstation_unwanted_software_categories625 set display_name_en=@p0
                where category_id='unsigned_user' returning display_name_en
                """, ct, customName));
        Assert.Equal(isolation, await Ws.Scalar(attempt,
            "select set_config('default_transaction_isolation', @p0, false)", ct, isolation));
        Assert.Equal(isolation, await Ws.Scalar(attempt, "show transaction_isolation", ct));
        await using var tx = await writer.BeginTransactionAsync(ct);
        Assert.Equal(2L, await Ws.Scalar(writer, """
            update public.workstation_unwanted_software_categories625
            set severity='high',severity_chosen=true,version=version+1 where category_id='unsigned_user'
            returning version
            """, ct));
        await fixture.AssertNoSqlErrorsAsync(ct);

        // The writer has not committed yet. Wait for the real lock conflict, not a timing assumption.
        var pending = PostCollectionPostgres.Sql(attempt, rollback, ct);
        bool blocked = false;
        while (!pending.IsCompleted)
        {
            blocked = (bool)(await Ws.Scalar(writer, """
                select exists(select from pg_locks where pid=@p0 and not granted
                    and relation='public.workstation_unwanted_software_categories625'::regclass
                    and mode='AccessExclusiveLock' and pg_backend_pid()=any(pg_blocking_pids(pid)))
                """, ct, attempt.ProcessID))!;
            if (blocked) break;
            await Task.Delay(10, ct);
        }
        Assert.True(blocked);
        await tx.CommitAsync(ct);
        PostgresException? refusal = null;
        try { await pending; }
        catch (PostgresException error)
        {
            refusal = error;
            await PostCollectionPostgres.Sql(attempt, "rollback", ct);
        }
        Assert.Equal(isolation, await Ws.Scalar(attempt, "show default_transaction_isolation", ct));
        Assert.Equal(isolation, await Ws.Scalar(attempt, "show transaction_isolation", ct));

        // Read the committed state even if a faulty rollback dropped the marker and version.
        await using var fresh = await writer.BeginTransactionAsync(ct);
        var state = Assert.IsType<string>(await Ws.Scalar(writer, """
            select concat_ws('|', (select max(version) from public.schema_migrations), display_name_en, severity,
                coalesce(to_jsonb(c)->>'severity_chosen','missing'), coalesce(to_jsonb(c)->>'version','missing'))
            from public.workstation_unwanted_software_categories625 c where category_id='unsigned_user'
            """, ct));
        await fresh.CommitAsync(ct);
        Assert.Equal(("55000", $"761|{customName ?? "Programs in user folders"}|high|true|2"),
            (refusal?.SqlState ?? "committed", state));
        Assert.Equal("workstation_software_categories761_rollback_explicit_high", refusal?.MessageText);
    }

    [Fact]
    public async Task Migrations_658_and_659_apply_rollback_and_reapply_cleanly()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 657);

        string m658 = MigrationDirectory.Read(658).Single(m => m.Version == 658).Path;
        string m659 = MigrationDirectory.Read(658).Single(m => m.Version == 659).Path;
        await using var owner = await fixture.Pg.OpenAsync(ct);

        await Ws.Exec(owner,
            "update public.workstation_unwanted_software_categories625 set updated_by='operator' where category_id='remote'",
            ct);
        string? remoteBefore = (string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='remote'", ct);

        await fixture.Pg.ApplyFileAsync(m658, null, ct);

        Assert.Contains("ChatGPT", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='ai'", ct)));
        Assert.Contains("Claude", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='ai'", ct)));
        Assert.Contains("Telegram Desktop", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='cloud'", ct)));
        Assert.Contains("Happ", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='tunnels'", ct)));
        Assert.Contains("uTorrent", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='p2p'", ct)));
        Assert.Equal(remoteBefore, (string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='remote'", ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(m658, ".rollback.sql"), null, ct);
        Assert.DoesNotContain("ChatGPT", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='ai'", ct)));
        Assert.DoesNotContain("Telegram Desktop", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='cloud'", ct)));
        Assert.DoesNotContain("Happ", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='tunnels'", ct)));
        Assert.DoesNotContain("uTorrent", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='p2p'", ct)));

        await fixture.Pg.ApplyFileAsync(m658, null, ct);
        Assert.Contains("uTorrent", ParsePatterns((string?)await Ws.Scalar(owner,
            "select patterns::text from public.workstation_unwanted_software_categories625 where category_id='p2p'", ct)));

        Assert.Equal(false, await Ws.Scalar(owner,
            "select to_regprocedure('public.workstation_folder_audit_active656(uuid,text,text)') is not null", ct));
        await fixture.Pg.ApplyFileAsync(m659, null, ct);
        Assert.Equal(true, await Ws.Scalar(owner,
            "select to_regprocedure('public.workstation_folder_audit_active656(uuid,text,text)') is not null", ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(m659, ".rollback.sql"), null, ct);
        Assert.Equal(false, await Ws.Scalar(owner,
            "select to_regprocedure('public.workstation_folder_audit_active656(uuid,text,text)') is not null", ct));
        Assert.Equal("1f325d849c53f1e0118979c2d4ca8acb", await Ws.Scalar(owner, """
            select md5(replace(prosrc, E'\r\n', E'\n'))
            from pg_proc
            where oid = to_regprocedure('public.workstation_journal_proof412(uuid,integer,bigint,timestamptz,integer,bigint,text,jsonb)')
            """, ct));

        await fixture.Pg.ApplyFileAsync(m659, null, ct);
        Assert.Equal(true, await Ws.Scalar(owner,
            "select to_regprocedure('public.workstation_folder_audit_active656(uuid,text,text)') is not null", ct));
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task FolderAudit_end_to_end_and_controls_enrichment_work_cleanly()
    {
        const string hostName = "USER-ПК";
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        using var envGuard = new Sli.Server.Tests.Semantic.SemanticProducerPostgresTests.Admission(mode: null);
        envGuard.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
        envGuard.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        envGuard.Set("SLI_PLUGIN_LOCK_DIR", null);

        await using var owner = await fixture.Pg.OpenAsync(ct);
        await WorkerSqlPostgresTests.AuthorizeStorageAsync(owner, fixture.Pg.Root, ct);
        await Ws.Exec(owner, """
            update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
              where plugin_id='sli.workstations';
            insert into log_sources(name) values('Security') on conflict do nothing;
            -- The database is copied from one installed at the start of the run.
            update workstation_activation724 set activated_at=clock_timestamp();
            """, ct);

        using var keys = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (agent, host, certificate, basePolicy) = await AgentPacketReportPostgresTests.EnrollPackagedWorkstationAsync(
            fixture, owner, keys.Ca, key, hostName, ct);
        using var peer = certificate;

        var targetId = Guid.NewGuid();
        var otherTargetId = Guid.NewGuid();
        var boundOtherTargetId = Guid.NewGuid();
        var otherAgentId = Guid.NewGuid();
        var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
        await Ws.Exec(owner, """
            insert into public.workstation_folder_audit_targets625(
                target_id, station_key, agent_id, local_path, recursive,
                audit_read, audit_write_delete, audit_permissions, audit_denials,
                status, created_by)
            values
                (@p0, 'user-пк', null, 'C:\Finance\Отчёты', true, true, true, true, true, 'pending', 'test'),
                (@p1, 'OTHER-PC', null, 'D:\Data\Other', true, true, false, false, false, 'pending', 'test'),
                (@p2, 'user-пк', @p3, 'D:\Data\BoundOther', true, true, false, false, false, 'pending', 'test')
            """, ct, targetId, otherTargetId, boundOtherTargetId, otherAgentId);

        var connections = new Connections(fixture.Dsn("adlog_user"));
        await using var app = await connections.OpenAsync(ct);
        var identityService = new AgentIdentityService(keys.Ca);
        var audit = new AgentControlAudit();
        var control = new AgentClientControlService(audit, TimeProvider.System);
        var diagnosticsService = new AgentDiagnosticsService(
            new AgentLifecycleService(new AgentManagementService(audit), audit),
            audit,
            TimeProvider.System);

        // GAP 1: CheckIn + ingress PolicyAssignment resolution match Cyrillic station key case-insensitively
        long revision;
        JsonObject resolvedConfig;
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var sender = await identityService.AuthenticateAsync(app, tx, peer, false, ct);
            var wire = await control.CheckInAsync(app, tx, sender, ct, agentClock: now, workstationAuditClientV1: true);
            revision = wire["policy_revision"]!.GetValue<long>();
            var folderTargetsWire = wire["assigned_modules"]!.AsArray()
                .OfType<JsonObject>()
                .Single(m => m["module_id"]?.GetValue<string>() == WorkstationsModule.ModuleId)["config"]![WorkstationFolderAudit.ReportKey]!.AsArray();
            Assert.Single(folderTargetsWire);
            Assert.Equal(targetId.ToString("D"), folderTargetsWire[0]!["target_id"]!.GetValue<string>());

            await using var agentRowCmd = new NpgsqlCommand("select to_jsonb(a)::text from sli_agents a where id=@id", app, tx);
            agentRowCmd.Parameters.AddWithValue("id", agent);
            var agentRow = JsonNode.Parse((string)(await agentRowCmd.ExecuteScalarAsync(ct))!)!.AsObject();
            var assigned = await AgentPolicyAssignments.ResolveAsync(app, tx, agentRow["assigned_modules"]!.AsArray(), agent, WorkstationsModule.ModuleId, revision.ToString(System.Globalization.CultureInfo.InvariantCulture), ct);
            Assert.NotNull(assigned);
            resolvedConfig = assigned!["config"]!.AsObject();
            Assert.Single(resolvedConfig[WorkstationFolderAudit.ReportKey]!.AsArray());

            var auditFamilies = new JsonObject();
            foreach (string fKey in new[] { "logons", "processes", "local_admins", "protection", "usb" })
            {
                var req = new JsonArray(WindowsAuditManager.Families[fKey].Select(spec => (JsonNode)new JsonObject
                {
                    ["subcategory"] = spec.Name,
                    ["guid"] = spec.Guid,
                    ["success"] = (spec.Mask & 1) != 0,
                    ["failure"] = (spec.Mask & 2) != 0,
                    ["actual_success"] = (spec.Mask & 1) != 0,
                    ["actual_failure"] = (spec.Mask & 2) != 0,
                }).ToArray());
                string[] channels = fKey == "protection"
                    ? [WorkstationPolicy.Channels[1], WorkstationPolicy.Channels[2], WorkstationPolicy.Channels[3]]
                    : fKey == "usb"
                        ? [WorkstationPolicy.Channels[4], WorkstationPolicy.Channels[5]]
                        : [];
                auditFamilies[fKey] = new JsonObject
                {
                    ["state"] = "ok",
                    ["required"] = req,
                    ["non_security_channels"] = new JsonArray(channels.Select(c => (JsonNode?)JsonValue.Create(c)).ToArray()),
                };
            }

            var auditAck = await diagnosticsService.WindowsAuditAsync(app, tx, sender, new JsonObject
            {
                ["windows_audit"] = new JsonObject
                {
                    ["policy_revision"] = revision,
                    ["management_state"] = "applied",
                    ["command_line_enabled"] = true,
                    ["families"] = auditFamilies,
                    [WorkstationFolderAudit.ReportKey] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["target_id"] = targetId.ToString("D"),
                            ["path"] = @"C:\Finance\Отчёты",
                            ["status"] = "applied",
                            ["status_detail"] = "SACL configured",
                        },
                        new JsonObject
                        {
                            ["target_id"] = otherTargetId.ToString("D"),
                            ["path"] = @"D:\Data\Other",
                            ["status"] = "error",
                            ["status_detail"] = "Cross-agent spoof",
                        },
                        new JsonObject
                        {
                            ["target_id"] = boundOtherTargetId.ToString("D"),
                            ["path"] = @"D:\Data\BoundOther",
                            ["status"] = "error",
                            ["status_detail"] = "Other-agent bound target spoof",
                        },
                    },
                },
            }, ct);
            Assert.NotNull(auditAck["windows_audit"]?[WorkstationFolderAudit.ReportKey]);
            await tx.CommitAsync(ct);
        }

        // GAP 3 + ownership hardening: Own target updated; foreign & other-agent-bound same-hostname targets untouched
        Assert.Equal("active|SACL configured", await Ws.Scalar(owner,
            "select status || '|' || coalesce(status_detail,'') from public.workstation_folder_audit_targets625 where target_id=@p0", ct, targetId));
        Assert.Equal("pending|", await Ws.Scalar(owner,
            "select status || '|' || coalesce(status_detail,'') from public.workstation_folder_audit_targets625 where target_id=@p0", ct, otherTargetId));
        Assert.Equal("pending|", await Ws.Scalar(owner,
            "select status || '|' || coalesce(status_detail,'') from public.workstation_folder_audit_targets625 where target_id=@p0", ct, boundOtherTargetId));

        // GAP 4 & 6 & 11: Collect real Security events (4663, 4660, 4670, 4688, 4624, 4634, 4625, 4732, 6416) via WorkstationsModule
        var activePolicy = WorkstationPolicy.Parse(resolvedConfig);
        var activated = (DateTime)(await Ws.Scalar(owner, "select activated_at from workstation_activation724", ct))!;
        EventRow SecurityEvent(long recordId, int eventId, DateTimeOffset ts, string dataXml, string keywords = "0x8020000000000000") =>
            new($"""
                <Event xmlns="{EventXml.Namespace}">
                  <System>
                    <Provider Name="Microsoft-Windows-Security-Auditing"/>
                    <EventID>{eventId}</EventID>
                    <Version>0</Version>
                    <Keywords>{keywords}</Keywords>
                    <EventRecordID>{recordId}</EventRecordID>
                    <TimeCreated SystemTime="{Iso8601.Format(ts)}"/>
                    <Execution ProcessID="4" ThreadID="10"/>
                    <Channel>Security</Channel>
                    <Computer>{hostName}</Computer>
                  </System>
                  <EventData>{dataXml}</EventData>
                </Event>
                """, $"bookmark-{recordId}");

        var logEvents = new[]
        {
            SecurityEvent(1, 4663, now.AddMinutes(-8), """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="SubjectUserName">ivan</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="ObjectName">C:\Finance\Отчёты\salary.xlsx</Data>
                <Data Name="ObjectType">File</Data>
                <Data Name="HandleId">0x900</Data>
                <Data Name="ProcessId">0x44</Data>
                <Data Name="ProcessName">C:\Windows\System32\notepad.exe</Data>
                <Data Name="AccessMask">0x10000</Data>
                <Data Name="AccessList">%%1537</Data>
                """),
            SecurityEvent(2, 4660, now.AddMinutes(-7), """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="SubjectUserName">ivan</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="HandleId">0x900</Data>
                <Data Name="ProcessId">0x44</Data>
                <Data Name="ProcessName">C:\Windows\System32\notepad.exe</Data>
                """),
            SecurityEvent(3, 4670, now.AddMinutes(-6), """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="SubjectUserName">ivan</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="ObjectName">C:\Finance\Отчёты\salary.xlsx</Data>
                <Data Name="ObjectType">File</Data>
                <Data Name="HandleId">0x901</Data>
                <Data Name="ProcessId">0x44</Data>
                <Data Name="ProcessName">C:\Windows\System32\icacls.exe</Data>
                <Data Name="OldSd">O:BA</Data>
                <Data Name="NewSd">D:(A;;FA;;;WD)</Data>
                """),
            SecurityEvent(4, 4688, now.AddMinutes(-5), """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="SubjectUserName">ivan</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="TargetUserSid">S-1-0-0</Data>
                <Data Name="NewProcessName">C:\Users\ivan\AppData\Local\Programs\ChatGPT\ChatGPT.exe</Data>
                <Data Name="ParentProcessName">C:\Windows\explorer.exe</Data>
                <Data Name="CommandLine">"C:\Users\ivan\AppData\Local\Programs\ChatGPT\ChatGPT.exe" --minimized</Data>
                <Data Name="ProcessSignatureStatus">Unsigned</Data>
                """),
            SecurityEvent(5, 4624, now.AddMinutes(-4), """
                <Data Name="SubjectUserSid">S-1-5-18</Data>
                <Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="TargetUserName">ivan</Data>
                <Data Name="TargetDomainName">CORP</Data>
                <Data Name="TargetLogonId">0x555</Data>
                <Data Name="LogonType">10</Data>
                <Data Name="IpAddress">10.9.8.7</Data>
                <Data Name="WorkstationName">JUMPBOX</Data>
                """),
            SecurityEvent(6, 4634, now.AddMinutes(-3), """
                <Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="TargetUserName">ivan</Data>
                <Data Name="TargetDomainName">CORP</Data>
                <Data Name="TargetLogonId">0x555</Data>
                <Data Name="LogonType">10</Data>
                """),
            SecurityEvent(7, 4625, now.AddMinutes(-2), """
                <Data Name="TargetUserSid">S-1-0-0</Data>
                <Data Name="TargetUserName">baduser</Data>
                <Data Name="TargetDomainName">CORP</Data>
                <Data Name="LogonType">10</Data>
                <Data Name="IpAddress">10.9.8.9</Data>
                <Data Name="WorkstationName">ATTACKER</Data>
                """),
            SecurityEvent(8, 4732, new DateTimeOffset(activated), """
                <Data Name="SubjectUserSid">S-1-5-21-1-2-3-500</Data>
                <Data Name="SubjectUserName">admin</Data>
                <Data Name="SubjectDomainName">CORP</Data>
                <Data Name="MemberSid">S-1-5-21-1-2-3-1001</Data>
                <Data Name="TargetUserName">Administrators</Data>
                <Data Name="TargetSid">S-1-5-32-544</Data>
                """),
            SecurityEvent(9, 6416, now.AddSeconds(-30), """
                <Data Name="SubjectUserSid">S-1-5-18</Data>
                <Data Name="DeviceId">SWD\PRINTENUM\{001}</Data>
                <Data Name="DeviceDescription">Microsoft Print to PDF</Data>
                <Data Name="ClassName">PrintQueue</Data>
                """),
            SecurityEvent(10, 6416, now.AddSeconds(-20), """
                <Data Name="SubjectUserSid">S-1-5-18</Data>
                <Data Name="DeviceId">USB\VID_0951&amp;PID_1666\1234</Data>
                <Data Name="DeviceDescription">Kingston DataTraveler</Data>
                <Data Name="ClassName">DiskDrive</Data>
                """),
        };

        var module = new WorkstationsModule(host.ToString("D"), activePolicy, new StaticEventLog(logEvents));
        var collected = module.Collect(null, now, "Security");
        var sample = Assert.IsType<Sample>(collected.Sample);
        var packet = Packets.Make(new EcdsaPacketSigner(key), agent.ToString("D"), 1, sample, now);

        var diagnostics = new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System);
        var limits = AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => 20L * 1024 * 1024 * 1024 };
        var ingress = new AgentPacketService(TimeProvider.System, limits, diagnostics);

        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var sender = await identityService.AuthenticateAsync(app, tx, peer, false, ct);
            var receipt = await ingress.ReceiveAsync(app, tx, sender, peer, packet.ToJson(), ct);
            Assert.Equal("committed", receipt.Text("status"));
            await tx.CommitAsync(ct);
        }

        await using var storage = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")),
            Path.Combine(PostCollectionPostgres.Repository(), "config", "event_catalog.json"));
        var consumer = new AgentWorkstationInboxConsumer(connections, storage);
        var importResult = await consumer.RunOnceAsync(10, ct);
        Assert.Equal(1, importResult.Imported);

        await Semantic.WorkstationDetectionPostgresTests.Publish(fixture, owner, ct);

        // Seed enrichment tables (hardware, software, software_changes, sysmon sha256, 4776 signal)
        string expectedSha = new string('a', 64);
        long domainId = Convert.ToInt64(await Ws.Scalar(owner,
            "select domain_id from event_hot where method#>>'{$origin,source_instance_id}'=@p0 limit 1", ct, host.ToString("D")));
        string serverIdText = (string)(await Ws.Scalar(owner,
            "select method->>'$server_id' from event_hot where method#>>'{$origin,source_instance_id}'=@p0 limit 1", ct, host.ToString("D")))!;
        long serverId = long.Parse(serverIdText, System.Globalization.CultureInfo.InvariantCulture);

        await Ws.Exec(owner, """
            insert into public.workstation_sysmon_events610(
                agent_id, source_id, domain_id, server_id, generation, revision,
                challenge, report_sha256, process_guid, record_id, occurred_at,
                image, hash_status, file_sha256)
            values (
                @p0, @p1, @p2, @p3, 1, 1,
                gen_random_uuid(), decode(repeat('cc', 32), 'hex'), gen_random_uuid(), 500, @p4,
                'C:\Users\ivan\AppData\Local\Programs\ChatGPT\ChatGPT.exe',
                'present', decode(@p5, 'hex'))
            """, ct, agent, host, domainId, serverId, now.AddMinutes(-5).UtcDateTime, expectedSha);

        await Ws.Exec(owner, """
            insert into public.workstation_software_entries566(
                server_id, domain_id, source_id, scope, entry_id, entry)
            values
                (@p0, @p1, @p2, 'user', 'sw-utorrent', jsonb_build_object('name', 'µTorrent 3.6', 'version', '3.6.0', 'publisher', 'BitTorrent Inc.', 'location', 'C:\Users\ivan\AppData\Roaming\uTorrent\uTorrent.exe')),
                (@p0, @p1, @p2, 'machine', 'sw-git', jsonb_build_object('name', 'Git', 'version', '2.47.1', 'publisher', 'The Git Development Community', 'location', 'C:\Program Files\Git'))
            """, ct, serverId, domainId, host);

        await Ws.Exec(owner, """
            insert into public.workstation_software_changes566(
                server_id, domain_id, source_id, scope, entry_id, kind, after_entry, previous_at, checked_at)
            values
                (@p0, @p1, @p2, 'user', 'sw-utorrent', 'appeared', jsonb_build_object('name', 'µTorrent 3.6', 'version', '3.6.0', 'publisher', 'BitTorrent Inc.'), @p3 - interval '1 minute', @p3)
            """, ct, serverId, domainId, host, now.AddMinutes(-5).UtcDateTime);

        await Ws.Exec(owner, """
            insert into public.workstation_hardware_latest465(
                server_id, domain_id, source_id, observed_at, digest, inventory)
            values (
                @p0, @p1, @p2, @p3, repeat('b', 64),
                jsonb_build_object(
                    'processor', jsonb_build_array(jsonb_build_object('model', 'Intel Core i7-13700')),
                    'memory', jsonb_build_array(jsonb_build_object('size', 34359738368::bigint)),
                    'bios', jsonb_build_array(jsonb_build_object('version', 'F12')),
                    'network', jsonb_build_array(jsonb_build_object('mac', '00:11:22:33:44:55'))))
            """, ct, serverId, domainId, host, now.AddMinutes(-5).UtcDateTime);

        await Ws.Exec(owner, """
            select public.create_event_storage_partitions(@p0::date - 10, @p0::date + 1);
            insert into event_cold_facts(
                event_id, time_created_utc, event_kind, domain_id, computer, actor, target, source, method, outcome, fields)
            values
                (99104776, @p0, 4776, @p1, @p2, 'CORP\ivan', 'USER-ПК', '10.9.8.7',
                 jsonb_build_object('$server_id', @p3, '$channel', 'Security', '$origin', jsonb_build_object('plugin_id', 'sli.workstations', 'source_instance_id', @p4::text)),
                 jsonb_build_object('status', 'failure'),
                 jsonb_build_object('Workstation', 'USER-ПК', 'TargetUserName', 'ivan', 'Status', '0xc000006a')),
                (99104688, @p0, 4688, @p1, @p2, 'CORP\ivan', 'S-1-0-0', null,
                 jsonb_build_object('$server_id', @p3, '$channel', 'Security', '$origin', jsonb_build_object('plugin_id', 'sli.workstations', 'source_instance_id', @p4::text)),
                 jsonb_build_object('status', 'success'),
                 jsonb_build_object(
                     'SubjectUserName', 'ivan',
                     'SubjectDomainName', 'CORP',
                     'NewProcessName', 'C:\Users\ivan\AppData\Local\Programs\ChatGPT\ChatGPT.exe',
                     'CommandLine', '"C:\Users\ivan\AppData\Local\Programs\ChatGPT\ChatGPT.exe" --minimized',
                     'ProcessSignatureStatus', 'unsigned')),
                (99104624, @p0, 4624, @p1, @p2, 'SYSTEM', 'CORP\ivan', '10.9.8.8',
                 jsonb_build_object('$server_id', @p3, '$channel', 'Security', '$origin', jsonb_build_object('plugin_id', 'sli.workstations', 'source_instance_id', @p4::text)),
                 jsonb_build_object('status', 'success', 'LogonType', '10'),
                 jsonb_build_object('LogonType', '10', 'TargetLogonId', '0x777', 'TargetUserName', 'ivan', 'WorkstationName', 'OLDJUMP')),
                (99104634, @p0 + interval '60 seconds', 4634, @p1, @p2, 'CORP\ivan', null, null,
                 jsonb_build_object('$server_id', @p3, '$channel', 'Security', '$origin', jsonb_build_object('plugin_id', 'sli.workstations', 'source_instance_id', @p4::text)),
                 jsonb_build_object('status', 'success', 'LogonType', '10'),
                 jsonb_build_object('LogonType', '10', 'LogonId', '0x777'));
            """, ct, now.AddDays(-8).UtcDateTime, domainId, hostName, serverIdText, host);

        var facts = WorkstationWorkspaceTests.AuthorizedFacts(journal: true);
        var access = new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts));
        JsonObject controls;
        await using (var db = await fixture.Pg.OpenAsync(ct, "adlog_user"))
        await using (var tx = await db.BeginTransactionAsync(ct))
        {
            controls = await WorkstationControlsReader.ReadAsync(
                db, tx, facts, access, null, "30d",
                now.AddDays(-10), now.AddMinutes(5), now.AddDays(-7), now.AddMinutes(5), ct);
        }

        // Verify GAP 6: folder audit events include 4663, correlated 4660, 4670
        var folderEvents = controls["folder_audits"]!["events"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Contains(folderEvents, e => e.Number("event_kind") == 4663 && e.Text("file_path") == @"C:\Finance\Отчёты\salary.xlsx" && !string.IsNullOrEmpty(e.Text("event_id")));
        var ev4660 = Assert.Single(folderEvents, e => e.Number("event_kind") == 4660);
        Assert.Equal(@"C:\Finance\Отчёты\salary.xlsx", ev4660.Text("file_path"));
        Assert.Equal("delete", ev4660.Text("action"));
        Assert.Contains(folderEvents, e => e.Number("event_kind") == 4670 && e.Text("action") == "permissions");

        // Verify Item 7: rich 4688 sample with Sysmon sha256 and non-S-1-0-0 actor
        var procSignal = controls["promoted_signals"]!.AsArray().OfType<JsonObject>()
            .Single(s => s.Text("signal_key") == "suspicious_process");
        var procSamples = procSignal["sample_events"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(2, procSamples.Count);
        var hotSample = procSamples[0];
        Assert.Equal("ChatGPT.exe", hotSample.Text("process_name"));
        Assert.Equal(@"C:\Users\ivan\AppData\Local\Programs\ChatGPT\ChatGPT.exe", hotSample.Text("executable_path"));
        Assert.Equal(@"CORP\ivan", hotSample.Text("actor"));
        Assert.Equal(expectedSha, hotSample.Text("sha256"));
        var richSample = procSamples[1];
        Assert.Contains("--minimized", richSample.Text("command_line"));
        Assert.Equal("unsigned", richSample.Text("signer"));
        Assert.Equal(@"CORP\ivan", richSample.Text("actor"));
        Assert.Equal(@"C:\Users\ivan\AppData\Local\Programs\ChatGPT\ChatGPT.exe", richSample.Text("target"));

        // Verify Item 8: µTorrent matched p2p and was NOT duplicated as unsigned_user
        var swHits = controls["fleet_software"]!.AsArray().OfType<JsonObject>().ToList();
        var utorrentHits = swHits.Where(h => (h.Text("name") ?? "").Contains("Torrent", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.Single(utorrentHits);
        Assert.Equal("p2p", utorrentHits[0].Text("category_id"));

        // Verify Item 10: software_inventory (1:1 SoftwareInventoryRow) + software_changes (1:1 SoftwareChangeRow)
        var swInv = controls["software_inventory"]!.AsArray().OfType<JsonObject>().ToList();
        var gitRow = Assert.Single(swInv, i => i.Text("name") == "Git");
        Assert.Equal("sw-git", gitRow.Text("entry_id"));
        Assert.Equal("machine", gitRow.Text("scope"));
        Assert.Equal(@"C:\Program Files\Git", gitRow.Text("location"));
        Assert.Equal("verified", gitRow.Text("status"));
        Assert.True(gitRow["verified"]!.GetValue<bool>());
        Assert.Null(gitRow["category_id"]);
        Assert.NotNull(gitRow.Text("observed_at_utc"));
        var utorrentInv = Assert.Single(swInv, i => i.Text("entry_id") == "sw-utorrent");
        Assert.Equal("p2p", utorrentInv.Text("category_id"));
        Assert.Equal("unwanted", utorrentInv.Text("status"));
        Assert.False(string.IsNullOrWhiteSpace(utorrentInv.Text("category_name_en")));
        Assert.False(string.IsNullOrWhiteSpace(utorrentInv.Text("category_name_ru")));

        var swChg = Assert.Single(controls["software_changes"]!.AsArray().OfType<JsonObject>(), c => c.Text("name") == "µTorrent 3.6");
        Assert.True(Guid.TryParse(swChg.Text("change_id"), out _));
        Assert.Equal("appeared", swChg.Text("kind"));
        Assert.Equal("user", swChg.Text("scope"));
        Assert.Equal("3.6.0", swChg.Text("new_version"));
        Assert.NotNull(swChg.Text("observed_at_utc"));

        // Verify Item 9: fleet_posture enrichment (local_admin_events and network_signal_events are integer counts)
        Assert.Equal(1, controls["posture_summary"]!.Number("bitlocker_unknown"));
        Assert.Equal(1, controls["posture_summary"]!.Number("defender_unknown"));
        var posture = Assert.Single(controls["fleet_posture"]!.AsArray().OfType<JsonObject>());
        Assert.Equal("Intel Core i7-13700", posture["hw_spec"]!["cpu"]!.GetValue<string>());
        Assert.Equal(32d, posture["hw_spec"]!["ram_gb"]!.GetValue<double>());
        Assert.Equal(@"CORP\ivan", posture.Text("last_user"));
        Assert.Equal(1L, Ws.Number(posture, "folder_audit_count"));
        Assert.Equal(2L, Ws.Number(posture, "unwanted_sw_count"));
        Assert.True(posture["local_admin_events"] is JsonValue laVal && laVal.TryGetValue<int>(out var laCount) && laCount == 1);
        Assert.True(posture["network_signal_events"] is JsonValue nsVal && nsVal.TryGetValue<int>(out var nsCount) && nsCount == 1);

        // Verify Item 11: remote sessions (live 4624 active + 4624/4634 closed + 4625 failed) and USB is_virtual
        var remote = controls["remote_sessions"]!.AsArray().OfType<JsonObject>().ToList();
        var activeRdp = Assert.Single(remote, r => r.Text("session_id") == "0x555");
        Assert.True(activeRdp["active"]!.GetValue<bool>());
        var closedRdp = Assert.Single(remote, r => r.Text("session_id") == "0x777");
        Assert.False(closedRdp["active"]!.GetValue<bool>());
        Assert.Equal(60L, Ws.Number(closedRdp, "duration_sec"));
        Assert.Equal("OLDJUMP", closedRdp.Text("source_host"));
        Assert.Contains(remote, r => r.Text("kind") == "rdp_failed");

        var usb = controls["hardware_usb"]!["usb_events"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Contains(usb, u => (u.Text("device_id") ?? "").StartsWith(@"SWD\", StringComparison.Ordinal) && u["is_virtual"]!.GetValue<bool>());
        Assert.Contains(usb, u => (u.Text("device_id") ?? "").StartsWith(@"USB\", StringComparison.Ordinal) && !u["is_virtual"]!.GetValue<bool>());

        // A delayed historical addition and a new addition arrive in the same packet.
        const string addition = """
            <Data Name="MemberSid">S-1-5-21-1-2-3-1001</Data>
            <Data Name="TargetSid">S-1-5-32-544</Data>
            """;
        var next = new WorkstationsModule(host.ToString("D"), activePolicy, new StaticEventLog([
            SecurityEvent(11, 4732, new DateTimeOffset(activated).AddTicks(-10), addition),
            SecurityEvent(12, 4732, new DateTimeOffset(activated).AddTicks(10), addition)
        ]));
        var later = Assert.IsType<Sample>(next.Collect(new(sample.Generation, sample.CursorAfter), now, "Security").Sample);
        var secondPacket = Packets.Make(new EcdsaPacketSigner(key), agent.ToString("D"), 2, later, now);
        await using (var tx = await app.BeginTransactionAsync(ct))
        {
            var sender = await identityService.AuthenticateAsync(app, tx, peer, false, ct);
            var receipt = await ingress.ReceiveAsync(app, tx, sender, peer, secondPacket.ToJson(), ct);
            Assert.Equal("committed", receipt.Text("status"));
            await tx.CommitAsync(ct);
        }
        Assert.Equal(1, (await consumer.RunOnceAsync(10, ct)).Imported);
        await Semantic.WorkstationDetectionPostgresTests.RepeatAndClose(fixture, owner, connections, ct);
        await fixture.AssertNoSqlErrorsAsync(ct);
    }
}
