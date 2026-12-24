using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Infrastructure;
using Sli.Server.InstallationSetup;
using Xunit;
using EventXml = Sli.Agent.Core.EventXml;
using FileAuditPolicy = Sli.Agent.Core.FileAuditPolicy;

namespace Sli.Server.Tests.Agents;

public partial class FileAuditConsumerDatabaseTests
{
    private const string MassWrites = "select count(*) from sli_plugin_file_audit.rule_results where rule_code='file-audit.mass-write'";
    private const string MassDeletes = "select count(*) from sli_plugin_file_audit.rule_results where rule_code='file-audit.mass-delete'";
    private const string BlockedSince = "select file_audit->>'rules_blocked_since' from sli_agents";

    // A registered file server with an applied policy and a finished inventory of 200 existing files.
    private sealed class FileServer : IAsyncDisposable
    {
        internal required SqlPostgresFixture Fixture;
        internal required NpgsqlConnection Owner, App;
        private AgentPacketService _service = null!;
        private EcdsaPacketSigner _signer = null!;
        private X509Certificate2 _certificate = null!;
        private ECDsa _key = null!;
        private AgentIdentity _identity = null!;
        private Cursor _cursor = Cursor.Start("bookmark");
        private long? _lastRecord;
        private long _sequence;
        private int _record;

        internal static async Task<FileServer> Start(CancellationToken ct, int? throughVersion = null, int? threshold = null)
        {
            var fixture = new SqlPostgresFixture();
            await fixture.StartAsync(ct, throughVersion);
            var owner = await fixture.Pg.OpenAsync(ct);
            await Register(owner, ct);
            await PostCollectionPostgres.Sql(owner,
                "update sli_agents set collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true')", ct);
            var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await app.OpenAsync(ct);
            var (_, _, policy) = AgentFileAuditValidatorTests.ActionPacket();
            if (threshold is { } files) policy.Value["mass_operation_files"] = files;
            var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var clock = new Clock(now);
            var stream = new FileServer {
                Fixture = fixture, Owner = owner, App = app, _key = key, _signer = new EcdsaPacketSigner(key),
                _certificate = new CertificateRequest("CN=synthetic", key, HashAlgorithmName.SHA256).CreateSelfSigned(now.AddDays(-1), now.AddDays(1)),
                _identity = new AgentIdentity(Agent, AgentFileAuditValidatorTests.ActionHost, new string('a', 64), "active"),
                _service = new AgentPacketService(clock,
                    new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),
                    new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, clock)),
            };
            stream._policy = policy.Value;
            await using var tx = await app.BeginTransactionAsync(ct);
            await stream.Enqueue(tx, 1, ct);
            var report = ReportForRoot(policy, "directory", now.AddMinutes(-30));
            var snapshot = report["snapshots"]![0]!.AsObject();
            var objects = snapshot["objects"]!.AsArray();
            for (int index = 0; index < 200; index++)
            {
                var item = objects[0]!.DeepClone();
                item["path"] = Existing(index); item["object_type"] = "file"; item["object_id"] = $"fixture-{index}";
                objects.Add(item);
            }
            snapshot.Remove("snapshot_sha256"); snapshot.Remove("snapshot_id");
            string digest = Packets.Digest(snapshot);
            snapshot["snapshot_sha256"] = digest;
            snapshot["snapshot_id"] = AuthAudit.Uuid5("explicit-apply" + digest).ToString();
            Assert.Equal("accepted", (await new FileAuditIngestService(null!).Ingest(
                app, tx, stream._identity, report, ct, () => new MemoryStream()))["status"]!.ToString());
            await tx.CommitAsync(ct);
            return stream;
        }

        private JsonObject _policy = null!;
        private static readonly CapabilityDecisionSet Access = new(true, new HashSet<string>(), new HashSet<string>(), [],
            new Dictionary<string, System.Text.Json.JsonElement>());

        private Task Enqueue(NpgsqlTransaction tx, int revision, CancellationToken ct, string action = "apply") =>
            new FileAuditControlService(new AgentControlAudit()).Enqueue(App, tx, Activating(action, new JsonObject {
                ["agent_id"] = Agent.ToString("D"), ["expected_revision"] = revision, ["config"] = _policy.DeepClone(),
                ["command"] = new JsonObject { ["contract_id"] = "sli.file-audit.audit-command.v1",
                    ["command_id"] = revision == 1 ? "explicit-apply" : $"{action}-{revision}", ["action"] = action,
                    ["policy_revision"] = (revision + 1).ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["collection_scope_ids"] = new JsonArray("scope:files") }
            }), new Principal("session", 1, "admin"), Access, ct);

        private static JsonObject Activating(string action, JsonObject body)
        {
            if (action == "apply") { body["enabled"] = true; body["activate_collection"] = true; }
            return body;
        }

        // An administrator applies the same folders again, restores the audit settings, or switches file auditing off.
        internal async Task Apply(int revision, CancellationToken ct, string action = "apply")
        {
            await using var tx = await App.BeginTransactionAsync(ct);
            await Enqueue(tx, revision, ct, action);
            await tx.CommitAsync(ct);
        }

        internal async Task Disable(int revision, CancellationToken ct)
        {
            await using var tx = await App.BeginTransactionAsync(ct);
            await new FileAuditControlService(new AgentControlAudit()).Enqueue(App, tx, new JsonObject {
                ["agent_id"] = Agent.ToString("D"), ["expected_revision"] = revision, ["enabled"] = false
            }, new Principal("session", 1, "admin"), Access, ct);
            await tx.CommitAsync(ct);
        }

        // A packet of a quiet server: nothing happened since the previous one.
        internal Task<Guid> Idle(CancellationToken ct) => Send([], ct);

        internal static string Existing(int index) => $@"C:\Files\item-{index}.txt";

        private async Task<Guid> Send(IReadOnlyList<(int Event, string Path, string Mask, int Handle)> events, CancellationToken ct)
        {
            const string source = "files.example.test";
            var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
            var generation = AgentFileAuditValidatorTests.ActionHost.ToString("D");
            var records = new List<PacketRecord>();
            var kinds = new JsonObject();
            var at = now.AddSeconds(-20);
            foreach (var (eventId, path, mask, handle) in events)
            {
                int record = ++_record;
                string fields = eventId == 4660 ? "" : $"""
                    <Data Name="ObjectType">File</Data><Data Name="ObjectName">{path}</Data><Data Name="AccessMask">{mask}</Data>
                    """;
                var xml = $"""
                    <Event xmlns="{EventXml.Namespace}"><System>
                    <Provider Name="{FileAuditPolicy.Provider}"/><EventID>{eventId}</EventID><Keywords>0x8020000000000000</Keywords>
                    <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{at.AddMilliseconds(record).UtcDateTime:O}"/>
                    <Channel>Security</Channel><Computer>{source}</Computer></System><EventData>
                    <Data Name="SubjectUserSid">S-1-5-21-100000001-200000002-300000003-1001</Data>
                    <Data Name="SubjectLogonId">0x12</Data><Data Name="ProcessId">0x10</Data><Data Name="HandleId">0x{handle:x}</Data>
                    {fields}</EventData></Event>
                    """;
                records.Add(new PacketRecord("event_xml", record, EventXml.Parse(xml, source, "localhost", "Security")));
                if (eventId == 4663) kinds[record.ToString(System.Globalization.CultureInfo.InvariantCulture)] = "file";
            }
            var context = new JsonObject { ["policy_revision"] = "2", ["filtered_count"] = 0, ["lost_count"] = 0, ["read_error"] = null };
            if (kinds.Count > 0) context["object_kinds"] = kinds;
            var body = CollectionPacket.Make(source, "Security", generation,
                new JsonObject { ["after_record_id"] = _lastRecord, ["last_record_id"] = _record },
                records, "not_proven", context, now);
            var next = new Cursor("bookmark", new JsonObject
                { ["record_id"] = _record, ["bookmark"] = $"synthetic-{_record}", ["generation"] = generation }.ToJsonString());
            var sample = new Sample(FileAuditPolicy.ModuleId, generation, "Security", generation, _cursor, next, body,
                PolicyRevision: "2", ContinuityState: "not_proven", LostCount: 0);
            var packet = Packets.Make(_signer, Agent.ToString("D"), ++_sequence, sample, now);
            await using var tx = await App.BeginTransactionAsync(ct);
            var receipt = await _service.ReceiveAsync(App, tx, _identity, _certificate, packet.ToJson(), ct);
            Assert.True(receipt["status"]?.ToString() == "committed", receipt.ToJsonString());
            await tx.CommitAsync(ct);
            _cursor = next; _lastRecord = _record;
            return Guid.Parse(packet.Envelope.PacketId);
        }

        // Thirty files fit one signed packet. Only the fourth packet of 120 files reaches the threshold of 100.
        internal async Task<Guid> Write(int first, int count, CancellationToken ct, string prefix = "item")
        {
            Guid last = default;
            foreach (var files in Enumerable.Range(first, count).Chunk(30))
                last = await Send(files.Select(i => (4663, $@"C:\Files\{prefix}-{i}.txt", "0x2", 1000 + i)).ToArray(), ct);
            return last;
        }

        internal async Task Delete(int count, CancellationToken ct)
        {
            foreach (var files in Enumerable.Range(0, count).Chunk(18))
                await Send(files.SelectMany(i => new[] {
                    (4663, Existing(i), "0x10000", 5000 + i), (4660, "", "", 5000 + i) }).ToArray(), ct);
        }

        // Imports every packet the consumer still takes, optionally only those received after another packet.
        internal async Task Import(CancellationToken ct, Guid? after = null)
        {
            (DateTime, Guid)? cursor = null;
            if (after is { } skipped) cursor = (await Received(skipped, ct), skipped);
            for (int imported = 0; ; imported++)
            {
                await using var tx = await App.BeginTransactionAsync(ct);
                var step = await FileAuditInboxConsumer.ProcessNextAsync(App, tx, cursor, ct);
                if (!step.Scanned) { Assert.True(imported > 0); return; }
                Assert.True(step.Imported, step.PendingReason);
                await tx.CommitAsync(ct);
                cursor = (step.Received, step.PacketId);
            }
        }

        internal async Task<DateTime> Received(Guid packet, CancellationToken ct)
        {
            await using var command = new NpgsqlCommand("select received_at from sli_agent_packet_inbox where packet_id=@packet", Owner);
            command.Parameters.AddWithValue("packet", packet);
            return (DateTime)(await command.ExecuteScalarAsync(ct))!;
        }

        // The module is switched off while packets wait, the server marks them, and the module is switched on again.
        internal async Task SwitchOffAndOn(CancellationToken ct, int expected)
        {
            await PostCollectionPostgres.Sql(Owner, """
                create temporary table kept as select assigned_modules from sli_agents;
                update sli_agents set assigned_modules=jsonb_set(assigned_modules,'{0,enabled}','false');
                """, ct);
            await using (var tx = await App.BeginTransactionAsync(ct))
            {
                Assert.Equal(expected, await AgentPolicyAssignments.MarkDisabledAsync(App, tx, 100, ct));
                await tx.CommitAsync(ct);
            }
            await PostCollectionPostgres.Sql(Owner, """
                update sli_agents set assigned_modules=(select assigned_modules from kept);
                drop table kept;
                """, ct);
        }

        internal async Task Quarantine(Guid packet, CancellationToken ct)
        {
            await using var command = new NpgsqlCommand(
                "insert into sli_agent_packet_quarantine(packet_id,reason_code,event_ordinal) values(@packet,'source_event_allocation_hash_mismatch',0)", App);
            command.Parameters.AddWithValue("packet", packet);
            await command.ExecuteNonQueryAsync(ct);
        }

        internal async Task<List<Guid>> ThreeWaiting(CancellationToken ct) =>
            [await Write(150, 1, ct), await Write(151, 1, ct), await Write(152, 1, ct)];

        internal Task<long> Count(string sql, CancellationToken ct) => Number(Owner, sql, ct);
        internal async Task<string?> Text(string sql, CancellationToken ct)
        {
            await using var command = new NpgsqlCommand(sql, Owner);
            return await command.ExecuteScalarAsync(ct) as string;
        }

        public async ValueTask DisposeAsync()
        {
            _certificate.Dispose(); _key.Dispose();
            await App.DisposeAsync(); await Owner.DisposeAsync(); await Fixture.DisposeAsync();
        }
    }

    [Theory]
    [InlineData("write", "switched-off")]
    [InlineData("delete", "switched-off")]
    [InlineData("write", "quarantined")]
    public async Task Mass_changes_are_counted_after_packets_that_will_never_be_imported(string operation, string skipped)
    {
        var ct = TestContext.Current.CancellationToken;
        // A deletion is two records, so 120 take seven signed packets. The higher threshold lets only the last one cross it.
        await using var stream = await FileServer.Start(ct, threshold: operation == "delete" ? 115 : null);
        var waiting = await stream.ThreeWaiting(ct);
        if (skipped == "switched-off") await stream.SwitchOffAndOn(ct, 3);
        else foreach (var packet in waiting) await stream.Quarantine(packet, ct);
        if (operation == "write") await stream.Write(0, 120, ct); else await stream.Delete(120, ct);
        await stream.Import(ct);
        Assert.Equal(120, await stream.Count($"select count(*) from sli_plugin_file_audit.actions where operation='{operation}'", ct));
        Assert.Equal(1, await stream.Count(operation == "write" ? MassWrites : MassDeletes, ct));
        await stream.Fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Mass_changes_are_not_counted_while_an_earlier_packet_still_waits()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct);
        var waiting = await stream.Write(150, 1, ct);
        await stream.Write(0, 120, ct);
        await stream.Import(ct, after: waiting);
        Assert.Equal(120, await stream.Count("select count(*) from sli_plugin_file_audit.actions where operation='write'", ct));
        Assert.Equal(0, await stream.Count(MassWrites, ct));
    }

    [Fact]
    public async Task Copied_new_files_stay_quiet_after_skipped_packets()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct);
        await stream.ThreeWaiting(ct);
        await stream.SwitchOffAndOn(ct, 3);
        await stream.Write(0, 150, ct, prefix: "new");
        await stream.Import(ct);
        Assert.Equal(150, await stream.Count("select count(*) from sli_plugin_file_audit.actions where operation='write'", ct));
        Assert.Equal(0, await stream.Count(MassWrites, ct));
        Assert.Null(await stream.Text(BlockedSince, ct));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Skipped_packet_is_a_gap_only_for_a_window_it_can_hold_events_of(bool quarantined)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct);
        var skipped = await stream.Write(150, 1, ct);
        if (quarantined) await stream.Quarantine(skipped, ct); else await stream.SwitchOffAndOn(ct, 1);
        var packet = await stream.Write(0, 1, ct);
        var received = await stream.Received(skipped, ct);
        async Task<bool> Complete(string call, DateTime start)
        {
            await using var command = new NpgsqlCommand($"select (sli_plugin_file_audit.{call}->>'complete')::boolean", stream.App);
            command.Parameters.AddWithValue("agent", Agent); command.Parameters.AddWithValue("packet", packet);
            command.Parameters.AddWithValue("start", start); command.Parameters.AddWithValue("end", start.AddMinutes(1));
            return (bool)(await command.ExecuteScalarAsync(ct))!;
        }
        foreach (var call in new[] { "collection_context_for_packet(@agent,@packet,@start,@end,'[]'::jsonb)",
            "collection_context(@agent,@packet,@start,@end)" })
        {
            Assert.True(await Complete(call, received.AddMilliseconds(1)));
            Assert.False(await Complete(call, received));
            Assert.False(await Complete(call, received.AddSeconds(-30)));
        }
    }

    [Fact]
    public async Task Migration_751_applies_from_750_rolls_back_and_reapplies()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct, throughVersion: 750);
        const string latest = "select max(version) from schema_migrations";
        Assert.Equal(750, await stream.Count(latest, ct));
        await stream.ThreeWaiting(ct);
        await stream.SwitchOffAndOn(ct, 3);
        const string functions = """
            select string_agg(pg_get_functiondef(p.oid)||p.proowner::regrole::text||coalesce(p.proacl::text,''),'' order by p.proname)
            from pg_proc p join pg_namespace n on n.oid=p.pronamespace
            where n.nspname='sli_plugin_file_audit' and p.proname in ('rule_context','collection_context','collection_context_for_packet')
            """;
        const string rights = """
            select concat(has_column_privilege('adlog_file_audit_owner','public.sli_agent_packet_quarantine','packet_id','select'),
                has_column_privilege('adlog_file_audit_owner','public.sli_agent_packet_inbox','module_disabled_at','select'),
                has_column_privilege('adlog_file_audit_owner','public.sli_agent_packet_inbox','received_at','select'))
            """;
        string before = (await stream.Text(functions, ct))!, rightsBefore = (await stream.Text(rights, ct))!;
        string migration = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/751_file_rules_after_module_off.sql");
        await stream.Fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(751, await stream.Count(latest, ct));
        string after = (await stream.Text(functions, ct))!;
        Assert.NotEqual(before, after);
        await stream.Write(0, 120, ct);
        await stream.Import(ct);
        Assert.Equal(1, await stream.Count(MassWrites, ct));
        await stream.Fixture.Pg.ApplyFileAsync(Path.ChangeExtension(migration, ".rollback.sql"), null, ct);
        Assert.Equal(before, await stream.Text(functions, ct));
        Assert.Equal(rightsBefore, await stream.Text(rights, ct));
        Assert.Equal(0, await stream.Count("select count(*) from schema_migrations where version=751", ct));
        await stream.Fixture.Pg.ApplyFileAsync(migration, null, ct);
        Assert.Equal(after, await stream.Text(functions, ct));
        Assert.Equal(751, await stream.Count(latest, ct));
    }

    [Fact]
    public async Task Blocked_rules_keep_their_first_time_and_clear_on_the_next_complete_answer()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct);
        var waiting = await stream.Write(150, 1, ct);
        Assert.Null(await stream.Text(BlockedSince, ct));
        var second = await stream.Write(0, 1, ct);
        await stream.Import(ct, after: waiting);
        string first = (await stream.Text(BlockedSince, ct))!;
        Assert.True(Iso8601.ParseUtc(first) > DateTimeOffset.UtcNow.AddMinutes(-5));
        await stream.Write(1, 1, ct);
        await stream.Import(ct, after: second);
        Assert.Equal(first, await stream.Text(BlockedSince, ct));
        await stream.Import(ct);
        Assert.Null(await stream.Text(BlockedSince, ct));
        Assert.Equal(1, await stream.Count("select count(*) from sli_agents where file_audit ? 'request' and file_audit ? 'last_event'", ct));
    }

    [Theory]
    [InlineData("imported")]
    [InlineData("quarantined")]
    public async Task Quiet_server_is_not_reported_after_the_waiting_packet_is_gone(string outcome)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct);
        await stream.Write(150, 1, ct);
        await stream.Import(ct);
        var waiting = await stream.Idle(ct);
        var write = await stream.Write(0, 1, ct);
        await stream.Import(ct, after: waiting);
        string first = (await stream.Text(BlockedSince, ct))!;
        Assert.NotNull(first);
        // While the earlier packet still waits, a quiet packet proves nothing.
        await stream.Idle(ct);
        await stream.Import(ct, after: write);
        Assert.Equal(first, await stream.Text(BlockedSince, ct));
        if (outcome == "quarantined")
        {
            await stream.Quarantine(waiting, ct);
            await stream.Idle(ct);
        }
        await stream.Import(ct, after: outcome == "quarantined" ? write : null);
        Assert.Null(await stream.Text(BlockedSince, ct));
        await stream.Fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Applying_the_folders_again_keeps_the_first_time_and_restoring_forgets_it()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct);
        const string since = "2026-12-23T07:48:39.000000Z";
        Task Block() => PostCollectionPostgres.Sql(stream.Owner,
            $"update sli_agents set file_audit=jsonb_set(file_audit,'{{rules_blocked_since}}','\"{since}\"')", ct);
        await Block();
        await stream.Apply(2, ct);
        Assert.Equal(since, await stream.Text(BlockedSince, ct));
        await stream.Disable(3, ct);
        await stream.Apply(4, ct, "restore");
        Assert.Null(await stream.Text(BlockedSince, ct));
    }

    [Fact]
    public async Task System_status_names_a_server_whose_mass_change_checks_stopped_more_than_an_hour_ago()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var stream = await FileServer.Start(ct);
        await PostCollectionPostgres.Sql(stream.Owner,
            "update sli_agents set file_audit=jsonb_set(file_audit,'{rules_blocked_since}','\"2026-12-23T07:48:39.000000Z\"')", ct);
        var since = Iso8601.ParseUtc("2026-12-23T07:48:39.000000Z");
        var database = new InstallationDatabase(new PostgresConnectionFactory(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string,string?> { ["ConnectionStrings:Sli"] = stream.Fixture.Dsn("adlog_user") }).Build()));
        var agents = await database.ReadAsync(session => session.QueryAsync(InstallationService.Sql("setup-agents.sql"), ct), ct);
        JsonNode? Row(int minutes, Action<JsonObject>? change = null)
        {
            var rows = (JsonArray)agents.DeepClone();
            change?.Invoke(rows[0]!.AsObject());
            return Assert.Single(SetupCollectionHealth.View(rows, [], since.AddMinutes(minutes))["items"]!.AsArray())!["file_rules_blocked_since"];
        }
        Assert.Null(Row(59));
        Assert.StartsWith("2026-12-23T07:48:39", Row(61)!.ToString());
        Assert.Null(Row(61, row => row["assigned_modules"]![0]!["enabled"] = false));
        Assert.Null(Row(61, row => row["assigned_modules"] = new JsonArray()));
        Assert.Null(Row(61, row => row["status"] = "disabled"));
    }
}
