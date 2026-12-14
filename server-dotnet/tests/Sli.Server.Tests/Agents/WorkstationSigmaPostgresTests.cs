using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Consumer;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Workstations;
using Xunit;

namespace Sli.Server.Tests.Agents;

[Collection("Semantic producer environment")]
public sealed class WorkstationSigmaPostgresTests
{
    private sealed class Connections(string dsn) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = new NpgsqlConnection(dsn);
            await db.OpenAsync(ct);
            return db;
        }
    }
    private sealed class Log(EventRow[] rows) : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit) => new(rows);
    }

    [Fact]
    public async Task Signed_station_4688_uses_the_reviewed_rules_with_an_independent_consent_and_no_DC_publication()
    {
        const string hostName = "ws-sigma";
        // An inert label from the pinned selection. No executable or action is involved.
        const string label = "Synthetic document title Andrew.dmp";
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission(mode: null);
        environment.Set("ADLOG_POSTGRES_IMPORT_QUEUE_LOCK", Path.Combine(fixture.Pg.Root, "post-collection.lock"));
        environment.Set("SLI_PLUGIN_RUNTIME_DIR", null);
        environment.Set("SLI_PLUGIN_LOCK_DIR", null);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await WorkerSqlPostgresTests.AuthorizeStorageAsync(owner, fixture.Pg.Root, ct);
        async Task Sql(string sql) => await PostCollectionPostgres.Sql(owner, sql, ct);
        async Task<long> Count(string sql)
        {
            await using var query = new NpgsqlCommand(sql, owner);
            return Convert.ToInt64(await query.ExecuteScalarAsync(ct));
        }
        await Sql("""
            update plugin_installations_v1 set desired_activation='enabled_manual',component_runtime='running'
              where plugin_id in ('sli.workstations','sli.sigma');
            insert into log_sources(name) values('Security') on conflict do nothing;
            """);
        using var keys = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (agent, host, certificate, policy) = await AgentPacketReportPostgresTests.EnrollPackagedWorkstationAsync(
            fixture, owner, keys.Ca, key, hostName, ct);
        using var peer = certificate;
        var connections = new Connections(fixture.Dsn("adlog_user"));
        await using var app = await connections.OpenAsync(ct);
        var identity = new AgentIdentityService(keys.Ca);
        var audit = new AgentControlAudit();
        var control = new AgentClientControlService(audit, TimeProvider.System);
        var diagnostics = new AgentIngressDiagnostics(fixture.Pg.Root, NullLogger<AgentIngressDiagnostics>.Instance, TimeProvider.System);
        var limits = AgentInboxLimits.FromEnvironment(_ => null) with { FreeDiskBytes = () => 20L * 1024 * 1024 * 1024 };
        var service = new AgentPacketService(TimeProvider.System, limits, diagnostics);
        await using var storage = new DirectAdDcRuntime(NpgsqlDataSource.Create(fixture.Dsn("sli_storage_login")),
            Path.Combine(PostCollectionPostgres.Repository(), "config", "event_catalog.json"));
        var consumer = new AgentWorkstationInboxConsumer(connections, storage);
        await using var runtime = PasswordProducerRuntime.Create(name => name == "ADLOG_SEMANTIC_WORKER_DSN"
            ? fixture.Dsn("sli_semantic_login") : null, _ => throw new InvalidOperationException());
        await using var worker = await runtime.OpenAsync(ct);
        async Task<JsonObject> Poll(bool capable)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var sender = await identity.AuthenticateAsync(app, tx, peer, false, ct);
            var wire = await control.CheckInAsync(app, tx, sender, ct, agentClock: DateTimeOffset.UtcNow,
                workstationAuditClientV1: true, workstationSigma: capable, certificateAuthority: true);
            Assert.Null(wire[CertificateAuthorityAudit.Request]);
            await using (var role = new NpgsqlCommand("select rights_probe ? @capability from public.sli_agents where id=@agent", app, tx))
            {
                role.Parameters.AddWithValue("capability", CertificateAuthorityAudit.Capability);
                role.Parameters.AddWithValue("agent", agent);
                Assert.True(await role.ExecuteScalarAsync(ct) is false);
            }
            var applied = AgentPolicy.Parse(wire, agent.ToString(), EventCatalog.Load());
            var report = applied.Report("active");
            report["windows_product_type"] = "WinNT";
            await control.ReportAsync(app, tx, sender, report, ct);
            await tx.CommitAsync(ct);
            return wire;
        }
        var first = await Poll(false);
        var revision = first["policy_revision"]!.GetValue<long>();
        async Task<JsonObject> Plan(bool? enabled = null, string? digest = null, long actor = 1, bool isOwner = true,
            string principal = "session", AccessFacts? facts = null)
        {
            var body = new JsonObject { ["agent_id"] = agent.ToString(), ["expected_revision"] = revision, [WorkstationSigma.Key] = enabled };
            if (digest is not null) body["plan_sha256"] = digest;
            await using var tx = await app.BeginTransactionAsync(ct);
            var result = await WorkstationSigmaControl.ExecuteAsync(app, tx, JsonSerializer.SerializeToElement(body),
                new Principal(principal, actor, facts?.Role ?? "admin"), facts ?? new AccessFacts(isOwner, "admin", [], [], [], [], [], [], []),
                digest is not null, audit, ct);
            await tx.CommitAsync(ct);
            Assert.DoesNotContain(label, result.GetRawText());
            Assert.DoesNotContain("challenge", result.GetRawText());
            return JsonNode.Parse(result.GetRawText())!.AsObject();
        }
        async Task Toggle(bool enable)
        {
            var preview = await Plan(enable);
            Assert.True(preview.Flag("can_apply"), preview.ToJsonString());
            string digest = preview.Text("plan_sha256")!;
            await Assert.ThrowsAsync<AgentControlException>(() => Plan(enable, digest, actor: 2));
            Assert.Equal("saved", (await Plan(enable, digest)).Text("status"));
            await Assert.ThrowsAsync<AgentControlException>(() => Plan(enable, digest));
        }
        Assert.Null(first[WorkstationSigma.Key]);
        Assert.Equal(0, await Count("""
            select count(*) where has_function_privilege('adlog_user','public.read_workstation_sigma608()','execute')
               or has_table_privilege('adlog_semantic_worker','public.workstation_sigma_queue608','select')
               or has_table_privilege('adlog_user','public.workstation_sigma_queue608','select')
            """));
        Assert.Equal("upgrade", (await Plan(true)).Text("state"));
        Assert.Equal("hidden", (await Plan(true, isOwner: false)).Text("state"));
        Assert.Equal("hidden", (await Plan(true, principal: "api_key")).Text("state"));
        Assert.Null((await Poll(true))[WorkstationSigma.Key]);
        AccessFacts Admin(string scope = "{\"kind\":\"all\"}", bool journal = true)
        {
            var facts = WorkstationWorkspaceTests.AuthorizedFacts(scope, journal);
            return facts with { Role = "admin", DirectCapabilities = [..facts.DirectCapabilities,
                ..new[] { "access.manage", "events.view" }.Select(capability => JsonSerializer.SerializeToElement(
                    new { capability_key = capability, effect = "allow", scope_json = new { kind = "all" } }))] };
        }
        var admin = Admin();
        var allowed = await Plan(true, facts: admin);
        Assert.True(allowed.Flag("can_apply"), allowed.ToJsonString());
        var visibleDigest = allowed.Text("plan_sha256")!;
        var disallowed = new List<AccessFacts>
        {
            admin with { Role = "viewer" }, Admin(journal: false), Admin("""{"kind":"domain","ids":[199999]}"""),
            Admin("""{"kind":"server","ids":[199999]}"""),
        };
        foreach (string permission in new[] { "access.manage", "events.view", "workstations.read", "field.technical", "field.security" })
        {
            disallowed.Add(admin with { DirectCapabilities = admin.DirectCapabilities
                .Where(entry => entry.GetProperty("capability_key").GetString() != permission).ToArray() });
            disallowed.Add(admin with { DirectCapabilities = [..admin.DirectCapabilities, JsonSerializer.SerializeToElement(
                new { capability_key = permission, effect = "deny", scope_json = new { kind = "channel", values = new[] { "Security" } } })] });
        }
        foreach (var denied in disallowed)
        {
            Assert.Equal("hidden", (await Plan(true, facts: denied)).Text("state"));
            var refused = await Assert.ThrowsAsync<AgentControlException>(() => Plan(true, visibleDigest, facts: denied));
            Assert.Equal(403, refused.Status);
        }
        Assert.Equal(0, await Count("select count(*) from sli_workstation_sigma608"));
        await Sql("update sli_agents set policy_revision=policy_revision+1");
        var stale = await Assert.ThrowsAsync<AgentControlException>(() => Plan(true, visibleDigest, facts: admin));
        Assert.Equal(409, stale.Status);
        await Sql("update sli_agents set policy_revision=policy_revision-1");
        await Toggle(true);
        var granted = await Poll(true);
        var start = Iso8601.ParseUtc(granted[WorkstationSigma.Key]!.Text("from_utc")!);
        var end = Iso8601.ParseUtc(granted[WorkstationSigma.Key]!.Text("until_utc")!);
        Assert.Equal(TimeSpan.FromHours(24), end - start);
        Assert.NotNull(WorkstationSigma.Read(granted[WorkstationSigma.Key], agent.ToString(), host.ToString(), revision, policy, end.AddTicks(-10)));
        Assert.Null(WorkstationSigma.Read(granted[WorkstationSigma.Key], agent.ToString(), host.ToString(), revision, policy, end));
        Assert.True(JsonNode.DeepEquals(first["collection_policy"], granted["collection_policy"]));
        var grant = Assert.IsType<WorkstationSigma>(WorkstationSigma.Read(granted[WorkstationSigma.Key], agent.ToString(), host.ToString(),
            revision, policy, DateTimeOffset.UtcNow));
        var signer = new EcdsaPacketSigner(key);
        CapturedPosition? prior = null;
        int record = 0, sequence = 0;
        SignedPacket Sample(WorkstationSigma? consent, params string?[] values)
        {
            var now = Iso8601.Truncate(DateTimeOffset.UtcNow);
            EventRow Event(string? text)
            {
                int id = ++record;
                return new EventRow($"""
                    <Event xmlns="{EventXml.Namespace}"><System><Provider Name="Microsoft-Windows-Security-Auditing"/>
                    <EventID>4688</EventID><Version>2</Version><EventRecordID>{id}</EventRecordID>
                    <TimeCreated SystemTime="{now.UtcDateTime:O}"/><Channel>Security</Channel><Computer>{hostName}.example.test</Computer></System>
                    <EventData><Data Name="NewProcessName">sample.exe</Data>{(text is null ? "" : $"<Data Name=\"CommandLine\">{text}</Data>")}</EventData></Event>
                    """, "bookmark-" + id);
            }
            var collector = new WorkstationsModule(host.ToString(), policy, new Log(values.Select(Event).ToArray()), sigma: consent);
            var sample = collector.Collect(prior, now, "Security").Sample!;
            prior = new CapturedPosition(sample.Generation, sample.CursorAfter);
            return Packets.Make(signer, agent.ToString(), ++sequence, sample, now);
        }
        async Task Receive(SignedPacket packet, string expected = "committed")
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var sender = await identity.AuthenticateAsync(app, tx, peer, false, ct);
            var receipt = await service.ReceiveAsync(app, tx, sender, peer, packet.ToJson(), ct);
            Assert.DoesNotContain(label, receipt.ToJsonString());
            Assert.True(receipt.Text("status") == expected, receipt.ToJsonString());
            await tx.CommitAsync(ct);
        }
        async Task Import()
        {
            var imported = await consumer.RunOnceAsync(10, ct);
            Assert.True(imported.Imported == 1, string.Join(",", imported.PendingReasons));
        }
        var packet = Sample(grant, label, null, "-", "example", new string('x', 1025));
        var bad = packet.Payload.DeepClone().AsObject();
        bad["context"]!["workstations"]![WorkstationSigma.Key]!["commands"]!["2"] = label;
        Assert.Throws<ProtocolException>(() => AgentWorkstationValidator.Validate(packet.Envelope, bad, policy, host));
        var unknown = packet.Payload.DeepClone().AsObject();
        unknown["context"]!["workstations"]![WorkstationSigma.Key]!["challenge"] = Guid.NewGuid().ToString();
        var unknownEnvelope = packet.Envelope with { PayloadSha256 = Packets.Digest(unknown), PayloadBytes = CanonicalJson.Length(unknown) };
        var other = new SignedPacket(unknownEnvelope, unknown, Convert.ToBase64String(signer.Sign(Packets.SignedMessage(unknownEnvelope))));
        await Receive(other, "rejected");
        Assert.Equal(0, await Count("select count(*) from sli_agent_receipts where module_id='sli.workstations'"));
        await Receive(packet);
        await Receive(packet, "duplicate");
        await Import();
        Assert.Equal(5, await Count("select count(*) from event_hot where event_kind=4688 and source_sha256 is null and method#>>'{$origin,plugin_id}'='sli.workstations'"));
        Assert.Equal(0, await Count("select count(*) from event_hot where fields::text like '%Andrew.dmp%' or method::text like '%Andrew.dmp%'"));
        Assert.Equal(0, await Count("select count(*) from event_source_representations_v2 where representation::text like '%Andrew.dmp%'"));
        Assert.Equal(0, await Count("select count(*) from sigma_live_inbox433"));
        Assert.Equal(2, await Count("select count(*) from workstation_sigma_queue608"));
        var processed = await SemanticProduction.ProcessSigma(worker, ct);
        Assert.Equal(2, processed.Number("events"));
        Assert.Equal(0, processed.Number("jobs"));
        Assert.Equal(0, processed.Number("rejected"));
        Assert.Equal(1, await Count("select count(*) from sigma_live_hits433 where document is null and representative=false"));
        Assert.Equal(0, await Count("select count(*) from semantic_detection_matches"));
        var status = (await Plan())["counters"];
        Assert.Equal(5, status.Number("observed"));
        Assert.Equal(5, status.Number("image"));
        Assert.Equal(2, status.Number("evaluated"));
        Assert.Equal(1, status.Number("matches"));
        Assert.Equal(3, status.Number("unavailable"));
        Assert.Equal(1, status.Number("too_long"));
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(worker, ct)).Number("events"));

        await Receive(Sample(grant, label));
        await Import();
        await Sql("""
            update sli_agent_packet_inbox set packet=jsonb_set(packet,'{context,workstations,sigma_4688,commands}','{}')
                where packet_id in (select packet_id from workstation_sigma_queue608)
            """);
        Assert.Equal(1, (await SemanticProduction.ProcessSigma(worker, ct)).Number("rejected"));
        await Receive(Sample(grant, label));
        await Import();
        await Sql("update sli_agent_packet_inbox set packet=null,event_rows=null where imported_at is not null");
        Assert.Equal(1, (await SemanticProduction.ProcessSigma(worker, ct)).Number("rejected"));
        Assert.Equal(5, (await Plan())["counters"].Number("unavailable"));

        await Receive(Sample(grant, label));
        await Import();
        await Sql("update sli_agents set machine_role='file_server'");
        Assert.Equal(1, (await SemanticProduction.ProcessSigma(worker, ct)).Number("rejected"));
        await Sql("update sli_agents set machine_role='workstation'");
        await Receive(Sample(grant, label));
        await Import();
        var pending = Sample(grant, label);
        await Toggle(false);
        Assert.Equal(0, await Count("select count(*) from workstation_sigma_queue608"));
        Assert.Null((await Poll(true))[WorkstationSigma.Key]);
        await Receive(pending);
        await Import();
        Assert.Equal(0, (await SemanticProduction.ProcessSigma(worker, ct)).Number("events"));
        var after = Sample(null, label);
        Assert.DoesNotContain(label, after.ToCanonical());
        await Receive(after);
        await Import();
        Assert.Equal(1, await Count("select count(*) from sigma_live_hits433"));
        Assert.Equal(0, await Count("select count(*) from sli_agent_audit where details::text like '%Andrew.dmp%'"));
        await Toggle(true);
        Assert.Null((await Poll(false))[WorkstationSigma.Key]);
        await Poll(true);
        await Sql("update sli_workstation_sigma608 set changed_at=clock_timestamp()-interval '25 hours'");
        Assert.Null((await Poll(true))[WorkstationSigma.Key]);
        Assert.Equal("expired", (await Plan()).Text("state"));
        await Toggle(true);
        await Sql("update sigma_live_rules433 set enabled=false where rule_id in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936')");
        Assert.Null((await Poll(true))[WorkstationSigma.Key]);
        Assert.Equal("rules", (await Plan()).Text("state"));
        await fixture.RollbackAfterAsync(607, ct);
        Assert.Equal("hidden", (await Plan()).Text("state"));
        Assert.Null((await Poll(true))[WorkstationSigma.Key]);
        await fixture.Pg.ApplyFileAsync(Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/608_workstation_sigma.sql"), null, ct);
        Assert.Equal(0, await Count("select count(*) from sli_workstation_sigma608"));
        Assert.Equal(1, await Count("select count(*) from sigma_live_hits433"));
    }
}
