using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using static Sli.Agent.Core.WorkstationSysmon;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Access;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Semantic;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Workstations;
using Xunit;

namespace Sli.Server.Tests.Agents;

[Collection("Semantic producer environment")]
public sealed class WorkstationSysmonPostgresTests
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

    private sealed class Journal(params Entry[] rows) : IJournal
    {
        public string Inspect() => "available";
        public string Continuity(long after, DateTimeOffset since) => "read";
        public IEnumerable<Entry> Read(long after, DateTimeOffset from, DateTimeOffset to) => rows;
    }

    [Fact]
    public async Task Existing_Sysmon_is_independent_signed_scoped_revocable_and_retained_like_events()
    {
        const string hostName = "ws-observation";
        const string image = @"C:\Apps\Fixture.exe";
        string digest = new('a', 64);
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
        var signer = new EcdsaPacketSigner(key);
        async Task<JsonObject> Poll(bool capable = true)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var sender = await identity.AuthenticateAsync(app, tx, peer, false, ct);
            var wire = await control.CheckInAsync(app, tx, sender, ct, agentClock: DateTimeOffset.UtcNow,
                workstationAuditClientV1: true, workstationSysmon: capable, certificateAuthority: true, workstationSigma: true);
            Assert.Null(wire[CertificateAuthorityAudit.Request]);
            Assert.Null(wire[WorkstationSigma.Key]);
            var applied = AgentPolicy.Parse(wire, agent.ToString(), EventCatalog.Load());
            var report = applied.Report("active");
            report["windows_product_type"] = "WinNT";
            await control.ReportAsync(app, tx, sender, report, ct);
            await tx.CommitAsync(ct);
            return wire;
        }
        var first = await Poll(false);
        var revision = first["policy_revision"]!.GetValue<long>();
        async Task<JsonObject> Plan(string action = "inspect", string? preview = null, long actor = 1, bool isOwner = true,
            string principal = "session", AccessFacts? facts = null)
        {
            var body = new JsonObject { ["agent_id"] = agent.ToString(), ["expected_revision"] = revision, [Key] = action };
            if (preview is not null) body["plan_sha256"] = preview;
            await using var tx = await app.BeginTransactionAsync(ct);
            var result = await WorkstationSysmonControl.ExecuteAsync(app, tx, JsonSerializer.SerializeToElement(body),
                new Principal(principal, actor, facts?.Role ?? "admin"), facts ?? new AccessFacts(isOwner, "admin", [], [], [], [], [], [], []),
                preview is not null, audit, ct);
            await tx.CommitAsync(ct);
            Assert.DoesNotContain("challenge", result.GetRawText());
            if (action != "recent")
            {
                Assert.DoesNotContain("Fixture.exe", result.GetRawText());
                Assert.DoesNotContain(digest, result.GetRawText());
            }
            return JsonNode.Parse(result.GetRawText())!.AsObject();
        }
        async Task Change(string action)
        {
            var preview = await Plan(action);
            Assert.True(preview.Flag("can_apply"), preview.ToJsonString());
            string sha = preview.Text("plan_sha256")!;
            await Assert.ThrowsAsync<AgentControlException>(() => Plan(action, sha, actor: 2));
            Assert.Equal("saved", (await Plan(action, sha)).Text("status"));
            await Assert.ThrowsAsync<AgentControlException>(() => Plan(action, sha));
        }
        JsonObject Packet(JsonObject wire, params Entry[] rows)
        {
            var request = wire[Request]!.AsObject();
            var clock = Iso8601.ParseUtc(request.Text("client_at"));
            var packet = Collect(request, agent.ToString(), host.ToString(), revision, clock, DateTimeOffset.UtcNow,
                policy, signer, new Journal(rows));
            Assert.NotNull(packet);
            Assert.InRange(CanonicalJson.Length(packet), 1, MaxBytes);
            return JsonNode.Parse(CanonicalJson.ToBytes(packet))!.AsObject();
        }
        async Task Receive(JsonObject packet, bool accepted = true)
        {
            await using var tx = await app.BeginTransactionAsync(ct);
            var sender = await identity.AuthenticateAsync(app, tx, peer, false, ct);
            var ack = await WorkstationSysmonControl.ReceiveAsync(app, tx, sender.Id, packet, key, ct);
            Assert.Equal(accepted, ack["accepted"]!.GetValue<bool>());
            await tx.CommitAsync(ct);
        }
        async Task Reject(JsonObject packet, Action<JsonObject> edit, bool sign = true)
        {
            var modified = packet.DeepClone().AsObject();
            edit(modified[Report]!.AsObject());
            if (sign) modified["signature"] = Convert.ToBase64String(signer.Sign(CanonicalJson.ToBytes(modified[Report]!)));
            await Assert.ThrowsAsync<AgentControlException>(() => Receive(modified));
        }
        Assert.Null(first[Request]);
        Assert.Equal("upgrade", (await Plan()).Text("state"));
        Assert.Equal("hidden", (await Plan(isOwner: false)).Text("state"));
        Assert.Equal("hidden", (await Plan(principal: "api_key")).Text("state"));
        Assert.Null((await Poll())[Request]);
        Assert.False((await Plan("subscribe")).Flag("can_apply"));
        AccessFacts Admin(string scope = "{\"kind\":\"all\"}", bool journal = true)
        {
            var facts = WorkstationWorkspaceTests.AuthorizedFacts(scope, journal);
            return facts with { Role = "admin", DirectCapabilities = [..facts.DirectCapabilities,
                ..new[] { "access.manage", "events.view" }.Select(capability => JsonSerializer.SerializeToElement(
                    new { capability_key = capability, effect = "allow", scope_json = new { kind = "all" } }))] };
        }
        var admin = Admin();
        var allowed = await Plan("probe", facts: admin);
        Assert.True(allowed.Flag("can_apply"), allowed.ToJsonString());
        var visibleDigest = allowed.Text("plan_sha256")!;
        var disallowed = new List<AccessFacts>
        {
            admin with { Role = "viewer" }, Admin(journal: false), Admin("""{"kind":"domain","ids":[199999]}"""),
            Admin("""{"kind":"server","ids":[199999]}"""),
        };
        foreach (string permission in new[] { "access.manage", "events.view", "workstations.read", "field.technical", "field.security", "field.identity_basic" })
        {
            disallowed.Add(admin with { DirectCapabilities = admin.DirectCapabilities
                .Where(entry => entry.GetProperty("capability_key").GetString() != permission).ToArray() });
            disallowed.Add(admin with { DirectCapabilities = [..admin.DirectCapabilities, JsonSerializer.SerializeToElement(
                new { capability_key = permission, effect = "deny", scope_json = new { kind = "channel", values = new[] { Channel } } })] });
        }
        foreach (var denied in disallowed)
        {
            Assert.Equal("hidden", (await Plan("probe", facts: denied)).Text("state"));
            var refused = await Assert.ThrowsAsync<AgentControlException>(() => Plan("probe", visibleDigest, facts: denied));
            Assert.Equal(403, refused.Status);
            Assert.Equal("hidden", (await Plan("recent", facts: denied)).Text("state"));
        }
        Assert.Equal(0, await Count("select count(*) from sli_workstation_sysmon610"));
        await Sql("update sli_agents set policy_revision=policy_revision+1");
        var stale = await Assert.ThrowsAsync<AgentControlException>(() => Plan("probe", visibleDigest, facts: admin));
        Assert.Equal(409, stale.Status);
        await Sql("update sli_agents set policy_revision=policy_revision-1");
        await Change("probe");
        var probe = await Poll();
        Assert.Equal("probe", probe[Request]!.Text("command"));
        Assert.Null((await Poll())[Request]);
        var proof = Packet(probe);
        await Reject(proof, r => r["observation"]!["status"] = "read");
        await Receive(proof);
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(proof));
        Assert.Equal("available", (await Plan()).Text("state"));
        Assert.Null((await Poll())[Request]);
        await Change("subscribe");
        var wire = await Poll();
        Assert.True(JsonNode.DeepEquals(first["collection_policy"], wire["collection_policy"]));
        Assert.True(JsonNode.DeepEquals(first["assigned_modules"], wire["assigned_modules"]));
        Assert.Equal("read", wire[Request]!.Text("command"));
        Assert.Equal("0", wire[Request]!.Text("after"));
        var at = DateTimeOffset.UtcNow;
        Entry Row(int id, string? hashes = null) => new(id, at, image, Guid.NewGuid().ToString(), hashes);
        var original = Row(10, "SHA256=" + digest);
        var packet = Packet(wire, original, Row(11), Row(12, "SHA1=" + new string('b', 40)), Row(13, "SHA256=unknown"));
        await Reject(packet, r => r["request"]!["challenge"] = Guid.NewGuid().ToString());
        await Reject(packet, r => r["request"]!["source_id"] = Guid.NewGuid().ToString());
        await Reject(packet, r => r["request"]!["revision"] = revision + 1);
        await Reject(packet, r => r["observation"]!["channel"] = "Security");
        await Reject(packet, r => r["observation"]!["provider"] = "other");
        await Reject(packet, r => r["observation"]!["version"] = 99);
        await Reject(packet, r => r["observation"]!["events"]![0]!["sha256"] = new string('b', 64), sign: false);
        await Reject(packet, r => r["observation"]!["events"]![0]!["sha256"] = digest[..63]);
        await Reject(packet, r => r["observation"]!["events"]![0]!["image"] = new string('x', MaxBytes));
        await Reject(packet, r => r["observation"]!["events"]![1]!["sha256"] = digest);
        await Reject(packet, r => r["observation"]!["events"]![1]!["record"] = "10");
        await Reject(packet, r => r["observation"]!["events"]![0]!["command_line"] = "fixture");
        await Reject(packet, r => r["observation"]!["events"]![1]!["at"] = Iso8601.Format(at.AddHours(-2)));
        await Reject(packet, r => r["observation"]!["cursor"] = "12");
        Assert.Equal(0, await Count("select count(*) from workstation_sysmon_events610"));
        await Receive(packet);
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(packet));
        Assert.Equal(4, await Count("select count(*) from workstation_sysmon_events610"));
        Assert.Equal(1, await Count("select count(*) from workstation_sysmon_events610 where file_sha256 is not null"));
        Assert.Equal(0, await Count("select count(*) from event_hot where event_kind in (1,4688)"));
        Assert.Equal(0, await Count("select count(*) from sli_agent_audit where details::text like '%Fixture.exe%'"));
        Assert.Equal(0, await Count("select count(*) from sli_workstation_sysmon610 where summary::text like '%Fixture.exe%'"));
        Assert.Equal(0, await Count("select count(*) where has_table_privilege('adlog_user','public.workstation_sysmon_events610','delete')"));
        var stats = await Plan();
        Assert.Equal("read", stats.Text("state"));
        Assert.Equal(1, stats["summary"]!["present"]!.GetValue<int>());
        var recent = await Plan("recent", facts: admin);
        Assert.Equal(4, recent["events"]!.AsArray().Count);
        Assert.Equal(digest, recent["events"]![3]!.Text("sha256"));
        Assert.Equal(image, recent["events"]![3]!.Text("image"));
        foreach (var blocked in disallowed) Assert.Equal("hidden", (await Plan("recent", facts: blocked)).Text("state"));
        Assert.Null((await Poll())[Request]);
        await Sql("update sli_workstation_sysmon610 set received_at=clock_timestamp()-interval '25 hours'");
        Assert.Null((await Plan())["summary"]);
        Assert.Equal(1, await Count("select public.expire_workstation_sysmon610()"));
        var next = await Poll();
        Assert.Equal("13", next[Request]!.Text("after"));
        var duplicate = Row(15, "SHA256=" + new string('c', 64)) with { Process = original.Process };
        await Receive(Packet(next, Row(14), duplicate), accepted: false);
        Assert.Equal(4, await Count("select count(*) from workstation_sysmon_events610"));
        Assert.Equal("changed", (await Plan()).Text("state"));
        Assert.Null((await Poll())[Request]);
        await Change("probe");
        await Receive(Packet(await Poll()));
        await Change("subscribe");
        var pending = Packet(await Poll(), Row(16) with { At = DateTimeOffset.UtcNow });
        await Change("stop");
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(pending));
        Assert.Null((await Poll())[Request]);
        Assert.Equal(4, await Count("select count(*) from workstation_sysmon_events610"));
        await Change("probe");
        var pendingProbe = Packet(await Poll());
        Assert.Null((await Poll(false))[Request]);
        await Assert.ThrowsAsync<AgentControlException>(() => Receive(pendingProbe));
        Assert.Null((await Poll())[Request]);
        Assert.False((await Plan()).Flag("can_subscribe"));

        // Make 610 the latest migration so rollback checks retained events after validating the order.
        await fixture.RollbackAfterAsync(610, ct);
        await using (var rollback = new NpgsqlCommand(await File.ReadAllTextAsync(Path.Combine(PostCollectionPostgres.Repository(),
            "config/postgres_migrations/610_workstation_sysmon.rollback.sql"), ct), owner))
        {
            var kept = await Assert.ThrowsAsync<PostgresException>(() => rollback.ExecuteNonQueryAsync(ct));
            Assert.Equal("workstation_sysmon610_events_retained", kept.MessageText);
            await Sql("rollback");
        }
        Assert.Equal(4, await Count("select count(*) from workstation_sysmon_events610"));
        Assert.Equal(0, await Count("select public.prune_workstation_sysmon610(clock_timestamp()-interval '1 day',1000)"));
        Assert.Equal(2, await Count("select public.prune_workstation_sysmon610(clock_timestamp(),2)"));
        Assert.Equal(2, await Count("select public.prune_workstation_sysmon610(clock_timestamp(),1000)"));
        // Storage shape only. Neither the transport nor a real workstation is involved.
        foreach (int sources in new[] { 100, 1000 })
        {
            var timer = System.Diagnostics.Stopwatch.StartNew();
            await Sql($"""
                insert into public.workstation_sysmon_events610(agent_id,source_id,domain_id,server_id,generation,revision,
                    challenge,report_sha256,process_guid,record_id,occurred_at,image,hash_status,file_sha256)
                select md5('station-'||s)::uuid,md5('source-'||s)::uuid,1,s,1,1,md5('challenge-'||s)::uuid,
                    decode(repeat('ab',32),'hex'),md5('process-'||s||'-'||r)::uuid,r,
                    statement_timestamp()-interval '2 days', 'C:\Apps\Fixture.exe','present',decode(repeat('ba',32),'hex')
                from generate_series(1,{sources}) s cross join generate_series(1,32) r
                """);
            var insertMs = timer.ElapsedMilliseconds;
            long bytes = await Count("select pg_total_relation_size('public.workstation_sysmon_events610')");
            Assert.Equal(sources * 32, await Count("select count(*) from public.workstation_sysmon_events610"));
            Assert.Equal(32, await Count("""
                select count(*) from (select record_id from public.workstation_sysmon_events610
                where agent_id=md5('station-1')::uuid and source_id=md5('source-1')::uuid and domain_id=1 and server_id=1
                order by occurred_at desc,record_id desc limit 32) events
                """));
            timer.Restart();
            long removed = 0, n;
            while ((n = await Count("select public.prune_workstation_sysmon610(clock_timestamp()-interval '1 day',1000)")) > 0)
            {
                Assert.InRange(n, 1, 1000);
                removed += n;
            }
            Assert.Equal(sources * 32, removed);
            TestContext.Current.TestOutputHelper!.WriteLine(
                $"Projection only: sources={sources} rows={removed} bytes={bytes} insert_ms={insertMs} prune_ms={timer.ElapsedMilliseconds}");
        }
        await fixture.RollbackAfterAsync(609, ct);
        Assert.Equal("hidden", (await Plan()).Text("state"));
        Assert.Null((await Poll())[Request]);
        await fixture.Pg.ApplyFileAsync(Path.Combine(PostCollectionPostgres.Repository(),
            "config/postgres_migrations/610_workstation_sysmon.sql"), null, ct);
        Assert.Equal(0, await Count("select count(*) from sli_workstation_sysmon610"));
    }
}
