using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Fact]
    public async Task First_dns_packet_waits_for_apply_and_deselection_preserves_journal_history()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await ingest.CheckDnsSwitchAsync(owner, ct);
    }

    internal sealed partial class VolumeIngest
    {
        internal async Task CheckDnsSwitchAsync(NpgsqlConnection owner, CancellationToken ct)
        {
            const string dns = DcCursor.DnsAudit;
            var settings = config.ToJson();
            settings["policy_revision"] = "2";
            settings["channels"] = new JsonObject(DcCursor.SupportedChannels.Select(name =>
                KeyValuePair.Create<string, JsonNode?>(name, JsonValue.Create(name == dns))));
            var selected = AdDcConfig.Parse(settings, catalog);
            async Task ApplyAsync(NpgsqlTransaction tx, AdDcConfig policy, int revision)
            {
                var modules = JsonSerializer.SerializeToElement(new[] {
                    new { module_id = AdDcModule.ModuleId, enabled = true, config = policy.ToJson() }
                });
                await AgentPolicyStore.SnapshotAsync(owner, tx, Agent, revision, modules, JsonSerializer.SerializeToElement(new {}), ct);
                await using var save = new NpgsqlCommand("""
                    select id from sli_agents where id=@id for update;
                    update sli_agents set assigned_modules=@modules::jsonb,policy_revision=@revision where id=@id
                    """, owner, tx);
                save.Parameters.AddWithValue("id", Agent);
                save.Parameters.AddWithValue("modules", modules.GetRawText());
                save.Parameters.AddWithValue("revision", revision);
                await save.ExecuteNonQueryAsync(ct);
            }

            SignedPacket CaptureDns(int record, string revision = "2", bool empty = false)
            {
                var now = DateTimeOffset.UtcNow;
                var xml = $"""
                    <Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-DNSServer'/>
                    <EventID>515</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime='{now.AddSeconds(-1):O}'/>
                    <Channel>{dns}</Channel><Computer>{Source}</Computer></System>
                    <EventData><Data Name='Zone'>example.test</Data><Data Name='Type'>1</Data></EventData></Event>
                    """;
                var log = new VolumeLog(empty ? [] : [new EventRow(xml, $"<Bookmark Channel='{dns}' RecordId='{record}' IsCurrent='true'/>")]);
                var claimed = selected.ToJson();
                claimed["policy_revision"] = revision;
                var module = new AdDcModule(Host.ToString("D"), AdDcConfig.Parse(claimed, catalog), log, catalog);
                var sample = Assert.IsType<Sample>(module.Collect(captured, now, dns).Sample);
                captured = new(sample.Generation, sample.CursorAfter);
                return Packets.Make(new EcdsaPacketSigner(key), Agent.ToString("D"), ++sequence, sample, now);
            }

            Task<JsonObject> SendAsync(SignedPacket packet) => AgentPacketReportPostgresTests.PostAsync(client!, packet, ct);

            async Task ImportAsync(SignedPacket packet)
            {
                var receipt = await SendAsync(packet);
                Assert.True(Receipt.IsDeliveryProof(packet.Envelope, receipt), receipt.ToJsonString());
                var result = await consumer.RunOnceAsync(1, ct);
                Assert.True(result.Imported == 1, string.Join(", ", result.PendingReasons));
            }

            await using (var tx = await owner.BeginTransactionAsync(ct))
            {
                await ApplyAsync(tx, selected, 2);
                await using var registered = new NpgsqlCommand("select id from log_sources where name=@dns", owner, tx);
                registered.Parameters.AddWithValue("dns", dns);
                Assert.IsType<long>(await registered.ExecuteScalarAsync(ct));
                var first = SendAsync(CaptureDns(1));
                await using var waiting = new NpgsqlCommand("""
                    select exists(select from pg_locks where not granted and pg_backend_pid()=any(pg_blocking_pids(pid)))
                    """, owner, tx);
                while (!first.IsCompleted && await waiting.ExecuteScalarAsync(ct) is not true)
                    await Task.Delay(20, ct);
                Assert.False(first.IsCompleted);
                await tx.CommitAsync(ct);
                var receipt = await first;
                Assert.True(receipt["status"]?.ToString() == "committed", receipt.ToJsonString());
            }
            var queued = CaptureDns(2);
            var empty = CaptureDns(3, empty: true);
            Assert.Equal(0, empty.Envelope.RecordCount);
            var disabled = config.ToJson();
            disabled["policy_revision"] = "3";
            var current = AdDcConfig.Parse(disabled, catalog);
            await using (var tx = await owner.BeginTransactionAsync(ct))
            {
                await ApplyAsync(tx, current, 3);
                await tx.CommitAsync(ct);
            }
            var firstImport = await consumer.RunOnceAsync(1, ct);
            Assert.True(firstImport.Imported == 1, string.Join(", ", firstImport.PendingReasons));
            await ImportAsync(queued);
            await ImportAsync(empty);

            // The signed claim cannot enable DNS under revision 3. A lost response must not double count.
            var denied = CaptureDns(3, "3");
            var dropped = await SendAsync(denied);
            Assert.Equal(Receipt.DcChannelNotConfigured, Receipt.ErrorCode(dropped));
            Assert.True(Receipt.IsFinalDcRejection(denied.Envelope, dropped));
            Assert.True(JsonNode.DeepEquals(dropped, await SendAsync(denied)));
            Assert.Equal(0, (await consumer.RunOnceAsync(1, ct)).Scanned);
            await using (var count = new NpgsqlCommand("""
                select packet_expiry#>>'{sli.windows.ad-dc,rejected_count}' from sli_agents where id=@agent
                """, owner))
            {
                count.Parameters.AddWithValue("agent", Agent);
                Assert.Equal("1", await count.ExecuteScalarAsync(ct));
            }

            // The agent signs the next packet with a transport gap, preserving its original payload.
            var now = DateTimeOffset.UtcNow;
            var xml = $"""
                <Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>
                <EventID>4624</EventID><EventRecordID>1</EventRecordID><TimeCreated SystemTime='{now.AddSeconds(-1):O}'/>
                <Channel>Security</Channel><Computer>{Source}</Computer></System>
                <EventData><Data Name='LogonType'>3</Data></EventData></Event>
                """;
            var log = new VolumeLog([new EventRow(xml, "<Bookmark Channel='Security' RecordId='1' IsCurrent='true'/>")]);
            var security = new AdDcModule(Host.ToString("D"), current, log, catalog);
            var next = Assert.IsType<Sample>(security.Collect(captured, now).Sample);
            Assert.Equal("Security", next.Payload["header"]!["channel"]!.ToString());
            captured = new(next.Generation, next.CursorAfter);
            var resumed = Packets.Make(new EcdsaPacketSigner(key), Agent.ToString("D"), ++sequence,
                next with { ContinuityState = "gap" }, now);
            Assert.Equal(1, resumed.Envelope.RecordCount);
            await ImportAsync(resumed);

            var unknown = await SendAsync(CaptureDns(4, "999"));
            Assert.Equal("rejected", Receipt.Status(unknown));
            Assert.Equal("agent_source_not_bound", Receipt.ErrorCode(unknown));
            Assert.Equal(0, (await consumer.RunOnceAsync(1, ct)).Scanned);

            var database = new ReportDatabase(app!.Services.GetRequiredService<IPostgresConnectionFactory>());
            await using var session = await database.OpenAsync(false, ct);
            var end = DateTimeOffset.UtcNow;
            var page = await JournalPage.ReadAsync(session, new ReportQuery(), "", new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel"],
                new Dictionary<string, string> { ["time_from"] = end.AddHours(-1).ToString("O"), ["time_to"] = end.ToString("O"), ["q"] = "515" },
                new JournalOptions(false, null, null, "all", "", "", null) { PageOnly = true, Part = JournalPart.Rows },
                10, end.AddDays(-1), ct);
            var rows = page["items"]!.AsArray();
            Assert.Equal(2, rows.Count);
            Assert.All(rows, row =>
            {
                Assert.Equal("515", row!["event_id"]?.ToString());
                Assert.Equal(dns, row["channel"]?.ToString());
            });
        }
    }
}
