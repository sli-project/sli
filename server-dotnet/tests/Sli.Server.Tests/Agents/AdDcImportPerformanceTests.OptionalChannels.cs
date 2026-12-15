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

            Task<JsonObject> SendAsync(int record)
            {
                var now = DateTimeOffset.UtcNow;
                var xml = $"""
                    <Event xmlns='{EventXml.Namespace}'><System><Provider Name='Microsoft-Windows-DNSServer'/>
                    <EventID>515</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime='{now.AddSeconds(-1):O}'/>
                    <Channel>{dns}</Channel><Computer>{Source}</Computer></System>
                    <EventData><Data Name='Zone'>example.test</Data><Data Name='Type'>1</Data></EventData></Event>
                    """;
                var log = new VolumeLog([new EventRow(xml, $"<Bookmark Channel='{dns}' RecordId='{record}' IsCurrent='true'/>")]);
                var sample = Assert.IsType<Sample>(new AdDcModule(Host.ToString("D"), selected, log, catalog).Collect(captured, now, dns).Sample);
                captured = new(sample.Generation, sample.CursorAfter);
                var packet = Packets.Make(new EcdsaPacketSigner(key), Agent.ToString("D"), ++sequence, sample, now);
                return AgentPacketReportPostgresTests.PostAsync(client!, packet, ct);
            }

            await using (var tx = await owner.BeginTransactionAsync(ct))
            {
                await ApplyAsync(tx, selected, 2);
                await using var registered = new NpgsqlCommand("select id from log_sources where name=@dns", owner, tx);
                registered.Parameters.AddWithValue("dns", dns);
                Assert.IsType<long>(await registered.ExecuteScalarAsync(ct));
                var first = SendAsync(1);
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
            await using (var tx = await owner.BeginTransactionAsync(ct))
            {
                var disabled = config.ToJson();
                disabled["policy_revision"] = "3";
                await ApplyAsync(tx, AdDcConfig.Parse(disabled, catalog), 3);
                await tx.CommitAsync(ct);
            }
            var rejected = await SendAsync(2);
            Assert.Equal("agent_ad_dc_channel_not_configured", rejected["error_code"]?.ToString());
            var result = await consumer.RunOnceAsync(1, ct);
            Assert.True(result.Imported == 1, string.Join(", ", result.PendingReasons));

            var database = new ReportDatabase(app!.Services.GetRequiredService<IPostgresConnectionFactory>());
            await using var session = await database.OpenAsync(false, ct);
            var end = DateTimeOffset.UtcNow;
            var page = await JournalPage.ReadAsync(session, new ReportQuery(), "", new JsonObject(),
                ["id", "event_id", "time_created_utc", "channel"],
                new Dictionary<string, string> { ["time_from"] = end.AddHours(-1).ToString("O"), ["time_to"] = end.ToString("O"), ["q"] = "515" },
                new JournalOptions(false, null, null, "all", "", "", null) { PageOnly = true, Part = JournalPart.Rows },
                10, end.AddDays(-1), ct);
            var row = Assert.Single(page["items"]!.AsArray());
            Assert.Equal("515", row!["event_id"]?.ToString());
            Assert.Equal(dns, row["channel"]?.ToString());
        }
    }
}
