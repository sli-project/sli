using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Sli.Server.Access;
using Sli.Server.Infrastructure;
using Sli.Server.Reporting;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class JournalValidationEvidencePostgresTests
{
    private static AccessFacts Access(object scope, string? deniedCapability = null, object? deniedScope = null)
    {
        var capabilities = new[] { "events.view", "evidence.exact", "field.technical", "field.security", "field.raw_evidence" }
            .Select(capability_key => JsonSerializer.SerializeToElement(new { capability_key, effect = "allow", scope_json = new { kind = "all" } })).ToList();
        if (deniedCapability is not null) capabilities.Add(JsonSerializer.SerializeToElement(new { capability_key = deniedCapability, effect = "deny",
            scope_json = deniedScope ?? new { kind = "server", ids = new[] { 900002 } } }));
        return EventQueryEndpointTests.MakeFacts() with { DirectCapabilities = capabilities.ToArray(),
            ReportAssignments = [JsonSerializer.SerializeToElement(new { report_key = "events.explorer", effect = "allow", scope_json = scope,
                field_categories = new[] { "security", "technical", "raw_evidence" }, allowed_actions = new[] { "view" } })],
            Definitions = [JsonSerializer.SerializeToElement(new { report_key = "events.explorer", version = 1, dataset_version = 1,
                fields_json = new[] { new { key = "id", category = "raw_evidence" }, new { key = "event_id", category = "security" },
                    new { key = "channel", category = "technical" } }, actions_json = new[] { "view" },
                definition_json = new { actions = new[] { "view" }, required_capabilities = new[] { "events.view" } } })] };
    }

    [Fact]
    public async Task Attested_4776_reports_exact_and_counted_failures_without_broadening_source_scope()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, "insert into domains(id,forest_id,fqdn) select 902,forest_id,'other.example.test' from domains where id=1", ct);
        var firstDc = (Agent: Guid.NewGuid(), Host: Guid.NewGuid(), Server: 900001L, Domain: 1L);
        var secondDc = (Agent: Guid.NewGuid(), Host: Guid.NewGuid(), Server: 900002L, Domain: 1L);
        var otherDc = (Agent: Guid.NewGuid(), Host: Guid.NewGuid(), Server: 900003L, Domain: 902L);
        var names = new Dictionary<long, string> { [firstDc.Server] = "first.example.test", [secondDc.Server] = "second.example.test", [otherDc.Server] = "other.example.test" };
        foreach (var dc in new[] { firstDc, secondDc, otherDc })
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, dc.Agent, dc.Host, dc.Server, dc.Domain, names[dc.Server], "Security", ct);
        var hour = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1).AddHours(12), TimeSpan.Zero);
        int sequence = 0;
        async Task Write((Guid Agent, Guid Host, long Server, long Domain) dc, string status, DateTimeOffset at,
            bool compact = false, bool replay = false)
        {
            int packet = ++sequence;
            var events = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, registered: dc, eventKinds: [4776],
                occurredAt: at, packetId: Guid.NewGuid(), sequence: packet, firstRecordId: packet * 10, hostName: names[dc.Server],
                nativeAccounts: [compact ? "synthetic-missing" : "synthetic-account"], nativeWorkstations: ["shared-name.example.test"], nativeAddresses: ["-"],
                nativeTargetSids: compact ? ["S-1-0-0"] : null, nativeCredentialStatus: status);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
            if (replay) await ShortEventAdmissionPostgresTests.WriteAsync(fixture, events, ct);
        }
        await Write(firstDc, "0xc000006a", hour.AddMinutes(1));
        await Write(secondDc, "0xc000006a", hour.AddMinutes(2));
        await Write(firstDc, "0xc0000064", hour.AddMinutes(3));
        await Write(firstDc, "0xc0000064", hour.AddMinutes(4), compact: true, replay: true);
        await Write(secondDc, "0xc0000064", hour.AddMinutes(5), compact: true);
        await Write(firstDc, "0xc000006d", hour.AddMinutes(6));
        await Write(firstDc, "0xc0000072", hour.AddMinutes(7));
        await Write(firstDc, "0x0", hour.AddMinutes(8));
        await Write(firstDc, "0xc000006a", hour.AddSeconds(-1));
        await Write(firstDc, "0xc000006a", hour.AddHours(1));
        await Write(otherDc, "0xc000006a", hour.AddMinutes(9));
        await Write(otherDc, "0xc0000064", hour.AddMinutes(10), compact: true);

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user") }).Build();
        var connections = new PostgresConnectionFactory(config);
        var all = Access(new { kind = "all" });
        var runner = new ReportRunner(new ReportDatabase(connections), config);
        var source = new SemanticDatabase(connections);
        var facts = new ReportFixture.FactsRepo(all);
        var reader = new EventsJournalReader(runner, facts, source, new BuiltinReportExports(runner, facts, null!, source));
        await using var host = await ReportFixture.Start(all, new ReportDefinitionRegistry().Get("events.journal"), nativeReader: reader);
        const string path = "/api/v2/reports/events.journal/validation-evidence";
        static string Time(DateTimeOffset time) => Uri.EscapeDataString(time.ToString("O", CultureInfo.InvariantCulture));
        string query = $"{path}?domain=1&period=custom&from={Time(hour.AddMinutes(-15))}&to={Time(hour.AddHours(1).AddMinutes(15))}";

        using var full = await host.Client.GetAsync(query, ct);
        var body = await ReportFixture.Body(full);
        Assert.True(full.StatusCode == HttpStatusCode.OK, body.ToJsonString());
        Assert.Equal("included", body.Text("counted_state"));
        Assert.Equal(2, body["readable_recorders"]!.GetValue<int>());
        Assert.Equal(hour, DateTimeOffset.Parse(body.Text("from_utc"), CultureInfo.InvariantCulture));
        Assert.Equal(hour.AddHours(1), DateTimeOffset.Parse(body.Text("to_utc"), CultureInfo.InvariantCulture));
        var bucket = Assert.Single(body["buckets"]!.AsArray())!.AsObject();
        Assert.Equal("2", bucket.Text("wrong_password"));
        Assert.Equal("1", bucket.Text("exact_unknown"));
        Assert.Equal("2", bucket.Text("counted_unknown"));
        Assert.DoesNotContain("shared-name", body.ToJsonString());
        Assert.DoesNotContain("synthetic-account", body.ToJsonString());

        host.Facts.Value = Access(new { kind = "server", ids = new[] { firstDc.Server } });
        using var scoped = await host.Client.GetAsync(query, ct);
        var restricted = await ReportFixture.Body(scoped);
        Assert.True(scoped.StatusCode == HttpStatusCode.OK, restricted.ToJsonString());
        Assert.Equal(1, restricted["readable_recorders"]!.GetValue<int>());
        Assert.Equal("restricted", restricted.Text("counted_state"));
        var scopedBucket = Assert.Single(restricted["buckets"]!.AsArray())!.AsObject();
        Assert.Equal("1", scopedBucket.Text("wrong_password"));
        Assert.Null(scopedBucket["counted_unknown"]);
        using var forbidden = await host.Client.GetAsync(query.Replace("domain=1", "domain=902", StringComparison.Ordinal), ct);
        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);

        foreach (string capability in new[] { "events.view", "field.technical", "field.security" })
        {
            host.Facts.Value = Access(new { kind = "all" }, capability);
            using var deniedOne = await host.Client.GetAsync(query, ct);
            var oneRecorder = await ReportFixture.Body(deniedOne);
            Assert.True(deniedOne.StatusCode == HttpStatusCode.OK, oneRecorder.ToJsonString());
            Assert.Equal(1, oneRecorder["readable_recorders"]!.GetValue<int>());
            Assert.Equal("restricted", oneRecorder.Text("counted_state"));
            var admitted = Assert.Single(oneRecorder["buckets"]!.AsArray())!.AsObject();
            Assert.Equal("1", admitted.Text("wrong_password"));
            Assert.Null(admitted["counted_unknown"]);
        }

        host.Facts.Value = Access(new { kind = "all" }, "field.security", new { kind = "channel", values = new[] { " Security " } });
        using var deniedChannel = await host.Client.GetAsync(query, ct);
        Assert.Equal(HttpStatusCode.Forbidden, deniedChannel.StatusCode);
        Assert.Null((await ReportFixture.Body(deniedChannel))["buckets"]);

        host.Facts.Value = Access(new { kind = "all" }, "field.technical", new { kind = "channel", values = new[] { "System" } });
        using var allowedChannel = await host.Client.GetAsync(query, ct);
        var channel = await ReportFixture.Body(allowedChannel);
        Assert.True(allowedChannel.StatusCode == HttpStatusCode.OK, channel.ToJsonString());
        Assert.Equal(2, channel["readable_recorders"]!.GetValue<int>());
        Assert.Equal("restricted", channel.Text("counted_state"));
        Assert.Equal("2", Assert.Single(channel["buckets"]!.AsArray())!.AsObject().Text("wrong_password"));
        using var partialHour = await host.Client.GetAsync($"{path}?domain=1&period=custom&from={Time(hour.AddMinutes(20))}&to={Time(hour.AddMinutes(45))}", ct);
        Assert.Equal("outside_window", (await ReportFixture.Body(partialHour)).Text("state"));
        using var missing = await host.Client.GetAsync($"{path}?domain=1&period=custom&from={Time(hour.AddHours(2))}&to={Time(hour.AddHours(3))}", ct);
        Assert.Empty((await ReportFixture.Body(missing))["buckets"]!.AsArray());
        using var unrelatedFilter = await host.Client.GetAsync(query + "&source_ip=192.0.2.1", ct);
        Assert.Equal(HttpStatusCode.BadRequest, unrelatedFilter.StatusCode);
    }
}
