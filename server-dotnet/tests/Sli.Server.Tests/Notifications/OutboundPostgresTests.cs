using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Sli.Server.Tests.Problems;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class OutboundPostgresTests
{
    private sealed class Factory(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    private sealed class Receiver : HttpMessageHandler
    {
        internal JsonNode? Body;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Body = JsonNode.Parse(await request.Content!.ReadAsByteArrayAsync(ct));
            return new(HttpStatusCode.NoContent);
        }
    }

    [Fact]
    public async Task UpgradeFrom625RollsBackAndClaimsOnlyEligibleProblems()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 625);
        string path = Path.Combine(PostCollectionPostgres.Repository(), "config/postgres_migrations/626_outbound_notifications.sql");
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        await fixture.Pg.ApplyFileAsync(path, null, ct);
        var job = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(Guid.NewGuid(), Guid.NewGuid(), 1,
            "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct);
        var repo = new NotificationAdministrationRepository(new Factory(fixture), new NotificationRecipientsStub());
        var actor = new Principal("session", 1, "admin", "synthetic");
        await using var harness = new NotificationHarness();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        foreach (var kind in new[] { "syslog", "webhook" })
        {
            var input = JsonNode.Parse(kind == "syslog"
                ? """{"host":"logs.example.test","port":6514,"tls_mode":"tls","minimum_severity":"high","enabled":true,"revision":1}"""
                : """{"url":"https://example.test/hook","secret":"synthetic-test-only","clear_secret":false,"minimum_severity":"critical","enabled":true,"revision":1}""")!.AsObject();
            if (kind == "syslog")
            {
                input["tls_mode"] = "udp";
                input["host"] = "127.0.0.1";
                input["port"] = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            }
            await OutboundSetup.AdminAsync(repo, harness.Client, actor, kind, "save", input, ct);
        }
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(owner, """
            update notification_subscriptions set enabled=false where channel='telegram';
            set role adlog_storage_owner;
            """, ct);
        async Task<int> Admit(string severity)
        {
            await using var insert = new NpgsqlCommand("select public.insert_problem_notification423(@object,@key,@severity,'live',now())", owner);
            insert.Parameters.AddWithValue("object", job.ObjectId);
            insert.Parameters.AddWithValue("key", $"problem:{Guid.NewGuid():D}");
            insert.Parameters.AddWithValue("severity", severity);
            return Assert.IsType<int>(await insert.ExecuteScalarAsync(ct));
        }
        Assert.Equal(0, await Admit("medium"));
        Assert.Equal(1, await Admit("high"));
        Assert.Equal(2, await Admit("critical"));
        await using var runtime = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        await using var worker = await runtime.OpenAsync(ct);
        var config = JsonNode.Parse(harness.Files.Read("telegram.json"))!.AsObject();
        var receiver = new Receiver();
        using var http = new HttpMessageInvoker(receiver);
        var transport = new OutboundDelivery(http, (_, _, _) => throw new InvalidOperationException());
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var channels = new List<string>();
        for (int i = 0; i < 3; i++)
        {
            await using var claim = new NpgsqlCommand(NotificationDeliveryWorker.ClaimSql, worker);
            await using var row = await claim.ExecuteReaderAsync(ct);
            Assert.True(await row.ReadAsync(ct));
            var current = job with { Id = row.GetGuid(0), Lease = row.GetGuid(7), Channel = row.GetString(12), Severity = row.GetString(9) };
            channels.Add(current.Channel);
            await row.DisposeAsync();
            await using var tx = await worker.BeginTransactionAsync(ct);
            var outcome = await OutboundDelivery.DispatchAsync(worker, tx, current, access, ct,
                (kind, version) => OutboundSetup.Select(config, kind, version)!, transport);
            Assert.Equal(("accepted", "accepted"), outcome);
            await tx.CommitAsync(ct);
        }
        Assert.Equal("syslog", channels[0]);
        Assert.Contains("webhook", channels);
        Assert.Equal("42", receiver.Body!["problem_id"]!.GetValue<string>());
        Assert.Equal("critical", receiver.Body["importance"]!.GetValue<string>());
        Assert.False(string.IsNullOrEmpty(receiver.Body["title"]!.GetValue<string>()));
        Assert.False(string.IsNullOrEmpty(receiver.Body["object"]!.GetValue<string>()));
        string message = Encoding.UTF8.GetString((await udp.ReceiveAsync(ct)).Buffer);
        Assert.Contains(" | high | ", message);
        Assert.EndsWith("/app/report/security.problems?id=42", message);
        await PostCollectionPostgres.Sql(owner, """
            update notification_outbox set state='accepted',result_code='accepted',lease_token=null,lease_until=null
            where channel in ('syslog','webhook');
            """, ct);
    }
}
