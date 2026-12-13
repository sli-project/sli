using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Sli.Server.Tests.Domains;
using Xunit;

namespace Sli.Server.Tests.Auth;

public sealed class UserActionsJournalPostgresTests
{
    [Fact]
    public async Task Creating_a_user_and_resetting_their_password_appear_in_the_access_journal()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 583);
        string session = await fixture.SeedOwnerAsync(ct);
        using var host = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.ConfigureLogging(logging => logging.ClearProviders())
                .ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(new Dictionary<string, string?> {
                    ["ConnectionStrings:Sli"] = fixture.Dsn("adlog_user"),
                    ["Sli:AuthRequired"] = "1", ["Sli:AllowUnauthenticated"] = "0", ["Sli:AuthAllowInsecureHttp"] = "1",
                    ["Sli:ProjectRoot"] = SqlPostgresFixture.Repository(),
                    ["Sli:DataDirectory"] = Path.Combine(fixture.Pg.Root, "app-data"),
                    ["Sli:LogDirectory"] = Path.Combine(fixture.Pg.Root, "app-logs"),
                    ["Sli:OwnerSetup"] = "0"
                })));
        using var client = host.CreateClient();
        client.DefaultRequestHeaders.Add("Cookie", "adlog_session=" + session);

        using var created = await client.PostAsJsonAsync("/api/auth/users", new {
            username = "audit-journal-fixture", password = "synthetic-initial-password", role = "viewer"
        }, ct);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var user = (await created.Content.ReadFromJsonAsync<JsonObject>(ct))!["item"]!;
        long id = user["id"]!.GetValue<long>();
        using var reset = await client.PostAsJsonAsync($"/api/auth/users/{id}/password", new {
            password = "synthetic-replacement-password"
        }, ct);
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);

        foreach (var collapse in new[] { "", "&collapse=1" })
        {
            using var response = await client.GetAsync("/api/v1/access/audit?limit=100" + collapse, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var journal = (await response.Content.ReadFromJsonAsync<JsonObject>(ct))!["items"]!.AsArray();
            var actions = journal.OfType<JsonObject>().Where(row => row["subject_type"]?.ToString() == "user"
                && row["subject_id"]?.GetValue<long>() == id).ToArray();
            Assert.Equal(new[] { "user_password_reset", "user_created" }, actions.Select(row => row["action"]!.ToString()));
            Assert.All(actions, row => {
                Assert.Equal("session", row["actor_type"]!.ToString());
                Assert.True(row["actor_id"]!.GetValue<long>() > 0);
                Assert.Equal("ok", row["outcome"]!.ToString());
                Assert.Empty(row["details_json"]!.AsObject());
            });
        }
    }
}
