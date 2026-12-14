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
    public async Task Account_actions_and_failures_appear_once_in_the_access_journal()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 583);
        string session = await fixture.SeedOwnerAsync(ct);
        var logs = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var host = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(SafeTestEnvironment.ConfigureApiHost)
            .WithWebHostBuilder(builder => builder.ConfigureLogging(logging => logging.ClearProviders().AddProvider(new FirstLoginDotnetPostgresTests.CaptureProvider(logs)))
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

        using var viewer = host.CreateClient();
        using var login = await viewer.PostAsJsonAsync("/api/auth/login", new {
            username = "audit-journal-fixture", password = "synthetic-replacement-password"
        }, ct);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        using var denied = await viewer.PostAsJsonAsync($"/api/auth/users/{id}/password", new {
            password = "synthetic-denied-password"
        }, ct);
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);
        foreach (bool wrong in new[] { true, false })
        {
            using var change = await viewer.PostAsJsonAsync("/api/auth/change-password", new {
                current_password = wrong ? "synthetic-wrong-password" : "synthetic-replacement-password",
                new_password = "synthetic-new-password", repeat_password = "synthetic-new-password"
            }, ct);
            Assert.Equal(wrong ? HttpStatusCode.Unauthorized : HttpStatusCode.OK, change.StatusCode);
        }
        async Task Update(object body)
        {
            using var update = await client.PostAsJsonAsync($"/api/auth/users/{id}", body, ct);
            Assert.Equal(HttpStatusCode.OK, update.StatusCode);
        }
        using var activeDelete = await client.DeleteAsync($"/api/auth/users/{id}", ct);
        Assert.Equal(HttpStatusCode.BadRequest, activeDelete.StatusCode);
        await Update(new { role = "operator" });
        await Update(new { is_active = false });
        await Update(new { is_active = true });
        await Update(new { is_active = false });
        await using var db = new Npgsql.NpgsqlConnection(fixture.Pg.ConnectionString);
        await db.OpenAsync(ct);
        await using var credential = new Npgsql.NpgsqlCommand("select password_hash from auth_users where id=@id", db);
        credential.Parameters.AddWithValue("id", id);
        var hash = Assert.IsType<string>(await credential.ExecuteScalarAsync(ct));
        using var deleted = await client.DeleteAsync($"/api/auth/users/{id}", ct);
        Assert.Equal(HttpStatusCode.OK, deleted.StatusCode);

        await using var audit = new Npgsql.NpgsqlCommand("select jsonb_agg(to_jsonb(a))::text from auth_audit a", db);
        var stored = Assert.IsType<string>(await audit.ExecuteScalarAsync(ct));
        var viewerToken = login.Headers.GetValues("Set-Cookie").Single().Split(';')[0].Split('=', 2)[1];
        Assert.NotEmpty(logs);
        void CheckSecrets(string text)
        {
            foreach (var secret in new[] { session, viewerToken, hash, "synthetic-initial-password", "synthetic-replacement-password",
                "synthetic-new-password", "synthetic-wrong-password", "synthetic-denied-password" })
                Assert.False(text.Contains(secret, StringComparison.Ordinal), "Credential leaked into audit or logs");
        }
        CheckSecrets(stored);
        foreach (var collapse in new[] { "", "&collapse=1" })
        {
            using var response = await client.GetAsync("/api/v1/access/audit?limit=100" + collapse, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var journal = (await response.Content.ReadFromJsonAsync<JsonObject>(ct))!["items"]!.AsArray();
            var actions = journal.OfType<JsonObject>().Where(row => row["subject_type"]?.ToString() == "user"
                && row["subject_id"]?.GetValue<long>() == id).ToArray();
            var rows = actions.SelectMany(row => row["occurrences"] is JsonArray group
                ? group.OfType<JsonObject>() : new[] { row }).OrderByDescending(row => row["id"]!.GetValue<long>()).ToArray();
            Assert.Equal(new[] {
                "user_created:ok", "user_password_reset:ok", "user_password_reset:failed",
                "password_changed:failed", "password_changed:ok", "user_deleted:failed", "user_role_changed:ok",
                "user_disabled:ok", "user_enabled:ok", "user_disabled:ok", "user_deleted:ok"
            }, rows.Select(row => row["action"] + ":" + row["outcome"]));
            long owner = rows[0]["actor_id"]!.GetValue<long>();
            Assert.NotEqual(id, owner);
            Assert.All(rows, row => {
                Assert.Equal("session", row["actor_type"]!.ToString());
                Assert.NotNull(row["created_at"]);
                bool self = row["action"]!.ToString() == "password_changed"
                    || (row["action"]!.ToString() == "user_password_reset" && row["outcome"]!.ToString() == "failed");
                Assert.Equal(self ? id : owner, row["actor_id"]!.GetValue<long>());
                Assert.Equal("audit-journal-fixture", row["details_json"]!["account_name"]!.ToString());
                if (self) Assert.Equal("audit-journal-fixture", row["details_json"]!["actor_name"]!.ToString());
            });
            CheckSecrets(journal.ToJsonString());
            Assert.DoesNotContain("password_hash", journal.ToJsonString());
        }
        CheckSecrets(string.Join("\n", logs));
    }
}
