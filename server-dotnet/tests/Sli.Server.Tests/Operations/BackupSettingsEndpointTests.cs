using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Operations;
using Sli.Server.Infrastructure;
using Npgsql;
using Xunit;

namespace Sli.Server.Tests.Operations;

public sealed class BackupSettingsEndpointTests
{
    private const string Endpoint = "/api/v1/admin/backup-settings";
    private const string Backups = "/api/v1/admin/backups";
    private const string Run = Backups + "/run";
    private const string Origin = "https://sli.example.test";
    private const string Empty = """{"ok":true,"enabled":false,"path":null,"revision":"r1","storage_status":"unconfigured"}""";
    private const string Configured = """{"ok":true,"enabled":true,"path":"/mounted/backup","revision":"r2","storage_status":"ready"}""";
    private const string Update = """{"enabled":true,"path":"/mounted/backup","revision":"r1"}""";

    [Fact]
    public async Task ReadsAndUpdatesWithoutLeakingTheNativeEnvelope()
    {
        await using var fixture = new Fixture { Reply = Empty + "\n" };
        using var get = await fixture.Send(HttpMethod.Get);
        Assert.Equal(HttpStatusCode.OK, get.StatusCode);
        Assert.True(get.Headers.CacheControl?.NoStore);
        Assert.Equal("{\"action\":\"get\"}\n", fixture.Wire);
        Assert.Equal("unconfigured", (await Json(get))["storage_status"]!.GetValue<string>());
        Assert.Equal("03:00", (await Json(get))["time"]!.GetValue<string>());
        Assert.Equal(7, (await Json(get))["copies"]!.GetValue<int>());

        fixture.Reply = Configured + "\n";
        using var put = await fixture.Send(HttpMethod.Put, Update);
        Assert.Equal(HttpStatusCode.OK, put.StatusCode);
        Assert.EndsWith("\n", fixture.Wire);
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""{"action":"set","enabled":true,"path":"/mounted/backup","revision":"r1"}"""),
            JsonNode.Parse(fixture.Wire)));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""{"enabled":true,"path":"/mounted/backup","revision":"r2","storage_status":"ready","time":"03:00","copies":7}"""),
            await Json(put)));
    }

    [Fact]
    public async Task ForwardsValidatedScheduleAndCopyLimit()
    {
        await using var fixture = new Fixture { Reply = """
            {"ok":true,"enabled":true,"path":"/mounted/backup","revision":"r2","storage_status":"ready","time":"05:45","copies":3}
            """ + "\n" };
        using var response = await fixture.Send(HttpMethod.Put, """
            {"enabled":true,"path":"/mounted/backup","revision":"r1","time":"05:45","copies":3}
            """);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var forwarded = JsonNode.Parse(fixture.Wire)!;
        Assert.Equal("05:45", forwarded["time"]!.GetValue<string>());
        Assert.Equal(3, forwarded["copies"]!.GetValue<int>());
        var confirmed = await Json(response);
        Assert.Equal("05:45", confirmed["time"]!.GetValue<string>());
        Assert.Equal(3, confirmed["copies"]!.GetValue<int>());
    }

    [Theory]
    [InlineData("GET", false, "session", false, 401, "authentication_required")]
    [InlineData("PUT", false, "session", false, 401, "authentication_required")]
    [InlineData("GET", true, "session", false, 403, "platform_owner_required")]
    [InlineData("PUT", true, "session", false, 403, "platform_owner_required")]
    [InlineData("GET", true, "api_key", true, 403, "platform_owner_required")]
    [InlineData("PUT", true, "api_key", true, 403, "platform_owner_required")]
    public async Task RequiresAnAuthenticatedOwnerSession(string method, bool authenticated, string kind, bool owner, int status, string code)
    {
        await using var fixture = new Fixture { Authenticated = authenticated, PrincipalType = kind, Owner = owner };
        using var response = await fixture.Send(new HttpMethod(method), "{");
        await ExpectError(response, status, code);
        Assert.Equal(0, fixture.Connections);
    }

    [Theory]
    [InlineData("GET", Backups)]
    [InlineData("POST", Run)]
    public async Task BackupOperationsRejectAnAdminWhoIsNotTheOwner(string method, string path)
    {
        await using var fixture = new Fixture { Owner = false };
        using var response = await fixture.Send(new HttpMethod(method), path: path);
        await ExpectError(response, 403, "platform_owner_required", exact: true);
        Assert.Equal(0, fixture.Connections);
    }

    [Fact]
    public async Task RunAcceptsAnEmptySameOriginRequestAndReturnsTheStartTime()
    {
        await using var fixture = new Fixture
        {
            Reply = """{"ok":true,"run":{"status":"running","started_at_utc":"2026-12-04T10:12:00Z"}}""" + "\n",
        };
        using var foreign = await fixture.Send(HttpMethod.Post, origin: null, path: Run);
        await ExpectError(foreign, 403, "cross_origin_request_rejected", exact: true);
        using var body = await fixture.Send(HttpMethod.Post, """{"path":"/private/files"}""", path: Run);
        await ExpectError(body, 400, "backup_settings_invalid", exact: true);
        using var query = await fixture.Send(HttpMethod.Get, path: Backups + "?path=/private/files");
        await ExpectError(query, 400, "backup_settings_invalid", exact: true);
        Assert.Equal(0, fixture.Connections);

        using var accepted = await fixture.Send(HttpMethod.Post, path: Run);
        Assert.Equal(HttpStatusCode.Accepted, accepted.StatusCode);
        await fixture.CheckJournal("done");
        Assert.Equal("{\"action\":\"run\"}\n", fixture.Wire);
        var json = await Json(accepted);
        Assert.Equal("running", json["status"]!.GetValue<string>());
        Assert.Equal(new DateTimeOffset(2026, 12, 4, 10, 12, 0, TimeSpan.Zero),
            json["started_at_utc"]!.GetValue<DateTimeOffset>());
        Assert.False(json.ContainsKey("path"));
    }

    [Fact]
    public async Task ListsMetadataAndSanitizesAFailureReason()
    {
        await using var fixture = new Fixture
        {
            Reply = """
            {"ok":true,"run":{"status":"failed","reason_code":"/private/stderr"},"items":[
              {"backup_id":"20261204T101200.000000Z","finished_at_utc":"2026-12-04T10:13:00+00:00",
               "size_bytes":4096,"status":"created","verified_at_utc":"2026-12-04T11:00:00Z"}
            ]}
            """.ReplaceLineEndings("") + "\n",
        };
        using var response = await fixture.Send(HttpMethod.Get, path: Backups);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("{\"action\":\"list\"}\n", fixture.Wire);
        var json = await Json(response);
        Assert.Equal("native_backup_failed", json["run"]!["reason_code"]!.GetValue<string>());
        Assert.Equal("backupRuns.generic", json["run"]!["message"]!["code"]!.GetValue<string>());
        var item = json["items"]![0]!.AsObject();
        Assert.Equal(4096, item["size_bytes"]!.GetValue<long>());
        Assert.Equal("20261204T101200.000000Z", item["backup_id"]!.GetValue<string>());
        Assert.NotNull(item["verified_at_utc"]);
        Assert.False(item.ContainsKey("path"));
        Assert.DoesNotContain("/private", json.ToJsonString());
    }

    [Fact]
    public async Task ListsTheArchiveIdForAFailedRunWithAReceipt()
    {
        await using var fixture = new Fixture
        {
            Reply = """
            {"ok":true,"run":{"status":"failed","backup_id":"20261204T101200.000000Z","reason_code":"native_backup_failed"},
             "items":[{"backup_id":"20261204T101200.000000Z","finished_at_utc":"2026-12-04T10:13:00Z",
               "size_bytes":null,"status":"failed","verified_at_utc":null}]}
            """.ReplaceLineEndings("") + "\n",
        };
        using var response = await fixture.Send(HttpMethod.Get, path: Backups);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await Json(response);
        Assert.Equal(json["items"]![0]!["backup_id"]!.GetValue<string>(), json["run"]!["backup_id"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("native_backup_running", 409, "native_backup_running", "backupRuns.alreadyRunning")]
    [InlineData("native_transaction_pending", 409, "native_transaction_pending", "backupRuns.upgrade")]
    [InlineData("native_backup_storage_unconfigured", 409, "native_backup_storage_unconfigured", "backupRuns.unconfigured")]
    [InlineData("native_backup_root_insufficient_space", 400, "native_backup_root_insufficient_space", "backupRuns.lowSpace")]
    [InlineData("/private/stderr", 503, "backup_settings_unavailable", "backupRuns.unavailable")]
    public async Task RunMapsOnlyKnownFailures(string native, int status, string publicCode, string messageKey)
    {
        await using var fixture = new Fixture { Reply = "{\"ok\":false,\"error\":\"" + native + "\"}\n" };
        using var response = await fixture.Send(HttpMethod.Post, path: Run);
        Assert.Equal(status, (int)response.StatusCode);
        var json = await Json(response);
        Assert.Equal(publicCode, json["error"]!.GetValue<string>());
        await fixture.CheckJournal("error");
        Assert.Equal(messageKey, json["message"]!["code"]!.GetValue<string>());
        Assert.DoesNotContain("/private", json.ToJsonString());
    }

    [Fact]
    public async Task RejectsBothInsecureTransportAndMissingOrForeignMutationOrigin()
    {
        await using var fixture = new Fixture { RequireTls = true };
        using var insecure = await fixture.Send(HttpMethod.Get, scheme: "http");
        await ExpectError(insecure, 403, "secure_transport_required");
        Assert.Equal(0, fixture.AuthenticationReads);
        foreach (var origin in new[] { null, "https://other.example.test" })
        {
            using var foreign = await fixture.Send(HttpMethod.Put, "{", origin);
            await ExpectError(foreign, 403, "cross_origin_request_rejected");
        }
        Assert.Equal(0, fixture.FactReads);
        Assert.Equal(0, fixture.Connections);
    }

    [Theory]
    [InlineData("""{"enabled":true,"path":"/mounted/backup","revision":"r1","action":"get"}""")]
    [InlineData("""{"enabled":true,"enabled":false,"path":"/mounted/backup","revision":"r1"}""")]
    [InlineData("""{"enabled":true,"revision":"r1"}""")]
    [InlineData("""{"enabled":"true","path":"/mounted/backup","revision":"r1"}""")]
    [InlineData("""{"enabled":true,"path":"/mnt\ncopy","revision":"r1"}""")]
    [InlineData("""{"enabled":true,"path":"relative","revision":"r1"}""")]
    [InlineData("""{"enabled":true,"path":null,"revision":"r1"}""")]
    [InlineData("""{"enabled":false,"path":null,"revision":null}""")]
    [InlineData("""{"enabled":false,"path":null,"revision":""}""")]
    [InlineData("""{"enabled":false,"path":null,"revision":"r1",}""")]
    [InlineData("""{"enabled":false,"path":null,"revision":"r1","time":"24:00","copies":7}""")]
    [InlineData("""{"enabled":false,"path":null,"revision":"r1","time":"03:00","copies":true}""")]
    [InlineData("""{"enabled":false,"path":null,"revision":"r1","time":"03:00","copies":366}""")]
    public async Task RejectsInvalidMutationShapeBeforeTheSocket(string payload)
    {
        await using var fixture = new Fixture();
        using var response = await fixture.Send(HttpMethod.Put, payload);
        await ExpectError(response, 400, "backup_settings_invalid");
        Assert.Equal(0, fixture.Connections);
    }

    [Fact]
    public async Task BoundsTheBodyAndRequiresJsonMediaType()
    {
        await using var fixture = new Fixture();
        using var large = await fixture.Send(HttpMethod.Put, new string(' ', 20_000));
        await ExpectError(large, 413, "backup_settings_invalid");
        using var media = await fixture.Send(HttpMethod.Put, Update, mediaType: "text/plain");
        await ExpectError(media, 415, "backup_settings_invalid");
        Assert.Equal(0, fixture.Connections);
    }

    [Fact]
    public async Task BoundsTheNativeLineAndPreservesUtf8Paths()
    {
        await using var fixture = new Fixture { Reply = Configured + new string(' ', 8192) + "\n" };
        await ExpectError(await fixture.Send(HttpMethod.Put, Update), 503, "backup_settings_unavailable", exact: true);

        string path = "/mounted/" + new string('я', 1800);
        fixture.Reply = Configured + "\n";
        using var response = await fixture.Send(HttpMethod.Put, Update.Replace("/mounted/backup", path));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(path, JsonNode.Parse(fixture.Wire)!["path"]!.GetValue<string>());
        Assert.InRange(Encoding.UTF8.GetByteCount(fixture.Wire), path.Length, 8192);
    }

    [Theory]
    [InlineData("""{"enabled":false,"path":null,"revision":"r2"}""")]
    [InlineData("""{"enabled":false,"path":"/mounted/backup","revision":"r2"}""")]
    public async Task AllowsDisablingWithAnUnavailableOrUnselectedPath(string payload)
    {
        var selected = JsonNode.Parse(payload)!["path"]?.ToJsonString() ?? "null";
        await using var fixture = new Fixture
        {
            Reply = """{"ok":true,"enabled":false,"path":""" + selected + ""","revision":"r3","storage_status":"unavailable"}""" + "\n",
        };
        using var response = await fixture.Send(HttpMethod.Put, payload);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var wire = JsonNode.Parse(fixture.Wire)!.AsObject();
        Assert.True(wire.ContainsKey("path"));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(payload)!["path"], wire["path"]));
        Assert.Equal("r3", (await Json(response))["revision"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("backup_settings_revision_conflict", 409)]
    [InlineData("backup_settings_unavailable", 503)]
    [InlineData("backup_settings_invalid", 400)]
    [InlineData("native_backup_root_invalid", 400)]
    [InlineData("native_backup_root_untrusted", 400)]
    [InlineData("native_backup_root_same_device", 400)]
    [InlineData("native_backup_root_insufficient_space", 400)]
    [InlineData("native_backup_root_mount_mismatch", 400)]
    public async Task MapsOnlyTheKnownNativeErrors(string error, int status)
    {
        await using var fixture = new Fixture { Reply = "{\"ok\":false,\"error\":\"" + error + "\"}\n" };
        await ExpectError(await fixture.Send(HttpMethod.Put, Update), status, error, exact: true);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(Configured)]
    [InlineData("""{"ok":false,"error":"/private/files"}""")]
    [InlineData("""{"ok":false,"error":"backup_settings_revision_conflict","path":"/private/files"}""")]
    [InlineData("""{"ok":true,"ok":false,"path":null,"revision":"r1","storage_status":"ready"}""")]
    [InlineData("""{"ok":true,"enabled":false,"path":null,"revision":"r1","storage_status":"unknown"}""")]
    [InlineData("""{"ok":true,"enabled":false,"path":null,"revision":null,"storage_status":"unavailable"}""")]
    public async Task UnavailableOrMalformedCoordinatorFailsClosedWithoutLeaking(string? reply)
    {
        await using var fixture = new Fixture { Reply = reply is null || reply == Configured ? reply : reply + "\n" };
        using var get = await fixture.Send(HttpMethod.Get);
        Assert.Equal(HttpStatusCode.OK, get.StatusCode);
        var unavailable = await Json(get);
        Assert.False(unavailable["enabled"]!.GetValue<bool>());
        Assert.Equal("unavailable", unavailable["storage_status"]!.GetValue<string>());
        Assert.All(new[] { "path", "revision", "time", "copies" }, key => Assert.Null(unavailable[key]));
        Assert.DoesNotContain("/private", unavailable.ToJsonString());
        await ExpectError(await fixture.Send(HttpMethod.Put, Update), 503, "backup_settings_unavailable", exact: true);
    }

    private static async Task<JsonObject> Json(HttpResponseMessage response) =>
        JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();

    private static async Task ExpectError(HttpResponseMessage response, int status, string error, bool exact = false)
    {
        using (response)
        {
            Assert.Equal(status, (int)response.StatusCode);
            var json = await Json(response);
            Assert.Equal(error, json["error"]!.GetValue<string>());
            if (exact) Assert.Single(json);
        }
    }

    private sealed class Fixture : IAsyncDisposable, IPrincipalAuthenticator, IAccessFactsRepository, IPostgresConnectionFactory
    {
        private SqlPostgresFixture? sql;
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            if (sql is null)
            {
                sql = new SqlPostgresFixture();
                await sql.StartAsync(ct);
            }
            var connection = new NpgsqlConnection(sql.Dsn("adlog_user"));
            await connection.OpenAsync(ct);
            return connection;
        }

        public async Task CheckJournal(string result)
        {
            var ct = TestContext.Current.CancellationToken;
            await using var connection = await OpenAsync(ct);
            await using var cmd = new NpgsqlCommand("select result from action_journal673 where action='backup' and actor_name='fixture'", connection);
            await using var rows = await cmd.ExecuteReaderAsync(ct);
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(result, rows.GetString(0));
            Assert.False(await rows.ReadAsync(ct));
        }

        private IHost? host;
        private HttpClient? client;
        private SocketExchange? transfer;
        public string? Reply { get; set; } = Configured + "\n";
        public bool Authenticated { get; init; } = true;
        public bool Owner { get; init; } = true;
        public bool RequireTls { get; init; }
        public string PrincipalType { get; init; } = "session";
        public int AuthenticationReads { get; private set; }
        public int FactReads { get; private set; }
        public int Connections { get; private set; }
        public string Wire => Encoding.UTF8.GetString(transfer!.Outgoing.ToArray());

        ValueTask<AuthenticationResult> IPrincipalAuthenticator.AuthenticateAsync(HttpContext context, CancellationToken ct)
        {
            AuthenticationReads++;
            return ValueTask.FromResult(Authenticated ? AuthenticationResult.Success(new(PrincipalType, 2, "admin", "fixture"))
                : AuthenticationResult.Denied(401, "authentication_required"));
        }

        public Task<AccessFacts> LoadAsync(Principal principal, CancellationToken ct)
        {
            FactReads++;
            return Task.FromResult(new AccessFacts(Owner, principal.Role, [], [], [], [], [], [], []));
        }

        public async Task<HttpResponseMessage> Send(HttpMethod method, string? body = null,
            string? origin = Origin, string scheme = "https", string mediaType = "application/json", string path = Endpoint)
        {
            var ct = TestContext.Current.CancellationToken;
            if (host is null)
            {
                var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["Sli:AuthRequired"] = "true", ["Sli:TrustedProxies"] = RequireTls ? "127.0.0.1" : "",
                }).Build();
                host = await new HostBuilder().ConfigureWebHost(web => web.UseTestServer().ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddSingleton(new AuthRequestPolicy(configuration));
                    services.AddSingleton(new TransportGate(configuration));
                    services.AddSingleton<IPrincipalAuthenticator>(this);
                    services.AddSingleton<IAccessFactsRepository>(this);
                    services.AddSingleton<IPostgresConnectionFactory>(this);
                    services.AddSingleton(new BackupSettingsClient(_ =>
                    {
                        Connections++;
                        if (Reply is null) throw new IOException("private file /secret/path");
                        transfer = new SocketExchange(Reply);
                        return ValueTask.FromResult<Stream>(transfer);
                    }));
                }).Configure(app => { app.UseRouting(); app.UseEndpoints(endpoints => endpoints.MapBackupSettings()); })).StartAsync(ct);
                client = host.GetTestClient();
            }
            using var request = new HttpRequestMessage(method, scheme + "://sli.example.test" + path);
            if (origin is not null) request.Headers.Add("Origin", origin);
            if (body is not null)
            {
                request.Content = new StringContent(body, Encoding.UTF8);
                request.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
            }
            return await client!.SendAsync(request, ct);
        }

        public async ValueTask DisposeAsync()
        {
            client?.Dispose();
            if (sql is not null) await sql.DisposeAsync();
            if (host is not null) { await host.StopAsync(); host.Dispose(); }
        }
    }

    internal sealed class SocketExchange(string reply) : Stream
    {
        private readonly MemoryStream incoming = new(Encoding.UTF8.GetBytes(reply));
        public MemoryStream Outgoing { get; } = new();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => incoming.Read(buffer, offset, count);
        public override void Write(byte[] buffer, int offset, int count) => Outgoing.Write(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing) { incoming.Dispose(); Outgoing.Dispose(); }
            base.Dispose(disposing);
        }
    }
}
