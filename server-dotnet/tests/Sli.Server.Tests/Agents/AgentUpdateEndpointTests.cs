using Microsoft.Extensions.Logging;
using System.Net;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Npgsql;
using Sli.Server.Agents;
using Sli.Server.Agents.Certificates;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Registry;
using Sli.Server.Agents.Updates;
using Sli.Server.Hosting;
using Sli.Server.Infrastructure;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
namespace Sli.Server.Tests.Agents;

public sealed class AgentUpdateDownloadLoadTests(ITestOutputHelper output)
{
    [Fact(Explicit = true)]
    public Task ConcurrentStandSizeDownloads() =>
        AgentUpdateEndpointTests.DownloadsAsync(output, 30_715_904, measure: true);
}

public sealed class AgentUpdateEndpointTests(ITestOutputHelper output)
{
    private sealed class Timings<T>(ITestOutputHelper output) : ILogger<T>
    {
        public int Count;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel level) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? error,
            Func<TState, Exception?, string> format)
        {
            Interlocked.Increment(ref Count);
            output.WriteLine(format(state, error));
        }
    }

    private sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public async Task<NpgsqlConnection> OpenAsync(CancellationToken ct)
        {
            var db = new NpgsqlConnection(fixture.Dsn("adlog_user"));
            await db.OpenAsync(ct);
            return db;
        }
    }

    [Fact]
    public Task ConcurrentDownloads() => DownloadsAsync(output, 256 * 1024, measure: false);

    internal static async Task DownloadsAsync(ITestOutputHelper output, int size, bool measure)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var connections = new Connections(fixture);
        await using var db = await connections.OpenAsync(ct);
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var root = AgentUpdateDatabaseTests.CaRequest("CN=synthetic root", rootKey, 1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issuer = AgentUpdateDatabaseTests.CaRequest("CN=synthetic issuer", issuerKey, 0)
            .Create(root, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1), RandomNumberGenerator.GetBytes(16));
        using var ca = new AgentIssuingCa(root, issuer.CopyWithPrivateKey(issuerKey));
        string path = Path.Combine(fixture.Pg.Root, "synthetic-root.cer");
        await File.WriteAllTextAsync(path, root.ExportCertificatePem(), ct);
        using var trust = new AgentTlsTrust(path);
        var reads = new Timings<AgentPackageCache>(output);
        await using var services = new ServiceCollection().AddLogging().AddAgentUpdates()
            .AddSingleton<ILogger<AgentPackageCache>>(reads)
            .AddSingleton<ILogger<AgentUpdateService>>(new Timings<AgentUpdateService>(output))
            .AddSingleton(trust).AddSingleton(new AgentIdentityService(ca))
            .AddSingleton<IAgentControlAudit, AgentControlAudit>()
            .AddSingleton<IPostgresConnectionFactory>(connections).BuildServiceProvider();

        byte[] archive = RandomNumberGenerator.GetBytes(size);
        string digest = Convert.ToHexStringLower(SHA256.HashData(archive));
        Guid wave = Guid.NewGuid();
        await using (var seed = new NpgsqlCommand("""
            insert into sli_agent_update_packages(sha256,version,manifest,archive)
                values(@hash,'26.0.185','{"component":"agent","package_id":"sli.agent","format":"msi"}',@archive);
            insert into sli_agent_update_waves(id,package_sha256,version,batch_size,error_threshold,created_by,current_batch)
                values(@wave,@hash,'26.0.185',2,1000,@actor,1);
            insert into platform_settings(key,value,updated_by) values
                ('agents.automatic_update','automatic',@actor),('agents.shipped_update',@hash,@actor)
                on conflict(key) do update set value=excluded.value
            """, db))
        {
            seed.Parameters.AddWithValue("hash", digest);
            seed.Parameters.AddWithValue("archive", archive);
            seed.Parameters.AddWithValue("wave", wave);
            seed.Parameters.AddWithValue("actor", ShippedAgentUpdate.Actor);
            await seed.ExecuteNonQueryAsync(ct);
        }
        using var first = await AgentUpdateDatabaseTests.AddMemberAsync(db, ca, wave, digest, ct);
        using var second = await AgentUpdateDatabaseTests.AddMemberAsync(db, ca, wave, digest, ct);

        async Task<double> Download(X509Certificate2 cert, MemoryStream body, int expected = 200,
            string? error = null, CancellationToken cancellation = default, string? package = null)
        {
            await using var scope = services.CreateAsyncScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider,
                RequestAborted = cancellation.CanBeCanceled ? cancellation : ct };
            context.Request.Scheme = "https";
            context.Connection.ClientCertificate = cert;
            context.Request.Path = "/api/v1/agent/package";
            context.Request.QueryString = new QueryString("?sha256=" + (package ?? digest));
            context.Features.Get<IHttpRequestFeature>()!.RawTarget =
                context.Request.Path + context.Request.QueryString;
            context.Request.Headers.Range = "bytes=0-1";
            context.Response.Body = body;
            var watch = Stopwatch.StartNew();
            await AgentUpdateEndpoints.HandleAsync(context, false);
            double elapsed = watch.Elapsed.TotalMilliseconds;
            output.WriteLine($"{(body is SlowBody ? "slow" : "fast")} elapsed {elapsed:F2} ms");
            if (cancellation.IsCancellationRequested)
            {
                Assert.Equal(0, body.Length);
                Assert.Null(context.Response.ContentLength);
                return elapsed;
            }
            Assert.Equal(expected, context.Response.StatusCode);
            if (error != null)
            {
                Assert.Equal(error, JsonNode.Parse(body.ToArray())!["error"]!.GetValue<string>());
                return elapsed;
            }
            Assert.Equal("application/octet-stream", context.Response.ContentType);
            Assert.Equal(size, context.Response.ContentLength);
            Assert.Equal(digest, Convert.ToHexStringLower(SHA256.HashData(body.GetBuffer().AsSpan(0, (int)body.Length))));
            return elapsed;
        }

        double worst = 0;
        foreach (string phase in new[] { "cold", "repeat" })
        {
            output.WriteLine(phase);
            using var slow = new SlowBody(size);
            using var fast = new MemoryStream(size);
            var pending = Download(first, slow);
            var other = Download(second, fast);
            try
            {
                if (await Task.WhenAny(slow.Started.Task, pending) == pending) await pending;
                Assert.False(pending.IsCompleted);
                worst = Math.Max(worst, await other);
                await using var issued = new NpgsqlCommand("""
                    select count(*) from sli_agent_update_wave_members
                    where state='pending' and issued_at is not null and reported_at is null
                    """, db);
                Assert.Equal(2L, await issued.ExecuteScalarAsync(ct));
            }
            finally { slow.Resume.TrySetResult(); await pending; }
            Assert.Equal(1, reads.Count);
        }

        // Force the retry to fail at COMMIT, after UPDATE has succeeded.
        await using var admin = new NpgsqlConnection(fixture.Pg.ConnectionString);
        await admin.OpenAsync(ct);
        await PostCollectionPostgres.Sql(admin, """
            update sli_agent_update_wave_members set state='failed',reported_at=now(),reason='agent_update_download_failed';
            create function reject_issue() returns trigger language plpgsql as $$
            begin raise exception 'synthetic commit failure'; end $$;
            create constraint trigger reject_issue after update on sli_agent_update_wave_members
                deferrable initially deferred for each row execute function reject_issue()
            """, ct);
        using (var denied = new MemoryStream())
            await Download(first, denied, 503, "agent_service_unavailable");
        await PostCollectionPostgres.Sql(admin, "drop trigger reject_issue on sli_agent_update_wave_members", ct);

        // Hold the wave lock until the request has passed its preliminary checks.
        async Task WhileWaiting(Func<NpgsqlTransaction, CancellationTokenSource, Task> change, int status, string? code)
        {
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
            await using var tx = await db.BeginTransactionAsync(ct);
            await AgentClientControlService.LockUpdateWavesAsync(db, tx, ct);
            using var body = new MemoryStream();
            var request = Download(first, body, status, code, abort.Token);
            await using var waiting = new NpgsqlCommand("""
                select exists(select from pg_locks where locktype='advisory' and not granted)
                """, db, tx);
            while (!request.IsCompleted && await waiting.ExecuteScalarAsync(ct) is false)
                await Task.Delay(10, ct);
            Assert.False(request.IsCompleted);
            await change(tx, abort);
            await tx.CommitAsync(ct);
            await request;
        }

        await WhileWaiting((_, abort) => abort.CancelAsync(), 0, null);
        await WhileWaiting(async (tx, _) =>
        {
            await using var revoke = new NpgsqlCommand("""
                insert into sli_agent_update_policy(agent_id,package_sha256) values(@agent,null)
                """, db, tx);
            revoke.Parameters.AddWithValue("agent", Guid.Parse(first.GetNameInfo(X509NameType.SimpleName, false)));
            await revoke.ExecuteNonQueryAsync(ct);
        }, 404, "agent_package_not_assigned");
        using (var allowed = new MemoryStream()) await Download(second, allowed);
        string corrupt = new string('f', 64);
        await using (var alter = new NpgsqlCommand("""
            insert into sli_agent_update_packages(sha256,version,manifest,archive)
                values(@hash,'26.0.186','{"component":"agent","package_id":"sli.agent"}',@archive);
            update sli_agent_update_policy set package_sha256=@hash
            """, db))
        {
            alter.Parameters.AddWithValue("hash", corrupt);
            alter.Parameters.AddWithValue("archive", "corrupt"u8.ToArray());
            await alter.ExecuteNonQueryAsync(ct);
        }
        using (var denied = new MemoryStream())
            await Download(first, denied, 503, "agent_service_unavailable", package: corrupt);

        await PostCollectionPostgres.Sql(admin, "delete from sli_agent_update_policy", ct);
        await WhileWaiting(async (tx, _) =>
        {
            await using var revoke = new NpgsqlCommand("update sli_agent_certificates set revoked_at=now()", db, tx);
            await revoke.ExecuteNonQueryAsync(ct);
        }, 401, "agent_certificate_rejected");

        if (measure) Assert.True(worst <= 1000, $"Fast download took {worst:F2} ms");
    }

    private sealed class SlowBody(int size) : MemoryStream(size)
    {
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult();
            await Resume.Task.WaitAsync(cancellationToken);
            await base.WriteAsync(buffer, cancellationToken);
        }
    }

    [Fact]
    public async Task ConcreteUpdateRoutesPreserveCertificateBodyAndExactPathPrecedence()
    {
        var ct=TestContext.Current.CancellationToken;
        using var host=new WebApplicationFactory<Program>().WithWebHostBuilder(b=>b.ConfigureAppConfiguration((_,cfg)=>cfg.AddInMemoryCollection(new Dictionary<string,string?> {
            ["Sli:AgentMtlsCaFile"]="",["urls"] = "http://127.0.0.1:0", ["Sli:TrustedProxies"]="",["Sli:AuthRequired"]="1",["Sli:AuthAllowInsecureHttp"]="1",["Sli:OwnerSetup"]="0" }))).WithWebHostBuilder(b => b.ConfigureLogging(logging => logging.ClearProviders()).ConfigureServices(services => {
            foreach (var worker in services.Where(d => d.ServiceType == typeof(Microsoft.Extensions.Hosting.IHostedService)
                && (d.ImplementationType == typeof(Sli.Server.Workspace.DashboardWarmupService)
                    || d.ImplementationType == typeof(Sli.Server.Legacy.LegacyJobWorker)
                    || d.ImplementationType == typeof(Sli.Server.Legacy.LegacyScheduler)
                    || d.ImplementationType == typeof(Sli.Server.Legacy.LegacyPostCollectionHostedService))).ToArray())
                services.Remove(worker);
        }));
        host.UseKestrel(k=>k.Listen(IPAddress.Loopback,0));host.StartServer();
        using var client=new HttpClient { BaseAddress=new Uri(Assert.Single(host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses)) };
        foreach(string path in new[]{"/api/v1/agent/package?sha256=wrong","/api/v1/agent/update-result"}) {
            using var request=new HttpRequestMessage(path.Contains("package")?HttpMethod.Get:HttpMethod.Post,path);
            request.Headers.Add("X-Client-Cert","synthetic-spoof");request.Headers.Add("X-Forwarded-Proto","https");
            request.Headers.Add("Range","bytes=0-1");request.Content=path.Contains("package")?null:new StringContent("{}",Encoding.UTF8,"application/json");
            using var response=await client.SendAsync(request,ct);Assert.Equal(HttpStatusCode.Unauthorized,response.StatusCode);
            Assert.Equal("no-store",response.Headers.CacheControl?.ToString());Assert.Equal("agent_mtls_required",JsonNode.Parse(await response.Content.ReadAsByteArrayAsync(ct))!["error"]!.GetValue<string>());
        }
        foreach(string path in new[]{"/API/v1/agent/package","/api/v1/agent/package/","/API/v1/agent/update-result","/api/v1/agent/update-result/"}) {
            using var request=new HttpRequestMessage(path.Contains("package")?HttpMethod.Get:HttpMethod.Post,path);request.Content=new StringContent("{",Encoding.UTF8,"application/json");
            using var response=await client.SendAsync(request,ct);Assert.Equal(HttpStatusCode.NotImplemented,response.StatusCode);
        }
        using var malformed=await client.PostAsync("/api/v1/agent/update-result",new StringContent("{",Encoding.UTF8,"application/json"),ct);
        Assert.Equal(HttpStatusCode.BadRequest,malformed.StatusCode);
        using var duplicate=await client.PostAsync("/api/v1/agent/update-result",new StringContent("{\"status\":1,\"status\":\"updated\"}",Encoding.UTF8,"application/json"),ct);
        Assert.Equal(HttpStatusCode.Unauthorized,duplicate.StatusCode);
    }
}
