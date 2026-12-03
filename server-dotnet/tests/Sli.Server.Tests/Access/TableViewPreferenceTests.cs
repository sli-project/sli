using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;
using Sli.Server.Access.Requests;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Access;

public sealed class TableViewPreferenceTests
{
    private sealed class Connections(PostCollectionPostgres pg) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => pg.OpenAsync(ct);
    }

    [Fact]
    public async Task TableViewIsPrivateAndResetsOnlyTheSelectedTable()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var postgres = new PostCollectionPostgres(canonicalSchema: true);
        await postgres.StartAsync(ct);
        await using var db = await postgres.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            create table auth_users(id bigint primary key, username text, role text,
                is_active boolean default true, password_hash text default 'unused');
            insert into auth_users(id, username, role) values(1, 'viewer-one', 'viewer'), (2, 'viewer-two', 'viewer');
            create table auth_sessions(id bigint generated always as identity primary key, user_id bigint,
                token_hash text, expires_at timestamptz, revoked_at timestamptz, last_used_at timestamptz);
            create table user_report_preferences(user_id bigint references auth_users, report_key text,
                pinned boolean not null default false, view_json jsonb not null default '{}'::jsonb,
                updated_at timestamptz not null default now(), primary key(user_id, report_key));
            insert into user_report_preferences(user_id, report_key, pinned) values(1, 'ad.users.v2', true);
            """, ct);
        async Task<string> CreateSession(long userId)
        {
            string token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            await using var seed = new NpgsqlCommand("insert into auth_sessions(user_id,token_hash,expires_at) values(@id,@hash,now()+interval '1 hour')", db);
            seed.Parameters.AddWithValue("id", userId);
            seed.Parameters.AddWithValue("hash", Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token))));
            await seed.ExecuteNonQueryAsync(ct);
            return token;
        }
        string first = await CreateSession(1), secondDevice = await CreateSession(1), other = await CreateSession(2);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Sli:AuthRequired"] = "true" }).Build();
        using var host = await new HostBuilder().ConfigureWebHost(web => web.UseTestServer().ConfigureServices(services =>
        {
            services.AddRouting();
            services.AddSingleton(new AuthRequestPolicy(config)); services.AddSingleton(new TransportGate(config));
            services.AddSingleton<IPostgresConnectionFactory>(new Connections(postgres));
            services.AddSingleton<IPrincipalAuthenticator, PrincipalAuthenticator>();
        }).Configure(app => { app.UseRouting(); app.UseEndpoints(e => e.MapAccessRequestEndpoints()); })).StartAsync(ct);
        using var client = host.GetTestClient();
        const string table = "/api/v1/table-views/ad.users.v2";
        const string otherTable = "/api/v1/table-views/ad.computers.v6";
        async Task<JsonElement> Send(string path, string? session, object? patch = null, HttpStatusCode status = HttpStatusCode.OK)
        {
            using var request = new HttpRequestMessage(patch is null ? HttpMethod.Get : HttpMethod.Post, path);
            if (session is not null) request.Headers.Add("Cookie", "adlog_session=" + session);
            if (patch is not null)
            {
                string json = JsonSerializer.Serialize(patch);
                request.Content = new StringContent(json, Encoding.UTF8, "application/json");
                request.Content.Headers.ContentLength = Encoding.UTF8.GetByteCount(json);
            }
            using var response = await client.SendAsync(request, ct);
            Assert.Equal(status, response.StatusCode);
            return (await response.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty(status == HttpStatusCode.OK ? "item" : "error");
        }

        await Send(table, null, status: HttpStatusCode.Unauthorized);
        Assert.Equal("invalid_table_view", (await Send(table, first,
            new { user_id = 2, density = "compact" }, HttpStatusCode.BadRequest)).GetString());
        await Task.WhenAll(
            Send(table, first, new { columns = new { ou = false } }),
            Send(table, secondDevice, new { columns = new { enabled = true } }),
            Send(table, first, new { density = "comfortable" }));
        var saved = await Send(table, secondDevice);
        Assert.False(saved.GetProperty("columns").GetProperty("ou").GetBoolean());
        Assert.True(saved.GetProperty("columns").GetProperty("enabled").GetBoolean());
        Assert.Equal("comfortable", saved.GetProperty("density").GetString());
        Assert.Empty((await Send(table, other)).EnumerateObject());
        Assert.Empty((await Send(otherTable, first)).EnumerateObject());
        await Send(otherTable, first, new { density = "compact" });
        await Send(table, first, new { reset = true });
        Assert.Empty((await Send(table, secondDevice)).EnumerateObject());
        Assert.Equal("compact", (await Send(otherTable, first)).GetProperty("density").GetString());
        await using var pinned = new NpgsqlCommand("select pinned from user_report_preferences where user_id=1 and report_key='ad.users.v2'", db);
        Assert.True((bool)(await pinned.ExecuteScalarAsync(ct))!);
    }
}
