using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sli.Server.Legacy;
using Sli.Server.Workspace;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Xunit;

namespace Sli.Server.Tests.Workspace;

// Vectors from tests/reporting/test_ui_workspace_api.py; storage is the only fake.
public sealed class UiWorkspaceParityTests
{
    static JsonElement J(string json) => JsonSerializer.Deserialize<JsonElement>(json);
    static JsonElement Body(object value) => JsonSerializer.SerializeToElement(value);
    sealed class Rows(Func<string, NpgsqlParameter[], IReadOnlyList<JsonElement>> read) : IWorkspaceRows
    {
        public Task<IReadOnlyList<JsonElement>> ReadAsync(string sql, CancellationToken ct, params NpgsqlParameter[] parameters)
            => Task.FromResult(read(sql, parameters));
    }
    sealed class Facts(AccessFacts facts) : IAccessFactsRepository
    {
        public Task<AccessFacts> LoadAsync(Principal principal, CancellationToken ct) => Task.FromResult(facts);
    }
    sealed class Authentication : IPrincipalAuthenticator
    {
        public ValueTask<AuthenticationResult> AuthenticateAsync(HttpContext context, CancellationToken ct)
            => ValueTask.FromResult(AuthenticationResult.Success(new("session", 1, "viewer")));
    }

    [Fact]
    public async Task WorkspaceAdapterSerializesOnlyAuthorizedRecentObjectsWithoutTechnicalFallbackLeaks()
    {
        var policies = new[] { "workspace.view", "objects.view", "field.technical" }.Select(c => Body(new { capability_key = c, effect = "allow", scope_json = new { kind = "all" } })).ToList();
        policies.Add(J("""{"capability_key":"objects.view","effect":"deny","scope_json":{"kind":"server","ids":[22]}}"""));
        policies.Add(J("""{"capability_key":"field.technical","effect":"deny","scope_json":{"kind":"domain","ids":[11]}}"""));
        var facts = new AccessFacts(false, "viewer", [], [], policies, [], [], [], []);
        var rows = new Rows((_, _) => [
            J("""{"id":99999,"object_type":"account","display_name":"DENIED_IDENTITY_SENTINEL","natural_key":"TECHNICAL_SENTINEL","domain_id":11,"server_id":22}"""),
            J("""{"id":8,"object_type":"account","display_name":"","natural_key":"TECHNICAL_SENTINEL","domain_id":11,"server_id":23}""")]);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> { ["Sli:AuthRequired"] = "true" }).Build();
        using var services = new ServiceCollection().AddLogging().AddSingleton<IConfiguration>(config).AddSingleton(new AuthRequestPolicy(config)).AddSingleton(new TransportGate(config))
            .AddSingleton<IPrincipalAuthenticator>(new Authentication()).AddSingleton<IAccessFactsRepository>(new Facts(facts)).AddSingleton<IWorkspaceCompatibilityReader>(new WorkspaceCompatibilityReader(rows, config, null!, null!)).BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = services }; context.Request.Scheme = "https"; context.Request.Path = "/api/v1/workspace"; context.Response.Body = new MemoryStream();
        await WorkspaceCompatibilityEndpoints.HandleAsync(context); Assert.Equal(200, context.Response.StatusCode);
        var body = JsonNode.Parse(((MemoryStream)context.Response.Body).ToArray())!;
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""[{"object_type":"account","object_id":"8","display_name":"8","natural_key":null,"observed_at_utc":null,"source":"Storage V2"}]"""), body["recent_objects"]), body.ToJsonString());
        Assert.DoesNotContain("DENIED_IDENTITY_SENTINEL", body.ToJsonString()); Assert.DoesNotContain("TECHNICAL_SENTINEL", body.ToJsonString());
    }
}
