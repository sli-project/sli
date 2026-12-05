using System.Net;
using System.Text.Json.Nodes;
using Sli.Server.Tests.Operations;
using Xunit;

namespace Sli.Server.Tests.Workspace;

public sealed class RoleViewsReleaseTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReleaseCheckReturnsShippedRoleViewsEvenWhenDatabaseIsUnavailable(bool databaseUnavailable)
    {
        using var app = await OperationsEndpointTests.Start();
        app.Queries.Fail = databaseUnavailable;
        using var response = await OperationsEndpointTests.Request(app, "GET", "/api/diagnostics/overview?run_checks=yes");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var data = (await OperationsEndpointTests.Body(response))["parsed_checks"]!["release_check"]!;
        Assert.Contains((string?)data["status"], new[] { "ok", "warn" });
        var roles = Assert.IsType<JsonArray>(data["role_views"]);
        Assert.Equal(["security", "it", "technical"], roles.Select(id => (string?)id));
        // Release discovery reads shipped role definitions, never dashboard summaries.
        Assert.DoesNotContain(app.Queries.Calls, call => call.Sql.Contains("findings_active", StringComparison.Ordinal)
            || call.Sql.Contains("events_v2_core", StringComparison.Ordinal));
    }
}
