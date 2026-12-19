using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Server.Notifications;
using Sli.Server.Operations;
using Xunit;

namespace Sli.Server.Tests.Operations;

public sealed class SystemUpdateTests : IDisposable
{
    private readonly DirectoryInfo dir = Directory.CreateTempSubdirectory();
    public void Dispose() => dir.Delete(recursive: true);

    [Theory]
    [InlineData("operator")]
    [InlineData("viewer")]
    public async Task OperationsAccessAloneDoesNotGrantUpdateAccess(string role)
    {
        using var app = await OperationsEndpointTests.Start(role: role, owner: true);
        app.Client.DefaultRequestHeaders.Add("Origin", "http://localhost");
        foreach (string method in new[] { "GET", "POST" })
        {
            using var response = await OperationsEndpointTests.Request(app, method, SystemUpdate.Route, """{"expected":null}""");
            Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
        }
    }

    [Fact]
    public async Task AdminRequiresAnOriginAndCannotSendAnArbitraryCommand()
    {
        using var app = await OperationsEndpointTests.Start();
        using var missing = await OperationsEndpointTests.Request(app, "POST", SystemUpdate.Route, """{"expected":null}""");
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, missing.StatusCode);
        app.Client.DefaultRequestHeaders.Add("Origin", "http://localhost");
        using var invalid = await OperationsEndpointTests.Request(app, "POST", SystemUpdate.Route,
            """{"expected":null,"command":"ignored"}""");
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, invalid.StatusCode);
    }

    [Fact]
    public void OnlyOneRequestForTheCheckedCandidateIsAccepted()
    {
        string status = Path.Combine(dir.FullName, "status.json"), request = Path.Combine(dir.FullName, "upgrade.json");
        File.WriteAllText(status, """{"installed":"beta1-a","candidate":"2-1~deb13","available":"beta1-b"}""");
        Assert.Equal(409, Assert.Throws<OperationsInputException>(() =>
            SystemUpdate.Enqueue(status, request, "admin", "3-1~deb13")).Status);
        Assert.False(File.Exists(request));
        SystemUpdate.Enqueue(status, request, "admin", "2-1~deb13");
        Assert.Equal(409, Assert.Throws<OperationsInputException>(() =>
            SystemUpdate.Enqueue(status, request, "other", null)).Status);
        var queued = JsonNode.Parse(File.ReadAllText(request))!;
        Assert.Equal("admin", queued["who"]!.GetValue<string>());
        Assert.Equal("2-1~deb13", queued["expected"]!.GetValue<string>());
        Assert.True(DateTimeOffset.TryParse(queued["when"]!.GetValue<string>(), out _));
    }

    [Fact]
    public void RunningStateSurvivesRestartAndRejectsConcurrentRequestsAndInvalidSteps()
    {
        string path = Path.Combine(dir.FullName, "status.json");
        File.WriteAllText(path, """
            {"installed":"beta1-a","running":true,"requested":"beta1-b","step":"database",
             "steps":{"database":"2026-12-19T01:02:03Z"},"raw_output":"omitted"}
            """);
        var state = SystemUpdate.Read(path);
        Assert.Equal("database", state.Step);
        Assert.DoesNotContain("omitted", JsonSerializer.Serialize(state));
        Assert.Equal(409, Assert.Throws<OperationsInputException>(() =>
            SystemUpdate.Enqueue(path, Path.Combine(dir.FullName, "request"), "admin", null)).Status);
        File.WriteAllText(path, """{"installed":"beta1-a","running":true,"step":"invalid"}""");
        Assert.Equal(503, Assert.Throws<OperationsInputException>(() => SystemUpdate.Read(path)).Status);
    }

    [Fact]
    public void UpdateFailuresAreIncludedAndAvailabilityIsOptIn()
    {
        string path = Path.Combine(dir.FullName, "incident.json");
        File.WriteAllText(path, """{"failed":"beta1-a","available":"beta1-b"}""");
        var rows = new JsonArray();
        Assert.True(SystemStatusNotifications.AddUpdates(rows, path, false));
        Assert.Equal("update_failed", Assert.Single(rows)!["title"]!.GetValue<string>());
        rows.Clear();
        Assert.True(SystemStatusNotifications.AddUpdates(rows, path, true));
        Assert.Contains(rows, row => row?["title"]?.GetValue<string>() == "update_available");
    }
}
