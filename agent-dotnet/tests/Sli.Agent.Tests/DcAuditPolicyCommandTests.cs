using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcAuditPolicyCommandTests
{
    private readonly Guid _agent = Guid.NewGuid(), _domain = Guid.NewGuid();
    private readonly DcAuditPolicySession _session = new();
    private DcAuditPolicyCommand Command() => new(Guid.NewGuid(), _session.SessionId, _session.Challenge, _agent, _domain,
        1, "create", null, [new("logons", "logon")], [new(Guid.NewGuid(), [new("logon", true, false)])],
        Packets.Digest(new JsonObject()), true);

    internal static JsonObject Assignment(JsonObject? packet = null) => new()
    {
        [DcAuditPolicyCommand.Capability] = true, [DcAuditPolicyCommand.Request] = packet
    };

    [Fact]
    public async Task Concurrent_delivery_consumes_once_and_restart_cannot_restore_a_grant()
    {
        using var key = Helpers.NewKey();
        var command = Command();
        string body = Assignment(command.Sign(Helpers.Signer(key))).ToJsonString();
        Assert.DoesNotContain("password", body);
        DcAuditPolicyCommand? Deliver(DcAuditPolicySession session) =>
            session.Consume(JsonNode.Parse(body)!.AsObject(), key, _agent, _domain, 1);
        Assert.Null(Deliver(new()));
        var outcomes = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => Deliver(_session))));
        Assert.Equal(command.OperationId, Assert.Single(outcomes.OfType<DcAuditPolicyCommand>()).OperationId);
        Assert.Null(Deliver(_session));
        Assert.Null(_session.Consume(Assignment((command with { Challenge = _session.Challenge }).Sign(Helpers.Signer(key))),
            key, _agent, _domain, 1));
    }

    [Fact]
    public void Rejects_wrong_proof_purpose_target_capability_and_signed_schema_extensions()
    {
        using var key = Helpers.NewKey();
        using var other = Helpers.NewKey();
        var signer = Helpers.Signer(key);
        var command = Command();
        DcAuditPolicyCommand? Read(JsonObject assignment) => _session.Consume(assignment, key, _agent, _domain, 1);
        Assert.Null(Read(new() { [DcAuditPolicyCommand.Request] = command.Sign(signer) }));
        Assert.Null(Read(new() { ["collection_policy"] = command.Sign(signer) }));
        Assert.Null(Read(Assignment(command.Sign(Helpers.Signer(other)))));
        Assert.Null(Read(Assignment(Packets.Make(signer, Helpers.AgentId, 1, Helpers.Sample("1","2"), Helpers.Now).ToJson())));
        var packet = command.Sign(signer);
        packet["command"]!["revision"] = 2;
        Assert.Null(Read(Assignment(packet)));
        Assert.Null(Read(Assignment(new JsonObject { ["command"] = DcAuditPolicyCommand.Json(command) })));
        foreach (var denied in new[]
        {
            command with { Reauthenticated = false }, command with { DomainId = Guid.NewGuid() },
            command with { AgentId = Guid.NewGuid() }, command with { Revision = 2 },
            command with { Challenge = "" }, command with { Action = "execute" },
            command with { Selections = [new("logons", "other")] },
            command with { Selections = [new("processes", "logon")] },
            command with { Selections = [new(DcAuditPlan.Adws, "filtering_platform_connection")] },
            command with { Selections = [new("logons","logon"), new("logons","logon")] }
        }) Assert.Null(Read(Assignment(denied.Sign(signer))));
        foreach (string field in new[] { "path", "mask", "value", "guid", "server", "command", "reauthenticated" })
        {
            var body = DcAuditPolicyCommand.Json(command);
            if (field == "reauthenticated") body.Remove(field);
            else body["selections"]![0]![field] = "password-sentinel";
            var signed = new JsonObject { ["command"] = body,
                ["signature"] = Convert.ToBase64String(signer.Sign(DcAuditPolicyCommand.Message(body))) };
            Assert.Null(Read(Assignment(signed)));
        }
        Assert.NotNull(Read(Assignment(command.Sign(signer))));
    }
}
