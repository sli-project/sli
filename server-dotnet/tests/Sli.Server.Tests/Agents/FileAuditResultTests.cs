using System.Text.Json.Nodes;
using Sli.Server.Agents.FileAudit;
using Xunit;
namespace Sli.Server.Tests.Agents;
public class FileAuditResultTests
{
    [Fact]
    public void InventoryPathsUseTheWindowsLengthLimit()
    {
        var path = @"C:\" + string.Join('\\', Enumerable.Repeat(new string('a', 100), 324)) + @"\end";
        path = path.PadRight(32767, 'z');
        Assert.Equal(path, Sli.Server.Agents.Ingress.AgentFileAuditPolicy.NormalizePath(path));
        Assert.Throws<Sli.Agent.Core.AgentException>(() => Sli.Server.Agents.Ingress.AgentFileAuditPolicy.NormalizePath(path + "x"));
    }

    [Fact]
    public void FailedScopeAllowsNoInventedMasksAndRejectsStaleCommand()
    {
        var config=JsonNode.Parse("""{"policy_revision":"2","source_kind":"workstation","roots":[{"collection_scope_id":"scope","path":"C:\\data","share_name":"","important":false,"sacl":{"trustee_sids":["S-1-1-0"],"inherit_files":true,"inherit_directories":true}}]}""")!.AsObject();
        var command=JsonNode.Parse("""{"contract_id":"sli.file-audit.audit-command.v1","command_id":"cmd","action":"check","policy_revision":"2","collection_scope_ids":["scope"]}""")!.AsObject();
        var report=JsonNode.Parse("""{"contract_id":"sli.file-audit.audit-result.v1","command_id":"cmd","policy_revision":"2","action":"check","observed_at_utc":"2026-01-01T00:00:00+00:00","scopes":[{"collection_scope_id":"scope","state":"failed","reason_code":"unknown","required_masks":{},"actual_masks":{}}],"snapshots":[],"ownership_remaining":false}""")!.AsObject();
        Assert.True(FileAuditResult.Valid(report,config,command));
        report["scopes"]![0]!["required_masks"]!["x"]=1; Assert.False(FileAuditResult.Valid(report,config,command));
        report["scopes"]![0]!["required_masks"]!.AsObject().Clear(); report["command_id"]="old"; Assert.False(FileAuditResult.Valid(report,config,command));
    }

    [Theory]
    [InlineData("share_path_mismatch", true)]
    [InlineData("security_privilege_missing:1300", true)]
    [InlineData("local_groups_unavailable:2221", true)]
    [InlineData("share_read_unavailable:2310", true)]
    [InlineData("directory_open_unavailable:4294967295", true)]
    [InlineData("local_groups_unavailable:4294967296", false)]
    [InlineData("share_path_mismatch:5", false)]
    [InlineData("local_groups_unavailable:02221", false)]
    [InlineData("local_groups_unavailable:0", false)]
    [InlineData("local_groups_unavailable:5\0", false)]
    [InlineData("local_groups_unavailable:5:private", false)]
    [InlineData("unexpected_call:5", false)]
    public void FailureReasonsAcceptOnlyKnownStepsAndBoundedWindowsCodes(string reason, bool expected)
    {
        var config = JsonNode.Parse("""{"policy_revision":"2","source_kind":"server","roots":[{"collection_scope_id":"scope","path":"C:\\data","share_name":"synthetic","important":false,"sacl":{"trustee_sids":["S-1-1-0"],"inherit_files":true,"inherit_directories":true}}]}""")!.AsObject();
        var command = JsonNode.Parse("""{"contract_id":"sli.file-audit.audit-command.v1","command_id":"cmd","action":"check","policy_revision":"2","collection_scope_ids":["scope"]}""")!.AsObject();
        var report = JsonNode.Parse("""{"contract_id":"sli.file-audit.audit-result.v1","command_id":"cmd","policy_revision":"2","action":"check","observed_at_utc":"2026-01-01T00:00:00+00:00","scopes":[{"collection_scope_id":"scope","state":"failed","reason_code":"unknown","required_masks":{},"actual_masks":{}}],"snapshots":[],"ownership_remaining":false}""")!.AsObject();
        report["scopes"]![0]!["reason_code"] = reason;
        Assert.Equal(expected, FileAuditResult.Valid(report, config, command));
    }

    [Fact]
    public void DiagnosticAcceptsOnlyFixedFieldsAndCodesForFailedSingleServerCheck()
    {
        var config = JsonNode.Parse("""{"policy_revision":"2","source_kind":"server","roots":[{"collection_scope_id":"scope","path":"C:\\data","share_name":"synthetic","important":false,"sacl":{"trustee_sids":["S-1-1-0"],"inherit_files":true,"inherit_directories":true}}]}""")!.AsObject();
        var command = JsonNode.Parse("""{"contract_id":"sli.file-audit.audit-command.v1","command_id":"cmd","action":"check","policy_revision":"2","collection_scope_ids":["scope"]}""")!.AsObject();
        var report = JsonNode.Parse("""{"contract_id":"sli.file-audit.audit-result.v1","command_id":"cmd","policy_revision":"2","action":"check","observed_at_utc":"2026-01-01T00:00:00+00:00","scopes":[{"collection_scope_id":"scope","state":"failed","reason_code":"native_unavailable","required_masks":{},"actual_masks":{}}],"snapshots":[],"ownership_remaining":false}""")!.AsObject();
        Assert.True(FileAuditResult.Valid(report, config, command));
        var detail = new JsonObject { ["stage"] = "acl", ["code_kind"] = "win32", ["code"] = 5 };
        report["scopes"]![0]!["read_error"] = detail;
        Assert.True(FileAuditResult.Valid(report, config, command));
        detail["message"] = "private input";
        Assert.False(FileAuditResult.Valid(report, config, command));
        detail.Remove("message");
        detail["code"] = -5;
        Assert.False(FileAuditResult.Valid(report, config, command));
        detail["code"] = 5;
        command["action"] = "apply";
        report["action"] = "apply";
        Assert.False(FileAuditResult.Valid(report, config, command));
    }

    private static JsonObject VerifiedInventory()
    {
        var value=JsonNode.Parse("""{"config":{"policy_revision":"2","source_kind":"workstation","roots":[{"collection_scope_id":"scope","path":"C:\\data","share_name":"","important":false,"sacl":{"trustee_sids":["S-1-1-0"],"inherit_files":true,"inherit_directories":true}}]},"command":{"contract_id":"sli.file-audit.audit-command.v1","command_id":"cmd","action":"check","policy_revision":"2","collection_scope_ids":["scope"]},"report":{"contract_id":"sli.file-audit.audit-result.v1","command_id":"cmd","policy_revision":"2","action":"check","observed_at_utc":"2026-01-01T00:00:00+00:00","scopes":[{"collection_scope_id":"scope","state":"verified","reason_code":"ok","required_masks":{"0cce921d-69ae-11d9-bed3-505054503030":3,"0cce922f-69ae-11d9-bed3-505054503030":1,"0cce9215-69ae-11d9-bed3-505054503030":3},"actual_masks":{"0cce921d-69ae-11d9-bed3-505054503030":3,"0cce922f-69ae-11d9-bed3-505054503030":1,"0cce9215-69ae-11d9-bed3-505054503030":3}}],"snapshots":[{"contract_id":"sli.file-audit.inventory.v1","collection_scope_id":"scope","policy_revision":"2","observed_at_utc":"2026-01-01T00:00:00+00:00","scan_id":"00000000-0000-4000-8000-000000000001","page_number":0,"has_more":false,"completeness":"complete","unread_objects":0,"share":{"name":"","path":"C:\\data","dacl":"","complete":true},"local_groups":{"complete":true,"groups":[]},"objects":[],"snapshot_sha256":"7e724f2946b376e6f925cf779b8ceeee27981fdfa8f97cb6e104fb2a9d6e4afb","snapshot_id":"58a82162-91d8-5e33-be3c-5db0cb55c221"}],"ownership_remaining":false}}""")!.AsObject();
        return value;
    }

    [Theory]
    [InlineData("restore",false,false,true)]
    [InlineData("restore",true,false,false)]
    [InlineData("restore",false,true,false)]
    [InlineData("apply",false,false,false)]
    [InlineData("check",false,false,false)]
    public void VerifiedWithUnreadObjects(string action,bool remaining,bool more,bool accepted)
    {
        var value = VerifiedInventory();
        var command = value["command"]!.AsObject();
        var report = value["report"]!.AsObject();
        command["action"] = action;
        report["action"] = action;
        report["ownership_remaining"] = remaining;
        var snapshot = report["snapshots"]![0]!.AsObject();
        snapshot["unread_objects"] = 1;
        snapshot["completeness"] = "partial";
        snapshot["has_more"] = more;
        snapshot.Remove("snapshot_id");
        snapshot.Remove("snapshot_sha256");
        var hash = Sli.Agent.Protocol.Packets.Digest(snapshot);
        snapshot["snapshot_sha256"] = hash;
        snapshot["snapshot_id"] = Sli.Server.Auth.Lifecycle.Security.AuthAudit.Uuid5("cmd"+hash).ToString();
        Assert.Equal(accepted,FileAuditResult.Valid(report,value["config"]!.AsObject(),command));
    }

    [Fact]
    public void SourceVerifiedInventoryHashAndMasksAreAccepted()
    {
        var value = VerifiedInventory();
        Assert.True(FileAuditResult.Valid(value["report"]!.AsObject(),value["config"]!.AsObject(),value["command"]!.AsObject()));
        value["report"]!["snapshots"]![0]!["snapshot_sha256"]="bad";
        Assert.False(FileAuditResult.Valid(value["report"]!.AsObject(),value["config"]!.AsObject(),value["command"]!.AsObject()));
    }
}

