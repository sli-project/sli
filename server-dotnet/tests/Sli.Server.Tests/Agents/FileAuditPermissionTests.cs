using System.Text.Json.Nodes;
using Sli.Server.Agents.FileAudit;
using Xunit;

namespace Sli.Server.Tests.Agents;
public class FileAuditPermissionTests
{
    private const string Inherited = "D:(A;ID;0x1301bf;;;WD)";
    private const string Explicit = "D:PAI(A;OICI;0x1301bf;;;WD)";

    private static JsonArray Grants(int page, string share, params (string Path, string Dacl)[] entries)
    {
        var config = JsonNode.Parse("""{"roots":[{"collection_scope_id":"files","path":"C:\\Files"}],"service_account_exclusions":[]}""")!.AsObject();
        var snapshot = new JsonObject {
            ["agent_id"]="agent", ["source_instance_id"]="host", ["collection_scope_id"]="files",
            ["snapshot_id"]="snapshot", ["snapshot_sha256"]="hash", ["observed_at_utc"]="2026-12-01T00:00:00Z",
            ["page_number"]=page, ["completeness"]="partial",
            ["share"]=new JsonObject { ["path"]=@"C:\Files", ["dacl"]=share, ["complete"]=true },
            ["local_groups"]=new JsonObject { ["complete"]=true, ["groups"]=new JsonArray() },
            ["objects"]=new JsonArray(entries.Select(e => new JsonObject { ["path"]=e.Path, ["dacl"]=e.Dacl }).ToArray())
        };
        return FileAuditPermissionRules.BroadWriteGrants(snapshot, config);
    }

    [Fact]
    public void Reports_share_once_and_skips_inherited_children()
    {
        var first = Grants(0, Explicit, (@"C:\Files", Explicit), (@"C:\Files\a", Inherited), (@"C:\Files\b", Inherited));
        Assert.Equal(["ntfs","smb"], first.Select(f => f!["details"]!["layer"]!.ToString()).Order());
        Assert.All(first, f => Assert.Equal(@"C:\Files", f!["details"]!["path"]!.ToString()));
        Assert.Empty(Grants(1, Explicit, (@"C:\Files\a", Inherited), (@"C:\Files\b", Inherited)));
    }

    [Theory]
    [InlineData(1, @"C:\Files\folder", Explicit)]
    [InlineData(0, @"c:\FILES", Inherited)]
    public void Reports_explicit_folder_or_inherited_root(int page, string path, string dacl)
    {
        var result = Assert.Single(Grants(page, "D:(A;;FR;;;WD)", (path, dacl)))!;
        Assert.Equal("ntfs", result["details"]!["layer"]!.ToString());
        Assert.Equal(path, result["details"]!["path"]!.ToString());
    }

    [Theory]
    [InlineData("D:(A;;FR;;;WD)(A;ID;FW;;;WD)")]
    [InlineData("D:(A;OICIIO;FW;;;WD)(A;ID;FW;;;WD)")]
    [InlineData("D:(A;;FW;;;WD")]
    [InlineData("D:(A;;FW;;;S-1-5-21-100000001-200000002-300000003-1001)")]
    public void Skips_children_without_explicit_everyone_write(string dacl)
    {
        Assert.Empty(Grants(0, "unparseable", (@"C:\Files\item", dacl)));
    }

    [Fact]
    public void EvaluatesBroadGrantAndRejectsUnknownAce()
    {
        var config=JsonNode.Parse("""{"source_kind":"server","roots":[{"collection_scope_id":"scope:one","path":"C:\\data"}],"service_account_exclusions":[]}""")!.AsObject();
        var snapshot=JsonNode.Parse("""{"agent_id":"a","source_instance_id":"s","collection_scope_id":"scope:one","snapshot_id":"snapshot","snapshot_sha256":"hash","observed_at_utc":"2026-01-01T00:00:00+00:00","completeness":"complete","share":{"path":"C:\\data","dacl":"D:(A;;FR;;;WD)","complete":true},"local_groups":{"complete":true,"groups":[]},"objects":[{"path":"C:\\data\\file","dacl":"D:(A;;FW;;;WD)"}]}""")!.AsObject();
        var findings=FileAuditPermissionRules.Evaluate(snapshot,config,new JsonObject());
        Assert.Single(findings);
        Assert.Equal("file-audit.broad-write", findings[0]!["rule_code"]!.GetValue<string>());
        Assert.Equal("62b29d0fdef5b22426d73cfca1af8479e7c0ef59ecc3d4c0e6de65cf840e726b", findings[0]!["result_id"]!.GetValue<string>());
        Assert.Null(findings[0]!["details"]!["effective_smb_mask"]);
        snapshot["objects"]![0]!["dacl"]="D:(XA;;FA;;;WD;(condition))";
        findings=FileAuditPermissionRules.Evaluate(snapshot,config,new JsonObject());
        Assert.Single(findings);
        Assert.Equal("unsupported_descriptor",findings[0]!["details"]!["reason"]!.GetValue<string>());
    }
}

