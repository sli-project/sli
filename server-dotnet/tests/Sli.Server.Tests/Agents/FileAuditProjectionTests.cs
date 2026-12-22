using System.Reflection;
using System.Text.Json.Nodes;
using Sli.Server.Agents.FileAudit;
using Xunit;

namespace Sli.Server.Tests.Agents;

public class FileAuditProjectionTests
{
    private static Type Projection => typeof(Sli.Server.Agents.Ingress.AgentFileAuditValidator).Assembly.GetType("Sli.Server.Agents.FileAudit.FileAuditEvidence")!;
    [Fact]
    public void NativeFactsPreserveBoundsAndOutcomeWithoutUnreviewedFields()
    {
        Assert.NotNull(Projection);
        var row = JsonNode.Parse("{\"channel\":\"Security\",\"provider_name\":\"Microsoft-Windows-Security-Auditing\",\"event_id\":4670,\"keywords\":\"0x8020000000000000\"}")!.AsObject();
        var data = new JsonObject { ["OldSd"]="D:(A;;FR;;;SY)", ["NewSd"]="D:(A;;FA;;;SY)", ["AccessMask"]="0x2", ["ProcessId"]="0xffffffffffffffff", ["ObjectName"]=new string('a',4097), ["Unreviewed"]="secret" };
        var facts=(JsonObject)Projection.GetMethod("NativeFacts")!.Invoke(null,[row,data])!;
        Assert.Equal("success",facts["outcome"]!.GetValue<string>());
        Assert.Equal(2UL,facts["access_mask"]!.GetValue<ulong>());
        Assert.Equal(ulong.MaxValue,facts["server_process_id"]!.GetValue<ulong>());
        Assert.Null(facts["object_name"]); Assert.Null(facts["Unreviewed"]);
        Assert.Equal("D:(A;;FR;;;SY)",facts["old_sd"]!.GetValue<string>());
        row["provider_name"]="unknown";
        Assert.Empty((JsonObject)Projection.GetMethod("NativeFacts")!.Invoke(null,[row,data])!);
    }
    [Fact]
    public void IdentityUsesPythonAsciiJsonAndIgnoresEventVersion()
    {
        Assert.NotNull(Projection);
        var method=Projection.GetMethod("EvidenceKey")!;
        var args=new object[]{"00000000-0000-4000-8000-000000000001","хост","gen",42L,4663,0};
        var first=(string)method.Invoke(null,args)!;
        args[5]=1;
        Assert.Equal(first,method.Invoke(null,args));
        Assert.Equal("c97ca2ce8b83a9fcd7f8e211ea4270035bfe8acddd5c776ab3406d20fef14034",first);
    }
    [Fact]
    public void ObservationPreservesSourcePathFactsAndEvidence()
    {
        var dir=new FileInfo(typeof(FileAuditProjectionTests).Assembly.Location).Directory;
        while(dir is not null && !File.Exists(Path.Combine(dir.FullName,"agent-dotnet","tests","vectors","file-audit-scenarios.json"))) dir=dir.Parent;
        Assert.NotNull(dir);
        var vectors=JsonNode.Parse(File.ReadAllText(Path.Combine(dir.FullName,"agent-dotnet","tests","vectors","file-audit-scenarios.json")))!.AsArray();
        var fixture=vectors.OfType<JsonObject>().Single(x=>x["name"]!.GetValue<string>()=="events-restart-filter");
        var packet=JsonNode.Parse(fixture["steps"]![0]!["payload_canonical"]!.GetValue<string>())!.AsObject();
        var row=packet["records"]![0]!["payload"]!.AsObject();
        var policy=Sli.Agent.Core.FileAuditPolicy.Parse(fixture["config"]!.AsObject());
        var type=typeof(Sli.Server.Agents.Ingress.AgentFileAuditValidator).Assembly.GetType("Sli.Server.Agents.FileAudit.FileAuditObservation")!;
        var host=fixture["host_id"]!.GetValue<string>();
        var result=(JsonObject)type.GetMethod("Build")!.Invoke(null,[row,policy,"00000000-0000-4000-8000-000000000001",host,"synthetic-generation","1","agent-workstation-event:test:1"])!;
        Assert.Equal("C:\\synthetic\\item",result["path"]!.GetValue<string>());
        Assert.Equal("scope:one",result["scopes"]![0]!["collection_scope_id"]!.GetValue<string>());
        Assert.Equal(65536UL,result["facts"]!["access_mask"]!.GetValue<ulong>());
        Assert.Equal("2026-10-07T00:00:00.123456+00:00",result["observed_at"]!.GetValue<string>());
        Assert.Equal("agent-workstation-event:test:1",result["core_evidence_ref"]!.GetValue<string>());
        var correlation=type.Assembly.GetType("Sli.Server.Agents.FileAudit.FileAuditCorrelation")!;
        var actions=(JsonArray)correlation.GetMethod("ProjectActions")!.Invoke(null,[result,new JsonArray(),"unknown"])!;
        Assert.Equal("delete_right",actions[0]!["operation"]!.GetValue<string>());
        Assert.Equal("partial",actions[0]!["correlation_state"]!.GetValue<string>());
    }
    private static JsonObject Item(int record,int id,string? path,ulong mask=0x10000) => new() {
        ["evidence_key"]=$"e{record}",["core_evidence_ref"]=$"r{record}",["agent_id"]="a",["source_instance_id"]="h",["generation"]="g",["policy_revision"]="1",
        ["record_id"]=record,["event_id"]=id,["observed_at"]=$"2026-10-07T00:00:{record:00}+00:00",["path"]=path,["excluded"]=false,
        ["scopes"]=new JsonArray(new JsonObject { ["collection_scope_id"]="scope",["share_name"]="",["important"]=true }),
        ["facts"]=new JsonObject { ["outcome"]="success",["subject_user_sid"]="S-1-1-0",["logon_id_numeric"]=16,["server_process_id"]=8,["handle_id"]=68,["access_mask"]=mask } };

    [Theory]
    [InlineData("file", "file")]
    [InlineData("directory", "directory")]
    [InlineData(null, "unknown")]
    public void WriteUsesSignedKindFromItsOpenUntilTheHandleIsClosed(string? signedKind, string expected)
    {
        const string path = @"C:\synthetic\item";
        var open = Item(1,4656,path,0x120196);
        if (signedKind is not null) open["signed_object_kind"] = signedKind;
        var write = Item(3,4663,path,0x6);
        var typed = Assert.Single(FileAuditCorrelation.ProjectActions(write,new JsonArray(open.DeepClone())))!;
        Assert.Equal(expected,typed["object_type"]!.ToString());
        Assert.Contains(typed["evidence"]!.AsArray(), edge => edge!["evidence_key"]!.ToString()=="e1");

        var close = Item(2,4658,null);
        var afterClose = Assert.Single(FileAuditCorrelation.ProjectActions(write,new JsonArray(open.DeepClone(),close)))!;
        Assert.Equal("unknown",afterClose["object_type"]!.ToString());
    }

    [Fact]
    public void DeleteAndRenameRequireLiveUnambiguousHandleEvidence()
    {
        var type=typeof(Sli.Server.Agents.Ingress.AgentFileAuditValidator).Assembly.GetType("Sli.Server.Agents.FileAudit.FileAuditCorrelation")!;
        var project=type.GetMethod("ProjectActions")!;
        JsonArray Run(JsonObject item,params JsonObject[] prior)=>(JsonArray)project.Invoke(null,[item,new JsonArray(prior.Select(x=>x.DeepClone()).ToArray()),"unknown"])!;
        var open=Item(1,4656,"C:\\synthetic\\old"); var previous=Item(2,4663,"C:\\synthetic\\old");
        var deletion=Run(Item(3,4660,null),open,previous);
        Assert.Equal("delete",deletion[0]!["operation"]!.GetValue<string>());
        Assert.Equal("C:\\synthetic\\old",deletion[0]!["path"]!.GetValue<string>());
        Assert.Equal("handle_context",deletion[0]!["evidence"]![1]!["role"]!.GetValue<string>());
        var renamed=Run(Item(3,4663,"C:\\synthetic\\new",0x80),open,previous);
        Assert.Equal("rename",renamed[0]!["operation"]!.GetValue<string>());
        Assert.Equal(3,renamed[0]!["evidence"]!.AsArray().Count);
        Assert.Empty(Run(open));
        var write=Assert.Single(Run(Item(2,4663,"C:\\synthetic\\old",2),open))!;
        Assert.Equal("write",write["operation"]!.GetValue<string>());
        Assert.Contains(write["evidence"]!.AsArray(), edge => edge!["evidence_key"]!.GetValue<string>()=="e1");
        var denied = open.DeepClone().AsObject();
        denied["facts"]!["outcome"]="failure";
        Assert.Equal("failure",Assert.Single(Run(denied))!["outcome"]!.GetValue<string>());
        var conflicting=Item(2,4663,"C:\\synthetic\\other");
        Assert.Empty(Run(Item(3,4660,null),open,conflicting));
        var close=Item(2,4658,null);
        Assert.Empty(Run(Item(3,4660,null),open,close));
        Assert.Empty(Run(Item(4,4663,"C:\\synthetic\\new",0x80),open,previous,Item(3,4658,null)));
    }

    [Theory]
    [InlineData(4663, 68)]
    [InlineData(4656, 69)]
    public void RenamePairsNativeDeleteWithImmediateDestination(int eventId, int handle)
    {
        const string oldPath = @"C:\synthetic\doc-001.txt";
        var previous = Item(1,4663,oldPath);
        var target = Item(2,eventId,oldPath+".locked",0x80);
        target["observed_at"] = "2026-10-07T00:00:01.003+00:00";
        target["facts"]!["handle_id"] = handle;
        var action = Assert.Single(FileAuditCorrelation.ProjectActions(target,new JsonArray(previous.DeepClone()),"file"))!;
        Assert.Equal("rename",action["operation"]!.ToString());
        Assert.Equal(oldPath+".locked",action["path"]!.ToString());
        Assert.Equal(oldPath,action["old_path"]!.ToString());
        Assert.Contains(action["evidence"]!.AsArray(), edge => edge!["evidence_key"]!.ToString()=="e1");

        var unrelated = target.DeepClone().AsObject();
        unrelated["path"] = @"C:\synthetic\other.txt";
        unrelated["facts"]!["handle_id"] = 69;
        Assert.DoesNotContain(FileAuditCorrelation.ProjectActions(unrelated,new JsonArray(previous.DeepClone()),"file"),
            row => row!["operation"]!.ToString()=="rename");
    }

    [Fact]
    public void Mass_changes_use_only_existing_paths_when_the_share_scan_is_complete()
    {
        var config = JsonNode.Parse("""
            {"roots":[{"collection_scope_id":"scope","path":"C:\\synthetic","important":true}],
             "service_account_exclusions":[],"mass_operation_files":100,"mass_operation_seconds":300}
            """)!.AsObject();
        var calendar = JsonNode.Parse("""
            {"timezone":"UTC","weekdays":[0,1,2,3,4],"start":"09:00","end":"17:00","excluded_dates":[],"exceptions":[]}
            """)!.AsObject();
        var paths = new JsonArray();
        var crawl = new JsonObject { ["complete"]=true, ["paths"]=paths };
        var scans = new Dictionary<string,JsonObject> { ["scope"]=crawl };
        for (int i=0; i<=200; i++)
            paths.Add(new JsonObject { ["path"]=$@"c:\synthetic\файл{i}", ["snapshot_id"]="page",
                ["object_type"]=i==200 ? "directory" : "file" });

        var actions = new JsonArray();
        void Add(string op, int count, int start=0, string kind="file")
        {
            for (int i=start; i<start+count; i++)
            {
                var path = $"C:/synthetic/ФАЙЛ{i}";
                actions.Add(new JsonObject {
                    ["action_id"]=$"{op}-{i}", ["agent_id"]="a", ["source_instance_id"]="h",
                    ["collection_scope_id"]="scope", ["subject_sid"]="S-1-1-0", ["operation"]=op,
                    ["outcome"]="success", ["evidence"]=new JsonArray("e"), ["object_type"]=kind,
                    ["correlation_state"]=op=="delete_right" ? "partial" : "complete",
                    ["path"]=op=="rename" ? path+".moved" : path, ["old_path"]=op=="rename" ? path : null,
                    ["observed_at"]="2026-10-07T00:00:00+00:00" });
            }
        }
        (JsonArray Results,int DistinctFiles,bool MissingKinds) Run(bool use=true,bool night=false) =>
            FileAuditActivityRules.Evaluate(actions,config,"a","h",[],night ? calendar : null,use ? scans : null);
        JsonNode Check(string code,int count)
        {
            var result = Assert.Single(Run().Results)!;
            Assert.Equal("file-audit.mass-"+code,result["rule_code"]!.ToString());
            Assert.Equal(count,result["details"]!["distinct_files"]!.GetValue<int>());
            return result;
        }

        Add("write",99);
        Add("write",1,200);
        foreach (bool complete in new[] { false, true })
        {
            crawl["complete"]=complete;
            actions[^1]!["object_type"]="file";
            Check("write",100);
            actions[^1]!["object_type"]="unknown";
            var unknown = Run();
            Assert.Equal(99,unknown.DistinctFiles);
            Assert.Empty(unknown.Results);
        }
        actions.Clear();
        Add("write",150,300);
        Assert.Empty(Run().Results);
        Assert.False(Run().MissingKinds);
        Assert.Equal(150,Run(false).DistinctFiles);
        Assert.Single(Run(false).Results);
        crawl["complete"]=false;
        Check("write",150);
        crawl["complete"]=true;
        Add("write",99);
        Assert.Empty(Run().Results);
        Add("write",1,99);
        var ids = Check("write",100)["action_ids"]!.AsArray();
        Assert.Equal(Enumerable.Range(0,100).Select(i=>$"write-{i}").Order(StringComparer.Ordinal),ids.Select(id=>id!.ToString()));
        Add("write",20,100);
        Check("write",120);

        foreach (var pair in new[]{"delete","rename"})
        {
            actions.Clear();
            Add("delete_right",150,kind:"unknown");
            Assert.Equal("page",Assert.Single(Check("write",150)["snapshot_ids"]!.AsArray())!.ToString());
            Assert.Single(Run(night:true).Results);
            Add(pair,150);
            Check(pair=="delete" ? "delete" : "write",150);
        }
        actions.Clear();
        Add("delete_right",150,300,"unknown");
        Assert.False(Run().MissingKinds);
        crawl["complete"]=false;
        Assert.True(Run().MissingKinds);
        Assert.True(Run(false).MissingKinds);
        Assert.Empty(Run().Results);
        Assert.Empty(Run(false).Results);
        actions.Clear();
        Add("delete_right",100,kind:"unknown");
        Add("delete_right",1,200,"unknown");
        Check("write",100);
        config["service_account_exclusions"] = new JsonArray("S-1-1-0");
        Assert.Empty(Run().Results);
        config["service_account_exclusions"] = new JsonArray();
        crawl["complete"]=true;
        actions.Clear();
        Add("read",200);
        Check("read",200);
        Assert.True(JsonNode.DeepEquals(Run(false,true).Results,Run(true,true).Results));
        actions.Clear();
        Add("write",1,kind:"unknown");
        Assert.True(JsonNode.DeepEquals(Run(false,true).Results,Run(true,true).Results));
        Assert.Empty(FileAuditActivityRules.LookupScopes(actions,100,300));
        Add("write",99,1);
        Assert.Single(FileAuditActivityRules.LookupScopes(actions,100,300));
        actions[^1]!["observed_at"]="2026-10-07T00:05:01+00:00";
        Assert.Empty(FileAuditActivityRules.LookupScopes(actions,100,300));
    }

    [Fact]
    public void MassWriteRuleRequiresEvidenceAndDistinctFiles()
    {
        var config=JsonNode.Parse("{\"roots\":[{\"collection_scope_id\":\"scope\",\"path\":\"C:\\\\synthetic\",\"important\":true}],\"service_account_exclusions\":[],\"mass_operation_files\":2,\"mass_operation_seconds\":300}")!.AsObject();
        JsonObject Action(string id,string path)=>new() { ["action_id"]=id,["agent_id"]="a",["source_instance_id"]="h",["collection_scope_id"]="scope",["subject_sid"]="S-1-1-0",["operation"]="write",["outcome"]="success",["evidence"]=new JsonArray("e"),["path"]=path,["object_type"]="file",["correlation_state"]="complete",["observed_at"]="2026-10-07T00:00:00+00:00" };
        var actions=new JsonArray(Action("one","C:\\synthetic\\one"),Action("two","C:\\synthetic\\two"));
        var result=FileAuditActivityRules.Evaluate(actions,config,"a","h",[],null).Results;
        Assert.Single(result);
        Assert.Equal("file-audit.mass-write",result[0]!["rule_code"]!.GetValue<string>());
        Assert.Equal(2,result[0]!["details"]!["distinct_files"]!.GetValue<int>());
        var renamed=Action("rename",@"C:\synthetic\one.locked");
        renamed["operation"]="rename";
        renamed["old_path"]=@"C:\synthetic\one";
        var deleted=Action("delete",@"C:\synthetic\two");
        deleted["operation"]="delete";
        var mixed=new JsonArray(actions[0]!.DeepClone(),renamed,deleted);
        var mixedResult=Assert.Single(FileAuditActivityRules.Evaluate(mixed,config,"a","h",[],null).Results)!;
        Assert.Equal(2,mixedResult["details"]!["distinct_files"]!.GetValue<int>());
        Assert.Equal(3,mixedResult["action_ids"]!.AsArray().Count);
        var calendar=JsonNode.Parse("{\"timezone\":\"UTC\",\"weekdays\":[0,1,2,3,4],\"start\":\"09:00\",\"end\":\"17:00\",\"excluded_dates\":[],\"exceptions\":[]}")!.AsObject();
        var outside=FileAuditActivityRules.Evaluate(actions,config,"a","h",[],calendar).Results;
        Assert.Equal(2,outside.OfType<JsonObject>().Count(x=>x["rule_code"]!.GetValue<string>()=="file-audit.out-of-hours"));
    }    [Fact]
    public void Stand_shaped_bursts_distinguish_signed_file_kind_from_missing_kind_after_rename()
    {
        const string root = @"C:\SLI-Lab-Files\Обмен";
        var config = new JsonObject
        {
            ["roots"] = new JsonArray(new JsonObject { ["collection_scope_id"] = "scope", ["path"] = root, ["important"] = false }),
            ["service_account_exclusions"] = new JsonArray(),
            ["mass_operation_files"] = 100, ["mass_operation_seconds"] = 300,
        };
        JsonArray Burst(string name, string start, string end, bool signed)
        {
            var actions = new JsonArray();
            for (int index = 1; index <= 110; index++)
            {
                string path = $@"{root}\{name}\doc-{index:000}.txt";
                int record = 27774020 - (110 - index) * 4;
                var open = Item(record, 4656, path, 0x2);
                open["observed_at"] = start;
                if (signed) open["signed_object_kind"] = "file";
                var first = Item(record + 1, 4663, path, 0x2);
                first["observed_at"] = start;
                var last = Item(record + 2, 4663, path, 0x2);
                last["observed_at"] = end;
                var right = Item(record + 3, 4663, path, 0x10000);
                right["observed_at"] = end;
                var prior = new JsonArray(open, first, last, right);
                foreach (var item in new[] { first, last, right })
                    foreach (var action in FileAuditCorrelation.ProjectActions(item, prior))
                        actions.Add(action!.DeepClone());
            }
            return actions;
        }

        var earlier = Burst("burst-20261128-065249", "2026-11-28T10:52:49+04:00", "2026-11-28T10:52:49+04:00", signed: true);
        var later = Burst("burst-20261128-101623", "2026-11-28T14:16:23+04:00", "2026-11-28T14:16:44+04:00", signed: false);
        Assert.Equal(330, later.Count);
        Assert.All(later, action => Assert.Equal("unknown", action!["object_type"]!.ToString()));
        var unknown = FileAuditActivityRules.Evaluate(later, config, "a", "h", [], null);
        Assert.True(unknown.MissingKinds);
        Assert.Empty(unknown.Results);
        var retained = Assert.Single(FileAuditActivityRules.Evaluate(earlier, config, "a", "h", [], null).Results)!;
        Assert.Equal(110, retained["details"]!["distinct_files"]!.GetValue<int>());

        const string oldPath = root + @"\burst-20261128-101623\doc-110.txt";
        var sourceOpen = Item(27774020, 4656, oldPath);
        sourceOpen["observed_at"] = "2026-11-28T14:16:43+04:00";
        sourceOpen["signed_object_kind"] = "file";
        var sourceRight = Item(27774021, 4663, oldPath);
        sourceRight["observed_at"] = "2026-11-28T14:16:44+04:00";
        var destination = Item(27774022, 4656, oldPath + ".locked", 0x80);
        destination["observed_at"] = "2026-11-28T14:16:44.003+04:00";
        destination["facts"]!["handle_id"] = 69;
        var renamed = Assert.Single(FileAuditCorrelation.ProjectActions(destination, new JsonArray(sourceOpen, sourceRight)))!;
        Assert.Equal("rename", renamed["operation"]!.ToString());
        Assert.Equal("file", renamed["object_type"]!.ToString());
        Assert.Equal(oldPath, renamed["old_path"]!.ToString());
    }

    [Fact]
    public void CalendarAcceptsPythonIsoWeekAndTruncatesFractionalMicroseconds()
    {
        var type=typeof(Sli.Server.Agents.Ingress.AgentFileAuditValidator).Assembly.GetType("Sli.Server.Agents.FileAudit.WorkingTime")!;
        var calendar=JsonNode.Parse("{\"timezone\":\"UTC\",\"weekdays\":[0,1,2,3,4],\"start\":\"09:00\",\"end\":\"17:00\",\"excluded_dates\":[],\"exceptions\":[{\"subject_sid\":\"S-1-1-0\",\"start_utc\":\"2026-W44-7T02:00:00.0000009+00:00:00\",\"end_utc\":\"20261101T030000+000000\",\"reason\":\"synthetic\"}]}")!.AsObject();
        var zone=type.GetMethod("Validate")!.Invoke(null,[calendar]); Assert.NotNull(zone);
        object?[] args=["2026-11-01T02:00:00+00:00","S-1-1-0",calendar,zone,null];
        Assert.False((bool)type.GetMethod("Outside")!.Invoke(null,args)!);
        calendar["exceptions"]![0]!["start_utc"]="2026-W44-7T00:00:00+00:00:00";
        Assert.NotNull(type.GetMethod("Validate")!.Invoke(null,[calendar]));
        calendar["exceptions"]![0]!["start_utc"]="2026-11-01T00:00:00";
        Assert.Throws<System.Reflection.TargetInvocationException>(()=>type.GetMethod("Validate")!.Invoke(null,[calendar]));
        calendar["exceptions"]![0]!["start_utc"]="2026-11-01T00:00:00+01:00";
        Assert.Throws<System.Reflection.TargetInvocationException>(()=>type.GetMethod("Validate")!.Invoke(null,[calendar]));
    }
    [Theory]
    [InlineData("0x١",1UL)]
    [InlineData("٠x١",1UL)]
    [InlineData("0x_١f",31UL)]
    [InlineData("0b١٠",2UL)]
    [InlineData("0o٧",7UL)]
    public void PythonBaseZeroAcceptsUnicodeDecimalDigitsAfterPrefixes(string value,ulong expected)
    {
        var row=JsonNode.Parse("{\"channel\":\"Security\",\"provider_name\":\"Microsoft-Windows-Security-Auditing\",\"event_id\":4663,\"keywords\":\"0x8020000000000000\"}")!.AsObject();
        var facts=(JsonObject)Projection.GetMethod("NativeFacts")!.Invoke(null,[row,new JsonObject { ["AccessMask"]=value }])!;
        Assert.Equal(expected,facts["access_mask"]!.GetValue<ulong>());
        var ingress=typeof(Sli.Server.Agents.Ingress.AgentFileAuditValidator).Assembly.GetType("Sli.Server.Agents.Ingress.AgentFileAuditEvents")!;
        Assert.True((bool)ingress.GetMethod("PositiveNumber",BindingFlags.NonPublic|BindingFlags.Static)!.Invoke(null,[value])!);
        if(expected==1) {
            var observation=Item(1,4663,"C:\\synthetic\\item",1); observation["facts"]=facts.DeepClone();
            var correlation=ingress.Assembly.GetType("Sli.Server.Agents.FileAudit.FileAuditCorrelation")!;
            var actions=(JsonArray)correlation.GetMethod("ProjectActions")!.Invoke(null,[observation,new JsonArray(),"unknown"])!;
            Assert.Equal("read",actions[0]!["operation"]!.GetValue<string>());
        }
    }
    [Theory]
    [InlineData("0x__١")]
    [InlineData("0b٢")]
    [InlineData("0x١_")]
    [InlineData("0x_١_")]
    public void PythonBaseZeroRejectsInvalidPrefixGrammar(string value)
    {
        var row=JsonNode.Parse("{\"channel\":\"Security\",\"provider_name\":\"Microsoft-Windows-Security-Auditing\",\"event_id\":4663}")!.AsObject();
        var facts=(JsonObject)Projection.GetMethod("NativeFacts")!.Invoke(null,[row,new JsonObject { ["AccessMask"]=value }])!;
        Assert.Null(facts["access_mask"]);
    }}
