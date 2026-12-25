using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Windows;
using Sli.Agent.Tests.Support;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class FileAuditManagerTests(Xunit.Abstractions.ITestOutputHelper output) : IDisposable
{
    [Fact]
    public void RestoreWithUnownedUnreadableDirectory()
    {
        var api = new FakeFileApi(_dir) { ChildNames = ["private"], DeniedName = "private" };
        var manager = new FileAuditManager(_dir, _files, api);
        var report = manager.Reconcile(Policy(Request("restore")), new FakeAudit(), Helpers.Now).Report!;
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        var snapshot = Assert.Single(report["snapshots"]!.AsArray())!;
        Assert.False(snapshot["has_more"]!.GetValue<bool>());
        Assert.Equal(1, snapshot["unread_objects"]!.GetValue<int>());
        Assert.Equal("partial", snapshot["completeness"]!.ToString());
        Assert.Equal("verified", report["scopes"]![0]!["state"]!.ToString());
    }

    [Fact]
    public void RestoreAfterFileCreatedUnderAuditedRoot()
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        var manager = new FileAuditManager(_dir, _files, api);
        var applied = manager.Reconcile(Policy(Request()), new FakeAudit(), Helpers.Now).Report!;
        Assert.Equal("verified", applied["scopes"]![0]!["state"]!.ToString());
        manager.Acknowledge(applied);

        var folder = api.Add(Root+@"\new");
        var file = api.Add(Root+@"\new\new.txt",true);
        var restored = manager.Reconcile(Policy(Request("restore", "off")), new FakeAudit(), Helpers.Now.AddMinutes(1)).Report!;
        Assert.Equal("ok", restored["scopes"]![0]!["reason_code"]!.ToString());
        Assert.Equal("verified", restored["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:old",folder.Row["sacl"]!.ToString());
        Assert.Equal("S:old",file.Row["sacl"]!.ToString());
        Assert.False(restored["ownership_remaining"]!.GetValue<bool>());
    }

    private const string Root = @"C:\synthetic";

    private JsonObject Step(FakeFileApi api, JsonObject request, Func<TimeSpan>? clock = null)
    {
        var manager = new FileAuditManager(_dir,_files,api,clock);
        var report = manager.Reconcile(Policy(request),new FakeAudit(),Helpers.Now).Report!;
        manager.Acknowledge(report);
        return report;
    }

    [Fact]
    public void ChildCreatedBetweenRestoreCallsIsCleanedAndProtectedListsStayIntact()
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        api.Add(Root+@"\parent");
        Step(api,Request());
        var off = Request("restore","off");
        var first = Step(api,off,()=>TimeSpan.FromSeconds(api.Writes >= 3 ? 60 : 0));
        Assert.Equal("restore_incomplete",first["scopes"]![0]!["reason_code"]!.ToString());
        Assert.Equal("S:old",api.Object.Row["sacl"]!.ToString());
        var late = api.Add(Root+@"\parent\late",true);
        Assert.Equal("S:old+ID",late.Row["sacl"]!.ToString());
        var protectedFolder = api.Add(Root+@"\parent\protected");
        protectedFolder.Row["sacl_protected"]=true;
        var before = protectedFolder.Row.DeepClone();
        Assert.Equal("restore_required",Step(api,Request("apply","retry"))["scopes"]![0]!["reason_code"]!.ToString());
        Assert.Equal("verified",Step(api,off)["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:old",late.Row["sacl"]!.ToString());
        Assert.True(JsonNode.DeepEquals(before,protectedFolder.Row));
    }

    [Theory]
    [InlineData(1,2)]
    [InlineData(12,25)]
    public void ParentBeforeChild(int branches,int depth)
    {
        var api = new FakeFileApi(_dir) { Persistent = true };
        for (int b=0;b<branches;b++)
        {
            string path = Root;
            for (int d=0;d<depth;d++) api.Add(path += "\\a"+b);
            api.Add(path+@"\note.txt",true);
        }
        if (depth == 2) api.Add(Root+@"\c");
        foreach (var action in new[] {"apply","restore"})
        {
            JsonObject report;
            do
            {
                report = Step(api,Request(action,action));
                Assert.NotEqual("blocked",report["scopes"]![0]!["state"]!.ToString());
            }
            while (report["snapshots"]![0]!["has_more"]!.GetValue<bool>());
            Assert.Equal("verified",report["scopes"]![0]!["state"]!.ToString());
        }
        Assert.All(api.Nodes.Values,node => Assert.Equal("S:old",node.Row["sacl"]!.ToString()));
        Assert.Empty(Records());
    }

    [Theory]
    [InlineData(10000)]
    [InlineData(12000)]
    public void LargeRestoreResumesAfterRestart(int count)
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        Step(api,Request());
        var path = Path.Combine(_dir,"state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(path))!;
        // Start from an applied journal so this measures only switching off.
        for (int i=1;i<count;i++)
        {
            var name = Root+"\\f"+i;
            var node = api.Add(name,true);
            node.Row["sacl"]="S:old+ours+ID";
            var record = state["objects"]![Root]!.DeepClone();
            record["applied"]="S:old+ours+ID";
            state["objects"]![name]=record;
        }
        _files.WriteAtomic(path,CanonicalJson.ToBytes(state));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var calls = 0;
        JsonObject report;
        do
        {
            var ticks = 0;
            report = Step(api,Request("restore","off"),()=>TimeSpan.FromMilliseconds(10L*ticks++));
            if (++calls == 1) Assert.True(report["ownership_remaining"]!.GetValue<bool>());
            Assert.True(calls < 300);
        } while (report["scopes"]![0]!["state"]!.ToString() == "partial");
        output.WriteLine($"{count} objects, {calls} calls including acknowledgements: {watch.Elapsed.TotalSeconds:F3} seconds");
        Assert.Equal("verified",report["scopes"]![0]!["state"]!.ToString());
        Assert.Empty(Records());
        Assert.All(api.Nodes.Values,node=>Assert.Equal("S:old",node.Row["sacl"]!.ToString()));
    }

    [Fact]
    public void DeletedReplacedAndTemporarilyDeniedChildrenDoNotBlockSiblings()
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        foreach (var name in new[]{"a","b","c","d","e"}) api.Add(Root+"\\"+name);
        Step(api,Request());
        api.Nodes.Remove(Root+@"\a");
        api.Nodes[Root+@"\c"].Row["object_id"]="replacement";
        api.Nodes[Root+@"\c"].Row["sacl"]="S:foreign";
        api.Opening = path =>
        {
            if (path == Root+@"\b") api.Nodes.Remove(path);
            if (path == Root+@"\d") { api.Opening=null; throw new UnauthorizedAccessException(); }
        };
        var off = Request("restore","off");
        Assert.Equal("restore_incomplete",Step(api,off)["scopes"]![0]!["reason_code"]!.ToString());
        Assert.Equal(Root+@"\d",Assert.Single(Records()).Key);
        Assert.Equal("S:old",api.Nodes[Root+@"\e"].Row["sacl"]!.ToString());
        Assert.Equal("verified",Step(api,off)["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:foreign",api.Nodes[Root+@"\c"].Row["sacl"]!.ToString());
        Assert.Empty(Records());
    }

    [Fact]
    public void AForeignChildWithOurInheritedCopyIsCleanedWithoutAcceptance()
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        api.Add(Root+@"\a");
        var child = api.Add(Root+@"\a\b");
        var sibling = api.Add(Root+@"\c");
        Step(api,Request());
        child.Row["sacl"]="S:foreign+ID";
        Assert.Equal("verified",Step(api,Request("restore","off"))["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:foreign",child.Row["sacl"]!.ToString());
        Assert.Equal("S:old",sibling.Row["sacl"]!.ToString());
        Assert.Empty(Records());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OldRefusedRestoreFinishes(bool conflict)
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        var child = api.Add(Root+@"\a");
        api.Add(Root+@"\gone");
        Step(api,Request());
        var path = Path.Combine(_dir,"state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(path))!;
        state["scan_command"]="off";
        state["completed_at"]=null;
        state["walks"]!["scope:one"]!["done"]=false;
        state["walks"]!["scope:one"]!["stack"]=new JsonArray(new JsonArray(Root,0));
        api.Nodes.Remove(Root+@"\gone");
        if (conflict)
        {
            api.Object.Row["sacl"]="S:old";
            state["objects"]!.AsObject().Remove(Root);
            child.Row["sacl"]="S:old+ID";
            foreach (var pair in state["objects"]!.AsObject()) pair.Value!["phase"]="conflict";
        }
        _files.WriteAtomic(path,CanonicalJson.ToBytes(state));
        Assert.Equal("verified",Step(api,Request("restore","off"))["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:old",child.Row["sacl"]!.ToString());
        Assert.Empty(Records());
    }

    [Fact]
    public void NativeCleanupKeepsExplicitAndUnrelatedInheritedAuditEntries()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string ours = "(AU;OICISA;FR;;;WD)";
        const string inherited = "(AU;OICIIDSA;FR;;;WD)";
        const string other = "(AU;OICIIDFA;FR;;;SY)";
        const string keep = "S:AI"+ours+other;
        const string file = "S:AI(AU;IDSA;FR;;;WD)";
        Assert.Equal(file,NativeFileAuditApi.RemoveInherited(file,"S:","S:(AU;CISA;FR;;;WD)","S:AI",false));
        Assert.Equal("S:AI",NativeFileAuditApi.RemoveInherited(file,"S:","S:"+ours,"S:AI",false));
        Assert.Equal(keep,NativeFileAuditApi.RemoveInherited(keep+inherited,"S:","S:"+ours,"S:AI"+ours,true));
        Assert.Equal(keep+inherited,NativeFileAuditApi.RemoveInherited(keep+inherited,"S:","S:"+ours,keep+inherited,true));
        Assert.Equal(keep+inherited,NativeFileAuditApi.RemoveInherited(keep+inherited,"S:"+ours,"S:"+ours,"S:AI",true));
    }

    [Theory]
    [InlineData(false,false)]
    [InlineData(true,false)]
    [InlineData(false,true)]
    public void OldStateWithoutRootNeverTakesAFileAsTheModel(bool journaledDirectory,bool savedFromFile)
    {
        var api = new FakeFileApi(_dir) { Persistent=true, Sddl=true };
        api.Object.Row["sacl"]="S:AI";
        Step(api,Request());
        var old = new List<string> { Root+@"\1.txt" };
        api.Add(old[0],true);
        if (journaledDirectory) { old.Add(Root+@"\a"); api.Add(old[^1]); }
        var path = Path.Combine(_dir,"state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(path))!;
        foreach (var name in old)
        {
            var record = state["objects"]![Root]!.DeepClone();
            record["previous"]="S:AI";
            record["applied"]=api.Nodes[name].Row["sacl"]!.ToString();
            record["phase"]="conflict";
            state["objects"]![name]=record;
        }
        state["objects"]!.AsObject().Remove(Root);
        if (savedFromFile)
            state["restore_sources"]=new JsonObject { [Root]=new JsonObject { ["previous"]="S:AI",
                ["applied"]=api.Nodes[old[0]].Row["sacl"]!.ToString() } };
        _files.WriteAtomic(path,CanonicalJson.ToBytes(state));
        var folder = api.Add(Root+@"\b");
        var file = api.Add(Root+@"\b\new.txt",true);
        Assert.Contains("ID",folder.Row["sacl"]!.ToString());
        api.Object.Row["sacl"]="S:AI";

        var off = Request("restore","off");
        Assert.Equal("verified",Step(api,off)["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:AI",folder.Row["sacl"]!.ToString());
        Assert.Equal("S:AI",file.Row["sacl"]!.ToString());
        Assert.All(api.Nodes.Values,node => Assert.Equal("S:AI",node.Row["sacl"]!.ToString()));
        Assert.Empty(Records());
    }

    [Fact]
    public void ConflictRecordThatAlreadyMatchesIsFinishedWithoutWritingOrAccepting()
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        var child = api.Add(Root+@"\a");
        Step(api,Request());
        var path = Path.Combine(_dir,"state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(path))!;
        state["objects"]!.AsObject().Remove(Root);
        state["objects"]![Root+@"\a"]!["phase"]="conflict";
        _files.WriteAtomic(path,CanonicalJson.ToBytes(state));
        api.Object.Row["sacl"]="S:old";
        child.Row["sacl"]="S:old";
        api.Writes=0;

        Assert.Equal("verified",Step(api,Request("restore","off"))["scopes"]![0]!["state"]!.ToString());
        Assert.Equal(0,api.Writes);
        Assert.Empty(Records());
    }

    [Theory]
    [InlineData("S:(AU;SA;FA;;;BA)","S:AI(AU;SA;FA;;;BA)",true)]
    [InlineData("S:AI(AU;SA;FA;;;BA)","S:ARAI(AU;SA;FA;;;BA)",true)]
    [InlineData("S:PAI(AU;SA;FA;;;BA)","S:P(AU;SA;FA;;;BA)",true)]
    [InlineData("S:(AU;SA;FA;;;BA)","S:PAI(AU;SA;FA;;;BA)",false)]
    [InlineData("S:PAI(AU;SA;FA;;;BA)","S:AI(AU;SA;FA;;;BA)",false)]
    [InlineData("S:(AU;SA;FA;;;BA)","S:AI(AU;SAFA;FA;;;BA)",false)]
    [InlineData("S:(AU;SA;FA;;;BA)","S:AI(AU;IDSA;FA;;;BA)",false)]
    [InlineData("S:(AU;SA;FA;;;BA)(AU;FA;FA;;;SY)","S:AI(AU;FA;FA;;;SY)(AU;SA;FA;;;BA)",false)]
    public void OnlyAutoInheritedFlagsMayDiffer(string previous,string current,bool restored)
    {
        var row = new JsonObject { ["sacl"]=current,["sacl_protected"]=false };
        Assert.Equal(restored,FileAuditManager.RestoredSacl(row,new JsonObject { ["previous"]=previous }));
    }

    [Fact]
    public void SwitchingOffKeepsAHumanEntryWhenWindowsAddsTheAutoInheritedFlag()
    {
        const string human = "(AU;SA;FA;;;BA)";
        var api = new FakeFileApi(_dir) { Persistent=true, Sddl=true };
        api.Object.Row["sacl"]="S:"+human;
        Step(api,Request());
        Assert.NotEqual("S:"+human,api.Object.Row["sacl"]!.ToString());

        Assert.Equal("verified",Step(api,Request("restore","off"))["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:AI"+human,api.Object.Row["sacl"]!.ToString());
        Assert.Empty(Records());
    }

    // What a nested folder of the laboratory controller held: SLI's explicit entries and their inherited copies.
    private const string OurSuccess = "(AU;OICISA;DCLCDTSDWDWO;;;AU)";
    private const string OurFailure = "(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)";
    private const string Ours = "S:AI" + OurSuccess + OurFailure;
    private const string NestedApplied = "S:ARAI" + OurSuccess + OurFailure
        + "(AU;OICIIDSA;DCLCDTSDWDWO;;;AU)(AU;OICIIDFA;CCDCLCDTSDWDWO;;;AU)";
    private const string FileCurrent = "S:AI(AU;SA;DCLCDTSDWDWO;;;AU)(AU;FA;CCDCLCDTSDWDWO;;;AU)";
    private const string FileApplied = "S:ARAI(AU;SA;DCLCDTSDWDWO;;;AU)(AU;FA;CCDCLCDTSDWDWO;;;AU)"
        + "(AU;IDSA;DCLCDTSDWDWO;;;AU)(AU;IDFA;CCDCLCDTSDWDWO;;;AU)";
    private const string Person = "(AU;SA;FA;;;BA)";

    private static JsonObject LabConfig()
    {
        var config = Config();
        config["roots"]![0]!["sacl"]!["trustee_sids"] = new JsonArray("S-1-5-11");
        return config;
    }
    private static JsonObject Off(string id = "off") => Request("restore",id,LabConfig());

    private void Edit(Action<JsonNode> change)
    {
        var path = Path.Combine(_dir,"state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(path))!;
        change(state);
        _files.WriteAtomic(path,CanonicalJson.ToBytes(state));
    }

    // Audit is on for the root, the nested folders and one file; a person then removed audit
    // from the root and turned inheritance off there.
    private FakeFileApi LaboratoryState(int folders)
    {
        var api = new FakeFileApi(_dir) { Persistent=true, Sddl=true };
        api.Object.Row["sacl"]="S:AI";
        for (int i=0;i<folders;i++) api.Add(Root+"\\d"+i.ToString("D3"));
        api.Add(Root+@"\note.txt",true);
        JsonObject report;
        do report = Step(api,Request("apply","on",LabConfig()));
        while (report["snapshots"]![0]!["has_more"]!.GetValue<bool>());
        Assert.Equal("verified",report["scopes"]![0]!["state"]!.ToString());
        Assert.Equal(folders+2,Records().Count);
        Edit(state =>
        {
            foreach (var (path,record) in state["objects"]!.AsObject())
            {
                if (path == Root) continue;
                var file = path.EndsWith(".txt",StringComparison.Ordinal);
                record!["previous"]=file ? "S:AI" : "";
                record["applied"]=file ? FileApplied : NestedApplied;
                api.Nodes[path].Row["sacl"]=file ? FileCurrent : Ours;
            }
        });
        api.Object.Row["sacl"]="S:PNO_ACCESS_CONTROL";
        api.Object.Row["sacl_protected"]=true;
        api.Writes=0;
        return api;
    }

    private JsonObject Finish(FakeFileApi api, JsonObject request)
    {
        JsonObject report;
        var calls = 0;
        do { report = Step(api,request); Assert.True(++calls < 50); }
        while (report["snapshots"]!.AsArray().Count > 0 && report["snapshots"]![0]!["has_more"]!.GetValue<bool>());
        return report;
    }

    private void AssertOff(JsonObject report)
    {
        Assert.Equal("ok",report["scopes"]![0]!["reason_code"]!.ToString());
        Assert.Equal("verified",report["scopes"]![0]!["state"]!.ToString());
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Empty(Records());
    }

    private static void AssertNoEntries(FakeFileApi api) =>
        Assert.All(api.Nodes.Where(p => p.Key != Root), p => Assert.Equal("S:AI",p.Value.Row["sacl"]!.ToString()));

    [Fact]
    public void ARootChangedByAPersonDoesNotKeepOurEntriesBelowIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(300);
        var root = api.Object.Row.DeepClone();

        var report = Finish(api,Off());

        AssertOff(report);
        AssertNoEntries(api);
        Assert.True(JsonNode.DeepEquals(root,api.Object.Row));
        Assert.Equal(301,api.Writes);
    }

    [Fact]
    public void AnOldJournalInConflictFinishesWithAcceptance()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(20);
        Edit(state =>
        {
            state["scan_command"]="blocked";
            foreach (var (_,record) in state["objects"]!.AsObject()) record!["phase"]="conflict";
        });
        var request = Off("accepted");
        request["accept_after"]="blocked";

        AssertOff(Finish(api,request));
        AssertNoEntries(api);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ObjectsAnEarlierVersionDroppedOnAcceptanceAreCleaned(bool rootReplaced)
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(20);
        Edit(state =>
        {
            var objects = state["objects"]!.AsObject();
            var accepted = new JsonObject();
            foreach (var (path,record) in objects)
                if (path != Root) accepted[path]=record!["object_id"]!.ToString();
            var root = objects[Root]!.DeepClone();
            objects.Clear();
            // The earlier version either finished and reported "ok", or was about to with a replaced root.
            if (rootReplaced)
            {
                root["previous"]="S:PNO_ACCESS_CONTROL";
                root["applied"]="S:PNO_ACCESS_CONTROL";
                objects[Root]=root;
            }
            else
            {
                state["active"]=null;
                state["masks"]=new JsonObject();
            }
            state["restore_sources"]=new JsonObject { [Root]=new JsonObject
                { ["previous"]="S:AI",["applied"]=Ours,["accepted"]=accepted } };
        });

        AssertOff(Finish(api,Off()));
        AssertNoEntries(api);
    }

    [Fact]
    public void AReplacedRootRecordUsesTheConfiguredEntries()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(3);
        api.Object.Row["sacl_protected"]=false;
        api.Object.Row["sacl"]="S:AI" + OurSuccess + OurFailure + Person;
        Edit(state =>
        {
            state["objects"]![Root]!["previous"]=api.Object.Row["sacl"]!.ToString();
            state["objects"]![Root]!["applied"]=api.Object.Row["sacl"]!.ToString();
        });

        AssertOff(Finish(api,Off()));
        Assert.Equal("S:AI"+Person,api.Object.Row["sacl"]!.ToString());
    }

    [Fact]
    public void EntriesAPersonAddedAndEntriesThatExistedBeforeStay()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(3);
        var had = Root+@"\d001";
        var added = Root+@"\d002";
        api.Object.Row["sacl_protected"]=false;
        api.Object.Row["sacl"]=Ours+Person;
        // This folder already had an entry equal to one of ours, so only the other one is SLI's.
        Edit(state =>
        {
            state["objects"]![had]!["previous"]="S:AI"+OurSuccess;
            state["objects"]![had]!["applied"]="S:ARAI"+OurSuccess+OurFailure;
        });
        api.Nodes[had].Row["sacl"]=Ours+Person;
        api.Nodes[added].Row["sacl"]="S:AI"+OurSuccess+Person+OurFailure;

        AssertOff(Finish(api,Off()));
        Assert.Equal("S:AI"+Person,api.Object.Row["sacl"]!.ToString());
        Assert.Equal("S:AI"+OurSuccess+Person,api.Nodes[had].Row["sacl"]!.ToString());
        Assert.Equal("S:AI"+Person,api.Nodes[added].Row["sacl"]!.ToString());
    }

    [Fact]
    public void NothingIsWrittenWhenAPersonRemovedOurEntries()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(5);
        foreach (var node in api.Nodes.Values.Skip(1)) node.Row["sacl"]="S:AI"+Person;

        AssertOff(Finish(api,Off()));
        Assert.Equal(0,api.Writes);
        Assert.All(api.Nodes.Values.Skip(1),node => Assert.Equal("S:AI"+Person,node.Row["sacl"]!.ToString()));
    }

    [Fact]
    public void AnObjectThatRefusesTheWriteDoesNotStopTheOthers()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(10);
        var refused = Root+@"\d003";
        api.UnwritablePath=refused;
        var off = Off();

        var first = Step(api,off);
        Assert.Equal("restore_conflict",first["scopes"]![0]!["reason_code"]!.ToString());
        Assert.True(first["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(refused,Assert.Single(Records()).Key);
        Assert.All(api.Nodes.Where(p => p.Key != Root && p.Key != refused),p => Assert.Equal("S:AI",p.Value.Row["sacl"]!.ToString()));

        api.UnwritablePath=null;
        AssertOff(Finish(api,off));
        AssertNoEntries(api);
    }

    [Fact]
    public void AProtectedNestedFolderLosesOnlyOurEntries()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(3);
        var folder = api.Nodes[Root+@"\d001"];
        folder.Row["sacl_protected"]=true;
        folder.Row["sacl"]="S:PAI"+OurSuccess+OurFailure+Person;

        AssertOff(Finish(api,Off()));
        Assert.Equal("S:PAI"+Person,folder.Row["sacl"]!.ToString());
        Assert.True(folder.Row["sacl_protected"]!.GetValue<bool>());
    }

    // An important folder has one mask for both outcomes, so a person's edit merges our pair.
    private const string Full = "CCDCLCDTSDWDWO";
    private static string Entry(string flags) => "(AU;" + flags + ";" + Full + ";;;AU)";

    [Fact]
    public void OurPairMergedByAPersonsEditIsRemovedEverywhere()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(3);
        api.Object.Row["sacl_protected"]=false;
        api.Object.Row["sacl"]="S:AI"+Entry("OICISAFA")+Person;
        Edit(state =>
        {
            foreach (var (path,record) in state["objects"]!.AsObject())
            {
                var inherit = path.EndsWith(".txt",StringComparison.Ordinal) ? "" : "OICI";
                record!["previous"]="S:AI";
                record["applied"]="S:ARAI" + Entry(inherit+"SA") + Entry(inherit+"FA")
                    + (path == Root ? "" : Entry(inherit+"IDSA") + Entry(inherit+"IDFA"));
                if (path != Root) api.Nodes[path].Row["sacl"]="S:AI" + Entry(inherit+"SAFA") + Person + Entry(inherit+"IDSAFA");
            }
        });

        AssertOff(Finish(api,Off()));
        Assert.All(api.Nodes.Values,node => Assert.Equal("S:AI"+Person,node.Row["sacl"]!.ToString()));
    }

    [Fact]
    public void AnOutcomeThatExistedBeforeStaysWhenItIsMergedWithOurs()
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(3);
        Edit(state =>
        {
            foreach (var (path,record) in state["objects"]!.AsObject())
            {
                if (path == Root) continue;
                var inherit = path.EndsWith(".txt",StringComparison.Ordinal) ? "" : "OICI";
                record!["previous"]="S:AI" + Entry(inherit+"FA");
                record["applied"]="S:ARAI" + Entry(inherit+"FA") + Entry(inherit+"SA");
                api.Nodes[path].Row["sacl"]="S:AI" + Entry(inherit+"SAFA");
            }
        });

        AssertOff(Finish(api,Off()));
        Assert.All(api.Nodes.Where(p => p.Key != Root),p => Assert.Equal(
            "S:AI" + Entry(p.Key.EndsWith(".txt",StringComparison.Ordinal) ? "FA" : "OICIFA"),p.Value.Row["sacl"]!.ToString()));
    }

    [Fact]
    public void AMergedInheritedEntryKeepsTheOutcomeTheParentStillGives()
    {
        if (!OperatingSystem.IsWindows()) return;
        var pair = "S:" + Entry("OICISA") + Entry("OICIFA");
        var parentKeepsFailure = "S:AI" + Entry("OICIIDFA");
        Assert.Equal(parentKeepsFailure,NativeFileAuditApi.RemoveInherited(
            "S:AI" + Entry("OICIIDSAFA"),"S:",pair,parentKeepsFailure,true));
        Assert.Equal("S:AI" + Entry("IDFA"),NativeFileAuditApi.RemoveInherited(
            "S:AI" + Entry("IDSAFA"),"S:" + Entry("OICIFA"),pair,"S:AI",false));
    }

    [Theory]
    [InlineData("(AU;OICISAFA;FA;;;AU)", "(AU;OICISAFA;FA;;;AU)", 3)]
    [InlineData("(AU;OICISA;FA;;;AU)" + OurFailure, "(AU;OICISA;FA;;;AU)", 4)]
    public void APersonsRightsMergedIntoOurEntryKeepTheStateUnfinished(string changed, string left, int writes)
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(3);
        var folder = api.Nodes[Root+@"\d001"];
        folder.Row["sacl"]="S:AI"+changed;

        foreach (var (id,accept) in new[] { ("off",false), ("accepted",true), ("again",false) })
        {
            var request = Off(id);
            if (accept) request["accept_after"]="off";
            var report = Step(api,request);
            // The administrator's confirmation gives the merged entry up; it stays on the folder.
            var kept = id == "off";
            Assert.Equal(kept ? "restore_conflict" : "ok",report["scopes"]![0]!["reason_code"]!.ToString());
            Assert.Equal(kept,report["ownership_remaining"]!.GetValue<bool>());
            if (kept) Assert.Equal(Root+@"\d001",Assert.Single(Records()).Key); else Assert.Empty(Records());
            Assert.Equal("S:AI"+left,folder.Row["sacl"]!.ToString());
        }
        Assert.Equal(writes,api.Writes);
        Assert.All(api.Nodes.Where(p => p.Key != Root && p.Value != folder),
            p => Assert.Equal("S:AI",p.Value.Row["sacl"]!.ToString()));

        folder.Row["sacl"]="S:AI";
        AssertOff(Finish(api,Off("later")));
        Assert.Equal(writes,api.Writes);
    }

    [Fact]
    public void AWiderEntryThatExistedBeforeSliDoesNotBlock()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string wider = "(AU;OICISA;FA;;;AU)";
        var api = LaboratoryState(3);
        var folder = api.Nodes[Root+@"\d001"];
        Edit(state =>
        {
            state["objects"]![Root+@"\d001"]!["previous"]="S:AI"+wider;
            state["objects"]![Root+@"\d001"]!["applied"]="S:ARAI"+wider+OurSuccess+OurFailure;
        });
        folder.Row["sacl"]="S:AI"+wider+OurFailure;

        AssertOff(Finish(api,Off()));
        Assert.Equal("S:AI"+wider,folder.Row["sacl"]!.ToString());
    }

    private const int JournalLimit = 8*1024*1024;
    // A long original list makes the journal reach its size with few objects.
    private static readonly string Long = "S:" + new string('x',60000);
    private long JournalLength => new FileInfo(Path.Combine(_dir,"state.json")).Length;
    private static Dictionary<string,string> Lists(FakeFileApi api) =>
        api.Nodes.ToDictionary(p => p.Key,p => p.Value.Row["sacl"]!.ToString());

    private FakeFileApi TreeThatDoesNotFit()
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        for (int i=0;i<170;i++) api.Add(Root+"\\f"+i.ToString("D3"),true).Row["sacl"]=Long;
        return api;
    }

    // Audit is on for the root and enough files to leave exactly "room" bytes below the limit.
    private FakeFileApi Brim(int room, Action<JsonNode>? change = null)
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        Step(api,Request());
        Edit(state =>
        {
            var objects = state["objects"]!.AsObject();
            (string Name,JsonObject Record) Add(string original)
            {
                var name = Root+"\\f"+objects.Count.ToString("D3");
                api.Add(name,true).Row["sacl"]="S:old+ours+ID";
                var record = (JsonObject)objects[Root]!.DeepClone();
                record["previous"]=original; record["applied"]="S:old+ours+ID";
                objects[name]=record;
                return (name,record);
            }
            change?.Invoke(state);
            while (JournalLimit-room-CanonicalJson.ToBytes(state).Length > 61000) Add(Long);
            var last = Add("S:").Record;
            last["previous"]="S:"+new string('x',JournalLimit-room-CanonicalJson.ToBytes(state).Length);
        });
        Assert.Equal(JournalLimit-room,JournalLength);
        return api;
    }

    private static void Unfinished(JsonNode state)
    {
        state["completed_at"]=null;
        state["walks"]!["scope:one"]!["done"]=false;
        state["walks"]!["scope:one"]!["stack"]=new JsonArray(new JsonArray(Root,0,""));
    }

    private static JsonObject TwoFolders(string action, string id, string[] configured, params string[] selected)
    {
        var all = new Dictionary<string,(string Share,string Path)> { ["scope:one"]=("synthetic",Root), ["scope:two"]=("other",@"C:\other"), ["scope:three"]=("third",@"C:\third") };
        var config = Config();
        var template = config["roots"]![0]!;
        config["roots"] = new JsonArray(configured.Select(scope =>
        {
            var root = template.DeepClone();
            root["collection_scope_id"]=scope; root["share_name"]=all[scope].Share; root["path"]=all[scope].Path;
            return (JsonNode?)root;
        }).ToArray());
        var request = Request(action,id,config);
        request["command"]!["collection_scope_ids"] = new JsonArray(selected.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
        return request;
    }

    private static void AssertLimit(JsonObject report, string scope = "scope:one")
    {
        var receipt = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal(scope,receipt["collection_scope_id"]!.ToString());
        Assert.Equal("failed",receipt["state"]!.ToString());
        Assert.Equal("inventory_limit",receipt["reason_code"]!.ToString());
        Assert.Empty(receipt["required_masks"]!.AsObject());
        Assert.Empty(receipt["actual_masks"]!.AsObject());
        Assert.True(report["ownership_remaining"]!.GetValue<bool>());
        var snapshot = Assert.Single(report["snapshots"]!.AsArray())!;
        Assert.False(snapshot["has_more"]!.GetValue<bool>());
        Assert.Equal("partial",snapshot["completeness"]!.ToString());
    }

    [Fact]
    public void ATreeThatDoesNotFitEndsWithAReportAndCanBeTurnedOff()
    {
        var api = TreeThatDoesNotFit();
        var original = Lists(api);
        var manager = new FileAuditManager(_dir,_files,api);
        JsonObject report;
        var calls = 0;
        do { report=Step(api,Request()); Assert.True(++calls < 50); }
        while (report["scopes"]![0]!["state"]!.ToString() != "failed");
        AssertLimit(report);
        var recorded = Records().Count;
        Assert.InRange(recorded,100,170);
        Assert.Equal(recorded,api.Writes);
        Assert.All(api.Nodes.Where(p => !Records().ContainsKey(p.Key)),p => Assert.Equal(original[p.Key],p.Value.Row["sacl"]!.ToString()));

        var opened = 0; api.Opening = _ => opened++;
        Assert.Null(manager.Reconcile(Policy(Request()),new FakeAudit(),Helpers.Now).Report);
        Assert.Equal(0,opened);

        AssertOff(Finish(api,Request("restore","off")));
        Assert.Equal(original,Lists(api));
    }

    [Fact]
    public void AnUnfinishedJournalLeftAtTheLimitIsReportedAndTurnedOff()
    {
        // As the earlier agent left it: the command is accepted, the walk goes on, no report.
        var api = Brim(100,Unfinished);
        var added = api.Add(Root+@"\0new",true);
        var original = added.Row["sacl"]!.ToString();

        var report = Step(api,Request());

        AssertLimit(report);
        Assert.Equal(original,added.Row["sacl"]!.ToString());
        AssertOff(Finish(api,Request("restore","off")));
        Assert.All(api.Nodes.Values,node => Assert.DoesNotContain("ours",node.Row["sacl"]!.ToString()));
    }

    [Fact]
    public void TurningOffAboveTheLimitSurvivesARestart()
    {
        var api = Brim(10);
        var off = Request("restore","off-"+new string('o',100));
        // The turn runs out of time before its first object, so the journal only grows.
        var clockReads = 0;
        var manager = new FileAuditManager(_dir,_files,api,()=>TimeSpan.FromSeconds(clockReads++ == 0 ? 0 : 600));
        var first = manager.Reconcile(Policy(off),new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal("restore_incomplete",first["scopes"]![0]!["reason_code"]!.ToString());
        Assert.True(JournalLength > JournalLimit);

        var restarted = new FileAuditManager(_dir,_files,api);
        Assert.True(JsonNode.DeepEquals(first,restarted.Reconcile(Policy(off),new FakeAudit(),Helpers.Now).Report));
        restarted.Acknowledge(first);
        AssertOff(Finish(api,off));
        Assert.All(api.Nodes.Values,node => Assert.DoesNotContain("ours",node.Row["sacl"]!.ToString()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ACrashAroundTheWriteAtTheLimitKeepsTheObject(bool written)
    {
        // Room for the intent of one more object and almost nothing else.
        var api = Brim(300,Unfinished);
        var added = api.Add(Root+@"\z",true);
        Action<string> die = _ => throw new OperationCanceledException();
        if (written) api.Written=die; else api.Writing=die;
        var manager = new FileAuditManager(_dir,_files,api);
        Assert.Throws<OperationCanceledException>(() => manager.Reconcile(Policy(Request()),new FakeAudit(),Helpers.Now));
        Assert.Equal("pending",Records()[Root+@"\z"]!["phase"]!.ToString());
        api.Writing=null; api.Written=null;

        var off = Request("restore","off-"+new string('o',100));
        var report = Finish(api,off);
        // A write that reached the disk can show as a conflict once; the agent's next turn closes it.
        if (report["scopes"]![0]!["reason_code"]!.ToString() == "restore_conflict") report = Finish(api,off);
        AssertOff(report);
        Assert.DoesNotContain("ours",added.Row["sacl"]!.ToString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ASecondFolderGetsItsOwnResultAtTheLimit(bool alreadyOn)
    {
        var api = TreeThatDoesNotFit();
        api.Nodes[@"C:\other"] = new FakeFileApi.FakeObject(api,@"C:\other");
        var other = api.Add(@"C:\other\note",true);
        var original = Lists(api);
        var both = new[] {"scope:one","scope:two"};
        if (alreadyOn)
            Assert.Equal("verified",Step(api,TwoFolders("apply","first",["scope:two"],"scope:two"))["scopes"]![0]!["state"]!.ToString());

        var request = TwoFolders("apply","both",both,both);
        var results = new Dictionary<string,string>();
        var manager = new FileAuditManager(_dir,_files,api);
        for (int i=0;manager.Reconcile(Policy(request),new FakeAudit(),Helpers.Now).Report is { } report;i++)
        {
            Assert.True(i < 50);
            var receipt = report["scopes"]![0]!;
            results[receipt["collection_scope_id"]!.ToString()] = receipt["state"]!+"/"+receipt["reason_code"];
            manager.Acknowledge(report);
        }
        Assert.Equal("failed/inventory_limit",results["scope:one"]);
        // The small folder fits into what is left and gets its own result.
        Assert.Equal("verified/ok",results["scope:two"]);

        var off = Finish(api,TwoFolders("restore","off-two",both,"scope:two"));
        Assert.Equal("verified",off["scopes"]![0]!["state"]!.ToString());
        Assert.Equal(original[@"C:\other\note"],other.Row["sacl"]!.ToString());
        Assert.DoesNotContain(Records(),p => p.Key.StartsWith(@"C:\other",StringComparison.Ordinal));
        Assert.NotEmpty(Records());

        AssertOff(Finish(api,TwoFolders("restore","off-one",["scope:one"],"scope:one")));
        Assert.Equal(original,Lists(api));
    }

    [Fact]
    public void TurningOffALargeTreeAtTheLimitIsDoneInOneReportAndAnotherFolderCanBeTurnedOn()
    {
        var api = TreeThatDoesNotFit();
        var original = Lists(api);
        while (Step(api,Request())["scopes"]![0]!["state"]!.ToString() != "failed") { }
        var added = new List<FakeFileApi.FakeObject>();
        for (int i=0;i<2500;i++) added.Add(api.Add(Root+@"\"+i.ToString("D4")+new string('n',220),true));

        var report = Step(api,Request("restore","off"),() => TimeSpan.Zero); // A slow test machine must not cut the turn.

        AssertOff(report);
        var snapshot = Assert.Single(report["snapshots"]!.AsArray())!;
        Assert.False(snapshot["has_more"]!.GetValue<bool>());
        Assert.Equal(Root,Assert.Single(snapshot["objects"]!.AsArray())!["path"]!.ToString());
        Assert.All(original,p => Assert.Equal(p.Value,api.Nodes[p.Key].Row["sacl"]!.ToString()));

        api.Nodes[@"C:\other"] = new FakeFileApi.FakeObject(api,@"C:\other");
        api.Add(@"C:\other\note",true);
        var next = Step(api,TwoFolders("apply","next",["scope:two"],"scope:two"));
        Assert.Equal("verified",next["scopes"]![0]!["state"]!.ToString());
    }

    [Fact]
    public void AfterTheLimitACommandForThreeFoldersIsAnsweredAndEachIsTurnedOffByItself()
    {
        var api = TreeThatDoesNotFit();
        var notes = new List<string>();
        foreach (var path in new[] {@"C:\other",@"C:\third"})
        {
            api.Nodes[path] = new FakeFileApi.FakeObject(api,path);
            api.Add(path+@"\note",true);
            notes.Add(path+@"\note");
        }
        var original = Lists(api);
        while (Step(api,Request())["scopes"]![0]!["state"]!.ToString() != "failed") { }
        var all = new[] {"scope:one","scope:two","scope:three"};
        var results = new Dictionary<string,string>();
        var manager = new FileAuditManager(_dir,_files,api);
        for (int i=0;manager.Reconcile(Policy(TwoFolders("apply","all",all,all)),new FakeAudit(),Helpers.Now).Report is { } report;i++)
        {
            Assert.True(i < 50);
            var receipt = report["scopes"]![0]!;
            results[receipt["collection_scope_id"]!.ToString()] = receipt["state"]+"/"+receipt["reason_code"];
            manager.Acknowledge(report);
        }
        Assert.Equal(new[] {"failed/inventory_limit","verified/ok","verified/ok"},all.Select(scope => results[scope]));
        int Kept(string root) => Records().Count(p => p.Key.StartsWith(root+@"\",StringComparison.Ordinal) || p.Key == root);
        var (two,three) = (Kept(@"C:\other"),Kept(@"C:\third"));
        Assert.True(two > 0 && three > 0);
        var applied = Lists(api);

        void Off(string scope) => Assert.Equal("verified",
            Finish(api,TwoFolders("restore","off-"+scope.Split(':')[1],all,scope))["scopes"]![0]!["state"]!.ToString());
        Off("scope:one");
        Assert.Equal((two,three,two+three),(Kept(@"C:\other"),Kept(@"C:\third"),Records().Count));
        Assert.All(notes,note => Assert.Equal(applied[note],api.Nodes[note].Row["sacl"]!.ToString()));
        Off("scope:two");
        Assert.Equal(three,Records().Count);
        Off("scope:three");
        Assert.Empty(Records());
        Assert.Equal(original,Lists(api));
    }

    private JsonObject Records() => JsonNode.Parse(File.ReadAllBytes(Path.Combine(_dir,"state.json")))!["objects"]!.AsObject();

    private readonly string _dir = Helpers.TempDirectory();
    private readonly PhysicalDurableFiles _files = new();
    public void Dispose() => Directory.Delete(_dir,true);
    internal static JsonObject Config() => new() { ["roots"]=new JsonArray(new JsonObject { ["collection_scope_id"]="scope:one",["share_name"]="synthetic",["path"]=@"C:\synthetic",["important"]=false,
        ["sacl"]=new JsonObject { ["trustee_sids"]=new JsonArray("S-1-1-0"),["inherit_files"]=true,["inherit_directories"]=true } }) };
    internal static JsonObject Request(string action = "apply", string id = "one", JsonObject? config = null) => new() { ["config"]=config ?? Config(),["command"]=new JsonObject
    { ["contract_id"]="sli.file-audit.audit-command.v1",["command_id"]=id,["action"]=action,["policy_revision"]="1",["collection_scope_ids"]=new JsonArray("scope:one") } };
    private AgentPolicy Policy(JsonObject? request, bool manage = true) => new(1,new CollectionControl("active",60,32,120,10000000,manage,false),new JsonArray(),null,null,null) { FileAuditRequest = request };

    private static readonly string[] Folders = ["a","b","c"];
    private static string Folder(string name) => @"C:\" + name;
    private static JsonObject ThreeFolders(string action, string id, params string[] selected)
    {
        var config = Config();
        var roots = config["roots"]!.AsArray();
        var model = roots[0]!.AsObject();
        roots.Clear();
        foreach (var name in Folders)
        {
            var root = model.DeepClone().AsObject();
            root["collection_scope_id"] = "scope:" + name; root["share_name"] = name; root["path"] = Folder(name);
            roots.Add(root);
        }
        var request = Request(action,id,config);
        request["command"]!["collection_scope_ids"] = new JsonArray((selected.Length == 0 ? Folders : selected)
            .Select(name => (JsonNode?)JsonValue.Create("scope:" + name)).ToArray());
        return request;
    }
    private FakeFileApi ThreeFolderApi()
    {
        var api = new FakeFileApi(_dir) { Persistent=true };
        foreach (var name in Folders) api.Nodes[Folder(name)] = new FakeFileApi.FakeObject(api,Folder(name));
        return api;
    }
    // Delivers reports until every named folder has answered or the cycles run out.
    private Dictionary<string,string> Cycles(FakeFileApi api, JsonObject request, DateTimeOffset now, int count = 4)
    {
        var answers = new Dictionary<string,string>();
        var manager = new FileAuditManager(_dir,_files,api);
        for (int i=0;i<count;i++)
        {
            var report = manager.Reconcile(Policy(request),new FakeAudit(),now).Report;
            if (report is null) break;
            foreach (var scope in report["scopes"]!.AsArray())
                answers[scope!["collection_scope_id"]!.ToString()[6..]] = scope["state"]!.ToString() + "/" + scope["reason_code"]!.ToString().Split(':')[0];
            manager.Acknowledge(report);
        }
        return answers;
    }
    private static bool Written(FakeFileApi api, string name) => api.Nodes[Folder(name)].Row["sacl"]!.ToString() != "S:old";
    private string[] JournalRoots(FakeFileApi api) => api.Journal()["objects"]!.AsObject()
        .Select(item => item.Value!["root"]!.ToString()).Distinct().Order().ToArray();

    [Fact]
    public void AFolderThatCannotBeOpenedDoesNotBlockTheOthersAndHealsByItself()
    {
        var api = ThreeFolderApi();
        var apply = ThreeFolders("apply","apply");
        api.MissingShares.Add("a");
        var answers = Cycles(api,apply,Helpers.Now);
        Assert.Equal("verified/ok",answers["b"]);
        Assert.Equal("verified/ok",answers["c"]);
        Assert.Equal("failed/share_read_unavailable",answers["a"]);
        Assert.True(Written(api,"b")); Assert.True(Written(api,"c")); Assert.False(Written(api,"a"));
        // The daily repeat of the healthy folders goes on beside the missing one.
        Assert.Equal("verified/ok",Cycles(api,apply,Helpers.Now.AddDays(2))["b"]);

        api.MissingShares.Clear();
        var directory = api.Nodes[Folder("a")];
        api.Nodes.Remove(Folder("a"));
        Assert.Equal("failed/directory_open_unavailable",Cycles(api,apply,Helpers.Now.AddDays(2),1)["a"]);
        api.Nodes[Folder("a")] = directory;
        Assert.Equal("verified/ok",Cycles(api,apply,Helpers.Now.AddDays(2),1)["a"]);
        Assert.True(Written(api,"a"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AFolderCanBeTurnedOffWhenItsShareOrDirectoryIsGone(bool directoryGone)
    {
        var api = ThreeFolderApi();
        Cycles(api,ThreeFolders("apply","apply"),Helpers.Now);
        Assert.True(Written(api,"a"));
        var directory = api.Nodes[Folder("a")];
        api.MissingShares.Add("a");
        if (directoryGone) api.Nodes.Remove(Folder("a"));

        var manager = new FileAuditManager(_dir,_files,api);
        var report = manager.Reconcile(Policy(ThreeFolders("restore","off","a")),new FakeAudit(),Helpers.Now.AddMinutes(1)).Report!;

        Assert.Equal("verified",Assert.Single(report["scopes"]!.AsArray())!["state"]!.ToString());
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        Assert.False(Assert.Single(report["snapshots"]!.AsArray())!["share"]!["complete"]!.GetValue<bool>());
        if (!directoryGone) Assert.Equal("S:old",directory.Row["sacl"]!.ToString());
        Assert.Equal(new[] { Folder("b"), Folder("c") },JournalRoots(api));
        Assert.True(Written(api,"b")); Assert.True(Written(api,"c"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnObjectLeftProtectedByTheTurnOffIsNeverReportedAsTurnedOff(bool staysProtected)
    {
        var api = ThreeFolderApi();
        var row = api.Nodes[Folder("a")].Row;
        row["sacl"] = "S:AI";
        Cycles(api,ThreeFolders("apply","apply"),Helpers.Now);
        int writes = 0;
        api.Written = path =>
        {
            if (path != Folder("a")) return;
            bool closed = ++writes == 1 || staysProtected;
            row["sacl"] = closed ? "S:PAINO_ACCESS_CONTROL" : "S:AINO_ACCESS_CONTROL";
            row["sacl_protected"] = closed;
        };
        var answers = Cycles(api,ThreeFolders("restore","off","a"),Helpers.Now.AddMinutes(1),1);
        Assert.Equal("blocked/restore_conflict",answers["a"]);
        answers = Cycles(api,ThreeFolders("restore","off","a"),Helpers.Now.AddMinutes(2),3);
        Assert.True(writes > 1);
        Assert.Equal(!staysProtected,answers["a"].StartsWith("verified/",StringComparison.Ordinal));
        Assert.Equal(staysProtected,JournalRoots(api).Contains(Folder("a")));
    }

    private static JsonObject GiveUp(JsonObject request) { request["accept_after"] = "off"; return request; }

    [Fact]
    public void AnOfflineVolumeIsNotReportedAsTurnedOffAndIsCleanedWhenItReturns()
    {
        var api = ThreeFolderApi();
        Cycles(api,ThreeFolders("apply","apply"),Helpers.Now);
        api.MissingVolumes.Add(Folder("a"));
        var off = ThreeFolders("restore","off","a");

        for (int minute=1;minute<=3;minute++)
            Assert.Equal("blocked/restore_conflict",Cycles(api,off,Helpers.Now.AddMinutes(minute),1)["a"]);
        Assert.Equal(new[] { Folder("a"), Folder("b"), Folder("c") },JournalRoots(api));
        Assert.True(Written(api,"b")); Assert.True(Written(api,"c"));

        api.MissingVolumes.Clear();
        Assert.Equal("verified/ok",Cycles(api,off,Helpers.Now.AddMinutes(4),1)["a"]);
        Assert.False(Written(api,"a"));
        Assert.Equal(new[] { Folder("b"), Folder("c") },JournalRoots(api));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AFolderThatNeverTurnsOffIsAConflictUntilTheAdministratorGivesItUp(bool volumeAbsent)
    {
        var api = ThreeFolderApi();
        Cycles(api,ThreeFolders("apply","apply"),Helpers.Now);
        if (volumeAbsent) api.MissingVolumes.Add(Folder("a")); else api.DeniedName = "a";

        for (int minute=1;minute<=3;minute++)
            Assert.Equal("blocked/restore_conflict",Cycles(api,ThreeFolders("restore","off","a"),Helpers.Now.AddMinutes(minute),1)["a"]);
        Assert.Contains(Folder("a"),JournalRoots(api));

        var report = new FileAuditManager(_dir,_files,api).Reconcile(
            Policy(GiveUp(ThreeFolders("restore","accepted","a"))),new FakeAudit(),Helpers.Now.AddMinutes(4)).Report!;

        Assert.Equal("verified",Assert.Single(report["scopes"]!.AsArray())!["state"]!.ToString());
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(new[] { Folder("b"), Folder("c") },JournalRoots(api));
        Assert.True(Written(api,"b")); Assert.True(Written(api,"c"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ATurnOffCutByTimeIsNeverAConflictAndGivesUpOnlyWhatItTried(bool giveUp)
    {
        if (!OperatingSystem.IsWindows()) return;
        var api = LaboratoryState(10);
        api.DeniedName = "d009";
        var request = giveUp ? GiveUp(Off("accepted")) : Off();
        var reasons = new List<string>();
        for (int i=0;i<60 && reasons.LastOrDefault() is not ("ok" or "restore_conflict");i++)
        {
            int reads = 0;
            var report = Step(api,request,() => TimeSpan.FromSeconds(reads++ == 0 ? 0 : 600));
            reasons.Add(report["scopes"]![0]!["reason_code"]!.ToString());
            if (i == 0) Assert.True(Records().ContainsKey(Root+@"\d009"));
        }
        Assert.DoesNotContain("restore_conflict",reasons.SkipLast(1));
        Assert.True(reasons.Count > 2);
        Assert.Equal(giveUp ? "ok" : "restore_conflict",reasons[^1]);
    }

    [Fact]
    public void ALongFirstWalkDoesNotStarveTheOthersBesideAFolderThatCannotBeOpened()
    {
        var api = ThreeFolderApi();
        var apply = ThreeFolders("apply","apply");
        api.MissingShares.Add("c");
        Assert.Equal(["a"],Cycles(api,apply,Helpers.Now,1).Keys);
        var later = Helpers.Now.AddDays(2);
        Assert.Equal(["b"],Cycles(api,apply,later,1).Keys);
        Assert.Equal(["c"],Cycles(api,apply,later,1).Keys);
        Assert.Equal(["a"],Cycles(api,apply,later,1).Keys);
    }

    // Real NTFS: an empty list must leave the object open to inherited auditing.
    [WindowsAdminFact]
    [SupportedOSPlatform("windows")]
    public void TurningAuditOffTwiceDoesNotCloseObjectsToInheritedAuditing()
    {
        var parent = Directory.CreateDirectory(Path.Combine(_dir,"audited")).FullName;
        var nested = Directory.CreateDirectory(Path.Combine(parent,"nested")).FullName;
        var file = Path.Combine(nested,"file.txt"); File.WriteAllText(file,"x");
        var closed = Directory.CreateDirectory(Path.Combine(parent,"closed")).FullName;
        var api = new NativeFileAuditApi();
        JsonObject Read(string path) { using var item = api.Open(path,parent); return item.Describe(); }
        void Write(string path,string sacl) { using var item = api.Open(path,parent); item.SetSacl(sacl); }
        var aces = new JsonArray(new JsonObject { ["sid"]="S-1-1-0",["flags"]=0x43,["mask"]=0x10000 });
        Write(closed,"S:PNO_ACCESS_CONTROL");
        Write(file,"S:AINO_ACCESS_CONTROL");
        var before = new[] { parent, nested, file, closed }.ToDictionary(path => path, Read);

        for (int cycle=0;cycle<2;cycle++)
        foreach (var path in new[] { parent, nested, file, closed })
        {
            var previous = Read(path)["sacl"]!.ToString();
            string planned;
            using (var item = api.Open(path,parent)) planned = item.Plan(aces);
            Write(path,planned);
            var child = Read(file).ToJsonString();
            Write(path,previous);
            var after = Read(path);
            Assert.Equal(before[path]["sacl_protected"]!.GetValue<bool>(),after["sacl_protected"]!.GetValue<bool>());
            Assert.DoesNotContain("(",after["sacl"]!.ToString());
            // Writing through the handle never reaches the objects below.
            if (path != file) Assert.Equal(child,Read(file).ToJsonString());
        }

        // The agent holds the audit privilege only while it holds an object open.
        using var privilege = api.Open(Directory.CreateDirectory(Path.Combine(_dir,"privilege")).FullName,_dir);
        var folder = new DirectoryInfo(parent);
        var security = folder.GetAccessControl(AccessControlSections.Audit);
        security.AddAuditRule(new FileSystemAuditRule(new SecurityIdentifier("S-1-1-0"),FileSystemRights.Delete,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,PropagationFlags.None,AuditFlags.Success));
        folder.SetAccessControl(security);
        Assert.Contains("(",Read(nested)["sacl"]!.ToString());
        Assert.Contains("(",Read(file)["sacl"]!.ToString());
        Assert.DoesNotContain("(",Read(closed)["sacl"]!.ToString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ACheckWithoutNativeSupportStopsAfterItsDurableReceipt(bool missingEntryPoint)
    {
        var api = new FakeFileApi(_dir) {
            Owner = missingEntryPoint ? "ok" : "native_unavailable",
            FailedRead = missingEntryPoint ? "native_unavailable" : null
        };
        var request = Policy(Request("check"));
        var manager = new FileAuditManager(_dir, _files, api);
        var report = manager.Reconcile(request, new FakeAudit(), Helpers.Now).Report!;
        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal("failed", scope["state"]!.ToString());
        Assert.Equal("native_unavailable", scope["reason_code"]!.ToString());
        var restarted = new FileAuditManager(_dir, _files, api);
        Assert.True(JsonNode.DeepEquals(report, restarted.Reconcile(request, new FakeAudit(), Helpers.Now).Report));
        restarted.Acknowledge(report);
        Assert.Null(restarted.Reconcile(request, new FakeAudit(), Helpers.Now.AddDays(2)).Report);
        Assert.Equal(1, api.CheckPreflightCalls);
        Assert.NotNull(restarted.Reconcile(Policy(Request("check", "new-check")), new FakeAudit(), Helpers.Now.AddDays(2)).Report);
        Assert.Equal(2, api.CheckPreflightCalls);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void AnUpgradeRetriesADurableTerminalCheckOnce(bool recordedVersion, bool pendingReceipt)
    {
        var api = new FakeFileApi(_dir) { Owner = "native_unavailable" };
        var oldPolicy = Policy(Request("check"));
        var manager = new FileAuditManager(_dir, _files, api);
        var oldReport = manager.Reconcile(oldPolicy, new FakeAudit(), Helpers.Now).Report!;
        if (!pendingReceipt) manager.Acknowledge(oldReport);
        var statePath = Path.Combine(_dir, "state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(statePath))!.AsObject();
        var walk = state["walks"]!["scope:one"]!.AsObject();
        if (recordedVersion) walk["terminal_check_version"] = "26.0.136";
        else walk.Remove("terminal_check_version");
        File.WriteAllBytes(statePath, CanonicalJson.ToBytes(state));

        var newPolicy = AgentPolicy.Parse(new JsonObject {
            ["agent_id"] = "synthetic-agent", ["policy_revision"] = 1,
            ["collection_policy"] = new JsonObject(), ["assigned_modules"] = new JsonArray(),
            ["file_audit"] = Request("check"), ["file_audit_retry_version"] = oldPolicy.Report("active")["agent_version"]!.DeepClone()
        }, "synthetic-agent", EventCatalog.Load());
        api.Owner = "ok";
        var now = Helpers.Now.AddMinutes(1);
        var restarted = new FileAuditManager(_dir, _files, api);
        var retry = Assert.IsType<JsonObject>(restarted.Reconcile(newPolicy, new FakeAudit(), now).Report);
        Assert.NotEmpty(retry["snapshots"]!.AsArray());
        Assert.Equal(oldReport["command_id"]!.ToString(), retry["command_id"]!.ToString());
        Assert.Equal(Iso8601.Format(now), retry["observed_at_utc"]!.ToString());
        Assert.Equal(2, api.CheckPreflightCalls);
        restarted.Acknowledge(retry);
        var restartedAgain = new FileAuditManager(_dir, _files, api);
        Assert.Null(restartedAgain.Reconcile(newPolicy, new FakeAudit(), now.AddDays(2)).Report);
        Assert.Equal(2, api.CheckPreflightCalls);
        Assert.Equal(0, api.Writes);
    }

    [Theory]
    [InlineData("audit_policy", "audit_policy_read_unavailable:5")]
    [InlineData("share", "share_read_unavailable:5")]
    [InlineData("directory", "directory_read_unavailable:5")]
    [InlineData("acl", "acl_read_unavailable:5")]
    public void AFailedServerCheckReportsOnlyItsReadStageAndWindowsCode(string stage, string reason)
    {
        var api = new FakeFileApi(_dir) { FailedRead = stage };
        var manager = new FileAuditManager(_dir, _files, api);
        var report = manager.Reconcile(Policy(Request("check")), new FakeAudit(), Helpers.Now, readDiagnostics: true).Report!;
        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal("failed", scope["state"]!.ToString());
        Assert.Equal(reason, scope["reason_code"]!.ToString());
        Assert.Equal(stage, scope["read_error"]!["stage"]!.ToString());
        Assert.Equal("win32", scope["read_error"]!["code_kind"]!.ToString());
        Assert.Equal(5u, scope["read_error"]!["code"]!.GetValue<uint>());
        Assert.Empty(report["snapshots"]!.AsArray());
        Assert.Equal(0, api.Writes);
        Assert.DoesNotContain("synthetic private path or ACL", report.ToJsonString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DomainControllerGroupFailureKeepsTheShareMasksAndFileInventory(bool readDiagnostics)
    {
        var api = new FakeFileApi(_dir) { FailedRead = "local_groups", GroupError = 2221 };
        var manager = new FileAuditManager(_dir, _files, api);

        var report = manager.Reconcile(Policy(Request("check")), new FakeAudit(), Helpers.Now, readDiagnostics).Report!;

        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal("partial", scope["state"]!.ToString());
        Assert.Equal("local_groups_unavailable:2221", scope["reason_code"]!.ToString());
        Assert.NotEmpty(scope["required_masks"]!.AsObject());
        Assert.NotEmpty(scope["actual_masks"]!.AsObject());
        var snapshot = Assert.Single(report["snapshots"]!.AsArray())!;
        Assert.Equal("partial", snapshot["completeness"]!.ToString());
        Assert.False(snapshot["local_groups"]!["complete"]!.GetValue<bool>());
        Assert.Empty(snapshot["local_groups"]!["groups"]!.AsArray());
        Assert.True(snapshot["share"]!["complete"]!.GetValue<bool>());
        Assert.Single(snapshot["objects"]!.AsArray());
        Assert.Equal(0, snapshot["unread_objects"]!.GetValue<int>());
        Assert.Equal(0, api.Writes);
    }

    [Theory]
    [InlineData("share_path_mismatch", "share_path_mismatch")]
    [InlineData("security_privilege_missing", "security_privilege_missing:1300")]
    [InlineData("preflight_privilege_missing", "security_privilege_missing:1300")]
    public void NativeChecksReportSharePathMismatchOrMissingPrivilegeWithoutDiagnosticCapability(string failure, string reason)
    {
        var api = new FakeFileApi(_dir) { FailedRead = failure };
        var report = new FileAuditManager(_dir, _files, api).Reconcile(Policy(Request("check")), new FakeAudit(), Helpers.Now).Report!;

        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal("failed", scope["state"]!.ToString());
        Assert.Equal(reason, scope["reason_code"]!.ToString());
        Assert.Empty(report["snapshots"]!.AsArray());
        Assert.Equal(0, api.Writes);
    }

    [Fact]
    public void IncompleteLocalGroupResolutionAllowsOnlyReadOnlyInventory()
    {
        var api = new FakeFileApi(_dir) { UnresolvedGroupSid = true };
        var manager = new FileAuditManager(_dir, _files, api);
        var check = manager.Reconcile(Policy(Request("check")), new FakeAudit(), Helpers.Now).Report!;
        var scope = Assert.Single(check["scopes"]!.AsArray())!;
        Assert.Equal("coverage_incomplete", scope["reason_code"]!.ToString());
        var snapshot = Assert.Single(check["snapshots"]!.AsArray())!;
        Assert.False(snapshot["local_groups"]!["complete"]!.GetValue<bool>());
        Assert.NotEmpty(snapshot["objects"]!.AsArray());

        manager.Acknowledge(check);
        var apply = manager.Reconcile(Policy(Request("apply", "apply")), new FakeAudit(), Helpers.Now).Report!;
        Assert.Equal("local_group_identity_unavailable", Assert.Single(apply["scopes"]!.AsArray())!["reason_code"]!.ToString());
        Assert.Empty(apply["snapshots"]!.AsArray());
        Assert.Equal(0, api.Writes);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LocalGroupReadFailureLeavesApplyOwnershipAndNativePolicyUntouched(bool unresolvedSid)
    {
        var fileApi = new FakeFileApi(_dir)
        {
            UnresolvedGroupSid = unresolvedSid,
            FailedRead = unresolvedSid ? null : "local_groups"
        };
        var audit = AuditForFilePolicy(out var windowsApi);
        var manager = new FileAuditManager(_dir, _files, fileApi);

        var result = manager.Reconcile(Policy(Request()), audit, Helpers.Now, readDiagnostics: true);

        var report = result.Report!;
        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal("failed", scope["state"]!.ToString());
        Assert.Equal(unresolvedSid ? "local_group_identity_unavailable" : "local_groups_unavailable:5", scope["reason_code"]!.ToString());
        Assert.Null(scope["read_error"]);
        Assert.Empty(report["snapshots"]!.AsArray());
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Null(result.Audit);
        Assert.Equal(1, fileApi.LocalGroupReads);
        Assert.Equal(0, windowsApi.Reads);
        Assert.Equal(0, windowsApi.Writes);
        Assert.Equal(0, fileApi.Writes);

        var state = JsonNode.Parse(File.ReadAllBytes(Path.Combine(_dir, "state.json")))!;
        Assert.Null(state["active"]);
        Assert.Empty(state["masks"]!.AsObject());
        Assert.Empty(state["objects"]!.AsObject());
        Assert.True(JsonNode.DeepEquals(report, state["pending_report"]));
    }

    [Fact]
    public void ApplyReusesTheStrictGroupReadAndKeepsIncompletePageSemantics()
    {
        var fileApi = new FakeFileApi(_dir) { IncompleteGroupPage = true };
        var audit = AuditForFilePolicy(out var windowsApi);
        var manager = new FileAuditManager(_dir, _files, fileApi);

        var report = manager.Reconcile(Policy(Request()), audit, Helpers.Now).Report!;

        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal("partial", scope["state"]!.ToString());
        Assert.Equal("coverage_incomplete", scope["reason_code"]!.ToString());
        var snapshot = Assert.Single(report["snapshots"]!.AsArray())!;
        Assert.False(snapshot["local_groups"]!["complete"]!.GetValue<bool>());
        Assert.True(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(1, fileApi.LocalGroupReads);
        Assert.Equal(1, windowsApi.Writes);
        Assert.Equal(1, fileApi.Writes);
    }

    [Fact]
    public void DomainPolicyPreventsFileMaskWrites()
    {
        var audit = AuditForFilePolicy(out var windows);
        windows.DomainPolicy = true;
        var manager = new FileAuditManager(_dir, _files, new FakeFileApi(_dir) { Windows = windows });
        manager.Reconcile(Policy(Request()), audit, Helpers.Now);
        Assert.True(windows.Reads > 0);
        Assert.Equal(0, windows.Writes);
    }

    private WindowsAuditManager AuditForFilePolicy(out WindowsAuditTests.Api windowsApi)
    {
        windowsApi = new WindowsAuditTests.Api();
        foreach (var guid in FileAuditPolicy.Parse(Config()).RequiredMasks().Keys)
            windowsApi.Values.TryAdd(guid, 0);
        return new WindowsAuditManager(Path.Combine(_dir, "windows-audit"), _files, windowsApi);
    }

    [Theory]
    [InlineData("S-1-5-32-544", null, "S-1-5-32-544")]
    [InlineData(null, "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1001")]
    [InlineData("S-1-5-32-544", "S-1-5-21-1-2-3-1001", null)]
    [InlineData(null, "S-1-5-21-4-5-6-1001", null)]
    [InlineData(null, null, null)]
    public void GroupSidMustBeUniqueAndFromAnAuthoritativeLocalDomain(
        string? builtin, string? account, string? expected)
    {
        if (!OperatingSystem.IsWindows()) return;

        var resolved = NativeFileAuditApi.SelectLocalGroupSid(
            builtin is null ? null : new(builtin), new("S-1-5-32"),
            account is null ? null : new(account), new("S-1-5-21-1-2-3"));
        Assert.Equal(expected, resolved?.Value);
    }

    [Fact]
    public void NativeGroupReadsKeepNetApiStatusAndAcceptPartialPages()
    {
        if (!OperatingSystem.IsWindows()) return;

        NativeFileAuditApi.EnsureLocalGroupRead(0);
        NativeFileAuditApi.EnsureLocalGroupRead(234);
        try
        {
            NativeFileAuditApi.EnsureLocalGroupRead(5);
            Assert.Fail("NetAPI access denied should be reported as a native read failure.");
        }
        catch (FileAuditNativeReadException error)
        {
            Assert.Equal(5u, error.NativeStatus);
        }
    }

    [Fact]
    public void NativeLocalGroupInventoryResolvesTheBuiltinAdministratorsAlias()
    {
        if (!OperatingSystem.IsWindows()) return;

        var groups = new NativeFileAuditApi().LocalGroups(100);
        Assert.Contains(groups["groups"]!.AsArray(), group => group!["group_sid"]!.ToString() == "S-1-5-32-544");
    }

    [Theory]
    [InlineData(true, 1, 0, "present", "global_sacl_present")]
    [InlineData(false, 0, 5, "unknown", "global_sacl_unknown")]
    [InlineData(false, 0, 87, "unknown", "global_sacl_unknown")]
    [InlineData(false, 0, 0, "unknown", "global_sacl_unknown")]
    public void ForeignOrUnreadableGlobalSaclBlocksApplyWithoutTakingOwnership(
        bool readSucceeded, int aceCount, int status, string state, string reason)
    {
        var api = new FakeFileApi(_dir) { GlobalQuery = (readSucceeded, aceCount, (uint)status) };
        var manager = new FileAuditManager(_dir, _files, api);
        var report = manager.Reconcile(Policy(Request()), new FakeAudit(), Helpers.Now).Report!;
        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal(state, manager.GlobalSaclState);
        Assert.Equal("blocked", scope["state"]!.ToString());
        Assert.Equal(reason, scope["reason_code"]!.ToString());
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(0, api.Writes);
    }

    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 0)]
    public void AbsentGlobalSaclAllowsOnlyTheAgentsFolderAceToBeAddedAndRestored(bool readSucceeded, int status)
    {
        var api = new FakeFileApi(_dir) { GlobalQuery = (readSucceeded, 0, (uint)status) };
        api.Object.Row["sacl"] = "S:foreign";
        var original = api.Object.Describe();
        var manager = new FileAuditManager(_dir, _files, api);
        var result = manager.Reconcile(Policy(Request()), new FakeAudit(), Helpers.Now);
        var report = result.Report!;
        Assert.Equal("absent", manager.GlobalSaclState);
        Assert.Equal("applied", result.Audit!["windows_audit"]!["management_state"]!.ToString());
        Assert.Equal("verified", report["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("ok", report["scopes"]![0]!["reason_code"]!.ToString());
        Assert.True(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal("S:foreign-plus", api.Object.Row["sacl"]!.ToString());
        Assert.Equal(1, api.Writes);
        manager.Acknowledge(report);

        var restarted = new FileAuditManager(_dir, _files, api);
        var restored = restarted.Reconcile(Policy(Request("restore", "two")), new FakeAudit(), Helpers.Now).Report!;
        Assert.Equal("absent", restarted.GlobalSaclState);
        Assert.Equal("verified", restored["scopes"]![0]!["state"]!.ToString());
        Assert.False(restored["ownership_remaining"]!.GetValue<bool>());
        Assert.True(JsonNode.DeepEquals(original, api.Object.Row));
        Assert.Equal(2, api.Writes);
    }

    [Theory]
    [InlineData("check", "global_sacl_present", "global_sacl_present", 1)]
    [InlineData("check", "managed_by_gpo", "managed_by_gpo", 1)]
    [InlineData("apply", "global_sacl_unknown", "global_sacl_unknown", 0)]
    [InlineData("restore", "global_sacl_unknown", "global_sacl_unknown", 0)]
    public void OnlyChecksUseTheReadOnlyPreflightAndPolicyCanStillBlock(string action, string owner, string reason, int checkCalls)
    {
        var api = new FakeFileApi(_dir) { Owner = owner };
        var manager = new FileAuditManager(_dir, _files, api);
        var report = manager.Reconcile(Policy(Request(action)), new FakeAudit(), Helpers.Now, readDiagnostics: true).Report!;
        var scope = Assert.Single(report["scopes"]!.AsArray())!;
        Assert.Equal("blocked", scope["state"]!.ToString());
        Assert.Equal(reason, scope["reason_code"]!.ToString());
        Assert.Equal(checkCalls, api.CheckPreflightCalls);
        Assert.Equal(0, api.Writes);
    }

    [Theory]
    [InlineData("check")]
    [InlineData("apply")]
    [InlineData("restore")]
    public void InventoryAndAuditReportMatchPythonByteForByte(string name)
    {
        var vector=Vectors.Load("file-audit-inventory.json").AsArray().Single(x => x!["name"]!.ToString() == name)!;
        var api=new FakeFileApi(_dir);
        foreach (var step in vector["steps"]!.AsArray())
        {
            var manager=new FileAuditManager(_dir,_files,api);
            var report=manager.Reconcile(Policy(step!["request"]!.AsObject()),new FakeAudit(),Iso8601.ParseUtc(vector["now"]!.ToString())).Report!;
            Assert.Equal(step["report_canonical"]!.ToString(),CanonicalJson.Serialize(report));
            if (Environment.GetEnvironmentVariable("SLI_DOTNET_INTEROP_DIR") is { Length: > 0 } target)
            {
                Directory.CreateDirectory(target);
                File.WriteAllText(Path.Combine(target,"file-inventory-"+name+"-"+report["action"]+".json"),new JsonObject { ["request"]=step["request"]!.DeepClone(),["report"]=report.DeepClone() }.ToJsonString());
            }
            manager.Acknowledge(report);
        }
    }

    [Fact]
    public void DefaultCheckIsReadOnlyAndPendingReportSurvivesRestartUntilExactAck()
    {
        var api = new FakeFileApi(_dir); var policy = Policy(Request("check"));
        var manager = new FileAuditManager(_dir,_files,api);
        var report = manager.Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal(0,api.Writes);
        Assert.Equal("sacl_missing",report["scopes"]![0]!["reason_code"]!.ToString());
        var restarted = new FileAuditManager(_dir,_files,api);
        Assert.Equal(CanonicalJson.Serialize(report),CanonicalJson.Serialize(restarted.Reconcile(policy,new FakeAudit(),Helpers.Now.AddMinutes(1)).Report));
        restarted.Acknowledge(new JsonObject());
        Assert.NotNull(restarted.Reconcile(policy,new FakeAudit(),Helpers.Now).Report);
        restarted.Acknowledge(report);
        Assert.Null(restarted.Reconcile(policy,new FakeAudit(),Helpers.Now).Report);
    }

    [Fact]
    public void ApplyUsesExactInheritancePlanAndVerifiesOwnerDaclAndSaclAfterWrite()
    {
        var api = new FakeFileApi(_dir);
        var manager = new FileAuditManager(_dir,_files,api);
        var report = manager.Reconcile(Policy(Request()),new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal("verified",report["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:exact-inheritance",api.Object.Row["sacl"]!.ToString());
        Assert.Equal(1,api.Writes);
        Assert.Equal("confirmed",JsonNode.Parse(File.ReadAllBytes(Path.Combine(_dir,"state.json")))!["objects"]![@"C:\synthetic"]!["phase"]!.ToString());
        manager.Acknowledge(report);
        var restored = manager.Reconcile(Policy(Request("restore","two")),new FakeAudit(),Helpers.Now).Report!;
        Assert.False(restored["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal("S:old",api.Object.Row["sacl"]!.ToString());
    }

    [Fact]
    public void SupersededRollbackAckUnblocksAnotherShareAndCurrentReceiptsSurviveRestart()
    {
        var api = new FakeFileApi(_dir);
        const string path = @"C:\projects";
        var projects = new FakeFileApi.FakeObject(api, path);
        api.AdditionalRoots.Add(path, projects);
        var audit = new FakeAudit();
        var manager = new FileAuditManager(_dir, _files, api);
        AgentPolicy Command(string action, string revision, bool original = false)
        {
            var request = Request(action, "command-" + revision);
            request["config"]!["policy_revision"] = revision;
            request["command"]!["policy_revision"] = revision;
            if (!original)
            {
                var root = request["config"]!["roots"]![0]!;
                root["collection_scope_id"] = "scope:projects";
                root["path"] = path;
                root["share_name"] = "Projects";
                request["command"]!["collection_scope_ids"] = new JsonArray("scope:projects");
            }
            return Policy(request);
        }

        JsonObject Run(AgentPolicy command) => Assert.IsType<JsonObject>(manager.Reconcile(command, audit, Helpers.Now).Report);
        var apply = Command("apply", "16");
        var restore = Command("restore", "17");
        var reassign = Command("apply", "18");
        manager.Acknowledge(Run(Command("apply", "13", original: true)));
        var old = Run(Command("restore", "14", original: true));
        Assert.Equal("S:old", api.Object.Row["sacl"]!.ToString());
        manager = new FileAuditManager(_dir, _files, api);
        Assert.True(JsonNode.DeepEquals(old, Run(apply)));
        Assert.Equal("S:old", projects.Row["sacl"]!.ToString());
        manager.Acknowledge(old);

        var applied = Run(apply);
        Assert.Equal("16", applied["policy_revision"]!.ToString());
        Assert.Equal("S:exact-inheritance", projects.Row["sacl"]!.ToString());
        manager.Acknowledge(applied);
        var rollback = Run(restore);
        Assert.Equal("17", rollback["policy_revision"]!.ToString());
        Assert.Equal("verified", rollback["scopes"]![0]!["state"]!.ToString());
        Assert.False(rollback["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal("S:old", projects.Row["sacl"]!.ToString());
        manager = new FileAuditManager(_dir, _files, api);
        manager.Acknowledge(old);
        Assert.True(JsonNode.DeepEquals(rollback, Run(restore)));
        Assert.True(JsonNode.DeepEquals(rollback, Run(reassign)));
        manager.Acknowledge(rollback);
        var assigned = Run(reassign);
        Assert.Equal("18", assigned["policy_revision"]!.ToString());
        Assert.Equal("verified", assigned["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:exact-inheritance", projects.Row["sacl"]!.ToString());
        manager.Acknowledge(assigned);
        Assert.Null(manager.Reconcile(reassign, audit, Helpers.Now).Report);
    }

    [Fact]
    public void AddingAndRestoringSecondSharePreservesFirstShareOwnership()
    {
        var api = new FakeFileApi(_dir);
        var secondPath = @"C:\projects";
        var second = new FakeFileApi.FakeObject(api, secondPath);
        api.AdditionalRoots.Add(secondPath, second);
        var manager = new FileAuditManager(_dir, _files, api);
        var audit = new FakeAudit();
        var first = manager.Reconcile(Policy(Request()), audit, Helpers.Now).Report!;
        manager.Acknowledge(first);

        var config = Config();
        var addedRoot = config["roots"]![0]!.DeepClone().AsObject();
        addedRoot["collection_scope_id"] = "scope:two";
        addedRoot["path"] = secondPath;
        addedRoot["share_name"] = "Projects";
        config["roots"]!.AsArray().Add(addedRoot);
        var applyBoth = Request("apply", "both", config);
        applyBoth["command"]!["collection_scope_ids"] = new JsonArray("scope:one", "scope:two");
        for (int i = 0; i < 2; i++)
        {
            var applied = manager.Reconcile(Policy(applyBoth), audit, Helpers.Now.AddSeconds(i + 1)).Report!;
            Assert.Equal("verified", applied["scopes"]![0]!["state"]!.ToString());
            manager.Acknowledge(applied);
        }
        Assert.Equal("S:exact-inheritance", api.Object.Row["sacl"]!.ToString());
        Assert.Equal("S:exact-inheritance", second.Row["sacl"]!.ToString());

        var restoreSecond = Request("restore", "second-only", config.DeepClone().AsObject());
        restoreSecond["command"]!["collection_scope_ids"] = new JsonArray("scope:two");
        var restored = manager.Reconcile(Policy(restoreSecond), audit, Helpers.Now.AddSeconds(3)).Report!;
        Assert.Equal("verified", restored["scopes"]![0]!["state"]!.ToString());
        Assert.False(restored["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal("S:old", second.Row["sacl"]!.ToString());
        Assert.Equal("S:exact-inheritance", api.Object.Row["sacl"]!.ToString());
        manager.Acknowledge(restored);

        var restoreFirst = manager.Reconcile(Policy(Request("restore", "first-only")), audit, Helpers.Now.AddSeconds(4)).Report!;
        Assert.Equal("verified", restoreFirst["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("S:old", api.Object.Row["sacl"]!.ToString());
    }

    [Fact]
    public async Task RoundSixDcLifecycleDeliversRestoresAndRecoversThePreviousConflict()
    {
        var audit = AuditForFilePolicy(out var windows);
        var api = new FakeFileApi(_dir) { Windows = windows, GlobalQuery = (true, 0, 0), EmptyReadback = "S:AINO_ACCESS_CONTROL" };
        api.Object.Row["sacl"] = "";
        var policy = Policy(null);
        string[] groups = ["logons", "policy_changes"];
        var dc = policy with { AdDc = new JsonObject(), Control = policy.Control with { DcAuditGroups = groups } };
        foreach (var item in DcAuditPlan.Requirements(groups)) windows.Values[item.Guid] = item.Mask;
        var masks = FileAuditPolicy.Parse(Config()).RequiredMasks();
        foreach (var (guid, mask) in masks)
            windows.Values[guid] = guid[..8] is "0cce9215" or "0cce922f" ? mask : 0;
        var before = new Dictionary<string,int>(windows.Values);
        JsonObject Run(string action, int revision, int minute)
        {
            var request = Request(action, $"command-{revision}");
            request["config"]!["policy_revision"] = revision.ToString();
            request["command"]!["policy_revision"] = revision.ToString();
            var manager = new FileAuditManager(_dir, _files, api);
            var report = manager.Reconcile(dc with { Revision = revision, FileAuditRequest = request },
                audit, Helpers.Now.AddMinutes(minute)).Report!;
            manager.Acknowledge(report);
            return report;
        }
        using var key = Helpers.NewKey();
        var signer = Helpers.Signer(key);
        using var queue = Helpers.Queue(Path.Combine(_dir, "spool"));
        SignedPacket Capture(string revision, params EventRow[] rows)
        {
            var config = Config();
            config["policy_revision"] = revision;
            var module = new FileAuditModule(Helpers.HostId, FileAuditPolicy.Parse(config),
                new FileAuditTests.RowsSource(rows), (_, _) => { });
            var sample = module.Collect(queue.Captured(FileAuditPolicy.ModuleId), Helpers.Now);
            return queue.Capture(signer, Helpers.AgentId, sample, Helpers.Now);
        }
        for (int i = 0; i < 3; i++)
        {
            var packet = Capture("18");
            Assert.True(queue.Acknowledge(packet, Helpers.Receipt(packet)));
        }
        var stale = Capture("18");
        Assert.Equal(4, stale.Envelope.Sequence);
        Assert.Empty(stale.Payload["records"]!.AsArray());
        var received = new List<int>();
        var server = new FakeServer { Override = (packet, attempt) =>
        {
            PacketVerifier.Verify(packet.ToJson(), key);
            if (packet.Envelope.PolicyRevision != "23")
            {
                var refusal = Helpers.ExpiredReceipt(packet);
                refusal["error_code"] = Receipt.FileAuditInvalid;
                refusal["transport_advanced"] = false;
                refusal["error_reason"] = attempt == 1 ? Receipt.FileAuditActivityUnavailable : Receipt.FileAuditRevisionMismatch;
                if (attempt == 1) refusal["status"] = "retry_later";
                else refusal["policy_revision"] = "23";
                return refusal;
            }
            Assert.Equal("23", packet.Payload["context"]!["policy_revision"]!.ToString());
            received.AddRange(packet.Payload["records"]!.AsArray().Select(r => r!["payload"]!["event_id"]!.GetValue<int>()));
            return null;
        }};
        var delivery = new PacketDelivery(queue, server, signer);
        Assert.False((await delivery.DeliverOnceAsync()).Success);
        Assert.Equal("verified", Run("apply", 23, 0)["scopes"]![0]!["state"]!.ToString());
        Assert.All(masks, pair => Assert.Equal(pair.Value, windows.Values[pair.Key]));
        Capture("23");
        int[] ids = [4663, 4663, 4670, 4663, 4670, 4663, 4660];
        int[] records = [96146, 96148, 96149, 96152, 96153, 96155, 96156];
        var events = Capture("23", ids.Select((id, i) => FileAuditTests.NativeRow(records[i], id,
            id == 4660 ? "" : @"C:\synthetic\note.txt", 10 + i)).ToArray());
        Assert.Equal(6, events.Envelope.Sequence);
        Assert.Equal(7, events.Envelope.RecordCount);
        await delivery.DeliverOnceAsync();
        await delivery.DeliverOnceAsync();
        var failures = new List<string>();
        if (!received.SequenceEqual(ids) || queue.Pending().Count != 0) failures.Add($"delivery: {received.Count}/7");

        // Fork at unassign so the recovery check also runs after a successful clean rollback.
        var statePath = Path.Combine(_dir, "state.json");
        var auditPath = Path.Combine(_dir, "windows-audit", "state.json");
        var applied = _files.ReadAll(statePath)!;
        var journal = _files.ReadAll(auditPath)!;
        var restored = Run("restore", 24, 6);
        if (restored["scopes"]![0]!["reason_code"]!.ToString() != "ok" || restored["ownership_remaining"]!.GetValue<bool>()
            || before.Any(pair => windows.Values[pair.Key] != pair.Value) || api.Object.Row["sacl"]!.ToString() != api.EmptyReadback)
            failures.Add($"rollback: {restored["scopes"]![0]!["reason_code"]}");

        _files.WriteAtomic(statePath, applied);
        _files.WriteAtomic(auditPath, journal);
        foreach (var (guid, mask) in masks) windows.Values[guid] = mask;
        api.Object.Row["sacl"] = "S:foreign";
        foreach (var pair in before) windows.Values[pair.Key] = pair.Value;
        Assert.Equal("policy_blocked", Run("restore", 24, 7)["scopes"]![0]!["reason_code"]!.ToString());
        api.Object.Row["sacl"] = api.EmptyReadback;
        var writes = (api.Writes, windows.Writes);
        var healed = Run("restore", 24, 8);
        if (healed["recovered_object_id"]?.ToString() != "1:2:3" || healed["ownership_remaining"]!.GetValue<bool>()
            || healed["scopes"]![0]!["reason_code"]!.ToString() != "ok" || writes != (api.Writes, windows.Writes))
            failures.Add($"self-heal: {healed["scopes"]![0]!["reason_code"]}");
        Assert.True(failures.Count == 0, string.Join(", ", failures));
    }

    [Theory]
    [InlineData("S:AI", 0)]
    [InlineData("S:", 3)]
    [InlineData("", 0)]
    [InlineData("S:AI", 1)]
    public void DcUnassignRestoresOnlyFileAuditChangesAfterChildAclEditAndDeletion(string emptyReadback, int originalMask)
    {
        var audit = AuditForFilePolicy(out var windows);
        var api = new FakeFileApi(_dir) { GlobalQuery = (true, 0, 0), Windows = windows, EmptyReadback = emptyReadback };
        api.Object.Row["sacl"] = "";
        var rootDacl = api.Object.Row["dacl"]!.ToString();
        var masks = FileAuditPolicy.Parse(Config()).RequiredMasks();
        foreach (var guid in masks.Keys) windows.Values[guid] = originalMask;
        string[] groups = ["logons", "policy_changes"];
        foreach (var item in DcAuditPlan.Requirements(groups)) windows.Values[item.Guid] = item.Mask;
        var before = new Dictionary<string, int>(windows.Values);
        var policy = Policy(null);
        var dc = policy with { AdDc = new JsonObject(), Control = policy.Control with { DcAuditGroups = groups } };
        var manager = new FileAuditManager(_dir, _files, api);
        JsonObject Run(string action, int minute) => manager.Reconcile(
            dc with { FileAuditRequest = Request(action, action) }, audit, Helpers.Now.AddMinutes(minute)).Report!;

        var applied = Run("apply", 0);
        Assert.Equal("absent", manager.GlobalSaclState);
        Assert.Equal("verified", applied["scopes"]![0]!["state"]!.ToString());
        Assert.All(masks, pair => Assert.Equal(before[pair.Key] | pair.Value, windows.Values[pair.Key]));
        manager.Acknowledge(applied);

        api.ChildNames = ["note.txt"];
        api.ChildSacl = "S:exact-inheritance";
        api.ChildDacl = "D:(A;;FR;;;SY)";
        var check = Run("check", 1);
        Assert.Equal(api.ChildDacl, check["snapshots"]![0]!["objects"]![1]!["dacl"]!.ToString());
        Assert.Equal(rootDacl, api.Object.Row["dacl"]!.ToString());
        manager.Acknowledge(check);
        api.ChildNames = [];

        var restored = Run("restore", 4);
        var scope = Assert.Single(restored["scopes"]!.AsArray())!;
        Assert.Equal("verified", scope["state"]!.ToString());
        Assert.Equal("ok", scope["reason_code"]!.ToString());
        Assert.False(restored["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(emptyReadback, api.Object.Row["sacl"]!.ToString());
        Assert.Equal(rootDacl, api.Object.Row["dacl"]!.ToString());
        Assert.Equal(2, api.Writes);
        Assert.All(before, pair => Assert.Equal(pair.Value, windows.Values[pair.Key]));
        Assert.All(masks.Keys, guid => Assert.Equal(before[guid], scope["actual_masks"]![guid]!.GetValue<int>()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ABlockedUnassignCanFinishWithoutWritingTheRestoredOrAcceptedFolder(bool accept)
    {
        var api = new FakeFileApi(_dir);
        var audit = new RolledBackAudit();
        var manager = new FileAuditManager(_dir, _files, api);
        manager.Acknowledge(manager.Reconcile(Policy(Request()), audit, Helpers.Now).Report!);
        audit.Blocked = true;
        api.Object.Row["sacl"] = "S:foreign";
        var blocked = manager.Reconcile(Policy(Request("restore","blocked")), audit, Helpers.Now).Report!;
        Assert.Equal("policy_blocked", blocked["scopes"]![0]!["reason_code"]!.ToString());
        manager.Acknowledge(blocked);
        var retry = Request("restore","retry");
        if (accept) retry["accept_after"] = "blocked";
        else api.Object.Row["sacl"] = "S:old";
        var restored = manager.Reconcile(Policy(retry), audit, Helpers.Now).Report!;
        Assert.Equal("ok", restored["scopes"]![0]!["reason_code"]!.ToString());
        Assert.False(restored["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(accept ? null : "1:2:3", restored["recovered_object_id"]?.ToString());
        Assert.Equal(accept ? "S:foreign" : "S:old", api.Object.Row["sacl"]!.ToString());
        Assert.Equal(1, api.Writes);
        var restarted = new FileAuditManager(_dir, _files, api);
        Assert.True(JsonNode.DeepEquals(restored, restarted.Reconcile(Policy(retry), audit, Helpers.Now).Report));
        restarted.Acknowledge(restored);
        Assert.Null(restarted.Reconcile(Policy(retry), audit, Helpers.Now).Report);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("sacl")]
    [InlineData("owner_sid")]
    [InlineData("dacl")]
    [InlineData("object_id")]
    [InlineData("mask")]
    [InlineData("legacy")]
    public void DcConflictRequiresTheEntireOriginalOrOneExplicitAcceptance(string? changed)
    {
        var audit = AuditForFilePolicy(out var windows);
        var api = new FakeFileApi(_dir) { Windows = windows, GlobalQuery = (true, 0, 0) };
        var row = api.Object.Row;
        row["sacl"] = "";
        string[] groups = ["logons", "policy_changes"];
        foreach (var item in DcAuditPlan.Requirements(groups)) windows.Values[item.Guid] = item.Mask;
        var original = new Dictionary<string, int>(windows.Values);
        var policy = Policy(null);
        var dc = policy with { AdDc = new JsonObject(), Control = policy.Control with { DcAuditGroups = groups } };
        JsonObject Run(string action, string id, string? acceptAfter = null)
        {
            var request = Request(action, id);
            if (acceptAfter is not null) request["accept_after"] = acceptAfter;
            var manager = new FileAuditManager(_dir, _files, api);
            var report = manager.Reconcile(dc with { FileAuditRequest = request }, audit, Helpers.Now).Report!;
            manager.Acknowledge(report);
            return report;
        }

        Assert.Equal("verified", Run("apply", "first")["scopes"]![0]!["state"]!.ToString());
        row["sacl"] = "S:foreign";
        Run("apply", "foreign");
        Assert.Equal("conflict", Records()[@"C:\synthetic"]!["phase"]!.ToString());
        foreach (var pair in original) windows.Values[pair.Key] = pair.Value;
        row["sacl"] = "S:AI";
        if (changed == "mask") windows.Values[FileAuditPolicy.Parse(Config()).RequiredMasks().Keys.First()] = 1;
        else if (changed == "legacy")
        {
            var path = Path.Combine(_dir, "state.json");
            var state = JsonNode.Parse(_files.ReadAll(path)!)!.AsObject();
            state.Remove("original_masks");
            state["objects"]![@"C:\synthetic"]!.AsObject().Remove("security_hash");
            _files.WriteAtomic(path, CanonicalJson.ToBytes(state));
        }
        else if (changed is not null) row[changed] = changed == "owner_sid" ? "S-1-5-19" : "S:foreign";
        var expected = row.DeepClone();
        var expectedMasks = new Dictionary<string, int>(windows.Values);
        var retry = Run("apply", "retry");
        if (changed is not null)
        {
            Assert.Equal("blocked", retry["scopes"]![0]!["state"]!.ToString());
            Assert.Null(retry["recovered_object_id"]);
            Assert.Equal(1, api.Writes);
            Assert.All(expectedMasks, pair => Assert.Equal(pair.Value, windows.Values[pair.Key]));
            retry = Run("apply", "accept", "retry");
            Assert.Null(retry["recovered_object_id"]);
        }
        else Assert.Equal("1:2:3", retry["recovered_object_id"]!.ToString());
        Assert.Equal("ok", retry["scopes"]![0]!["reason_code"]!.ToString());
        Assert.Equal(2, api.Writes);
        var restored = Run("restore", "last");
        Assert.Equal("ok", restored["scopes"]![0]!["reason_code"]!.ToString());
        Assert.False(restored["ownership_remaining"]!.GetValue<bool>());
        Assert.True(JsonNode.DeepEquals(expected, row));
        Assert.All(expectedMasks, pair => Assert.Equal(pair.Value, windows.Values[pair.Key]));
    }

    [Theory]
    [InlineData("S:AI(AU;SA;FR;;;SY)")]
    [InlineData("S:AI")]
    public void ForeignRootSaclAfterApplyIsKeptAndTurningOffFinishes(string foreign)
    {
        var api = new FakeFileApi(_dir) { GlobalQuery = (true, 0, 0) };
        api.Object.Row["sacl"] = "";
        var manager = new FileAuditManager(_dir, _files, api);
        var audit = new FakeAudit();
        manager.Acknowledge(manager.Reconcile(Policy(Request()), audit, Helpers.Now).Report!);
        api.Object.Row["sacl"] = foreign;
        var report = manager.Reconcile(Policy(Request("restore", "two")), audit, Helpers.Now).Report!;
        Assert.Equal("verified", report["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("ok", report["scopes"]![0]!["reason_code"]!.ToString());
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(foreign, api.Object.Row["sacl"]!.ToString());
        Assert.Equal(1, api.Writes);
    }

    [Theory]
    [InlineData("S:AI")]
    [InlineData("S:AI(AU;SA;FR;;;SY)")]
    [InlineData("S:PAI")]
    public void InterruptedRestoreRechecksTheRootWithoutRewritingIt(string readback)
    {
        var api = new FakeFileApi(_dir) { EmptyReadback = "S:AI" };
        api.Object.Row["sacl"] = "";
        var manager = new FileAuditManager(_dir, _files, api);
        var audit = new FakeAudit();
        manager.Acknowledge(manager.Reconcile(Policy(Request()), audit, Helpers.Now).Report!);
        var restore = Policy(Request("restore", "two"));
        api.FailAfterWrite = true;
        var interrupted = manager.Reconcile(restore, audit, Helpers.Now).Report!;
        Assert.Equal("restore_incomplete", interrupted["scopes"]![0]!["reason_code"]!.ToString());
        manager.Acknowledge(interrupted);

        api.Object.Row["sacl"] = readback;
        var restarted = new FileAuditManager(_dir, _files, api);
        var report = restarted.Reconcile(restore, audit, Helpers.Now).Report!;
        Assert.Equal("verified", report["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("ok", report["scopes"]![0]!["reason_code"]!.ToString());
        Assert.False(report["ownership_remaining"]!.GetValue<bool>());
        Assert.Equal(readback, api.Object.Row["sacl"]!.ToString());
        Assert.Equal(2, api.Writes);
    }

    [Fact]
    public void ForeignReadbackNeverBecomesOwnedAndRestoreDoesNotOverwriteIt()
    {
        var api = new FakeFileApi(_dir) { ForeignReadback = true };
        var manager = new FileAuditManager(_dir,_files,api);
        var report = manager.Reconcile(Policy(Request()),new FakeAudit(),Helpers.Now).Report!;
        Assert.NotEqual("verified",report["scopes"]![0]!["state"]!.ToString());
        manager.Acknowledge(report);
        manager.Reconcile(Policy(Request("restore","two")),new FakeAudit(),Helpers.Now);
        Assert.Equal(1,api.Writes);
        Assert.Equal("S:foreign",api.Object.Row["sacl"]!.ToString());
    }

    [Fact]
    public void GpoAuditMasksMaySupplyPolicyWhileLocalFileSaclRemainsUnmanagedByGpo()
    {
        var api=new FakeFileApi(_dir) { AuditOwner="managed_by_gpo" };
        var report=new FileAuditManager(_dir,_files,api).Reconcile(Policy(Request()),new FakeAudit("blocked"),Helpers.Now).Report!;
        Assert.Equal("verified",report["scopes"]![0]!["state"]!.ToString()); Assert.Equal(1,api.Writes);
    }

    [Fact]
    public void OwnerAndDaclReadbackDriftBlocksOwnershipEvenWhenSaclMatches()
    {
        var api=new FakeFileApi(_dir) { ChangeDacl=true };
        var report=new FileAuditManager(_dir,_files,api).Reconcile(Policy(Request()),new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal("partial",report["scopes"]![0]!["state"]!.ToString());
        Assert.Equal("conflict",JsonNode.Parse(File.ReadAllBytes(Path.Combine(_dir,"state.json")))!["objects"]![@"C:\synthetic"]!["phase"]!.ToString());
    }

    [Fact]
    public void SharedPolicyConflictBlocksRestoreBeforeAnyNativeSaclWrite()
    {
        var api=new FakeFileApi(_dir); var manager=new FileAuditManager(_dir,_files,api);
        var applied=manager.Reconcile(Policy(Request()),new FakeAudit(),Helpers.Now).Report!; manager.Acknowledge(applied);
        var blocked=manager.Reconcile(Policy(Request("restore","restore-blocked")),new FakeAudit("blocked"),Helpers.Now).Report!;
        Assert.Equal(1,api.Writes); Assert.Equal("blocked",blocked["scopes"]![0]!["state"]!.ToString());
    }

    [Fact]
    public void CrashAfterNativeWriteRecoversExactNormalizationWithoutRepeatingMutation()
    {
        var api = new FakeFileApi(_dir) { FailAfterWrite = true };
        var policy = Policy(Request());
        var manager = new FileAuditManager(_dir,_files,api);
        var first = manager.Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        manager.Acknowledge(first);
        var report = new FileAuditManager(_dir,_files,api).Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal("verified",report["scopes"]![0]!["state"]!.ToString()); Assert.Equal(1,api.Writes);
    }

    [Theory]
    [InlineData(false,"ok")]
    [InlineData(true,"managed_by_gpo")]
    [InlineData(true,"global_sacl_present")]
    public void WritesRequireManagementAndOwnership(bool manage, string owner)
    {
        var api = new FakeFileApi(_dir) { Owner = owner };
        var report = new FileAuditManager(_dir,_files,api).Reconcile(Policy(Request(),manage),new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal(0,api.Writes); Assert.Equal("blocked",report["scopes"]![0]!["state"]!.ToString());
    }

    [Fact]
    public void OversizedDescriptorAndTraversalLimitsProduceBoundedPartialEvidence()
    {
        var api = new FakeFileApi(_dir); api.Object.Row["dacl"] = new string('x',40000);
        var config = Config(); config["max_bytes"]=1024; config["inventory_objects"]=1;
        var report = new FileAuditManager(_dir,_files,api).Reconcile(Policy(Request("check",config:config)),new FakeAudit(),Helpers.Now).Report!;
        var snapshot = report["snapshots"]![0]!;
        Assert.Empty(snapshot["objects"]!.AsArray()); Assert.Equal("partial",snapshot["completeness"]!.ToString());
        Assert.True(CanonicalJson.ToBytes(snapshot).Length <= 48*1024);
    }

    [Theory]
    [InlineData("inventory_depth",0,false)]
    [InlineData("inventory_objects",1,false)]
    [InlineData("inventory_depth",16,true)]
    public void OnlyUnreadableChildrenAreCoverageGaps(string limit,int value,bool denyChild)
    {
        var api=new FakeFileApi(_dir) { ChildNames=["child"],RejectChildren=denyChild };
        var config=Config(); config[limit]=value;
        var report=new FileAuditManager(_dir,_files,api).Reconcile(Policy(Request("check",config:config)),new FakeAudit(),Helpers.Now).Report!;
        var snapshot = report["snapshots"]![0]!;
        Assert.Equal(limit == "inventory_objects",snapshot["has_more"]!.GetValue<bool>());
        Assert.Equal(denyChild ? 1 : 0,snapshot["unread_objects"]!.GetValue<int>());
        if (denyChild) Assert.Equal("directory_reparse_point",report["scopes"]![0]!["reason_code"]!.ToString());
        else if (limit == "inventory_depth") Assert.Equal(2,snapshot["objects"]!.AsArray().Count);
        Assert.Equal(0,api.Writes);
    }

    [Fact]
    public void OldCompletedApplyGetsOneRescanWhenTheServerRequestsIt()
    {
        var api = new FakeFileApi(_dir);
        var manager = new FileAuditManager(_dir,_files,api);
        var policy = Policy(Request());
        var original = manager.Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        manager.Acknowledge(original);
        Assert.Null(manager.Reconcile(policy,new FakeAudit(),Helpers.Now.AddSeconds(1)).Report);

        var updated = policy with { FileAuditRetryPagedApply = true };
        var retry = manager.Reconcile(updated,new FakeAudit(),Helpers.Now.AddSeconds(2)).Report!;
        Assert.Equal("verified",retry["scopes"]![0]!["state"]!.GetValue<string>());
        Assert.NotEqual(original["snapshots"]![0]!["scan_id"]!.ToString(),retry["snapshots"]![0]!["scan_id"]!.ToString());
        manager.Acknowledge(retry);
        var restarted = new FileAuditManager(_dir,_files,api);
        Assert.Null(restarted.Reconcile(updated,new FakeAudit(),Helpers.Now.AddSeconds(3)).Report);
        Assert.Equal(1,api.Writes);
    }

    [Fact]
    public void PagedUnicodeApplyAndCheckVerifyWithExtraAuditPolicyBits()
    {
        const string root = @"C:\synthetic\Обмен";
        var api = new FakeFileApi(_dir) {
            ChildNames = Enumerable.Range(0, 140).Select(index => $"item-{index}.txt").ToArray(),
            ChildSacl = "S:exact-inheritance"
        };
        api.Object.Row["sacl"] = "S:exact-inheritance";
        var config = Config();
        config["roots"]![0]!["path"] = root;
        config["max_bytes"] = 12 * 1024;
        var manager = new FileAuditManager(_dir, _files, api);
        foreach (string action in new[] { "apply", "check" })
        {
            var policy = Policy(Request(action, action, (JsonObject)config.DeepClone()));
            bool more;
            int count = 0;
            int page = 0;
            do
            {
                var report = manager.Reconcile(policy, new FakeAudit(), Helpers.Now.AddSeconds(page)).Report!;
                var snapshot = report["snapshots"]![0]!;
                var scope = report["scopes"]![0]!;
                var objects = snapshot["objects"]!.AsArray();
                more = snapshot["has_more"]!.GetValue<bool>();
                Assert.Equal(page == 0, objects.Any(item => item!["path"]!.ToString() == root));
                Assert.Equal(more ? "partial" : "verified", scope["state"]!.ToString());
                Assert.Equal(3, scope["actual_masks"]!["0cce922f-69ae-11d9-bed3-505054503030"]!.GetValue<int>());
                count += objects.Count;
                page++;
                manager.Acknowledge(report);
            } while (more);
            Assert.True(page > 1);
            Assert.Equal(141, count);
        }
        Assert.Equal(0, api.Writes);
    }

    [Fact]
    public void PagedInventoryKeepsEarlierMissingSaclEvidenceAcrossRestartAndAck()
    {
        var api=new FakeFileApi(_dir) { ChildNames=["child"],ChildSacl="S:exact-inheritance" }; api.Object.Row["dacl"]=new string('x',500);
        var config=Config(); config["max_bytes"]=1024; var policy=Policy(Request("check",config:config));
        var manager=new FileAuditManager(_dir,_files,api); var first=manager.Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        Assert.True(first["snapshots"]![0]!["has_more"]!.GetValue<bool>()); Assert.Single(first["snapshots"]![0]!["objects"]!.AsArray());
        manager.Acknowledge(first);
        var last=new FileAuditManager(_dir,_files,api).Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        Assert.False(last["snapshots"]![0]!["has_more"]!.GetValue<bool>()); Assert.Equal(1,last["snapshots"]![0]!["page_number"]!.GetValue<int>());
        Assert.False(last["snapshots"]![0]!["objects"]![0]!["sacl_missing"]!.GetValue<bool>());
        Assert.Equal("sacl_missing",last["scopes"]![0]!["reason_code"]!.ToString()); Assert.Equal("partial",last["scopes"]![0]!["state"]!.ToString());
    }

    [Theory]
    [InlineData(1,25000)]
    [InlineData(500,199)]
    [InlineData(0,25)]
    [InlineData(0,90)]
    public void WholeTree(int width,int size)
    {
        var api = new FakeFileApi(_dir) { Tree = path => Enumerable.Range(0,
            width == 0 ? (path.Count(c => c == '\\') <= size ? 1 : 0) :
            path.Count(c => c == '\\') switch { 1 => width, 2 => size, _ => 0 }).Select(i => $"d{i:D5}") };
        var config = Config();
        if (size == 90) config["inventory_objects"] = 20;
        var policy = Policy(Request("check",config:config));
        var manager = new FileAuditManager(_dir,_files,api);
        var paths = new HashSet<string>();
        int pages=0,gaps=0;
        while (true)
        {
            var report = manager.Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
            var snapshot = report["snapshots"]![0]!;
            foreach (var row in snapshot["objects"]!.AsArray()) Assert.True(paths.Add(row!["path"]!.ToString()));
            gaps+=snapshot["unread_objects"]!.GetValue<int>();
            Assert.True(_files.Length(Path.Combine(_dir,"state.json")) < 8*1024*1024);
            manager.Acknowledge(report);
            if (++pages <= 4) manager = new FileAuditManager(_dir,_files,api);
            if (!snapshot["has_more"]!.GetValue<bool>()) break;
        }
        Assert.Equal(1+(width==0 ? size : width*(size+1)),paths.Count);
        Assert.Equal(0,gaps);
    }

    private bool ReadInventoryPage(FileAuditManager manager, AgentPolicy policy, DateTimeOffset now, List<string> paths)
    {
        var report = manager.Reconcile(policy,new FakeAudit(),now).Report!;
        var page = report["snapshots"]![0]!;
        paths.AddRange(page["objects"]!.AsArray().Select(row => row!["path"]!.ToString()));
        manager.Acknowledge(report);
        return page["has_more"]!.GetValue<bool>();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LargeDirectoryResumesInOrderAcrossPages(bool restart)
    {
        var names = Enumerable.Range(0,1000).Select(i => $"file{i:D4}").ToArray();
        var api = new FakeFileApi(_dir) { ChildNames = names.Reverse().ToArray() };
        api.Object.LastWriteTime = 1;
        var manager = new FileAuditManager(_dir,_files,api);
        var policy = Policy(Request("check"));
        var paths = new List<string>();
        Assert.True(ReadInventoryPage(manager,policy,Helpers.Now,paths));
        if (restart) manager = new FileAuditManager(_dir,_files,api);
        while (ReadInventoryPage(manager,policy,Helpers.Now.AddMinutes(2),paths))
            Assert.InRange(paths.Count,1,names.Length+1);
        Assert.Equal(names.Select(name => @"C:\synthetic\"+name).Prepend(@"C:\synthetic"),paths);
        Assert.Equal(restart ? 2 : 1,api.Object.Enumerations);
    }

    [Theory]
    [InlineData(61,true)]
    [InlineData(59,false)]
    public void ChangedDirectoryRefreshesAfterGracePeriod(int seconds,bool refresh)
    {
        var api = new FakeFileApi(_dir) { ChildNames = ["a","b","c"] };
        api.Object.LastWriteTime = 1;
        var config = Config();
        config["inventory_objects"] = 2;
        var manager = new FileAuditManager(_dir,_files,api);
        var policy = Policy(Request("check",config:config));
        var paths = new List<string>();
        Assert.True(ReadInventoryPage(manager,policy,Helpers.Now,paths));
        api.ChildNames = ["a","b","d"];
        api.DeniedName = "c";
        api.Object.LastWriteTime = 2;
        Assert.False(ReadInventoryPage(manager,policy,Helpers.Now.AddSeconds(seconds),paths));
        Assert.Equal(refresh ? 2 : 1,api.Object.Enumerations);
        Assert.Equal(refresh
            ? new[] { @"C:\synthetic", @"C:\synthetic\a", @"C:\synthetic\b", @"C:\synthetic\d" }
            : new[] { @"C:\synthetic", @"C:\synthetic\a", @"C:\synthetic\b" },paths);
    }

    [Fact]
    public void NewCommandReadsDirectoryAgainEvenWithinGracePeriod()
    {
        var api = new FakeFileApi(_dir) { ChildNames = ["a","b"] };
        var config = Config();
        config["inventory_objects"] = 2;
        var manager = new FileAuditManager(_dir,_files,api);
        Assert.True(ReadInventoryPage(manager,Policy(Request("check",config:config)),Helpers.Now,[]));
        api.ChildNames = ["new"];
        var paths = new List<string>();
        Assert.False(ReadInventoryPage(manager,Policy(Request("check","two")),Helpers.Now,paths));
        Assert.Equal(new[] { @"C:\synthetic", @"C:\synthetic\new" },paths);
        Assert.Equal(2,api.Object.Enumerations);
    }

    [Fact]
    public void ResumeUsesNamesAcrossInsertionsAndDeletionsAndSkipsInvalidChildren()
    {
        var api = new FakeFileApi(_dir) { ChildNames = ["gone","b","d"] };
        var config = Config();
        config["inventory_objects"] = 2;
        var policy = Policy(Request("check",config:config));
        var paths = new List<string>();
        var gaps = 0;
        bool Page()
        {
            var manager = new FileAuditManager(_dir,_files,api);
            var report = manager.Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
            var page = report["snapshots"]![0]!;
            paths.AddRange(page["objects"]!.AsArray().Select(row => row!["path"]!.ToString()));
            gaps += page["unread_objects"]!.GetValue<int>();
            manager.Acknowledge(report);
            return page["has_more"]!.GetValue<bool>();
        }
        Assert.True(Page());
        api.ChildNames = ["d","a","b","C","unreadable"];
        api.DeniedName = "unreadable";
        Assert.True(Page());
        Assert.False(Page());
        Assert.Equal(new[] { @"C:\synthetic", @"C:\synthetic\b", @"C:\synthetic\C", @"C:\synthetic\d" },paths);
        Assert.Equal(1,gaps);
    }

    [Fact]
    public void ExpiringDuringEnumerationLeavesTheDirectoryForTheNextPage()
    {
        var expired = false;
        IEnumerable<string> Names()
        {
            yield return "z";
            expired = true;
            yield return "a";
            throw new InvalidOperationException();
        }
        var api = new FakeFileApi(_dir) { Tree = _ => Names() };
        var policy = Policy(Request("check"));
        var manager = new FileAuditManager(_dir,_files,api);
        var first = manager.Reconcile(policy,new FakeAudit(),Helpers.Now,budgetExpired: () => expired).Report!;
        Assert.True(first["snapshots"]![0]!["has_more"]!.GetValue<bool>());
        Assert.Equal(0,first["snapshots"]![0]!["unread_objects"]!.GetValue<int>());
        manager.Acknowledge(first);
        api.Tree = null;
        api.ChildNames = ["z","a"];
        var last = new FileAuditManager(_dir,_files,api).Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal(new[] { @"C:\synthetic\a", @"C:\synthetic\z" },
            last["snapshots"]![0]!["objects"]!.AsArray().Select(row => row!["path"]!.ToString()));
        Assert.False(last["snapshots"]![0]!["has_more"]!.GetValue<bool>());
    }

    [Fact]
    public void LegacyStackAndExpiredPageKeepUnvisitedFolders()
    {
        var api = new FakeFileApi(_dir) { ChildNames = ["child"] };
        var policy = Policy(Request("check"));
        var manager = new FileAuditManager(_dir,_files,api);
        int calls = 0;
        var first = manager.Reconcile(policy,new FakeAudit(),Helpers.Now,budgetExpired: () => ++calls > 1).Report!;
        Assert.True(first["snapshots"]![0]!["has_more"]!.GetValue<bool>());
        Assert.Equal(0,first["snapshots"]![0]!["unread_objects"]!.GetValue<int>());
        manager.Acknowledge(first);
        var file = Path.Combine(_dir,"state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(file))!;
        state["walks"]!["scope:one"]!["stack"] = new JsonArray(new JsonArray(@"C:\synthetic\child",1));
        File.WriteAllBytes(file,CanonicalJson.ToBytes(state));
        var next = new FileAuditManager(_dir,_files,api).Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal(@"C:\synthetic\child",Assert.Single(next["snapshots"]![0]!["objects"]!.AsArray())!["path"]!.ToString());
        Assert.False(next["snapshots"]![0]!["has_more"]!.GetValue<bool>());
    }

    [Fact]
    public void ReservedNameEventKeepsItsScopedPath()
    {
        const string path = @"C:\synthetic\aux.txt";
        var paths = new List<string>();
        var module = new FileAuditModule(Helpers.HostId,FileAuditPolicy.Parse(Config()),
            new FileAuditTests.RowsSource([FileAuditTests.NativeRow(1,4663,path,10)]),
            (value,_) => paths.Add(value));
        var record = Assert.Single(module.Collect(null,Helpers.Now).Payload["records"]!.AsArray());
        Assert.Equal(4663,record!["payload"]!["event_id"]!.GetValue<int>());
        Assert.Equal(path,Assert.Single(paths));
    }

    [Fact]
    public void ReservedNameInSavedOwnershipAllowsCrawlToResume()
    {
        var api = new FakeFileApi(_dir) { ChildNames = ["child"] };
        var config = Config();
        config["inventory_objects"] = 1;
        var policy = Policy(Request("check",config:config));
        var manager = new FileAuditManager(_dir,_files,api);
        manager.Acknowledge(manager.Reconcile(policy,new FakeAudit(),Helpers.Now).Report!);
        var file = Path.Combine(_dir,"state.json");
        var state = JsonNode.Parse(File.ReadAllBytes(file))!;
        state["objects"]![@"C:\synthetic\aux.txt"] = new JsonObject
        {
            ["root"]=@"C:\synthetic", ["object_id"]="1:2:4", ["previous"]="S:old",
            ["applied"]="S:exact-inheritance", ["phase"]="confirmed"
        };
        File.WriteAllBytes(file,CanonicalJson.ToBytes(state));
        var next = new FileAuditManager(_dir,_files,api).Reconcile(policy,new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal(@"C:\synthetic\child",Assert.Single(next["snapshots"]![0]!["objects"]!.AsArray())!["path"]!.ToString());
    }

    [Fact]
    public void SlowEnumerationMakesProgressOnEveryPage()
    {
        const string root = @"C:\synthetic";
        var expired = false;
        IEnumerable<string> Names(string path)
        {
            if (path != root) yield break;
            expired = true;
            foreach (var name in new[] { "e","c","a","b","d" }) yield return name;
        }
        var api = new FakeFileApi(_dir) { Tree = Names };
        var manager = new FileAuditManager(_dir,_files,api);
        var policy = Policy(Request("check"));
        var paths = new List<string>();
        bool more;
        do
        {
            expired = false;
            var report = manager.Reconcile(policy,new FakeAudit(),Helpers.Now,budgetExpired: () => expired).Report!;
            var page = report["snapshots"]![0]!;
            var rows = page["objects"]!.AsArray();
            more = page["has_more"]!.GetValue<bool>();
            if (more) Assert.NotEmpty(rows);
            paths.AddRange(rows.Select(row => row!["path"]!.ToString()));
            Assert.True(paths.Count <= 6);
            manager.Acknowledge(report);
        } while (more);
        Assert.Equal(new[] { root,root+@"\a",root+@"\b",root+@"\c",root+@"\d",root+@"\e" },paths);
    }

    [Fact]
    public void UnsafeNamesAreGapsAndDoNotHideTheirSiblings()
    {
        var api = new FakeFileApi(_dir) { ChildNames = ["good.", "good ", "NUL.txt", "com1", "good"] };
        var report = new FileAuditManager(_dir,_files,api).Reconcile(Policy(Request("check")),new FakeAudit(),Helpers.Now).Report!;
        Assert.Equal(4,report["snapshots"]![0]!["unread_objects"]!.GetValue<int>());
        Assert.Equal(@"C:\synthetic\good",report["snapshots"]![0]!["objects"]![1]!["path"]!.ToString());
        var path = @"C:\" + string.Join('\\',Enumerable.Repeat(new string('x',100),324)) + @"\end";
        path = path.PadRight(32767,'x');
        Assert.Equal(path,FileAuditPolicy.LocalPath(path));
        Assert.Throws<AgentException>(() => FileAuditPolicy.LocalPath(path+"x"));
    }

    [Fact]
    public void LongLocalPathsEnumerateAndPinButRejectAliasesAndJunctions()
    {
        if (!OperatingSystem.IsWindows()) return;
        var parent = Path.Combine(_dir,new string('p',140),new string('q',140));
        var child = Directory.CreateDirectory(Path.Combine(parent,"good")).FullName;
        var api = new NativeFileAuditApi();
        Assert.Contains("good",NativeFileAuditApi.ChildNames(parent));
        Assert.Equal("directory",api.CheckPathKind(child,_dir));
        void Open(string path)
        {
            if (OperatingSystem.IsWindows()) api.CheckPathKind(path,_dir);
        }
        Assert.Throws<AgentException>(() => Open(child+"."));
        Directory.CreateDirectory(Path.Combine(_dir,"target"));
        var start = new System.Diagnostics.ProcessStartInfo("cmd.exe","/d /c mklink /J link target")
            { WorkingDirectory = _dir, UseShellExecute = false, CreateNoWindow = true };
        using var process = System.Diagnostics.Process.Start(start)!;
        process.WaitForExit();
        Assert.Equal(0,process.ExitCode);
        var junction = Path.Combine(parent,"link");
        Directory.Move(Path.Combine(_dir,"link"),junction);
        try { Assert.Equal("file_audit_reparse_point",Assert.Throws<AgentException>(() => Open(junction)).Code); }
        finally { Directory.Delete(junction); }
    }

    private sealed class FakeAudit(string state="applied") : IWindowsAudit
    { public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now) => new() { ["windows_audit"]=new JsonObject { ["management_state"]=state } }; }

    // A subcategory journal stays blocked until it is rebased on the live masks.
    private sealed class RolledBackAudit : IWindowsAudit
    {
        public bool Blocked { get; set; }
        public JsonObject Reconcile(AgentPolicy policy, DateTimeOffset now)
        {
            if (policy.FileAuditRebaseMasks is not null) Blocked=false;
            return new() { ["windows_audit"]=new JsonObject { ["management_state"]=Blocked ? "blocked" : "applied" } };
        }
    }

    internal sealed class FakeFileApi : IFileAuditApi
    {
        private readonly string _dir;
        public FakeFileApi(string dir) { _dir=dir; Object = new FakeObject(this); Nodes[Root]=Object; }
        public bool Persistent { get; set; }
        // Real SDDL with Windows-like inheritance, on top of Persistent.
        public bool Sddl { get; set; }
        public Dictionary<string,FakeObject> Nodes { get; } = new();
        public Action<string>? Opening { get; set; }
        // Around the native write: a throw here is the agent dying at that point.
        public Action<string>? Writing { get; set; }
        public Action<string>? Written { get; set; }
        public FakeObject Add(string path,bool file=false)
        {
            var node = Nodes[path] = new FakeObject(this,path);
            if (file) node.Row["object_type"]="file";
            Nodes[Path.GetDirectoryName(path)!].Names.Add(Path.GetFileName(path));
            node.Row["sacl"]=node.ExpectedSacl(Sddl ? "S:" : "S:old");
            return node;
        }
        public FakeObject Object { get; }
        public Dictionary<string, FakeObject> AdditionalRoots { get; } = new(StringComparer.OrdinalIgnoreCase);
        private DateTime _savedAt;
        private JsonNode? _saved;
        public JsonNode Journal()
        {
            var path = Path.Combine(_dir,"state.json");
            var stamp = File.GetLastWriteTimeUtc(path);
            if (_saved == null || stamp != _savedAt || Nodes.Count < 1000)
            {
                _saved = JsonNode.Parse(File.ReadAllBytes(path))!;
                _savedAt = stamp;
            }
            return _saved;
        }
        public int Writes { get; set; }
        public bool ForeignReadback { get; set; }
        public bool FailAfterWrite { get; set; }
        public string? UnwritablePath { get; set; }
        public string Owner { get; set; } = "ok";
        public (bool Succeeded, int AceCount, uint Status)? GlobalQuery { get; set; }
        public string? GlobalSaclState { get; private set; }
        public string AuditOwner { get; set; } = "ok";
        public string AuditOwnership => AuditOwner;
        public bool ChangeDacl { get; set; }
        public Func<string,IEnumerable<string>>? Tree { get; set; }
        public string[] ChildNames { get; set; } = [];
        public string? DeniedName { get; set; }
        public bool RejectChildren { get; set; }
        public string ChildSacl { get; set; } = "S:old";
        public string? ChildDacl { get; set; }
        public string EmptyReadback { get; set; } = "";
        public WindowsAuditTests.Api? Windows { get; set; }
        public string? FailedRead { get; set; }
        public uint GroupError { get; set; } = 5;
        public bool UnresolvedGroupSid { get; set; }
        public bool IncompleteGroupPage { get; set; }
        public int LocalGroupReads { get; private set; }
        private void FailRead(string stage)
        {
            if (stage == FailedRead) throw new System.ComponentModel.Win32Exception(5, "synthetic private path or ACL");
        }
        public string Preflight(JsonArray roots)
        {
            if (FailedRead == "native_unavailable") throw new EntryPointNotFoundException();
            if (FailedRead == "preflight_privilege_missing") throw new FileAuditNativeReadException("agent_audit_privilege_unavailable", 1300);
            if (GlobalQuery is { } query)
            {
                var result = GlobalFileSaclPreflight.Evaluate(query.Succeeded, query.AceCount, query.Status);
                GlobalSaclState = result.State;
                if (result.BlockReason is not null) return result.BlockReason;
            }
            return Owner;
        }
        public int CheckPreflightCalls { get; private set; }
        public string CheckPreflight(JsonArray roots, bool describeReadErrors)
        {
            CheckPreflightCalls++;
            return Preflight(roots);
        }
        public Dictionary<string,int> QueryMasks(IReadOnlyCollection<string> guids)
        {
            if (FailedRead == "security_privilege_missing") throw new FileAuditNativeReadException("agent_audit_privilege_unavailable", 1300);
            FailRead("audit_policy");
            return Windows?.Query(guids) ?? guids.ToDictionary(g => g,g => 3);
        }
        public IFileAuditObject Open(string path,string root)
        {
            FailRead("directory");
            Opening?.Invoke(path);
            if (!VolumePresent(path)) throw new FileAuditNativeReadException("file_audit_path_unavailable",3);
            if (Persistent)
            {
                if (DeniedName != null && path.EndsWith(DeniedName,StringComparison.Ordinal)) throw new UnauthorizedAccessException();
                return Nodes.TryGetValue(path,out var node) ? node : throw new FileAuditNativeReadException("file_audit_path_unavailable",3);
            }
            if (path == root) return AdditionalRoots.GetValueOrDefault(path, Object);
            if (Tree != null) return new FakeObject(this,path);
            if (RejectChildren || DeniedName != null && path.EndsWith(DeniedName,StringComparison.Ordinal)) throw new AgentException("file_audit_reparse_point");
            var child=new FakeObject(this); child.Row["object_type"]="file"; child.Row["sacl"]=ChildSacl; child.Row["dacl"]=ChildDacl ?? Object.Row["dacl"]!.ToString();
            return child;
        }
        public HashSet<string> MissingShares { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> MissingVolumes { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool VolumePresent(string path) => !MissingVolumes.Any(volume => FileAuditPolicy.InRoot(path,volume));
        public JsonObject Share(string name,string root)
        {
            if (!VolumePresent(root)) throw new FileAuditNativeReadException("file_audit_share_unavailable",2310);
            if (MissingShares.Contains(name)) throw new FileAuditNativeReadException("file_audit_share_unavailable",2310);
            if (FailedRead == "share_path_mismatch") throw new AgentException("file_audit_share_root_mismatch");
            FailRead("share");
            return new() { ["name"]=name,["path"]=root,["dacl"]="D:(A;;FA;;;SY)",["complete"]=true };
        }
        public JsonObject LocalGroups(int limit, bool allowUnresolvedSid = false)
        {
            LocalGroupReads++;
            if (FailedRead == "local_groups") throw new FileAuditNativeReadException("file_audit_groups_unavailable", GroupError);
            if (UnresolvedGroupSid && !allowUnresolvedSid) throw new AgentException("file_audit_group_sid_unresolved");
            return new() { ["complete"] = !UnresolvedGroupSid && !IncompleteGroupPage, ["groups"] = new JsonArray() };
        }
        public sealed class FakeObject(FakeFileApi api, string auditPath = @"C:\synthetic") : IFileAuditObject
        {
            public JsonObject Row { get; } = new() { ["object_id"]="1:2:3",["object_type"]="directory",["owner_sid"]="S-1-5-18",["dacl"]="D:(A;;FA;;;SY)",["sacl"]="S:old",["sacl_protected"]=false };
            public JsonObject Describe()
            {
                api.FailRead("acl");
                return (JsonObject)Row.DeepClone();
            }
            public List<string> Names { get; } = [];
#pragma warning disable CA1416 // The SDDL mode, like the agent, runs on Windows only.
            private bool Directory => Row["object_type"]!.ToString() == "directory";
            private static List<CommonAce> Aces(string value) =>
                new RawSecurityDescriptor(value).SystemAcl?.Cast<CommonAce>().ToList() ?? [];
            private static string Sacl(IEnumerable<CommonAce> entries)
            {
                var acl = new RawAcl(GenericAcl.AclRevision,0);
                foreach (var ace in entries) acl.InsertAce(acl.Count,ace);
                return new RawSecurityDescriptor(ControlFlags.SystemAclPresent | ControlFlags.SystemAclAutoInherited
                    | ControlFlags.SelfRelative,null,null,acl,null).GetSddlForm(AccessControlSections.Audit);
            }
            private static CommonAce Ace(AceFlags flags,int mask,SecurityIdentifier sid) =>
                new(flags,AceQualifier.SystemAudit,mask,sid,false,null);
            private string Inherit(string value)
            {
                var entries = Aces(value).Where(a => !a.IsInherited).ToList();
                if (!Row["sacl_protected"]!.GetValue<bool>() && api.Nodes.GetValueOrDefault(Path.GetDirectoryName(auditPath)!) is { } parent)
                    entries.AddRange(Aces(parent.Row["sacl"]!.ToString())
                        .Where(a => (a.AceFlags & (Directory ? AceFlags.ContainerInherit : AceFlags.ObjectInherit)) != 0)
                        .Select(a => Ace((Directory ? a.AceFlags & ~AceFlags.InheritOnly
                            : a.AceFlags & ~(AceFlags.ContainerInherit | AceFlags.ObjectInherit | AceFlags.InheritOnly))
                            | AceFlags.Inherited,a.AccessMask,a.SecurityIdentifier)));
                var result = Sacl(entries);
                return Row["sacl_protected"]!.GetValue<bool>() ? "S:P" + result[2..] : result;
            }
            private string PlanSddl(JsonArray aces)
            {
                var entries = Aces(Row["sacl"]!.ToString());
                foreach (var spec in aces.OfType<JsonObject>())
                {
                    var sid = new SecurityIdentifier(spec["sid"]!.ToString());
                    var flags = spec["flags"]!.GetValue<int>(); var mask = spec["mask"]!.GetValue<int>();
                    if (!Directory) flags &= ~3;
                    if (!entries.Any(a => ((int)a.AceFlags & flags) == flags && (a.AccessMask & mask) == mask && a.SecurityIdentifier.Equals(sid)))
                        entries.Add(Ace((AceFlags)flags,mask,sid));
                }
                return Inherit(Sacl(entries));
            }
            public string WithoutInherited(string current,string previous,string applied) =>
                api.Sddl ? NativeFileAuditApi.RemoveInherited(current,previous,applied,ExpectedSacl(current),Directory)
                : InheritedFrom(previous,applied) ? ExpectedSacl(current) : current;
#pragma warning restore CA1416
            public string WithoutOwned(string current,string previous,string applied) =>
                api.Sddl && OperatingSystem.IsWindows() ? NativeFileAuditApi.RemoveOwned(current,previous,applied,ExpectedSacl,Directory)
                : WithoutInherited(current,previous,applied);
            public bool MergedIntoOther(string current,string previous,string applied) =>
                api.Sddl && OperatingSystem.IsWindows() && NativeFileAuditApi.HoldsMergedRights(current,previous,applied,Directory);
            public string Plan(JsonArray aces) => api.Sddl ? PlanSddl(aces) : api.Persistent ? ExpectedSacl("S:old+ours") : Row["sacl"]!.ToString() is "S:foreign" or "S:foreign-plus" ? "S:foreign-plus" : "S:exact-inheritance";
            public string ExpectedSacl(string value)
            {
                if (api.Sddl) return Inherit(value);
                if (!api.Persistent) return value == "S:old" ? value : "S:exact-inheritance";
                var parent = api.Nodes.GetValueOrDefault(Path.GetDirectoryName(auditPath)!);
                return value.Replace("+ID","") + (parent?.Row["sacl"]!.ToString().Contains('+') == true ? "+ID" : "");
            }
            public void SetSacl(string value)
            {
                var state = api.Journal();
                Assert.Contains(state["objects"]![auditPath]!["phase"]!.ToString(),new[] {"pending","restoring"});
                if (auditPath == api.UnwritablePath) throw new FileAuditNativeReadException("file_audit_sacl_write_failed",5);
                api.Writing?.Invoke(auditPath);
                api.Writes++; Row["sacl"]=api.Persistent ? ExpectedSacl(value) : api.ForeignReadback ? "S:foreign" : value == "" ? api.EmptyReadback : value;
                if (api.ChangeDacl) Row["dacl"]="D:foreign";
                if (api.FailAfterWrite) { api.FailAfterWrite=false; throw new IOException("private-native-error"); }
                api.Written?.Invoke(auditPath);
            }
            public long? LastWriteTime { get; set; }
            public int Enumerations { get; private set; }
            public IEnumerable<string> Children()
            {
                Enumerations++;
                if (api.Persistent) return Names;
                return Row["object_type"]!.ToString() == "directory" ? api.Tree?.Invoke(auditPath) ?? api.ChildNames : [];
            }
            public bool InheritedFrom(string previous,string applied) =>
                api.Persistent && applied.Contains("+ours") && Row["sacl"]!.ToString().Contains("+ID");
            public void Dispose() { }
        }
    }
}
