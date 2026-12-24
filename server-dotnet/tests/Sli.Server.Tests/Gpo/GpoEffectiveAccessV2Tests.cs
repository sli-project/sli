using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.TestHost;
using Microsoft.VisualBasic.FileIO;
using Sli.Server.Gpo;
using Xunit;
using static Sli.Server.Gpo.GpoJson;

namespace Sli.Server.Tests.Gpo;

// Report-level vectors from tests/reporting/test_gpo_effective_access_v2.py.
public sealed class GpoEffectiveAccessV2Tests
{
    const string Prefix="/api/v2/reports/ad.gpo.v2";
    const string DomainScope="{\"kind\":\"domain\",\"ids\":[7]}";
    sealed class Store : IGpoReadStore
    {
        internal JsonObject Snapshot,Graph;
        internal JsonObject? History;
        internal readonly List<long[]?> PairDomains=[],GraphDomains=[];
        internal readonly List<(long[]? Domains,DateTimeOffset From,DateTimeOffset To,string Query)> HistoryCalls=[];
        internal Store(bool topology=false)
        {
            var vectors=GpoReportTests.Vectors();
            Snapshot=(topology?vectors["links"]![0]!["snapshot"]:vectors["effective"]![0]!["snapshot"])!.AsObject().Copy();
            Graph=vectors["effective"]![0]!["graph"]!.AsObject().Copy();
            string now=Iso(DateTimeOffset.UtcNow);
            Snapshot["observed_at"]=now;Graph["source"]!["observed_at_utc"]=now;
        }
        public Task<JsonObject> PairAsync(long[]? domains,CancellationToken ct)
        {
            Assert.Null(History);PairDomains.Add(domains);
            return Task.FromResult(new JsonObject { ["state"]="available",["current"]=Snapshot.DeepClone(),["previous"]=null });
        }
        public Task<JsonObject> GraphAsync(JsonObject snapshot,long[]? domains,CancellationToken ct)
        {
            Assert.Null(History);GraphDomains.Add(domains);return Task.FromResult(Graph.Copy());
        }
        public Task<JsonObject> PolicyHistoryAsync(long[] domains,DateTimeOffset from,DateTimeOffset to,string policyId,string guid,CancellationToken ct)
            => throw new InvalidOperationException("Unexpected policy history read");
        public Task<JsonObject> HistoryAsync(long[]? domains,DateTimeOffset from,DateTimeOffset to,string query,CancellationToken ct)
        {
            HistoryCalls.Add((domains,from,to,query));return Task.FromResult(History!.Copy());
        }
    }
    static GpoRequest Request(string tab)=>new("attention","",tab,null,"asc",500,null,"UTC",Stamp("2026-01-01T00:00:00Z"),Stamp("2026-10-01T00:00:00Z"));
    static async Task<JsonObject> Data(HttpClient client,string query)
    {
        using var response=await client.GetAsync(Prefix+"/data?"+query,TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK,response.StatusCode);
        return JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
    }
    static async Task<Dictionary<string,string>> Export(HttpClient client,string query)
    {
        using var response=await client.GetAsync(Prefix+"/export.csv?"+query,TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK,response.StatusCode);
        Assert.Equal("text/csv",response.Content.Headers.ContentType!.MediaType);
        Assert.Equal("1",Assert.Single(response.Headers.GetValues("X-Sli-Export-Rows")));
        Assert.Equal("false",Assert.Single(response.Headers.GetValues("X-Sli-Export-Truncated")));
        using var parser=new TextFieldParser(new StringReader(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))) { HasFieldsEnclosedInQuotes=true };
        parser.SetDelimiters(";");
        var headers=parser.ReadFields()!;var row=parser.ReadFields()!;
        Assert.True(parser.EndOfData);
        return headers.Zip(row).ToDictionary(p=>p.First,p=>p.Second);
    }

    [Fact]
    public async Task Changes_read_only_confirmed_period_history_and_export_fingerprints()
    {
        var row=new JsonObject { ["observed_at"]="2026-02-01T00:00:00Z",["object_type"]="gpo",["object_id"]="policy-a",["kind"]="attribute_changed",["field"]="gpo_status",["before_sha256"]=new string('a',64),["after_sha256"]=new string('b',64) };
        var store=new Store { History=new JsonObject { ["state"]="partial",["items"]=new JsonArray(row),["coverage"]=new JsonObject { ["state"]="partial" },["truncated"]=false } };
        using var host=await GpoEndpointTests.Host(store,scope:DomainScope);using var client=host.GetTestClient();
        const string query="tab=changes&period=custom&from=2026-01-01T00:00:00Z&to=2026-10-01T00:00:00Z&q=policy-a";
        var data=await Data(client,query);
        Assert.Equal("partial",data.Text("state"));
        Assert.True(JsonNode.DeepEquals(new JsonObject { ["changes"]=new JsonArray(row.DeepClone()) },data["collections"]));
        Assert.Equal("history_partial",data.Rows("limitations").First().Text("code"));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse("""{"from_utc":"2026-01-01T00:00:00Z","to_utc_exclusive":"2026-10-01T00:00:00Z"}"""),data["window"]));
        var exported=await Export(client,query);
        Assert.Equal("policy-a",exported["Объект"]);
        Assert.Equal(new string('a',64),exported["Прежний отпечаток"]);
        Assert.Equal(new string('b',64),exported["Новый отпечаток"]);
        Assert.Empty(store.PairDomains);Assert.Empty(store.GraphDomains);Assert.Equal(2,store.HistoryCalls.Count);
        Assert.All(store.HistoryCalls,call=>
        {
            Assert.Equal(new long[]{7},call.Domains);Assert.Equal(Stamp("2026-01-01T00:00:00Z"),call.From);
            Assert.Equal(Stamp("2026-10-01T00:00:00Z"),call.To);Assert.Equal("policy-a",call.Query);
        });
    }

    [Theory]
    [InlineData("filtering")]
    [InlineData("delegation")]
    public async Task Report_exposes_only_the_open_collection_and_authorized_graph(string tab)
    {
        var store=new Store();using var host=await GpoEndpointTests.Host(store,scope:DomainScope);using var client=host.GetTestClient();
        var data=await Data(client,"tab="+tab);
        Assert.Equal("sli.report-result.v2",data.Text("contract_id"));Assert.Equal("ad.gpo.v2",data.Text("report_key"));Assert.Equal("ok",data.Text("state"));
        Assert.Empty(data.Rows("items"));Assert.Equal(tab,Assert.Single(data["collections"]!.AsObject()).Key);Assert.NotEmpty(data["collections"].Rows(tab));
        Assert.Equal(new long[]{7},Assert.Single(store.PairDomains));Assert.Equal(new long[]{7},Assert.Single(store.GraphDomains));
        Assert.Equal("docs/GPO_REPORT_PASSPORT.md",data["coverage"].Text("passport"));
        Assert.Contains(data.Rows("limitations"),l=>l.Text("text").Contains("RSoP",StringComparison.Ordinal));
    }

    [Fact]
    public async Task Search_and_csv_share_the_nested_membership_path()
    {
        var store=new Store();using var host=await GpoEndpointTests.Host(store,scope:DomainScope);using var client=host.GetTestClient();
        var data=await Data(client,"tab=filtering&q=user-a");
        var row=Assert.Single(data["collections"].Rows("filtering"));Assert.Equal("user-a",row.Text("principal"));
        const string path="user-a → group-a → group-b → policy-a [ACE 0]";
        Assert.Equal(path,row.Text("path"));
        var exported=await Export(client,"tab=filtering&q=user-a");
        Assert.Equal(path,exported["Путь членства → GPO ACE"]);Assert.Equal("user-a",exported["Эффективный субъект"]);
        Assert.DoesNotContain(exported.Values,value=>value.Contains("computer-a",StringComparison.Ordinal));
    }

    [Fact]
    public async Task Missing_acl_is_partial_and_old_graph_is_stale_separately()
    {
        var store=new Store();store.Snapshot["gpos"]![0]!["source_states"]!.AsObject().Remove("acl");
        var data=await GpoReport.QueryAsync(store,[7],Request("filtering"),TestContext.Current.CancellationToken);
        Assert.Equal("partial",data.Text("state"));Assert.Equal("not_collected",data["collections"].Rows("filtering").First().Text("outcome"));
        store.Snapshot["gpos"]![0]!["source_states"]!["acl"]=new JsonObject { ["status"]="observed" };
        store.Graph["source"]!["observed_at_utc"]="2020-01-01T00:00:00Z";
        data=await GpoReport.QueryAsync(store,[7],Request("filtering"),TestContext.Current.CancellationToken);
        Assert.Equal("stale",data.Text("state"));
    }

    [Fact]
    public async Task Topology_does_not_read_directory_and_retains_partial_link_state()
    {
        var store=new Store(topology:true);using var host=await GpoEndpointTests.Host(store,scope:DomainScope);using var client=host.GetTestClient();
        var data=await Data(client,"tab=linked_scopes");
        Assert.Equal("ok",data.Text("state"));Assert.Equal(3,data["collections"].Rows("linked_scopes").Count());
        Assert.Equal("linked_scopes",Assert.Single(data["collections"]!.AsObject()).Key);Assert.Empty(data.Rows("items"));
        store.Snapshot["source_states"]!["links"]!["status"]="partial";
        data=await Data(client,"tab=linked_scopes");
        Assert.Equal("partial",data.Text("state"));Assert.Empty(store.GraphDomains);Assert.Empty(store.HistoryCalls);
    }

    static JsonObject WinningOrderSnapshot(JsonArray gpos,JsonArray scopes,JsonArray links)=>new()
    {
        ["observed_at"]="2026-11-22T02:00:00Z",
        ["domain"]=new JsonObject { ["sid"]="S-1-5-21-100000001-200000002-300000003" },
        ["source_states"]=new JsonObject { ["links"]=new JsonObject { ["status"]="observed" } },
        ["gpos"]=gpos,["scopes"]=scopes,["links"]=links,
        ["settings"]=new JsonArray(),["permissions"]=new JsonArray(),["acl"]=new JsonArray(),["wmi_filters"]=new JsonArray(),
    };
    static JsonObject GpoNode(string id,string status="AllSettingsEnabled")=>new()
    {
        ["id"]=id,["guid"]="10000000-0000-0000-0000-000000000001",["display_name"]=id,["gpo_status"]=status,
    };
    static JsonObject ScopeNode(string id,string name,string type,string dn,bool? blocked=false)=>new()
    {
        ["id"]=id,["name"]=name,["scope_type"]=type,["distinguished_name"]=dn,["gpo_inheritance_blocked"]=blocked,
    };
    static JsonObject LinkNode(string id,string gpoId,string scopeId,int order,bool? enabled=true,bool? enforced=false)=>new()
    {
        ["id"]=id,["gpo_id"]=gpoId,["scope_id"]=scopeId,["order"]=order,["enabled"]=enabled,["enforced"]=enforced,
    };

    [Fact]
    public async Task WinningOrders_and_policy_card_reverse_gplink_positions_for_domain_and_controllers_samples()
    {
        string[] domainPolicies=["Updates","Firewall","Lock","Audit","Password","Default"];
        var domainSnapshot=WinningOrderSnapshot(
            new JsonArray(domainPolicies.Select(name=>(JsonNode)GpoNode(name)).ToArray()),
            new JsonArray(ScopeNode("dom","example.test","domain","DC=example,DC=test")),
            new JsonArray(domainPolicies.Select((name,i)=>(JsonNode)LinkNode("l-"+name,name,"dom",i+1)).ToArray()));

        var domainRanks=GpoEffectiveAccess.WinningOrders(domainSnapshot,new HashSet<string> { "dom" });
        Assert.Equal(1,domainRanks["l-Default:dom"]);
        Assert.Equal(2,domainRanks["l-Password:dom"]);
        Assert.Equal(3,domainRanks["l-Audit:dom"]);
        Assert.Equal(4,domainRanks["l-Lock:dom"]);
        Assert.Equal(5,domainRanks["l-Firewall:dom"]);
        Assert.Equal(6,domainRanks["l-Updates:dom"]);

        var store=new Store();
        var pair=new JsonObject { ["domain_id"]=7,["snapshot_id"]="10000000-0000-0000-0000-000000000001" };
        var card=await GpoPolicyCard.QueryAsync(store,pair,domainSnapshot,"Default",Request("links"),TestContext.Current.CancellationToken);
        var defaultLink=Assert.Single(card["collections"].Rows("links"));
        Assert.Equal(6,defaultLink.Number("order"));
        Assert.Equal(1,defaultLink.Number("winning_order"));

        string[] controllerPolicies=["DefaultControllers","ControllerAudit"];
        var dcSnapshot=WinningOrderSnapshot(
            new JsonArray(controllerPolicies.Select(name=>(JsonNode)GpoNode(name)).ToArray()),
            new JsonArray(
                ScopeNode("dom","example.test","domain","DC=example,DC=test"),
                ScopeNode("dc","Domain Controllers","ou","OU=Domain Controllers,DC=example,DC=test")),
            new JsonArray(controllerPolicies.Select((name,i)=>(JsonNode)LinkNode("l-"+name,name,"dc",i+1)).ToArray()));

        var dcRanks=GpoEffectiveAccess.WinningOrders(dcSnapshot,new HashSet<string> { "dc" });
        Assert.Equal(1,dcRanks["l-ControllerAudit:dc"]);
        Assert.Equal(2,dcRanks["l-DefaultControllers:dc"]);
    }

    [Fact]
    public async Task WinningOrders_ranks_enforced_before_direct_before_parent_skips_inactive_and_blocked_and_isolates_unknown()
    {
        var snapshot=WinningOrderSnapshot(
            new JsonArray(
                GpoNode("enforced-dom"),
                GpoNode("dom-normal"),
                GpoNode("parent-inh"),
                GpoNode("direct-child"),
                GpoNode("disabled-link"),
                GpoNode("all-disabled","AllSettingsDisabled"),
                GpoNode("blocked-direct"),
                GpoNode("unk-ok"),
                GpoNode("unk-bad"),
                GpoNode("other-1"),
                GpoNode("other-2")),
            new JsonArray(
                ScopeNode("dom","example.test","domain","DC=example,DC=test"),
                ScopeNode("parent","Parent","ou","OU=Parent,DC=example,DC=test"),
                ScopeNode("child","Child","ou","OU=Child,OU=Parent,DC=example,DC=test"),
                ScopeNode("blocked","Blocked","ou","OU=Blocked,DC=example,DC=test",blocked:true),
                ScopeNode("unknown-ou","Unknown","ou","OU=Unknown,DC=example,DC=test"),
                ScopeNode("other-ou","Other","ou","OU=Other,DC=example,DC=test")),
            new JsonArray(
                LinkNode("l-enf","enforced-dom","dom",1,enabled:true,enforced:true),
                LinkNode("l-dom","dom-normal","dom",2,enabled:true,enforced:false),
                LinkNode("l-par","parent-inh","parent",1,enabled:true,enforced:false),
                LinkNode("l-dir","direct-child","child",1,enabled:true,enforced:false),
                LinkNode("l-dis","disabled-link","child",5,enabled:false,enforced:true),
                LinkNode("l-all","all-disabled","child",6,enabled:true,enforced:true),
                LinkNode("l-bdir","blocked-direct","blocked",1,enabled:true,enforced:false),
                LinkNode("l-uok","unk-ok","unknown-ou",1,enabled:true,enforced:false),
                LinkNode("l-ubad","unk-bad","unknown-ou",2,enabled:null,enforced:false),
                LinkNode("l-o1","other-1","other-ou",1,enabled:true,enforced:false),
                LinkNode("l-o2","other-2","other-ou",2,enabled:true,enforced:false)));

        var ranks=GpoEffectiveAccess.WinningOrders(snapshot,new HashSet<string> { "child","blocked","unknown-ou","other-ou" });

        // Child: enforced domain (1), direct (2), parent (3), domain inherited (4); disabled and AllSettingsDisabled -> null
        Assert.Equal(1,ranks["l-enf:child"]);
        Assert.Equal(2,ranks["l-dir:child"]);
        Assert.Equal(3,ranks["l-par:child"]);
        Assert.Equal(4,ranks["l-dom:child"]);
        Assert.Null(ranks["l-dis:child"]);
        Assert.Null(ranks["l-all:child"]);

        // Blocked OU: enforced domain (1), direct (2); non-enforced inherited domain link is blocked -> null
        Assert.Equal(1,ranks["l-enf:blocked"]);
        Assert.Equal(2,ranks["l-bdir:blocked"]);
        Assert.Null(ranks["l-dom:blocked"]);

        // Unknown OU: one unknown link nulls the entire scope
        Assert.Null(ranks["l-enf:unknown-ou"]);
        Assert.Null(ranks["l-dom:unknown-ou"]);
        Assert.Null(ranks["l-uok:unknown-ou"]);
        Assert.Null(ranks["l-ubad:unknown-ou"]);

        // Other OU: unaffected by unknown-ou
        Assert.Equal(1,ranks["l-enf:other-ou"]);
        Assert.Equal(2,ranks["l-o2:other-ou"]);
        Assert.Equal(3,ranks["l-o1:other-ou"]);
        Assert.Equal(4,ranks["l-dom:other-ou"]);

        // Policy card projects null winning_order for an AllSettingsDisabled policy while preserving raw order
        var store=new Store();
        var pair=new JsonObject { ["domain_id"]=7,["snapshot_id"]="10000000-0000-0000-0000-000000000001" };
        var card=await GpoPolicyCard.QueryAsync(store,pair,snapshot,"all-disabled",Request("links"),TestContext.Current.CancellationToken);
        var disabledRow=Assert.Single(card["collections"].Rows("links"));
        Assert.Equal(6,disabledRow.Number("order"));
        Assert.True(disabledRow.ContainsKey("winning_order"));
        Assert.Null(disabledRow["winning_order"]);
    }

    [Fact]
    public async Task Policy_card_for_large_domain_only_evaluates_direct_scope_and_keeps_inherited_null()
    {
        const int linkCount=500,childCount=2000;
        var gpos=new JsonArray(Enumerable.Range(1,linkCount).Select(i=>(JsonNode)GpoNode($"gpo-{i}")).ToArray());
        var scopes=new JsonArray(ScopeNode("dom","example.test","domain","DC=example,DC=test"));
        for(int i=1;i<=childCount;i++)
            scopes.Add(ScopeNode($"ou-{i}",$"OU-{i}","ou",$"OU=OU-{i},DC=example,DC=test"));
        var links=new JsonArray(Enumerable.Range(1,linkCount).Select(i=>(JsonNode)LinkNode($"l-{i}",$"gpo-{i}","dom",i)).ToArray());
        var snapshot=WinningOrderSnapshot(gpos,scopes,links);

        var store=new Store();
        var pair=new JsonObject { ["domain_id"]=7,["snapshot_id"]="10000000-0000-0000-0000-000000000001" };
        var card=await GpoPolicyCard.QueryAsync(store,pair,snapshot,"gpo-1",Request("links"),TestContext.Current.CancellationToken);
        var cardLinks=card["collections"].Rows("links").ToArray();
        var direct=Assert.Single(cardLinks,row=>!row.True("inherited"));
        Assert.Equal("example.test",direct.Text("scope_name"));
        Assert.Equal(1,direct.Number("order"));
        Assert.Equal(linkCount,direct.Number("winning_order"));

        var inherited=cardLinks.Where(row=>row.True("inherited")).ToArray();
        Assert.NotEmpty(inherited);
        Assert.All(inherited,row=>
        {
            Assert.True(row.ContainsKey("winning_order"));
            Assert.Null(row["winning_order"]);
        });
    }

    [Fact]
    public async Task Policy_card_sets_winning_order_on_direct_row_and_null_on_inherited_rows()
    {
        var snapshot=WinningOrderSnapshot(
            new JsonArray(GpoNode("first-dom"),GpoNode("second-dom")),
            new JsonArray(
                ScopeNode("dom","example.test","domain","DC=example,DC=test"),
                ScopeNode("parent","Parent","ou","OU=Parent,DC=example,DC=test"),
                ScopeNode("child","Child","ou","OU=Child,OU=Parent,DC=example,DC=test")),
            new JsonArray(
                LinkNode("l-first","first-dom","dom",1),
                LinkNode("l-second","second-dom","dom",2)));

        var store=new Store();
        var pair=new JsonObject { ["domain_id"]=7,["snapshot_id"]="10000000-0000-0000-0000-000000000001" };
        var card=await GpoPolicyCard.QueryAsync(store,pair,snapshot,"first-dom",Request("links"),TestContext.Current.CancellationToken);
        var cardLinks=card["collections"].Rows("links").ToArray();

        var direct=Assert.Single(cardLinks,row=>!row.True("inherited"));
        Assert.Equal("example.test",direct.Text("scope_name"));
        Assert.Equal(2,direct.Number("winning_order"));

        var inherited=cardLinks.Where(row=>row.True("inherited")).ToArray();
        Assert.Equal(2,inherited.Length);
        Assert.All(inherited,row=>
        {
            Assert.True(row.ContainsKey("winning_order"));
            Assert.Null(row["winning_order"]);
        });
    }
}
