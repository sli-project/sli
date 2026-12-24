using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Sli.Server.Gpo;
using Xunit;
using Sli.Server.Storage.Lifecycle;
using static Sli.Server.Gpo.GpoJson;

namespace Sli.Server.Tests.Gpo;

public sealed class GpoReportTests
{
    [Fact]
    public async Task UserRightsSurviveBothLayersAndPreserveMaskingAndFormatTransition()
    {
        var ct = TestContext.Current.CancellationToken;
        JsonObject Right(string name, string value, string id = "r1") => new()
        {
            ["id"] = id, ["gpo_id"] = "synthetic-policy", ["gpo_name"] = "Default Domain Controllers Policy",
            ["side"] = "computer", ["extension"] = "Security", ["category"] = "User Rights Assignment",
            ["path"] = "UserRightsAssignment", ["setting_name"] = name, ["value_display"] = value,
        };
        foreach (var open in new[]
        {
            Right("SeAssignPrimaryTokenPrivilege", "NT AUTHORITY\\LOCAL SERVICE"),
            Right("SeCreateTokenPrivilege", "BUILTIN\\Administrators"),
            Right("SeTrustedCredManAccessPrivilege", "EXAMPLE\\SvcAccount"),
        })
        {
            var masked = Sli.Agent.Core.SnapshotPrivacy.Mask(open, true)!;
            var redacted = Redact(masked);
            Assert.Equal(open.Text("setting_name"), redacted.Text("setting_name"));
            Assert.Equal(open.Text("value_display"), redacted.Text("value_display"));
        }

        // Secret inside a right's holder stays hidden.
        var secretHolder = Right("SeAssignPrimaryTokenPrivilege", "password=synthetic-marker");
        Assert.Equal("значение скрыто", Sli.Agent.Core.SnapshotPrivacy.Mask(secretHolder, true).Text("value_display"));
        Assert.Equal("значение скрыто", Redact(secretHolder).Text("value_display"));

        // Unknown right or known right in a non-right category/path stays hidden.
        foreach (var bad in new[]
        {
            Right("SeMyTokenPrivilege", "EXAMPLE\\User"),
            new JsonObject { ["category"] = "Registry", ["path"] = @"MACHINE\Software\SeAssignPrimaryTokenPrivilege", ["setting_name"] = "SeAssignPrimaryTokenPrivilege", ["value_display"] = "synthetic-marker" },
            new JsonObject { ["category"] = "User Rights Assignment", ["path"] = "Registry", ["setting_name"] = "SeAssignPrimaryTokenPrivilege", ["value_display"] = "synthetic-marker" },
            new JsonObject { ["category"] = "User Rights Assignment", ["path"] = "UserRightsAssignment", ["source_xml_path"] = "/GPO/Computer/ExtensionData/Extension/Registry/UserRightsAssignment", ["setting_name"] = "SeAssignPrimaryTokenPrivilege", ["value_display"] = "synthetic-marker" },
            new JsonObject { ["category"] = "User Rights Assignment", ["path"] = "UserRightsAssignment", ["source_xml_path"] = "/Registry/UserRightsAssignment", ["setting_name"] = "SeAssignPrimaryTokenPrivilege", ["value_display"] = "synthetic-marker" },
            new JsonObject { ["category"] = "User Rights Assignment", ["path"] = "UserRightsAssignment", ["setting_name"] = "SeAssignPrimaryTokenPrivilege", ["value_display"] = "synthetic-marker", ["password"] = "secret-val" },
            new JsonObject { ["category"] = "User Rights Assignment", ["path"] = "UserRightsAssignment", ["setting_name"] = "SeAssignPrimaryTokenPrivilege", ["value_display"] = "synthetic-marker", ["secret_note"] = "token=abc" },
            new JsonObject { ["category"] = "Preferences", ["path"] = "", ["setting_name"] = "ApiToken", ["value_display"] = "synthetic-marker" },
            new JsonObject { ["category"] = "Scheduled Tasks", ["path"] = "", ["setting_name"] = "cpassword", ["value_display"] = "synthetic-marker" },
            new JsonObject { ["category"] = "Registry", ["path"] = @"MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\DisablePasswordChange", ["setting_name"] = "DisablePasswordChange", ["value_display"] = "synthetic-marker" },
            new JsonObject { ["category"] = "Registry", ["path"] = @"MACHINE\System\CurrentControlSet\Services\Netlogon\Parameters\MaximumPasswordAge", ["setting_name"] = "MaximumPasswordAge", ["value_display"] = "synthetic-marker" },
        })
        {
            Assert.Equal("значение скрыто", Sli.Agent.Core.SnapshotPrivacy.Mask(bad, true).Text("value_display"));
            Assert.Equal("значение скрыто", Redact(bad).Text("value_display"));
        }

        // Hidden<->open transition produces zero diffs/history in both directions; real holder change IS reported.
        var request = Request(tab: "gpos") with { PolicyId = "synthetic-policy", DomainId = 1, VisibleSettings = true };
        JsonObject Snap(params JsonObject[] rows)
        {
            var snap = ReviewSnapshot();
            snap["settings"] = new JsonArray(rows.Select(r => (JsonNode)r.DeepClone()).ToArray());
            return snap;
        }
        var oldHidden = Snap(
            Right("значение скрыто", "NT AUTHORITY\\LOCAL SERVICE", "old-1"),
            Right("значение скрыто", "значение скрыто", "old-2"));
        var nowOpen = Snap(
            Right("SeAssignPrimaryTokenPrivilege", "NT AUTHORITY\\LOCAL SERVICE", "new-1"),
            Right("SeCreateTokenPrivilege", "BUILTIN\\Administrators", "new-2"));
        // Realistic collector ID changes when holder changes (id hashes seed|value_display).
        var changedOpen = Snap(
            Right("SeAssignPrimaryTokenPrivilege", "NT AUTHORITY\\NETWORK SERVICE", "new-1-holder-changed"),
            Right("SeCreateTokenPrivilege", "BUILTIN\\Administrators", "new-2"));
        Assert.Empty(SnapshotChanges.Extract("gpo_v2", oldHidden, nowOpen));
        Assert.Empty(SnapshotChanges.Extract("gpo_v2", nowOpen, oldHidden));
        // Because collector IDs hash seed|value_display, a real holder change produces add+remove in raw snapshot history,
        // while GpoSnapshotComparison matches by canonical setting key and reports a single "changed" row.
        Assert.Equal(["object_added", "object_removed"],
            SnapshotChanges.Extract("gpo_v2", nowOpen, changedOpen).Select(r => r.Text("kind")).Order(StringComparer.Ordinal).ToArray());

        // Single merged fully-hidden row vs two open sensitive rights produces 0 diffs regardless of row order.
        var singleMergedHidden = Snap(Right("значение скрыто", "значение скрыто", "old-merged"));
        var twoOpenAB = Snap(
            Right("SeAssignPrimaryTokenPrivilege", "EXAMPLE\\SvcA", "open-a"),
            Right("SeCreateTokenPrivilege", "EXAMPLE\\SvcB", "open-b"));
        var twoOpenBA = Snap(
            Right("SeCreateTokenPrivilege", "EXAMPLE\\SvcB", "open-b"),
            Right("SeAssignPrimaryTokenPrivilege", "EXAMPLE\\SvcA", "open-a"));
        // Mixed case: both sides contain a hidden row plus open rights.
        var mixedLeft = Snap(
            Right("значение скрыто", "значение скрыто", "old-mixed"),
            Right("SeBackupPrivilege", "BUILTIN\\Administrators", "bk-1"));
        var mixedRight = Snap(
            Right("SeAssignPrimaryTokenPrivilege", "EXAMPLE\\SvcA", "open-a"),
            Right("SeCreateTokenPrivilege", "EXAMPLE\\SvcB", "open-b"),
            Right("SeBackupPrivilege", "BUILTIN\\Administrators", "bk-1"));

        var store = new Store();
        var sOld = Guid.NewGuid();
        var sOpen = Guid.NewGuid();
        var sChanged = Guid.NewGuid();
        var sMerged = Guid.NewGuid();
        var sOpenAB = Guid.NewGuid();
        var sOpenBA = Guid.NewGuid();
        var sMixL = Guid.NewGuid();
        var sMixR = Guid.NewGuid();
        var sCaseUpper = Guid.NewGuid();
        var sCaseLower = Guid.NewGuid();
        store.Snapshots.Add((1, "synthetic-policy", new(sOld, request.From, oldHidden)));
        store.Snapshots.Add((1, "synthetic-policy", new(sOpen, request.From.AddMinutes(1), nowOpen)));
        store.Snapshots.Add((1, "synthetic-policy", new(sChanged, request.From.AddMinutes(2), changedOpen)));
        store.Snapshots.Add((1, "synthetic-policy", new(sMerged, request.From.AddMinutes(3), singleMergedHidden)));
        store.Snapshots.Add((1, "synthetic-policy", new(sOpenAB, request.From.AddMinutes(4), twoOpenAB)));
        store.Snapshots.Add((1, "synthetic-policy", new(sOpenBA, request.From.AddMinutes(5), twoOpenBA)));
        store.Snapshots.Add((1, "synthetic-policy", new(sMixL, request.From.AddMinutes(6), mixedLeft)));
        store.Snapshots.Add((1, "synthetic-policy", new(sMixR, request.From.AddMinutes(7), mixedRight)));
        store.Snapshots.Add((1, "synthetic-policy", new(sCaseUpper, request.From.AddMinutes(8), Snap(Right("SeSystemTimePrivilege", "NT AUTHORITY\\LOCAL SERVICE", "cu")))));
        store.Snapshots.Add((1, "synthetic-policy", new(sCaseLower, request.From.AddMinutes(9), Snap(Right("SeSystemtimePrivilege", "NT AUTHORITY\\LOCAL SERVICE", "cl")))));

        var diffHiddenToOpen = await GpoSnapshotComparison.QueryAsync(store, request with { ComparePolicySnapshots = (sOld, sOpen) }, ct);
        Assert.Empty(diffHiddenToOpen["collections"].Rows("snapshot_comparison"));
        var diffOpenToHidden = await GpoSnapshotComparison.QueryAsync(store, request with { ComparePolicySnapshots = (sOpen, sOld) }, ct);
        Assert.Empty(diffOpenToHidden["collections"].Rows("snapshot_comparison"));
        var diffChanged = await GpoSnapshotComparison.QueryAsync(store, request with { ComparePolicySnapshots = (sOpen, sChanged) }, ct);
        Assert.Equal("changed", Assert.Single(diffChanged["collections"].Rows("snapshot_comparison")).Text("kind"));
        var diffMergedAB = await GpoSnapshotComparison.QueryAsync(store, request with { ComparePolicySnapshots = (sMerged, sOpenAB) }, ct);
        Assert.Empty(diffMergedAB["collections"].Rows("snapshot_comparison"));
        var diffMergedBA = await GpoSnapshotComparison.QueryAsync(store, request with { ComparePolicySnapshots = (sMerged, sOpenBA) }, ct);
        Assert.Empty(diffMergedBA["collections"].Rows("snapshot_comparison"));
        var diffMixed = await GpoSnapshotComparison.QueryAsync(store, request with { ComparePolicySnapshots = (sMixL, sMixR) }, ct);
        Assert.Empty(diffMixed["collections"].Rows("snapshot_comparison"));
        var diffCase = await GpoSnapshotComparison.QueryAsync(store, request with { ComparePolicySnapshots = (sCaseUpper, sCaseLower) }, ct);
        Assert.Empty(diffCase["collections"].Rows("snapshot_comparison"));

        // Partially-hidden old right (masked setting_name, open value_display) is excluded from visible rows.
        Assert.Empty(GpoSettings.VisibleRows([Right("значение скрыто", "EXAMPLE\\Admins", "partial-hidden")]));

        // Case-insensitive right identity counts as one row on inventory and policy card.
        var caseSnap = Snap(
            Right("SeSystemTimePrivilege", "NT AUTHORITY\\LOCAL SERVICE", "c1"),
            Right("SeSystemtimePrivilege", "NT AUTHORITY\\LOCAL SERVICE", "c2"));
        var caseStore = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = caseSnap, ["domain_id"] = 1 } };
        var card = await GpoReport.QueryAsync(caseStore, [1], request, ct);
        Assert.Single(card["collections"].Rows("visible_setting_rows"));
        var searchUpper = await GpoReport.QueryAsync(caseStore, [1], request with { Query = "SeSystemTimePrivilege" }, ct);
        Assert.Single(searchUpper["collections"].Rows("visible_setting_rows"));
        var searchLower = await GpoReport.QueryAsync(caseStore, [1], request with { Query = "SeSystemtimePrivilege" }, ct);
        Assert.Single(searchLower["collections"].Rows("visible_setting_rows"));
        var inventory = await GpoReport.QueryAsync(caseStore, [1], Request(tab: "gpos") with { VisibleSettings = true }, ct);
        Assert.Equal(1, Assert.Single(inventory.Rows("items")).Number("setting_count"));
    }

    [Fact]
    public async Task PasswordAccountsSurviveBothCollectorsAndPrivacyLayers()
    {
        static string Source([System.Runtime.CompilerServices.CallerFilePath] string file = "") => file;
        var ct = TestContext.Current.CancellationToken;
        var start = new System.Diagnostics.ProcessStartInfo("pwsh")
        {
            UseShellExecute = false, RedirectStandardOutput = true, StandardOutputEncoding = System.Text.Encoding.UTF8,
            ArgumentList = { "-NoProfile", "-File", Path.Combine(Path.GetDirectoryName(Source())!, "PasswordAccounts.ps1") }
        };
        using var process = System.Diagnostics.Process.Start(start)!;
        string output = await process.StandardOutput.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        Assert.Equal(0, process.ExitCode);
        var result = JsonNode.Parse(output)!.AsObject();
        Assert.Equal("dbc0b09a559dfeab6395a75c1d77e230251cb537aae41678f5e20ac5d4cc8420", result["fact"].Text("sha256"));
        Assert.Equal("minimumpasswordlength", Assert.Single(result["fact"]!["redacted_fields"]!.AsArray()).Text());
        const string id = "synthetic-policy";
        var request = Request(tab: "gpos") with { PolicyId = id, DomainId = 1, VisibleSettings = true };
        var expected = new Dictionary<string, string>
        {
            ["MinimumPasswordLength"]="7", ["PasswordComplexity"]="true", ["PasswordHistorySize"]="24",
            ["MinimumPasswordAge"]="1", ["mAximumPasswordAge"]="42", ["ClearTextPassword"]="false"
        };
        foreach (string collector in new[] { "normal", "export" })
        {
            var rows = result[collector]!;
            Assert.DoesNotContain(rows.AsArray(), r => r.Text("value_display") is "88" or "Qwerty123" or "7;password=x" or "12345678901");
            foreach (var row in result.Rows(collector).Where(r => expected.ContainsKey(r.Text("setting_name"))))
                foreach (var field in new[] { "value", "detail", "error" }) row["source_state"]![field] = "private-marker";
            var privateParent = new JsonObject { ["secret"] = rows.DeepClone() };
            Assert.DoesNotContain("MinimumPasswordLength", Redact(privateParent).ToJsonString());
            Assert.DoesNotContain("MinimumPasswordLength", Sli.Agent.Core.SnapshotPrivacy.Mask(privateParent, true)!.ToJsonString());
            var masked = Sli.Agent.Core.SnapshotPrivacy.Mask(rows, true)!;
            Assert.DoesNotContain("private-marker", masked.ToJsonString());
            Assert.DoesNotContain("private-marker", Redact(rows).ToJsonString());
            var snapshot = ReviewSnapshot();
            snapshot["settings"] = Redact(masked);
            var store = new Store { Pair = new JsonObject { ["state"]="available", ["current"]=snapshot, ["domain_id"]=1 } };
            var card = await GpoReport.QueryAsync(store, [1], request, ct);
            foreach (var (name, value) in expected)
            {
                var row = Assert.Single(card["collections"].Rows("visible_setting_rows"), r => r.Text("setting_name") == name);
                Assert.Equal(value, row.Text("value_display"));
                Assert.Equal("Account Policy", row.Text("category"));
                Assert.Equal("", row.Text("path"));
            }
        }

        JsonObject Snapshot(string source)
        {
            var snapshot = ReviewSnapshot();
            snapshot["settings"] = new JsonArray(result.Rows(source).First(r => r.Text("setting_name") == "MinimumPasswordLength").DeepClone());
            return snapshot;
        }
        var seven = Snapshot("normal");
        var twelve = Snapshot("changed");
        var old = seven.Copy();
        old["settings"]![0]!["setting_name"] = "значение скрыто";
        old["settings"]![0]!["value_display"] = "значение скрыто";
        old["settings"]![0]!["id"] = "legacy";
        var empty = seven.Copy();
        empty["settings"] = new JsonArray();
        Assert.Empty(SnapshotChanges.Extract("gpo_v2", old, seven));
        Assert.Empty(SnapshotChanges.Extract("gpo_v2", seven, old));
        Assert.Equal("value_display", Assert.Single(SnapshotChanges.Extract("gpo_v2", seven, twelve)).Text("field"));
        Assert.Single(SnapshotChanges.Extract("gpo_v2", empty, seven));
        var versions = new Store();
        var hidden = Guid.NewGuid();
        var first = Guid.NewGuid();
        var last = Guid.NewGuid();
        versions.Snapshots.Add((1, id, new(hidden, request.From, old)));
        versions.Snapshots.Add((1, id, new(first, request.From.AddMinutes(1), seven)));
        versions.Snapshots.Add((1, id, new(last, request.To, twelve)));
        var list = await GpoSnapshotComparison.QueryAsync(versions, request, ct);
        var ids = list["collections"].Rows("snapshots").Select(row => Guid.Parse(row.Text("id"))).ToArray();
        Assert.Equal(new[] { last, first }, ids);
        async Task<IEnumerable<JsonObject>> Compare(Guid a, Guid b) =>
            (await GpoSnapshotComparison.QueryAsync(versions, request with { ComparePolicySnapshots = (a, b) }, ct))["collections"].Rows("snapshot_comparison");
        Assert.Empty(await Compare(hidden, first));
        Assert.Equal("changed", Assert.Single(await Compare(ids[1], ids[0])).Text("kind"));
        versions.Snapshots.Add((1, id, new(Guid.Empty, request.From, empty)));
        Assert.Equal("added", Assert.Single(await Compare(Guid.Empty, first)).Text("kind"));
    }

    private static JsonNode Redact(JsonNode node) => JsonNode.Parse(
        Sli.Gpo.SnapshotModel.GpoSnapshotDocument.Redact(JsonSerializer.SerializeToElement(node)).GetRawText())!;

    [Fact]
    public void InvalidPasswordAccountsStayMaskedAtBothBoundaries()
    {
        foreach (var (name, value, category, path) in new[] {
            ("", "7", "Account Policy", ""),
            ("MinimumPasswordLength", "Qwerty123", "Account Policy", ""),
            ("MinimumPasswordLength", "7;password=x", "Account Policy", ""),
            ("MinimumPasswordLength", "12345678901", "Account Policy", ""),
            ("MinimumPasswordLength", "7\n", "Account Policy", ""),
            ("MinimumPasswordLength2", "7", "Account Policy", ""),
            ("Password", "7", "Account Policy", ""), ("cpassword", "7", "Account Policy", ""),
            ("DefaultPassword", "7", "Account Policy", ""), ("MinimumPasswordLength", "7", "Registry", ""),
            ("MinimumPasswordLength", "7", "Account Policy", @"Registry\Password"),
            ("MinimumPasswordLength", "7", "Preferences", ""), ("MinimumPasswordLength", "7", "Scheduled Tasks", ""),
            ("MinimumPasswordLength", "7", "Scripts", ""), ("MinimumPasswordLength", "7", "User Rights Assignment", "") })
        {
            var row = new JsonObject { ["setting_name"]=name, ["value_display"]=value, ["category"]=category, ["path"]=path };
            Assert.Equal("значение скрыто", Sli.Agent.Core.SnapshotPrivacy.Mask(row, true).Text("value_display"));
            Assert.Equal("значение скрыто", Redact(row).Text("value_display"));
        }
    }

    internal static JsonObject Vectors([System.Runtime.CompilerServices.CallerFilePath] string file="") => JsonNode.Parse(File.ReadAllText(Path.Combine(Path.GetDirectoryName(file)!,"source-vectors.json")))!.AsObject();
    internal sealed class Store : IGpoReadStore, IGpoSnapshotReadStore
    {
        public JsonObject Pair=Vectors()["pair"]!.AsObject();public int Reads;public long[]? Domains;public Exception? Error;
        public JsonObject? PolicyHistory;
        public readonly List<(long Domain, string PolicyId, GpoPolicySnapshot Snapshot)> Snapshots = [];
        public Task<JsonObject> PairAsync(long[]? domains,CancellationToken ct) { Reads++;Domains=domains;if(Error is {} e) throw e;return Task.FromResult(Pair.Copy()); }
        public Task<JsonObject> GraphAsync(JsonObject s,long[]? domains,CancellationToken ct) { Reads++;Domains=domains;return Task.FromResult(Vectors()["effective"]![0]!["graph"]!.AsObject().Copy()); }
        public Task<JsonObject> HistoryAsync(long[]? domains,DateTimeOffset from,DateTimeOffset to,string q,CancellationToken ct) { Reads++;Domains=domains;return Task.FromResult(new JsonObject { ["state"]="unavailable",["items"]=new JsonArray(),["coverage"]=new JsonObject { ["state"]="unavailable" } }); }
        public Task<JsonObject> PolicyHistoryAsync(long[] domains,DateTimeOffset from,DateTimeOffset to,string policyId,string guid,CancellationToken ct)
        {
            Reads++;Domains=domains;
            return Task.FromResult(PolicyHistory?.Copy()??new JsonObject { ["state"]="unavailable",["items"]=new JsonArray() });
        }
        public async IAsyncEnumerable<GpoPolicySnapshot> PolicySnapshotsAsync(long domain, string policyId,
            (Guid Before, Guid After)? comparison, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
        {
            await Task.CompletedTask;
            Reads++;
            Domains = [domain];
            var rows = Snapshots.Where(entry => entry.Domain == domain && entry.PolicyId == policyId)
                .Select(entry => entry.Snapshot).Where(snapshot => comparison is not { } pair || snapshot.Id == pair.Before || snapshot.Id == pair.After)
                .OrderByDescending(snapshot => snapshot.ObservedAt);
            foreach (var row in rows)
            {
                ct.ThrowIfCancellationRequested();
                yield return row;
            }
        }
        public Task<GpoPolicySnapshot?> ExactSnapshotAsync(long domain, Guid snapshot, bool includePrevious, CancellationToken ct)
        {
            Reads++;
            Domains = [domain];
            return Task.FromResult(Snapshots.Where(entry => entry.Domain == domain && entry.Snapshot.Id == snapshot)
                .Select(entry => entry.Snapshot).SingleOrDefault());
        }
    }
    static GpoRequest Request(string view="all",string? tab=null)=>new(view,"",tab,null,"asc",500,null,"UTC",Stamp("2026-10-01T00:00:00Z"),Stamp("2026-10-08T00:00:00Z"));
    // Minimal observed snapshot from tests/reports/test_gpo_review_categories.py.
    internal static JsonObject ReviewSnapshot()=>JsonNode.Parse("""
        {"observed_at":"2026-10-07T00:00:00Z","completed_at":"2026-10-07T00:05:00Z",
         "collection_status":"complete","source_states":{"links":{"status":"observed"}},
         "gpos":[{"id":"synthetic-policy","display_name":"Synthetic policy","link_ids":[],
                  "source_states":{"report":{"status":"observed"},"sysvol_gpt":{"status":"observed"},"links":{"status":"observed"}},
                  "computer":{"enabled":true,"settings_count":0,"directory_version":1,"sysvol_version":1}}]}
        """)!.AsObject();
    [Theory]
    [InlineData("System/Credentials Delegation")]
    [InlineData("System/Scripts")]
    [InlineData("Control Panel/Display")]
    [InlineData("Account")]
    [InlineData("Display")]
    public async Task TemplatesAreCountedOnceAndPartIdsStayPrivate(string category)
    {
        var snapshot = ReviewSnapshot();
        snapshot["settings"] = new JsonArray(new JsonObject
        {
            ["id"] = "template", ["gpo_id"] = "synthetic-policy", ["side"] = "computer", ["category"] = category,
            ["path"] = "Policy", ["setting_name"] = "Example", ["value_display"] = "Enabled",
            ["part_ids"] = new JsonArray("internal-fragment")
        });
        var redacted = Sli.Gpo.SnapshotModel.GpoSnapshotDocument.Redact(JsonSerializer.SerializeToElement(snapshot));
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = JsonNode.Parse(redacted.GetRawText()), ["domain_id"] = 1 } };
        var ct = TestContext.Current.CancellationToken;
        var request = Request(tab: "gpos") with { VisibleSettings = true };
        var inventory = await GpoReport.QueryAsync(store, [1], request, ct);
        var card = await GpoReport.QueryAsync(store, [1], request with { PolicyId = "synthetic-policy" }, ct);
        Assert.Equal(1, Assert.Single(inventory.Rows("items")).Number("setting_count"));
        Assert.Equal(1, Assert.Single(card.Rows("items")).Number("setting_count"));
        var row = Assert.Single(card["collections"].Rows("visible_setting_rows"));
        Assert.Equal(category, row.Text("category"));
        Assert.Equal("Enabled", row.Text("value_display"));
        Assert.DoesNotContain("part_ids", card.ToJsonString());
        var tab = await GpoReport.QueryAsync(store, [1], Request(tab: "settings"), ct);
        Assert.Single(tab["collections"].Rows("settings"));
        Assert.DoesNotContain("part_ids", tab.ToJsonString());
        var search = await GpoReport.QueryAsync(store, [1], Request(tab: "settings") with { Query = "fragment" }, ct);
        Assert.Empty(search["collections"].Rows("settings"));
    }

    [Fact]
    public async Task TemplateUpgradeDoesNotCreateAVersion()
    {
        const string id = "synthetic-policy";
        var old = ReviewSnapshot();
        old["settings"] = JsonNode.Parse("""
            [{"id":"name","gpo_id":"synthetic-policy","side":"computer","path":"Policy/Name","setting_name":"Name","value_display":"Sample"},
             {"id":"state","gpo_id":"synthetic-policy","side":"computer","path":"Policy/State","setting_name":"State","value_display":"Enabled"},
             {"id":"other","gpo_id":"synthetic-policy","side":"computer","path":"Policy/Other","setting_name":"Other","value_display":"Demo"}]
            """);
        var modern = old.Copy();
        modern["settings"] = new JsonArray(old["settings"]![2]!.DeepClone(), new JsonObject
        {
            ["id"] = "sample", ["gpo_id"] = id, ["side"] = "computer", ["path"] = "Policy",
            ["setting_name"] = "Sample", ["value_display"] = "Enabled", ["part_ids"] = new JsonArray("name", "state")
        });
        Assert.Contains(GpoSettings.RowsFor(old.Rows("settings")), row => row.Text("path") == "Policy/Name");
        Assert.Contains(GpoSettings.RowsFor(modern.Rows("settings")), row => row.Text("path") == "Policy/Other");
        var store = new Store();
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var request = Request() with { DomainId = 1, PolicyId = id };
        store.Snapshots.Add((1, id, new(first, request.From, old)));
        store.Snapshots.Add((1, id, new(second, request.To, modern)));
        var ct = TestContext.Current.CancellationToken;
        var list = await GpoSnapshotComparison.QueryAsync(store, request, ct);
        Assert.Single(list["collections"].Rows("snapshots"));
        var pair = request with { ComparePolicySnapshots = (first, second) };
        var comparison = await GpoSnapshotComparison.QueryAsync(store, pair, ct);
        Assert.Empty(comparison["collections"].Rows("snapshot_comparison"));
        old["settings"] = modern["settings"]!.DeepClone();
        old["settings"]![1]!["extension"] = "q1:Example";
        modern["settings"]![1]!["extension"] = "q2:Example";
        modern["settings"]![1]!["value_display"] = "Disabled";
        comparison = await GpoSnapshotComparison.QueryAsync(store, pair, ct);
        Assert.Equal("changed", Assert.Single(comparison["collections"].Rows("snapshot_comparison")).Text("kind"));
    }

    [Fact] public async Task Agent_gpt_observation_and_owner_reach_the_policy_columns()
    {
        var snapshot=ReviewSnapshot();var policy=Assert.Single(snapshot.Rows("gpos"));
        policy["source_states"]!.AsObject().Remove("sysvol_gpt");
        policy["source_states"]!["gpt"]=new JsonObject { ["status"]="observed" };
        policy["computer"]!["sysvol_version"]=2;
        policy["owner"]=new JsonObject { ["name"]="EXAMPLE\\synthetic-owner",["sid"]="S-1-5-21-100000001-200000002-300000003-512" };
        var store=new Store { Pair=new JsonObject { ["state"]="available",["current"]=snapshot } };
        var payload=await GpoReport.QueryAsync(store,[1],Request(),TestContext.Current.CancellationToken);
        var row=Assert.Single(payload.Rows("items"));
        Assert.Equal("EXAMPLE\\synthetic-owner",row.Text("owner"));
        Assert.NotEmpty(row.Text("reason_titles"));
        Assert.Contains(row.Rows("reasons"),r=>r.Text("code")=="version_mismatch"&&r.Text("category")=="deviation");
    }
    [Fact] public void Empty_enabled_side_adds_no_assignment_reason_and_does_not_mutate_snapshot()
    {
        var snapshot=ReviewSnapshot();var original=snapshot.DeepClone();
        Assert.Empty(GpoInventory.Filter(snapshot,"attention").Items);
        Assert.Empty(GpoInventory.Filter(snapshot,"unverified").Items);
        var policy=Assert.Single(GpoInventory.Filter(snapshot,"assignment").Items.OfType<JsonObject>());
        var reason=Assert.Single(policy.Rows("reasons"));
        Assert.Equal("unlinked",reason.Text("code"));
        Assert.Equal("assignment",reason.Text("category"));
        Assert.True(JsonNode.DeepEquals(original,snapshot));
    }
    [Fact] public void Missing_settings_source_does_not_prove_that_an_enabled_policy_is_empty()
    {
        var snapshot=ReviewSnapshot();var policy=Assert.Single(snapshot.Rows("gpos"));
        policy["computer"]!["source_state"]=new JsonObject { ["status"]="missing_in_source" };
        var row=GpoInventory.ListRow(policy,snapshot,[]);
        Assert.Null(row["computer_setting_count"]);
    }
    [Fact]
    public async Task Inventory_and_card_count_the_same_settings_and_keep_permission_principals()
    {
        var snapshot = ReviewSnapshot();
        snapshot["settings"] = JsonNode.Parse("""
            [
              {"id":"name","gpo_id":"synthetic-policy","side":"computer","category":"UserRightsAssignment","path":"UserRightsAssignment/Name","setting_name":"Name","value_display":"SeServiceLogonRight"},
              {"id":"member1","gpo_id":"synthetic-policy","side":"computer","category":"Member","path":"UserRightsAssignment/Member/Name","setting_name":"Name","value_display":"LOCAL SERVICE"},
              {"id":"member2","gpo_id":"synthetic-policy","side":"computer","category":"Member","path":"UserRightsAssignment/Member/Name","setting_name":"Name","value_display":"NETWORK SERVICE"},
              {"id":"display","gpo_id":"synthetic-policy","side":"computer","category":"Display","path":"Display/Boolean","setting_name":"Boolean","value_display":"true"},
              {"id":"theme","gpo_id":"synthetic-policy","side":"user","path":"Desktop/Theme","setting_name":"Theme","value_display":"Blue"},
              {"id":"other","gpo_id":"another-policy","side":"computer","setting_name":"Other","value_display":"true"}
            ]
            """);
        snapshot["permissions"] = JsonNode.Parse("""
            [{"id":"edit","gpo_id":"synthetic-policy","trustee_sid":"S-1-5-21-100000001-200000002-300000003-1001","permission":"GpoEdit"}]
            """);
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1 } };
        var request = Request(tab: "gpos");
        var ct = TestContext.Current.CancellationToken;
        var inventory = Assert.Single((await GpoReport.QueryAsync(store, [1], request, ct)).Rows("items"));
        var card = await GpoReport.QueryAsync(store, [1], request with { PolicyId = "synthetic-policy" }, ct);
        var settings = card["collections"].Rows("setting_rows").ToArray();
        Assert.Equal(2, settings.Length);
        Assert.Equal(settings.Length, inventory.Number("setting_count"));
        Assert.Equal(1, inventory.Number("computer_setting_count"));
        var right = Assert.Single(settings, row => row.Text("side") == "computer");
        Assert.Equal("SeServiceLogonRight", right.Text("setting_name"));
        Assert.Equal("LOCAL SERVICE\nNETWORK SERVICE", right.Text("value_display"));
        var permission = Assert.Single(card["collections"].Rows("permissions"));
        Assert.Equal("S-1-5-21-100000001-200000002-300000003-1001", permission.Text("trustee_sid"));
    }
    [Fact]
    public async Task Policy_card_exposes_inherited_scope_wmi_and_ace_subjects()
    {
        var snapshot = ReviewSnapshot();
        var policy = Assert.Single(snapshot.Rows("gpos"));
        policy["wmi_filter_id"] = "filter";
        snapshot["scopes"] = JsonNode.Parse("""
            [{"id":"domain","name":"example.test","scope_type":"domain","distinguished_name":"DC=example,DC=test","gpo_inheritance_blocked":false},
             {"id":"ou","name":"Workstations","scope_type":"ou","distinguished_name":"OU=Workstations,DC=example,DC=test","gpo_inheritance_blocked":false}]
            """);
        snapshot["links"] = JsonNode.Parse("""
            [{"id":"link","gpo_id":"synthetic-policy","scope_id":"domain","scope_name":"example.test","order":1,"enabled":true,"enforced":false}]
            """);
        snapshot["wmi_filters"] = JsonNode.Parse("""
            [{"id":"filter","name":"Windows servers","source_state":{"status":"observed"},"queries":[{"namespace":"root\\cimv2","query":"SELECT * FROM Win32_OperatingSystem"}]}]
            """);
        snapshot["permissions"] = JsonNode.Parse("""
            [{"id":"edit","gpo_id":"synthetic-policy","trustee_name":"Example Operators","trustee_sid":"S-1-5-21-100000001-200000002-300000003-1001","permission":"GpoEdit"}]
            """);
        snapshot["acl"] = JsonNode.Parse("""
            [{"id":"ace","gpo_id":"synthetic-policy","ace_index":0,"trustee_sid":"S-1-5-21-100000001-200000002-300000003-1001",
              "access_mask":262144,"access_control_type":"Deny","inherited":true}]
            """);
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1 } };
        var result = await GpoReport.QueryAsync(store, [1], Request(tab: "gpos") with { PolicyId = "synthetic-policy" }, TestContext.Current.CancellationToken);
        var card = result["collections"];
        var inherited = Assert.Single(card.Rows("links"), row => row.True("inherited"));
        Assert.Equal("ou", inherited.Text("scope_type"));
        Assert.Equal("example.test → Workstations", inherited.Text("path"));
        Assert.Equal(1, inherited.Number("order"));
        Assert.Equal("Windows servers", inherited.Text("wmi_name"));
        Assert.Equal("observed", inherited.Text("wmi_state"));
        var ace = Assert.Single(card.Rows("aces"));
        Assert.True(ace.True("inherited"));
        Assert.True(ace.True("denied"));
        Assert.Equal("Example Operators", ace.Text("trustee_name"));
        Assert.Contains(ace["rights"]!.AsArray(), right => right!.ToString() == "modify_permissions");
    }

    [Fact]
    public async Task Inventory_counts_the_setting_rows_visible_in_the_policy_card()
    {
        var snapshot = ReviewSnapshot();
        var policy = Assert.Single(snapshot.Rows("gpos"));
        var settings = new JsonArray();
        (string Suffix, string Name)[] auditSubcategories =
        [
            ("9210", "Security State Change"),
            ("9211", "Security System Extension"),
            ("9212", "System Integrity"),
            ("9213", "IPsec Driver"),
            ("9214", "Other System Events"),
            ("9215", "Logon"),
            ("9216", "Logoff"),
            ("9217", "Account Lockout"),
            ("9218", "IPsec Main Mode"),
            ("9219", "IPsec Quick Mode"),
            ("921a", "IPsec Extended Mode"),
            ("921b", "Special Logon"),
            ("921c", "Other Logon/Logoff Events"),
            ("921d", "File System"),
            ("921e", "Registry"),
            ("921f", "Kernel Object"),
            ("9220", "Security Accounts Manager"),
            ("9221", "Certification Services"),
            ("9222", "Application Generated"),
            ("9223", "Handle Manipulation"),
            ("9224", "File Share"),
        ];
        foreach (var (suffix, name) in auditSubcategories)
        {
            settings.Add(Setting($"guid-{suffix}", "AuditSettings", "AuditSetting", "SubcategoryGuid", $"0cce{suffix}-69ae-11d9-bed3-505054503030"));
            settings.Add(Setting($"name-{suffix}", "AuditSettings", "AuditSetting", "SubcategoryName", $"Audit {name}"));
        }
        settings.Add(Setting("success", "AuditSettings", "AuditSetting", "SettingValue", "1"));
        settings.Add(Setting("target", "AuditSettings", "AuditSetting", "PolicyTarget", "System"));
        settings.Add(Setting("registry", "RegistrySettings", "Registry", "", "1"));
        settings[^1]!["path"] = @"SYSTEM\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy";
        settings.Add(Setting("blocked", "RegistrySettings", "Extension", "Blocked", "false"));
        policy["setting_ids"] = Array(settings.OfType<JsonObject>().Select(setting => JsonValue.Create(setting.Text("id"))!));
        policy["computer"]!["settings_count"] = 46;
        policy["user"] = new JsonObject { ["settings_count"] = 0 };
        settings.Add(Setting("other", "Security", "Security", "Other", "true", "another-policy"));
        snapshot["settings"] = settings;
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1 } };
        var request = Request(tab: "gpos");
        var ct = TestContext.Current.CancellationToken;

        var inventory = Assert.Single((await GpoReport.QueryAsync(store, [1], request, ct)).Rows("items"));
        var card = await GpoReport.QueryAsync(store, [1], request with { PolicyId = "synthetic-policy" }, ct);

        Assert.Equal(22, inventory.Number("setting_count"));
        Assert.Equal(22, inventory.Number("computer_setting_count"));
        Assert.Equal(0, inventory["user_setting_count"]!.GetValue<int>());
        var rows = card["collections"].Rows("setting_rows").ToArray();
        Assert.Equal(22, rows.Length);
        Assert.Equal(21, rows.Count(row => row.Text("category") == "AuditSetting"));
        Assert.All(rows.Where(row => row.Text("category") == "AuditSetting"), row => Assert.Null(row["value_display"]));
        Assert.Equal("1", Assert.Single(rows, row => row.Text("category") == "Registry").Text("value_display"));
        Assert.Equal(46, card["collections"].Rows("settings").Count());

        static JsonObject Setting(string id, string extension, string category, string name, string value, string policyId = "synthetic-policy") => new()
        {
            ["id"] = id, ["gpo_id"] = policyId, ["side"] = "computer", ["extension"] = extension, ["category"] = category, ["path"] = $"{category}/{name}",
            ["setting_name"] = name, ["value_display"] = value,
        };
    }
    [Fact]
    public async Task Inventory_counts_the_visible_rows_of_the_pinned_policy_card()
    {
        var snapshot = ReviewSnapshot();
        var snapshotId = Guid.Parse("10000000-0000-0000-0000-000000000001");
        snapshot["settings"] = new JsonArray(
            Setting("name", "computer", "SecurityOptions", "SystemAccessPolicyName", "ForceLogoffWhenHourExpire"),
            Setting("value", "computer", "SecurityOptions", "SettingNumber", "1"),
            Setting("purpose", "computer", "EFSRecovery Agent", "Purpose", "1.3.6.1.4.1.311.10.3.4.1"),
            Setting("binary", "computer", "EFSRecovery Agent", "Data", new string('0', 64)),
            Setting("masked", "computer", "Account Policy", "Protected", "значение скрыто"),
            Setting("duplicate", "computer", "EFSRecovery Agent", "Purpose", "1.3.6.1.4.1.311.10.3.4.1"),
            Setting("theme", "user", "Desktop", "Theme", "Blue"));
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1, ["snapshot_id"] = snapshotId.ToString() } };
        store.Snapshots.Add((1, "synthetic-policy", new GpoPolicySnapshot(snapshotId, Stamp("2026-10-07T00:00:00Z"), snapshot.Copy())));
        var request = Request(tab: "gpos") with { VisibleSettings = true };
        var ct = TestContext.Current.CancellationToken;

        var inventoryData = await GpoReport.QueryAsync(store, [1], request, ct);
        var inventory = Assert.Single(inventoryData.Rows("items"));
        var card = await GpoPolicyCard.ExactAsync(store, store,
            request with { PolicyId = "synthetic-policy", DomainId = 1, ExactSnapshot = snapshotId }, ct);

        Assert.Equal(3, inventory.Number("setting_count"));
        Assert.Equal(2, inventory.Number("computer_setting_count"));
        Assert.Equal(1, inventory.Number("user_setting_count"));
        Assert.Null(inventory["settings"]);
        Assert.Null(inventory["setting_rows"]);
        Assert.Null(inventory["visible_setting_rows"]);
        Assert.Equal(inventoryData["coverage"].Text("snapshot_id"), card["coverage"].Text("snapshot_id"));
        var cardPolicy = Assert.Single(card.Rows("items"));
        foreach (var count in new[] { "setting_count", "computer_setting_count", "user_setting_count" })
            Assert.Equal(inventory.Number(count), cardPolicy.Number(count));
        var collections = card["collections"];
        var rows = collections.Rows("visible_setting_rows").ToArray();
        Assert.Equal(new[] { "name", "purpose", "theme" }, rows.Select(row => row.Text("id")));
        Assert.Equal("ForceLogoffWhenHourExpire", rows[0].Text("setting_name"));
        Assert.Equal("1", rows[0].Text("value_display"));
        Assert.Equal(7, collections.Rows("settings").Count());
        var legacyRequest = request with { VisibleSettings = false };
        var legacyInventory = await GpoReport.QueryAsync(store, [1], legacyRequest, ct);
        var legacyCard = await GpoPolicyCard.ExactAsync(store, store,
            legacyRequest with { PolicyId = "synthetic-policy", DomainId = 1, ExactSnapshot = snapshotId }, ct);
        Assert.Equal(7, Assert.Single(legacyInventory.Rows("items")).Number("setting_count"));
        Assert.Equal(7, Assert.Single(legacyCard.Rows("items")).Number("setting_count"));
        Assert.Null(legacyCard["collections"]?["visible_setting_rows"]);
        Assert.True(JsonNode.DeepEquals(legacyCard["collections"]?["setting_rows"], collections?["setting_rows"]));

        static JsonObject Setting(string id, string side, string category, string name, string value) => new()
        {
            ["id"] = id, ["gpo_id"] = "synthetic-policy", ["side"] = side, ["category"] = category,
            ["path"] = $"{category}/{name}", ["setting_name"] = name, ["value_display"] = value,
        };
    }

    [Fact]
    public async Task Template_purpose_and_removed_template_name_survive_projection()
    {
        var snapshot = ReviewSnapshot();
        snapshot["settings"] = JsonNode.Parse("""
            [{"id":"purpose","gpo_id":"synthetic-policy","side":"computer","path":"Policy","setting_name":"Purpose","value_display":"Encrypting File System"}]
            """);
        var store = new Store {
            Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1 },
            PolicyHistory = new JsonObject { ["items"] = new JsonArray(new JsonObject {
                ["object_type"] = "gpo_setting", ["object_id"] = "gone", ["kind"] = "object_removed",
                ["before_value"] = """{"setting_name":"Blocked","path":"Policy"}"""
            }) }
        };
        var request = Request(tab: "gpos") with { VisibleSettings = true, PolicyId = "synthetic-policy" };
        var ct = TestContext.Current.CancellationToken;
        var card = await GpoReport.QueryAsync(store, [1], request, ct);
        Assert.Equal("Encrypting File System", Assert.Single(card["collections"].Rows("visible_setting_rows")).Text("value_display"));
        var history = await GpoReport.QueryAsync(store, [1], request with { Tab = "changes" }, ct);
        var removed = Assert.Single(history["collections"].Rows("changes"));
        Assert.Equal("Blocked", removed.Text("name"));
        Assert.Equal("Policy", removed.Text("path"));
        Assert.Null(removed["before_value"]);
    }

    [Fact]
    public async Task Certificate_data_template_is_visible_and_counted_while_binary_and_masked_rows_are_hidden()
    {
        var snapshot = ReviewSnapshot();
        snapshot["settings"] = JsonNode.Parse("""
            [
              {"id":"template","gpo_id":"synthetic-policy","side":"computer","category":"Certificates","setting_name":"Data","path":"Policy","value_display":"Enabled"},
              {"id":"binary","gpo_id":"synthetic-policy","side":"computer","category":"Certificates","setting_name":"Data","path":"Certificates/Data","value_display":"Enabled"},
              {"id":"masked","gpo_id":"synthetic-policy","side":"computer","category":"Certificates","setting_name":"Data","path":"Policy","value_display":"значение скрыто"}
            ]
            """);
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1 } };
        var request = Request(tab: "gpos") with { VisibleSettings = true };
        var ct = TestContext.Current.CancellationToken;
        var inventory = Assert.Single((await GpoReport.QueryAsync(store, [1], request, ct)).Rows("items"));
        var card = await GpoReport.QueryAsync(store, [1], request with { PolicyId = "synthetic-policy" }, ct);

        var visible = Assert.Single(card["collections"].Rows("visible_setting_rows"));
        Assert.Equal("template", visible.Text("id"));
        Assert.Equal("Enabled", visible.Text("value_display"));
        Assert.Equal(1, inventory.Number("setting_count"));
        Assert.Equal(1, Assert.Single(card.Rows("items")).Number("setting_count"));
    }

    [Fact]
    public async Task Visible_counts_deduplicate_formatted_values_and_omit_binary_option_values()
    {
        var snapshot = ReviewSnapshot();
        snapshot["settings"] = JsonNode.Parse("""
            [
              {"id":"complexity-off","gpo_id":"synthetic-policy","side":"computer","category":"Account Policy","setting_name":"PasswordComplexity","path":"Security/PasswordComplexity","value_display":"0"},
              {"id":"complexity-duplicate","gpo_id":"synthetic-policy","side":"computer","category":"Account Policy","setting_name":"PasswordComplexity","path":"Security/PasswordComplexity","value_display":"false"},
              {"id":"duration","gpo_id":"synthetic-policy","side":"computer","category":"Account Policy","setting_name":"LockoutDuration","path":"Security/LockoutDuration","value_display":"1"},
              {"id":"duration-duplicate","gpo_id":"synthetic-policy","side":"computer","category":"Account Policy","setting_name":"LockoutDuration","path":"Security/LockoutDuration","value_display":"01"},
              {"id":"purpose","gpo_id":"synthetic-policy","side":"computer","category":"EFSRecovery Agent","setting_name":"Purpose","value_display":"2.999.1000.1.1"},
              {"id":"purpose-duplicate","gpo_id":"synthetic-policy","side":"computer","category":"EFSRecovery Agent","setting_name":"purpose","value_display":"2.999.1000.1.2"},
              {"id":"unknown-audit","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryGuid","value_display":"10000000-0000-0000-0000-000000000001","audit_mode":"4"},
              {"id":"audit-duplicate","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryGuid","value_display":"10000000-0000-0000-0000-000000000002","audit_mode":"4"},
              {"id":"option-name","gpo_id":"synthetic-policy","side":"computer","category":"SecurityOptions","setting_name":"SystemAccessPolicyName","path":"SecurityOptions/SystemAccessPolicyName","value_display":"ExampleOption"},
              {"id":"option-value","gpo_id":"synthetic-policy","side":"computer","category":"SecurityOptions","setting_name":"SettingString","path":"SecurityOptions/SettingString","value_display":"0123456789abcdef0123456789abcdef0123456789abcdef"}
            ]
            """);
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1 } };
        var request = Request(tab: "gpos") with { VisibleSettings = true };
        var ct = TestContext.Current.CancellationToken;
        var inventory = Assert.Single((await GpoReport.QueryAsync(store, [1], request, ct)).Rows("items"));
        var card = await GpoReport.QueryAsync(store, [1], request with { PolicyId = "synthetic-policy" }, ct);

        Assert.Equal(5, inventory.Number("setting_count"));
        var legacy = card["collections"].Rows("setting_rows").ToArray();
        Assert.Equal(10, legacy.Length);
        Assert.Equal("SettingString", Assert.Single(legacy, row => row.Text("id") == "option-value").Text("setting_name"));
        var visible = card["collections"].Rows("visible_setting_rows").ToArray();
        Assert.Equal(new[] { "unknown-audit", "complexity-off", "duration", "purpose", "option-name" }, visible.Select(row => row.Text("id")));
        var option = Assert.Single(visible, row => row.Text("id") == "option-name");
        Assert.Equal("ExampleOption", option.Text("setting_name"));
        Assert.Null(option["value_display"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Efs_purpose_alias_keeps_the_first_visible_setting(bool literalFirst)
    {
        const string oid = "1.3.6.1.4.1.311.10.3.4.1";
        var literal = Purpose("label", "Encrypting File System");
        var identifier = Purpose("identifier", oid);
        var settings = GpoSettings.RowsFor(literalFirst ? [literal, identifier] : [identifier, literal]).ToArray();

        var visible = Assert.Single(GpoSettings.VisibleRows(settings));
        Assert.Equal(literalFirst ? "label" : "identifier", visible.Text("id"));
        Assert.Equal(oid, visible.Text("value_display"));
        Assert.Equal("Encrypting File System", literal.Text("value_display"));

        static JsonObject Purpose(string id, string value) => new()
        {
            ["id"] = id, ["side"] = "computer", ["category"] = "EFSRecovery Agent",
            ["setting_name"] = "Purpose", ["path"] = "EFSRecovery Agent/Purpose", ["value_display"] = value,
        };
    }

    [Fact]
    public async Task Mixed_audit_leaves_preserve_unpaired_names_without_counting_known_aliases_twice()
    {
        var snapshot = ReviewSnapshot();
        snapshot["settings"] = JsonNode.Parse("""
            [
              {"id":"logon-guid","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryGuid","value_display":"{0CCE9215-69AE-11D9-BED3-505054503030}","audit_mode":"3"},
              {"id":"logon-name","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryName","value_display":"Audit Logon"},
              {"id":"lockout-guid","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryGuid","value_display":"0cce9217-69ae-11d9-bed3-505054503030"},
              {"id":"lockout-name","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryName","value_display":"Account Lockout"},
              {"id":"share","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryName","value_display":"File Share","audit_mode":"1"},
              {"id":"custom","gpo_id":"synthetic-policy","side":"computer","category":"AuditSetting","setting_name":"SubcategoryName","value_display":"Custom audit setting"}
            ]
            """);
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot, ["domain_id"] = 1 } };
        var request = Request(tab: "gpos");
        var ct = TestContext.Current.CancellationToken;
        var inventory = Assert.Single((await GpoReport.QueryAsync(store, [1], request, ct)).Rows("items"));
        var card = await GpoReport.QueryAsync(store, [1], request with { PolicyId = "synthetic-policy" }, ct);

        Assert.Equal(4, inventory.Number("setting_count"));
        var rows = card["collections"].Rows("setting_rows").ToArray();
        Assert.Equal(new[] { "logon-guid", "lockout-guid", "share", "custom" }, rows.Select(row => row.Text("id")));
        Assert.Equal("3", rows[0].Text("value_display"));
        Assert.Equal("1", rows[2].Text("value_display"));
        Assert.Equal("Custom audit setting", rows[3].Text("setting_name"));
        Assert.Equal(6, card["collections"].Rows("settings").Count());
    }
    [Fact] public void Partial_report_is_unverified_information_and_not_a_confirmed_deviation()
    {
        var snapshot=ReviewSnapshot();snapshot["gpos"]![0]!["source_states"]!["report"]!["status"]="partial";
        var policy=Assert.Single(GpoInventory.Filter(snapshot,"unverified").Items.OfType<JsonObject>());
        var reason=policy.Rows("reasons").First();Assert.Equal("source_unverified",reason.Text("code"));Assert.Equal("unverified",reason.Text("category"));
        Assert.Empty(GpoInventory.Filter(snapshot,"attention").Items);
    }
    [Theory]
    [InlineData("observed","attention","deviation","high")]
    [InlineData("failed","unverified","unverified","medium")]
    [InlineData("partial","unverified","unverified","medium")]
    public void Version_deviation_requires_verified_sources(string status,string view,string category,string priority)
    {
        var snapshot=ReviewSnapshot();var policy=Assert.Single(snapshot.Rows("gpos"));
        policy["computer"]!["sysvol_version"]=2;policy["source_states"]!["sysvol_gpt"]!["status"]=status;
        var row=Assert.Single(GpoInventory.Filter(snapshot,view).Items.OfType<JsonObject>());
        Assert.Equal(category,Assert.Single(row.Rows("reasons"),r=>r.Text("code")=="version_mismatch").Text("category"));
        Assert.Equal(priority,row.Rows("reasons").First().Text("priority"));
        if(status!="observed") Assert.Empty(GpoInventory.Filter(snapshot,"attention").Items);
    }
    [Fact] public async Task Missing_source_keeps_snapshot_partial_without_exposing_source_reasons_on_policy_rows()
    {
        var snapshot=ReviewSnapshot();
        snapshot["collection_status"]="partial";
        snapshot["gpos"]![0]!["source_states"]!["acl"]=new JsonObject { ["status"]="failed" };
        var store=new Store { Pair=new JsonObject { ["state"]="available",["current"]=snapshot } };
        var payload=await GpoReport.QueryAsync(store,[1],Request(tab:"gpos"),TestContext.Current.CancellationToken);
        Assert.Empty(payload["window"]!.AsObject());Assert.Equal("2026-10-07T00:00:00Z",payload["coverage"].Text("observed_at_utc"));
        Assert.Equal("partial",payload.Text("state"));
        var row=Assert.Single(payload.Rows("items"));Assert.Null(row["reason_titles"]);Assert.Equal(0,row.Number("reason_count"));
        Assert.Null(row["unverified_titles"]);
        Assert.Equal("unlinked",Assert.Single(row.Rows("reasons")).Text("code"));
    }

    [Fact]
    public async Task Complete_snapshot_projects_owner_and_acl_trustees_with_rights_and_inheritance()
    {
        var snapshot = ReviewSnapshot();
        var policy = Assert.Single(snapshot.Rows("gpos"));
        policy["owner"] = new JsonObject { ["name"] = "Example Owner", ["sid"] = "S-1-5-21-100000001-200000002-300000003-512" };
        policy["source_states"]!["acl"] = new JsonObject { ["status"] = "observed" };
        snapshot["acl"] = JsonNode.Parse("""
            [{"id":"ace-read","gpo_id":"synthetic-policy","ace_index":0,"trustee_name":"Example Reader",
              "trustee_sid":"S-1-5-21-100000001-200000002-300000003-1001","access_mask":16,
              "access_control_type":"Allow","object_type":"00000000-0000-0000-0000-000000000000",
              "inherited":true,"propagation_flags":0}]
            """);
        var store = new Store { Pair = new JsonObject { ["state"] = "available", ["current"] = snapshot } };
        var request = Request(tab: "gpos");
        var ct = TestContext.Current.CancellationToken;
        var inventory = await GpoReport.QueryAsync(store, [1], request, ct);
        Assert.Equal("complete", inventory["coverage"].Text("state"));
        Assert.Equal("ok", inventory.Text("state"));
        Assert.Equal("Example Owner", Assert.Single(inventory.Rows("items")).Text("owner"));
        var card = await GpoReport.QueryAsync(store, [1], request with { PolicyId = "synthetic-policy" }, ct);
        Assert.Equal("S-1-5-21-100000001-200000002-300000003-512", Assert.Single(card.Rows("items")).Text("owner_sid"));
        var ace = Assert.Single(card["collections"].Rows("aces"));
        Assert.Equal("Example Reader", ace.Text("trustee_name"));
        Assert.Equal("S-1-5-21-100000001-200000002-300000003-1001", ace.Text("trustee_sid"));
        Assert.Contains("read_property", ace["rights"]!.AsArray().Select(right => right!.GetValue<string>()));
        Assert.True(ace.True("inherited"));
    }
    [Fact] public async Task Inventory_filters_deviations_and_preserves_policy_values()
    {
        var snapshot=ReviewSnapshot();
        var changed=snapshot["gpos"]![0]!.DeepClone().AsObject();
        changed["id"]="synthetic-changed-policy";changed["display_name"]="Changed policy";
        changed["computer"]!["sysvol_version"]=2;
        changed["link_ids"]=new JsonArray("synthetic-link");
        changed["owner"]=new JsonObject { ["name"]="synthetic-owner" };
        changed["modification_time"]="2026-10-07T00:00:00Z";
        snapshot["gpos"]!.AsArray().Add(changed);
        var store=new Store { Pair=new JsonObject { ["state"]="available",["current"]=snapshot } };
        foreach(var (view,ids) in new (string,string[])[] {
            ("all",["synthetic-changed-policy","synthetic-policy"]),
            ("attention",["synthetic-changed-policy"]),("linked",["synthetic-changed-policy"]),("unlinked",["synthetic-policy"]) })
        {
            var result=await GpoReport.QueryAsync(store,[1],Request(view),TestContext.Current.CancellationToken);
            Assert.Equal(ids,result.Rows("items").Select(r=>r.Text("id")));
            Assert.Equal(ids.Length,result.Number("filtered_count"));
            var row=result.Rows("items").SingleOrDefault(r=>r.Text("id")=="synthetic-changed-policy");
            if(row is not null) {
                Assert.Equal("synthetic-owner",row.Text("owner"));Assert.NotEmpty(row.Text("reason_titles"));
                Assert.Equal("2026-10-07T00:00:00Z",row.Text("modification_time"));Assert.Equal(1,row.Number("link_count"));
            }
        }
    }
    [Fact] public void Effective_access_matches_source_for_ordered_ACEs_membership_unknowns_queries_and_budgets()
    {
        foreach(var v in Vectors().Rows("effective"))
        {
            int rows=(int)(v["options"]?["max_rows"]?.GetValue<int>()??2000),depth=v["options"]?["max_depth"]?.GetValue<int>()??16;
            var result=GpoEffectiveAccess.Analyze(v["snapshot"]!.AsObject(),v["graph"]!.AsObject(),v.Text("mode"),v.Text("q"),rows,depth);
            Assert.True(JsonNode.DeepEquals(result,v["result"]),$"{v.Text("name")}/{v.Text("mode")}/{v.Text("q")}: {result}");
        }
    }
    [Fact] public void Link_inheritance_matches_source_including_missing_chain_and_site_boundaries()
    {
        foreach(var v in Vectors().Rows("links")) Assert.True(JsonNode.DeepEquals(v["result"],GpoEffectiveAccess.LinkedScopes(v["snapshot"]!.AsObject())),v.Text("name"));
    }
    [Fact] public async Task Missing_source_and_unknown_links_remain_explicit()
    {
        var store=new Store { Pair=new JsonObject { ["state"]="not_collected",["current"]=null,["previous"]=null } };
        var result=await GpoReport.QueryAsync(store,[1],Request(),TestContext.Current.CancellationToken);Assert.Equal("not_collected",result.Text("state"));Assert.Empty(result.Rows("items"));
        store.Pair=Vectors()["pair"]!.AsObject().Copy();store.Pair["current"]!["source_states"]!["links"]!["status"]="failed";
        result=await GpoReport.QueryAsync(store,[1],Request("unlinked"),TestContext.Current.CancellationToken);Assert.Equal("partial",result.Text("state"));Assert.Empty(result.Rows("items"));Assert.Contains(result.Rows("limitations"),l=>l.Text("code")=="links_not_observed");
    }
    [Fact] public void Stored_snapshot_validation_rejects_corruption_and_hash_mismatch()
    {
        var s=Vectors()["pair"]!["current"]!.AsObject();string json=s.ToJsonString();var hash=Convert.FromHexString(Hash(s));Assert.NotNull(GpoReadStore.ValidateSnapshot(json,hash));
        Assert.Throws<GpoSourceException>(()=>GpoReadStore.ValidateSnapshot(json,new byte[32]));s["schema_version"]="untrusted";Assert.Throws<GpoSourceException>(()=>GpoReadStore.ValidateSnapshot(s.ToJsonString(),null));
    }
    [Theory]
    [InlineData("view","unknown","report_parameter_invalid:view")]
    [InlineData("limit","0","report_limit_invalid")]
    [InlineData("limit","10001","report_limit_invalid")]
    [InlineData("tab","unknown","report_tab_invalid")]
    [InlineData("sort","owner","report_sort_invalid")]
    [InlineData("tz","Missing/Zone","report_timezone_invalid")]
    [InlineData("injected","x","report_parameter_unknown:injected")]
    [InlineData("period","bad","report_period_invalid")]
    public void Invalid_query_contract(string key,string value,string code)
    {
        var q=new QueryCollection(new Dictionary<string,Microsoft.Extensions.Primitives.StringValues>{{key,value}});Assert.Equal(code,Assert.Throws<ArgumentException>(()=>GpoRequest.Parse(q,DateTimeOffset.UtcNow)).Message);
    }
    [Fact] public void Period_dates_are_local_and_exact_instant_end_is_exclusive()
    {
        var c=new DefaultHttpContext();c.Request.QueryString=new("?period=custom&from=2026-10-01&to=2026-10-01&tz=Asia/Bangkok");var r=GpoRequest.Parse(c.Request.Query,DateTimeOffset.UtcNow);
        Assert.Equal(Stamp("2026-09-30T17:00:00Z"),r.From);Assert.Equal(TimeSpan.FromDays(1),r.To-r.From);
        c.Request.QueryString=new("?period=custom&from=2026-10-01T00:00:00Z&to=2026-10-01T01:00:00Z");r=GpoRequest.Parse(c.Request.Query,DateTimeOffset.UtcNow);Assert.Equal(TimeSpan.FromHours(1),r.To-r.From);
        c.Request.QueryString=new("?period=custom&from=2026-10-01T00:00:00&to=2026-10-01T01:00:00");Assert.Equal("report_period_invalid",Assert.Throws<ArgumentException>(()=>GpoRequest.Parse(c.Request.Query,DateTimeOffset.UtcNow)).Message);
    }
    [Fact] public void Csv_uses_view_columns_labels_quotes_and_formula_defense()
    {
        var columns=JsonNode.Parse("""[{"label":"Name","path":"name"},{"label":"Enabled","path":"enabled"},{"label":"Updated","path":"updated_at_utc","kind":"datetime"}]""")!.AsArray();
        string csv=GpoEndpoints.Csv(columns,[new JsonObject { ["name"]=" =formula,\"x\"",["enabled"]=true,["updated_at_utc"]="2026-11-01T12:00:00Z" }],timezone:"Asia/Novosibirsk");
        Assert.Equal("Name;Enabled;Updated\r\n\"' =formula,\"\"x\"\"\";Да;01.11.2026 19:00:00\r\n",csv);
    }
    [Fact] public async Task History_unavailability_is_error_and_keeps_period_not_false_empty()
    {
        var result=await GpoReport.QueryAsync(new Store(),[1],Request(tab:"changes"),TestContext.Current.CancellationToken);Assert.Equal("error",result.Text("state"));Assert.Empty(result["collections"].Rows("changes"));Assert.Contains(result.Rows("limitations"),l=>l.Text("code")=="history_unavailable");Assert.Equal("2026-10-01T00:00:00Z",result["window"].Text("from_utc"));Assert.Equal("2026-10-08T00:00:00Z",result["window"].Text("to_utc_exclusive"));
    }
    [Fact] public void Search_and_limit_preserve_Python_unicode_behavior()
    {
        Assert.True(Contains(new JsonObject { ["name"]="Straße" },"STRASSE"));
        var context=new DefaultHttpContext();context.Request.QueryString=new("?limit=1_000");Assert.Equal(1000,GpoRequest.Parse(context.Request.Query,DateTimeOffset.UtcNow).Limit);
        context.Request.QueryString=new("?limit=%D9%A1%D9%A0");Assert.Equal(10,GpoRequest.Parse(context.Request.Query,DateTimeOffset.UtcNow).Limit);
    }}
