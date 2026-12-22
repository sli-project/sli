using System.Text.Json.Nodes;
using Sli.Server.Storage.Lifecycle;
using Xunit;

namespace Sli.Server.Tests.Storage;

public sealed class SnapshotChangesTests
{
    [Fact]
    public void Malformed_snapshot_has_only_an_allowlisted_field_reason()
    {
        var previous=JsonNode.Parse("""{"users":[{"id":"synthetic-user"}]}""")!.AsObject();
        var current=JsonNode.Parse("""{"users":[{"id":"synthetic-user","sourceState":"synthetic-private-value","synthetic-private-field":"synthetic-private-value"}]}""")!.AsObject();
        var error=Assert.Throws<LifecycleBlocked>(()=>SnapshotChanges.Extract("users_v2",previous,current));
        Assert.Equal("snapshot_history_field_invalid:sourceState",error.Message);
        Assert.DoesNotContain("synthetic-private",error.Message);
    }
    public static IEnumerable<object[]> Vectors()
    {
        using var stream=typeof(SnapshotChangesTests).Assembly.GetManifestResourceStream("Sli.Server.Tests.Storage.snapshot-changes-vectors.json")!;
        foreach(var vector in JsonNode.Parse(stream)!.AsArray()) yield return [vector!.AsObject()];
    }

    [Fact]
    public void TemplateUpgradeAndRollbackPreserveActualChanges()
    {
        static JsonObject Snapshot(params JsonObject[] rows) => new()
        {
            ["collection_status"] = "complete", ["settings"] = new JsonArray(rows.Select(r => r.DeepClone()).ToArray())
        };
        static JsonObject Row(string id, string path, string value, params string[] parts)
        {
            var row = new JsonObject { ["id"] = id, ["gpo_id"] = "demo", ["side"] = "computer",
                ["path"] = path, ["setting_name"] = path == "Policy" ? id : path.Split('/').Last(), ["value_display"] = value };
            if (parts.Length > 0) row["part_ids"] = new JsonArray(parts.Select(id => (JsonNode)JsonValue.Create(id)!).ToArray());
            return row;
        }
        var a = Row("a", "Policy/Name", "A");
        var b = Row("b", "Policy/Name", "B");
        var on = Row("on", "Policy/State", "Enabled");
        var off = Row("off", "Policy/State", "Disabled");
        var other = Row("other", "Policy/Other", "Other");
        var first = Row("A", "Policy", "Enabled", "a", "on");
        var second = Row("B", "Policy", "Disabled", "b", "off");
        var old = Snapshot(a, b, on, off, other, Row("help", "Policy/Explain", "Example"));
        var modern = Snapshot(first, second, other);
        var original = old.ToJsonString();
        foreach (var (before, after) in new[] {
            (Snapshot(a, on, Row("ca", "Policy/Text/Name", "Caption A"), Row("cb", "Policy/Text/Name", "Caption B")),
                Snapshot(Row("A", "Policy", "Enabled", "a", "on", "ca", "cb"))),
            (old, modern), (Snapshot(a, on), Snapshot(first)),
            (Snapshot(a, on, Row("n", "Policy/Numeric/Value", "2")), Snapshot(Row("A", "Policy", "Enabled\nCount: 2", "a", "on", "n"))) })
        {
            Assert.Empty(SnapshotChanges.Extract("gpo_v2", before, after));
            Assert.Empty(SnapshotChanges.Extract("gpo_v2", after, before));
        }
        Assert.Equal(original, old.ToJsonString());
        Assert.Single(SnapshotChanges.Extract("gpo_v2", Snapshot(first), Snapshot(), (before, _) =>
        {
            Assert.Equal("Policy", before!["path"]!.ToString());
            Assert.Equal("A", before["setting_name"]!.ToString());
        }));
        static void Check(JsonObject before, JsonObject after, string kind, string id)
        {
            var change = Assert.Single(SnapshotChanges.Extract("gpo_v2", before, after));
            Assert.Equal(kind, change["kind"]!.ToString());
            Assert.Equal(id, change["object_id"]!.ToString());
        }
        Check(old, Snapshot(first, other), "object_removed", "b");
        Check(old, Snapshot(first, other, Row("B", "Policy", "Enabled", "b", "on")), "object_removed", "off");
        Check(Snapshot(a, on), Snapshot(first, second), "object_added", "B");
        var changed = Snapshot(Row("A", "Policy", "Disabled", "a", "off"));
        Check(Snapshot(a, on), changed, "object_added", "A");
        var diff = Assert.Single(SnapshotChanges.Extract("gpo_v2", Snapshot(first), changed, (before, after) =>
        {
            Assert.Equal("Enabled", before!.ToString());
            Assert.Equal("Disabled", after!.ToString());
        }));
        Assert.Equal("attribute_changed", diff["kind"]!.ToString());
        Assert.Equal("value_display", diff["field"]!.ToString());
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void Dirty_snapshots_match_python_rows_and_hashes_without_mutating_sources(JsonObject vector)
    {
        string name = vector["name"]!.GetValue<string>();
        string family = vector["family"]!.GetValue<string>();
        var previous = vector["previous"]!.AsObject(); var current = vector["current"]!.AsObject();
        string oldBytes = previous.ToJsonString(), newBytes = current.ToJsonString();
        if (vector["error"] is { } error) {
            var blocked = Assert.Throws<LifecycleBlocked>(() => SnapshotChanges.Extract(family, previous, current));
            Assert.Equal(error.GetValue<string>(), blocked.Message);
            Assert.Equal(blocked.Message, LifecycleJson.Failure(blocked));
        } else {
            // Repeated extraction catches accidental JsonNode reparenting as well as input mutation.
            for (int attempt = 0; attempt < 2; attempt++) {
                var changes = SnapshotChanges.Extract(family, previous, current);
                var rows = new JsonArray(changes.Select(c => c.DeepClone()).ToArray());
                Assert.True(JsonNode.DeepEquals(vector["rows"], rows), name);
                Assert.Equal(vector["rows_sha256"]!.GetValue<string>(), LifecycleJson.Hash(rows).ToLowerInvariant());
                Assert.Equal(vector["payloads"]!.AsArray().Select(p => p!.GetValue<string>()), changes.Select(LifecycleJson.Canonical));
                const string batch = "synthetic-batch";
                Assert.Equal(vector["record_ids"]!.AsArray().Select(p => p!.GetValue<string>()), changes.Select(c =>
                    LifecycleJson.Hash(new JsonArray(JsonValue.Create(batch), c.DeepClone())).ToLowerInvariant()));
            }
        }
        Assert.Equal(oldBytes, previous.ToJsonString()); Assert.Equal(newBytes, current.ToJsonString());
    }
}
