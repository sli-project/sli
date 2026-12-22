using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Server.Access;
using Sli.Server.Entities;
using Xunit;

namespace Sli.Server.Tests.Entities;

// Vectors from tests/access/test_entity_access_projection.py. The object facade
// exposes the raw projection; the legacy entity response adds nullable model fields.
public sealed class EntityAccessProjectionTests
{
    static JsonObject Object(string json) => JsonNode.Parse(json)!.AsObject();
    static CapabilityDecisionSet Capabilities(params string[] keys) =>
        new(false, keys.ToHashSet(StringComparer.Ordinal), new HashSet<string>(), [], new Dictionary<string, JsonElement>());

    [Fact]
    public void AdContextHidesUngrantedFieldsRelationsAndCounts()
    {
        var source = Object("""
            {
              "entity_id": 7,
              "ad_context_entity_id": 70,
              "resolution": "shared_entity_id",
              "returned_count": 2,
              "bounded": true,
              "items": [
                {
                  "context_evidence_id": 101,
                  "source_run_id": "run-secret",
                  "source_section": "directory_accounts",
                  "integrity_sha256": "hash-secret",
                  "context_kind": "entity",
                  "subject_entity_id": 70,
                  "subject_display_name": "Alice",
                  "attributes": {
                    "identity": {"object_sid": "S-1-5-21-100000001-200000002-300000003-7"},
                    "attributes": {
                      "display_name": "Alice",
                      "enabled": true,
                      "admin_count": 1,
                      "employee_id": "secret-hr",
                      "unknown_secret": "never-project"
                    }
                  }
                },
                {
                  "context_evidence_id": 102,
                  "context_kind": "relation",
                  "subject_entity_id": 70,
                  "related_entity_id": 71,
                  "related_display_name": "Domain Admins",
                  "attributes": {"membership_type": "direct"}
                }
              ]
            }
            """);

        var actual = EntityDirectoryReader.Project(source,
            Capabilities("field.identity_basic", "field.security"), new() { ["id"] = 7 }, facade: true);

        var expected = Object("""
            {
              "entity_id": 7,
              "resolution": "shared_entity_id",
              "returned_count": 1,
              "bounded": true,
              "items": [{
                "context_kind": "entity",
                "subject_display_name": "Alice",
                "attributes": {"display_name": "Alice", "enabled": true}
              }]
            }
            """);
        Assert.True(JsonNode.DeepEquals(expected, actual), actual.ToJsonString());
    }

    // The agent's membership key ends with direct or primary and carries the domain SID and object GUIDs.
    [Theory]
    [InlineData("direct")]
    [InlineData("primary")]
    public void AdContextNeverReturnsTheRecordKey(string membership)
    {
        const string domainSid = "s-1-5-21-100000001-200000002-300000003";
        const string member = "00000000-0000-4000-8000-00000000000a";
        const string group = "00000000-0000-4000-8000-00000000000b";
        var source = Object($$$"""
            {
              "entity_id": 7,
              "resolution": "shared_entity_id",
              "returned_count": 2,
              "bounded": true,
              "items": [
                {
                  "context_kind": "entity",
                  "source_section": "directory_accounts",
                  "subject_display_name": "Alice",
                  "attributes": {"record_key": "ad:{{{domainSid}}}:{{{member}}}", "attributes": {"display_name": "Alice"}}
                },
                {
                  "context_kind": "relation",
                  "source_section": "directory_group_graph",
                  "related_display_name": "Team",
                  "attributes": {
                    "record_key": "member-of:ad:{{{domainSid}}}:{{{member}}}:ad:{{{domainSid}}}:{{{group}}}:{{{membership}}}",
                    "attributes": {"membership_type": "{{{membership}}}", "source_section": "directory_group_graph"}
                  }
                }
              ]
            }
            """);

        var restricted = EntityDirectoryReader.Project(source,
            Capabilities("objects.view", "objects.groups", "field.identity_basic"), new() { ["id"] = 7 }, facade: true);

        Assert.Single(restricted["items"]!.AsArray(), item => item!["related_display_name"]?.ToString() == "Team");
        var json = restricted.ToJsonString();
        foreach (var secret in new[] { "record_key", membership, "s-1-5-21", member, group })
            Assert.DoesNotContain(secret, json, StringComparison.OrdinalIgnoreCase);

        var caps = Capabilities("objects.view", "objects.groups", "field.identity_basic", "field.privilege",
            "objects.privileges", "field.technical");
        foreach (bool facade in new[] { true, false })
        {
            var full = EntityDirectoryReader.Project(source, caps, new() { ["id"] = 7 }, facade);
            var relation = Assert.Single(full["items"]!.AsArray(), item => item!["context_kind"]!.ToString() == "relation")!;
            Assert.Equal(membership, relation["attributes"]!["membership_type"]!.ToString());
            Assert.DoesNotContain("record_key", full.ToJsonString());
        }
    }

    [Fact]
    public void AdContextPreservesTypedGroupRelationWhenAuthorized()
    {
        var source = Object("""
            {
              "entity_id": 7,
              "resolution": "shared_entity_id",
              "returned_count": 1,
              "bounded": true,
              "items": [{
                "context_evidence_id": 102,
                "integrity_sha256": "not-needed-in-ui",
                "context_kind": "relation",
                "subject_entity_id": 70,
                "related_entity_id": 71,
                "related_display_name": "VPNl2tp",
                "attributes": {"membership_type": "direct"}
              }]
            }
            """);

        // The caller's include_relations=True requires both privilege grants.
        var actual = EntityDirectoryReader.Project(source,
            Capabilities("field.identity_basic", "field.privilege", "field.technical", "objects.privileges"),
            new() { ["id"] = 7 }, facade: true);

        var expected = Object("""
            {
              "entity_id": 7,
              "resolution": "shared_entity_id",
              "returned_count": 1,
              "bounded": true,
              "items": [{
                "context_evidence_id": 102,
                "context_kind": "relation",
                "subject_entity_id": 70,
                "related_entity_id": 71,
                "related_display_name": "VPNl2tp",
                "attributes": {"membership_type": "direct"},
                "relation_class": "group"
              }]
            }
            """);
        Assert.True(JsonNode.DeepEquals(expected, actual), actual.ToJsonString());
    }
}
