using System.Text.Json.Nodes;
using Sli.Server.Semantic;
using Xunit;

namespace Sli.Server.Tests.Semantic;

// Expectations come from the unchanged tests/unit/test_sigma_compiler.py and
// compiler.py pinned to pySigma 1.3.3 / pyparsing 3.2.5. No runtime Python seam.
public sealed class SigmaCompilerContractTests
{
    private static string Rule(string detection, string metadata = "", bool process = false) =>
        "title: Synthetic compiler contract\nid: 00000000-0000-0000-0000-000000000001\nauthor: Fixture Team\n" +
        metadata + "logsource:\n  product: windows\n  " + (process ? "category: process_creation" : "service: security") +
        "\ndetection:\n" + detection;

    [Theory]
    [InlineData("192.0.2.0/25", "192.0.2.0", true)]
    [InlineData("192.0.2.0/25", "192.0.2.127", true)]
    [InlineData("192.0.2.0/25", "192.0.2.128", false)]
    [InlineData("192.0.2.0/255.255.255.128", "192.0.2.126", true)]
    [InlineData("192.0.2.0/0.0.0.127", "192.0.2.128", false)]
    [InlineData("192.0.2.1", "192.0.2.1", true)]
    [InlineData("192.0.2.1/32", "192.0.2.2", false)]
    [InlineData("0.0.0.0/0", "203.0.113.255", true)]
    [InlineData("0.0.0.0/0", "::ffff:192.0.2.7", false)]
    [InlineData("2001:DB8::/33", "2001:db8:7fff::1", true)]
    [InlineData("2001:db8::/33", "2001:db8:8000::", false)]
    [InlineData("2001:db8::1/128", "2001:0db8:0:0:0:0:0:1", true)]
    [InlineData("::/0", "192.0.2.1", false)]
    [InlineData("::/0", "2001:db8::1", true)]
    [InlineData("::ffff:192.0.2.0/120", "::ffff:192.0.2.7", true)]
    public void Cidr_matches_only_native_addresses_within_the_same_family(string network, string address, bool matches)
    {
        var rule = SigmaRule.Compile(Rule($"  selection:\n    IpAddress|cidr: '{network}'\n  condition: selection"));
        Assert.Equal("cidr", (string?)rule.PlanDocument["expression"]?["value"]?["kind"]);
        Assert.Equal(matches ? "matched" : "not_matched", rule.Match(new JsonObject { ["IpAddress"] = address }));
    }

    [Fact]
    public void Cidr_lists_default_to_or_and_only_all_uses_and()
    {
        const string networks = "['192.0.2.0/255.255.255.0', '2001:DB8::/32']";
        var either = SigmaRule.Compile(Rule($"  selection:\n    IpAddress|cidr: {networks}\n  condition: selection"));
        var both = SigmaRule.Compile(Rule($"  selection:\n    IpAddress|cidr|all: {networks}\n  condition: selection"));
        var scalar = new JsonObject { ["IpAddress"] = "192.0.2.7" };
        Assert.Equal("matched", either.Match(scalar));
        Assert.Equal("not_matched", both.Match(scalar));
        Assert.Equal("matched", both.Match(new JsonObject { ["IpAddress"] = new JsonArray("192.0.2.7", "2001:db8::7") }));
        Assert.Equal("192.0.2.0/24", (string?)either.PlanDocument["expression"]?["args"]?[0]?["value"]?["scalar"]);
        Assert.Equal("2001:db8::/32", (string?)either.PlanDocument["expression"]?["args"]?[1]?["value"]?["scalar"]);
    }

    [Theory]
    [InlineData("''")]
    [InlineData("'-'")]
    [InlineData("' 192.0.2.0/24'")]
    [InlineData("'192.0.2.7/24'")]
    [InlineData("'192.0.2.0/33'")]
    [InlineData("'192.0.2.0/-1'")]
    [InlineData("'192.0.2.0/+24'")]
    [InlineData("'192.0.2.0/24/24'")]
    [InlineData("'192.0.2.0/24 '")]
    [InlineData("\"192.0.2.0/24\\u0000\"")]
    [InlineData("'192.0.2.0/255.0.255.0'")]
    [InlineData("'192.000.2.0/24'")]
    [InlineData("'192.2/16'")]
    [InlineData("'192.0.2.0/2001:db8::'")]
    [InlineData("'2001:db8::1/64'")]
    [InlineData("'2001:db8::/129'")]
    [InlineData("'2001:db8::%1/32'")]
    [InlineData("'::ffff:192.0.002.0/120'")]
    [InlineData("true")]
    [InlineData("1")]
    [InlineData("null")]
    public void Invalid_cidr_rule_values_are_rejected_without_echoing_input(string value)
    {
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            $"  selection:\n    IpAddress|cidr: {value}\n  condition: selection")));
        Assert.Equal("cidr_value_invalid", error.Message);
    }

    [Fact]
    public void Unsupported_NUL_escape_is_rejected_by_the_rule_reader_before_Cidr_lowering()
    {
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            "  selection:\n    IpAddress|cidr: \"192.0.2.0/24\\0\"\n  condition: selection")));
        Assert.Equal("yaml_mapping_invalid", error.Message);
    }

    [Theory]
    [InlineData("IpAddress|contains|cidr", "modifier_chain_unsupported")]
    [InlineData("IpAddress|cidr|re", "modifier_chain_unsupported")]
    [InlineData("IpAddress|cidr|cidr", "modifier_chain_unsupported")]
    [InlineData("IpAddress|all|cidr", "modifier_chain_unsupported")]
    [InlineData("TargetUserName|cidr", "modifier_field_unsupported")]
    public void Cidr_requires_an_ip_field_and_does_not_mix_with_string_modifiers(string field, string reason)
    {
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            $"  selection:\n    {field}: '192.0.2.0/24'\n  condition: selection")));
        Assert.Equal(reason, error.Message);
    }

    [Theory]
    [InlineData("", "field_ip_invalid")]
    [InlineData("-", "field_ip_invalid")]
    [InlineData("unknown.example.test", "field_ip_invalid")]
    [InlineData("192.0.2.7:1234", "field_ip_invalid")]
    [InlineData("192.0.2.7/32", "field_ip_invalid")]
    [InlineData("[2001:db8::1]:1234", "field_ip_invalid")]
    [InlineData("2001:db8::7%1", "field_ip_invalid")]
    [InlineData(" 192.0.2.7", "field_ip_invalid")]
    [InlineData("192.000.2.7", "field_ip_invalid")]
    [InlineData("192.0.2.7\0", "field_ip_invalid")]
    [InlineData(null, "field_null")]
    public void Negation_cannot_match_an_unknown_ip(string? observed, string reason)
    {
        var rule = SigmaRule.Compile(Rule("  selection:\n    IpAddress|cidr: '192.0.2.0/24'\n  condition: not selection"));
        var result = rule.Evaluate(new JsonObject { ["IpAddress"] = observed });
        Assert.Equal("not_evaluable", result.Status);
        Assert.Equal([reason], result.Reasons);
        Assert.Equal(["field_missing"], rule.Evaluate(new JsonObject()).Reasons);
        Assert.Equal(["field_unavailable"], rule.Evaluate(new JsonObject { ["IpAddress"] = "192.0.2.1" },
            new HashSet<string> { "IpAddress" }).Reasons);
        Assert.Equal("matched", rule.Match(new JsonObject { ["IpAddress"] = "198.51.100.1" }));
        Assert.Equal("not_evaluable", rule.Match(new JsonObject { ["IpAddress"] = 1 }));
        Assert.Equal("not_evaluable", rule.Match(new JsonObject { ["IpAddress"] = new JsonArray() }));
        Assert.Equal("not_evaluable", rule.Match(new JsonObject { ["IpAddress"] = new JsonArray("198.51.100.1", "-") }));
        Assert.Equal("not_matched", rule.Match(new JsonObject { ["IpAddress"] = new JsonArray("-", "192.0.2.1") }));
    }

    [Theory]
    [InlineData(4624, 2)]
    [InlineData(4625, 0)]
    [InlineData(4768, 0)]
    [InlineData(4769, 2)]
    public void Cidr_matches_the_real_windows_security_field_in_a_synthetic_xml_event(int id, int version)
    {
        var rule = SigmaRule.Compile(Rule($"  selection:\n    EventID: {id}\n    IpAddress|cidr: '2001:db8::/32'\n  condition: selection"));
        var input = SigmaEvent.Map($"""
            <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <System>
                <Provider Name="Microsoft-Windows-Security-Auditing" />
                <EventID>{id}</EventID><Version>{version}</Version>
                <TimeCreated SystemTime="2026-01-02T03:04:05Z" />
                <EventRecordID>1</EventRecordID><Channel>Security</Channel><Computer>example.test</Computer>
              </System>
              <EventData><Data Name="IpAddress">2001:db8::7</Data></EventData>
            </Event>
            """);
        Assert.Equal("matched", rule.Match(input.Fields, input.Unavailable));
    }

    [Theory]
    [InlineData("1 of them", "or")]
    [InlineData("any of them", "or")]
    [InlineData("all of them", "and")]
    [InlineData("any of selection_*", "or")]
    public void Pinned_selectors_preserve_IR_and_match_outcomes(string condition, string op)
    {
        var rule = SigmaRule.Compile(Rule("  selection_a:\n    EventID: 1\n  selection_b:\n    EventID: 2\n  condition: " + condition));
        var expected = JsonNode.Parse("""
            {"op":"OP","args":[
              {"op":"compare","args":[],"field":"EventID","value":{"kind":"number","scalar":1,"parts":[]}},
              {"op":"compare","args":[],"field":"EventID","value":{"kind":"number","scalar":2,"parts":[]}}
            ],"field":null,"value":null}
            """.Replace("OP", op));
        Assert.True(JsonNode.DeepEquals(expected, rule.PlanDocument["expression"]));
        Assert.Equal(new[] { "EventID" }, rule.Fields);
        Assert.Equal(op == "or" ? "matched" : "not_matched", rule.Match(new JsonObject { ["EventID"] = 1 }));
        Assert.Equal("not_evaluable", rule.Match(new JsonObject()));
    }

    [Theory]
    [InlineData("contains|contains")]
    [InlineData("contains|startswith")]
    [InlineData("contains|re")]
    public void Pinned_modifier_chains_have_the_same_safe_reason(string chain)
    {
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            "  selection:\n    CommandLine|" + chain + ": 'synthetic'\n  condition: selection", process: true)));
        Assert.Equal("modifier_chain_unsupported", error.Message);
    }

    [Fact]
    public void Pinned_custom_taxonomy_has_a_distinct_unsupported_state()
    {
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            "  selection:\n    EventID: 1\n  condition: selection", "taxonomy: custom\n")));
        Assert.Equal("taxonomy_unsupported", error.Message);
    }

    [Theory]
    [InlineData("contains")]
    [InlineData("startswith")]
    public void Appended_wildcard_preserves_a_literal_path_separator(string modifier)
    {
        var rule = SigmaRule.Compile(Rule(
            "  selection:\n    Image|" + modifier + ": 'C:\\Fixture\\'\n  condition: selection", process: true));
        Assert.Equal("matched", rule.Match(new JsonObject { ["Image"] = @"C:\Fixture\probe.exe" }));
        Assert.Equal("not_matched", rule.Match(new JsonObject { ["Image"] = @"C:\FixtureOther\probe.exe" }));
    }

    [Theory]
    [InlineData('x', 4092)]
    [InlineData('\u0444', 2000)]
    public void Windash_expanded_UTF8_bytes_are_counted_across_all_selections(char character, int length)
    {
        // Each value has 625 variants. Either selection fits 4 MiB by itself;
        // together they exceed the source pre-expansion budget, even unused.
        string value = "----" + new string(character, length);
        string selection = "    CommandLine|contains|windash: '" + value + "'\n";
        Assert.NotNull(SigmaRule.Compile(Rule("  a:\n" + selection + "  condition: a", process: true)));
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            "  a:\n" + selection + "  b:\n" + selection + "  condition: a", process: true)));
        Assert.Equal("complexity_limit", error.Message);
    }

    [Fact]
    public void Windash_variants_remain_OR_groups_inside_all_values()
    {
        var rule = SigmaRule.Compile(Rule("  selection:\n    CommandLine|contains|windash|all: [' -a', ' /b']\n  condition: selection", process: true));
        Assert.Equal("and", rule.Expression.Op);
        Assert.All(rule.Expression.Args, group => { Assert.Equal("or", group.Op); Assert.Equal(5, group.Args.Length); });
        Assert.Equal("matched", rule.Match(new JsonObject { ["CommandLine"] = "synthetic \u2013a \u2015b" }));
        Assert.Equal("not_matched", rule.Match(new JsonObject { ["CommandLine"] = "synthetic \u2013a" }));
    }

    [Fact]
    public void Windash_expanded_value_count_is_bounded_before_lowering()
    {
        string values = string.Join(", ", Enumerable.Repeat("'----'", 7)); // 7 * 625 > 4096.
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            "  selection:\n    CommandLine|contains|windash: [" + values + "]\n  condition: selection", process: true)));
        Assert.Equal("complexity_limit", error.Message);
    }

    [Fact]
    public void Repeated_condition_references_cannot_bypass_the_lowered_IR_budget()
    {
        // YAML and each selection fit their budgets; the materialized condition
        // list references the same 100 comparisons 40 times (>4096 lowerer ticks).
        string values = string.Join(", ", Enumerable.Range(1, 100));
        string conditions = string.Join(", ", Enumerable.Repeat("selection", 40));
        var error = Assert.Throws<InvalidDataException>(() => SigmaRule.Compile(Rule(
            "  selection:\n    EventID: [" + values + "]\n  condition: [" + conditions + "]")));
        Assert.Equal("complexity_limit", error.Message);
    }
}
