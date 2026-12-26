using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Server.Semantic.Detections;
using Sli.Server.Storage.Direct;
using Xunit;
using static Sli.Server.Agents.Control.AgentDcCollectionImpact;

namespace Sli.Server.Tests.Agents;

public sealed class AgentDcCollectionImpactTests
{
    private static readonly Context Controller = new(Guid.Parse("ab110000-0000-4000-8000-000000000001"), 7, "scope-a", "decision-1");
    private const string Audit = "Microsoft-Windows-Security-Auditing";
    private static readonly EventCatalog Catalog = EventCatalog.Load();

    private static Profile ProfileFor(int[]? selected, params string[] channels)
    {
        var flags = new JsonObject();
        foreach (string channel in DcCursor.AllChannels) flags[channel] = channels.Contains(channel);
        var config = new JsonObject
        {
            ["source_name"] = "dc-a", ["connect_address"] = "dc-a.example.test", ["channels"] = flags,
            ["allow_event_ids"] = selected is null ? null : new JsonArray(selected.Select(n => (JsonNode?)n).ToArray())
        };
        return new(Controller, AdDcConfig.Parse(config, Catalog), Enabled: true);
    }

    private static EffectiveInputs Visible(string rule, params int[] codes) =>
        new(Controller, new Dictionary<string, bool> { [rule] = true }, codes.Select(id => new Input(rule, "Security", Audit, id, true)).ToArray());

    private static void AssertChange(Result result, string rule, Consequence expected, params int[] lost)
    {
        var change = Assert.Single(result.Changes);
        Assert.Equal(rule, change.Rule);
        Assert.Equal(expected, change.Consequence);
        Assert.Equal(lost, change.LostEventIds);
    }

    [Fact]
    public void Only_the_authorized_controllers_effective_rules_affect_the_result()
    {
        var active = Visible(PasswordAttacks.Brute, 4625);
        var before = ProfileFor([4625], "Security");
        var after = ProfileFor([], "Security");
        var baseline = before.Collection.ToJson();
        var candidate = after.Collection.ToJson();
        var other = active with {
            PermittedRules = new Dictionary<string, bool> { [PasswordAttacks.Brute] = true, [PasswordAttacks.Success] = false },
            Inputs = [.. active.Inputs, new(PasswordAttacks.Success, "Security", Audit, 4624, true),
                new("hidden", "", null, 4625, true), new("hidden", "System", Audit, 106, true)]
        };
        foreach (var evidence in new[] { active, other })
        {
            var result = Compare(before, after, evidence);
            Assert.False(result.Incomplete);
            AssertChange(result, PasswordAttacks.Brute, Consequence.RequiredGroupLost, 4625);
        }
        Assert.True(JsonNode.DeepEquals(baseline, before.Collection.ToJson()));
        Assert.True(JsonNode.DeepEquals(candidate, after.Collection.ToJson()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Compares_all_alternatives_on_the_same_draft(bool removeBoth)
    {
        var evidence = Visible(PasswordAttacks.Success, 4624, 4625, 4771, 4776);
        var before = ProfileFor([4624, 4625, 4771, 4776], "Security");
        var after = ProfileFor(removeBoth ? [4624, 4776] : [4624, 4771, 4776], "Security");
        var result = Compare(before, after, evidence);
        Assert.False(result.Incomplete);
        AssertChange(result, PasswordAttacks.Success, removeBoth ? Consequence.RequiredGroupLost : Consequence.ReducedCoverage,
            removeBoth ? [4625, 4771] : [4625]);
    }

    [Fact]
    public void Distinguishes_a_channel_change_from_a_preexisting_gap_and_cancellation()
    {
        var evidence = Visible(PasswordAttacks.Success, 4624, 4625);
        var profile = ProfileFor([4624, 4625], "Security", "System");
        var lost = Compare(profile, ProfileFor([4624, 4625], "System"), evidence);
        AssertChange(lost, PasswordAttacks.Success, Consequence.RequiredGroupLost, 4624, 4625);

        var partial = ProfileFor([4624], "Security", "System");
        foreach (var result in new[] { Compare(partial, ProfileFor([4624], "Security"), evidence),
            Compare(profile, ProfileFor([4625, 4624], "Security", "System"), evidence), Compare(profile, null, evidence) })
        {
            Assert.Empty(result.Changes);
            Assert.False(result.Incomplete);
        }
    }

    [Fact]
    public void Unread_input_is_not_a_new_loss_and_an_unverified_surviving_alternative_is_not_coverage()
    {
        var before = ProfileFor([4625, 4771], "Security");
        var after = ProfileFor([4771], "Security");
        var available = Visible(PasswordAttacks.Brute, 4625, 4771);
        var unrelated = available with { Inputs = available.Inputs.Select(i => i with { Available = i.EventId == 4771 }).ToArray() };
        var alreadyAbsent = Compare(before, after, unrelated);
        Assert.False(alreadyAbsent.Incomplete);
        Assert.Empty(alreadyAbsent.Changes);
        var uncertain = Compare(before, after, Visible(PasswordAttacks.Brute, 4625));
        Assert.True(uncertain.Incomplete);
        Assert.Empty(uncertain.Changes);
    }

    [Fact]
    public void Switching_off_the_module_loses_inputs_even_if_the_filter_and_channels_are_unchanged()
    {
        var active = ProfileFor([4625, 4771], "Security");
        var stopped = active with { Enabled = false };
        var evidence = Visible(PasswordAttacks.Brute, 4625, 4771);
        var result = Compare(active, stopped, evidence);
        Assert.False(result.Incomplete);
        AssertChange(result, PasswordAttacks.Brute, Consequence.RequiredGroupLost, 4625, 4771);

        foreach (var draft in new[] { active, stopped, ProfileFor([], "System") with { Enabled = false } })
        {
            var existingGap = Compare(stopped, draft, evidence);
            Assert.False(existingGap.Incomplete);
            Assert.Empty(existingGap.Changes);
        }
    }

    [Fact]
    public void Unrecognized_alternative_invalidates_only_the_affected_visible_rule()
    {
        var evidence = Visible(PasswordAttacks.Brute, 4625, 4624);
        var visible = evidence with
        {
            PermittedRules = new Dictionary<string, bool> { [PasswordAttacks.Brute] = true, [PasswordAttacks.Spray] = true },
            Inputs = [.. evidence.Inputs, new(PasswordAttacks.Spray, "Security", Audit, 4625, true)]
        };
        var result = Compare(ProfileFor([4625, 4624], "Security"), ProfileFor([4624], "Security"), visible);
        Assert.True(result.Incomplete);
        AssertChange(result, PasswordAttacks.Spray, Consequence.RequiredGroupLost, 4625);
    }

    [Fact]
    public void Backfill_settings_cannot_predict_live_collection_on_either_side()
    {
        var current = ProfileFor([4625], "Security");
        var draft = ProfileFor([], "Security");
        var evidence = Visible(PasswordAttacks.Brute, 4625);
        static Profile History(Profile source) => source with
        {
            Collection = source.Collection with { HistoryBeforeUtc = "2026-12-26T00:00:00Z" }
        };

        foreach (var result in new[] { Compare(History(current), draft, evidence),
            Compare(current, History(draft), evidence), Compare(History(current), History(draft), evidence) })
        {
            Assert.True(result.Incomplete);
            Assert.Empty(result.Changes);
        }
    }

    public static TheoryData<int[], int[], bool, int[]> LocalLosses => new()
    {
        { [4624, 4625, 4776], [4624, 4625], false, [4776] },
        { [4624], [], true, [4624] },
        { [4625], [], true, [4625] },
        { [4625, 4771], [4771], false, [4625] },
        { [4625, 4771], [], true, [4625, 4771] },
        { [4624, 4625, 4771], [4771], true, [4624, 4625] },
        { [4624, 4625, 4771], [], true, [4624, 4625, 4771] }
    };

    [Theory]
    [MemberData(nameof(LocalLosses))]
    public void Reports_only_new_local_losses_from_the_whole_draft(int[] before, int[] after, bool groupLost, int[] lost)
    {
        var facts = Visible(PasswordAttacks.Success, 4624, 4625, 4771, 4776);
        var result = Compare(ProfileFor(before, "Security"), ProfileFor(after, "Security"), facts);
        Assert.False(result.Incomplete);
        AssertChange(result, PasswordAttacks.Success, groupLost ? Consequence.RequiredGroupLost : Consequence.ReducedCoverage, lost);
    }

    [Fact]
    public void Uncertain_new_group_loss_cannot_be_reported_as_a_proven_reduction()
    {
        var before = ProfileFor([4624, 4625, 4771], "Security");
        var after = ProfileFor([4771], "Security");
        var result = Compare(before, after, Visible(PasswordAttacks.Success, 4625, 4771));
        Assert.True(result.Incomplete);
        Assert.Empty(result.Changes);
    }

    [Fact]
    public void Previously_missing_group_without_a_new_loss_produces_no_consequence()
    {
        var facts = Visible(PasswordAttacks.Success, 4624, 4625, 4771);
        foreach (int[] kept in new int[][] { [4624], [4625, 4771] })
        {
            var result = Compare(ProfileFor(kept, "Security", "System"), ProfileFor(kept, "Security"), facts);
            Assert.False(result.Incomplete);
            Assert.Empty(result.Changes);
        }
    }

    [Fact]
    public void Shared_filter_and_channel_edit_together_preserve_an_enabled_independent_smb_log()
    {
        var smb = Assert.Single(EventStorageMeaning.Current.Events, m => m.Channel == DcCursor.SmbAudit && m.EventId == 3000);
        var before = ProfileFor([4625], "Security", DcCursor.SmbAudit);
        var after = ProfileFor([4771], DcCursor.SmbAudit);
        Assert.True(Selected(before, smb));
        Assert.True(Selected(after, smb));
        Assert.False(Selected(ProfileFor([3000], "Security"), smb));
        var result = Compare(before, after, Visible(PasswordAttacks.Brute, 4625, 4771));
        Assert.False(result.Incomplete);
        Assert.Equal(Consequence.RequiredGroupLost, Assert.Single(result.Changes).Consequence);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("provider")]
    [InlineData("channel")]
    [InlineData("conflict")]
    [InlineData("unsupported")]
    public void Unconfirmed_visible_inputs_are_unknown_without_a_rule_name(string kind)
    {
        var rule = kind == "unsupported" ? "unknown-rule" : PasswordAttacks.Brute;
        var row = new Input(rule, "Security", Audit, 4625, true);
        Input[] rows = kind switch
        {
            "provider" => [row with { Provider = null }],
            "channel" => [row with { Channel = "System" }],
            "conflict" => [row, row with { Available = false }],
            _ => []
        };
        var result = Compare(ProfileFor([4625], "Security"), ProfileFor([], "Security"), Visible(rule) with { Inputs = rows });
        Assert.True(result.Incomplete);
        Assert.Empty(result.Changes);
    }

    [Theory]
    [InlineData("agent")]
    [InlineData("revision")]
    [InlineData("unconfirmed")]
    [InlineData("scope")]
    [InlineData("decision")]
    public void Stale_agent_scope_revision_or_access_invalidates_the_whole_result(string change)
    {
        var stale = change switch
        {
            "agent" => Controller with { AgentId = Guid.Empty },
            "revision" => Controller with { Revision = 8 },
            "unconfirmed" => Controller with { Revision = 0 },
            "scope" => Controller with { ExecutionScope = "scope-b" },
            _ => Controller with { AccessDecision = "decision-2" }
        };
        var before = ProfileFor([4625], "Security");
        var after = ProfileFor([], "Security");
        var evidence = Visible(PasswordAttacks.Brute, 4625);
        if (change == "unconfirmed")
        {
            var invalid = Compare(before with { Context = stale }, after with { Context = stale }, evidence with { Context = stale });
            Assert.True(invalid.Incomplete);
            Assert.Empty(invalid.Changes);
        }
        foreach (var result in new[] { Compare(before, after with { Context = stale }, evidence),
            Compare(before, after, evidence with { Context = stale }) })
        {
            Assert.True(result.Incomplete);
            Assert.Empty(result.Changes);
        }
    }

    [Fact]
    public void Shared_filter_preserves_independent_channels_and_requires_explicit_enrollment_for_sensitive_sources()
    {
        const string tasks = "Microsoft-Windows-TaskScheduler/Operational";
        string[] channels = ["Security", tasks, DcCursor.AuthenticationPolicy, DcCursor.PrintAdmin];
        var all = ProfileFor(null, channels);
        var narrowed = ProfileFor([], channels);
        var named = ProfileFor([106, 316, 5156], channels);
        var meanings = EventStorageMeaning.Current.Events;
        var collision = meanings.Where(m => m.EventId == 106 && m.Layer is "fact" or "summary").ToArray();
        Assert.Equal(2, collision.Length);
        foreach (var input in collision)
        {
            Assert.True(Selected(all, input));
            Assert.Equal(input.Channel == DcCursor.AuthenticationPolicy, Selected(narrowed, input));
        }
        var unknown = CompareInput(collision, [], all, narrowed);
        Assert.Null(unknown.Before);
        Assert.Null(unknown.After);
        foreach (int id in new[] { 316, 5156 })
        {
            var input = Assert.Single(meanings, m => m.EventId == id);
            Assert.False(Selected(all, input));
            Assert.True(Selected(named, input));
        }
    }
}
