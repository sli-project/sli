using Sli.Agent.Core;
using Sli.Server.InstallationSetup;
using Sli.Server.Storage.Direct;

namespace Sli.Server.Agents.Control;

/// <summary>Local input changes for one controller. The caller supplies the effective, authorized
/// DC rules and confirms the source evidence independently of the proposed collection filter.</summary>
internal static class AgentDcCollectionImpact
{
    internal sealed record Context(Guid AgentId, long Revision, string ExecutionScope, string AccessDecision);
    internal sealed record Profile(Context Context, AdDcConfig Collection, bool Enabled);
    internal sealed record Input(string Rule, string Channel, string? Provider, int EventId, bool Available);
    internal sealed record EffectiveInputs(Context Context, IReadOnlyDictionary<string, bool> PermittedRules,
        IReadOnlyCollection<Input> Inputs);
    internal enum Consequence { ReducedCoverage, RequiredGroupLost }
    internal sealed record Change(string Rule, Consequence Consequence, IReadOnlyList<int> LostEventIds);
    internal sealed record Result(bool Incomplete, IReadOnlyList<Change> Changes);

    internal sealed record Transition(bool? Before, bool? After, bool CouldLose)
    {
        internal bool Lost => Before == true && After == false;
    }

    internal static Result Compare(Profile current, Profile? draft, EffectiveInputs effective)
    {
        if (draft is null) return new(false, []);
        var confirmed = effective.Context;
        var before = current.Collection;
        var after = draft.Collection;
        if (current.Context != confirmed || draft.Context != confirmed || confirmed.AgentId == Guid.Empty
            || confirmed.Revision is < 1 or > 9_007_199_254_740_991
            || string.IsNullOrWhiteSpace(confirmed.ExecutionScope) || string.IsNullOrWhiteSpace(confirmed.AccessDecision)
            || before.HistoryBeforeUtc is not null || after.HistoryBeforeUtc is not null
            || before.PolicyRevision != after.PolicyRevision || before.SourceName != after.SourceName
            || before.ConnectAddress != after.ConnectAddress
            || !before.ChannelGenerations.OrderBy(p => p.Key, StringComparer.Ordinal)
                .SequenceEqual(after.ChannelGenerations.OrderBy(p => p.Key, StringComparer.Ordinal)))
            return new(true, []);

        if (!current.Enabled) return new(false, []);
        if (draft.Enabled && before.Channels.Keys.Union(after.Channels.Keys).All(channel =>
                before.Channels.GetValueOrDefault(channel) == after.Channels.GetValueOrDefault(channel))
            && (before.AllowEventIds is null && after.AllowEventIds is null
                || before.AllowEventIds is not null && after.AllowEventIds is not null
                   && before.AllowEventIds.ToHashSet().SetEquals(after.AllowEventIds)))
            return new(false, []);

        var catalog = EventStorageMeaning.Current.Events.Where(m => m.Layer is "fact" or "summary").ToLookup(m => m.EventId);
        var enabled = effective.PermittedRules.Where(rule => rule.Value).Select(rule => rule.Key).ToHashSet(StringComparer.Ordinal);
        var inputs = effective.Inputs.Where(i => enabled.Contains(i.Rule)).ToLookup(i => i.Rule, StringComparer.Ordinal);
        var definitions = SetupCollectionHealth.DcDetections().ToLookup(d => d.Rule);
        var changes = new List<Change>();
        bool incomplete = false;
        foreach (var rule in enabled.Order(StringComparer.Ordinal))
        {
            var matching = definitions[rule].ToArray();
            if (matching.Length != 1)
            {
                incomplete = true;
                continue;
            }

            var definition = matching[0];
            var byEvent = inputs[rule].ToLookup(i => i.EventId);
            // A newer rule may supply an alternative that the local definition does not know.
            if (byEvent.Any(group => !definition.Events.Contains(group.Key)))
            {
                incomplete = true;
                continue;
            }

            var transitions = definition.Events.Distinct().ToDictionary(code => code,
                code => CompareInput(catalog[code].ToArray(), byEvent[code].ToArray(), current, draft));
            var groups = definition.Needs.Select(group => group.Select(code => transitions[code]).ToArray()).ToArray();
            // Missing visible evidence must not turn into a clean bill of health.
            incomplete |= transitions.Values.Any(t => t.Before is null || t.After is null);
            var lost = transitions.Where(pair => pair.Value.Lost).Select(pair => pair.Key).Order().ToArray();
            if (lost.Length == 0) continue;
            if (groups.Any(group => group.Any(t => t.Lost) && group.All(t => t.After == false)))
                changes.Add(new(rule, Consequence.RequiredGroupLost, lost));
            else
            {
                // A previously empty group cannot become a new loss. A group of uncertain
                // availability that might just have been lost takes precedence over a reduction.
                if (groups.Any(group => group.Any(t => t.CouldLose) && !group.Any(t => t.After == true)))
                    continue;
                if (groups.Any(group => group.Any(t => t.Lost) && group.Any(t => t.After == true))
                    || groups.All(group => group.Any(t => t.After == true)))
                    changes.Add(new(rule, Consequence.ReducedCoverage, lost));
            }
        }

        return new(incomplete, changes);
    }

    internal static Transition CompareInput(EventStorageDefinition[] meanings, Input[] evidence,
        Profile before, Profile after)
    {
        if (meanings.Length == 0) return new(null, null, true);
        if (meanings.Length > 1)
            return new(meanings.Any(m => Selected(before, m)) ? null : false,
                meanings.Any(m => Selected(after, m)) ? null : false,
                meanings.Any(m => Selected(before, m) && !Selected(after, m)));

        var meaning = meanings[0];
        bool was = Selected(before, meaning);
        bool next = Selected(after, meaning);
        bool? available = evidence.Length == 1 && evidence[0].Channel == meaning.Channel
            && string.Equals(evidence[0].Provider, meaning.Provider, StringComparison.OrdinalIgnoreCase)
            ? evidence[0].Available : null;
        return new(was ? available : false, next ? available : false, was && !next && available != false);
    }

    internal static bool Selected(Profile source, EventStorageDefinition input)
    {
        if (!source.Enabled) return false;
        var profile = source.Collection;
        var (id, channel, provider) = (input.EventId, input.Channel, input.Provider);
        if (!profile.Channels.GetValueOrDefault(channel)) return false;
        if (DcCursor.AuthSmbLog(channel)) return true;
        if (profile.AllowEventIds is { } list) return list.Contains(id);
        // These sources require explicit selection in the live collector and packet validator.
        return channel is not (DcFirewallAudit.Channel or DcCursor.PrintAdmin)
            && !(channel == DcDpapiAudit.Channel && id is 4692 or 4693)
            && !(channel == "Security" && id == 5156) && !DcFirewallAudit.Matches(id, channel, provider)
            && !HostIntegrityAudit.Matches(id, channel, provider) && !DcLdapAudit.Matches(id, channel, provider)
            && !DcKerberosCertificateAudit.Matches(id, channel, provider);
    }
}
