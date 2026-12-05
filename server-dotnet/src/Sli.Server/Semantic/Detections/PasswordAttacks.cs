using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Sli.Server.Agents.Registry;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

public sealed record PasswordThresholdPolicy(int SprayAccounts = 10, int BruteAttempts = 20, int WindowSeconds = 600)
{
    public JsonObject Document => new() { ["spray_accounts"] = SprayAccounts, ["brute_attempts"] = BruteAttempts, ["window_seconds"] = WindowSeconds };

    public void Validate() => D.Require(SprayAccounts is >= 1 and <= 256 && BruteAttempts is >= 1 and <= 10000 &&
        WindowSeconds is >= 1 and <= 600, "password_threshold_policy_invalid");

    public static PasswordThresholdPolicy Read(JsonNode? document)
    {
        if (document is null) return new();
        D.Require(document is JsonObject { Count: 3 }, "password_threshold_policy_invalid");
        var policy = new PasswordThresholdPolicy(document["spray_accounts"]!.GetValue<int>(),
            document["brute_attempts"]!.GetValue<int>(), document["window_seconds"]!.GetValue<int>());
        policy.Validate();
        return policy;
    }
}

internal static class PasswordAttacks
{
    internal const string Brute = "qw.password-brute-force", Spray = "qw.password-spray";
    internal const int QuietSeconds = 1800;
    internal static readonly TimeSpan LiveWindow = TimeSpan.FromMinutes(5);
    internal static bool IsRule(string? rule) => rule is Brute or Spray;
    internal static readonly string[] Rules = [Brute, Spray];

    internal static JsonObject Execution(PasswordScope scope, string rule, PasswordThresholdPolicy policy)
    {
        policy.Validate();
        D.Require(IsRule(rule), "password_threshold_rule_invalid");
        var definition = new JsonObject { ["version"] = "sli.password-threshold.1", ["rule_id"] = rule, ["policy"] = policy.Document };
        return new() { ["version"] = "sli.qw.execution.v1", ["kind"] = "threshold", ["rule_id"] = rule,
            ["rule_version"] = 1, ["rule_sha256"] = D.Hash(definition), ["scope"] = scope.Document };
    }

    internal static JsonObject PolicyDefinition(PasswordScope scope, string rule, PasswordThresholdPolicy policy)
    {
        string prefix = "security.problems.presentation." + (rule == Spray ? "spray" : "brute");
        return new() { ["type"] = "scenario_policy", ["source_selector"] = new JsonObject { ["rule_id"] = rule, ["execution"] = Execution(scope, rule, policy) },
            ["scenario_kind"] = rule, ["result_class"] = "security_incident", ["merge_window_seconds"] = QuietSeconds,
            ["title"] = DetectionMessages.Text(prefix + "_title", english: true), ["explanation"] = DetectionMessages.Text(prefix + "_threshold_what", english: true),
            ["risk"] = new JsonObject { ["class"] = "high", ["raw_score"] = "60", ["display_points"] = 60, ["rationale"] = DetectionMessages.Text(prefix + "_threshold_what", english: true) } };
    }

    private sealed record Event(DetectionRow Row, string Account, string Name, long DomainId, string ReportedDomain,
        string? Address, bool New, int Replaced = 0)
    {
        internal long Id => long.Parse(Row.Ref.NativeId, CultureInfo.InvariantCulture);
        internal bool Success => Row.EventId == 4624;
        internal long Second => Row.At.ToUnixTimeSeconds();
    }

    internal static string Clean(string value) => value.Length <= 256 &&
        !value.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format) ? value.Trim() : "";

    internal static string? TargetName(string value)
    {
        string name = Clean(value);
        return name is "" or "-" ? null : name;
    }

    private static string? SuccessName(Event e)
    {
        string name = UnicodeCaseFold.Fold(e.Name);
        int slash = name.IndexOf('\\');
        int at = name.IndexOf('@');
        if (slash >= 0 || at >= 0)
        {
            if (slash >= 0 && (at >= 0 || slash != name.LastIndexOf('\\')) || at != name.LastIndexOf('@')) return null;
            string realm = slash >= 0 ? name[..slash] : name[(at + 1)..];
            if (realm.Length == 0 || realm != UnicodeCaseFold.Fold(e.Row.Get("domain_netbios")) &&
                realm != UnicodeCaseFold.Fold(e.Row.Get("domain_fqdn"))) return null;
            name = (slash >= 0 ? name[(slash + 1)..] : name[..at]).Trim();
        }
        return name is "" or "-" or "system" or "local service" or "network service" || name.EndsWith('$') ? null : name;
    }

    internal static string? Client(string value)
    {
        if (!PasswordNative.StrictIp(value, out var address, out _)) return null;
        if (address!.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)
            ? null : PasswordNative.CanonicalAddress(address);
    }

    private static Event? Normalize(DetectionRow row, long cursor, IReadOnlySet<long>? freshIds)
    {
        if (TargetName(row.Get("TargetUserName")) is not { } name) return null;
        long domain = D.Number(row.Fields?["domain_id"]) ?? 0;
        string account = domain.ToString(CultureInfo.InvariantCulture) + '\0' + UnicodeCaseFold.Fold(name);
        long id = long.Parse(row.Ref.NativeId, CultureInfo.InvariantCulture);
        return new(row, account, name, domain, Clean(row.Get("TargetDomainName")), Client(row.Get("IpAddress")),
            freshIds?.Contains(id) ?? id > cursor);
    }

    internal static string? ScenarioPartition(string rule, JsonObject facts) =>
        rule == Brute && D.Number(facts["domain_id"]) is > 0 and var domain
            ? "password-domain:" + domain.ToString(CultureInfo.InvariantCulture) : null;

    // State belongs to the existing identity-attack episode. Evidence is taken
    // from this pass and merged into the finding's bounded set at publication.
    internal sealed record Episode(string Key, DateTimeOffset First, DateTimeOffset LastFailure, DateTimeOffset Last,
        long Attempts, bool Successful, JsonObject Facts)
    {
        internal DateTimeOffset? ClosedAt { get; init; }
        internal static Episode Read(string key, JsonObject facts) => new(key, D.Time(facts["first"]),
            D.Time(facts["last_failure"]), D.Time(facts["last"]), facts["attempts"]!.GetValue<long>(),
            facts["password_success"]!.GetValue<bool>(), facts);
    }

    internal sealed record SprayContinuity(string Key, DateTimeOffset First, DateTimeOffset LastFailure);

    internal static IEnumerable<JsonObject> Evaluate(PasswordScope scope, string rule, PasswordThresholdPolicy policy,
        IReadOnlyList<DetectionRow> rows, long cursor, IReadOnlyDictionary<string, Episode> active, DateTimeOffset now,
        bool prioritizeLive = false, bool excludeUnknown = true,
        IReadOnlyDictionary<string, SprayContinuity>? continuity = null, IReadOnlySet<long>? freshIds = null)
    {
        bool spray = rule == Spray;
        var events = rows.Select(row => Normalize(row, cursor, freshIds)).OfType<Event>();
        if (!spray) events = events.ToArray();
        var successes = spray ? null : events.Where(e => e.DomainId > 0 && e.Success && e.New && e.Address is not null)
            .Select(e => (Event: e, Name: SuccessName(e))).Where(e => e.Name is not null)
            .ToLookup(e => (e.Event.DomainId, e.Name), e => e.Event);
        if (spray) events = events.Where(e => e.Address is not null && e.Row.EventId is 4624 or 4625);
        else events = BruteEvents(events.Where(e => !e.Success && e.DomainId > 0 && !e.Name.EndsWith('$') &&
            (!excludeUnknown || !NoSuchUser(e.Row.EventId, D.Number(e.Row.Fields?["Status"]),
                D.Number(e.Row.Fields?["SubStatus"])))), policy.WindowSeconds);
        IEnumerable<(string Key, IEnumerable<Event> Events)> groups = events
            .GroupBy(e => spray ? e.Address! : e.Account)
            .Select(group => (group.Key, successes is null ? (IEnumerable<Event>)group :
                group.Concat(successes[(group.First().DomainId, SuccessName(group.First()))])));
        // Warm a live entity with its own history. Processing its late window
        // separately would split episodes or count the overlap twice.
        if (prioritizeLive) groups = groups.OrderByDescending(group => group.Events.Any(e => e.New && e.Row.At >= now - LiveWindow));
        foreach (var (key, group) in groups)
        {
            if (!group.Any(e => e.New)) continue;
            string entity = spray ? D.Hash(JsonValue.Create(key)) : SemanticProposal.HashText(key);
            active.TryGetValue(entity, out var episode);
            var counted = continuity?.GetValueOrDefault(entity);
            var closedAt = episode?.ClosedAt;
            if (closedAt.HasValue) episode = null;
            else if (episode is not null && counted is not null && episode.Key == counted.Key)
                episode = episode with { LastFailure = Max(episode.LastFailure, counted.LastFailure),
                    Last = Max(episode.Last, counted.LastFailure) };
            Episode? previousBurst = null;
            var window = new Queue<Event>();
            var reportedDomains = new List<string>(20);
            var members = new Dictionary<string, string>(StringComparer.Ordinal);
            var memberAttempts = new Dictionary<string, long>(StringComparer.Ordinal);
            string memberKey = spray ? "account_members" : "address_members";
            string sampleKey = spray ? "accounts" : "addresses";
            var accounts = new Dictionary<string, int>(StringComparer.Ordinal);
            var firstRefs = new List<Event>(10);
            var recentRefs = new Queue<Event>(40);
            Event? successfulLogon = null;
            Event? failedLogon = null;
            Event? last = null;
            int fresh = 0, primary = 0;
            bool changed = false;
            var span = TimeSpan.FromSeconds(policy.WindowSeconds);
            var quiet = TimeSpan.FromSeconds(spray ? 2 * policy.WindowSeconds : QuietSeconds);
            IEnumerable<Event> Counted() => !spray && primary > 0 ? window.Where(e => e.Row.EventId == 4625) : window;

            void RestoreMembers(JsonObject? facts)
            {
                members.Clear();
                memberAttempts.Clear();
                var savedMembers = (facts?[memberKey] ?? facts?[sampleKey]) as JsonArray ?? [];
                var savedCounts = facts?["account_attempts"] as JsonArray;
                for (int i = 0; i < savedMembers.Count; i++)
                {
                    string name = D.Text(savedMembers[i]);
                    string key = spray ? UnicodeCaseFold.Fold(name) : name;
                    if (members.TryAdd(key, name) && spray)
                        memberAttempts.Add(key, savedCounts is not null && i < savedCounts.Count ? D.Number(savedCounts[i]) ?? 1 : 1);
                }
            }
            RestoreMembers(episode?.Facts);

            void Keep(Event e)
            {
                if (!e.Success && (spray || e.Address is not null))
                    members.TryAdd(spray ? UnicodeCaseFold.Fold(e.Name) : e.Address!, spray ? e.Name : e.Address!);
                if (!e.Success && spray)
                {
                    string key = UnicodeCaseFold.Fold(e.Name);
                    memberAttempts[key] = memberAttempts.GetValueOrDefault(key) + 1;
                }
                if (reportedDomains.Count < 20 && e.ReportedDomain is not ("" or "-") && !reportedDomains.Contains(e.ReportedDomain))
                    reportedDomains.Add(e.ReportedDomain);
                if (firstRefs.Count < 10) firstRefs.Add(e);
                else
                {
                    if (recentRefs.Count == 40) recentRefs.Dequeue();
                    recentRefs.Enqueue(e);
                }
            }

            JsonObject Emit()
            {
                var current = episode!;
                var facts = new JsonObject { ["version"] = 1, ["attempts"] = current.Attempts,
                    ["first"] = D.Stamp(current.First), ["last_failure"] = D.Stamp(current.LastFailure), ["last"] = D.Stamp(current.Last),
                    ["password_success"] = current.Successful };
                var priorDomains = (current.Facts["reported_domains"] as JsonArray)?.Select(D.Text)
                    .Where(value => value is not ("" or "-") && Clean(value) == value) ?? [];
                facts["reported_domains"] = D.Array(priorDomains.Concat(reportedDomains).Distinct(StringComparer.Ordinal).Take(20),
                    value => JsonValue.Create(value));
                if (!spray) facts["domain_id"] = last!.DomainId;
                if (spray) facts["source"] = last!.Address;
                else facts["account"] = current.Facts["account"]?.DeepClone() ?? JsonValue.Create(window.LastOrDefault()?.Name ?? last!.Name);
                string countKey = spray ? "account_count" : "address_count";
                facts[countKey] = Math.Max(checked((int)(D.Number(current.Facts[countKey]) ?? 0)), members.Count);
                var memberOrder = spray ? members.Keys.OrderByDescending(key => memberAttempts[key]).ThenBy(key => key, StringComparer.Ordinal).ToArray()
                    : members.Keys.ToArray();
                facts[sampleKey] = D.Array(memberOrder.Take(20), key => JsonValue.Create(members[key]));
                facts[memberKey] = D.Array(memberOrder, key => JsonValue.Create(members[key]));
                if (spray) facts["account_attempts"] = D.Array(memberOrder, key => JsonValue.Create(memberAttempts[key]));
                var context = new JsonObject { ["policy"] = policy.Document, ["facts"] = facts };
                string severity = !spray && current.Successful ? "critical" : "high";
                IEnumerable<Event> retained = firstRefs.Concat(recentRefs);
                if (successfulLogon is not null && failedLogon is not null)
                {
                    long failedId = failedLogon.Id;
                    var initial = firstRefs.Append(failedLogon).DistinctBy(e => e.Id).ToArray();
                    retained = initial.Concat(recentRefs.Where(e => e.Id != failedId).TakeLast(49 - initial.Length))
                        .Append(successfulLogon);
                }
                return DetectionSignal.Create(rule, "threshold", D.Text(Execution(scope, rule, policy)["rule_sha256"]), entity,
                    current.Key, retained.Select(e => e.Row.Ref), current.Last, now, severity,
                    "password_threshold_context", context);
            }

            foreach (var e in group.OrderBy(e => e.Row.At).ThenBy(e => e.Id))
            {
                if (e.Row.At <= closedAt) continue;
                if (episode is not null && e.Row.At - episode.LastFailure >= quiet)
                {
                    if (changed)
                    {
                        var signal = Emit();
                        if (!spray) episode = episode with { Facts = signal["password_threshold_context"]!["facts"]!.AsObject() };
                        yield return signal;
                    }
                    if (!spray) previousBurst = episode;
                    firstRefs.Clear(); recentRefs.Clear(); reportedDomains.Clear(); members.Clear();
                    successfulLogon = null; failedLogon = null; episode = null; changed = false;
                }
                while (window.TryPeek(out var expired) && e.Row.At - expired.Row.At > span)
                {
                    window.Dequeue();
                    if (expired.New) fresh--;
                    if (expired.Row.EventId == 4625) primary--;
                    if (--accounts[expired.Account] == 0) accounts.Remove(expired.Account);
                }
                if (e.Success)
                {
                    if (!e.New || episode is null || successfulLogon is not null || e.Address is null || SuccessName(e) is not { } name
                        || !spray && !members.ContainsKey(e.Address)) continue;
                    failedLogon = Counted().FirstOrDefault(f => f.Row.At >= episode.First && f.Row.At < e.Row.At
                        && f.Address == e.Address && f.DomainId == e.DomainId && SuccessName(f) == name);
                    if (failedLogon is null) continue;
                    episode = episode with { Successful = true, Last = Max(e.Row.At, episode.Last) };
                    last = e; successfulLogon = e; changed = true;
                    continue;
                }

                window.Enqueue(e);
                if (e.New) fresh++;
                if (e.Row.EventId == 4625) primary++;
                accounts[e.Account] = accounts.GetValueOrDefault(e.Account) + 1;
                if (episode is null)
                {
                    int count = !spray && primary > 0 ? primary : window.Count;
                    if (fresh == 0 || (spray ? accounts.Count < policy.SprayAccounts : count < policy.BruteAttempts)) continue;
                    var qualifying = Counted().ToArray();
                    if (!qualifying.Any(f => f.New)) continue;
                    var first = qualifying[0];
                    string seed = D.Hash(new JsonArray(rule, entity, first.Id, qualifying[^1].Id));
                    episode = previousBurst is { } open
                        ? open with { LastFailure = qualifying[^1].Row.At, Last = qualifying[^1].Row.At, Attempts = open.Attempts + count }
                        : new(seed, first.Row.At, qualifying[^1].Row.At, qualifying[^1].Row.At, count, false, new());
                    if (counted is not null && episode.First == counted.First && episode.LastFailure <= counted.LastFailure)
                        episode = episode with { Key = counted.Key, LastFailure = counted.LastFailure, Last = counted.LastFailure };
                    RestoreMembers(episode.Facts);
                    foreach (var failed in qualifying) Keep(failed);
                }
                else
                {
                    if (!e.New || e.Row.At < episode.First || !spray && e.Row.EventId == 4776 && primary > 0) continue;
                    episode = episode with { Attempts = episode.Attempts + (e.Replaced > 0 ? 0 : 1),
                        LastFailure = Max(e.Row.At, episode.LastFailure), Last = Max(e.Row.At, episode.Last) };
                    Keep(e);
                }
                last = e; changed = true;
            }
            if (changed) yield return Emit();
        }
    }

    private static DateTimeOffset Max(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;

    internal static bool NoSuchUser(int eventId, long? status, long? subStatus) => eventId switch
    {
        4625 => subStatus == 0xc0000064,
        4776 => status == 0xc0000064,
        4771 => status == 0x6,
        _ => false
    };

    private static IEnumerable<Event> BruteEvents(IEnumerable<Event> events, int windowSeconds)
    {
        foreach (var group in events.GroupBy(e => e.Account))
        {
            var primary = group.Where(e => e.Row.EventId == 4625).ToLookup(e => e.Second);
            var olderPrimary = group.Where(e => e.Row.EventId == 4625 && !e.New).Select(e => e.Second).Distinct().Order().ToArray();
            var olderFallback = group.Where(e => e.Row.EventId == 4776 && !e.New && D.Number(e.Row.Fields?["Status"]) is long status && status != 0)
                .ToLookup(e => e.Second);
            foreach (var e in group)
            {
                if (e.Row.EventId == 4776)
                {
                    if (!primary.Contains(e.Second) && D.Number(e.Row.Fields?["Status"]) is long status && status != 0) yield return e;
                    continue;
                }
                int nearest = Array.BinarySearch(olderPrimary, e.Second);
                int replaced = nearest < 0 && (~nearest == 0 || e.Second - olderPrimary[~nearest - 1] > windowSeconds)
                    ? olderFallback[e.Second].Count() : 0;
                // New primaries can replace previously counted NTLM checks when
                // the two event types reached storage in different passes.
                var primaries = primary[e.Second];
                if (replaced > 0 && e.New && primaries.Take(replaced).Contains(e)) yield return e with { Replaced = 1 };
                else yield return e;
            }
        }
    }

    internal static JsonObject Validate(JsonObject signal)
    {
        DetectionSignal.ValidateEnvelope(signal);
        var context = signal["password_threshold_context"]!.AsObject();
        var policy = PasswordThresholdPolicy.Read(context["policy"]);
        var facts = context["facts"]!.AsObject();
        string rule = D.Text(signal["rule_id"]);
        bool spray = rule == Spray, success = facts["password_success"]!.GetValue<bool>();
        string severity = !spray && success ? "critical" : "high";
        var refs = signal["evidence_refs"]!.AsArray().Select(DetectionRef.Read).ToArray();
        var scope = refs[0].Scope;
        long attempts = facts["attempts"]!.GetValue<long>();
        string subject = D.Text(facts[spray ? "source" : "account"]);
        var names = facts[spray ? "accounts" : "addresses"]!.AsArray();
        int total = facts[spray ? "account_count" : "address_count"]!.GetValue<int>();
        var reported = facts["reported_domains"] as JsonArray;
        long? domain = D.Number(facts["domain_id"]);
        var members = facts[spray ? "account_members" : "address_members"] as JsonArray;
        var memberAttempts = facts["account_attempts"] as JsonArray;
        int memberField = members is null ? 0 : 1;
        bool legacy = facts.Count == 9 && reported is null && domain is null;
        bool newFacts = reported is { Count: <= 20 } && reported.All(value => D.Text(value) is { Length: > 0 } text && Clean(text) == text) &&
            (spray ? facts.Count == 10 + memberField + (memberAttempts is null ? 0 : 1) && domain is null : facts.Count == 11 + memberField && domain > 0 &&
                SemanticProposal.HashText(domain.Value.ToString(CultureInfo.InvariantCulture) + '\0' + UnicodeCaseFold.Fold(subject)) ==
                D.Text(signal["entity_key"]));
        bool validMembers = members is null || members.Count <= total && names.Select(D.Text).SequenceEqual(members.Take(20).Select(D.Text)) &&
            members.All(value => D.Text(value) is { Length: > 0 } text && (spray ? Clean(text) == text : Client(text) == text)) &&
            members.Select(value => spray ? UnicodeCaseFold.Fold(D.Text(value)) : D.Text(value)).Distinct(StringComparer.Ordinal).Count() == members.Count;
        bool validAttempts = memberAttempts is null || spray && members?.Count == memberAttempts.Count &&
            memberAttempts.All(value => D.Number(value) is > 0 and var count && count <= attempts) &&
            memberAttempts.Sum(value => (decimal)(D.Number(value) ?? 0)) <= attempts;
        D.Require(context.Count == 2 && (legacy || newFacts) && facts["version"]!.GetValue<int>() == 1 &&
            JsonNode.DeepEquals(DetectionSignal.Execution(signal), Execution(scope, rule, policy)) &&
            scope.PluginId == "sli.windows.ad-dc" && scope.CollectionScopeId == "" && refs.Length <= 50 && refs.All(r => r.Kind == "core_event") &&
            attempts >= (spray ? policy.SprayAccounts : policy.BruteAttempts) && names.Count == Math.Min(total, 20) && validMembers && validAttempts &&
            total >= 0 && total <= attempts && names.All(n => Clean(D.Text(n)) is { Length: > 0 }) && subject.Length > 0 && Clean(subject) == subject &&
            (!spray || Client(subject) == subject && D.Hash(JsonValue.Create(subject)) == D.Text(signal["entity_key"])) &&
            D.Time(facts["first"]) <= D.Time(facts["last_failure"]) && D.Time(facts["last_failure"]) <= D.Time(facts["last"]) &&
            D.Time(facts["last"]) == D.Time(signal["occurred_at_utc"]) && D.Text(signal["base_severity"]) == severity &&
            D.Text(signal["effective_severity"]) == severity && D.Text(signal["quality"]) == "good", "password_threshold_signal_invalid");
        return facts;
    }
}
