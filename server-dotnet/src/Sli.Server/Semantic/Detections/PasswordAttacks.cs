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

internal static partial class PasswordAttacks
{
    internal const string Brute = "qw.password-brute-force", Spray = "qw.password-spray";
    internal const string Success = "qw.password-success", SuccessContext = "password_success_context";
    internal const int QuietSeconds = 1800;
    internal static readonly TimeSpan LiveWindow = TimeSpan.FromMinutes(5);
    internal static bool IsRule(string? rule) => rule is Brute or Spray;
    internal static readonly string[] Rules = [Brute, Spray];

    internal static JsonObject Execution(PasswordScope scope, string rule, PasswordThresholdPolicy policy)
    {
        policy.Validate();
        D.Require(IsRule(rule) || rule == Success, "password_threshold_rule_invalid");
        var definition = new JsonObject { ["version"] = "sli.password-threshold.1", ["rule_id"] = rule, ["policy"] = policy.Document };
        return new() { ["version"] = "sli.qw.execution.v1", ["kind"] = "threshold", ["rule_id"] = rule,
            ["rule_version"] = 1, ["rule_sha256"] = D.Hash(definition), ["scope"] = scope.Document };
    }

    internal static JsonObject PolicyDefinition(PasswordScope scope, string rule, PasswordThresholdPolicy policy)
    {
        if (rule == Success)
        {
            const string message = "security.problems.presentation.qw.password-success";
            return new() { ["type"] = "scenario_policy", ["source_selector"] = new JsonObject { ["rule_id"] = rule, ["execution"] = Execution(scope, rule, policy) },
                ["scenario_kind"] = rule, ["result_class"] = "security_incident", ["merge_window_seconds"] = QuietSeconds,
                ["expected_evidence_count"] = 2, ["title"] = DetectionMessages.Text(message + ".title", english: true),
                ["explanation"] = DetectionMessages.Text(message + ".summary", english: true),
                ["risk"] = new JsonObject { ["class"] = "critical", ["raw_score"] = "80", ["display_points"] = 80,
                    ["rationale"] = DetectionMessages.Text(message + ".summary", english: true) } };
        }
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
        internal bool Kerberos => Row.EventId == 4771;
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

    internal static string? Client(string value) => Client(value, allowLoopback: false);

    private static string? Client(string value, bool allowLoopback)
    {
        if (!PasswordNative.StrictIp(value, out var address, out _)) return null;
        if (address!.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return allowLoopback ? "::1" : null;
        return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)
            ? null : PasswordNative.CanonicalAddress(address);
    }

    private static Event? Normalize(DetectionRow row, long cursor, IReadOnlySet<long>? freshIds)
    {
        if (TargetName(row.Get("TargetUserName")) is not { } name) return null;
        long domain = D.Number(row.Fields?["domain_id"]) ?? 0;
        string account = domain.ToString(CultureInfo.InvariantCulture) + '\0' + UnicodeCaseFold.Fold(name);
        long id = long.Parse(row.Ref.NativeId, CultureInfo.InvariantCulture);
        return new(row, account, name, domain, Clean(row.Get("TargetDomainName")), Client(row.Get("IpAddress"), allowLoopback: true),
            freshIds?.Contains(id) ?? id > cursor);
    }

    internal static string? ScenarioPartition(string rule, JsonObject facts) =>
        (rule == Brute || facts["workstation"] is not null) && D.Number(facts["domain_id"]) is > 0 and var domain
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
        IReadOnlyDictionary<string, SprayContinuity>? continuity = null, IReadOnlySet<long>? freshIds = null,
        Action<JsonObject>? publishSuccess = null, Action<JsonObject, JsonObject>? saveState = null,
        IReadOnlyDictionary<string, SprayContinuity>? openings = null, bool fastNtlm = false, IReadOnlySet<string>? prefixStations = null)
    {
        bool spray = rule == Spray;
        var events = rows.Where(row => !spray || row.EventId != 4776 || Station(row) is not null)
            .Select(row => Normalize(row, cursor, freshIds)).OfType<Event>()
            .Where(e => !e.Kerberos || D.Number(e.Row.Fields?["Status"]) == 0x18).ToArray();
        var signals = EvaluateAddresses(scope, rule, policy, events, active, now, prioritizeLive, excludeUnknown, continuity, publishSuccess, saveState);
        if (!spray || !events.Any(e => e.Row.EventId == 4776))
            return signals;
        return EvaluateNtlm(scope, policy, events, active, now, signals.ToList(), saveState, openings, fastNtlm, prefixStations);
    }

    // A signal is limited to 512 KiB, and an address can try tens of thousands of names.
    // The signal carries the newest members that fit; the episode state keeps them all.
    private const int MemberBytes = 384 * 1024;

    private static IEnumerable<JsonObject> EvaluateAddresses(PasswordScope scope, string rule, PasswordThresholdPolicy policy,
        Event[] events, IReadOnlyDictionary<string, Episode> active, DateTimeOffset now, bool prioritizeLive, bool excludeUnknown,
        IReadOnlyDictionary<string, SprayContinuity>? continuity, Action<JsonObject>? publishSuccess,
        Action<JsonObject, JsonObject>? saveState)
    {
        bool spray = rule == Spray;
        var successes = events.Where(e => e.DomainId > 0 && e.Success && (e.New || publishSuccess is not null))
            .Select(e => (Event: e, Name: SuccessName(e))).Where(e => e.Name is not null)
            .ToLookup(e => (e.Event.DomainId, e.Name), e => e.Event);
        var publishedSuccesses = new HashSet<long>();
        var failures = spray
            ? DeduplicateKerberos(events.Where(e => e.Address is not null && e.Row.EventId is 4625 or 4771))
            : BruteEvents(DeduplicateKerberos(events.Where(e => !e.Success && e.DomainId > 0 && !e.Name.EndsWith('$') &&
                (!excludeUnknown || !UnknownAccount(e)))), policy.WindowSeconds);
        IEnumerable<(string Key, IEnumerable<Event> Events)> groups = failures
            .GroupBy(e => spray ? e.Address! : e.Account)
            .Select(group => (group.Key, successes.Count == 0 ? group : group.Concat(group
                .Select(e => (e.DomainId, Name: SuccessName(e))).Distinct().SelectMany(account => successes[account]))));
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
            var memberFirstSeen = new Dictionary<string, DateTimeOffset?>(StringComparer.Ordinal);
            string memberKey = spray ? "account_members" : "address_members";
            string sampleKey = spray ? "accounts" : "addresses";
            var accounts = new Dictionary<string, int>(StringComparer.Ordinal);
            var firstRefs = new List<Event>(10);
            var recentRefs = new Queue<Event>(40);
            Event? successfulLogon = null;
            Event? failedLogon = null;
            Event? last = null;
            int fresh = 0, primary = 0, kerberos = 0;
            bool changed = false;
            var span = TimeSpan.FromSeconds(policy.WindowSeconds);
            var quiet = TimeSpan.FromSeconds(spray ? 2 * policy.WindowSeconds : QuietSeconds);
            IEnumerable<Event> Counted() => !spray && primary > 0 ? window.Where(e => e.Row.EventId != 4776) : window;

            void RestoreMembers(JsonObject? facts)
            {
                members.Clear();
                memberAttempts.Clear();
                memberFirstSeen.Clear();
                var savedMembers = (facts?[memberKey] ?? facts?[sampleKey]) as JsonArray ?? [];
                var savedCounts = facts?["account_attempts"] as JsonArray;
                var savedFirst = facts?["account_first_seen"] as JsonArray;
                for (int i = 0; i < savedMembers.Count; i++)
                {
                    string name = D.Text(savedMembers[i]);
                    string key = spray ? UnicodeCaseFold.Fold(name) : name;
                    if (members.TryAdd(key, name) && spray)
                    {
                        memberAttempts.Add(key, savedCounts is not null && i < savedCounts.Count ? D.Number(savedCounts[i]) ?? 1 : 1);
                        memberFirstSeen.Add(key, savedFirst is not null && i < savedFirst.Count && savedFirst[i] is { } at ? D.Time(at) : null);
                    }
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
                    if (memberFirstSeen.TryGetValue(key, out var firstSeen) && firstSeen is { } seen)
                        memberFirstSeen[key] = e.Row.At < seen ? e.Row.At : seen;
                    else memberFirstSeen.TryAdd(key, e.Row.At);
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

            JsonObject Emit(out JsonObject state)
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
                if (spray) facts["source"] = key;
                else facts["account"] = current.Facts["account"]?.DeepClone() ?? JsonValue.Create(window.LastOrDefault()?.Name ?? last!.Name);
                string countKey = spray ? "account_count" : "address_count";
                facts[countKey] = Math.Max(checked((int)(D.Number(current.Facts[countKey]) ?? 0)), members.Count);
                var memberOrder = spray ? members.Keys.OrderByDescending(key => memberFirstSeen[key]).ThenByDescending(key => memberAttempts[key])
                    .ThenBy(key => key, StringComparer.Ordinal).ToArray()
                    : members.Keys.ToArray();
                facts[sampleKey] = D.Array(memberOrder.Take(20), key => JsonValue.Create(members[key]));
                int fitting = 0;
                for (int bytes = 0; fitting < memberOrder.Length; fitting++)
                {
                    // Separators, an attempt counter and a timestamp next to every account name.
                    bytes += PasswordJson.SpacedSize(JsonValue.Create(members[memberOrder[fitting]])) + (spray ? 64 : 2);
                    if (bytes > MemberBytes) break;
                }
                void SetMembers(JsonObject target, string[] order)
                {
                    target[memberKey] = D.Array(order, key => JsonValue.Create(members[key]));
                    if (!spray) return;
                    target["account_attempts"] = D.Array(order, key => JsonValue.Create(memberAttempts[key]));
                    target["account_first_seen"] = D.Array(order, key => memberFirstSeen[key] is { } at ? JsonValue.Create(D.Stamp(at)) : null);
                }
                state = facts;
                if (fitting < memberOrder.Length)
                {
                    state = facts.DeepClone().AsObject();
                    SetMembers(state, memberOrder);
                }
                SetMembers(facts, memberOrder[..fitting]);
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
                var signal = DetectionSignal.Create(rule, "threshold", D.Text(Execution(scope, rule, policy)["rule_sha256"]), entity,
                    current.Key, retained.Select(e => e.Row.Ref), current.Last, now, severity,
                    "password_threshold_context", context);
                if (fitting < memberOrder.Length) saveState?.Invoke(signal, state);
                return signal;
            }

            foreach (var e in group.OrderBy(e => e.Row.At).ThenBy(e => e.Id))
            {
                if (e.Row.At <= closedAt) continue;
                if (episode is not null && e.Row.At - episode.LastFailure >= quiet)
                {
                    if (changed)
                    {
                        var signal = Emit(out var state);
                        if (!spray) episode = episode with { Facts = state };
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
                    if (expired.Kerberos) kerberos--;
                    if (--accounts[expired.Account] == 0) accounts.Remove(expired.Account);
                }
                if (e.Success)
                {
                    if (episode is null || SuccessName(e) is not { } name || !e.New && (publishSuccess is null || fresh == 0)) continue;
                    if (successfulLogon is not null && (publishSuccess is null || publishedSuccesses.Contains(e.Id))) continue;
                    var witness = Counted().FirstOrDefault(f => f.Row.At >= episode.First && f.Row.At < e.Row.At
                        && f.DomainId == e.DomainId && SuccessName(f) == name &&
                        (f.Kerberos ? f.Row.Ref.Scope == e.Row.Ref.Scope : e.Address is not null &&
                            f.Address == e.Address && (spray || members.ContainsKey(e.Address))));
                    if (witness is null) continue;
                    if (publishSuccess is not null && !UnknownAccount(witness) && (e.Address ?? witness.Address) is { } address && publishedSuccesses.Add(e.Id))
                    {
                        var context = new JsonObject { ["policy"] = policy.Document, ["account"] = name, ["source"] = address, ["domain_id"] = e.DomainId,
                            ["success_ref"] = e.Row.Ref.Document };
                        publishSuccess(DetectionSignal.Create(Success, "threshold", D.Text(Execution(scope, Success, policy)["rule_sha256"]),
                            D.Hash(new JsonArray(e.DomainId, name)), D.Hash(e.Row.Ref.Document), [witness.Row.Ref, e.Row.Ref],
                            e.Row.At, now, "critical", SuccessContext, context));
                    }
                    if (!e.New || successfulLogon is not null) continue;
                    failedLogon = witness;
                    episode = episode with { Successful = true, Last = Max(e.Row.At, episode.Last) };
                    last = e; successfulLogon = e; changed = true;
                    continue;
                }

                window.Enqueue(e);
                if (e.New) fresh++;
                if (e.Row.EventId == 4625) primary++;
                if (e.Kerberos) kerberos++;
                accounts[e.Account] = accounts.GetValueOrDefault(e.Account) + 1;
                if (episode is null)
                {
                    int count = !spray && primary > 0 ? primary + kerberos : window.Count;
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
            if (changed) yield return Emit(out _);
        }
    }

    internal static JsonObject ValidateSuccess(JsonObject signal)
    {
        DetectionSignal.ValidateEnvelope(signal);
        var context = signal[SuccessContext]!.AsObject();
        var policy = PasswordThresholdPolicy.Read(context["policy"]);
        var refs = signal["evidence_refs"]!.AsArray().Select(DetectionRef.Read).ToArray();
        var success = DetectionRef.Read(context["success_ref"]);
        string account = D.Text(context["account"]), source = D.Text(context["source"]);
        D.Require(D.Text(signal["rule_id"]) == Success && context.Count == 5 && refs.Length == 2 && refs.Contains(success) &&
            refs.All(reference => reference.Kind == "core_event") && success.Scope.PluginId == "sli.windows.ad-dc" &&
            success.Scope.CollectionScopeId == "" && D.Hash(success.Document) == D.Text(signal["episode_key"]) &&
            JsonNode.DeepEquals(DetectionSignal.Execution(signal), Execution(success.Scope, Success, policy)) &&
            account.Length > 0 && Clean(account) == account && Client(source, allowLoopback: true) == source &&
            D.Number(context["domain_id"]) is > 0 and var domain && D.Hash(new JsonArray(domain, account)) == D.Text(signal["entity_key"]) &&
            D.Text(signal["base_severity"]) == "critical" && D.Text(signal["effective_severity"]) == "critical" &&
            D.Text(signal["quality"]) == "good", "password_success_signal_invalid");
        return context;
    }

    private static DateTimeOffset Max(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;

    internal static bool NoSuchUser(int eventId, long? status, long? subStatus) => eventId switch
    {
        4625 => subStatus == 0xc0000064,
        4776 => status == 0xc0000064,
        4771 => status == 0x6,
        _ => false
    };

    private static bool UnknownAccount(Event e) => NoSuchUser(e.Row.EventId, D.Number(e.Row.Fields?["Status"]),
        D.Number(e.Row.Fields?["SubStatus"]));

    private static IEnumerable<Event> DeduplicateKerberos(IEnumerable<Event> failures)
    {
        var events = failures.ToArray();
        var kerberos = events.Where(e => e.Kerberos && e.Address is not null).ToLookup(e =>
            (e.Row.Ref.Scope, e.Account, e.Address));
        if (kerberos.Count == 0) return events;

        var duplicates = new HashSet<long>();
        var counted = new HashSet<long>();
        var otherFailures = events.Where(e => e.Address is not null && e.Row.EventId is 4625 or 4776 && !UnknownAccount(e) &&
            (e.Row.EventId != 4776 || D.Number(e.Row.Fields?["Status"]) is long status && status != 0));
        foreach (var group in otherFailures.GroupBy(e => (e.Row.Ref.Scope, e.Account, e.Address, e.Row.EventId)))
        {
            var candidates = kerberos[(group.Key.Scope, group.Key.Account, group.Key.Address)]
                .OrderBy(e => e.Row.At).ThenBy(e => e.Id).ToArray();
            if (candidates.Length == 0) continue;

            // Match each native record once per Windows event kind. Prefer
            // the Kerberos witness and preserve an attempt counted in an earlier pass.
            int next = 0;
            var tolerance = TimeSpan.FromSeconds(3);
            foreach (var other in group.OrderBy(e => e.Row.At).ThenBy(e => e.Id))
            {
                while (next < candidates.Length && candidates[next].Row.At < other.Row.At - tolerance) next++;
                if (next == candidates.Length || candidates[next].Row.At > other.Row.At + tolerance) continue;
                duplicates.Add(other.Id);
                if (!other.New) counted.Add(candidates[next].Id);
                next++;
            }
        }
        return events.Where(e => !duplicates.Contains(e.Id)).Select(e => counted.Contains(e.Id) ? e with { New = false } : e);
    }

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
        bool ntlm = spray && facts["workstation"] is not null;
        string severity = ntlm ? success ? "high" : "medium" : !spray && success ? "critical" : "high";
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
        var memberFirstSeen = facts["account_first_seen"] as JsonArray;
        int memberField = members is null ? 0 : 1;
        bool legacy = facts.Count == 9 && reported is null && domain is null;
        bool validStation = ntlm && facts.ContainsKey("source") && domain > 0 && TargetName(D.Text(facts["workstation"])) is { } station &&
            station == D.Text(facts["workstation"]) && StationKey(domain.Value, station) == D.Text(signal["entity_key"]) &&
            (facts["source"] is null || Client(subject) == subject && subject.Length > 0) &&
            members is not null && memberAttempts is not null && memberFirstSeen is not null && total >= policy.SprayAccounts;
        bool newFacts = reported is { Count: <= 20 } && reported.All(value => D.Text(value) is { Length: > 0 } text && Clean(text) == text) &&
            (ntlm ? validStation && facts.Count == 15 : spray ? facts.Count == 10 + memberField + (memberAttempts is null ? 0 : 1) + (memberFirstSeen is null ? 0 : 1) && domain is null :
                facts.Count == 11 + memberField && domain > 0 &&
                SemanticProposal.HashText(domain.Value.ToString(CultureInfo.InvariantCulture) + '\0' + UnicodeCaseFold.Fold(subject)) ==
                D.Text(signal["entity_key"]));
        bool validMembers = members is null || members.Count <= total && names.Select(D.Text).SequenceEqual(members.Take(20).Select(D.Text)) &&
            members.All(value => D.Text(value) is { Length: > 0 } text && (spray ? Clean(text) == text : Client(text, allowLoopback: true) == text)) &&
            members.Select(value => spray ? UnicodeCaseFold.Fold(D.Text(value)) : D.Text(value)).Distinct(StringComparer.Ordinal).Count() == members.Count;
        bool validAttempts = memberAttempts is null || spray && members?.Count == memberAttempts.Count &&
            memberAttempts.All(value => D.Number(value) is > 0 and var count && count <= attempts) &&
            memberAttempts.Sum(value => (decimal)(D.Number(value) ?? 0)) <= attempts;
        bool validFirstSeen = memberFirstSeen is null || spray && members?.Count == memberFirstSeen.Count &&
            memberFirstSeen.All(value => value is null || D.Time(value) >= D.Time(facts["first"]) && D.Time(value) <= D.Time(facts["last_failure"]));
        D.Require(context.Count == 2 && (legacy || newFacts) && facts["version"]!.GetValue<int>() == 1 && validFirstSeen &&
            JsonNode.DeepEquals(DetectionSignal.Execution(signal), Execution(scope, rule, policy)) &&
            scope.PluginId == "sli.windows.ad-dc" && scope.CollectionScopeId == "" && refs.Length <= 50 && refs.All(r => r.Kind == "core_event") &&
            attempts >= (spray ? policy.SprayAccounts : policy.BruteAttempts) && names.Count == Math.Min(total, 20) && validMembers && validAttempts &&
            total >= 0 && total <= attempts && names.All(n => Clean(D.Text(n)) is { Length: > 0 }) && (validStation || subject.Length > 0 && Clean(subject) == subject) &&
            (!spray || validStation || Client(subject, allowLoopback: true) == subject && D.Hash(JsonValue.Create(subject)) == D.Text(signal["entity_key"])) &&
            D.Time(facts["first"]) <= D.Time(facts["last_failure"]) && D.Time(facts["last_failure"]) <= D.Time(facts["last"]) &&
            D.Time(facts["last"]) == D.Time(signal["occurred_at_utc"]) && D.Text(signal["base_severity"]) == severity &&
            D.Text(signal["effective_severity"]) == severity && D.Text(signal["quality"]) == "good", "password_threshold_signal_invalid");
        return facts;
    }
}
