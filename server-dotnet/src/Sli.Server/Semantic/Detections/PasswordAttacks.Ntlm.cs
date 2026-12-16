using System.Text.Json.Nodes;
using Sli.Server.Agents.Registry;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

internal static partial class PasswordAttacks
{
    internal static readonly TimeSpan SlowWindow = TimeSpan.FromHours(24);
    internal static string? Station(DetectionRow row) =>
        TargetName(row.Get("Workstation")) ?? TargetName(row.Get("WorkstationName"));

    private static bool IsNtlmSprayFailure(DetectionRow row)
    {
        // A signed decimal NTSTATUS has the same 32 bits as its unsigned hex form.
        var status = D.Number(row.Fields?["Status"]);
        if (status is >= int.MinValue and < 0) status += 1L << 32;
        return status is 0xc0000064 or 0xc000006a;
    }

    private static string StationKey(long domain, string station) =>
        D.Hash(new JsonArray("ntlm", domain, UnicodeCaseFold.Fold(station)));

    internal static async Task WarmNtlm(IDetectionSql sql, PasswordScope scope, PasswordThresholdPolicy policy,
        List<DetectionRow> rows, IReadOnlySet<long> fresh, IReadOnlyDictionary<string, Episode> active,
        long end, bool live, CancellationToken ct)
    {
        var hosts = new HashSet<string>();
        var witnesses = new HashSet<string>();
        DateTimeOffset lo = DateTimeOffset.MaxValue, hi = DateTimeOffset.MinValue;
        foreach (var group in rows.Where(r => r.EventId == 4776 && Station(r) is not null)
                     .GroupBy(r => (Domain: D.Number(r.Fields?["domain_id"]) ?? 0, Host: UnicodeCaseFold.Fold(Station(r)!))))
        {
            var added = group.Where(r => fresh.Contains(long.Parse(r.Ref.NativeId, System.Globalization.CultureInfo.InvariantCulture))).ToArray();
            if (added.Length == 0 || group.Key.Domain <= 0) continue;
            var failures = group.Where(IsNtlmSprayFailure).ToArray();
            bool ongoing = active.TryGetValue(StationKey(group.Key.Domain, group.Key.Host), out var current) &&
                current.ClosedAt is null && added.Max(r => r.At) - current.LastFailure <= SlowWindow;
            if (ongoing)
            {
                // A later success needs one native failure, not a replay of a busy workstation's day.
                if (current!.Successful) continue;
                var successful = added.Where(r => D.Number(r.Fields?["Status"]) == 0)
                    .Select(r => UnicodeCaseFold.TrimAndFold(r.Get("TargetUserName"))).ToHashSet();
                successful.ExceptWith(failures.Select(r => UnicodeCaseFold.TrimAndFold(r.Get("TargetUserName"))));
                if (successful.Count == 0) continue;
                foreach (string account in successful) witnesses.Add(group.Key.Host + '\n' + account);
            }
            else
            {
                if (failures.Length == 0) continue;
                if (failures[^1].At - failures[0].At <= TimeSpan.FromSeconds(policy.WindowSeconds) &&
                    failures.Select(r => TargetName(r.Get("TargetUserName"))).OfType<string>()
                        .Select(UnicodeCaseFold.Fold).Distinct().Take(policy.SprayAccounts).Count() >= policy.SprayAccounts) continue;
                hosts.Add(group.Key.Host);
            }
            var start = added.Min(r => r.At) - SlowWindow;
            if (start < lo) lo = start;
            hi = Max(hi, added.Max(r => r.At));
        }
        if (hosts.Count == 0 && witnesses.Count == 0) return;
        var known = rows.Select(r => r.Ref.NativeId).ToHashSet();
        long after = 0;
        while (true)
        {
            var history = await sql.Rows("select * from public.ntlm_history620(@scope,@hosts,@lo,@hi,@end,@live,@witnesses,@after)", ct,
                ("scope", scope.Document), ("hosts", hosts.ToArray()), ("lo", lo), ("hi", hi), ("end", end),
                ("live", live), ("witnesses", witnesses.ToArray()), ("after", after));
            foreach (var row in history)
            {
                after = row["native_id"]!.GetValue<long>();
                string id = row["native_id"]!.ToString();
                if (known.Add(id))
                    rows.Add(new(new(scope, "core_event", id, D.Text(row["sha256"])), D.Time(row["occurred_at_utc"]),
                        4776, Fields: row["fields"]!.AsObject()));
            }
            if (history.Count < 8192) break;
        }
    }

    // The slow rule uses the same distinct-account threshold. An account at
    // the brute-force threshold no longer contributes to the slow quorum.
    private static Event[] QualifyingFailures(Event[] failures, PasswordThresholdPolicy policy)
    {
        var fast = new Dictionary<string, int>();
        var slow = new Dictionary<string, int>();
        var span = TimeSpan.FromSeconds(policy.WindowSeconds);
        int recent = 0, start = 0, eligible = 0;
        for (int i = 0; i < failures.Length; i++)
        {
            var e = failures[i];
            while (e.Row.At - failures[recent].Row.At > span)
            {
                string expired = failures[recent++].Account;
                if (--fast[expired] == 0) fast.Remove(expired);
            }
            while (e.Row.At - failures[start].Row.At > SlowWindow)
            {
                string expired = failures[start++].Account;
                int remaining = --slow[expired];
                if (remaining == policy.BruteAttempts - 1) eligible++;
                if (remaining == 0) eligible--;
            }
            fast[e.Account] = fast.GetValueOrDefault(e.Account) + 1;
            int attempts = slow[e.Account] = slow.GetValueOrDefault(e.Account) + 1;
            if (attempts == 1) eligible++;
            if (attempts == policy.BruteAttempts) eligible--;
            if (fast.Count >= policy.SprayAccounts) return failures[recent..];
            if (eligible >= policy.SprayAccounts)
                return failures[start..].Where((f, index) => start + index > i || slow[f.Account] < policy.BruteAttempts).ToArray();
        }
        return [];
    }

    private static IEnumerable<JsonObject> EvaluateNtlm(PasswordScope scope, PasswordThresholdPolicy policy, Event[] events,
        IReadOnlyDictionary<string, Episode> active, DateTimeOffset now, List<JsonObject> ipSignals,
        Action<string, JsonObject>? saveState)
    {
        var span = TimeSpan.FromSeconds(policy.WindowSeconds);
        var byHost = events.Where(e => e.DomainId > 0 && e.Row.EventId is 4776 or 4625 && Station(e.Row) is not null)
            .GroupBy(e => (e.DomainId, Host: UnicodeCaseFold.Fold(Station(e.Row)!)));
        var coverage = ipSignals.ToLookup(s => D.Text(s["password_threshold_context"]!["facts"]!["source"]));
        var merged = new HashSet<JsonObject>();
        foreach (var group in byHost)
        {
            if (!group.Any(e => e.New)) continue;
            string entity = StationKey(group.Key.DomainId, group.Key.Host);
            active.TryGetValue(entity, out var prior);
            var checks = group.Where(e => e.Row.EventId == 4776 && !(e.Row.At <= prior?.ClosedAt))
                .OrderBy(e => e.Row.At).ThenBy(e => e.Id).ToArray();
            if (checks.Length == 0) continue;
            var failures = checks.Where(e => IsNtlmSprayFailure(e.Row)).ToArray();
            var episode = prior?.ClosedAt is null && checks[^1].Row.At - prior?.LastFailure <= SlowWindow ? prior : null;
            var counted = episode is null ? QualifyingFailures(failures, policy)
                : failures.Where(e => e.New && e.Row.At >= episode.First).ToArray();
            if (episode is null && counted.Length == 0) continue;
            var first = episode?.First ?? counted[0].Row.At;
            var lastFailure = Max(episode?.LastFailure ?? first, counted.LastOrDefault()?.Row.At ?? first);
            // A 4625 between sparse failures is unrelated unless close to an actual validation.
            var times = failures.Select(e => e.Row.At).ToArray();
            bool NearFailure(DateTimeOffset at)
            {
                int i = Array.BinarySearch(times, at);
                return i >= 0 || ~i < times.Length && times[~i] - at <= span || ~i > 0 && at - times[~i - 1] <= span;
            }
            var links = group.Where(e => e.Row.EventId == 4625 && e.Address is not null && Client(e.Address) is not null &&
                e.Row.At >= first - span && e.Row.At <= lastFailure + span && NearFailure(e.Row.At)).ToArray();
            string? source = episode?.Facts["source"]?.GetValue<string>();
            var addresses = links.Select(e => e.Address!).Distinct().ToArray();
            if (addresses.Length == 1) source = addresses[0];
            if (addresses.Length > 1) source = null;

            var members = new Dictionary<string, (string Name, long Count, DateTimeOffset First)>();
            if (episode?.Facts["account_members"] is JsonArray saved)
                for (int i = 0; i < saved.Count; i++)
                {
                    string name = D.Text(saved[i]);
                    members[UnicodeCaseFold.Fold(name)] = (name, D.Number(episode.Facts["account_attempts"]![i])!.Value,
                        D.Time(episode.Facts["account_first_seen"]![i]));
                }
            foreach (var e in counted)
            {
                string account = UnicodeCaseFold.Fold(e.Name);
                members[account] = members.TryGetValue(account, out var previous)
                    ? (previous.Name, previous.Count + 1, previous.First) : (e.Name, 1, e.Row.At);
            }
            var witnessByName = failures.Where(e => e.Row.At >= first).DistinctBy(e => e.Account).ToDictionary(e => e.Account);
            var success = checks.FirstOrDefault(e => D.Number(e.Row.Fields?["Status"]) == 0 &&
                members.ContainsKey(UnicodeCaseFold.Fold(e.Name)) && witnessByName.TryGetValue(e.Account, out var failed) &&
                e.Row.At > failed.Row.At && e.Row.At - failed.Row.At <= SlowWindow && (e.New || failed.New));
            var link = links.FirstOrDefault(e => e.Address == source);
            if (!counted.Any(e => e.New) && success is null && link?.New != true) continue;
            var proof = new List<DetectionRef>();
            if (success is not null)
            {
                proof.Add(witnessByName[success.Account].Row.Ref);
                proof.Add(success.Row.Ref);
            }
            if (link is not null) proof.Add(link.Row.Ref);
            proof.AddRange(counted.Take(10).Concat(counted.TakeLast(40)).Select(e => e.Row.Ref));
            if (source is not null)
            {
                // A paired validation and logon are a single attempt. Preserve the
                // IP campaign's counters and add the NTLM proof to its signal.
                bool Overlaps(JsonObject facts) => D.Time(facts["first"]) <= lastFailure + span &&
                    D.Time(facts["last_failure"]) >= first - span;
                var covered = coverage[source].FirstOrDefault(s => Overlaps(s["password_threshold_context"]!["facts"]!.AsObject()));
                if (covered is not null && episode is not null &&
                    !active.ContainsKey(D.Hash(JsonValue.Create(source))) &&
                    events.Where(e => e.Row.EventId == 4625 && e.Address == source && e.New).All(e =>
                        e.DomainId == group.Key.DomainId && Station(e.Row) is { } host && UnicodeCaseFold.Fold(host) == group.Key.Host))
                {
                    // When the workstation was published first, enrich that row in place.
                    merged.Add(covered);
                    proof.AddRange(covered["evidence_refs"]!.AsArray().Select(DetectionRef.Read));
                }
                else if (covered is not null)
                {
                    var refs = covered["evidence_refs"]!.AsArray().Select(DetectionRef.Read);
                    var combined = refs.Take(10).Concat(proof.Take(10)).Concat(refs.Skip(10)).Distinct().Take(50);
                    covered["evidence_refs"] = D.Array(combined.OrderBy(r => r.SortKey, StringComparer.Ordinal), r => r.Document);
                    continue;
                }
                if (episode is null && active.TryGetValue(D.Hash(JsonValue.Create(source)), out var ip) && ip.ClosedAt is null && Overlaps(ip.Facts)) continue;
            }

            bool succeeded = success is not null || episode?.Successful == true;
            var last = Max(episode?.Last ?? first, Max(lastFailure, success?.Row.At ?? first));
            // Persist the complete set in episode state. Only a bounded sample goes to risk jobs.
            var ordered = members.Values.OrderByDescending(m => m.First).ThenBy(m => m.Name, StringComparer.Ordinal).ToArray();
            var sample = ordered.Take(256).ToArray();
            var facts = new JsonObject
            {
                ["version"] = 1, ["domain_id"] = group.Key.DomainId, ["source"] = source,
                ["workstation"] = episode?.Facts["workstation"]?.GetValue<string>() ?? Station(counted[0].Row),
                ["attempts"] = (episode?.Attempts ?? 0) + counted.LongLength,
                ["first"] = D.Stamp(first), ["last_failure"] = D.Stamp(lastFailure), ["last"] = D.Stamp(last),
                ["password_success"] = succeeded, ["reported_domains"] = new JsonArray(),
                ["account_count"] = Math.Max((int)(D.Number(episode?.Facts["account_count"]) ?? 0), members.Count),
                ["accounts"] = D.Array(ordered.Take(20), m => JsonValue.Create(m.Name)),
                ["account_members"] = D.Array(sample, m => JsonValue.Create(m.Name)),
                ["account_attempts"] = D.Array(sample, m => JsonValue.Create(m.Count)),
                ["account_first_seen"] = D.Array(sample, m => JsonValue.Create(D.Stamp(m.First)))
            };
            if (saveState is not null && ordered.Length > sample.Length)
            {
                var full = facts.DeepClone().AsObject();
                full["account_members"] = D.Array(ordered, m => JsonValue.Create(m.Name));
                full["account_attempts"] = D.Array(ordered, m => JsonValue.Create(m.Count));
                full["account_first_seen"] = D.Array(ordered, m => JsonValue.Create(D.Stamp(m.First)));
                saveState(entity, full);
            }
            string key = episode?.Key ?? D.Hash(new JsonArray(Spray, entity, counted[0].Id));
            yield return DetectionSignal.Create(Spray, "threshold", D.Text(Execution(scope, Spray, policy)["rule_sha256"]),
                entity, key, proof.Distinct().Take(50), last, now, succeeded ? "high" : "medium",
                "password_threshold_context", new() { ["policy"] = policy.Document, ["facts"] = facts });
        }
        foreach (var signal in ipSignals)
            if (!merged.Contains(signal)) yield return signal;
    }
}
