using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Agents.Registry;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

public sealed partial class DetectionProducer
{
    private static async Task<bool> QueueNtlm(IDetectionSql sql, PasswordScope scope, PasswordThresholdPolicy policy,
        List<DetectionRow> rows, HashSet<long> fresh, Dictionary<string, PasswordAttacks.Episode> active,
        long cursor, long end, bool live, DateTimeOffset now, DateTimeOffset floor, CancellationToken ct)
    {
        var windows = PasswordAttacks.NtlmWindows(policy, rows, fresh, active, fastOnly: true);
        if (windows.Count == 0) return false;
        var stations = windows.ToDictionary(w => (D.Number(w!["domain"]), D.Text(w["host"])), w => w!["accounts"] is not null);
        var keys = new JsonArray();
        foreach (var row in rows)
        {
            if (row.EventId is not (4776 or 4625) || PasswordAttacks.Station(row) is not { } station ||
                !stations.TryGetValue((D.Number(row.Fields?["domain_id"]), UnicodeCaseFold.Fold(station)), out bool witness)) continue;
            if (witness && (row.EventId != 4776 || D.Number(row.Fields?["Status"]) != 0)) continue;
            long id = long.Parse(row.Ref.NativeId, System.Globalization.CultureInfo.InvariantCulture);
            keys.Add(new JsonArray(D.Stamp(row.At), id, row.EventId == 4776 && fresh.Contains(id)));
        }
        var plan = new JsonObject
        {
            ["windows"] = windows, ["inputs"] = keys, ["cursor"] = cursor, ["end"] = end,
            ["at"] = D.Stamp(now), ["floor"] = D.Stamp(floor)
        };
        await sql.Execute("select public.ntlm_work721(@s,@live,0,@plan)", ct,
            ("s", scope.Document), ("live", live), ("plan", plan));
        return true;
    }

    internal static async Task<int> RunNtlmStep(NpgsqlConnection db, PasswordScope scope, bool live, CancellationToken ct, Action<string>? journal = null)
    {
        journal ??= Console.Error.WriteLine;
        const string rule = PasswordAttacks.Spray;
        var policy = new PasswordThresholdPolicy();
        await using var tx = await db.BeginTransactionAsync(ct);
        var sql = new DetectionSql(db, tx);
        if (!(await sql.Rows("select to_regclass('public.ntlm_work721') is not null as ready", ct)).Single().Flag("ready"))
            return 0;
        var definition = PasswordAttacks.PolicyDefinition(scope, rule, policy);
        var policyId = DetectionSignal.PolicyId(definition["source_selector"]!["execution"]!.AsObject());
        if (!(await sql.Rows(LiveAdmission, ct, ("id", policyId))).Single().Flag("enabled")) return 0;
        var progress = (await sql.Rows("select * from public.ntlm_work721(@s,@live,0,null)", ct,
            ("s", scope.Document), ("live", live))).SingleOrDefault();
        if (progress is null) return 0;
        var ticket = progress["ticket"]!.GetValue<long>();
        var plan = progress["plan"]!.AsObject();
        async Task<int> Finish(int jobs, bool restart = false)
        {
            await sql.Execute(restart ? "select public.ntlm_work721(@s,@live,@ticket,@plan)"
                : "select public.ntlm_work721(@s,@live,@ticket,null)", ct,
                ("s", scope.Document), ("live", live), ("ticket", ticket), ("plan", plan));
            await tx.CommitAsync(ct);
            return jobs;
        }
        if (progress.Text("binding") != plan.Text("binding"))
        {
            journal("ntlm_history_restart:binding");
            return await Finish(0, true);
        }

        var now = D.Time(plan["at"]);
        var from = plan["windows"]!.AsArray().Min(w => D.Time(w!["lo"]));
        long end = plan["end"]!.GetValue<long>(), cursor = plan["cursor"]!.GetValue<long>();
        var rows = new List<DetectionRow>();
        var fresh = new HashSet<long>();
        var keys = plan["inputs"]!.AsArray();
        foreach (var chunk in keys.Chunk(8192))
        {
            var inputs = await sql.Rows("select * from public.ntlm_inputs721(@s,@live,@keys)", ct,
                ("s", scope.Document), ("live", live), ("keys", D.Array(chunk, key => key.Copy())));
            foreach (var row in inputs)
                rows.Add(new(new(scope, "core_event", row["native_id"]!.ToString(), D.Text(row["sha256"])),
                    D.Time(row["occurred_at_utc"]), row["event_id"]!.GetValue<int>(), Fields: row["fields"]!.AsObject()));
        }
        if (rows.Count != keys.Count)
        {
            journal("ntlm_history_restart:inputs");
            var retained = rows.Select(r => r.Ref.NativeId).ToHashSet();
            plan["inputs"] = D.Array(keys.Where(key => retained.Contains(key![1]!.ToString())), key => key.Copy());
            return await Finish(0, true);
        }
        foreach (var key in keys)
            if (key![2]!.GetValue<bool>()) fresh.Add(key[1]!.GetValue<long>());
        if (fresh.Count == 0) return await Finish(0);
        var active = await PasswordEpisodes(sql, scope, rule, from, live, ct);
        var prefixStations = plan["windows"]!.AsArray().Where(w => w!.Flag("prefix"))
            .Select(w => PasswordAttacks.StationKey(D.Number(w!["domain"])!.Value, D.Text(w["host"]))).ToHashSet();
        if (progress["page"] is null)
        {
            // A preceding ticket may already have opened the episode. In that
            // case only a missing success witness can still need a history read.
            // A fast publication must not cancel its own prefix lookup.
            foreach (var entity in prefixStations) active.Remove(entity);
            var windows = PasswordAttacks.NtlmWindows(policy, rows, fresh, active, fastOnly: true);
            if (!JsonNode.DeepEquals(windows, plan["windows"]))
            {
                plan["windows"] = windows;
                if (windows.Count > 0)
                    await sql.Execute("select public.ntlm_work721(@s,@live,@ticket,@plan)", ct,
                        ("s", scope.Document), ("live", live), ("ticket", ticket), ("plan", plan));
            }
        }
        if (!await PasswordAttacks.WarmNtlm(sql, scope, policy, rows, fresh, active, end, live, ct, progress, now, journal: journal))
        {
            await tx.CommitAsync(ct);
            return 0;
        }

        // Acquire the fast lane lock only for the final state read and publication.
        var lane = (await sql.Rows("select * from public.ntlm_resume702(@s,@live)", ct,
            ("s", scope.Document), ("live", live))).Single();
        if (lane.Text("binding") != plan.Text("binding"))
        {
            journal("ntlm_history_restart:binding");
            return await Finish(0, true);
        }
        if (!live)
            await sql.Execute("select public.ntlm_initial721(@s,null,null)", ct, ("s", scope.Document));
        var historyEntities = new HashSet<string>();
        active = await PasswordEpisodes(sql, scope, rule, from, live, ct, historyEntities);
        if (live && historyEntities.Count > 0)
        {
            // Reconcile at publication only. A history commit cannot invalidate
            // the page cursor, but its episode may already contain these IDs.
            var absorbed = (await sql.Rows("select public.ntlm_absorbed721(@s,@ids) as ids", ct,
                ("s", scope.Document), ("ids", fresh.ToArray()))).Single()["ids"]!.AsArray()
                .Select(n => n!.GetValue<long>()).ToHashSet();
            foreach (var row in rows)
            {
                if (row.EventId != 4776 || PasswordAttacks.Station(row) is not { } host) continue;
                long id = long.Parse(row.Ref.NativeId, System.Globalization.CultureInfo.InvariantCulture);
                if (!fresh.Contains(id) || !absorbed.Contains(id)) continue;
                string entity = PasswordAttacks.StationKey(D.Number(row.Fields?["domain_id"]) ?? 0, host);
                if (historyEntities.Contains(entity) && active[entity].First <= row.At && active[entity].Last >= row.At)
                    fresh.Remove(id);
            }
        }
        var full = new Dictionary<JsonObject, JsonObject>(ReferenceEqualityComparer.Instance);
        var states = new JsonArray();
        var signals = PasswordAttacks.Evaluate(scope, rule, policy, rows, cursor, active, now,
            freshIds: fresh, saveState: full.Add, prefixStations: prefixStations);
        if (live) signals = signals.Where(signal => D.Time(signal["occurred_at_utc"]) >= D.Time(plan["floor"]));
        int added = await PublishThresholds(sql, scope, rule, policy, signals, full, states, live, live, true, true, ct);
        if (!live && states.Count > 0)
            await sql.Execute("select public.ntlm_states721(@s,@states)", ct, ("s", scope.Document), ("states", states));
        return await Finish(added);
    }
}
