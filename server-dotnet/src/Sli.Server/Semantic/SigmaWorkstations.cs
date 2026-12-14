using System.Text.Json.Nodes;
using Sli.Agent.Core;

namespace Sli.Server.Semantic;

internal sealed partial class SemanticProduction
{
    // These are real live-rule hits, with the public starter catalogue's
    // version/enable clock. A workstation has no DC publication evidence.
    private static async Task<(int Events, int Rejected)> ProcessWorkstationSigma(ISemanticSession session,
        List<(SigmaRule Rule, JsonNode Revision)> rules, CancellationToken ct)
    {
        if (!(await session.QueryAsync("select to_regprocedure('public.read_workstation_sigma608()') is not null as ready", ct))
            .Single().Flag("ready")) return (0, 0);
        var page = await session.QueryAsync("select * from public.read_workstation_sigma608()", ct);
        var enabled = rules.Where(r => IsSigmaProcessRule(r.Rule.Id) && r.Rule.LogSource == "process_creation").ToArray();
        var failures = 0;
        foreach (var batch in page.OfType<JsonObject>().GroupBy(row => (Agent: row.Text("agent_id")!, Grant: row.Text("challenge")!)))
        {
            int evaluated = 0, matches = 0;
            foreach (var row in batch)
            {
                var observed = ReadWorkstationSigmaEvent(row);
                if (observed is null) continue;
                var collected = SigmaProjection.At(row, "collected_at");
                bool eligible = false;
                foreach (var (rule, revision) in enabled)
                {
                    if (collected < SigmaProjection.At(revision, "enabled_at") || !SigmaLogSourceMatches(rule, observed)
                        || rule.Id == SigmaSchtasksRule && observed.Unavailable.Contains("Image")) continue;
                    string status = SigmaLiveEvaluation(rule, observed);
                    if (status is not ("matched" or "not_matched")) continue;
                    eligible = true;
                    if (status != "matched") continue;
                    var scopeKey = Password.PasswordJson.Hash(new JsonArray(row["scope"].Copy(), row["domain_id"].Copy(), batch.Key.Agent));
                    var entityKey = Password.PasswordJson.Hash(new JsonArray("workstation-sigma", scopeKey, row["record_id"].Copy(),
                        row["representation_sha256"].Copy(), revision["raw_sha256"].Copy()));
                    var hit = await session.QueryAsync("""
                        insert into public.sigma_live_hits433(rule_id,event_id,occurred_at,scope_key,hour,entity_key)
                        values($1,$2,$3,$4,date_trunc('hour',transaction_timestamp(),'UTC'),$5)
                        on conflict do nothing returning event_id
                        """, ct, Guid.Parse(rule.Id), row.Number("source_event_id"), observed.At, scopeKey, entityKey);
                    matches += hit.Count;
                }
                if (eligible) evaluated++;
            }
            int unavailable = batch.Count() - evaluated;
            failures += unavailable;
            await session.QueryAsync("select public.complete_workstation_sigma608($1,$2,$3,$4,$5)", ct,
                Guid.Parse(batch.Key.Agent), Guid.Parse(batch.Key.Grant), evaluated, matches, unavailable);
        }
        return (page.Count, failures);
    }

    internal static SigmaEvent? ReadWorkstationSigmaEvent(JsonObject row)
    {
        if (row["scope"] is not JsonObject scope || scope.Text("plugin_id") != WorkstationsModule.ModuleId || row.Number("kind") != 4688
            || row.Text("channel") != "Security" || row.Text("provider") != WorkstationPolicy.Providers[0]
            || row["command_value"] is not JsonValue value) return null;
        var observed = ReadSigmaEvent(row);
        if (observed is null || observed.Fields.Number("Version") is not (1 or 2)
            || observed.Fields.Text("CommandLine") is not { } original) return null;
        if (value.TryGetValue<bool>(out var inline))
            return inline && WorkstationSigma.Complete(original) ? observed : null;
        if (original.Length != 0 || !value.TryGetValue<string>(out var command) || !WorkstationSigma.Complete(command)) return null;
        // Restore only the exact signed value at an existing, intentionally
        // emptied slot. No inference from the image, file name or parent.
        observed.Fields["CommandLine"] = command;
        observed.Unavailable.Remove("CommandLine");
        return observed;
    }
}
