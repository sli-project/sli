using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// A one-shot, compare-and-set change. Never adopt an already enabled journal.
// Ambiguous outcomes (including a crash between the write and verified readback) require review.
internal sealed class AppControlLogManager(string directory, IDurableFiles files, WorkstationAppControl.IJournal journal)
{
    internal string Reconcile(WorkstationAppControl.Log log, WorkstationAppControl.Check check,
        string agent, string source, string? lease, string command)
    {
        var path = Path.Combine(directory, $"app-control-{log.Key}.json");
        var saved = files.ReadAll(path);
        string phase = "none";
        void Store(string next) => files.WriteAtomic(path, CanonicalJson.ToBytes(new JsonObject
        {
            ["agent"] = agent, ["source"] = source, ["channel"] = log.Channel, ["lease"] = lease, ["phase"] = next,
        }));
        if (saved is not null)
        {
            if (saved.Length > 1024 || JsonNode.Parse(saved) is not JsonObject entry
                || !JsonRead.HasExactly(entry, "agent", "source", "channel", "lease", "phase")
                || entry["channel"]?.ToString() != log.Channel || !WorkstationAppControl.Uuid(entry["lease"], out _)
                || !JsonRead.TryString(entry["phase"], out phase)
                || phase is not ("enabling" or "applied" or "restoring" or "restored" or "conflict")) return "conflict";
            if (phase == "restored" && (entry["lease"]!.ToString() != lease || check.Enabled)) phase = "none";
            if (phase != "none" && (entry["agent"]?.ToString() != agent || entry["source"]?.ToString() != source
                || entry["lease"]!.ToString() != lease)) return "conflict";
            if (phase == "conflict") return phase;
            if (phase == "restoring" && !check.Enabled) { Store("restored"); return "restored"; }
            if (phase is "restoring" or "enabling" || phase == "applied" && !check.Enabled)
            {
                Store("conflict");
                return "conflict";
            }
        }
        if (check.Owner != "ok" || lease is null || command is not ("enable" or "restore")) return phase;
        bool enable = command == "enable";
        if (enable ? phase != "none" || check.Enabled : phase != "applied" || !check.Enabled) return phase;

        var fresh = journal.Inspect(log);
        if (fresh.Owner != "ok" || check.Enabled != fresh.Enabled
            || enable && (!fresh.Supported.SequenceEqual(check.Supported) || fresh.EnhancedLogging != check.EnhancedLogging
                || fresh.Version != check.Version))
            return "conflict";
        Store(enable ? "enabling" : "restoring");
        journal.Change(log, check.Enabled, enable, check.Version);
        string outcome = journal.Inspect(log).Enabled != enable ? "conflict" : enable ? "applied" : "restored";
        Store(outcome);
        return outcome;
    }
}
