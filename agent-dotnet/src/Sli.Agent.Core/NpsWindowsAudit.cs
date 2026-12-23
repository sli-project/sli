using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public sealed class NpsWindowsAudit(string stateDirectory, IDurableFiles files, IWindowsAuditApi api, Func<string> serviceState)
{
    public const string Header = "X-SLI-NPS-Audit-Plan";
    public const string Capability = "nps_audit_report_v1";
    public const string Consent = "nps_audit_manage";
    public const string Subcategory = "0cce9243-69ae-11d9-bed3-505054503030";
    public static readonly int[] EventIds = [6272, 6273];
    private const int RequiredMask = 3;
    private static readonly string[] Scope = [Subcategory];

    public JsonObject? Reconcile(Guid registration, bool observe, bool manage, DateTimeOffset now)
    {
        string path = Path.Combine(stateDirectory, $"nps-audit-{registration:D}.json");
        JsonObject? journal = null;
        int? mask = null;
        string service = "unknown", state = "unknown";
        string? policyName = null;
        try
        {
            var stored = files.ReadAll(path);
            if (!observe && stored is null) return null;
            if (stored is not null)
            {
                if (stored.Length > 1024 || JsonNode.Parse(stored) is not JsonObject saved
                    || !JsonRead.HasExactly(saved, "previous", "phase", "enabled_at")
                    || !JsonRead.TryInteger(saved["previous"], out var previous) || previous < 0 || previous >= RequiredMask
                    || saved["phase"]?.ToString() is not ("pending" or "confirmed" or "restoring" or "restored" or "conflict")
                    || saved["enabled_at"] is not null && !Iso8601.TryParseUtc(saved["enabled_at"]?.ToString(), out _))
                    throw new AgentException("agent_audit_state_invalid");
                journal = saved;
            }
            service = ReadService();
            if (observe || journal?["phase"]?.ToString() is not (null or "restored")) ReconcileMask();
        }
        catch (UnauthorizedAccessException) { state = "access_denied"; }
        catch (Exception error) when (error is not OperationCanceledException) { state = "unknown"; }
        if (!observe) return null;
        return new()
        {
            ["service"] = service, ["state"] = state, ["actual_mask"] = mask,
            ["original_mask"] = journal?["previous"]?.DeepClone(), ["policy_name"] = policyName,
            ["enabled_at"] = state == "ok" && journal?["phase"]?.ToString() == "confirmed" ? journal["enabled_at"]?.DeepClone() : null,
        };

        string ReadService()
        {
            var value = serviceState();
            return value is "running" or "stopped" or "missing" ? value : "unknown";
        }
        void Save() => files.WriteAtomic(path, CanonicalJson.ToBytes(journal!));
        int Read() => api.Query(Scope).TryGetValue(Subcategory, out int value) && value is >= 0 and <= RequiredMask
            ? value : throw new AgentException("agent_audit_readback_failed");

        bool CanChangeMask()
        {
            string ownership = api.Ownership(Scope);
            policyName = api.PolicyNames(Scope).GetValueOrDefault(Subcategory);
            var domain = api.DomainAuditPolicy();
            if (domain == false && ownership == "ok") return true;
            if (ownership == "managed_by_gpo") state = ownership;
            else if (domain == true && ownership == "ok") state = mask == RequiredMask ? "ok" : "managed_by_gpo";
            return false;
        }

        void ReconcileMask()
        {
            if (!api.IsSystem) { state = "access_denied"; return; }
            mask = Read();
            if (!CanChangeMask()) return;
            string? phase = journal?["phase"]?.ToString();
            int? previous = journal?["previous"]?.GetValue<int>();
            if (phase == "restored" && !manage) { state = mask == previous ? "restored" : "conflict"; return; }
            if (phase == "conflict" || phase == "confirmed" && mask != RequiredMask
                || phase is ("pending" or "restoring") && mask != RequiredMask && mask != previous)
            {
                journal!["phase"] = "conflict";
                Save();
                state = "conflict";
                return;
            }
            if (!manage && journal is null || manage && service != "running")
            {
                state = mask == RequiredMask ? "ok" : "missing";
                return;
            }
            bool starting = manage && phase is (null or "restored");
            if (starting && mask == RequiredMask) { state = "ok"; return; }
            int target = manage ? RequiredMask : previous!.Value;
            if (mask != target)
            {
                if (manage && serviceState() != "running") return;
                var expected = mask;
                mask = Read();
                if (!CanChangeMask() || mask != expected) return;
                var before = journal?.DeepClone().AsObject();
                if (starting) journal = new JsonObject { ["previous"] = mask, ["enabled_at"] = null };
                journal!["phase"] = manage ? "pending" : "restoring";
                Save();
                bool ready = false;
                try
                {
                    bool wasRunning = service == "running";
                    service = ReadService();
                    mask = Read();
                    if (!CanChangeMask()) return;
                    if (mask != expected || (manage || wasRunning) && service != "running")
                    {
                        state = mask == RequiredMask ? "ok" : "missing";
                        return;
                    }
                    ready = true;
                }
                finally
                {
                    if (!ready)
                    {
                        journal = before;
                        if (journal is null) files.Delete(path);
                        else Save();
                    }
                }
                api.Set(new Dictionary<string, int> { [Subcategory] = target });
                mask = Read();
                if (mask != target || api.DomainAuditPolicy() != false || api.Ownership(Scope) != "ok")
                {
                    journal!["phase"] = "conflict";
                    Save();
                    state = "conflict";
                    return;
                }
            }
            if (!manage || phase != "confirmed")
            {
                journal!["phase"] = manage ? "confirmed" : "restored";
                journal["enabled_at"] = manage ? Iso8601.Format(now) : null;
                Save();
            }
            state = manage ? "ok" : "restored";
        }
    }
}
