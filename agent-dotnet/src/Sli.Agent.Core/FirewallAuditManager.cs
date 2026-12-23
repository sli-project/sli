using System.Text.Json.Nodes;
using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

// This file is separate from the original audit profile so an earlier MSI can still read its own backup.
internal sealed class FirewallAuditManager(string directory, IDurableFiles files, IWindowsAuditApi api)
{
    private string Pathname => Path.Combine(directory, "firewall-audit-consent.json");

    internal JsonObject Reconcile(AgentPolicy policy)
    {
        var rows = new JsonArray();
        var registration = policy.FirewallAuditRegistration;
        var consent = policy.FirewallAuditSelection;
        JsonObject? saved;
        try { saved = Load(); }
        catch (Exception failure) when (failure is not OperationCanceledException) { saved = null; }
        var entries = saved?["settings"] as JsonObject;
        bool registrationMatches = saved?["registration"] is null || saved["registration"]!.ToString() == registration;
        if (!registrationMatches && entries?.All(row => row.Value?["phase"]?.ToString() == "restored") == true)
        {
            entries.Clear();
            saved!["registration"] = null;
            registrationMatches = true;
        }
        foreach (var (name, setting) in FirewallAuditPlan.Requirements)
        {
            int? actual = null;
            string state;
            try
            {
                actual = Read(setting);
                var owner = Ownership(setting, out bool domainPolicy);
                bool pending = entries?[name]?["phase"]?.ToString() is not (null or "restored");
                if (entries is null) state = "unknown";
                else if (!registrationMatches) state = "registration_changed";
                else if (owner != "ok") state = owner;
                else if (domainPolicy) state = Status(actual.Value, setting.Mask) == "ok" ? "ok" : "managed_by_gpo";
                else if (!Guid.TryParseExact(registration, "D", out var id) || id == Guid.Empty || consent is null)
                    state = pending ? "restore_required" : Status(actual.Value, setting.Mask);
                else
                {
                    bool selected = consent.Contains(name);
                    if (selected && policy.Control.State != "active")
                        state = pending ? "restore_required" : Status(actual.Value, setting.Mask);
                    else
                        state = ReconcileSetting(saved!, entries, registration, name, setting, actual.Value, selected, out actual);
                }
            }
            catch (UnauthorizedAccessException) { state = "access_denied"; }
            catch (NotSupportedException) { state = "unavailable"; }
            catch (Exception failure) when (failure is not OperationCanceledException) { state = "unknown"; }
            rows.Add(new JsonObject { ["name"] = name, ["mask"] = actual,
                ["state"] = state, ["owned"] = entries is null || entries[name]?["phase"]?.ToString() is not (null or "restored") });
        }
        return new JsonObject { ["checks"] = rows };
    }

    private string ReconcileSetting(JsonObject saved, JsonObject entries, string registration, string name, AuditRequirement requirement,
        int current, bool selected, out int? actual)
    {
        actual = current;
        var entry = entries[name] as JsonObject;
        string? phase = entry?["phase"]?.ToString();
        if (phase == "conflict") return "conflict";
        if (phase == "restored" && !selected)
            return current == entry!["previous"]!.GetValue<int>() ? "restored" : Status(current, requirement.Mask);
        if (entry is null || phase == "restored")
        {
            if (!selected || Status(current, requirement.Mask) == "ok") return Status(current, requirement.Mask);
            entry = new JsonObject { ["previous"] = current, ["applied"] = current | requirement.Mask, ["phase"] = "applying" };
            saved["registration"] = registration;
            entries[name] = entry;
            Save(saved);
            phase = "applying";
        }

        int previous = entry["previous"]!.GetValue<int>();
        int applied = entry["applied"]!.GetValue<int>();
        // Filtering Platform Connection success is independently managed by ADWS.
        // This plan may only restore its failure bit.
        if (requirement == DcFirewallAudit.RejectedConnections)
        {
            previous = (previous & 2) | (current & 1);
            applied = (applied & 2) | (current & 1);
        }
        if (phase == "applied" && current != applied || current != previous && current != applied)
        {
            entry["phase"] = "conflict";
            Save(saved);
            return "conflict";
        }
        int target = selected ? applied : previous;
        if (target != current)
        {
            string transition = selected ? "applying" : "restoring";
            if (phase != transition)
            {
                entry["phase"] = transition;
                Save(saved);
            }
            var owner = Ownership(requirement, out bool domainPolicy);
            if (owner != "ok") return owner;
            if (domainPolicy) return Status(current, requirement.Mask) == "ok" ? "ok" : "managed_by_gpo";
            actual = Read(requirement);
            if (actual != current)
            {
                entry["phase"] = "conflict";
                Save(saved);
                return "conflict";
            }
            if (name == FirewallAuditPlan.ChannelSetting) api.SetDcSetting(DcFirewallAudit.Channel, current, target);
            else api.Set(new Dictionary<string, int> { [requirement.Guid] = target });
            actual = Read(requirement);
            if (actual != target)
            {
                entry["phase"] = "conflict";
                Save(saved);
                return "conflict";
            }
        }
        string finished = selected ? "applied" : "restored";
        if (phase != finished)
        {
            entry["phase"] = finished;
            Save(saved);
        }
        return finished;
    }

    private int Read(AuditRequirement setting)
    {
        int? mask = setting.Name == FirewallAuditPlan.ChannelSetting ? api.ReadDcSetting(DcFirewallAudit.Channel)
            : api.Query([setting.Guid]).TryGetValue(setting.Guid, out int result) ? result : null;
        int maximum = setting.Name == FirewallAuditPlan.ChannelSetting ? 1 : 3;
        if (mask is null || mask < 0 || mask > maximum) throw new InvalidDataException();
        return mask.Value;
    }

    private string Ownership(AuditRequirement setting, out bool domainPolicy)
    {
        domainPolicy = false;
        if (!api.IsSystem) return "access_denied";
        if (setting.Name != FirewallAuditPlan.ChannelSetting)
        {
            var domain = api.DomainAuditPolicy();
            if (domain is null) return "unknown";
            domainPolicy = domain.Value;
        }
        string owner = setting.Name == FirewallAuditPlan.ChannelSetting ? api.DcSettingOwnership(DcFirewallAudit.Channel) : api.Ownership([setting.Guid]);
        return owner is "ok" or "managed_by_gpo" or "access_denied" or "unavailable" ? owner : "unknown";
    }

    private JsonObject Load()
    {
        var data = files.ReadAll(Pathname);
        if (data is null) return new JsonObject { ["registration"] = null, ["settings"] = new JsonObject() };
        if (data.Length > 4096 || JsonNode.Parse(data) is not JsonObject saved || !JsonRead.HasExactly(saved, "registration", "settings")
            || !Guid.TryParseExact(saved["registration"]?.ToString(), "D", out var id) || id == Guid.Empty
            || saved["settings"] is not JsonObject entries) throw new InvalidDataException();
        foreach (var (name, node) in entries)
        {
            if (!FirewallAuditPlan.Requirements.TryGetValue(name, out var setting) || node is not JsonObject entry
                || !JsonRead.HasExactly(entry, "previous", "applied", "phase") || !JsonRead.TryInteger(entry["previous"], out var previous)
                || !JsonRead.TryInteger(entry["applied"], out var applied)
                || previous < 0 || applied > (name == FirewallAuditPlan.ChannelSetting ? 1 : 3)
                || previous == applied || (previous | setting.Mask) != applied
                || entry["phase"]?.ToString() is not ("applying" or "applied" or "restoring" or "restored" or "conflict"))
                throw new InvalidDataException();
        }
        return saved;
    }

    private void Save(JsonObject saved) => files.WriteAtomic(Pathname, CanonicalJson.ToBytes(saved));
    private static string Status(int actual, int target) => (actual & target) == target ? "ok" : "missing";
}
