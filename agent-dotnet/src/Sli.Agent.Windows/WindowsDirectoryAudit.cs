using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

public sealed partial class WindowsAuditApi
{
    private sealed record DirectoryMask(string Domain, string Identity, string Sddl, int Mask);
    private readonly Dictionary<string, DirectoryMask> _observed = [];

    private static ObjectAce[] Rules(string name)
    {
        const AceFlags success = AceFlags.SuccessfulAccess;
        var principal = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        // groupPolicyContainer schemaIDGUID, never the policy object's GUID.
        var gpc = new Guid("f30e3bc2-9ff0-11d1-b603-0000f80367c1");
        if (name == DcAuditPlan.GpoChildren)
            return [
                // CREATE_CHILD for GPCs on CN=Policies,CN=System only.
                new ObjectAce(success, AceQualifier.SystemAudit, 1, principal,
                    ObjectAceFlags.ObjectAceTypePresent, gpc, Guid.Empty, false, null),
                // DELETE on immediate GPC children. No audit on the parent or other classes.
                new ObjectAce(success | AceFlags.ContainerInherit | AceFlags.InheritOnly | AceFlags.NoPropagateInherit,
                    AceQualifier.SystemAudit, 0x10000, principal,
                    ObjectAceFlags.InheritedObjectAceTypePresent, Guid.Empty, gpc, false, null)
            ];
        if (name != DcAuditPlan.ReplicationRights) throw new NotSupportedException();
        Guid[] rights = [
            new("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"),
            new("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
            new("89e95b76-444d-4c62-991a-0facbeda640c")
        ];
        // Successful control access at the domain root. These are audit ACEs
        // only. No DACL or owner is read, written or granted.
        return rights.Select(id => new ObjectAce(success, AceQualifier.SystemAudit, 0x100, principal,
            ObjectAceFlags.ObjectAceTypePresent, id, Guid.Empty, false, null)).ToArray();
    }

    internal static int DirectoryAuditMask(string name, string sddl)
    {
        var acl = new RawSecurityDescriptor(sddl).SystemAcl;
        var rules = Rules(name);
        if (acl is null) return 0;
        int mask = 0;
        for (int i = 0; i < rules.Length; i++)
        {
            int count = acl.Cast<GenericAce>().Count(ace => ace.Equals(rules[i]));
            if (count > 1) throw new InvalidDataException("agent_audit_duplicate_entry");
            if (count == 1) mask |= 1 << i;
        }
        return mask;
    }

    internal static string WithDirectoryMask(string name, string sddl, int mask)
    {
        var rules = Rules(name);
        if (mask < 0 || mask >= 1 << rules.Length) throw new InvalidDataException();
        int current = DirectoryAuditMask(name, sddl);
        if (mask == current) return sddl;
        var descriptor = new RawSecurityDescriptor(sddl);
        var old = descriptor.SystemAcl;
        var explicitEntries = new List<GenericAce>();
        var inherited = new List<GenericAce>();
        foreach (var entry in old?.Cast<GenericAce>() ?? [])
        {
            int index = Array.FindIndex(rules, rule => rule.Equals(entry));
            if (index >= 0 && (mask & (1 << index)) == 0) continue;
            (entry.IsInherited ? inherited : explicitEntries).Add(entry);
        }
        for (int i = 0; i < rules.Length; i++)
            if (((mask & ~current) & (1 << i)) != 0) explicitEntries.Add(rules[i]);
        var result = new RawAcl(GenericAcl.AclRevisionDS, explicitEntries.Count + inherited.Count);
        foreach (var entry in explicitEntries.Concat(inherited)) result.InsertAce(result.Count, entry);
        descriptor.SystemAcl = result;
        descriptor.SetFlags(descriptor.ControlFlags | ControlFlags.SystemAclPresent);
        return descriptor.GetSddlForm(AccessControlSections.Audit);
    }

    private int ReadDirectorySetting(string name)
    {
        var data = DomainRootRequest(new JsonObject { ["policyContainer"] = name == DcAuditPlan.GpoChildren });
        string identity = Guid.Parse(data["identity"]!.ToString()).ToString("D");
        string sddl = data["sddl"]!.ToString();
        int mask = DirectoryAuditMask(name, sddl);
        _observed[name] = new DirectoryMask(data["domain"]!.ToString(), identity, sddl, mask);
        return mask;
    }

    public string DcSettingIdentity(string name) =>
        name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights ? _observed[name].Identity : name;

    private void WriteDirectorySetting(string name, int? expected, int? value)
    {
        var snapshot = _observed[name];
        if (snapshot.Mask != expected || value is null) throw new InvalidDataException();
        var next = WithDirectoryMask(name, snapshot.Sddl, value.Value);
        DomainRootRequest(new JsonObject {
            ["policyContainer"] = name == DcAuditPlan.GpoChildren, ["domain"] = snapshot.Domain,
            ["identity"] = snapshot.Identity, ["expected"] = snapshot.Sddl, ["sddl"] = next
        });
    }
}
