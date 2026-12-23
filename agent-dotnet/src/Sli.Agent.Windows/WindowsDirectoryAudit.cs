using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json.Nodes;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

public sealed partial class WindowsAuditApi : IBackupKeyAuditDiagnostics
{
    private string? _backupKeyError;
    void IBackupKeyAuditDiagnostics.RecordBackupKeyError(string? error) => _backupKeyError = error;
    internal string? BackupKeyError => _backupKeyError;

    private sealed record DirectoryMask(string Domain, string Identity, string Sddl, int Mask, Guid SecretClass);
    private readonly Dictionary<string, DirectoryMask> _observed = [];

    private static GenericAce[] Rules(string name, Guid secretClass)
    {
        const AceFlags success = AceFlags.SuccessfulAccess;
        if (name == DcAuditPlan.DpapiBackupKey)
        {
            if (secretClass == Guid.Empty) throw new InvalidDataException();
            return [new ObjectAce(success | AceFlags.ContainerInherit | AceFlags.InheritOnly,
                AceQualifier.SystemAudit, 0x110, new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                ObjectAceFlags.InheritedObjectAceTypePresent, Guid.Empty, secretClass, false, null)];
        }
        // An inherited entry is distinct from the direct entry on an existing key.
        if (DcAuditPlan.IsBackupKeyObject(name))
            return [new CommonAce(success, AceQualifier.SystemAudit, 0x110,
                new SecurityIdentifier(WellKnownSidType.WorldSid, null), false, null)];
        if (name == DcAuditPlan.CertificateTemplates)
        {
            // Audit the container and restrict inheritance to pKICertificateTemplate.
            const int templateRights = 0x20 | 0x10000 | 0x40 | 0x1 | 0x2;
            return [new ObjectAce(success | AceFlags.ContainerInherit, AceQualifier.SystemAudit, templateRights,
                new SecurityIdentifier(WellKnownSidType.WorldSid, null), ObjectAceFlags.InheritedObjectAceTypePresent,
                Guid.Empty, new Guid("e5209ca2-3bba-11d2-90cc-00c04fd91ab1"), false, null)];
        }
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

    // Only the exact explicit rule participates in the rollback journal.
    public bool InheritedBackupKeyAudit(string name) =>
        DcAuditPlan.IsBackupKeyObject(name) && CoversBackupKey(_observed[name].Sddl);

    internal static bool CoversBackupKey(string sddl) =>
        new RawSecurityDescriptor(sddl).SystemAcl?.OfType<QualifiedAce>().Any(ace =>
            ace.IsInherited && !ace.IsCallback && ace.AceQualifier == AceQualifier.SystemAudit
            && (ace.AceFlags & (AceFlags.SuccessfulAccess | AceFlags.InheritOnly)) == AceFlags.SuccessfulAccess
            && (ace.AccessMask & 0x110) == 0x110 && ace.SecurityIdentifier.IsWellKnown(WellKnownSidType.WorldSid)
            // InheritedObjectType filters propagation. ObjectType restricts rights on this key.
            && (ace is not ObjectAce obj || !obj.ObjectAceFlags.HasFlag(ObjectAceFlags.ObjectAceTypePresent))) == true;

    internal static int DirectoryAuditMask(string name, string sddl, Guid secretClass = default)
    {
        var acl = new RawSecurityDescriptor(sddl).SystemAcl;
        var rules = Rules(name, secretClass);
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

    internal static string WithDirectoryMask(string name, string sddl, int mask, Guid secretClass = default)
    {
        var rules = Rules(name, secretClass);
        if (mask < 0 || mask >= 1 << rules.Length) throw new InvalidDataException();
        int current = DirectoryAuditMask(name, sddl, secretClass);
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

    internal Func<JsonObject, JsonObject> DirectoryRequest { get; init; } = DomainRootRequest;

    public Guid[] BackupKeyObjects() =>
        DirectoryRequest(new JsonObject { ["listBackupKeys"] = true })["objects"]!.AsArray()
            .Select(id => Guid.ParseExact(id!.ToString(), "D")).ToArray();

    private static string? BackupKeyId(string name) =>
        DcAuditPlan.IsBackupKeyObject(name) ? name[(DcAuditPlan.DpapiBackupKey.Length + 1)..] : null;

    private int ReadDirectorySetting(string name)
    {
        var data = DirectoryRequest(new JsonObject { ["templateContainer"] = name == DcAuditPlan.CertificateTemplates, ["backupKey"] = BackupKeyId(name),
            ["systemContainer"] = name == DcAuditPlan.DpapiBackupKey, ["policyContainer"] = name == DcAuditPlan.GpoChildren });
        string identity = Guid.Parse(data["identity"]!.ToString()).ToString("D");
        if (BackupKeyId(name) is { } key && key != identity) throw new InvalidDataException();
        string sddl = data["sddl"]!.ToString();
        Guid secretClass = name == DcAuditPlan.DpapiBackupKey ? Guid.ParseExact(data["secretClass"]!.ToString(), "D") : Guid.Empty;
        int mask = DirectoryAuditMask(name, sddl, secretClass);
        _observed[name] = new DirectoryMask(data["domain"]!.ToString(), identity, sddl, mask, secretClass);
        return mask;
    }

    public string DcSettingIdentity(string name) =>
        DcAuditPlan.IsBackupKeySetting(name) || name is DcAuditPlan.GpoChildren or DcAuditPlan.ReplicationRights or DcAuditPlan.CertificateTemplates ? _observed[name].Identity : name;

    private void WriteDirectorySetting(string name, int? expected, int? value)
    {
        var snapshot = _observed[name];
        if (snapshot.Mask != expected || value is null) throw new InvalidDataException();
        var next = WithDirectoryMask(name, snapshot.Sddl, value.Value, snapshot.SecretClass);
        DirectoryRequest(new JsonObject {
            ["templateContainer"] = name == DcAuditPlan.CertificateTemplates, ["backupKey"] = BackupKeyId(name),
            ["systemContainer"] = name == DcAuditPlan.DpapiBackupKey, ["policyContainer"] = name == DcAuditPlan.GpoChildren, ["domain"] = snapshot.Domain,
            ["secretClass"] = snapshot.SecretClass.ToString("D"), ["identity"] = snapshot.Identity, ["expected"] = snapshot.Sddl, ["sddl"] = next
        });
    }
}
