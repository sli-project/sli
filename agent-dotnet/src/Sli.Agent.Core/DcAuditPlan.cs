using Sli.Agent.Protocol;

namespace Sli.Agent.Core;

public sealed record DcAuditGroup(string[] Channels, int[] EventIds, AuditRequirement[] Requirements)
{
    // Reading existing events does not grant permission to manage the Windows log.
    public string[] AuditChannels { get; init; } = Channels;
}

// This catalog is shared by policy preview, application and readback. It is
// separate from the legacy profile so updating an MSI never expands consent.
public static class DcAuditPlan
{
    // The server selects these at enrollment and reconciliation. The MSI never
    // appends them to a received plan, including a deliberately reduced one.
    public static readonly IReadOnlyList<string> CoreGroups = Array.AsReadOnly<string>(
        ["logons", "accounts", "directory_changes", "group_policy", "replication", "policy_changes", "scheduled_tasks", "processes", Shares]);

    public const string Shares = "share_changes";
    public static readonly int[] ShareIds = [5142, 5143, 5144];

    public const string Adws = "adws_connections";
    public const string AdwsConsent = "audit_adws_connections";
    public const string PrintHeader = "X-SLI-DC-PrintService";
    public const string PrintCapability = "dc_print_service_v1";
    public static readonly int[] PrintIds = [316, 808];
    public const string AdwsHeader = "X-SLI-DC-ADWS";
    public const string AdwsCapability = "dc_adws_v1";
    public const string SupportHeader = "X-SLI-DC-Audit-Plan";
    public const string AuthSmbHeader = "X-SLI-DC-Auth-Smb-Audit";
    public const string AuthSmbCapability = "dc_auth_smb_v1";
    public const string NtlmHeader = "X-SLI-DC-NTLM";
    public const string NetlogonHeader = "X-SLI-DC-Netlogon-5827-5831";
    public static readonly int[] NetlogonEvents = [5827,5828,5829,5830,5831];
    public const string NtlmAuditHeader = "X-SLI-DC-NTLM-8001-8004";
    public const string ChannelsHeader = "X-SLI-DC-Optional-Logs";
    public const string PowerShell = "Microsoft-Windows-PowerShell/Operational";
    public const string Scheduler = "Microsoft-Windows-TaskScheduler/Operational";
    public const string DirectoryService = "Directory Service";
    public const string DnsServer = "DNS Server";
    // EvtChannelConfigEnabled excludes Application, System and Security. A role
    // channel may still be absent or refused by the local Windows Event Log API.
    public const int MaxManagedChannels = 8;
    public static bool CanEnableWindowsChannel(string? channel) =>
        channel is PowerShell or Scheduler or DirectoryService or DnsServer or DcCursor.DfsReplication || DcCursor.NineChannelLog(channel) || channel == DcCursor.Ntlm;
    public const string ScriptBlock = "powershell_script_block";
    public const string ModuleLogging = "powershell_module_logging";
    public const string GpoChildren = "gpo_children_sacl";
    public const string CertificateTemplates = "certificate_templates_sacl";
    public const string TemplateConsent = "audit_certificate_templates_sacl";
    public static bool TemplateStep(string? step) => step is "journal" or "bind" or "SACL read" or "SACL write"
        or "privilege" or "helper start" or "helper exit";
    public const string TemplateHeader = "X-SLI-DC-Certificate-Templates";
    public const string TemplateCapability = "dc_certificate_templates_v1";
    public const string DpapiBackupKey = "dpapi_backup_key_sacl";
    public const string BackupKeyConsent = "audit_dpapi_backup_key_sacl";
    public const string BackupKeyHeader = "X-SLI-DC-DPAPI-Backup-Key";
    public const string BackupKeyCapability = "dc_dpapi_backup_key_v1";
    public static bool IsBackupKeySetting(string name) => name == DpapiBackupKey || IsBackupKeyObject(name);
    public static bool IsBackupKeyObject(string name) => name.StartsWith(DpapiBackupKey + "/", StringComparison.Ordinal)
        && Guid.TryParseExact(name.AsSpan(DpapiBackupKey.Length + 1), "D", out _);
    public const string ReplicationRights = "replication_rights_sacl";
    public static readonly string[] SettingNames = [.. DcCursor.DfsChannels, ScriptBlock, ModuleLogging, GpoChildren, ReplicationRights];
    public static readonly string[] ExtendedSettingNames = [.. SettingNames, DcCursor.Laps, DcCursor.DnsAudit];

    public static readonly string[] NtlmSettingNames = [.. ExtendedSettingNames, DcCursor.Ntlm];
    public static readonly string[] AuthSmbSettingNames = [DcCursor.AuthenticationPolicy, DcCursor.SmbAudit];
    public static readonly int[] AuthenticationPolicyEvents = [105, 106, 305, 306];
    public static readonly int[] SmbAuditEvents = [3000, 3021, 3024, 3025, 3026, 3027];
    // 106 is also a supported Task Scheduler ID in earlier catalogs.
    public static readonly int[] AuthSmbNewIds = [105, 305, 306, .. SmbAuditEvents];
    public static readonly int[] NtlmAuditEvents = [8001, 8002, 8003, 8004];
    public static readonly int[] NtlmEvents = [4022, 4023, 4030, 4031, 4032, 4033, .. NtlmAuditEvents];

    private static AuditRequirement Item(string name, string suffix, int mask, int[]? detections = null, bool changes = false)
        => new(name, $"0cce{suffix}-69ae-11d9-bed3-505054503030", mask, detections, changes);

    private static readonly AuditRequirement DirectoryChanges = Item("directory_service_changes", "923c", 1, changes:true);

    public static readonly IReadOnlyDictionary<string, DcAuditGroup> Groups = new Dictionary<string, DcAuditGroup>(StringComparer.Ordinal)
    {
        ["logons"] = new(["Security"], [4624,4625,4634,4647,4648,4672,4768,4769,4770,4771,4776],
            [Item("logon","9215",3,[1,2,3]), Item("logoff","9216",1), Item("special_logon","921b",1),
             Item("kerberos_authentication_service","9242",3,[1,2,5]),
             Item("kerberos_service_ticket_operations","9240",3,[4]), Item("credential_validation","923f",3,[1,2])]),
        ["accounts"] = new(["Security"], [4720,4722,4723,4724,4725,4726,4727,4728,4729,4730,4731,4732,4733,4734,
            4735,4737,4738,4740,4741,4742,4743,4754,4755,4756,4757,4758,4764,4765,4766,4767,4781,4794],
            [Item("user_account_management","9235",3,[1],true), Item("security_group_management","9237",1,[6]),
             Item("computer_account_management","9236",1,changes:true), Item("other_account_management","923a",3)]),
        [Shares] = new(["Security"], ShareIds, [Item("file_share", "9224", 1)]),
        ["directory_changes"] = new(["Security"], [4662,5136,5137,5141],
            [DirectoryChanges, Item("directory_service_access","923b",1)]),
        ["replication"] = new(["Security",DirectoryService], [1988,2042,2087,2088,2095,4930],
            [Item("detailed_directory_service_replication","923e",3)]),
        ["policy_changes"] = new(["Security","System"], [104,1102,1104,1108,4608,4612,4616,4621,4704,4705,4706,4707,
            4713,4716,4719,4739,4865,4866,4867,4906,4907,4912, .. NetlogonEvents],
            [Item("security_state_change","9210",1), Item("system_integrity","9212",3),
             Item("audit_policy_change","922f",1,[8]), Item("authentication_policy_change","9230",1),
             Item("authorization_policy_change","9231",1)]),
        ["scheduled_tasks"] = new(["Security",Scheduler], [100,101,102,106,107,108,110,118,119,129,140,142,200,201,
            301,310,311,314,317,318,319,324,325,329,332,706,709,4698,4699,4700,4701,4702],
            [Item("other_object_access","9227",1,[10])]),
        ["processes"] = new(["Security","System",PowerShell], [4104,4688,4689,4697,7036,7040,7045],
            [Item("process_creation","922b",1), Item("process_termination","922c",1), Item("security_system_extension","9211",1)])
            { AuditChannels = ["Security","System"] },
        ["powershell"] = new([PowerShell], [4100,4103,4104,40961,40962,53504], []),
        ["dns"] = new([DnsServer], [4016,5504], []),
        ["dfsr"] = new([DcCursor.DfsReplication], [2213,4012,4602,4604], []),
        ["ntlm_dc"] = new([DcCursor.Ntlm], NtlmEvents, []),
        ["authentication_policies"] = new([DcCursor.AuthenticationPolicy], AuthenticationPolicyEvents, []),
        ["smb_server_audit"] = new([DcCursor.SmbAudit], SmbAuditEvents, []),
        ["dc_laps"] = new([DcCursor.Laps], [10031,10043,10044], []),
        ["dns_records"] = new([DcCursor.DnsAudit], [513,514,515,516,517,518,519,520], []),
        [HostIntegrityAudit.Boot] = new(["Security"], [4826], []),
        [HostIntegrityAudit.Integrity] = new(["Security"], [5038], [HostIntegrityAudit.IntegrityRequirement]),
        [HostIntegrityAudit.Devices] = new(["Security"], [6423, 6424], [HostIntegrityAudit.DeviceRequirement]),
        [CertificateTemplates] = new(["Security"], [5136, 5137, 5141], [DirectoryChanges]),
        [DpapiBackupKey] = new(["Security"], [4662], [Item("directory_service_access", "923b", 1)]),
        [Adws] = new(["Security"], [5156], [Item("filtering_platform_connection", "9226", 1)]),
        [DcDpapiAudit.Group] = new([DcDpapiAudit.Channel], DcDpapiAudit.EventIds, [Item("dpapi_activity", "922d", 3)]),
        [DcLdapAudit.Group] = new([DcLdapAudit.Channel], DcLdapAudit.EventIds, []),
        [DcKerberosCertificateAudit.Group] = new([DcKerberosCertificateAudit.Channel], DcKerberosCertificateAudit.EventIds, []),
        [DcFirewallAudit.Policy] = new(["Security"], DcFirewallAudit.PolicyIds, [DcFirewallAudit.Rules, DcFirewallAudit.PolicyErrors]),
        [DcFirewallAudit.Blocks] = new(["Security"], DcFirewallAudit.BlockIds, [DcFirewallAudit.RejectedConnections]),
        [DcFirewallAudit.Operational] = new([DcFirewallAudit.Channel], DcFirewallAudit.OperationalIds, []),
        ["group_policy"] = new(["Security","System"], [5136,5137,5141,6144,6145,1058],
            [DirectoryChanges, Item("other_policy_change","9234",3)])
    };

    private static IEnumerable<DcAuditGroup> Selected(IEnumerable<string> groups)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (string key in groups)
            if (!Groups.ContainsKey(key) || !keys.Add(key)) throw new AgentException("agent_collection_policy_invalid");
        return Groups.Where(g => keys.Contains(g.Key)).Select(g => g.Value);
    }

    public static AuditRequirement[] Requirements(IEnumerable<string> groups) =>
        MergeRequirements(Selected(groups).SelectMany(group => group.Requirements));

    public static AuditRequirement[] MergeRequirements(IEnumerable<AuditRequirement> requirements) =>
        requirements.GroupBy(item => item.Guid)
            .Select(items => items.First() with { Mask = items.Aggregate(0, (mask, item) => mask | item.Mask) }).ToArray();

    public static string[] Channels(IEnumerable<string> groups) =>
        Selected(groups).SelectMany(group => group.AuditChannels).Distinct().ToArray();

    public static string[] CollectionChannels(IEnumerable<string> groups) =>
        Selected(groups).SelectMany(group => group.Channels).Distinct().ToArray();

    public static int[] EventIds(IEnumerable<string> groups) =>
        Selected(groups).SelectMany(group => group.EventIds).Distinct().Order().ToArray();

    public static bool IsCollectionOnly(string group) => group is DcLdapAudit.Group or DcKerberosCertificateAudit.Group or HostIntegrityAudit.Boot
        || DcFirewallAudit.Group(group);
    public static readonly int[] ExplicitEventIds = [5156, .. PrintIds, .. DcLdapAudit.EventIds, .. DcKerberosCertificateAudit.EventIds,
        .. DcDpapiAudit.EventIds, .. HostIntegrityAudit.EventIds, .. DcFirewallAudit.EventIds];
}
