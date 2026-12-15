namespace Sli.Agent.Core;

public static class DcAuthSmbSettings
{
    public const string Header = "X-SLI-DC-Auth-Smb-Management";
    public const string Capability = "dc_auth_smb_manage_v1";
    public const string AuthenticationGroup = "authentication_policies";
    public const string SmbGroup = "smb_server_audit";
    public const string Smb1 = "smb1_access_audit";
    public const string Signing = "smb_signing_audit";
    public const string NtlmConsent = "audit_dc_ntlm_traffic";
    public const string NtlmDomain = "ntlm_domain_audit";
    public const string NtlmIncoming = "ntlm_incoming_audit";
    public static readonly string[] NtlmNames = [NtlmDomain, NtlmIncoming];
    public const string Spn = "smb_spn_audit";

    public static readonly string[] ReportNames = [Smb1, Signing, Spn];
    public static readonly IReadOnlyDictionary<string, (string Setting, string Group)> Consents =
        new Dictionary<string, (string, string)>(StringComparer.Ordinal)
        {
            [NtlmConsent] = (NtlmDomain, "ntlm_dc"),
            ["audit_dc_auth_policy_channel"] = (DcCursor.AuthenticationPolicy, AuthenticationGroup),
            ["audit_dc_smb_channel"] = (DcCursor.SmbAudit, SmbGroup),
            ["audit_dc_smb1_access"] = (Smb1, SmbGroup),
            ["audit_dc_smb_signing"] = (Signing, SmbGroup),
        };

    public static bool OwnsGroup(string? group) => group is AuthenticationGroup or SmbGroup;

    public static bool CanManage(string name) => DcCursor.AuthSmbLog(name) || name is Smb1 or Signing or NtlmDomain or NtlmIncoming;

    internal static bool Selected(CollectionControl control, string name) =>
        name == NtlmIncoming ? Selected(control, NtlmDomain) :
        control.DcAuthSmbSettings.Contains(name) && control.DcAuditGroups is { } groups
        && Consents.Values.Any(option => option.Setting == name && groups.Contains(option.Group));

}
