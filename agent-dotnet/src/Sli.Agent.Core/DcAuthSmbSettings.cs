namespace Sli.Agent.Core;

public static class DcAuthSmbSettings
{
    public const string Header = "X-SLI-DC-Auth-Smb-Management";
    public const string Capability = "dc_auth_smb_manage_v1";
    public const string AuthenticationGroup = "authentication_policies";
    public const string SmbGroup = "smb_server_audit";
    public const string Smb1 = "smb1_access_audit";
    public const string Signing = "smb_signing_audit";
    public const string Spn = "smb_spn_audit";

    public static readonly string[] ReportNames = [Smb1, Signing, Spn];
    public static readonly IReadOnlyDictionary<string, (string Setting, string Group)> Consents =
        new Dictionary<string, (string, string)>(StringComparer.Ordinal)
        {
            ["audit_dc_auth_policy_channel"] = (DcCursor.AuthenticationPolicy, AuthenticationGroup),
            ["audit_dc_smb_channel"] = (DcCursor.SmbAudit, SmbGroup),
            ["audit_dc_smb1_access"] = (Smb1, SmbGroup),
            ["audit_dc_smb_signing"] = (Signing, SmbGroup),
        };

    public static bool OwnsGroup(string? group) => group is AuthenticationGroup or SmbGroup;

    public static bool CanManage(string name) => DcCursor.AuthSmbLog(name) || name is Smb1 or Signing;

    internal static bool Selected(CollectionControl control, string name) =>
        control.DcAuthSmbSettings.Contains(name) && control.DcAuditGroups is { } groups
        && Consents.Values.Any(option => option.Setting == name && groups.Contains(option.Group));

}
