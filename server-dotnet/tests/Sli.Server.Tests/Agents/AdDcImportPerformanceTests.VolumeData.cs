using System.Globalization;
using Sli.Agent.Core;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    private static readonly (int Kind, int Count)[] VolumeMix =
    [
        (4776, 375124), (4625, 375114), (4688, 33567), (4624, 13589),
        (4672, 6940), (4769, 1795), (4648, 1684), (4768, 1113), (7036, 556), (4689, 100)
    ];
    private const int VolumeWrongPasswords = 6900;
    private const int VolumeUnknownNames = 34661;
    private const int VolumeAccounts = 755;
    private const string VolumeSearchAccount = "volume-unknown-00000";
    private const string VolumeSearchAddress = "192.0.2.1";
    private const string VolumeBruteAddress = "203.0.113.240";
    private const string VolumeSprayAddress = "203.0.113.241";
    private static readonly int VolumeDayCount = VolumeMix.Sum(row => row.Count);

    internal sealed record VolumeEvent(int Kind, DateTimeOffset At, string Account, string Address = "",
        string Workstation = "", int AccountId = 0)
    {
        internal string Channel => Kind == 7036 ? "System" : "Security";

        internal string Xml(long record)
        {
            static string Data(string name, string value) => $"<Data Name='{name}'>{value}</Data>";
            string sid = AccountId == 0 ? "S-1-0-0" : $"S-1-5-21-100000001-200000002-300000003-{1000 + AccountId}";
            string target = Data("TargetUserName", Account) + Data("TargetDomainName", "example.test") + Data("TargetUserSid", sid);
            string subject = Data("SubjectUserName", Account) + Data("SubjectDomainName", "example.test")
                + Data("SubjectUserSid", sid) + Data("SubjectLogonId", "0x200");
            string passwordStatus = AccountId == 0 ? "0xc0000064" : "0xc000006a";
            string logon = Data("LogonType", "3") + Data("AuthenticationPackageName", "NTLM") + Data("IpAddress", Address)
                + Data("IpPort", (49152 + record % 16000).ToString(CultureInfo.InvariantCulture));
            string fields = Kind switch
            {
                4625 => target + logon + Data("Status", "0xc000006d") + Data("SubStatus", passwordStatus),
                4776 => Data("PackageName", "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0") + Data("TargetUserName", Account)
                    + Data("Workstation", Workstation) + Data("Status", passwordStatus)
                    + (Address.Length == 0 ? "" : Data("IpAddress", Address)),
                4771 => target + Data("Status", "0x6") + Data("IpAddress", Address) + Data("ServiceName", "krbtgt"),
                4624 => target + logon + Data("TargetLogonId", "0x200"),
                4688 => subject + Data("NewProcessName", @"C:\Windows\System32\svchost.exe") + Data("NewProcessId", "0x800"),
                4689 => subject + Data("ProcessName", @"C:\Windows\System32\svchost.exe") + Data("ProcessId", "0x800"),
                4672 => subject + Data("PrivilegeList", "SeChangeNotifyPrivilege"),
                4648 => subject + target + Data("TargetServerName", Source) + Data("IpAddress", Address),
                4768 or 4769 => target + Data("Status", "0x0") + Data("IpAddress", Address)
                    + Data("TicketEncryptionType", "0x12") + Data("ServiceName", "krbtgt"),
                7036 => Data("param1", "Synthetic service") + Data("param2", "running"),
                _ => throw new InvalidOperationException("Unsupported volume event")
            };
            string provider = Kind == 7036 ? "Service Control Manager" : "Microsoft-Windows-Security-Auditing";
            string keywords = Kind is 4625 or 4776 ? "<Keywords>0x8010000000000000</Keywords>" : "";
            return FormattableString.Invariant($"""
                <Event xmlns='{EventXml.Namespace}'><System><Provider Name='{provider}'/><EventID>{Kind}</EventID><EventRecordID>{record}</EventRecordID><TimeCreated SystemTime='{At.UtcDateTime:yyyy-MM-ddTHH:mm:ss.ffffffZ}'/><Channel>{Channel}</Channel><Computer>{Source}</Computer>{keywords}</System><EventData>{fields}</EventData></Event>
                """);
        }
    }

    private static List<VolumeEvent> VolumeDay(DateTimeOffset start, Random random, int hours)
    {
        var kinds = VolumeMix.SelectMany(row => Enumerable.Repeat(row.Kind, row.Count)).ToArray();
        random.Shuffle(kinds);
        int failed = 0, unknown = 0;
        var events = new List<VolumeEvent>(kinds.Length * hours / 24);
        var cutoff = start.AddHours(24 - hours);
        for (int i = 0; i < kinds.Length; i++)
        {
            int kind = kinds[i];
            var at = start.AddTicks(TimeSpan.TicksPerDay * i / kinds.Length);
            int account = i % VolumeAccounts + 1;
            VolumeEvent item;
            if (kind is 4625 or 4776)
            {
                // Distribute 6,900 known-account failures across the full day.
                // Keep them in 4625 so the known accounts have native SIDs.
                int ordinal = kind == 4625 ? ++failed : 0;
                int knownOrdinal = (int)((long)ordinal * VolumeWrongPasswords / VolumeMix[1].Count);
                bool known = ordinal > 0 && knownOrdinal > (long)(ordinal - 1) * VolumeWrongPasswords / VolumeMix[1].Count;
                account = (knownOrdinal - 1) % VolumeAccounts + 1;
                string name = known ? VolumeAccount(account) : $"volume-unknown-{unknown++ % VolumeUnknownNames:D5}";
                if (kind == 4776 && unknown % 2 == 0) name = "EXAMPLE\\" + name;
                string address = kind == 4625 ? $"192.0.2.{(known ? account % 78 : random.Next(78)) + 1}" : "";
                string workstation = kind == 4776 ? $"volume-client-{random.Next(13):D2}.example.test" : "";
                item = new(kind, at, name, address, workstation, known ? account : 0);
            }
            else
                item = new(kind, at, VolumeAccount(account), "198.51.100.1", AccountId: account);
            if (at >= cutoff) events.Add(item);
        }
        return events;
    }

    private static string VolumeAccount(int account) => $"volume-user-{account:D4}";
}
