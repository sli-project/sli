using System.Net;
using System.Text.Json.Nodes;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic.Detections;

public static partial class IdentityAttacks
{
    internal const string GoldenTicket = "qw.golden-ticket";
    internal const string GoldenEncryption = "qw.golden-ticket-encryption";
    internal const string GoldenSid = "qw.golden-ticket-sid";
    internal const string PassTicket = "qw.pass-ticket";
    internal static bool IsTicket(string rule) => rule is GoldenTicket or GoldenEncryption or GoldenSid or PassTicket;
    internal static readonly TimeSpan Lifetime = TimeSpan.FromHours(10);
    internal static readonly TimeSpan Reuse = TimeSpan.FromMinutes(5);
    internal static readonly TimeSpan TicketTail = TimeSpan.FromMinutes(20);

    private static string Address(string value)
    {
        if (value.Length > 64 || !IPAddress.TryParse(value, out var ip)) return "";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ? "" : ip.ToString();
    }

    private static string Client(DetectionRow row)
    {
        var addresses = new[] { "IpAddress", "ClientAddress", "SourceNetworkAddress" }.Select(row.Get)
            .Where(a => a is not ("" or "-")).Select(Address).Distinct().ToArray();
        return addresses.Length == 1 ? addresses[0] : "";
    }

    internal static IReadOnlyList<JsonObject> EvaluateTickets(PasswordScope scope, long domain,
        IReadOnlyList<DetectionRow> events, IReadOnlyList<JsonObject> directory, IReadOnlyList<JsonObject> coverage,
        DateTimeOffset now, IdentityAttackPolicy? policy = null)
    {
        policy ??= new();
        D.Require(domain > 0 && scope.PluginId == "sli.windows.ad-dc" && scope.CollectionScopeId == "" &&
            events.All(r => r.Ref.Kind == "core_event" && r.Ref.Scope.InstallationId == scope.InstallationId &&
                r.Ref.Scope.PluginId == scope.PluginId && r.Ref.Scope.CollectionScopeId == ""), "identity_attack_source_invalid");
        var controllers = new HashSet<string>();
        var excluded = new HashSet<string> { "", "-", "krbtgt" };
        var dcAddresses = new HashSet<string>();
        var users = new Dictionary<string, (string Sam, string Upn)>();
        bool aesOnly = true;
        string realm = "";
        foreach (var item in directory)
        {
            string sid = Text(D.Text(item["sid"])), name = Text(D.Text(item["sam"]));
            if (item.Text("kind") == "ad_user")
            {
                if (Match(sid, DomainSid + "[0-9]+") && name is not ("" or "-"))
                {
                    if (!users.TryAdd(sid, (name, Text(D.Text(item["upn"])).Split('@')[0]))) return [];
                    if (name == "krbtgt" || sid.EndsWith("-502", StringComparison.Ordinal)) excluded.Add(sid);
                }
                continue;
            }
            long uac = D.Number(item["uac"]) ?? 0;
            if ((uac & (8192 | 0x4000000)) == 0 && D.Number(item["group_id"]) is not (516 or 521)) continue;
            string fqdn = Text(D.Text(item["dns"])).TrimEnd('.');
            int dot = fqdn.IndexOf('.');
            if (dot <= 0 || dot == fqdn.Length - 1 || !controllers.Add(fqdn)) return [];
            if (realm != "" && realm != fqdn[(dot + 1)..]) return [];
            realm = fqdn[(dot + 1)..];
            excluded.Add(fqdn[..dot]);
            excluded.Add(name.TrimEnd('$'));
            excluded.Add(sid);
            if (item["addresses"] is JsonArray addresses)
                foreach (var value in addresses) dcAddresses.Add(Address(D.Text(value)));
            long mask = D.Number(item["encryption"]) ?? 0;
            aesOnly &= mask > 0 && (mask & 0x18) != 0 && (mask & 7) == 0;
        }
        if (controllers.Count == 0 || coverage.Count != controllers.Count) return [];
        var seen = new HashSet<string>();
        DateTimeOffset from = now - TicketTail, through = now;
        foreach (var dc in coverage)
        {
            string host = Text(D.Text(dc["computer"])).TrimEnd('.');
            if (!controllers.Contains(host) || !seen.Add(host) || !dc.Flag("continuous")) return [];
            var start = D.Time(dc["first_at"]) + Lifetime;
            var end = D.Time(dc["last_at"]);
            if (from < start) from = start;
            if (through > end) through = end;
        }
        if (through < from) return [];

        string Account(DetectionRow row)
        {
            string account = Text(row.Get("TargetUserName"));
            string domainName = Text(row.Get("TargetDomainName")).TrimEnd('.');
            bool Local(string value) => value == realm || value == realm.Split('.')[0];
            if (domainName is not ("" or "-") && !Local(domainName)) return "";
            var parts = account.Split('\\', 2);
            if (parts.Length == 2 && !Local(parts[0])) return "";
            parts = parts[^1].Split('@', 2);
            if (parts.Length == 2 && !Local(parts[1])) return "";
            return parts[0];
        }

        var rows = events.Where(r => r.At <= now && controllers.Contains(Text(r.Host).TrimEnd('.')) &&
            r.Channel == "Security" && r.Provider == "Microsoft-Windows-Security-Auditing")
            .OrderBy(r => r.At).ThenBy(r => long.Parse(r.Ref.NativeId)).ToArray();
        var groups = rows.Where(r => r.EventId == 4627 && r.Ref.Scope == scope && r.Get("TargetLogonId") is not ("" or "-" or "0x0"))
            .ToLookup(r => (r.Host, r.Get("TargetLogonId"), r.Get("TargetUserSid")));
        var signals = new List<JsonObject>();
        foreach (var account in rows.Where(r => r.EventId is 4768 or 4769 or 4624).GroupBy(Account))
        {
            if (excluded.Contains(account.Key) || account.Key.EndsWith('$') || account.Key.StartsWith("krbtgt/", StringComparison.Ordinal)) continue;
            var entity = new JsonArray(domain, account.Key);
            var raised = new HashSet<string>();
            void Raise(string rule, params DetectionRow[] proof)
            {
                if (!raised.Add(rule)) return;
                // A QW finding may only link witnesses from its own source.
                // Other DCs participate in both the decision and its recheck.
                var local = proof.Where(r => r.Ref.Scope == scope).ToArray();
                signals.Add(Signal(scope, rule, entity, local, now, policy));
            }
            var issues = account.Where(r => r.EventId == 4768 && D.Number(r.Fields?["Status"]) is 0 or null).ToArray();
            var requests = new List<(DetectionRow Row, string Ip)>();
            foreach (var row in account)
            {
                if (row.At > through || row.EventId == 4768) continue;
                string ip = Client(row);
                if (ip == "" || dcAddresses.Contains(ip)) continue;
                bool candidate = row.Ref.Scope == scope && row.At >= from;
                if (row.EventId == 4624)
                {
                    string sid = Text(row.Get("TargetUserSid"));
                    if (!candidate || Text(row.Get("AuthenticationPackageName")) != "kerberos" ||
                        !users.TryGetValue(sid, out var user) || excluded.Contains(sid) || excluded.Contains(user.Sam) ||
                        account.Key == user.Sam || account.Key == user.Upn) continue;
                    var membership = groups[(row.Host, row.Get("TargetLogonId"), row.Get("TargetUserSid"))]
                        .FirstOrDefault(g => (g.At - row.At).Duration() <= TimeSpan.FromSeconds(5) && Account(g) == account.Key);
                    if (membership is null) Raise(GoldenSid, row);
                    else Raise(GoldenSid, row, membership);
                    continue;
                }
                string service = Text(row.Get("ServiceName"));
                if (D.Number(row.Fields?["Status"]) != 0 || service == "krbtgt" || service.StartsWith("krbtgt/", StringComparison.Ordinal)) continue;
                if (candidate)
                {
                    var prior = issues.Where(t => t.At >= row.At - Lifetime && t.At <= row.At).ToArray();
                    if (aesOnly && D.Number(row.Fields?["TicketEncryptionType"]) == 0x17) Raise(GoldenEncryption, row);
                    else if (prior.Length == 0) Raise(GoldenTicket, row);
                    if (prior.Length > 0 && prior.All(t => D.Number(t.Fields?["Status"]) == 0 && Client(t) == Client(prior[0])))
                    {
                        string issued = Client(prior[0]);
                        var other = requests.LastOrDefault(p => row.At - p.Row.At <= Reuse && p.Ip != ip &&
                            (issued == ip || issued == p.Ip) && p.Row.At >= prior[0].At);
                        if (other.Row is not null) Raise(PassTicket, prior[0], other.Row, row);
                    }
                }
                requests.Add((row, ip));
            }
        }
        return signals;
    }
}
