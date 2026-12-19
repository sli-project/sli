using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Server.Workstations;

internal sealed record StationObservation(long? Id, string? SummaryKey, int Code, string Channel, string Provider,
    DateTimeOffset First, DateTimeOffset Last, long Count)
{
    internal string? Path { get; init; }
    internal bool ActionFailed { get; init; }
    internal bool? Signed { get; init; }
    internal string? DriveType { get; init; }
    internal string? Name { get; init; }
    internal string? Account { get; init; }
    internal string? AccountSid { get; init; }
    internal string? ProcessUser { get; init; }
    internal string? Source { get; init; }
    internal string? SourceWorkstation { get; init; }
    internal uint? FailureStatus { get; init; }
    internal string? LogonType { get; init; }
    internal bool IsLinkedLogonDuplicate { get; init; }
    internal string? DeviceId { get; init; }
    internal string? DeviceClass { get; init; }
    internal string? GroupSid { get; init; }
    internal string? TargetDomain { get; init; }
}

internal sealed record StationFact(string Fact, string Severity, string? Object, DateTimeOffset First, DateTimeOffset Last, long Count)
{
    public string? Key { get; init; }
    public string? Initiator { get; init; }
    public string[]? Programs { get; init; }
    internal StationFactLogon? Logon { get; init; }
}
internal sealed record StationFactLogon(string? Source, bool SourceLocal, string? LogonType, string Result, uint? FailureStatus);
internal sealed record StationProgram(string Name, string Path, bool Writable, DateTimeOffset First, DateTimeOffset Last, long Count, string[] Users, string? Severity)
{
    public string[] Paths { get; init; } = [];
}
internal sealed record StationLogon(string? Account, string? Type, DateTimeOffset First, DateTimeOffset Last, long Count, long Failures, string[] Sources, string? FailureKey);
internal sealed record StationFailureRows(long[] EventIds, string[] SummaryKeys);
internal sealed record StationDevice(string? Class, string? Name, DateTimeOffset First, DateTimeOffset Last, long Count, string? Severity, int DeviceCount);

internal sealed class WorkstationActivity(StationFact[] notable, StationProgram[] programs, StationLogon[] logons, StationDevice[] devices,
    Dictionary<(long?, string?), int> importance, Dictionary<string, StationFailureRows> failureRows)
{
    private const string AuditProvider = "Microsoft-Windows-Security-Auditing";
    private const int High = 3, Medium = 2, Low = 1;
    private static readonly StringComparer Names = StringComparer.OrdinalIgnoreCase;
    private const string VersionFolder = @"(?i)/(bin/[0-9a-f]{7,64}|(app-|v)[0-9]+([.][0-9]+)+([+-][a-z0-9.-]+)?|[0-9]+([.][0-9]+){2,3}([+-][a-z0-9.-]+)?|chromium(_headless_shell|[-]headless[-]shell)?-[0-9]+)(?=/)";
    private static readonly Regex VersionPath = new(VersionFolder, RegexOptions.CultureInvariant);
    private static readonly TimeSpan ProgramHistory = TimeSpan.FromDays(7);
    internal static readonly TimeSpan HighProgramAge = TimeSpan.FromHours(24);
    private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(10);
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    internal bool HasObservations { get; private init; }
    internal StationFact[] Notable => notable;
    internal StationFailureRows? Failures(string key) => failureRows.GetValueOrDefault(key);
    internal StationProgram[] Programs => programs;
    internal StationLogon[] Logons => logons;
    internal StationDevice[] Devices => devices;
    internal int Priority(long? id, string? summaryKey) => importance.GetValueOrDefault((id, summaryKey));
    internal string? Importance(long? id, string? summaryKey) => Severity(Priority(id, summaryKey));
    internal static string? Severity(int priority) => priority switch { High => "high", Medium => "medium", Low => "low", _ => null };
    internal JsonNode ToJson(bool english = false)
    {
        var result = JsonSerializer.SerializeToNode(new { Notable, Programs, Logons, Devices }, Json)!;
        for (int i = 0; i < Notable.Length; i++)
            if (Notable[i].Logon is { } logon)
                result["notable"]![i]!["logon"] = JsonSerializer.SerializeToNode(new
                {
                    logon.Source, logon.SourceLocal, logon.LogonType, logon.Result,
                    FailureReason = WorkstationEventDetails.FailureReason(logon.FailureStatus, english)
                }, Json);
        return result;
    }

    internal static WorkstationActivity Rank(IEnumerable<StationObservation> observations, DateTimeOffset from, DateTimeOffset to, string host)
    {
        var ordered = observations.Where(row => row.Last < to).OrderBy(row => row.First).ThenBy(row => row.Id).ToArray();
        var namesBySid = ordered.Where(row => IsSecurity(row, 4624) || IsSecurity(row, 4625))
            .Where(row => row.AccountSid is not null && row.Account is not null && !row.Account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            .GroupBy(row => row.AccountSid!, Names)
            .Select(group => (group.Key, Name: UnambiguousAccount(group.Select(row => row.Account!))))
            .Where(pair => pair.Name is not null).ToDictionary(pair => pair.Key, pair => pair.Name!, Names);
        ordered = ordered.Select(row => row.AccountSid is { } sid && namesBySid.TryGetValue(sid, out var account)
            && (row.Account is null || Names.Equals(row.Account, sid) || Names.Equals(row.Account, UnqualifiedAccount(account)))
            ? row with { Account = account } : row).ToArray();
        var current = ordered.Where(row => row.First >= from).ToArray();
        var facts = new Dictionary<(string Fact, int Priority, string? Key), StationFact>();
        var evidencePaths = new Dictionary<(string Fact, int Priority, string? Key), HashSet<string>>();
        var importance = new Dictionary<(long?, string?), int>();
        StationFactLogon Logon(StationObservation row, string result)
        {
            var workstation = row.SourceWorkstation;
            var (source, local) = WorkstationEventDetails.Source(Names.Equals(row.Source, workstation) ? null : row.Source,
                workstation, host);
            return new(source, local, row.LogonType, result, row.FailureStatus);
        }
        void Flag(StationObservation row, string fact, int priority, string? value, string? key = null, string? path = null, string? initiator = null)
        {
            var identity = (fact, priority, (key ?? value)?.ToUpperInvariant());
            var logon = fact switch
            {
                "remote_logon" => Logon(row, "success"),
                "logon_failure_burst" => Logon(row, "failure"),
                _ => null
            };
            if (facts.TryGetValue(identity, out var old))
            {
                if (old.Logon is { } previous && logon is not null)
                    logon = logon with
                    {
                        Source = Names.Equals(previous.Source, logon.Source) ? previous.Source : null,
                        SourceLocal = previous.SourceLocal && logon.SourceLocal,
                        LogonType = previous.LogonType == logon.LogonType ? logon.LogonType : null,
                        FailureStatus = previous.FailureStatus == logon.FailureStatus ? logon.FailureStatus : null
                    };
                facts[identity] = old with { First = row.First < old.First ? row.First : old.First,
                    Last = row.Last > old.Last ? row.Last : old.Last, Count = old.Count + row.Count, Logon = logon };
            }
            else
                facts.Add(identity, new(fact, Severity(priority)!, value, row.First, row.Last, row.Count) { Logon = logon, Initiator = initiator });
            if (path is not null)
            {
                if (!evidencePaths.TryGetValue(identity, out var paths)) evidencePaths.Add(identity, paths = new(Names));
                paths.Add(path);
            }
            var source = (row.Id, row.SummaryKey);
            importance[source] = Math.Max(importance.GetValueOrDefault(source), priority);
        }

        var executableInfo = new Dictionary<(string Path, string? DriveType), (string Key, ProgramLocation Location)>();
        var processRows = ordered.Where(row => IsSecurity(row, 4688) && !string.IsNullOrWhiteSpace(row.Path))
            .Select(row =>
            {
                var executable = (Path: row.Path!, row.DriveType);
                if (!executableInfo.TryGetValue(executable, out var info))
                    executableInfo.Add(executable, info = (ProgramKey(executable.Path), Location(executable.Path, executable.DriveType)));
                return (Row: row, info.Key, info.Location);
            }).ToArray();
        var firstProgramStart = processRows.GroupBy(process => process.Key, Names)
            .ToDictionary(group => group.Key, group => group.First().Row, Names);
        var writablePrograms = new Dictionary<string, (int Priority, StationFact Fact)>(Names);
        var writablePaths = new Dictionary<string, HashSet<string>>(Names);
        DateTimeOffset? firstProcess = null;
        foreach (var (row, key, location) in processRows)
        {
            firstProcess ??= row.First;
            if (row.First >= from)
            {
                if (location != ProgramLocation.Other && !(location == ProgramLocation.StandardInstall && row.Signed == true))
                {
                    int priority = location == ProgramLocation.Suspicious && row.Signed == false
                        && to - firstProgramStart[key].First < HighProgramAge ? High
                        : location == ProgramLocation.StandardInstall || row.Signed == true ? Low : Medium;
                    if (priority >= Medium)
                    {
                        if (location == ProgramLocation.AppData)
                            Flag(row, "appdata_programs", priority, null, path: row.Path);
                        else if (writablePrograms.TryGetValue(key, out var previous))
                        {
                            int maximum = Math.Max(priority, previous.Priority);
                            writablePrograms[key] = (maximum, previous.Fact with
                            {
                                Severity = Severity(maximum)!, Object = priority >= previous.Priority ? row.Path : previous.Fact.Object,
                                Last = row.Last > previous.Fact.Last ? row.Last : previous.Fact.Last, Count = previous.Fact.Count + row.Count
                            });
                        }
                        else writablePrograms[key] = (priority,
                            new("writable_program", Severity(priority)!, row.Path, row.First, row.Last, row.Count));
                        if (location != ProgramLocation.AppData)
                        {
                            if (!writablePaths.TryGetValue(key, out var paths)) writablePaths.Add(key, paths = new(Names));
                            paths.Add(row.Path!);
                        }
                    }
                    importance[(row.Id, row.SummaryKey)] = priority;
                }
                else if (row.Signed != true && location == ProgramLocation.Other && row.First - firstProcess.Value >= ProgramHistory
                    && to - row.First <= ProgramHistory && ReferenceEquals(row, firstProgramStart[key]))
                {
                    // Group before the Important tab is paged. Keep the individual paths for drilldown.
                    string path = row.Path!.Replace('/', '\\');
                    int separator = path.LastIndexOf('\\');
                    string folder = separator > 0 ? path[..separator] : path;
                    Flag(row with { Last = row.First, Count = 1 }, "new_program", Medium, folder, path: row.Path);
                }
            }
        }
        var mediumLaunches = writablePrograms.Where(item => item.Value.Priority == Medium).ToArray();
        foreach (var (key, (priority, fact)) in writablePrograms)
            if (priority != Medium || mediumLaunches.Length == 1)
                facts.Add((fact.Fact, priority, key), fact with { Programs = writablePaths[key].Order(Names).ToArray() });
        if (mediumLaunches.Length > 1)
            facts.Add(("writable_program", Medium, null), new("writable_program", "medium", null,
                mediumLaunches.Min(item => item.Value.Fact.First), mediumLaunches.Max(item => item.Value.Fact.Last), mediumLaunches.Sum(item => item.Value.Fact.Count))
            {
                Programs = mediumLaunches.SelectMany(item => writablePaths[item.Key]).Distinct(Names).Order(Names).ToArray()
            });

        var devicesSeen = new HashSet<string>(Names);
        foreach (var row in ordered.Where(row => IsSecurity(row, 6416) && row.DeviceId is not null))
            if (devicesSeen.Add(row.DeviceId!) && row.First >= from && UsbStorage(row))
                Flag(row, "new_usb_storage", Medium, row.Name ?? row.DeviceId, row.DeviceId);

        foreach (var row in current)
        {
            if (Sli.Agent.Core.WorkstationPolicy.MatchesProtection(row.Code, row.Channel, row.Provider))
            {
                switch (row.Code)
                {
                    case 1117 when row.ActionFailed:
                    case 1118 or 1119:
                        Flag(row, "remediation_failed", High, row.Name ?? host);
                        break;
                    case 5001 or 5010 or 5012:
                        Flag(row, "defender_disabled", High, host);
                        break;
                    case 5013:
                        Flag(row, "tamper_blocked", High, host);
                        break;
                    case 8004 or 8007 or 8022 or 8025 or 3077:
                        Flag(row, "application_blocked", Medium, row.Name ?? host);
                        break;
                }
            }
            else if (row is { Code: 7045, Channel: "System", Provider: "Service Control Manager", Path: not null })
            {
                string binary = ServiceBinary(row.Path);
                bool trustedLocation = SystemDirectory(binary);
                Flag(row, trustedLocation ? "service_installed" : "service_outside_system", trustedLocation ? Low : High,
                    row.Name, (row.Name ?? "") + "\n" + binary, binary);
            }
            else if (IsSecurity(row, 4732) && row.GroupSid == "S-1-5-32-544")
                Flag(row, "local_admin_added", High, row.Name);
            else if (IsSecurity(row, 4719))
                Flag(row, "audit_policy_changed", High, host);
            else if (row is { Code: 1102, Channel: "Security", Provider: "Microsoft-Windows-Eventlog" })
                Flag(row, "security_log_cleared", High, host);
            else if (IsSecurity(row, 4624) && row.LogonType == "10")
                Flag(row, "remote_logon", Medium, row.Account);
            else if (Sli.Agent.Core.WorkstationPolicy.LocalAccountIds.Contains(row.Code) && IsSecurity(row, row.Code)
                && (row.TargetDomain is null || Names.Equals(row.TargetDomain, host) || Names.Equals(row.TargetDomain, host.Split('.')[0])))
            {
                string fact = row.Code switch
                {
                    4720 => "local_account_created", 4722 => "local_account_enabled", 4725 => "local_account_disabled",
                    4726 => "local_account_deleted", _ => "local_account_renamed"
                };
                Flag(row, fact, Low, row.Account, Ws.Hash(new JsonArray(row.Account, row.ProcessUser)), initiator: row.ProcessUser);
            }
        }

        foreach (var account in current.Where(row => IsSecurity(row, 4625) && row.Account is not null && row.Id is not null)
                     .GroupBy(row => row.Account!, Names))
        {
            var failures = account.ToArray();
            int left = 0, markedThrough = -1;
            for (int right = 0; right < failures.Length; right++)
            {
                while (failures[right].First - failures[left].First > FailureWindow) left++;
                if (right - left + 1 < 10) continue;
                for (int i = Math.Max(left, markedThrough + 1); i <= right; i++)
                    Flag(failures[i], "logon_failure_burst", Medium, failures[i].Account);
                markedThrough = right;
            }
        }

        var programs = processRows.Where(process => process.Row.First >= from)
            .GroupBy(process => process.Key[(process.Key.LastIndexOf('/') + 1)..], Names).Select(group =>
            {
                return new StationProgram(group.Key, group.MaxBy(process => process.Row.Last).Row.Path!,
                    group.Any(process => process.Location != ProgramLocation.Other), group.Min(process => firstProgramStart[process.Key].First),
                    group.Max(process => process.Row.Last), group.Sum(process => process.Row.Count),
                    group.Select(process => process.Row.ProcessUser ?? process.Row.Account).OfType<string>()
                        .Distinct(Names).Order(Names).ToArray(),
                    Severity(group.Where(process => process.Location == ProgramLocation.Suspicious && process.Row.Signed == false)
                        .Select(process => importance.GetValueOrDefault((process.Row.Id, process.Row.SummaryKey))).DefaultIfEmpty().Max()))
                {
                    Paths = group.Select(process => process.Row.Path!).Distinct(Names).Order(Names).ToArray()
                };
            })
            .OrderBy(row => row.Severity switch { "high" => 0, "medium" => 1, "low" => 2, _ => 3 })
            .ThenByDescending(row => row.First).ThenBy(row => row.Path, Names).ToArray();
        var failuresByKey = new Dictionary<string, StationFailureRows>(StringComparer.Ordinal);
        var logons = current.Where(row => IsSecurity(row, 4625)
                || IsSecurity(row, 4624) && row.LogonType is "2" or "10" or "11" or "12")
            .GroupBy(row => (row.Account?.ToUpperInvariant(), row.LogonType))
            .Select(group =>
            {
                var failures = group.Where(row => row.Code == 4625).ToArray();
                string? failureKey = failures.Length == 0 ? null : Ws.Hash(new JsonArray(group.Key.Item1, group.Key.LogonType));
                if (failureKey is not null) failuresByKey.Add(failureKey, new(
                    failures.Select(row => row.Id).OfType<long>().ToArray(),
                    failures.Select(row => row.SummaryKey).OfType<string>().ToArray()));
                return new StationLogon(group.First().Account, group.Key.LogonType, group.Min(row => row.First), group.Max(row => row.Last),
                    group.Where(row => !row.IsLinkedLogonDuplicate).Sum(row => row.Count), failures.Sum(row => row.Count),
                    group.Select(row => row.Source ?? (row.Code == 4624 && row.LogonType is "2" or "11" ? host : null))
                        .OfType<string>().Where(source => source.Length > 0).Distinct(Names).Order(Names).ToArray(), failureKey);
            })
            .OrderByDescending(row => row.Last).ThenBy(row => row.Account, Names).ThenBy(row => row.Type, StringComparer.Ordinal).ToArray();
        var devicesByIdentity = current.Where(row => IsSecurity(row, 6416) && (row.DeviceId is not null || row.Name is not null))
            .GroupBy(row => row.DeviceClass?.Equals("AudioEndpoint", StringComparison.OrdinalIgnoreCase) == true && row.Name is not null
                ? "audio\n" + row.Name : row.DeviceId ?? row.DeviceClass + "\n" + row.Name, Names)
            .Select(group =>
            {
                var last = group.Last();
                var device = new StationDevice(last.DeviceClass, last.Name ?? last.DeviceId, group.First().First,
                    group.Max(row => row.Last), group.Sum(row => row.Count),
                    Severity(group.Max(row => importance.GetValueOrDefault((row.Id, row.SummaryKey)))), 1);
                bool usb = last.DeviceId?.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) == true
                    || last.DeviceId?.StartsWith(@"HID\", StringComparison.OrdinalIgnoreCase) == true
                    || last.DeviceId?.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) == true;
                return (Group: usb && last.Name is not null ? (last.DeviceClass + "\n" + last.Name) : group.Key, Device: device);
            });
        var devices = devicesByIdentity.GroupBy(row => row.Group, Names).Select(group => group.Select(row => row.Device))
            .Select(group =>
            {
                var representative = group.MaxBy(row => row.Last)!;
                return representative with
                {
                    First = group.Min(row => row.First), Count = group.Sum(row => row.Count), DeviceCount = group.Count(),
                    Severity = group.Select(row => row.Severity).FirstOrDefault(severity => severity is not null)
                };
            })
            .OrderByDescending(row => row.Severity is not null).ThenByDescending(row => row.Last).ThenBy(row => row.Name, Names).ToArray();
        var ranked = facts.OrderByDescending(entry => entry.Key.Priority).ThenByDescending(entry => entry.Value.Last)
            .ThenBy(entry => entry.Key.Fact, StringComparer.Ordinal).ThenBy(entry => entry.Key.Key, StringComparer.Ordinal)
            .Select(entry => entry.Value with
            {
                Key = Ws.Hash(new JsonArray(entry.Key.Fact, entry.Key.Priority, entry.Key.Key)),
                Programs = evidencePaths.TryGetValue(entry.Key, out var paths) ? paths.Order(Names).ToArray() : entry.Value.Programs
            }).ToArray();
        return new(ranked, programs, logons, devices, importance, failuresByKey) { HasObservations = current.Length > 0 };
    }

    private static bool IsSecurity(StationObservation row, int code) =>
        row.Code == code && row.Channel == "Security" && row.Provider == AuditProvider;

    private static string? UnambiguousAccount(IEnumerable<string> values)
    {
        var names = values.Distinct(Names).ToArray();
        if (names.Length == 1) return names[0];
        var qualified = names.Where(name => !Names.Equals(name, UnqualifiedAccount(name))).ToArray();
        return qualified.Length == 1 && names.All(name => Names.Equals(name, qualified[0])
            || Names.Equals(name, UnqualifiedAccount(qualified[0]))) ? qualified[0] : null;
    }

    private static string UnqualifiedAccount(string name) => name[(name.LastIndexOf('\\') + 1)..].Split('@', 2)[0];

    private static bool UsbStorage(StationObservation row) =>
        row.DeviceId!.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase)
        || row.DeviceId.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase) && Names.Equals(row.DeviceClass, "DiskDrive");

    private static string ProgramKey(string path) => VersionPath.Replace(path.Replace('\\', '/'), "/<version>");

    internal static string ProgramKeySql(string expression) =>
        $"regexp_replace(replace({expression},chr(92),'/'),'{VersionFolder}','/<version>','g')";

    private static string ServiceBinary(string input)
    {
        string command = input.Trim().Replace('/', '\\');
        if (command.StartsWith('"') && command.IndexOf('"', 1) is > 0 and var close) return command[1..close];
        // Unquoted service paths can contain spaces. Stop at the first binary
        // extension followed by whitespace or end of input.
        for (int i = 0; i + 4 <= command.Length; i++)
            if ((i + 4 == command.Length || char.IsWhiteSpace(command[i + 4])) &&
                (command.AsSpan(i, 4).Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                 command.AsSpan(i, 4).Equals(".sys", StringComparison.OrdinalIgnoreCase)))
                return command[..(i + 4)];
        return command;
    }

    private static string[] Directories(string path)
    {
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\??\", StringComparison.Ordinal))
            path = path[4..];
        if (path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\')
            path = path[3..];
        else if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            path = "Windows" + path[11..];
        else if (!path.StartsWith('%')) return [];

        var parts = new List<string>();
        foreach (string part in path.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".") continue;
            if (part == "..")
            {
                if (parts.Count == 0) return [];
                parts.RemoveAt(parts.Count - 1);
            }
            else parts.Add(part.TrimEnd(' ', '.'));
        }
        return parts.Count >= 2 ? parts.Take(parts.Count - 1).ToArray() : [];
    }

    private static bool SystemDirectory(string path) => Directories(path).FirstOrDefault()?.ToUpperInvariant() is
        "WINDOWS" or "PROGRAM FILES" or "PROGRAM FILES (X86)" or "%WINDIR%" or "%SYSTEMROOT%"
        or "%PROGRAMFILES%" or "%PROGRAMFILES(X86)%" or "%PROGRAMW6432%";

    private enum ProgramLocation { Other, Writable, AppData, StandardInstall, Suspicious }

    internal static bool IsSuspiciousProgramLocation(string path, string? driveType) =>
        Location(path, driveType) == ProgramLocation.Suspicious;

    private static ProgramLocation Location(string path, string? driveType)
    {
        path = path.Replace('/', '\\');
        if (driveType is "network" or "removable" || path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(@"\\", StringComparison.Ordinal) && !path.StartsWith(@"\\?\", StringComparison.Ordinal))
            return ProgramLocation.Suspicious;

        var parts = Directories(path).Select(part => part.ToUpperInvariant()).ToArray();
        if (parts is ["TEMP" or "%TEMP%" or "%TMP%" or "$RECYCLE.BIN" or "RECYCLER" or "RECYCLED", ..]
            or ["WINDOWS" or "%WINDIR%" or "%SYSTEMROOT%", "TEMP", ..])
            return ProgramLocation.Suspicious;

        bool profile = parts is ["USERS", _, ..] or ["%USERPROFILE%", ..];
        if (profile) parts = parts[(parts[0] == "USERS" ? 2 : 1)..];
        if (profile && parts is ["DOWNLOADS" or "DESKTOP" or "TEMP", ..]
            || parts is ["APPDATA", "LOCAL", "TEMP", ..] or ["%LOCALAPPDATA%", "TEMP", ..])
            return ProgramLocation.Suspicious;
        if (parts is ["APPDATA", "LOCAL", ..]) parts = ["%LOCALAPPDATA%", .. parts[2..]];
        if (parts is ["APPDATA", "ROAMING", ..]) parts = ["%APPDATA%", .. parts[2..]];
        if (parts is ["%LOCALAPPDATA%", "PROGRAMS", ..] or ["%LOCALAPPDATA%", "MICROSOFT", "WINGET", "PACKAGES", ..]
            or ["%LOCALAPPDATA%", "MICROSOFT", "WINDOWSAPPS", ..]
            || parts is ["%APPDATA%", _, ..] && path.EndsWith(@"\Update.exe", StringComparison.OrdinalIgnoreCase))
            return ProgramLocation.StandardInstall;
        if (parts is ["APPDATA" or "%LOCALAPPDATA%" or "%APPDATA%", ..]) return ProgramLocation.AppData;
        return profile ? ProgramLocation.Writable : ProgramLocation.Other;
    }
}
