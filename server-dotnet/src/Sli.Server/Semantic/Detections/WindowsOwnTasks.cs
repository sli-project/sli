using System.Text.RegularExpressions;

namespace Sli.Server.Semantic.Detections;

/// <summary>
/// Windows rewrites its own maintenance tasks dozens of times a day. Such a change stays in the event log
/// and is not a problem. A different account, program or argument in the same task still is.
/// </summary>
internal static partial class WindowsOwnTasks
{
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private const string System32 = @"\A(?:%systemroot%|%windir%|[a-z]:\\windows)\\system32\\";
    private const string ErrorReportingTask = @"\Microsoft\Windows\Windows Error Reporting\QueueReporting";

    // These tasks start a COM handler, so the event has no program.
    private static readonly HashSet<string> WithoutProgram = new(StringComparer.OrdinalIgnoreCase)
    {
        @"\Microsoft\Windows\.NET Framework\.NET Framework NGEN v4.0.30319",
        @"\Microsoft\Windows\.NET Framework\.NET Framework NGEN v4.0.30319 64",
        @"\Microsoft\Windows\Data Integrity Scan\Data Integrity Scan",
        @"\Microsoft\Windows\Flighting\OneSettings\RefreshCache",
        @"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask",
    };

    internal static bool Match(DetectionRow row)
    {
        string task = row.Get("TaskName"), command = row.Get("task_command").Trim(), arguments = row.Get("task_arguments").Trim();
        if (row.EventId != 4702 || row.Get("SubjectUserSid") is not ("S-1-5-18" or "S-1-5-19" or "S-1-5-20") ||
            !task.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase)) return false;
        if (command.Length == 0) return arguments.Length == 0 && WithoutProgram.Contains(task);
        return Update().IsMatch(command) && Word().IsMatch(arguments)
            || Inventory().IsMatch(command) && arguments.ToLowerInvariant() is "" or "-maintenance"
            || Service().IsMatch(command) && arguments.Equals("start wuauserv", StringComparison.OrdinalIgnoreCase)
            // The antivirus program has other uses. Accept only its own maintenance and scheduled scans.
            || Antivirus().IsMatch(command) && AntivirusWork().IsMatch(arguments)
            || task.Equals(ErrorReportingTask, StringComparison.OrdinalIgnoreCase)
                && ErrorReporting().IsMatch(command) && arguments.Equals("-upload", StringComparison.OrdinalIgnoreCase);
    }

    [GeneratedRegex(System32 + @"(?:usoclient|musnotification|musnotifyicon)\.exe\z", Options)]
    private static partial Regex Update();
    [GeneratedRegex(@"\A[a-z]*\z", Options)]
    private static partial Regex Word();
    [GeneratedRegex(System32 + @"(?:devicecensus|compattelrunner)\.exe\z", Options)]
    private static partial Regex Inventory();
    [GeneratedRegex(System32 + @"sc\.exe\z", Options)]
    private static partial Regex Service();
    [GeneratedRegex(@"\A[a-z]:\\(?:programdata\\microsoft\\windows defender\\platform\\[0-9.-]+|program files\\windows defender)\\mpcmdrun\.exe\z", Options)]
    private static partial Regex Antivirus();
    [GeneratedRegex(@"\A(?:-IdleTask -TaskName Wd[a-z]+|Scan -ScheduleJob(?: -[a-z]+(?: [0-9]+)?)*)\z", Options)]
    private static partial Regex AntivirusWork();
    [GeneratedRegex(@"\A(?:%systemroot%|%windir%|c:\\windows)\\system32\\wermgr\.exe\z", Options)]
    private static partial Regex ErrorReporting();
}
