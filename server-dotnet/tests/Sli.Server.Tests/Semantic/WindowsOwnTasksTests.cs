using System.Text.Json.Nodes;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class WindowsOwnTasksTests
{
    private const string Orchestrator = @"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan";
    private const string Census = @"\Microsoft\Windows\Device Information\Device";
    private const string Cleanup = @"\Microsoft\Windows\Windows Defender\Windows Defender Cleanup";
    private const string ErrorReporting = @"\Microsoft\Windows\Windows Error Reporting\QueueReporting";
    private const string Antivirus = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MpCmdRun.exe";

    [Theory]
    [InlineData(Orchestrator, @"%systemroot%\system32\usoclient.exe", "StartScan")]
    [InlineData(@"\Microsoft\Windows\UpdateOrchestrator\MusUx_UpdateInterval", @"C:\Windows\System32\MusNotification.exe", "Display")]
    [InlineData(@"\Microsoft\Windows\WindowsUpdate\Scheduled Start", @"C:\Windows\system32\sc.exe", "start wuauserv")]
    [InlineData(Census, @"%windir%\system32\devicecensus.exe", null)]
    [InlineData(Cleanup, Antivirus, "-IdleTask -TaskName WdCleanup")]
    [InlineData(@"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask", null, null, "S-1-5-20")]
    [InlineData(@"\Microsoft\Windows\Flighting\OneSettings\RefreshCache", null, null, "S-1-5-18")]
    [InlineData(ErrorReporting, @"%windir%\system32\wermgr.exe", "-upload")]
    [InlineData(ErrorReporting, @"C:\Windows\System32\wermgr.exe", "-upload")]
    public void Windows_maintenance_is_not_a_problem(string task, string? command, string? arguments, string actor = "S-1-5-18") =>
        Assert.True(WindowsOwnTasks.Match(Row(task, command, arguments, actor)));

    [Theory]
    [InlineData(Orchestrator, @"%systemroot%\system32\usoclient.exe", "StartScan", "S-1-5-21-1-2-3-500")]
    [InlineData(@"\Updater", @"%systemroot%\system32\usoclient.exe", "StartScan")]
    [InlineData(Orchestrator, @"C:\Windows\System32\notepad.exe", "StartScan")]
    [InlineData(Orchestrator, @"C:\Other\system32\usoclient.exe", "StartScan")]
    [InlineData(Orchestrator, @"%systemroot%\system32\usoclient.exe", "StartScan other.exe")]
    [InlineData(Orchestrator, null, null)]
    [InlineData(@"\Microsoft\Windows\WindowsUpdate\Scheduled Start", @"C:\Windows\system32\sc.exe", "start other")]
    [InlineData(Census, @"C:\Other\run.exe", "-maintenance")]
    [InlineData(Cleanup, Antivirus, "-Other")]
    [InlineData(ErrorReporting, @"C:\Windows\System32\notepad.exe", "-upload")]
    [InlineData(ErrorReporting, @"%windir%\system32\wermgr.exe", "-upload -x")]
    [InlineData(ErrorReporting, @"%windir%\system32\wermgr.exe", "")]
    [InlineData(ErrorReporting, null, "-upload")]
    [InlineData(ErrorReporting, null, null)]
    [InlineData(ErrorReporting, @"C:\Users\Public\wermgr.exe", "-upload")]
    [InlineData(ErrorReporting, @"C:\Windows\Temp\System32\wermgr.exe", "-upload")]
    [InlineData(ErrorReporting, @"D:\Windows\System32\wermgr.exe", "-upload")]
    [InlineData(ErrorReporting, "%windir%\\system32\\wermgr.exe\nC:\\Windows\\System32\\notepad.exe", "-upload")]
    [InlineData(ErrorReporting, @"%windir%\system32\wermgr.exe; C:\Windows\System32\notepad.exe", "-upload")]
    [InlineData(Orchestrator, @"%windir%\system32\wermgr.exe", "-upload")]
    [InlineData(ErrorReporting, @"%windir%\system32\wermgr.exe", "-upload", "S-1-5-21-100000001-200000002-300000003-500")]
    public void A_changed_account_program_or_argument_stays_a_problem(string task, string? command, string? arguments, string actor = "S-1-5-18")
    {
        var row = Row(task, command, arguments, actor);
        Assert.False(WindowsOwnTasks.Match(row));
        Assert.Equal("qw.dc-task-updated", DcAuditEvents.Match(row)?.Rule);
    }

    [Fact]
    public void Creating_the_same_task_stays_a_problem() =>
        Assert.False(WindowsOwnTasks.Match(Row(ErrorReporting, @"%windir%\system32\wermgr.exe", "-upload", "S-1-5-18", eventId: 4698)));

    private static DetectionRow Row(string task, string? command, string? arguments, string actor, int eventId = 4702) =>
        new(new DetectionRef(new PasswordScope(Guid.Empty.ToString(), "sli.windows.ad-dc", "dc", "v1", ""),
            "core_event", "500", new string('a', 64)), DateTimeOffset.UnixEpoch, eventId, "dc.example.test",
            new JsonObject { ["TaskName"] = task, ["task_command"] = command, ["task_arguments"] = arguments, ["SubjectUserSid"] = actor })
        { Channel = "Security", Provider = "Microsoft-Windows-Security-Auditing" };
}
