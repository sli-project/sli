using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationActivityTests
{
    private static readonly DateTimeOffset Start = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
    private const string Security = "Security";
    private const string Audit = "Microsoft-Windows-Security-Auditing";
    private const string Usb = @"USBSTOR\Disk&Ven_Example\Unit1";

    private static StationObservation Event(int code, int minute = 0, long id = 1) =>
        new(id, null, code, Security, Audit, Start.AddMinutes(minute), Start.AddMinutes(minute), 1);

    private static WorkstationActivity Read(params StationObservation[] rows) =>
        WorkstationActivity.Rank(rows, Start, Start.AddHours(1), "WS-EXAMPLE.example.test");

    [Fact]
    public void Important_sign_in_group_displays_only_details_shared_by_every_event()
    {
        var attempts = Enumerable.Range(1, 10).Select(i => Event(4625, 0, i) with
        {
            Account = @"WS-EXAMPLE\example-user", LogonType = "2",
            Source = i % 2 == 0 ? "::1" : null, SourceWorkstation = "ws-example", FailureStatus = 0xc000006a
        }).ToArray();
        var local = Read(attempts).ToJson()["notable"]![0]!["logon"]!;
        Assert.True(local["source_local"]!.GetValue<bool>());
        Assert.Equal("2", local["logon_type"]!.GetValue<string>());
        Assert.Equal("неверный пароль", local["failure_reason"]!.GetValue<string>());

        attempts[^1] = attempts[^1] with { Source = "192.0.2.5", LogonType = "3", FailureStatus = 0xc0000072 };
        var mixed = Read(attempts).ToJson()["notable"]![0]!["logon"]!;
        Assert.False(mixed["source_local"]!.GetValue<bool>());
        Assert.Null(mixed["source"]);
        Assert.Null(mixed["logon_type"]);
        Assert.Null(mixed["failure_reason"]);
        Assert.Equal("failure", mixed["result"]!.GetValue<string>());
    }

    [Fact]
    public void Verified_programs_in_installed_locations_have_no_severity_and_keep_the_first_seen_time()
    {
        const string path = @"C:\Users\example\AppData\Local\Programs\Example\editor.exe";
        var program = Assert.Single(Read(Event(4688, -20) with { Path = path, Signed = true },
            Event(4688, 5, 2) with { Path = path, Signed = true }).Programs);
        Assert.Null(program.Severity);
        Assert.Equal(Start.AddMinutes(-20), program.First);
        Assert.Equal(Start.AddMinutes(5), program.Last);
        Assert.Equal(1, program.Count);
    }

    [Fact]
    public void Usb_interfaces_with_the_same_display_name_keep_device_and_observation_counts()
    {
        var result = Read(
            Event(6416) with { DeviceId = @"HID\Example\1", DeviceClass = "HIDClass", Name = "USB Input Device" },
            Event(6416, 1, 2) with { DeviceId = @"HID\Example\1", DeviceClass = "HIDClass", Name = "USB Input Device" },
            Event(6416, 2, 3) with { DeviceId = @"HID\Example\2", DeviceClass = "HIDClass", Name = "USB Input Device" });
        var group = Assert.Single(result.Devices);
        Assert.Equal(2, group.DeviceCount);
        Assert.Equal(3, group.Count);
        Assert.Equal(Start.AddMinutes(2), group.Last);
    }

    [Theory]
    [InlineData(@"C:\Users\example\Downloads\example.exe", true)]
    [InlineData(@"D:\Users\example\Desktop\example.exe", true)]
    [InlineData(@"C:\Users\example\AppData\Local\example.exe", true)]
    [InlineData(@"C:\Windows\Temp\example.exe", true)]
    [InlineData(@"C:\Temp\example.exe", true)]
    [InlineData(@"C:\Program Files\Desktop\example.exe", false)]
    [InlineData(@"C:\Users\example\Downloads\..\Documents\example.exe", true)]
    public void Writable_program_paths_are_classified_by_directory(string path, bool writable)
    {
        var report = Read(Event(4688) with { Path = path });
        Assert.Equal(writable, Assert.Single(report.Programs).Writable);
        Assert.Equal(writable ? "medium" : null, report.Importance(1, null));
    }

    [Theory]
    [InlineData(@"C:\Users\example\Downloads\example.exe", true, null, "low")]
    [InlineData(@"C:\Users\example\Downloads\example.exe", false, null, "high")]
    [InlineData(@"C:\Users\example\Downloads\example.exe", null, null, "medium")]
    [InlineData(@"E:\example.exe", false, "removable", "high")]
    [InlineData(@"%TEMP%\example.exe", true, null, "low")]
    [InlineData(@"C:\Users\example\AppData\Local\Temp\example.exe", true, null, "low")]
    [InlineData(@"C:\Users\example\Desktop\example.exe", false, null, "high")]
    [InlineData(@"\\example.test\share\example.exe", true, null, "low")]
    [InlineData(@"E:\example.exe", true, "removable", "low")]
    [InlineData(@"Z:\example.exe", false, "network", "high")]
    [InlineData(@"C:\$Recycle.Bin\example\example.exe", true, null, "low")]
    [InlineData(@"C:\Users\example\AppData\Local\Programs\Example\example.exe", false, null, "low")]
    [InlineData(@"C:\Users\example\AppData\Local\Microsoft\WinGet\Packages\Example\example.exe", null, null, "low")]
    [InlineData(@"C:\Users\example\AppData\Local\Microsoft\WindowsApps\example.exe", null, null, "low")]
    [InlineData(@"C:\Users\example\AppData\Roaming\Example\Update.exe", false, null, "low")]
    [InlineData(@"C:\Users\example\AppData\Local\Example\example.exe", true, null, "low")]
    [InlineData(@"C:\Users\example\AppData\Local\Example\example.exe", false, null, "medium")]
    [InlineData(@"C:\Users\example\AppData\Local\Example\example.exe", null, null, "medium")]
    [InlineData(@"C:\Users\example\Documents\example.exe", true, null, "low")]
    public void Ranks_program_location_and_verified_signature(string path, bool? signed, string? drive, string? severity)
    {
        var report = Read(Event(4688) with { Path = path, Signed = signed, DriveType = drive });
        Assert.Equal(severity, report.Importance(1, null));
        Assert.Equal(severity == "high" ? severity : null, Assert.Single(report.Programs).Severity);
        if (severity is null or "low") Assert.Empty(report.Notable);
        else Assert.Equal(severity, Assert.Single(report.Notable).Severity);
    }

    [Fact]
    public void Uses_earliest_launch_and_collapses_install_hashes_into_one_program()
    {
        const string old = @"C:\Users\example\AppData\Local\Example\bin\abcdef1234\example.exe";
        const string current = @"C:\Users\example\AppData\Local\Example\bin\987654fedc\example.exe";
        var report = Read(Event(4688, -15 * 1440, 4) with { Path = old },
            Event(4688, 1, 2) with { Path = old, Signed = false },
            Event(4688, 2, 3) with { Path = current });
        Assert.Equal("medium", report.Importance(2, null));
        Assert.Equal("medium", report.Importance(3, null));
        Assert.Equal(2, Assert.Single(report.Notable).Count);
        var program = Assert.Single(report.Programs);
        Assert.Equal("example.exe", program.Name);
        Assert.Equal(2, program.Count);
        Assert.Equal([current, old], program.Paths);
    }

    [Theory]
    [InlineData(-23 * 60 + 1, "high")]
    [InlineData(-23 * 60, "medium")]
    public void Unsigned_download_must_have_been_seen_for_the_first_time_less_than_24_hours_ago(int firstMinute, string severity)
    {
        const string path = @"C:\Users\example\Downloads\example.exe";
        var report = Read(Event(4688, firstMinute, 2) with { Path = path }, Event(4688) with { Path = path, Signed = false });
        Assert.Equal(severity, report.Importance(1, null));
        Assert.Equal(severity, Assert.Single(report.Notable).Severity);
    }

    [Fact]
    public void Stand_developer_tools_without_signature_measurements_do_not_rank_high_and_versions_group()
    {
        const string local = @"C:\Users\example\AppData\Local\";
        var paths = new (string Path, int Count, bool? Signed)[]
        {
            (local + @"Claude\app-1.2.3\claude.exe", 1, null),
            (local + @"Claude\app-1.3.2\claude.exe", 1, null),
            (@"C:\Users\example\AppData\Roaming\Telegram Desktop\Telegram.exe", 1, null),
            (@"C:\Program Files\Git\bin\bash.exe", 55, null),
            (@"C:\Program Files\Git\usr\bin\sh.exe", 1, null),
            (local + @"hermes\node\node.exe", 1, null),
            (local + @"Example\esbuild.exe", 1, false),
            (local + @"ms-playwright\chrome-headless-shell\chrome-headless-shell.exe", 26, null),
            (local + @"Programs\Python\Python310\python.exe", 1, null),
            (@"C:\Program Files\Git\cmd\git.exe", 1, null),
        };
        var report = Read(paths.Select((program, index) => Event(4688, index, index + 1) with
            { Path = program.Path, Signed = program.Signed, Count = program.Count }).ToArray());
        Assert.DoesNotContain(report.Notable, row => row.Severity == "high");
        var appData = Assert.Single(report.Notable);
        Assert.Equal("appdata_programs", appData.Fact);
        Assert.Equal(6, appData.Programs!.Length);
        Assert.Equal(31, appData.Count);
        Assert.All(report.Programs, program => Assert.Null(program.Severity));
        Assert.Equal(9, report.Programs.Length);
        Assert.Equal(2, Assert.Single(report.Programs, row => row.Name == "claude.exe").Count);
        Assert.Equal(55, Assert.Single(report.Programs, row => row.Name == "bash.exe").Count);
    }

    [Fact]
    public void Stand_interactive_logon_pair_and_program_resolve_the_same_local_user()
    {
        const string user = @"USER-ПК\user";
        const string sid = "S-1-5-21-100000001-200000002-300000003-1001";
        var last = DateTimeOffset.Parse("2026-11-29T09:10:27+07:00");
        var rows = new[] {
            Event(4624, id: 1) with { First = last.AddMinutes(-40), Last = last, Count = 2108,
                LogonType = "2", Account = user, AccountSid = sid },
            Event(4625, id: 2) with { Id = null, SummaryKey = "retained-group", First = last.AddMinutes(-3), Last = last.AddMinutes(-1), Count = 35,
                LogonType = "2", Account = sid, AccountSid = sid, Source = "192.0.2.41" },
            Event(4688, id: 3) with { First = last.AddMinutes(-5), Last = last.AddMinutes(-5),
                Path = @"C:\Program Files\Git\bin\bash.exe", Account = sid, AccountSid = sid },
        };
        var report = WorkstationActivity.Rank(rows, last.AddHours(-1), last.AddMinutes(1), "USER-ПК");
        var logon = Assert.Single(report.Logons);
        Assert.Equal(user, logon.Account);
        Assert.Equal(2143, logon.Count);
        Assert.Equal(35, logon.Failures);
        Assert.Equal(last, logon.Last);
        Assert.Equal(["192.0.2.41", "USER-ПК"], logon.Sources);
        var failures = Assert.IsType<StationFailureRows>(report.Failures(logon.FailureKey!));
        Assert.Empty(failures.EventIds);
        Assert.Equal(["retained-group"], failures.SummaryKeys);
        Assert.Equal([user], Assert.Single(report.Programs).Users);
    }

    [Fact]
    public void Resolves_a_retained_sid_to_the_unique_bare_name_in_the_same_station_history()
    {
        const string sid = "S-1-5-21-100000001-200000002-300000003-1001";
        var success = Event(4624, 1, 1) with { Account = "alex", AccountSid = sid, LogonType = "2" };
        var failure = Event(4625, 2, 2) with { Account = sid, AccountSid = sid, LogonType = "2", Count = 3 };
        var logon = Assert.Single(Read(success, failure).Logons);
        Assert.Equal("alex", logon.Account);
        Assert.Equal(4, logon.Count);
        Assert.Equal([2L], Read(success, failure).Failures(logon.FailureKey!)!.EventIds);
        var conflict = Event(4624, 3, 3) with { Account = "EXAMPLE\\sam", AccountSid = sid, LogonType = "2" };
        Assert.Equal(3, Read(success, failure, conflict).Logons.Length);
    }

    [Fact]
    public void Stand_audio_endpoint_aliases_collapse_and_storage_precedes_audio()
    {
        const string audio = "Головной телефон (Baseus Bowie 30 Max Hands-Free AG Audio)";
        var report = Read(Event(6416) with { DeviceClass = "DiskDrive", DeviceId = Usb },
            Event(6416, 1, 2) with { DeviceClass = "AudioEndpoint", DeviceId = @"SWD\MMDEVAPI\first", Name = audio },
            Event(6416, 2, 3) with { DeviceClass = "audioendpoint", DeviceId = @"SWD\MMDEVAPI\second", Name = audio });
        Assert.Collection(report.Devices, storage => Assert.Equal("DiskDrive", storage.Class),
            endpoint => { Assert.Equal(audio, endpoint.Name); Assert.Equal(Start.AddMinutes(2), endpoint.Last); });
    }

    [Theory]
    [InlineData(@"C:\Tools\service.exe -start", "high")]
    [InlineData("\"D:\\Program Files (x86)\\Example\\service.exe\" --start", "low")]
    [InlineData(@"C:\Windows\System32\service.exe", "low")]
    [InlineData(@"%SystemRoot%\System32\service.exe", "low")]
    [InlineData(@"C:\Windows\..\Tools\service.exe", "high")]
    [InlineData(@"C:\WindowsApps\service.exe", "high")]
    [InlineData(null, null)]
    public void Service_install_uses_the_binary_and_its_normalized_location(string? path, string? severity)
    {
        var report = Read(Event(7045) with { Channel = "System", Provider = "Service Control Manager", Path = path, Name = "Example service" });
        Assert.Equal(severity, report.Importance(1, null));
        if (severity is not null) Assert.Equal("Example service", Assert.Single(report.Notable).Object);
    }

    [Theory]
    [InlineData(4732, Audit, "S-1-5-32-544", null, "local_admin_added", "high")]
    [InlineData(4732, Audit, "S-1-5-32-545", null, null, null)]
    [InlineData(4719, Audit, null, null, "audit_policy_changed", "high")]
    [InlineData(1102, "Microsoft-Windows-Eventlog", null, null, "security_log_cleared", "high")]
    [InlineData(1102, Audit, null, null, null, null)]
    [InlineData(4720, Audit, null, "WS-EXAMPLE", "local_account_created", "low")]
    [InlineData(4720, Audit, null, "EXAMPLE", null, null)]
    public void Account_and_audit_facts_require_the_native_provider_and_expected_target(int code, string provider,
        string? group, string? domain, string? fact, string? severity)
    {
        var report = Read(Event(code) with { Provider = provider, GroupSid = group, TargetDomain = domain, Account = @"WS-EXAMPLE\example" });
        Assert.Equal(fact, report.Notable.SingleOrDefault()?.Fact);
        Assert.Equal(severity, report.Importance(1, null));
    }

    [Fact]
    public void First_seen_programs_share_a_folder_row_and_retain_paths()
    {
        var report = Read(Event(4688, -7 * 1440, 1) with { Path = @"C:\Tools\known.exe" },
            Event(4688, 1, 2) with { Path = @"C:\Build\one.exe" },
            Event(4688, 2, 3) with { Path = @"C:\build\two.exe" },
            Event(4688, 3, 4) with { Path = @"C:\Other\three.exe" });
        var group = Assert.Single(report.Notable, row => row.Object == @"C:\Build");
        Assert.Equal(2, group.Count);
        Assert.Equal([@"C:\Build\one.exe", @"C:\build\two.exe"], group.Programs);
        Assert.Contains(report.Notable, row => row.Object == @"C:\Other" && row.Count == 1);
    }

    [Fact]
    public void Ranks_and_collapses_writable_launches_and_uses_a_seven_day_program_baseline()
    {
        const string known = @"C:\Tools\known.exe";
        const string novel = @"C:\Tools\novel.exe";
        const string writable = @"C:\Temp\example.exe";
        var report = Read(Event(4688, -7 * 1440, 2) with { Path = known },
            Event(4688, -60, 3) with { Path = known }, Event(4688, 1, 4) with { Path = known },
            Event(4688, 2, 5) with { Path = writable, Signed = false }, Event(4688, 3, 6) with { Path = writable, Signed = false },
            Event(4688, 4, 7) with { Path = novel }, Event(4688, 5, 8) with { Path = novel });

        Assert.Collection(report.Notable,
            row => { Assert.Equal("writable_program", row.Fact); Assert.Equal(2, row.Count); },
            row => { Assert.Equal("new_program", row.Fact); Assert.Equal(Start.AddMinutes(4), row.First); });
        Assert.Null(report.Importance(4, null));
        Assert.Equal("medium", report.Importance(7, null));
        Assert.Null(report.Importance(8, null));
        Assert.Empty(Read(Event(4688, -6 * 1440, 9) with { Path = known }, Event(4688, 0) with { Path = novel }).Notable);
        Assert.Empty(Read(Event(4688, -10 * 1440, 9) with { Path = known }, Event(4688, 0) with { Path = known }).Notable);
    }

    [Fact]
    public void Groups_medium_writable_programs_and_keeps_their_individual_paths()
    {
        const string first = @"C:\Users\example\Downloads\editor.exe";
        const string second = @"C:\Users\example\Downloads\viewer.exe";
        var report = Read(Event(4688, 1, 2) with { Path = first },
            Event(4688, 2, 3) with { Path = first, Count = 3, Last = Start.AddMinutes(3) },
            Event(4688, 4, 4) with { Path = second });
        var fact = Assert.Single(report.Notable);
        Assert.Equal("writable_program", fact.Fact);
        Assert.Equal("medium", fact.Severity);
        Assert.NotNull(fact.Programs);
        Assert.Equal([first, second], fact.Programs);
        Assert.Equal(5, fact.Count);
        Assert.Equal(Start.AddMinutes(1), fact.First);
        Assert.Equal(Start.AddMinutes(4), fact.Last);
    }

    [Fact]
    public void Programs_group_case_insensitively_and_keep_users_and_launch_times()
    {
        var report = Read(Event(4688, 1, 2) with { Path = @"C:\Tools\editor.exe", Account = "alex" },
            Event(4688, 3, 3) with { Path = @"c:\tools\EDITOR.exe", Account = "ALEX" },
            Event(4688, 4, 4) with { Path = @"D:\Other\editor.exe", Account = "sam" },
            Event(4688, 2, 5) with { Path = @"C:\Temp\example.exe" });

        Assert.True(report.Programs[0].Writable);
        var editor = report.Programs[1];
        Assert.Equal("editor.exe", editor.Name);
        Assert.Equal(Start.AddMinutes(1), editor.First);
        Assert.Equal(Start.AddMinutes(4), editor.Last);
        Assert.Equal(3, editor.Count);
        Assert.Equal(["alex", "sam"], editor.Users);
        Assert.Equal([@"C:\Tools\editor.exe", @"D:\Other\editor.exe"], editor.Paths);
    }

    [Fact]
    public void Logons_group_by_account_and_type_and_rank_a_successful_remote_logon()
    {
        var report = Read(Event(4624, 1, 2) with { Account = "alex", LogonType = "10" },
            Event(4625, 2, 3) with { Account = "ALEX", LogonType = "10" },
            Event(4624, 3, 4) with { Account = "alex", LogonType = "2" },
            Event(4624, 4, 5) with { Account = "alex", LogonType = "3" });

        Assert.Equal(2, report.Logons.Length);
        var remote = Assert.Single(report.Logons, row => row.Type == "10");
        Assert.Equal(2, remote.Count);
        Assert.Equal(1, remote.Failures);
        Assert.Equal(Start.AddMinutes(2), remote.Last);
        Assert.Equal("remote_logon", Assert.Single(report.Notable).Fact);
        Assert.Null(report.Importance(3, null));
    }

    [Fact]
    public void Failure_burst_uses_a_rolling_ten_minutes_for_the_same_account()
    {
        var failures = Enumerable.Range(0, 10).Select(i => Event(4625, 6 + i, i + 1) with { Account = "alex" }).ToArray();
        Assert.Empty(Read(failures[..9]).Notable);
        Assert.Empty(Read([..failures[..9], failures[9] with { Account = "sam" }]).Notable);
        var report = Read([..failures, Event(4625, 26, 11) with { Account = "alex" }]);
        var burst = Assert.Single(report.Notable);
        Assert.Equal("logon_failure_burst", burst.Fact);
        Assert.Equal(10, burst.Count);
        Assert.Equal(Start.AddMinutes(6), burst.First);
        Assert.Equal(Start.AddMinutes(15), burst.Last);
        Assert.Equal("medium", report.Importance(1, null));
        Assert.Null(report.Importance(11, null));
    }

    [Fact]
    public void Devices_group_by_device_identity_and_rank_only_the_first_recognition_of_usb_storage()
    {
        var first = Event(6416, 1, 2) with { DeviceId = Usb, DeviceClass = "DiskDrive", Name = "Example USB drive" };
        var mouse = Event(6416, 2, 3) with { DeviceId = @"USB\VID_0000&PID_0000", DeviceClass = "Mouse", Name = "Example mouse" };
        var again = first with { Id = 4, First = Start.AddMinutes(3), Last = Start.AddMinutes(3), DeviceId = Usb.ToLowerInvariant() };
        var report = Read(first, mouse, again);
        Assert.Equal(2, report.Devices.Length);
        var storage = Assert.Single(report.Devices, row => row.Class == "DiskDrive");
        Assert.Equal("Example USB drive", storage.Name);
        Assert.Equal(Start.AddMinutes(1), storage.First);
        Assert.Equal(Start.AddMinutes(3), storage.Last);
        Assert.Equal("new_usb_storage", Assert.Single(report.Notable).Fact);
        Assert.Null(report.Importance(4, null));
        Assert.Empty(Read(first with { Id = 5, First = Start.AddDays(-10), Last = Start.AddDays(-10) }, first, mouse, again).Notable);
    }
}
