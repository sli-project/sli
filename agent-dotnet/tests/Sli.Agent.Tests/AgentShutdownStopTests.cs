using System.Xml.Linq;
using Sli.Agent.Core;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class AgentShutdownStopTests
{
    private static readonly XNamespace Ns = EventXml.Namespace;
    private static readonly DateTimeOffset Measured1074 = DateTimeOffset.Parse("2026-12-24T18:19:10.657Z");
    private static readonly DateTimeOffset MeasuredStop = DateTimeOffset.Parse("2026-12-24T18:19:11.920Z");
    private static readonly DateTimeOffset Measured6006 = DateTimeOffset.Parse("2026-12-24T18:19:12.057Z");

    private static AgentShutdownStop.NeighbourRecord Event(int id, string? provider, long recordId, DateTimeOffset time) =>
        new(id, provider, recordId, time);

    [Fact]
    public void Measured_restart_is_recognized_as_windows_shutdown()
    {
        var stop = new AgentShutdownStop.StopRecord(101, MeasuredStop);
        var before = Event(1074, "User32", 100, Measured1074);
        var after = Event(6006, "EventLog", 102, Measured6006);

        Assert.True(AgentShutdownStop.IsWindowsShutdown(stop, before, after));
        Assert.True(AgentShutdownStop.IsWindowsShutdown(stop,
            before with { Provider = "user32" }, after with { Provider = "eventlog" }));
        Assert.True(AgentShutdownStop.IsWindowsShutdown(stop, before,
            after with { TimeUtc = MeasuredStop.AddSeconds(60) }));
    }

    [Fact]
    public void Missing_1074_is_not_windows_shutdown()
    {
        var stop = new AgentShutdownStop.StopRecord(101, MeasuredStop);
        var after = Event(6006, "EventLog", 102, Measured6006);

        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop, before: null, after));
    }

    [Fact]
    public void Cancelled_shutdown_1075_after_1074_is_not_windows_shutdown()
    {
        var stop = new AgentShutdownStop.StopRecord(102, MeasuredStop);
        var before = Event(1075, "User32", 101, Measured1074.AddMilliseconds(500));
        var after = Event(6006, "EventLog", 103, Measured6006);

        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop, before, after));
    }

    [Fact]
    public void Log_start_6005_between_old_1074_and_stop_is_not_windows_shutdown()
    {
        var stop = new AgentShutdownStop.StopRecord(201, MeasuredStop);
        var before = Event(6005, "EventLog", 200, MeasuredStop.AddMinutes(-5));
        var after = Event(6006, "EventLog", 202, Measured6006);

        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop, before, after));
    }

    [Fact]
    public void Stop_followed_by_shutdown_two_minutes_later_is_not_windows_shutdown()
    {
        var stop = new AgentShutdownStop.StopRecord(101, MeasuredStop);
        // Nearest after is 1074 (shutdown initiated 2 minutes after stop).
        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop,
            Event(6005, "EventLog", 90, MeasuredStop.AddHours(-1)),
            Event(1074, "User32", 102, MeasuredStop.AddMinutes(2))));
        // Even with an earlier 1074, 6006 two minutes after stop exceeds 60 seconds.
        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop,
            Event(1074, "User32", 100, Measured1074),
            Event(6006, "EventLog", 102, MeasuredStop.AddMinutes(2))));
    }

    [Fact]
    public void Planned_shutdown_in_ten_minutes_with_immediate_stop_is_not_windows_shutdown()
    {
        var plannedAt = Measured1074;
        var stopAt = plannedAt.AddSeconds(5);
        var shutdownAt = plannedAt.AddMinutes(10);

        Assert.False(AgentShutdownStop.IsWindowsShutdown(
            new AgentShutdownStop.StopRecord(101, stopAt),
            Event(1074, "User32", 100, plannedAt),
            Event(6006, "EventLog", 102, shutdownAt)));
    }

    [Fact]
    public void Power_loss_6005_or_missing_after_record_is_not_windows_shutdown()
    {
        var stop = new AgentShutdownStop.StopRecord(101, MeasuredStop);
        var before = Event(1074, "User32", 100, Measured1074);

        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop, before,
            Event(6005, "EventLog", 102, MeasuredStop.AddSeconds(5))));
        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop, before, after: null));
    }

    [Theory]
    [InlineData("OtherProvider", "EventLog")]
    [InlineData("EventLog", "EventLog")]
    [InlineData(null, "EventLog")]
    [InlineData("User32", "Microsoft-Windows-Eventlog")]
    [InlineData("User32", "User32")]
    [InlineData("User32", null)]
    public void Wrong_provider_is_not_windows_shutdown(string? beforeProvider, string? afterProvider)
    {
        var stop = new AgentShutdownStop.StopRecord(101, MeasuredStop);
        var before = Event(1074, beforeProvider, 100, Measured1074);
        var after = Event(6006, afterProvider, 102, Measured6006);

        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop, before, after));
    }

    [Fact]
    public void Request_age_boundaries_are_enforced_inclusively_at_60_minutes()
    {
        var stop = new AgentShutdownStop.StopRecord(101, MeasuredStop);
        var after = Event(6006, "EventLog", 102, Measured6006);

        Assert.True(AgentShutdownStop.IsWindowsShutdown(stop,
            Event(1074, "User32", 100, MeasuredStop.AddMinutes(-60)), after));
        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop,
            Event(1074, "User32", 100, MeasuredStop.AddMinutes(-60).AddSeconds(-1)), after));
        Assert.True(AgentShutdownStop.IsWindowsShutdown(stop,
            Event(1074, "User32", 100, MeasuredStop), after));
        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop,
            Event(1074, "User32", 100, MeasuredStop.AddSeconds(1)), after));

        // MarkXml reflects the same exact 60-minute and 60-second bounds.
        string xml = Build7036Xml(101, MeasuredStop,
            "<EventData><Data Name='param1'>SLIAgentNet</Data><Data Name='param2'>stopped</Data></EventData>");
        Assert.Single(FindShutdownNodes(EventXml.ParseBounded(AgentShutdownStop.MarkXml(xml,
            (_, _) => (Event(1074, "User32", 100, MeasuredStop.AddMinutes(-60)), after)))));
        Assert.Empty(FindShutdownNodes(EventXml.ParseBounded(AgentShutdownStop.MarkXml(xml,
            (_, _) => (Event(1074, "User32", 100, MeasuredStop.AddMinutes(-60).AddSeconds(-1)), after)))));
        Assert.Empty(FindShutdownNodes(EventXml.ParseBounded(AgentShutdownStop.MarkXml(xml,
            (_, _) => (Event(1074, "User32", 100, MeasuredStop.AddSeconds(1)), after)))));
    }

    [Fact]
    public void Stop_to_log_stop_boundaries_are_enforced_inclusively_at_60_seconds()
    {
        var stop = new AgentShutdownStop.StopRecord(101, MeasuredStop);
        var before = Event(1074, "User32", 100, Measured1074);

        Assert.True(AgentShutdownStop.IsWindowsShutdown(stop, before,
            Event(6006, "EventLog", 102, MeasuredStop.AddSeconds(60))));
        Assert.False(AgentShutdownStop.IsWindowsShutdown(stop, before,
            Event(6006, "EventLog", 102, MeasuredStop.AddSeconds(61))));
        Assert.True(AgentShutdownStop.IsWindowsShutdown(stop, before,
            Event(6006, "EventLog", 102, MeasuredStop)));

        string xml = Build7036Xml(101, MeasuredStop,
            "<EventData><Data Name='param1'>SLIAgentNet</Data><Data Name='param2'>stopped</Data></EventData>");
        Assert.Single(FindShutdownNodes(EventXml.ParseBounded(AgentShutdownStop.MarkXml(xml,
            (_, _) => (before, Event(6006, "EventLog", 102, MeasuredStop.AddSeconds(60)))))));
        Assert.Empty(FindShutdownNodes(EventXml.ParseBounded(AgentShutdownStop.MarkXml(xml,
            (_, _) => (before, Event(6006, "EventLog", 102, MeasuredStop.AddSeconds(61)))))));
    }

    [Fact]
    public void Unfinished_restart_from_morning_does_not_hide_evening_manual_stop()
    {
        var requestedAt = DateTimeOffset.Parse("2026-12-24T08:00:00Z");
        var stoppedAt = DateTimeOffset.Parse("2026-12-24T18:00:00Z");
        var logStoppedAt = DateTimeOffset.Parse("2026-12-24T18:00:30Z");

        Assert.False(AgentShutdownStop.IsWindowsShutdown(
            new AgentShutdownStop.StopRecord(101, stoppedAt),
            Event(1074, "User32", 100, requestedAt),
            Event(6006, "EventLog", 102, logStoppedAt)));

        string xml = Build7036Xml(101, stoppedAt,
            "<EventData><Data Name='param1'>SLIAgentNet</Data><Data Name='param2'>stopped</Data></EventData>");
        string result = AgentShutdownStop.MarkXml(xml,
            (_, _) => (Event(1074, "User32", 100, requestedAt), Event(6006, "EventLog", 102, logStoppedAt)));
        Assert.Empty(FindShutdownNodes(EventXml.ParseBounded(result)));
    }

    [Fact]
    public void Backwards_clock_and_out_of_order_records_are_not_windows_shutdown()
    {
        // Clock moved back by 3 hours between 1074 and the stop/6006 pair.
        var shiftedStop = MeasuredStop.AddHours(-3);
        var shifted6006 = Measured6006.AddHours(-3);
        Assert.False(AgentShutdownStop.IsWindowsShutdown(
            new AgentShutdownStop.StopRecord(101, shiftedStop),
            Event(1074, "User32", 100, Measured1074),
            Event(6006, "EventLog", 102, shifted6006)));

        // Clock stepped backwards slightly between 7036 and 6006 (within 60 s).
        Assert.False(AgentShutdownStop.IsWindowsShutdown(
            new AgentShutdownStop.StopRecord(101, MeasuredStop),
            Event(1074, "User32", 100, Measured1074),
            Event(6006, "EventLog", 102, MeasuredStop.AddSeconds(-2))));

        // Out-of-order record numbers are rejected even when timestamps look normal.
        Assert.False(AgentShutdownStop.IsWindowsShutdown(
            new AgentShutdownStop.StopRecord(101, MeasuredStop),
            Event(1074, "User32", 101, Measured1074),
            Event(6006, "EventLog", 102, Measured6006)));
        Assert.False(AgentShutdownStop.IsWindowsShutdown(
            new AgentShutdownStop.StopRecord(101, MeasuredStop),
            Event(1074, "User32", 100, Measured1074),
            Event(6006, "EventLog", 101, Measured6006)));
    }

    [Theory]
    [InlineData("2026-12-24T18:19:11Z", "2026-12-24T17:19:11.0000000Z", "2026-12-24T18:19:11.0000000Z", "2026-12-24T18:20:11.0000000Z")]
    [InlineData("2026-12-24T18:19:11.1234567Z", "2026-12-24T17:19:11.1234567Z", "2026-12-24T18:19:11.1234567Z", "2026-12-24T18:20:11.1234567Z")]
    public void Queries_include_both_time_bounds_for_stop_times_without_fractions_and_with_seven_digits(
        string systemTimeText, string expectedBeforeStart, string expectedStopUtc, string expectedAfterEnd)
    {
        string xml = $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='Service Control Manager'/><EventID>7036</EventID><EventRecordID>101</EventRecordID><TimeCreated SystemTime='{systemTimeText}'/><Channel>System</Channel><Computer>dc.example.test</Computer></System><EventData><Data Name='param1'>SLIAgentNet</Data><Data Name='param2'>stopped</Data></EventData></Event>";
        DateTimeOffset? queriedTime = null;
        string result = AgentShutdownStop.MarkXml(xml, (id, stopTime) =>
        {
            Assert.Equal(101L, id);
            queriedTime = stopTime;
            return (Event(1074, "User32", 100, stopTime.AddMinutes(-60)),
                Event(6006, "EventLog", 102, stopTime.AddSeconds(60)));
        });

        Assert.NotNull(queriedTime);
        Assert.Equal(expectedStopUtc, queriedTime.Value.UtcDateTime.ToString("O"));
        Assert.Single(FindShutdownNodes(EventXml.ParseBounded(result)));

        string beforeQuery = AgentShutdownStop.BeforeQuery(101, queriedTime.Value);
        Assert.Contains("EventRecordID < 101", beforeQuery);
        Assert.Contains($"@SystemTime >= '{expectedBeforeStart}'", beforeQuery);
        Assert.Contains($"@SystemTime <= '{expectedStopUtc}'", beforeQuery);

        string afterQuery = AgentShutdownStop.AfterQuery(101, queriedTime.Value);
        Assert.Contains("EventRecordID > 101", afterQuery);
        Assert.Contains($"@SystemTime >= '{expectedStopUtc}'", afterQuery);
        Assert.Contains($"@SystemTime <= '{expectedAfterEnd}'", afterQuery);
    }

    [Theory]
    [InlineData("param1", "SLIAgentNet", "param2", "stopped")]
    [InlineData("param1", "SLI Agent .NET", "param2", "остановлена")]
    [InlineData("param1", "sli agent .net", "param2", "ОСТАНОВЛЕНО")]
    [InlineData("ServiceName", "sliagentnet", "State", "1")]
    public void Own_service_stop_gets_single_windows_shutdown_field(
        string serviceKey, string service, string stateKey, string state)
    {
        string xml = Build7036Xml(101, MeasuredStop,
            $"<EventData><Data Name='{serviceKey}'>{service}</Data><Data Name='{stateKey}'>{state}</Data></EventData>");
        long? queriedRecord = null;
        DateTimeOffset? queriedTime = null;
        string marked = AgentShutdownStop.MarkXml(xml, (id, stopTime) =>
        {
            queriedRecord = id;
            queriedTime = stopTime;
            return (Event(1074, "User32", 100, Measured1074), Event(6006, "EventLog", 102, Measured6006));
        });

        Assert.Equal(101L, queriedRecord);
        Assert.Equal(MeasuredStop, queriedTime);
        var root = EventXml.ParseBounded(marked);
        var marks = FindShutdownNodes(root);
        var mark = Assert.Single(marks);
        Assert.Equal(Ns + "Data", mark.Name);
        Assert.Equal("WindowsShutdown", (string?)mark.Attribute("Name"));
        Assert.Equal("true", mark.Value);
        Assert.NotNull(EventXml.Parse(marked, "dc.example.test", "dc.example.test", "System"));
    }

    [Theory]
    [InlineData("OtherService", "stopped")]
    [InlineData("SLIAgent", "stopped")]
    [InlineData("SLIAgentNet", "running")]
    [InlineData("SLIAgentNet", "работает")]
    [InlineData("SLIAgentNet", "paused")]
    [InlineData("SLIAgentNet", "")]
    public void Other_service_running_or_unknown_state_does_no_lookup_and_no_mark(string service, string state)
    {
        string xml = Build7036Xml(101, MeasuredStop,
            $"<EventData><Data Name='param1'>{service}</Data><Data Name='param2'>{state}</Data></EventData>");
        bool called = false;
        string result = AgentShutdownStop.MarkXml(xml, (_, _) =>
        {
            called = true;
            return (Event(1074, "User32", 100, Measured1074), Event(6006, "EventLog", 102, Measured6006));
        });

        Assert.False(called);
        Assert.Empty(FindShutdownNodes(EventXml.ParseBounded(result)));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void Preexisting_windows_shutdown_fields_are_stripped_from_all_locations_and_cases(bool decisionTrue, bool lookupThrows)
    {
        string payload = """
            <EventData>
                <Data Name='param1'>SLIAgentNet</Data>
                <Data Name='param2'>stopped</Data>
                <Data Name='WindowsShutdown'>true</Data>
                <Data Name='windowsshutdown'>true</Data>
            </EventData>
            <EventData>
                <Data Name='WINDOWSSHUTDOWN'>true</Data>
            </EventData>
            <UserData>
                <Custom xmlns='http://example.test/provider'>
                    <WindowsShutdown>true</WindowsShutdown>
                    <windowsshutdown>true</windowsshutdown>
                    <Data Name='WindowsShutdown'>true</Data>
                </Custom>
            </UserData>
            """;
        string xml = Build7036Xml(101, MeasuredStop, payload);

        string result = AgentShutdownStop.MarkXml(xml, (_, _) =>
        {
            if (lookupThrows) throw new InvalidOperationException("event log read failed");
            return decisionTrue
                ? (Event(1074, "User32", 100, Measured1074), Event(6006, "EventLog", 102, Measured6006))
                : (null, null);
        });

        var root = EventXml.ParseBounded(result);
        var marks = FindShutdownNodes(root);
        if (decisionTrue)
        {
            var single = Assert.Single(marks);
            Assert.Equal(Ns + "Data", single.Name);
            Assert.Equal("WindowsShutdown", (string?)single.Attribute("Name"));
            Assert.Equal("true", single.Value);
            Assert.Equal(Ns + "EventData", single.Parent?.Name);
        }
        else
        {
            Assert.Empty(marks);
        }
        Assert.DoesNotContain(root.Descendants(Ns + "UserData").Descendants(),
            e => e.Name.LocalName.Equals("WindowsShutdown", StringComparison.OrdinalIgnoreCase)
                || string.Equals((string?)e.Attribute("Name"), "WindowsShutdown", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Preexisting_mark_is_stripped_even_for_other_service_without_lookup()
    {
        string xml = Build7036Xml(101, MeasuredStop,
            "<EventData><Data Name='param1'>OtherService</Data><Data Name='param2'>stopped</Data><Data Name='WindowsShutdown'>true</Data></EventData>");
        bool called = false;

        string result = AgentShutdownStop.MarkXml(xml, (_, _) =>
        {
            called = true;
            return (null, null);
        });

        Assert.False(called);
        Assert.Empty(FindShutdownNodes(EventXml.ParseBounded(result)));
    }

    private static string Build7036Xml(long recordId, DateTimeOffset time, string payload, string provider = "Service Control Manager") =>
        $"<Event xmlns='{EventXml.Namespace}'><System><Provider Name='{provider}'/><EventID>7036</EventID><EventRecordID>{recordId}</EventRecordID><TimeCreated SystemTime='{time.UtcDateTime:O}'/><Channel>System</Channel><Computer>dc.example.test</Computer></System>{payload}</Event>";

    private static XElement[] FindShutdownNodes(XElement root) =>
        root.Descendants()
            .Where(e => e.Name.LocalName.Equals("WindowsShutdown", StringComparison.OrdinalIgnoreCase)
                || string.Equals((string?)e.Attribute("Name"), "WindowsShutdown", StringComparison.OrdinalIgnoreCase))
            .ToArray();
}
