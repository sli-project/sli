using System.Text.Json.Nodes;
using Sli.Server.Ad;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed class AdActivityFromLogonsTests
{
    const string Earlier = "2026-12-15T05:10:00+00:00";
    const string Later = "2026-12-21T07:20:00+00:00";

    static JsonObject DirectoryRow() => new()
    {
        ["activity_at"] = Earlier, ["activity_source"] = "lastLogonTimestamp"
    };

    [Fact]
    public void Newer_logon_event_replaces_replicated_timestamp()
    {
        var row = DirectoryRow();
        AdInventoryRows.PreferNewerLogon(row, new JsonObject { ["at_utc"] = Later });
        Assert.Equal(Later, row["activity_at"]!.GetValue<string>());
        Assert.Equal("windows_logon_event", row["activity_source"]!.GetValue<string>());
    }

    [Fact]
    public void Older_logon_event_keeps_directory_value()
    {
        var row = DirectoryRow();
        row["activity_at"] = Later;
        var before = row.DeepClone();
        AdInventoryRows.PreferNewerLogon(row, new JsonObject { ["at_utc"] = Earlier });
        Assert.True(JsonNode.DeepEquals(before, row));
    }

    [Fact]
    public void Equal_logon_time_keeps_directory_source()
    {
        var row = DirectoryRow();
        AdInventoryRows.PreferNewerLogon(row, new JsonObject { ["at_utc"] = "2026-12-15T12:10:00+07:00" });
        Assert.True(JsonNode.DeepEquals(DirectoryRow(), row));
    }

    [Fact]
    public void Missing_or_invalid_workplace_time_keeps_row()
    {
        var row = DirectoryRow();
        foreach (var workplace in new JsonObject?[] { null, new(), new() { ["at_utc"] = null }, new() { ["at_utc"] = "not a date" } })
        {
            AdInventoryRows.PreferNewerLogon(row, workplace);
            Assert.True(JsonNode.DeepEquals(DirectoryRow(), row));
        }
    }

    [Fact]
    public void Missing_activity_takes_logon_time()
    {
        var row = new JsonObject { ["activity_at"] = null };
        AdInventoryRows.PreferNewerLogon(row, new JsonObject { ["at_utc"] = Later });
        Assert.Equal(Later, row["activity_at"]!.GetValue<string>());
        Assert.Equal("windows_logon_event", row["activity_source"]!.GetValue<string>());
    }
}
