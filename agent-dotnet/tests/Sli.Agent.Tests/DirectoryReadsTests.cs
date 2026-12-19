using System.Text.Json.Nodes;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public class DirectoryReadsTests
{
    [Fact]
    public void Settings_are_read_again_after_ten_minutes_a_write_or_a_failure()
    {
        long now = 0;
        int calls = 0;
        bool fail = false;
        var reads = new DirectoryReads(() => now);
        JsonObject Script(JsonObject request)
        {
            calls++;
            return fail ? throw new InvalidDataException() : new JsonObject { ["sddl"] = "S:" + calls };
        }
        string Read(string? key = null) => reads.Run(new JsonObject { ["backupKey"] = key }, Script)["sddl"]!.ToString();
        void Write() => reads.Run(new JsonObject { ["expected"] = "S:", ["sddl"] = "S:new" }, Script);

        Assert.Equal("S:1", Read());
        now += DirectoryReads.Lifetime - 1;
        Assert.Equal("S:1", Read());
        Assert.Equal("S:2", Read("another"));
        now++;
        Assert.Equal("S:3", Read());

        Write();
        Assert.Equal("S:5", Read());

        fail = true;
        Assert.Throws<InvalidDataException>(Write);
        Assert.Throws<InvalidDataException>(() => Read());
        fail = false;
        Assert.Equal("S:8", Read());
        Assert.Equal("S:8", Read());
    }
}
