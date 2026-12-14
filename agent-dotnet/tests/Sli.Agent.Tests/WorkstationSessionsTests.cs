using System.Text.Json.Nodes;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class WorkstationSessionsTests
{
    [Theory]
    [InlineData("RDP-Tcp#7","rdp_label")]
    [InlineData("RDP-Tcp#3-other","unknown")]
    [InlineData("Console","console")]
    [InlineData("Hyper-V session","unknown")]
    [InlineData(null,"unknown")]
    public void Windows_reader_skips_event_body_and_keeps_only_session_category(string? input,string expected)
    {
        foreach (int id in WorkstationSessions.EventIds)
        {
            var xml = EventRecordProjection.RenderRecord("Security",id,
                () => ("Security",HostIntegrityAudit.Provider,0,98,DateTime.UnixEpoch,0x0020000000000000L),
                () => throw new InvalidOperationException("event body must not be read"), () => "ws.example.test", () => input);
            Assert.Equal(xml,WorkstationSessions.Minimize(XElement.Parse(xml)));
            Assert.Contains(">"+expected+"<",xml);
            Assert.DoesNotContain("SessionName",xml);
            if (input is not null) Assert.DoesNotContain(input,xml);
            var foreign = EventRecordProjection.RenderRecord("Security",id,
                () => ("Security","foreign",0,99,DateTime.UnixEpoch,0x0020000000000000L),
                () => throw new InvalidOperationException(), () => "ws.example.test", () => throw new InvalidOperationException());
            Assert.Null(WorkstationSessions.Minimize(XElement.Parse(foreign)));
        }
    }

    [Fact]
    public void Explicit_selection_and_enabled_logon_family_are_both_required()
    {
        var config = new JsonObject();
        Assert.False(WorkstationPolicy.Parse(config).SessionEnabled(4778));
        config["allow_event_ids"]=new JsonArray(4624,4778,4779);
        var plan = WorkstationPolicy.Parse(config);
        Assert.True(WorkstationAuditPlan.Allows(plan,WorkstationSessions.Group));
        Assert.True(plan.SessionEnabled(4779));
        config["deny_event_ids"]=new JsonArray(4778);
        Assert.False(WorkstationPolicy.Parse(config).SessionEnabled(4778));
        Assert.False(WorkstationAuditPlan.Allows(WorkstationPolicy.Parse(config),WorkstationSessions.Group));
        config["families"] = new JsonObject { ["logons"]=false };
        Assert.False(WorkstationPolicy.Parse(config).SessionEnabled(4779));
    }
}
