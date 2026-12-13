using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcDpapiAuditTests
{
    [Theory]
    [InlineData(4692, 0x8020000000000000UL, DcDpapiAudit.Success)]
    [InlineData(4693, 0x8010000000000000UL, DcDpapiAudit.Failure)]
    [InlineData(4692, 0x8030000000000000UL, "0x0000000000000000")]
    [InlineData(4693, 0UL, "0x0000000000000000")]
    public void Security_reader_never_requests_an_event_body(int id, ulong flags, string expected)
    {
        var xml = EventRecordProjection.RenderRecord("Security", id,
            () => ("Security", DcDpapiAudit.Provider, 0, 4L, DateTime.UnixEpoch, unchecked((long)flags)),
            () => throw new InvalidOperationException("Body access forbidden"));
        Assert.Equal(xml, DcDpapiAudit.Minimize(XElement.Parse(xml)));
        var projected = EventXml.Parse(xml, "fixture", "localhost", "Security");
        Assert.Equal(expected, projected["keywords"]!.ToString());
        Assert.Empty(projected["properties"]!.AsArray());
        foreach (string key in new[] { "user_id", "message", "machine_name" }) Assert.Null(projected[key]);
        var unsupported = EventRecordProjection.RenderRecord("Security", id,
            () => ("Security", DcDpapiAudit.Provider, 1, 7L, DateTime.UnixEpoch, null),
            () => throw new InvalidOperationException("Body access forbidden"));
        Assert.Null(DcDpapiAudit.Minimize(XElement.Parse(unsupported)));
        var foreign = EventRecordProjection.RenderRecord("Security", id,
            () => ("System", DcDpapiAudit.Provider, 0, 8L, DateTime.UnixEpoch, null),
            () => throw new InvalidOperationException("Body access forbidden"));
        Assert.Null(DcDpapiAudit.Minimize(XElement.Parse(foreign)));
    }

    [Fact]
    public void Dpapi_requires_explicit_auditing_and_is_not_a_legacy_requirement()
    {
        var requirement = Assert.Single(DcAuditPlan.Requirements([DcDpapiAudit.Group]));
        Assert.Equal("0cce922d-69ae-11d9-bed3-505054503030", requirement.Guid);
        Assert.Equal(3, requirement.Mask);
        Assert.DoesNotContain(WindowsAuditManager.Families["domain_controller"], item => item.Guid == requirement.Guid);
        Assert.All(DcDpapiAudit.EventIds, id => Assert.Contains(id, DcAuditPlan.ExplicitEventIds));
    }
}
