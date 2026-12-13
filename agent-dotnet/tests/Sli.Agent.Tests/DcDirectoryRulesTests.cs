using System.Runtime.Versioning;
using System.Security.AccessControl;
using Sli.Agent.Core;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

[SupportedOSPlatform("windows")]
public sealed class DcDirectoryRulesTests
{
    [Theory]
    [InlineData(DcAuditPlan.ReplicationRights, 7)]
    [InlineData(DcAuditPlan.GpoChildren, 3)]
    public void Scoped_rules_are_idempotent_and_preserve_unrelated_entries(string scope, int target)
    {
        if (!OperatingSystem.IsWindows()) return;
        const string source = "S:(AU;SA;RP;;;WD)(AU;CISA;WP;;;AU)";
        string first = WindowsAuditApi.WithDirectoryMask(scope, source, 1);
        string applied = WindowsAuditApi.WithDirectoryMask(scope, first, target);
        Assert.Equal(target, WindowsAuditApi.DirectoryAuditMask(scope, applied));
        Assert.Equal(applied, WindowsAuditApi.WithDirectoryMask(scope, applied, target));
        Assert.Equal(first, WindowsAuditApi.WithDirectoryMask(scope, applied, 1));
        Assert.Equal(source, WindowsAuditApi.WithDirectoryMask(scope, applied, 0));
        var descriptor = new RawSecurityDescriptor(applied);
        Assert.Null(descriptor.DiscretionaryAcl);
        var entries = descriptor.SystemAcl!.OfType<ObjectAce>().ToArray();
        Assert.Equal(scope == DcAuditPlan.GpoChildren ? 2 : 3, entries.Length);
        Assert.All(entries, ace => {
            Assert.Equal(AceQualifier.SystemAudit, ace.AceQualifier);
            Assert.True(ace.AceFlags.HasFlag(AceFlags.SuccessfulAccess));
            Assert.False(ace.AceFlags.HasFlag(AceFlags.FailedAccess));
        });
        if (scope == DcAuditPlan.ReplicationRights)
            Assert.All(entries, ace => {
                Assert.Equal(0x100, ace.AccessMask);
                Assert.Equal(AceFlags.SuccessfulAccess, ace.AceFlags);
                Assert.Equal(ObjectAceFlags.ObjectAceTypePresent, ace.ObjectAceFlags);
            });
        else
        {
            var create = Assert.Single(entries, ace => ace.AccessMask == 1);
            var delete = Assert.Single(entries, ace => ace.AccessMask == 0x10000);
            Assert.Equal(create.ObjectAceType, delete.InheritedObjectAceType);
            Assert.Equal(new Guid("f30e3bc2-9ff0-11d1-b603-0000f80367c1"), create.ObjectAceType);
            Assert.Equal(AceFlags.SuccessfulAccess, create.AceFlags);
            Assert.Equal(AceFlags.SuccessfulAccess | AceFlags.ContainerInherit | AceFlags.InheritOnly |
                         AceFlags.NoPropagateInherit, delete.AceFlags);
        }
    }
}
