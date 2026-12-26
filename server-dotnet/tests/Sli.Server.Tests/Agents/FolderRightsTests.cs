using System.Diagnostics;
using Sli.Server.Agents.FileAudit;
using Xunit;
using static Sli.Server.Agents.FileAudit.FileAuditAcl;
using static Sli.Server.Agents.FileAudit.FolderRights;

namespace Sli.Server.Tests.Agents;

public class FolderRightsTests(ITestOutputHelper output)
{
    private const string Domain = "S-1-5-21-100000001-200000002-300000003-";
    private const string User = Domain + "1001";
    private const string A = Domain + "2001", B = Domain + "2002", C = Domain + "2003";
    private const string Local = Domain + "3001";
    private const string Full = "D:(A;;FA;;;WD)";

    private static Folder Root(string acl, string share = Full) =>
        new("root", Parse(share), Parse(acl), true, true);

    private static FolderRights Create(Folder folder, Dictionary<string, string[]>? edges = null,
        bool enabled = true, bool groups = true, bool directory = true, bool accounts = true) =>
        new([folder], [new(User, "Example", enabled)], accounts, edges ?? new(), directory,
            [new(Local, "Local", [C])], groups);

    [Fact]
    public void GroupGetsOnlyItsOwnNetworkGrantInBothDirections()
    {
        var folder = Root($"D:(A;;0x1301bf;;;{User})(A;ID;FR;;;{B})", "D:(A;;0x1301bf;;;AU)");
        var rights = Create(folder, new() { [User] = [A], [A] = [B] });
        var person = Assert.Single(rights.People(folder, out _)!);
        Assert.Equal("change", person.Access.Word);
        Assert.Same(person.Access, Assert.Single(rights.Folders(User)).Access);
        var group = Assert.Single(rights.Folders(A)).Access;
        Assert.Same(group, rights.Calculate(folder, A).Value);
        Assert.Equal("read", group.Word);
        var way = Assert.Single(group.Ways);
        Assert.Equal("folder", way.Layer);
        Assert.Equal(new[] { A, B }, way.Chain);
        Assert.Equal(0x120089u, way.Mask);
    }

    [Fact]
    public void BroadOnlyGrantsDoNotBecomeGroupAccess()
    {
        var folder = Root("D:(A;;FA;;;AU)");
        var rights = Create(folder, new() { [User] = [A] });
        Assert.Equal("full", rights.Calculate(folder, User).Value!.Word);
        var result = rights.Calculate(folder, A);
        Assert.Null(result.Reason);
        Assert.Equal("none", result.Value!.Word);
        Assert.Empty(result.Value.Ways);
        Assert.Empty(rights.Folders(A));
    }

    [Fact]
    public void ShareGrantThroughGroupNeedsAnIndependentFolderGrant()
    {
        var folder = Root($"D:(A;;0x2;;;{User})(A;;FR;;;WD)", $"D:(A;;FA;;;{A})");
        var rights = Create(folder, new() { [User] = [A] });
        Assert.Equal(0x12008bu, rights.Calculate(folder, User).Value!.Mask);
        var group = Assert.Single(rights.Folders(A)).Access;
        Assert.Equal("read", group.Word);
        Assert.Equal("share", Assert.Single(group.Ways).Layer);
    }

    [Fact]
    public void NestedGroupUsesItsOwnShortestPathsEvenWhenPersonHasAnotherRoute()
    {
        var folder = Root($"D:(A;ID;0x1301bf;;;{Local})(A;;FR;;;{B})(A;;FR;;;{User})", "D:(A;;FR;;;WD)");
        var rights = Create(folder, new() { [User] = [B, A], [A] = [B, C], [B] = [C], [C] = [A] });
        var person = Assert.Single(rights.People(folder, out var reason)!);
        Assert.Null(reason);
        Assert.Same(person.Access, Assert.Single(rights.Folders(User, out reason)).Access);
        Assert.Null(reason);
        Assert.Equal(new[] { User, B }, person.Access.Ways.Single(w => w.Entry.Sid == B).Chain);
        Assert.Equal("read", person.Access.Word);
        var group = Assert.Single(rights.Folders(A, out reason)).Access;
        Assert.Null(reason);
        Assert.Equal("read", group.Word);
        Assert.Equal(new[] { B, Local }, group.Ways.Select(w => w.Entry.Sid));
        Assert.Equal(new[] { A, B }, group.Ways[0].Chain);
        Assert.Equal(new[] { A, C, Local }, group.Ways[1].Chain);
        Assert.True(group.Ways[1].Entry.Inherited);
        Assert.All(group.Ways, w => Assert.Equal(0x120089u, w.Mask));
        Assert.Equal(new[] { Local }, Assert.Single(rights.Calculate(folder, Local).Value!.Ways).Chain);
    }

    [Fact]
    public void GroupCannotBorrowPersonalGrantOnTheOtherSideOrAnUnrelatedMembership()
    {
        var folder = Root($"D:(A;;0x3;;;{A})(A;;0x4;;;{B})", $"D:(A;;0x1;;;{User})(A;;0x2;;;{B})(A;;0x4;;;WD)");
        var rights = Create(folder, new() { [User] = [A, B] });
        Assert.Equal(7u, rights.Calculate(folder, User).Value!.Mask);
        Assert.Equal(0u, rights.Calculate(folder, A).Value!.Mask);
        Assert.Equal(4u, rights.Calculate(folder, B).Value!.Mask);
        Assert.Empty(rights.Folders(A, out var reason));
        Assert.Null(reason);
    }

    [Fact]
    public void CommonMembershipCanLimitGroupAccessButDoesNotExplainIt()
    {
        var folder = Root($"D:(A;;0x3;;;{A})(A;;0x4;;;{B})", $"D:(D;;0x2;;;{B})(A;;0x7;;;{C})");
        var rights = Create(folder, new() { [User] = [A], ["S-1-1-0"] = [B], ["S-1-5-11"] = [C] });
        Assert.Equal(5u, rights.Calculate(folder, User).Value!.Mask);
        var group = rights.Calculate(folder, A).Value!;
        Assert.Equal(1u, group.Mask);
        Assert.Equal(A, Assert.Single(group.Ways).Entry.Sid);
        Assert.Equal(new Denial("share", 1, folder.Share.Aces[0], 2u), Assert.Single(group.Denials));
    }

    [Fact]
    public void DirectReadSurvivesPartialInheritedDenialWithoutGivingGroupPersonalRights()
    {
        var folder = Root($"D:(A;;FR;;;{User})(D;IO;FA;;;WD)(D;;0x2;;;{B})(D;ID;0x1301bf;;;{A})" +
            $"(D;;0x2;;;{B})(A;ID;0x1301bf;;;{Local})", "D:(A;;FR;;;AU)");
        var rights = Create(folder, new() { [User] = [A], [A] = [B], [B] = [C] });
        var person = Assert.Single(rights.People(folder, out _)!);
        Assert.Same(person.Access, Assert.Single(rights.Folders(User)).Access);
        Assert.Equal("read", person.Access.Word);
        Assert.Collection(person.Access.Denials,
            first => Assert.Equal(new Denial("folder", 3, folder.Acl.Aces[2], 2u), first),
            second => Assert.Equal(new Denial("folder", 4, folder.Acl.Aces[3], 0x10134u), second));
        var group = rights.Calculate(folder, A).Value!;
        Assert.Equal("none", group.Word);
        Assert.Empty(group.Ways);
        Assert.Equal(0x1301bdu, group.Denials[1].Mask);
        Assert.Empty(rights.Folders(A, out var reason));
        Assert.Null(reason);
    }

    [Fact]
    public void DenialsRespectPerLayerOrderEvenForBitsRemovedOnTheOtherSide()
    {
        var folder = Root($"D:(A;;0x3;;;{A})(D;;0x3;;;{B})(D;;0x5;;;{B})(A;;0x4;;;{A})",
            "D:(D;;0x2;;;AU)(A;;0x7;;;WD)");
        var rights = Create(folder, new() { [User] = [A], [A] = [B] });
        foreach (var sid in new[] { User, A })
        {
            var right = Assert.Single(rights.Folders(sid)).Access;
            Assert.Equal(1u, right.Mask);
            Assert.Collection(right.Denials,
                folderDeny => Assert.Equal(new Denial("folder", 3, folder.Acl.Aces[2], 4u), folderDeny),
                shareDeny => Assert.Equal(new Denial("share", 1, folder.Share.Aces[0], 2u), shareDeny));
            Assert.All(right.Ways, w => Assert.Equal(1u, w.Mask));
        }
    }

    [Fact]
    public void GroupAndPersonKeepVerifiedRowsWhenOtherDescriptorsAreIncomplete()
    {
        var complete = Root($"D:(A;;FR;;;{A})");
        foreach (var missing in new[] { complete with { ShareComplete = false }, complete with { AclComplete = false } })
        {
            var expected = missing.ShareComplete ? "acl_incomplete" : "share_incomplete";
            var rights = new FolderRights([missing, complete], [new(User, "Example", true)], true,
                new Dictionary<string, string[]> { [User] = [A] }, true, [], true);
            Assert.Null(rights.People(missing, out var reason));
            Assert.Equal(expected, reason);
            foreach (var sid in new[] { User, A })
            {
                Assert.Equal(new Result(null, expected), rights.Calculate(missing, sid));
                var row = Assert.Single(rights.Folders(sid, out reason));
                Assert.Equal(expected, reason);
                Assert.Same(complete, row.Folder);
                Assert.Equal("read", row.Access.Word);
            }
        }
    }

    [Fact]
    public void IncompleteGraphOrUnprovenIdentityIsNeverAGroupDenial()
    {
        var folder = Root($"D:(D;;FA;;;{A})(A;;FA;;;WD)");
        Dictionary<string, string[]> edges = new() { [User] = [A] };
        foreach (var (rights, expected) in new[]
        {
            (Create(folder, edges, groups: false), "local_groups_incomplete"),
            (Create(folder, edges, accounts: false), "accounts_incomplete"),
            (Create(folder, edges, directory: false), "directory_incomplete")
        })
        {
            Assert.Null(rights.People(folder, out var reason));
            Assert.Equal(expected, reason);
            foreach (var sid in new[] { User, A })
            {
                Assert.Equal(new Result(null, expected), rights.Calculate(folder, sid));
                Assert.Empty(rights.Folders(sid, out reason));
                Assert.Equal(expected, reason);
            }
        }
        var complete = Create(folder, new() { [A] = [B] });
        Assert.Empty(complete.Folders(A, out var unknown));
        Assert.Equal("account_unknown", unknown);
        Assert.Equal(new Result(null, unknown), complete.Calculate(folder, A));
    }

    [Theory]
    [InlineData("FA", "FA", "full")]
    [InlineData("GA", "GR", "read")]
    [InlineData("0x80000000", "FA", "read")]
    [InlineData("0x1200a9", "FA", "read")]
    [InlineData("0x20089", "FA", "read")]
    [InlineData("0x200a9", "FA", "read")]
    [InlineData("0x1301bf", "FA", "change")]
    [InlineData("0x1301ff", "FA", "change")]
    [InlineData("0x1301bf", "FR", "read")]
    [InlineData("0x1", "0x2", "none")]
    [InlineData("0x12008b", "FA", "special")]
    public void NetworkIntersection(string folderMask, string shareMask, string expected)
    {
        var folder = Root($"D:(A;;{folderMask};;;AU)", $"D:(A;;{shareMask};;;WD)");
        Assert.Equal(expected, Create(folder).Calculate(folder, User).Value!.Word);
    }

    [Fact]
    public void PersonalSpecialGrantRetainsDisabledAccount()
    {
        var folder = Root($"D:(A;;0xd0007;;;{User})");
        var rights = Create(folder, enabled: false);
        var person = Assert.Single(rights.People(folder, out var reason)!);
        Assert.Null(reason);
        Assert.False(person.Person.Enabled);
        Assert.Equal("special", person.Access.Word);
        Assert.Equal(new[] { "read", "create_files", "write", "delete", "change_rights", "take_ownership" },
            person.Access.Parts);
        Assert.Empty(person.Access.Ways.First().Chain);
        Assert.Same(person.Access, Assert.Single(rights.Folders(User)).Access);
    }

    [Fact]
    public void NestedGroupsReachServerGroupDespiteCycle()
    {
        var folder = Root($"D:(A;;FA;;;{Local})");
        var rights = Create(folder, new() { [User] = [A], [A] = [B], [B] = [C], [C] = [A] });
        var right = rights.Calculate(folder, User).Value!;
        Assert.Equal("full", right.Word);
        Assert.Equal(new[] { User, A, B, C, Local }, right.Ways.Single(w => w.Layer == "folder").Chain);
    }

    [Fact]
    public void ShortestPathsKeepAlternativeEntriesAndExcludeMaskedBits()
    {
        var folder = Root($"D:(A;;FR;;;{B})(A;;FR;;;{A})(A;;0x2;;;{C})(A;IO;FA;;;WD)", "D:(A;;FR;;;AU)");
        var rights = Create(folder, new() { [User] = [A, B, C], [A] = [B] });
        var ways = rights.Calculate(folder, User).Value!.Ways;
        Assert.Equal(new[] { A, B }, ways.Where(w => w.Layer == "folder").Select(w => w.Entry.Sid));
        Assert.Equal(new[] { User, B }, ways.Single(w => w.Entry.Sid == B).Chain);
        Assert.Equal("S-1-5-11", ways.Single(w => w.Layer == "share").Entry.Sid);
    }

    [Fact]
    public void FiveShortestWaysUseGroupNamesForTies()
    {
        var folder = Root($"D:(A;;FR;;;{Local})(A;;FR;;;{A})(A;;FR;;;{B})(A;;FR;;;{C})(A;;FR;;;AU)(A;;FR;;;{User})");
        var rights = new FolderRights([folder], [new(User, "Example", true)], true,
            new Dictionary<string, string[]> { [User] = [A, B, C], [C] = [Local] }, true, [], true,
            new Dictionary<string, string> { [A] = "Gamma", [B] = "Beta", [C] = "Alpha" });
        Assert.Equal(new[] { User, C, B, A, "S-1-1-0" },
            rights.Calculate(folder, User).Value!.Ways.Select(w => w.Entry.Sid));
    }

    [Theory]
    [InlineData("D:(D;;FA;;;" + A + ")(A;;FA;;;WD)", "none")]
    [InlineData("D:(A;ID;FR;;;WD)(D;;FA;;;" + A + ")", "read")]
    [InlineData("D:(A;OICIIO;FA;;;WD)", "none")]
    public void OrderedDenyAndInheritance(string acl, string expected)
    {
        var folder = Root(acl);
        var rights = Create(folder, new() { [User] = [A] });
        Assert.Equal(expected, rights.Calculate(folder, User).Value!.Word);
        if (expected == "none")
        {
            Assert.Empty(rights.People(folder, out _)!);
            Assert.Empty(rights.Folders(User));
        }
    }

    [Fact]
    public void UnknownNeverBecomesNoAccess()
    {
        var folder = Root(Full);
        void Unknown(FolderRights rights, Folder item, string code)
        {
            Assert.Equal(new Result(null, code), rights.Calculate(item, User));
            Assert.Null(rights.People(item, out var reason));
            Assert.Equal(code, reason);
        }
        Unknown(Create(folder, groups: false), folder, "local_groups_incomplete");
        Unknown(Create(folder, directory: false), folder, "directory_incomplete");
        Unknown(Create(folder, accounts: false), folder, "accounts_incomplete");
        foreach (var item in new[] { Root("D:(OA;;FA;;;WD)"), folder with { AclComplete = false } })
            Unknown(Create(item), item, "acl_incomplete");
        foreach (var item in new[] { Root(Full, "invalid"), folder with { ShareComplete = false } })
            Unknown(Create(item), item, "share_incomplete");
    }

    [Theory]
    [InlineData("D:(A;OICI;GA;;;WD)", "D:AI(A;CIOIID;FA;;;S-1-1-0)", false)]
    [InlineData("D:(A;CI;FR;;;WD)", "D:(A;;FR;;;AU)(A;CIID;FR;;;WD)", true)]
    [InlineData("D:(A;CI;FR;;;WD)", "D:P(A;CIID;FR;;;WD)", true)]
    [InlineData("D:(A;CI;FR;;;WD)", "D:(A;CI;FR;;;WD)", true)]
    [InlineData("D:(A;CIIO;FR;;;WD)", "D:(A;CIID;FR;;;WD)", false)]
    [InlineData("D:(A;OI;FR;;;WD)", "D:(A;OIIOID;FR;;;WD)", false)]
    [InlineData("D:(A;OICINP;FR;;;WD)", "D:(A;ID;FR;;;WD)", false)]
    [InlineData("D:(A;OINP;FR;;;WD)(A;;FA;;;AU)", "D:", false)]
    public void CompareInheritedEntries(string parent, string child, bool shown)
    {
        Assert.True(IsShown(Parse(parent), null));
        Assert.Equal(shown, IsShown(Parse(child), Parse(parent)));
    }

    [Fact]
    public void ReusesSixPairsAcrossTwentyMillionAssignments()
    {
        var timer = Stopwatch.StartNew();
        var accounts = Enumerable.Range(1000, 20000).Select(i => new Account(Domain + i, "Example", true)).ToArray();
        string[] masks = ["FA", "FR", "0x1301bf"];
        var folders = Enumerable.Range(0, 1000).Select(i =>
            Root($"D:(A;;{masks[i % 3]};;;AU)", i % 2 == 0 ? Full : "D:(A;;FR;;;WD)")
                with { Path = $"folder-{i}" }).ToArray();
        var rights = new FolderRights(folders, accounts, true, new Dictionary<string, string[]>(), true, [], true);
        Assert.Equal(20_000_000, folders.Sum(f => rights.People(f, out _)!.Count));
        Assert.Same(rights.People(folders[0], out _), rights.People(folders[6], out _));
        var access = rights.Folders(accounts[0].Sid).ToArray();
        Assert.Equal(1000, access.Length);
        Assert.Equal("full", access[0].Access.Word);
        Assert.Equal("read", access[3].Access.Word);
        output.WriteLine($"20,000 accounts x 1,000 folders, six pairs: {timer.Elapsed.TotalMilliseconds:F1} ms");
    }
}
