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
