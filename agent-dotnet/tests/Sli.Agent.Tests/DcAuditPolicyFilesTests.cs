using System.Text;
using Sli.Agent.Tests.Support;
using Sli.Agent.Windows;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class DcAuditPolicyFilesTests
{
    // beta1/results/sample-sliqa-audit-gpo-1223.md §§1–3. Script-written on
    // SLIQA-DC01, read by Windows before and after the change. Not a GPMC export.
    internal static byte[] Ini(uint version) =>
        Encoding.ASCII.GetBytes($"[General]\r\nVersion={version}\r\ndisplayName=New Group Policy Object\r\n");
    private const string Rows =
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
        ",System,Audit Process Creation,{0cce922b-69ae-11d9-bed3-505054503030},Success,,1\r\n" +
        ",System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},";
    private const string Template =
        "[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[Registry Values]\r\n" +
        "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\SCENoApplyLegacyAuditPolicy=4,1\r\n";

    [Fact]
    public void Published_bytes_match_both_versions_and_restore_exactly()
    {
        var root = Helpers.TempDirectory();
        try
        {
            File.WriteAllBytes(Path.Combine(root, "GPT.INI"), Ini(0));
            var empty = DcAuditPolicyFiles.Read(root);
            var entries = new Dictionary<string, int> { ["process_creation"] = 1, ["logon"] = 3 };
            var first = empty.Build(0, entries);
            var operation = Guid.NewGuid();
            string temporary = Path.Combine(root, "." + operation.ToString("N") + ".tmp");
            File.WriteAllBytes(temporary, first.Audit![..25]);
            Assert.Throws<InvalidDataException>(() => DcAuditPolicyFiles.Read(root));
            DcAuditPolicyFiles.RecoverTemporary(root, operation, empty, first);
            Assert.False(File.Exists(temporary));
            first.Write(root, empty);
            var actual = DcAuditPolicyFiles.Read(root);
            Assert.Equal(Ini(1), actual.Ini);
            Assert.Equal(Encoding.UTF8.GetBytes(Rows + "Success and Failure,,3\r\n"), actual.Audit);
            Assert.Equal(new byte[] { 255, 254 }.Concat(Encoding.Unicode.GetBytes(Template)), actual.Template);
            Assert.Equal("[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]" +
                "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]",
                DcAuditPolicyFiles.Extensions);
            Assert.Equal(entries, actual.Parse(1));
            entries["logon"] = 1;
            var second = first.Build(1, entries);
            second.Write(root, first);
            var changed = DcAuditPolicyFiles.Read(root);
            Assert.Equal(Ini(2), changed.Ini);
            Assert.Equal(Encoding.UTF8.GetBytes(Rows + "Success,,1\r\n"), changed.Audit);
            Assert.Equal(first.Template, changed.Template);
            Assert.True(changed.Matches(first.Build(1, entries)));
            Assert.Throws<InvalidDataException>(() => changed.Parse(1));
            first.Write(root, second);
            Assert.True(DcAuditPolicyFiles.Read(root).Matches(first));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void Reads_bom_and_uppercase_ids_preserves_unknown_ini_lines_and_rejects_malformed_values()
    {
        var before = new DcAuditPolicyFiles([.. Ini(65536), .. "Other=kept\r\n"u8], null, null);
        var files = before.Build(65536, new Dictionary<string, int> { ["logon"] = 3 });
        Assert.Equal(Ini(65537).Concat("Other=kept\r\n"u8.ToArray()), files.Ini);
        string upper = (Rows + "Success,,1\r\n").Replace("0cce", "0CCE").Replace("69ae", "69AE");
        var bom = files with { Audit = [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes(upper)] };
        Assert.Equal(1, bom.Parse(65537)["logon"]);
        Assert.Throws<InvalidDataException>(() => (files with { Audit = Encoding.UTF8.GetBytes(Rows + "Success,,3\r\n") }).Parse(65537));
        Assert.Throws<InvalidDataException>(() => (files with { Ini = [.. Ini(65537), .. "Version=1\r\n"u8] }).Parse(65537));
        Assert.Throws<InvalidDataException>(() => before.Build(65536, new Dictionary<string, int> { ["logon,other"] = 1 }));
        Assert.Throws<InvalidDataException>(() => before.Build(65536, new Dictionary<string, int> { ["logon"] = 4 }));
    }
}
