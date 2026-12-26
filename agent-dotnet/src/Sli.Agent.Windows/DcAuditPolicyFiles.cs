using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Sli.Agent.Core;

namespace Sli.Agent.Windows;

internal sealed record DcAuditPolicyFiles(byte[] Ini, byte[]? Audit, byte[]? Template)
{
    internal const string Extensions = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]"
        + "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]";
    private const string Header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value";
    private static readonly string[] Labels = ["", "Success", "Failure", "Success and Failure"];
    private static readonly byte[] Security =
    [
        .. Encoding.Unicode.GetPreamble(),
        .. Encoding.Unicode.GetBytes("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n"
            + "[Registry Values]\r\nMACHINE\\System\\CurrentControlSet\\Control\\Lsa\\SCENoApplyLegacyAuditPolicy=4,1\r\n")
    ];
    private static readonly string[] Paths =
    [
        Path.Combine("Machine", "Microsoft", "Windows NT", "Audit", "audit.csv"),
        Path.Combine("Machine", "Microsoft", "Windows NT", "SecEdit", "GptTmpl.inf"), "GPT.INI"
    ];

    internal static uint Next(uint version) => (version & 0xffff0000u) | ((version & 65535u) == 65535 ? 1u : (version & 65535u) + 1);

    private byte[] Version(uint expected, uint next)
    {
        // Lossless single-byte view keeps every unrelated byte, including displayName.
        string text = Encoding.Latin1.GetString(Ini);
        if (text.Contains('\0') || !text.StartsWith("[General]\r\n", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
        var lines = text.Split("\r\n");
        int found = -1;
        bool general = true;
        for (int i = 1; i < lines.Length; ++i)
        {
            var line = lines[i].Trim();
            if (line.Contains('\r') || line.Contains('\n')) throw new InvalidDataException();
            if (line.StartsWith('[')) general = false;
            var parts = line.Split('=', 2);
            if (!parts[0].Trim().Equals("Version", StringComparison.OrdinalIgnoreCase)) continue;
            if (!general || found >= 0 || parts.Length != 2 || !uint.TryParse(parts[1], NumberStyles.None,
                CultureInfo.InvariantCulture, out var parsed) || parsed != expected) throw new InvalidDataException();
            found = i;
        }
        if (found < 0) throw new InvalidDataException();
        lines[found] = lines[found][..(lines[found].IndexOf('=') + 1)] + next.ToString(CultureInfo.InvariantCulture);
        return Encoding.Latin1.GetBytes(string.Join("\r\n", lines));
    }

    internal DcAuditPolicyFiles Build(uint version, IReadOnlyDictionary<string, int> settings)
    {
        if (settings.Count == 0) throw new InvalidDataException();
        var csv = new StringBuilder(Header).Append("\r\n");
        foreach (var (name, mask) in settings)
        {
            if (!DcAuditPolicy.Settings.TryGetValue(name, out var spec) || mask is < 1 or > 3) throw new InvalidDataException();
            string label = CultureInfo.InvariantCulture.TextInfo.ToTitleCase(spec.Name.Replace('_', ' '));
            csv.Append(",System,Audit ").Append(label).Append(",{").Append(spec.Guid).Append("},")
                .Append(Labels[mask]).Append(",,").Append(mask).Append("\r\n");
        }
        return new(Version(version, Next(version)), Encoding.UTF8.GetBytes(csv.ToString()), Security);
    }

    internal Dictionary<string, int> Parse(uint version)
    {
        Version(version, version);
        if (Audit is null || Template is null || !Security.AsSpan().SequenceEqual(Template)) throw new InvalidDataException();
        string text = new UTF8Encoding(false, true).GetString(Audit);
        if (text.StartsWith('\uFEFF')) text = text[1..];
        var lines = text.Split("\r\n");
        if (lines.Length < 3 || lines[0] != Header || lines[^1] != "") throw new InvalidDataException();
        var settings = new Dictionary<string, int>();
        foreach (string line in lines[1..^1])
        {
            var cells = line.Split(',');
            if (cells.Length != 7 || cells[0] != "" || cells[1] != "System" || cells[2].Length is 0 or > 128
                || cells[2].Any(char.IsControl) || !Guid.TryParseExact(cells[3], "B", out var id) || cells[5] != ""
                || cells[6] is not ("1" or "2" or "3") || cells[4] != Labels[cells[6][0] - '0']
                || DcAuditPolicy.Settings.Values.SingleOrDefault(s => s.Guid == id.ToString("D")) is not { } spec
                || !settings.TryAdd(spec.Name, cells[6][0] - '0')) throw new InvalidDataException();
        }
        return settings;
    }

    internal static DcAuditPolicyFiles Read(string root, string? temporary = null)
    {
        // A dedicated policy must not acquire scripts, registry.pol or user settings.
        var directories = new Stack<string>();
        directories.Push(root);
        while (directories.TryPop(out var directory))
        {
            if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
            foreach (var entry in Directory.EnumerateFileSystemEntries(directory))
            {
                var attributes = File.GetAttributes(entry);
                if ((attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
                var relative = Path.GetRelativePath(root, entry);
                if ((attributes & FileAttributes.Directory) != 0)
                {
                    if (!relative.Equals("User", StringComparison.OrdinalIgnoreCase)
                        && !Paths.Any(path => path.StartsWith(relative + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                        throw new InvalidDataException();
                    directories.Push(entry);
                }
                else if (relative != temporary && !Paths.Contains(relative, StringComparer.OrdinalIgnoreCase) || new FileInfo(entry).Length > 65536)
                    throw new InvalidDataException();
            }
        }
        var disk = new PhysicalDurableFiles();
        byte[]? Get(int i) => disk.ReadAll(Path.Combine(root, Paths[i]));
        return new(Get(2) ?? throw new InvalidDataException(), Get(0), Get(1));
    }

    private byte[]?[] Parts => [Audit, Template, Ini];
    private static bool Same(byte[]? left, byte[]? right) => left is null || right is null ? left == right
        : SHA256.HashData(left).AsSpan().SequenceEqual(SHA256.HashData(right));

    internal bool Matches(DcAuditPolicyFiles expected) => Parts.Zip(expected.Parts, Same).All(ok => ok);

    internal bool Transitional(DcAuditPolicyFiles before, DcAuditPolicyFiles after) =>
        Parts.Select((part, i) => Same(part, before.Parts[i]) || Same(part, after.Parts[i])).All(ok => ok);

    // A process crash may strand an incomplete temporary file. It must belong
    // to this operation and match a prefix of a known forward or rollback write.
    internal static void RecoverTemporary(string root, Guid operation, DcAuditPolicyFiles before, DcAuditPolicyFiles after)
    {
        string name = "." + operation.ToString("N") + ".tmp";
        if (!Read(root, name).Transitional(before, after)) throw new InvalidDataException();
        string path = Path.Combine(root, name);
        if (new PhysicalDurableFiles().ReadAll(path) is not { } partial) return;
        if (!before.Parts.Concat(after.Parts).Any(part => part != null && part.AsSpan().StartsWith(partial)))
            throw new InvalidDataException();
        File.Delete(path);
    }

    // Called only while unlinked or disabled. GPT.INI publishes the machine version last.
    internal void Write(string root, DcAuditPolicyFiles expected, Guid? operation = null)
    {
        var disk = new PhysicalDurableFiles();
        if (!Read(root).Matches(expected)) throw new InvalidDataException();
        string temporary = Path.Combine(root, "." + (operation ?? Guid.NewGuid()).ToString("N") + ".tmp");
        for (int i = 0; i < Paths.Length; i++)
        {
            var path = Path.Combine(root, Paths[i]);
            var bytes = Parts[i] ?? throw new InvalidDataException();
            if (!Same(disk.ReadAll(path), expected.Parts[i])) throw new InvalidDataException();
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            if (!Same(disk.ReadAll(path), expected.Parts[i])) throw new InvalidDataException();
            File.Move(temporary, path, overwrite: true);
            if (!Same(disk.ReadAll(path), bytes)) throw new IOException();
        }
        if (!Read(root).Matches(this)) throw new IOException();
    }
}
