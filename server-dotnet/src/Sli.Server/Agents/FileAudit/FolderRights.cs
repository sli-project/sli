using System.Collections.Immutable;
using static Sli.Server.Agents.FileAudit.FileAuditAcl;

namespace Sli.Server.Agents.FileAudit;

// One instance per server snapshot. Memberships are direct edges, never a transitive closure.
public sealed class FolderRights
{
    public sealed record Account(string Sid, string Name, bool Enabled);
    public sealed record LocalGroup(string Sid, string Name, IReadOnlyList<string> Members);
    public sealed record Folder(string Path, Parsed Share, Parsed Acl, bool ShareComplete, bool AclComplete);
    public sealed record Way(string Layer, Ace Entry, ImmutableArray<string> Chain, uint Mask);
    public sealed record Right(uint Mask, string Word, ImmutableArray<string> Parts, ImmutableArray<Way> Ways);
    public sealed record Result(Right? Value, string? Reason);
    public sealed record PersonAccess(Account Person, Right Access);
    public sealed record FolderAccess(Folder Folder, Right Access);

    private readonly Dictionary<string, Account> accounts;
    private readonly Dictionary<string, string> names;
    private readonly Dictionary<string, List<string>> parents = new();
    private readonly string? incomplete;
    private readonly Folder[] folders;
    private readonly Dictionary<Folder, Pair> pairs = new();
    private readonly Dictionary<string, Dictionary<string, ImmutableArray<string>>> tokens = new();

    private sealed class Pair
    {
        public readonly Dictionary<string, Result> Results = new();
        public IReadOnlyList<PersonAccess>? People;
    }

    public FolderRights(IEnumerable<Folder> folders, IEnumerable<Account> accounts, bool accountsComplete,
        IReadOnlyDictionary<string, string[]> memberships, bool directoryComplete,
        IEnumerable<LocalGroup> localGroups, bool localGroupsComplete,
        IReadOnlyDictionary<string, string>? groupNames = null)
    {
        this.accounts = accounts.ToDictionary(a => a.Sid);
        this.folders = folders.ToArray();
        incomplete = !accountsComplete ? "accounts_incomplete" :
            !directoryComplete ? "directory_incomplete" :
            !localGroupsComplete ? "local_groups_incomplete" : null;
        names = groupNames is null ? new() : new(groupNames);
        foreach (var (member, groups) in memberships)
            parents[member] = [.. groups];
        foreach (var group in localGroups)
        {
            names[group.Sid] = group.Name;
            foreach (var member in group.Members)
            {
                if (!parents.TryGetValue(member, out var list)) parents[member] = list = [];
                list.Add(group.Sid);
            }
        }

        // Independently parsed descriptors have distinct list references.
        var cache = new Dictionary<(Parsed Share, Parsed Acl), Pair>(new PairComparer());
        foreach (var folder in this.folders)
        {
            if (Reason(folder) != null) continue;
            var key = (folder.Share, folder.Acl);
            if (!cache.TryGetValue(key, out var pair)) cache.Add(key, pair = new());
            pairs[folder] = pair;
        }
    }

    private sealed class PairComparer : IEqualityComparer<(Parsed Share, Parsed Acl)>
    {
        public bool Equals((Parsed Share, Parsed Acl) x, (Parsed Share, Parsed Acl) y) =>
            x.Share.Aces.SequenceEqual(y.Share.Aces) && x.Acl.Aces.SequenceEqual(y.Acl.Aces);

        public int GetHashCode((Parsed Share, Parsed Acl) pair)
        {
            var hash = new HashCode();
            foreach (var ace in pair.Share.Aces) hash.Add(ace);
            hash.Add(pair.Share.Aces.Count);
            foreach (var ace in pair.Acl.Aces) hash.Add(ace);
            return hash.ToHashCode();
        }
    }

    private string? Reason(Folder folder) => incomplete ??
        (!folder.ShareComplete || !folder.Share.Complete ? "share_incomplete" :
         !folder.AclComplete || !folder.Acl.Complete ? "acl_incomplete" : null);

    public IReadOnlyDictionary<string, ImmutableArray<string>> Token(string sid)
    {
        if (tokens.TryGetValue(sid, out var cached)) return cached;
        var paths = new Dictionary<string, ImmutableArray<string>> { [sid] = [] };
        var queue = new Queue<string>();
        queue.Enqueue(sid);
        while (queue.TryDequeue(out var member))
        {
            void Visit(string group)
            {
                if (paths.ContainsKey(group)) return;
                paths[group] = member == sid ? [sid, group] : paths[member].Add(group);
                queue.Enqueue(group);
            }

            if (member == sid && accounts.ContainsKey(sid))
            {
                Visit("S-1-1-0");
                Visit("S-1-5-11");
            }
            if (parents.TryGetValue(member, out var groups))
                foreach (var group in groups) Visit(group);
        }
        return tokens[sid] = paths;
    }

    public Result Calculate(Folder folder, string sid)
    {
        if (Reason(folder) is string reason) return new(null, reason);
        if (!accounts.ContainsKey(sid)) return new(null, "account_unknown");
        var pair = pairs[folder];
        if (pair.Results.TryGetValue(sid, out var result)) return result;

        var paths = Token(sid);
        var token = paths.Keys.ToHashSet(StringComparer.Ordinal);
        uint mask = AccessMask(folder.Acl.Aces, token) & AccessMask(folder.Share.Aces, token);
        var word = Word(mask);
        IEnumerable<Way> Ways(Parsed acl, string layer)
        {
            foreach (var ace in acl.Aces)
                if (ace.Kind == "A" && !ace.InheritOnly && (ace.Mask & mask) != 0 &&
                    paths.TryGetValue(ace.Sid, out var chain))
                    yield return new(layer, ace, chain, ace.Mask & mask);
        }

        ImmutableArray<Way> ways = mask == 0 ? [] : Ways(folder.Acl, "folder")
            .Concat(Ways(folder.Share, "share"))
            .OrderBy(w => w.Chain.Length)
            .ThenBy(w => names.GetValueOrDefault(w.Entry.Sid, w.Entry.Sid), StringComparer.OrdinalIgnoreCase)
            .ThenBy(w => w.Entry.Sid, StringComparer.Ordinal)
            .Take(5).ToImmutableArray();
        return pair.Results[sid] = new(new(mask, word, word == "special" ? Parts(mask) : [], ways), null);
    }

    private static string Word(uint mask) => mask switch
    {
        0 => "none",
        _ when (mask & 0x1f01ff) == 0x1f01ff => "full",
        0x1301bf or 0x1301ff => "change",
        0x120089 or 0x1200a9 or 0x20089 or 0x200a9 => "read",
        _ => "special"
    };

    private static ImmutableArray<string> Parts(uint mask)
    {
        var parts = new List<string>();
        if ((mask & 1) != 0) parts.Add("read");
        if ((mask & 2) != 0) parts.Add("create_files");
        if ((mask & 0x114) != 0) parts.Add("write");
        if ((mask & 0x10040) != 0) parts.Add("delete");
        if ((mask & 0x40000) != 0) parts.Add("change_rights");
        if ((mask & 0x80000) != 0) parts.Add("take_ownership");
        return [.. parts];
    }

    public IReadOnlyList<PersonAccess>? People(Folder folder, out string? reason)
    {
        reason = Reason(folder);
        if (reason != null) return null;
        var pair = pairs[folder];
        if (pair.People != null) return pair.People;
        var people = new List<PersonAccess>();
        foreach (var account in accounts.Values)
            if (Calculate(folder, account.Sid).Value is { Mask: > 0 } access)
                people.Add(new(account, access));
        return pair.People = people.AsReadOnly();
    }

    public IEnumerable<FolderAccess> Folders(string sid)
    {
        foreach (var folder in folders)
            if (Calculate(folder, sid).Value is { Mask: > 0 } access)
                yield return new(folder, access);
    }

    public static bool IsShown(Parsed folder, Parsed? parent)
    {
        if (parent == null || folder.Protected || !folder.Complete || !parent.Complete) return true;
        return !folder.Aces.SequenceEqual(parent.Aces
            .Where(a => a.ContainerInherit || (a.ObjectInherit && !a.NoPropagate))
            .Select(a => a with
            {
                Inherited = true,
                InheritOnly = !a.ContainerInherit,
                ObjectInherit = a.ObjectInherit && !a.NoPropagate,
                ContainerInherit = a.ContainerInherit && !a.NoPropagate,
                NoPropagate = false
            }));
    }
}
