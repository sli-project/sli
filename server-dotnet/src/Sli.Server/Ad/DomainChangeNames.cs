using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Npgsql;
using static Sli.Server.Ad.AdJson;

namespace Sli.Server.Ad;

internal static class DomainChangeNames
{
    internal static string? AttributeKey(string attribute) => attribute.ToLowerInvariant() switch
    {
        "versionnumber" => "version_number",
        "displayname" => "display_name",
        "description" => "description",
        "samaccountname" => "sam_account_name",
        "userprincipalname" => "user_principal_name",
        "useraccountcontrol" => "user_account_control",
        "grouptype" => "group_type",
        "gplink" => "gpo_links",
        "gpoptions" => "gpo_options",
        _ => null,
    };

    internal static string? DisplayText(string? value)
    {
        if (value is null) return null;
        string bounded = string.Concat(value.EnumerateRunes().Take(4096).Select(rune => rune.ToString()));
        string decoded = Regex.Replace(bounded, @"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))", match =>
        {
            if (match.Groups[1].Success)
                return ((char)int.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToString();
            int codePoint = int.Parse(match.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return Rune.TryCreate(codePoint, out var rune) ? rune.ToString() : "\uFFFD";
        });
        string result = string.Concat(decoded.EnumerateRunes().Where(rune => Rune.GetUnicodeCategory(rune)
            is not (UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator))
            .Take(512).Select(rune => rune.ToString())).Trim();
        return result is "" or "-" or "—" ? null : result;
    }

    internal static void AddDisplayName(JsonObject principal)
    {
        string? name = DisplayText(principal.Text("name"));
        if (name is null) return;
        var dn = Regex.Match(name, @"^\s*(?:CN|OU|DC)=((?:\\.|[^,\\])+)(?:,\s*(?:CN|OU|DC)=.+)?$", RegexOptions.IgnoreCase);
        if (dn.Success)
        {
            principal["distinguished_name"] = principal.Text("name");
            name = Regex.Replace(dn.Groups[1].Value, @"\\([,=+<>#;""\\ ])", "$1");
        }
        if (Guid.TryParse(name, out _))
        {
            principal["object_guid"] = name;
            return;
        }
        if (Regex.IsMatch(name, @"^(?:S-1-(?:\d+-)*\d+|%%\d+)$", RegexOptions.IgnoreCase)) return;
        if (name.All(c => c == '?') || name.Contains('\uFFFD') || Regex.IsMatch(name, @"^[Ïï]»¿|(?:[ÐÑ][\u0080-\u00bf\u2010-\u203f]){2}|[ÃÂ][\u0080-\u00bf]"))
        {
            principal["display_name_unreadable"] = true;
            return;
        }
        principal["display_name"] = name;
    }

    internal static async Task AddAsync(NpgsqlConnection db, long domain, JsonObject[] rows, bool includeDirectoryNames, bool includeGpos, CancellationToken ct)
    {
        string[] roles = ["actor", "affected_account", "member", "group"];
        var principals = rows.SelectMany(row => roles.Select(role => row[role])).OfType<JsonObject>().ToArray();
        foreach (var principal in principals) AddDisplayName(principal);
        if (includeDirectoryNames)
        {
            var unnamed = principals.Where(principal => principal["display_name"] is null
                && principal.Int("entity_id") > 0 && principal.Text("sid") is not (null or "S-1-5-18"))
                .ToLookup(principal => principal.Int("entity_id"));
            if (unnamed.Count > 0)
            {
                var matches = await ReadAsync(db, """
                    select id, display_name from entities_v2 where domain_id=$1 and id=any($2)
                    """, ct, domain, unnamed.Select(group => group.Key).ToArray());
                foreach (var match in matches)
                {
                    var observed = Obj(new { name = match.Text("display_name") });
                    AddDisplayName(observed);
                    if (observed.Text("display_name") is not {} display) continue;
                    foreach (var principal in unnamed[match.Int("id")])
                    {
                        principal["display_name"] = display;
                        principal.Remove("display_name_unreadable");
                    }
                }
            }
        }

        if (!includeGpos) return;
        var objects = rows.Where(row => AdSecurity.IsDirectoryChange(row.Int("event_id"))
            && row["change"]?.Text("kind") != "certificate_template")
            .Select(row => row["affected_account"]!.AsObject())
            .Where(principal => principal.Text("object_guid") is not null)
            .ToLookup(principal => Guid.Parse(principal.Text("object_guid")!).ToString("D"));
        if (objects.Count == 0) return;
        var names = await ReadAsync(db, """
            select alias.normalized_value as guid,min(entity.display_name) as name
            from ad_context_entity_aliases alias
            join entities_v2 entity on entity.id=alias.entity_id and entity.domain_id=alias.domain_id
            join storage_v2_entity_type kind on kind.id=entity.entity_type_id and kind.value='gpo'
            where alias.domain_id=$1 and alias.alias_type='object_guid' and alias.normalized_value=any($2)
            group by alias.normalized_value having count(distinct entity.id)=1
            """, ct, domain, objects.Select(group => group.Key).ToArray());
        foreach (var match in names)
            foreach (var principal in objects[match.Text("guid")!])
                if (DisplayText(match.Text("name")) is {} name && !Guid.TryParse(name, out _))
                    principal["display_name"] = name;
    }
}
