using System.Text;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;

namespace Sli.Server.Notifications;

internal static class NotificationTemplate
{
    internal const int Limit = 4096;
    private static readonly Dictionary<string, string> Aliases = new()
    {
        ["важность"] = "severity", ["проблема"] = "problem", ["объект"] = "object",
        ["инициатор"] = "initiator", ["источник_ip"] = "source_ip", ["контроллер"] = "dc",
        ["время"] = "time", ["повторов"] = "count", ["длительность"] = "duration",
        ["что_сделать"] = "fix", ["ссылка"] = "link", ["сообщение"] = "message"
    };

    internal static string BuiltIn(string language) => language == "ru" ? "{сообщение}" : "{message}";

    internal static async Task<string?> ReadAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        JsonObject finding, string language, CancellationToken ct)
    {
        // Workers can still be serving the previous schema during a package upgrade.
        await using var installed = new NpgsqlCommand("select to_regclass('public.notification_templates703') is not null", db, tx);
        if (await installed.ExecuteScalarAsync(ct) is not true) return null;
        string kind = ProblemJson.Text(finding["rule_code"] ?? finding["title"]);
        if (kind.StartsWith("semantic.", StringComparison.Ordinal)) kind = kind[9..];
        await using var command = new NpgsqlCommand("""
            select body from public.notification_templates703
            where language=@language and kind in (@kind,'default')
            order by kind=@kind desc limit 1
            """, db, tx);
        command.Parameters.AddWithValue("language", language);
        command.Parameters.AddWithValue("kind", kind);
        string? body = await command.ExecuteScalarAsync(ct) as string;
        return body == BuiltIn(language) ? null : body;
    }

    internal static string Bound(string text, int limit = Limit) => text.Length <= limit ? text :
        text[..(char.IsHighSurrogate(text[limit - 1]) ? limit - 1 : limit)];

    // Parse the template once. Braces from an untrusted value are never interpreted.
    internal static string Render(string body, Dictionary<string, string>? values = null)
    {
        if (body.Length > Limit || string.IsNullOrWhiteSpace(body) ||
            body.Any(c => char.IsControl(c) && c is not ('\n' or '\t')))
            throw new NotificationException("invalid_notification_template");
        var result = new StringBuilder();
        for (int i = 0; i < body.Length; i++)
        {
            if (body[i] == '}') throw Unknown("}");
            if (body[i] != '{')
            {
                if (result.Length < Limit) result.Append(body[i]);
                continue;
            }
            int end = body.IndexOf('}', i + 1);
            if (end < 0) throw Unknown(body[i..]);
            string name = body[(i + 1)..end];
            if (!Aliases.TryGetValue(name, out var key))
            {
                if (!Aliases.ContainsValue(name)) throw Unknown(body[i..(end + 1)]);
                key = name;
            }
            if (result.Length < Limit && values is not null) result.Append(values.GetValueOrDefault(key, ""));
            i = end;
        }
        string text = Bound(result.ToString());
        if (text.Length > 0 && char.IsHighSurrogate(text[^1])) text = text[..^1];
        return string.IsNullOrWhiteSpace(text) && values is not null ? Bound(values["message"]) : text;
    }

    private static NotificationException Unknown(string name) =>
        new("unknown_notification_macro") { Macro = name };
}
