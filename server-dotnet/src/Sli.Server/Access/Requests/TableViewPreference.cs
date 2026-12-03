using System.Text.Json;
using System.Text.RegularExpressions;
using Npgsql;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;
using Sli.Server.Infrastructure;

namespace Sli.Server.Access.Requests;

internal static class TableViewPreference
{
    internal const string KeyPrefix = "table-view:";
    private static readonly Regex Identifier = new(@"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,159}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    internal static async Task HandleAsync(HttpContext context, Principal principal, bool mutation, CancellationToken ct)
    {
        long userId = RequestJson.SessionId(principal);
        string tableKey = context.Request.RouteValues["tableKey"] as string ?? "";
        if (!Identifier.IsMatch(tableKey)) throw Invalid();
        context.Response.Headers.CacheControl = "no-store";

        var factory = context.RequestServices.GetRequiredService<IPostgresConnectionFactory>();
        JsonElement item;
        if (mutation)
        {
            using var body = await AuthJsonBody.ReadAsync(context, ct);
            var patch = body.RootElement;
            bool reset = Validate(patch);
            // Finish an admitted save even if navigation closes the HTTP request.
            item = await StoreAsync(factory, userId, KeyPrefix + tableKey, patch, reset, CancellationToken.None);
        }
        else
        {
            await using var connection = await factory.OpenAsync(ct);
            await using var read = Command(connection, "select view_json from user_report_preferences where user_id=@user and report_key=@key", userId, KeyPrefix + tableKey);
            item = RequestJson.Row((string?)await read.ExecuteScalarAsync(ct) ?? "{}");
        }
        await DomainHttp.WriteAsync(context, new { item }, 200, ct);
    }

    private static AccessRequestException Invalid() => new("invalid_table_view");

    private static bool Validate(JsonElement patch)
    {
        var fields = patch.EnumerateObject().ToArray();
        if (fields.Length == 1 && fields[0].NameEquals("reset") && fields[0].Value.ValueKind == JsonValueKind.True) return true;
        if (fields.Length == 0 || fields.Select(field => field.Name).Distinct().Count() != fields.Length) throw Invalid();
        foreach (var field in fields)
        {
            if (field.NameEquals("density") && field.Value.ValueKind == JsonValueKind.String
                && field.Value.GetString() is "compact" or "standard" or "comfortable") continue;
            if (field.NameEquals("columns") && field.Value.ValueKind == JsonValueKind.Object)
            {
                var columns = field.Value.EnumerateObject().ToArray();
                if (columns.Length is > 0 and <= 128 && columns.All(column => Identifier.IsMatch(column.Name)
                        && column.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)) continue;
            }
            throw Invalid();
        }
        return false;
    }

    private static async Task<JsonElement> StoreAsync(IPostgresConnectionFactory factory, long userId, string key,
        JsonElement patch, bool reset, CancellationToken ct)
    {
        await using var connection = await factory.OpenAsync(ct);
        if (reset)
        {
            await using var delete = Command(connection, "delete from user_report_preferences where user_id=@user and report_key=@key", userId, key);
            await delete.ExecuteNonQueryAsync(ct);
            return RequestJson.Empty;
        }
        await using var write = Command(connection, """
            insert into user_report_preferences(user_id, report_key, view_json) values(@user, @key, @patch::jsonb)
            on conflict(user_id, report_key) do update set
                view_json = (user_report_preferences.view_json || excluded.view_json) ||
                    case when excluded.view_json ? 'columns' then jsonb_build_object('columns',
                        coalesce(user_report_preferences.view_json->'columns', '{}'::jsonb) || (excluded.view_json->'columns'))
                    else '{}'::jsonb end,
                updated_at = now()
            returning view_json
            """, userId, key);
        write.Parameters.AddWithValue("patch", patch.GetRawText());
        return RequestJson.Row((string)(await write.ExecuteScalarAsync(ct))!);
    }

    private static NpgsqlCommand Command(NpgsqlConnection connection, string sql, long userId, string key)
    {
        var command = new NpgsqlCommand(sql, connection);
        command.Parameters.AddWithValue("user", userId);
        command.Parameters.AddWithValue("key", key);
        return command;
    }
}
