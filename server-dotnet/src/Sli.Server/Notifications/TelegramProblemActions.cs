using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Infrastructure;
using Sli.Server.Problems;

namespace Sli.Server.Notifications;

internal sealed class TelegramProblemActions(long finding, string language)
{
    private const string Prefix = "sli:p:";
    private readonly Guid take = Guid.NewGuid(), defer = Guid.NewGuid(), normal = Guid.NewGuid();

    internal static Guid? Parse(string? data) =>
        data is { Length: 38 } && data.StartsWith(Prefix, StringComparison.Ordinal)
        && Guid.TryParseExact(data.AsSpan(Prefix.Length), "N", out var nonce) && nonce != Guid.Empty ? nonce : null;

    private static string Label(string key, string locale) =>
        ProblemJson.Text(ProblemPresentation.Message("notifications.bot." + key, locale)["text"]);

    internal JsonObject Keyboard(string baseUrl)
    {
        JsonObject Button(string key, Guid nonce) => new()
        {
            ["text"] = Label(key, language), ["callback_data"] = Prefix + nonce.ToString("N")
        };
        return new()
        {
            ["inline_keyboard"] = new JsonArray(
                new JsonArray(Button("take", take), Button("defer", defer)),
                new JsonArray(Button("normal", normal), new JsonObject
                {
                    ["text"] = Label("open", language), ["url"] = NotificationMessage.ProblemLink(baseUrl, finding)
                }))
        };
    }

    internal static async Task<bool> InstalledAsync(NpgsqlConnection db, NpgsqlTransaction? tx, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("select to_regclass('public.telegram_problem_actions708') is not null", db, tx);
        return await cmd.ExecuteScalarAsync(ct) is true;
    }

    internal async Task BindAsync(NpgsqlConnection db, NpgsqlTransaction tx, Guid job, TelegramSettings settings,
        long message, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            insert into public.telegram_problem_actions708(job_id,bot_generation,chat_id,message_id,take_nonce,defer_nonce,normal_nonce)
            values(@job,@generation,@chat,@message,@take,@defer,@normal)
            """, db, tx);
        cmd.Parameters.AddWithValue("job", job);
        cmd.Parameters.AddWithValue("generation", TelegramSettingsReader.BotGeneration(settings.Token));
        cmd.Parameters.AddWithValue("chat", long.Parse(settings.Chat, CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("message", message);
        cmd.Parameters.AddWithValue("take", take);
        cmd.Parameters.AddWithValue("defer", defer);
        cmd.Parameters.AddWithValue("normal", normal);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    internal static async Task<(bool Denied, JsonObject? Edit)> ApplyAsync(NpgsqlConnection db, IPostgresConnectionFactory connections,
        string generation, long chat, long user, long message, Guid nonce, string original, string locale, CancellationToken ct)
    {
        var access = await NotificationAlert.QueueAccessAsync(connections, user, ct);
        if (access is null || access.Decision.CoarseRole is not ("admin" or "operator")
            || !access.Decision.Capabilities.Decide("investigations.manage").Allowed) return (true, null);
        long[]? domains;
        try { domains = access.Scope("security.queue").Domains(); }
        catch (ProblemException error) when (error.Status == 403) { return (true, null); }

        await using var cmd = new NpgsqlCommand("""
            select * from public.telegram_problem_decision708(@generation,@chat,@message,@nonce,@user,@domains)
            """, db);
        cmd.Parameters.AddWithValue("generation", generation);
        cmd.Parameters.AddWithValue("chat", chat);
        cmd.Parameters.AddWithValue("message", message);
        cmd.Parameters.AddWithValue("nonce", nonce);
        cmd.Parameters.AddWithValue("user", user);
        cmd.Parameters.AddWithValue("domains", NpgsqlDbType.Array | NpgsqlDbType.Bigint, (object?)domains ?? DBNull.Value);
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        // No row means the keyboard expired or was already consumed.
        if (!await reader.ReadAsync(ct)) return (false, null);
        if (reader.GetBoolean(3)) return (true, null);

        string actor = NotificationMessage.Line(reader.GetString(0), 128);
        string action = Label(reader.GetString(1), locale);
        string at = reader.GetDateTime(2).ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        string footer = $"\n\n{actor} · {action} · {at}";
        return (false, new JsonObject
        {
            ["chat_id"] = chat, ["message_id"] = message,
            ["text"] = NotificationTemplate.Bound(original, NotificationTemplate.Limit - footer.Length) + footer,
            ["link_preview_options"] = new JsonObject { ["is_disabled"] = true },
            ["reply_markup"] = new JsonObject { ["inline_keyboard"] = new JsonArray() }
        });
    }
}
