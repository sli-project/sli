using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Server.Notifications;

// Implemented only in the isolated writer. The web API registers the socket client.
public interface INotificationSetupFiles
{
    bool Exists(string name);
    byte[] Read(string name);
    void Publish(string name, byte[] content);
    void Remove(string name);
    IDisposable? LockWeeklyBinding(bool exclusive) => null;
}
public interface INotificationSetupBot
{
    Task<JsonNode> RequestAsync(string token, string method, JsonObject values, string proxy, CancellationToken ct);
}

public sealed class NotificationSetupService(INotificationSetupFiles files, INotificationSetupBot bot, string publicUrl,
    bool native = false, string nativeProxy = "", TimeProvider? clock = null)
{
    private sealed record Candidate(DateTimeOffset Expires, string Generation, Dictionary<string, (string Chat, string Name)> Choices);
    private sealed record WeeklyChallenge(string Chat, string Generation, byte[] Digest, DateTimeOffset Expires, int Remaining);
    private readonly Dictionary<long, Candidate> candidates = new();
    private readonly Dictionary<long, WeeklyChallenge> weeklyChallenges = new();
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    internal IDisposable HoldWeeklyBinding() => (native ? files.LockWeeklyBinding(exclusive: false) : null)
        ?? throw NotificationException.Setup("telegram_setup_unavailable");
    private static byte[] Bytes(JsonNode node) => JsonSerializer.SerializeToUtf8Bytes(node);
    private string BaseUrl()
    {
        if (!Uri.TryCreate(publicUrl, UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.Host.Length == 0 || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0 ||
            (native && uri.IsLoopback))
            throw NotificationException.Setup("telegram_setup_unavailable");
        string authority = publicUrl[(publicUrl.IndexOf("://", StringComparison.Ordinal) + 3)..].Split('/', '?', '#')[0];
        return "https://" + authority + "/app";
    }

    public void RepairPublicUrls()
    {
        string baseUrl = BaseUrl();
        foreach (string name in new[] { "telegram.json", "smtp.json" })
        {
            if (!files.Exists(name))
                continue;
            byte[] original = files.Read(name);
            var reader = new Utf8JsonReader(original);
            try
            {
                using var config = JsonDocument.Parse(original);
                if (config.RootElement.ValueKind != JsonValueKind.Object ||
                    !config.RootElement.TryGetProperty("base_url", out var value) || value.ValueKind != JsonValueKind.String ||
                    !Uri.TryCreate(value.GetString(), UriKind.Absolute, out var uri) || !uri.IsLoopback ||
                    config.RootElement.EnumerateObject().Count(property => property.NameEquals("base_url")) != 1)
                    continue;
                while (reader.Read() && !(reader.CurrentDepth == 1 && reader.TokenType == JsonTokenType.PropertyName && reader.ValueTextEquals("base_url")))
                {
                }
                reader.Read();
            }
            catch (JsonException)
            {
                // Leave malformed settings available to the existing setup flow.
                continue;
            }

            var replacement = JsonSerializer.SerializeToUtf8Bytes(baseUrl);
            var start = (int)reader.TokenStartIndex;
            var end = (int)reader.BytesConsumed;
            var repaired = new byte[start + replacement.Length + original.Length - end];
            if (repaired.Length > 65536)
                throw NotificationException.Setup("notification_setup_size_invalid");
            original.AsSpan(0, start).CopyTo(repaired);
            replacement.CopyTo(repaired.AsSpan(start));
            original.AsSpan(end).CopyTo(repaired.AsSpan(start + replacement.Length));

            if (name == "smtp.json")
                SetupSmtpSnapshot.RepairMarker(files, original, repaired);
            files.Publish(name, repaired);
        }
    }

    private JsonObject TelegramConfig()
    {
        JsonObject config;
        if (!files.Exists("telegram.json")) config = new JsonObject { ["base_url"] = BaseUrl(), ["recipients"] = new JsonObject(), ["names"] = new JsonObject() };
        else
        {
            try
            {
                config = JsonNode.Parse(files.Read("telegram.json"))!.AsObject();
                if (config["base_url"] is not JsonValue value || !value.TryGetValue<string>(out _) || config["recipients"] is not JsonObject ||
                    config.Any(p => p.Key is not ("base_url" or "recipients" or "names" or "proxy_url" or "outbound")) ||
                    config.ContainsKey("outbound") && config["outbound"] is not JsonObject) throw new FormatException();
                if (!config.ContainsKey("names")) config["names"] = new JsonObject();
                if (config["names"] is not JsonObject names || names.Any(p => p.Value is not JsonValue v || !v.TryGetValue<string>(out var s) || s.EnumerateRunes().Count() > 128)) throw new FormatException();
            }
            catch { throw NotificationException.Setup("telegram_setup_unavailable"); }
        }
        try { EffectiveProxy(config); }
        catch { throw NotificationException.Setup("telegram_setup_unavailable"); }
        return config;
    }
    private string EffectiveProxy(JsonObject config) => TelegramSettingsReader.ConfiguredProxy(
        config.ContainsKey("proxy_url") ? JsonSerializer.SerializeToElement(config["proxy_url"]) : default, native ? nativeProxy : null);
    private JsonNode ProxySetting(string proxy) => native ? new JsonObject { ["override"] = proxy } : JsonValue.Create(proxy)!;
    private void WriteTelegram(JsonObject config)
    { var bytes = Bytes(config); if (bytes.Length > 65536) throw NotificationException.Setup("telegram_setup_failed"); files.Publish("telegram.json", bytes); }
    private static string Name(JsonObject value) => string.Concat((value["first_name"]?.ToString() is { Length: > 0 } first ? first : value["username"]?.ToString() is { Length: > 0 } username ? username : "Telegram").EnumerateRunes().Take(128).Select(r => r.ToString()));
    private string SavedToken() => Token(new JsonObject
        { ["token"] = new UTF8Encoding(false, true).GetString(files.Read("notification_telegram_token")).TrimEnd('\r', '\n') });

    private static string? PersonalChat(JsonObject config, long user)
    {
        var key = user.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var recipients = config["recipients"]!.AsObject();
        if (recipients[key] is not JsonValue target || !target.TryGetValue<string>(out var chat) ||
            !Regex.IsMatch(chat, @"\A[1-9][0-9]{0,15}\z") || recipients.Any(p => p.Key != key && p.Value?.ToString() == chat))
            return null;
        return chat;
    }

    private JsonObject WeeklyBindings() => files.Exists(TelegramWeeklyBinding.FileName)
        ? JsonNode.Parse(files.Read(TelegramWeeklyBinding.FileName))!.AsObject() : new();

    private (Guid? Revision, string? Cause) WeeklyRevision(long user, string chat, string generation)
    {
        try
        {
            var bindings = JsonNode.Parse(files.Read(TelegramWeeklyBinding.FileName))!.AsObject();
            return (TelegramWeeklyBinding.Match(bindings, user, chat, generation), null);
        }
        catch (Exception) { return (null, "binding_file_unavailable"); }
    }

    internal async Task<WeeklyDeliveryResult> DeliverWeeklyAsync(long user, Guid revision, byte[] payload, CancellationToken ct)
    {
        bool attempted = false;
        try
        {
            if (!native || Environment.GetEnvironmentVariable("SLI_NATIVE_UPGRADE_TESTING") == "1") return new("unavailable");
            var config = TelegramConfig();
            var token = SavedToken();
            var chat = PersonalChat(config, user);
            if (chat is null) return new("denied");
            var binding = WeeklyRevision(user, chat, TelegramSettingsReader.BotGeneration(token));
            if (binding.Revision != revision) return new("denied", binding.Cause);
            string text = WeeklyTelegramWire.Render(payload, time.GetUtcNow());
            // Leave time for the reply and commit inside the worker's 26-second delivery budget.
            using var send = CancellationTokenSource.CreateLinkedTokenSource(ct);
            send.CancelAfter(TimeSpan.FromSeconds(20));
            attempted = true;
            var result = await bot.RequestAsync(token, "sendMessage",
                new() { ["chat_id"] = long.Parse(chat, System.Globalization.CultureInfo.InvariantCulture), ["text"] = text }, EffectiveProxy(config), send.Token);
            return result is JsonObject message && NotificationInput.Positive(message, "message_id", long.MaxValue) > 0
                ? new("accepted") : new("delivery_unknown");
        }
        catch (Exception error)
        {
            if (!attempted) return new("denied");
            var unavailable = error switch
            {
                NotificationException ex => ex.Code is "telegram_setup_network" or "telegram_setup_timeout"
                    or "telegram_setup_tls" or "telegram_setup_provider_unavailable" or "telegram_setup_unavailable",
                HttpRequestException { StatusCode: >= System.Net.HttpStatusCode.BadRequest and < System.Net.HttpStatusCode.InternalServerError } => false,
                _ => true
            };
            return new("delivery_unknown", unavailable ? "telegram_unavailable" : null);
        }
    }

    public static string Token(JsonObject body)
    {
        try
        {
            string token = NotificationInput.Text(body, "token");
            if (Encoding.UTF8.GetByteCount(token) > 65536 || !Regex.IsMatch(token, @"\A[1-9][0-9]*:[A-Za-z0-9_-]+\z")) throw new FormatException();
            return token;
        }
        catch { throw NotificationException.Setup("telegram_setup_invalid_token"); }
    }

    public async Task<JsonObject> HandleAsync(JsonObject body, CancellationToken ct)
    {
        string action = body["action"]?.ToString() ?? "";
        if (action is "smtp_status" or "smtp_save") return Smtp(body);
        long user;
        try { user = NotificationInput.Positive(body, "user_id", long.MaxValue); }
        catch { throw NotificationException.Setup("telegram_setup_failed"); }
        if (action is "outbound_status" or "outbound_save")
        {
            var shared = TelegramConfig();
            var response = OutboundSetup.Handle(shared, action, body, BaseUrl());
            if (action == "outbound_save") WriteTelegram(shared);
            return response;
        }
        using var weeklyFence = native &&
            action is ("token" or "bind" or "proxy" or "weekly_binding" or "weekly_begin" or "weekly_confirm" or "weekly_revoke")
            ? files.LockWeeklyBinding(exclusive: action != "weekly_binding") : null;
        var config = TelegramConfig(); string key = user.ToString(System.Globalization.CultureInfo.InvariantCulture);
        try
        {
            if (action == "status")
            {
                NotificationInput.Keys(body, "action", "user_id");
                var chat = config["recipients"]![key];
                bool bound = chat is JsonValue v && v.TryGetValue<string>(out var s) && Regex.IsMatch(s, @"\A-?[1-9][0-9]{0,15}\z");
                return new JsonObject { ["secret_set"] = files.Exists("notification_telegram_token"), ["chat_bound"] = bound,
                    ["chat_name"] = config["names"]![key]?.DeepClone(), ["proxy_url"] = EffectiveProxy(config) };
            }
            if (action is "token" or "verify")
            {
                NotificationInput.Keys(body, body.ContainsKey("proxy_url") ? ["action", "user_id", "token", "proxy_url"] : ["action", "user_id", "token"]);
                string currentProxy = EffectiveProxy(config);
                string proxy = body.ContainsKey("proxy_url") ? NotificationInput.Proxy(NotificationInput.Text(body, "proxy_url")) : currentProxy;
                string token = Token(body);
                var result = await bot.RequestAsync(token, "getMe", new(), proxy, ct);
                if (result is not JsonObject info || info["is_bot"] is not JsonValue b || !b.TryGetValue<bool>(out var isBot) || !isBot) throw NotificationException.Setup("telegram_setup_protocol");
                string name = Name(info);
                if (action == "verify") return new JsonObject { ["bot_name"] = name };
                var previousChat = config["names"]![key]?.DeepClone();
                if (weeklyFence is not null) { files.Remove(TelegramWeeklyBinding.FileName); weeklyChallenges.Clear(); }
                if (proxy != currentProxy) config["proxy_url"] = ProxySetting(proxy);
                config["recipients"] = new JsonObject();
                config["names"] = new JsonObject();
                WriteTelegram(config);
                files.Publish("notification_telegram_token", Encoding.UTF8.GetBytes(token)); candidates.Clear();
                return new JsonObject { ["secret_set"] = true, ["bot_name"] = name,
                    ["previous_proxy_url"] = currentProxy, ["proxy_url"] = proxy, ["previous_chat_name"] = previousChat };
            }
            string saved = SavedToken();
            string generation = TelegramSettingsReader.BotGeneration(saved);
            if (action == "weekly_binding")
            {
                NotificationInput.Keys(body, "action", "user_id");
                var (revision, cause) = weeklyFence is not null && PersonalChat(config, user) is { } chat
                    ? WeeklyRevision(user, chat, generation) : (null, null);
                var response = new JsonObject { ["binding_revision"] = revision?.ToString("D") };
                if (cause is not null) response["cause"] = cause;
                return response;
            }
            if (action is "weekly_begin" or "weekly_confirm" or "weekly_revoke")
            {
                if (weeklyFence is null || Environment.GetEnvironmentVariable("SLI_NATIVE_UPGRADE_TESTING") == "1")
                    throw NotificationException.Setup("telegram_setup_unavailable");
                return await ConfirmWeeklyAsync(action, body, user, key, config, saved, generation, ct);
            }
            if (action == "proxy")
            {
                NotificationInput.Keys(body, "action", "user_id", "proxy_url");
                string previous = EffectiveProxy(config);
                string proxy = NotificationInput.Proxy(NotificationInput.Text(body, "proxy_url"));
                if (proxy != previous)
                {
                    config["proxy_url"] = ProxySetting(proxy);
                    WriteTelegram(config);
                }
                return new JsonObject { ["previous_proxy_url"] = previous, ["proxy_url"] = proxy };
            }
            if (action == "chat_generation")
            {
                NotificationInput.Keys(body, "action", "user_id");
                return new JsonObject { ["generation"] = generation };
            }
            if (action == "chats")
            {
                NotificationInput.Keys(body, "action", "user_id", "generation", "observations");
                if (NotificationInput.Text(body, "generation") != generation || body["observations"] is not JsonArray { Count: <=100 } rows)
                    throw NotificationException.Setup("telegram_setup_conflict");
                var found = new Dictionary<string, string>();
                foreach (var row in rows)
                {
                    if (row is not JsonObject chat) throw new FormatException();
                    NotificationInput.Keys(chat, "id", "name");
                    long id = NotificationInput.Positive(chat, "id", 9999999999999999);
                    string name = NotificationMessage.Line(NotificationInput.Text(chat, "name"), 128);
                    if (name.Length == 0) throw new FormatException();
                    found[id.ToString(System.Globalization.CultureInfo.InvariantCulture)] = name;
                }
                var choices = found.ToDictionary(p => Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).TrimEnd('=').Replace('+', '-').Replace('/', '_'), p => (p.Key, p.Value));
                candidates[user] = new(time.GetUtcNow().AddMinutes(5), generation, choices);
                return new JsonObject { ["chats"] = new JsonArray(choices.Select(p => (JsonNode)new JsonObject { ["choice"] = p.Key, ["name"] = p.Value.Value }).ToArray()) };
            }
            if (action == "bind")
            {
                NotificationInput.Keys(body, "action", "user_id", "choice");
                string choice = NotificationInput.Text(body, "choice");
                if (!candidates.TryGetValue(user, out var pending) || pending.Generation != generation || time.GetUtcNow() >= pending.Expires || !pending.Choices.TryGetValue(choice, out var selected)) throw NotificationException.Setup("telegram_setup_failed");
                var previousChat = config["names"]![key]?.DeepClone();
                JsonObject? weeklyBindings = null;
                if (weeklyFence is not null)
                {
                    weeklyChallenges.Remove(user);
                    weeklyBindings = WeeklyBindings();
                    weeklyBindings.Remove(key);
                    foreach (var other in weeklyBindings.Where(p => p.Value?["chat"]?.ToString() == selected.Chat).Select(p => p.Key).ToArray())
                        weeklyBindings.Remove(other);
                    files.Publish(TelegramWeeklyBinding.FileName, Bytes(weeklyBindings));
                }
                config["recipients"]![key] = selected.Chat; config["names"]![key] = selected.Name;
                WriteTelegram(config); candidates.Remove(user);
                return new JsonObject { ["chat_name"] = selected.Name, ["secret_set"] = true, ["previous_chat_name"] = previousChat };
            }
            throw NotificationException.Setup("telegram_setup_failed");
        }
        catch (NotificationException error) when (error.Code == "invalid_notification_request") { throw NotificationException.Setup("telegram_setup_failed"); }
    }

    private async Task<JsonObject> ConfirmWeeklyAsync(string action, JsonObject body, long user, string key,
        JsonObject config, string token, string generation, CancellationToken ct)
    {
        NotificationInput.Keys(body, action == "weekly_confirm" ? ["action", "user_id", "code"] : ["action", "user_id"]);
        if (action == "weekly_revoke")
        {
            weeklyChallenges.Remove(user);
            var bindings = WeeklyBindings();
            if (bindings.Remove(key)) files.Publish(TelegramWeeklyBinding.FileName, Bytes(bindings));
            return new() { ["status"] = "revoked" };
        }
        string chat = PersonalChat(config, user) ?? throw NotificationException.Setup("telegram_setup_failed");
        var now = time.GetUtcNow();
        if (action == "weekly_begin")
        {
            foreach (var expired in weeklyChallenges.Where(p => p.Value.Expires <= now).Select(p => p.Key).ToArray())
                weeklyChallenges.Remove(expired);
            if (weeklyChallenges.Count >= 256 || weeklyChallenges.ContainsKey(user))
                throw NotificationException.Setup("telegram_setup_rate_limited");
            var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(6));
            var reply = await bot.RequestAsync(token, "sendMessage", new()
            {
                ["chat_id"] = long.Parse(chat, System.Globalization.CultureInfo.InvariantCulture),
                ["text"] = "SLI · Telegram confirmation / Подтверждение Telegram\n" + code,
            }, EffectiveProxy(config), ct);
            if (reply is not JsonObject message || NotificationInput.Positive(message, "message_id", long.MaxValue) <= 0)
                throw NotificationException.Setup("telegram_setup_protocol");
            weeklyChallenges[user] = new(chat, generation, SHA256.HashData(Encoding.UTF8.GetBytes(code)), now.AddMinutes(5), 4);
            return new() { ["status"] = "challenge_sent" };
        }
        if (!weeklyChallenges.TryGetValue(user, out var challenge) || challenge.Expires <= now || challenge.Remaining <= 0 ||
            challenge.Chat != chat || challenge.Generation != generation) throw NotificationException.Setup("telegram_setup_failed");
        weeklyChallenges.Remove(user);
        var submitted = NotificationInput.Text(body, "code").ToUpperInvariant();
        if (submitted.Length != 12 || !CryptographicOperations.FixedTimeEquals(challenge.Digest, SHA256.HashData(Encoding.UTF8.GetBytes(submitted))))
        {
            weeklyChallenges[user] = challenge with { Remaining = challenge.Remaining - 1 };
            throw NotificationException.Setup("telegram_setup_failed");
        }
        var confirmed = WeeklyBindings();
        TelegramWeeklyBinding.Confirm(confirmed, user, chat, generation);
        files.Publish(TelegramWeeklyBinding.FileName, Bytes(confirmed));
        return new() { ["status"] = "confirmed" };
    }

    private JsonObject Smtp(JsonObject body)
    {
        try
        {
            NotificationInput.Positive(body, "user_id", long.MaxValue); long revision = NotificationInput.Positive(body, "revision", long.MaxValue);
            if (body["action"]!.GetValue<string>() == "smtp_status")
            {
                NotificationInput.Keys(body, "action", "user_id", "revision"); bool exists = files.Exists("smtp.json");
                var empty = new JsonObject { ["host"] = "", ["port"] = 587, ["username"] = "", ["sender"] = "", ["recipients"] = new JsonObject(), ["secret_set"] = false, ["needs_save"] = exists };
                if (!exists) return empty;
                JsonObject config; bool ready;
                try { (config, _) = SetupSmtpSnapshot.Read(files, revision); ready = true; }
                catch (NotificationException)
                {
                    ready = false;
                    try { config = SetupSmtpSnapshot.ValidateConfig(JsonNode.Parse(files.Read("smtp.json"))!.AsObject()); }
                    catch { return empty; }
                }
                var result = new JsonObject(); foreach (var field in new[] { "host", "port", "username", "sender", "recipients" }) result[field] = config[field]!.DeepClone();
                result["secret_set"] = ready; result["needs_save"] = !ready; return result;
            }
            NotificationInput.Keys(body, "action", "user_id", "host", "port", "username", "sender", "recipients", "password", "revision", "previous_revision");
            long previous = NotificationInput.Positive(body, "previous_revision");
            if (revision != previous + 1) throw NotificationException.Setup("smtp_setup_invalid");
            var values = new JsonObject(); foreach (var field in new[] { "host", "port", "username", "sender", "recipients" }) values[field] = body[field]?.DeepClone();
            try { values["base_url"] = BaseUrl(); } catch { throw NotificationException.Setup("smtp_setup_unavailable"); }
            SetupSmtpSnapshot.ValidateConfig(values);
            string password = NotificationInput.Text(body, "password"); if (password == "") password = SetupSmtpSnapshot.Read(files, previous).Password;
            SetupSmtpSnapshot.ValidatePassword(password);
            // Invalidate the marker before replacing either member of the snapshot.
            files.Remove("smtp.ready");
            files.Publish("notification_smtp_password", Encoding.UTF8.GetBytes(password)); files.Publish("smtp.json", Bytes(values));
            files.Publish("smtp.ready", Bytes(new JsonObject { ["revision"] = revision, ["digest"] = SetupSmtpSnapshot.Digest(values, password) }));
            return new JsonObject { ["secret_set"] = true, ["needs_save"] = false };
        }
        catch (NotificationException error) when (error.Code.StartsWith("smtp_setup_", StringComparison.Ordinal)) { throw; }
        catch (NotificationException) { throw NotificationException.Setup("smtp_setup_invalid"); }
        catch { throw NotificationException.Setup("smtp_setup_unavailable"); }
    }
}
