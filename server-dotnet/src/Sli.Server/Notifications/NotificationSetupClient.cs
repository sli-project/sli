using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Sli.Server.Notifications;

public interface INotificationSetupClient
{
    Task<JsonObject> RequestAsync(string action, long user, JsonObject values, CancellationToken ct);
    Task<WeeklyTelegramBindingLease?> HoldWeeklyAsync(long user, CancellationToken ct, Action<string>? fail = null) => Task.FromResult<WeeklyTelegramBindingLease?>(null);
}

internal sealed record WeeklyDeliveryResult(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("cause"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Cause = null);

public sealed class WeeklyTelegramBindingLease(Guid revision, Stream? stream = null,
    Func<string, CancellationToken, Task<string>>? send = null) : IAsyncDisposable
{
    public Guid Revision { get; } = revision;
    internal async Task<WeeklyDeliveryResult> SendAsync(string payload, CancellationToken ct)
    {
        if (send is not null) return new(await send(payload, ct));
        return stream is null ? new("unavailable") : await SendOnStream(stream, payload, ct);
    }

    private static async Task<WeeklyDeliveryResult> SendOnStream(Stream connection, string payload, CancellationToken ct)
    {
        try
        {
            await connection.WriteAsync(System.Text.Encoding.UTF8.GetBytes(payload + "\n"), ct);
            var reply = NotificationSetupClient.ParseResponse("weekly_delivery", await NotificationSetupClient.ReadLineAsync(connection, ct));
            var status = reply["status"]?.ToString();
            if (reply.All(p => p.Key is "status" or "cause") && status is "accepted" or "denied" or "unavailable" or "delivery_unknown")
                return new(status, NotificationSetupClient.WeeklyCause(reply));
            return new("delivery_unknown", "helper_unavailable");
        }
        catch (Exception error) when (error is IOException or SocketException or NotificationException or OperationCanceledException or FormatException)
        { return new("delivery_unknown", "helper_unavailable"); }
    }

    public ValueTask DisposeAsync() => stream?.DisposeAsync() ?? ValueTask.CompletedTask;
}

public sealed class NotificationSetupClient : INotificationSetupClient
{
    internal static string? WeeklyCause(JsonObject reply)
    {
        if (!reply.TryGetPropertyValue("cause", out var node)) return null;
        return node is JsonValue value && value.TryGetValue<string>(out var cause)
            && cause is "telegram_unavailable" or "binding_file_unavailable" or "helper_unavailable"
            ? cause : "helper_unavailable";
    }

    internal static Guid? WeeklyRevision(JsonObject response, Action<string>? fail)
    {
        if (WeeklyCause(response) is { } cause)
        {
            fail?.Invoke(cause);
            return null;
        }
        if (response.Count == 1 && response.TryGetPropertyValue("binding_revision", out var node))
        {
            if (node is null) return null;
            if (Guid.TryParseExact(node.ToString(), "D", out var revision) && revision != Guid.Empty) return revision;
        }
        fail?.Invoke("helper_unavailable");
        return null;
    }

    internal string? SocketPath { get; init; }

    public async Task<WeeklyTelegramBindingLease?> HoldWeeklyAsync(long user, CancellationToken ct, Action<string>? fail = null)
    {
        if (user <= 0) return null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(3));
        Socket? socket = null;
        NetworkStream? stream = null;
        try
        {
            socket = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath ?? Environment.GetEnvironmentVariable("SLI_TELEGRAM_SETUP_SOCKET")
                ?? "/run/notification-setup/control.sock"), deadline.Token);
            stream = new NetworkStream(socket, ownsSocket: true);
            var raw = JsonSerializer.SerializeToUtf8Bytes(new { action = "weekly_binding_hold", user_id = user });
            await stream.WriteAsync(raw, deadline.Token);
            await stream.WriteAsync(new byte[] { 10 }, deadline.Token);
            var response = ParseResponse("weekly_binding", await ReadLineAsync(stream, deadline.Token));
            if (WeeklyRevision(response, fail) is not { } revision) return null;
            var lease = new WeeklyTelegramBindingLease(revision, stream);
            stream = null;
            socket = null;
            return lease;
        }
        catch (Exception) when (!ct.IsCancellationRequested) { fail?.Invoke("helper_unavailable"); return null; }
        finally { stream?.Dispose(); socket?.Dispose(); }
    }

    public static readonly IReadOnlySet<string> TelegramCodes = new HashSet<string>(StringComparer.Ordinal)
    {
        "telegram_setup_invalid_token", "telegram_setup_invalid_proxy", "telegram_setup_network", "telegram_setup_tls",
        "telegram_setup_timeout", "telegram_setup_unavailable", "telegram_setup_provider_unavailable", "telegram_setup_rate_limited",
        "telegram_setup_conflict", "telegram_setup_protocol", "telegram_setup_failed"
    };
    public static readonly IReadOnlySet<string> SmtpCodes = new HashSet<string>(StringComparer.Ordinal)
    { "smtp_setup_invalid", "smtp_setup_unavailable", "smtp_setup_conflict", "smtp_setup_needs_save" };
    public static async Task<byte[]> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        using var output = new MemoryStream(); var one = new byte[1];
        while (output.Length <= 65536)
        {
            int n = await stream.ReadAsync(one, ct); if (n == 0) break;
            output.WriteByte(one[0]); if (one[0] == 10) break;
        }
        if (output.Length > 65536) throw new FormatException(); return output.ToArray();
    }
    public static void ValidateStatus(JsonObject result)
    {
        try
        {
            NotificationInput.Boolean(result, "secret_set"); NotificationInput.Boolean(result, "chat_bound");
            if (result.Any(p => p.Key is not ("secret_set" or "chat_bound" or "chat_name" or "proxy_url"))) throw new FormatException();
            if (result["chat_name"] is not null && NotificationInput.Text(result, "chat_name").EnumerateRunes().Count() > 128) throw new FormatException();
            result["proxy_url"] = NotificationInput.Proxy(result.ContainsKey("proxy_url") ? NotificationInput.Text(result, "proxy_url") : "");
        }
        catch { throw NotificationException.Setup("telegram_setup_unavailable"); }
    }
    public static JsonObject ParseResponse(string action, byte[] raw)
    {
        string unavailable = action.StartsWith("smtp_", StringComparison.Ordinal) ? "smtp_setup_unavailable" : "telegram_setup_unavailable";
        try
        {
            if (raw.Length > 65536 || JsonNode.Parse(raw) is not JsonObject result) throw new FormatException();
            if (result.ContainsKey("error"))
            {
                var code = result["error"]?.GetValue<string>();
                if (result.Count != 1 || code is null || !(action.StartsWith("smtp_", StringComparison.Ordinal) ? SmtpCodes : TelegramCodes).Contains(code)) code = unavailable;
                throw NotificationException.Setup(code);
            }
            if (action == "status") ValidateStatus(result);
            return result;
        }
        catch (NotificationException) { throw; }
        catch { throw NotificationException.Setup(unavailable); }
    }
    public async Task<JsonObject> RequestAsync(string action, long user, JsonObject values, CancellationToken ct)
    {
        bool smtp = action.StartsWith("smtp_", StringComparison.Ordinal);
        try
        {
            if (user <= 0) throw new FormatException();
            var body = values.DeepClone().AsObject(); body["action"] = action; body["user_id"] = user;
            if (body.ContainsKey("proxy_url")) body["proxy_url"] = NotificationInput.Proxy(NotificationInput.Text(body, "proxy_url"));
            var raw = JsonSerializer.SerializeToUtf8Bytes(body);
            if (smtp && raw.Length + 1 > 65536) throw NotificationException.Setup("smtp_setup_invalid");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct); deadline.CancelAfter(TimeSpan.FromSeconds(30));
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath ?? Environment.GetEnvironmentVariable("SLI_TELEGRAM_SETUP_SOCKET") ?? "/run/notification-setup/control.sock"), deadline.Token);
            using var stream = new NetworkStream(socket, false);
            await stream.WriteAsync(raw, deadline.Token); await stream.WriteAsync(new byte[] { 10 }, deadline.Token);
            return ParseResponse(action, await ReadLineAsync(stream, deadline.Token));
        }
        catch (NotificationException) { throw; }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { throw NotificationException.Setup(smtp ? "smtp_setup_unavailable" : "telegram_setup_timeout"); }
        catch { throw NotificationException.Setup(smtp ? "smtp_setup_unavailable" : "telegram_setup_unavailable"); }
    }
}
