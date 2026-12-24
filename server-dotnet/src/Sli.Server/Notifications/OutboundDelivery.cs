using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;

namespace Sli.Server.Notifications;

internal sealed record OutboundProblem(string Id, string Kind, string Title, string Importance, string Object,
    DateTimeOffset FirstSeen, DateTimeOffset LastSeen, string Link)
{
    internal string? Message { get; init; }
    private string? FileAction { get; init; }

    internal static OutboundProblem From(NotificationJob job, JsonObject finding, ProblemAccess access, string language, string baseUrl)
    {
        if (job.Kind == "test_problem")
            return new(job.ObjectId.ToString(), job.Kind,
                ProblemJson.Text(ProblemPresentation.Message("notifications.message.test", language)["text"]),
                "low", "SLI", job.Created, job.Created, baseUrl + "/report/notifications.deliveries");

        var row = ProblemPresentation.Finding(finding, access, language, queue: true, includeDescription: true);
        long id = ProblemJson.Long(row["id"]);
        if (id <= 0 || !ProblemJson.Stamp(finding["first_seen_utc"], out var first) ||
            !ProblemJson.Stamp(finding["last_seen_utc"], out var last)) throw new FormatException();
        string number = id.ToString(CultureInfo.InvariantCulture);
        return new(number, NotificationMessage.Line(ProblemJson.Text(finding["rule_code"]), 128),
            NotificationMessage.Line(NotificationMessage.SeverityTitle(finding, ProblemJson.Text(row["title_text"]), language), 384), job.Severity!,
            NotificationMessage.Line(ProblemJson.Text(row["entity_text"]), 160), first, last,
            baseUrl + "/report/security.problems?id=" + number)
        {
            FileAction = ProblemJson.Text(row["presentation_messages"]?["next_text"]?["code"]) ==
                "security.problems.presentation.file_ransom_next_named" ? NotificationMessage.ActionLine(row) : null
        };
    }

    internal byte[] Json()
    {
        var payload = JsonSerializer.SerializeToNode(new
    {
            problem_id = Id, kind = Kind, title = Title, importance = Importance, @object = Object,
            first_seen = FirstSeen, last_seen = LastSeen, link = Link
        })!.AsObject();
        if (Message is not null) payload["message"] = Message;
        else if (FileAction is not null) payload["fix"] = FileAction;
        return JsonSerializer.SerializeToUtf8Bytes(payload);
    }

    internal byte[] Syslog()
    {
        // local0. RFC 5424 timestamps allow at most six fractional digits.
        int pri = 128 + (Importance switch { "critical" => 2, "high" => 3, "medium" => 4, _ => 5 });
        string time = LastSeen.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);
        static string Escape(string s) => NotificationMessage.Line(s, 128).Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("]", "\\]");
        string header = $"<{pri}>1 {time} - SLI - problem [problem id=\"{Escape(Id)}\" kind=\"{Escape(Kind)}\"] ";
        string action = FileAction is null ? "" : FileAction + " | ";
        string message = $"\uFEFF{NotificationMessage.Line(Title, 384)} | {Importance} | {NotificationMessage.Line(Object, 160)} | {time} | {action}{Link}";
        if (Message is not null) message = "\uFEFF" + Message.Replace('\n', ' ').Replace('\r', ' ').Replace('\t', ' ');
        return Encoding.UTF8.GetBytes(header + message);
    }
}

internal sealed class OutboundDelivery(HttpMessageInvoker http, Func<TcpClient, string, CancellationToken, Task<Stream>> secure)
{
    internal static SocketsHttpHandler Handler() => new() { AllowAutoRedirect = false, UseCookies = false, UseProxy = false };
    private static readonly OutboundDelivery Default = new(new HttpMessageInvoker(Handler()), async (client, host, ct) =>
    {
        var tls = new SslStream(client.GetStream());
        try
        {
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, ct);
            return tls;
        }
        catch { await tls.DisposeAsync(); throw; }
    });

    internal static bool Eligible(NotificationJob job, string minimum) => job.Kind == "test_problem" ||
        job.RuleStage is not null && job.Kind is "semantic_finding" or "system_status" ||
        job.Kind == "semantic_finding" && ProblemNotification.Rank(minimum) > 0 &&
        ProblemNotification.Rank(job.Severity ?? "") >= ProblemNotification.Rank(minimum);

    internal static async Task<(string State, string Code)> DispatchAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        NotificationJob job, ProblemAccess access, CancellationToken ct,
        Func<string, long, JsonObject>? read = null, OutboundDelivery? transport = null,
        Func<OutboundProblem, string, string, JsonObject, CancellationToken, Task<string>>? send = null)
    {
        try
        {
            await using var cmd = new NpgsqlCommand("""
                select enabled,tls_mode,minimum_severity,revision from notification_channels where kind=@kind for share
                """, db, tx);
            cmd.Parameters.AddWithValue("kind", job.Channel!);
            await using var row = await cmd.ExecuteReaderAsync(ct);
            if (!await row.ReadAsync(ct) || !row.GetBoolean(0) || !Eligible(job, row.GetString(2)))
                return ("cancelled", "subscription_changed");
            string mode = row.GetString(1);
            long revision = row.GetInt64(3);
            await row.DisposeAsync();
            var settings = (read ?? OutboundSetup.Read)(job.Channel!, revision);
            string language = await NotificationLanguages.ReadAsync(db, tx, job.Recipient, null, ct);
            string baseUrl = NotificationInput.Text(settings, "base_url");
            OutboundProblem problem;
            JsonObject finding;
            TimeZoneInfo? zone = null;
            if (job.Kind == "system_status")
            {
                (finding, zone, _) = await NotificationAlert.StatusAsync(db, tx, job, ct);
                string text = NotificationMessage.Format(job, baseUrl, finding, null, language, zone);
                problem = new(job.ObjectId.ToString(), job.Kind, NotificationMessage.Line(text.Split('\n')[0], 384),
                    job.Severity!, "SLI", job.Created, job.Created, text.Split('\n')[^1]);
            }
            else
            {
                if (job.Kind == "test_problem") finding = new();
                else
                {
                    var loaded = await NotificationAlert.LoadAsync(db, tx, job, access, ct);
                    finding = loaded.Finding;
                    zone = loaded.Zone;
                    job = job with { Resumed = loaded.Resumed };
                }
                problem = OutboundProblem.From(job, finding, access, language, baseUrl);
            }
            if (job.Kind != "test_problem" && await NotificationTemplate.ReadAsync(db, tx, finding, language, ct) is { } template)
                problem = problem with { Message = NotificationMessage.Format(job, baseUrl, finding, access, language, zone, template) };
            string state = await (send ?? (transport ?? Default).SendAsync)(problem, job.Channel!, mode, settings, ct);
            return (state, state == "accepted" ? "accepted" : "transport_unavailable");
        }
        catch (UnauthorizedAccessException) { return ("blocked", "recipient_denied"); }
        catch (Exception) when (!ct.IsCancellationRequested) { return ("retry", "transport_unavailable"); }
    }

    internal async Task<string> SendAsync(OutboundProblem problem, string channel, string mode, JsonObject settings, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        try
        {
            if (channel == "webhook")
            {
                var url = OutboundSetup.Https(NotificationInput.Text(settings, "url"));
                byte[] body = problem.Json();
                using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(body) };
                request.Content.Headers.ContentType = new("application/json");
                string secret = NotificationInput.Text(settings, "secret");
                if (secret.Length > 0)
                {
                    var digest = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), body);
                    request.Headers.Add("X-SLI-Signature", "sha256=" + Convert.ToHexStringLower(digest));
                }
                using var response = await http.SendAsync(request, token);
                return response.IsSuccessStatusCode ? "accepted" :
                    (int)response.StatusCode is >= 500 or 408 or 429 ? "retry" : "blocked";
            }
            if (channel != "syslog" || mode is not ("tls" or "udp")) return "blocked";
            string host = NotificationInput.Text(settings, "host");
            int port = (int)NotificationInput.Positive(settings, "port", 65535);
            byte[] message = problem.Syslog();
            if (mode == "udp")
            {
                using var udp = new UdpClient(Uri.CheckHostName(host) == UriHostNameType.IPv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
                await udp.SendAsync(message, host, port, token);
            }
            else
            {
                using var client = new TcpClient();
                await client.ConnectAsync(host, port, token);
                await using var stream = await secure(client, host, token);
                byte[] prefix = Encoding.ASCII.GetBytes(message.Length.ToString(CultureInfo.InvariantCulture) + " ");
                await stream.WriteAsync(prefix, token);
                await stream.WriteAsync(message, token);
                await stream.FlushAsync(token);
            }
            return "accepted";
        }
        catch (NotificationException) { return "blocked"; }
        catch (Exception) when (!ct.IsCancellationRequested) { return "retry"; }
    }
}
