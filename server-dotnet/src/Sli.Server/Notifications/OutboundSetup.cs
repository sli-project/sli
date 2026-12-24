using System.Text.Json.Nodes;
using Sli.Server.Access.Administration;
using Sli.Server.Auth;

namespace Sli.Server.Notifications;

internal static class OutboundSetup
{
    private static NotificationException Invalid() => new("invalid_notification_channel_metadata");

    internal static Uri Https(string url)
    {
        if (url.Length > 2048 || url.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
            !Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != "https" ||
            !uri.IsWellFormedOriginalString() || uri.Host.Length == 0 || uri.UserInfo.Length != 0 ||
            uri.Fragment.Length != 0 || uri.Port == 0) throw Invalid();
        return uri;
    }

    internal static void ValidateSyslog(JsonObject body)
    {
        string host = NotificationInput.Text(body, "host");
        if (host.Length > 253 || Uri.CheckHostName(host) == UriHostNameType.Unknown ||
            host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c))) throw Invalid();
        NotificationInput.Positive(body, "port", 65535);
    }

    private static void Validate(string kind, JsonObject body)
    {
        if (kind == "syslog")
        {
            NotificationInput.Keys(body, "revision", "enabled", "minimum_severity", "tls_mode", "host", "port");
            ValidateSyslog(body);
            if (NotificationInput.Text(body, "tls_mode") is not ("tls" or "udp")) throw Invalid();
        }
        else if (kind == "webhook")
        {
            NotificationInput.Keys(body, "revision", "enabled", "minimum_severity", "url", "secret", "clear_secret");
            Https(NotificationInput.Text(body, "url"));
            string secret = NotificationInput.Text(body, "secret");
            if (secret.Length > 1024 || secret.Any(char.IsControl) || secret.Contains("PRIVATE KEY", StringComparison.Ordinal) ||
                NotificationInput.Boolean(body, "clear_secret") && secret.Length > 0) throw Invalid();
        }
        else throw Invalid();
        NotificationInput.Boolean(body, "enabled");
        NotificationInput.Positive(body, "revision");
        if (ProblemNotification.Rank(NotificationInput.Text(body, "minimum_severity")) == 0) throw Invalid();
    }

    internal static async Task<JsonObject> AdminAsync(INotificationAdministrationRepository repository,
        INotificationSetupClient setup, Principal actor, string kind, string action, JsonObject body, CancellationToken ct)
    {
        if (actor.Type != "session" || actor.Id <= 0) throw new NotificationException("notification_channels_access_denied", 403);
        if (action == "status") NotificationInput.Keys(body, "revision");
        else if (action == "save") Validate(kind, body);
        else throw Invalid();
        long revision = NotificationInput.Positive(body, "revision");
        var request = new JsonObject { ["kind"] = kind, ["revision"] = revision };
        if (action == "save")
        {
            request["settings"] = body.DeepClone();
            await repository.SaveOutboundAsync(actor, kind, body, async () =>
            {
                var response = await setup.RequestAsync("outbound_save", actor.Id, request, ct);
                if (NotificationInput.Positive(response, "revision") != revision + 1) throw Invalid();
                body["changes"] = response["changes"]?.DeepClone();
            }, ct);
            return new() { ["revision"] = revision + 1 };
        }
        var current = (await repository.ChannelsAsync(ct)).OfType<JsonObject>().SingleOrDefault(c => c["kind"]?.ToString() == kind);
        if (current is null || NotificationInput.Positive(current, "revision") != revision)
            throw new NotificationException("notification_channel_revision_conflict", 409);
        var status = await setup.RequestAsync("outbound_status", actor.Id, request, ct);
        return Public(kind, status);
    }

    private static JsonObject Public(string kind, JsonObject status) => kind == "syslog"
        ? new() { ["host"] = NotificationInput.Text(status, "host"), ["port"] = NotificationInput.Positive(status, "port", 65535) }
        : new() { ["url"] = NotificationInput.Text(status, "url"), ["secret_set"] = NotificationInput.Boolean(status, "secret_set") };

    // Use the existing protected credential included in native backups. Keep the
    // committed revision available across a writer restart or a failed DB commit.
    internal static JsonObject Read(string kind, long revision)
    {
        string path = Environment.GetEnvironmentVariable("SLI_NOTIFICATION_TELEGRAM_CONFIG_FILE") ?? throw Invalid();
        return Select(JsonNode.Parse(TelegramWorker.ReadBounded(path))!.AsObject(), kind, revision) ?? throw Invalid();
    }

    internal static JsonObject? Select(JsonObject config, string kind, long revision)
    {
        if (kind is not ("webhook" or "syslog")) throw Invalid();
        return config["outbound"]?[kind]?.AsArray().OfType<JsonObject>()
            .SingleOrDefault(item => NotificationInput.Positive(item, "revision") == revision);
    }

    internal static JsonObject Handle(JsonObject config, string action, JsonObject request, string baseUrl)
    {
        string kind = NotificationInput.Text(request, "kind");
        long revision = NotificationInput.Positive(request, "revision");
        var previous = Select(config, kind, revision);
        if (action == "outbound_status")
        {
            if (kind == "syslog") return previous is null ? new() { ["host"] = "", ["port"] = 6514 } : Public(kind, previous);
            return new() { ["url"] = previous?["url"]?.DeepClone() ?? "", ["secret_set"] = previous?["secret"]?.GetValue<string>().Length > 0 };
        }
        var settings = request["settings"]!.DeepClone().AsObject();
        Validate(kind, settings);
        if (NotificationInput.Positive(settings, "revision") != revision) throw Invalid();
        if (kind == "webhook" && NotificationInput.Text(settings, "secret").Length == 0 &&
            !NotificationInput.Boolean(settings, "clear_secret") && previous is not null)
            settings["secret"] = previous["secret"]!.DeepClone();
        settings["revision"] = revision + 1;
        settings["base_url"] = baseUrl;
        var versions = new JsonArray(settings);
        if (previous is not null) versions.Add(previous.DeepClone());
        config["outbound"] ??= new JsonObject();
        config["outbound"]![kind] = versions;
        var changes = kind == "syslog" ? AssignmentAudit.SettingsChanges(previous, settings, "host", "port") : new JsonArray();
        if (kind == "webhook")
        {
            foreach (string field in new[] { "url", "secret" })
                if ((previous?[field]?.ToString() ?? "") != settings[field]?.ToString())
                    changes.Add(new JsonObject { ["setting"] = field, ["secret"] = true });
        }
        return new() { ["revision"] = revision + 1, ["changes"] = changes };
    }
}
