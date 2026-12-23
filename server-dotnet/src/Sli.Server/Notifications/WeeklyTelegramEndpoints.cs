using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Sli.Server.Access;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;

namespace Sli.Server.Notifications;

internal static class WeeklyTelegramEndpoints
{
    internal const string Path = "/api/v1/notification-subscriptions/weekly-telegram";

    internal static void AddWeeklyTelegram(this IServiceCollection services)
    {
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<WeeklyTelegramHealth>();
        services.TryAddScoped<IWeeklyTelegramBinding, WeeklyTelegramBindingReader>();
        services.TryAddScoped<WeeklyTelegramAuthorization>();
        services.TryAddScoped<WeeklyTelegramStore>();
        services.TryAddScoped<WeeklyTelegramService>();
        services.TryAddScoped<WeeklyTelegramDelivery>();
        services.AddHostedService<WeeklyTelegramProducer>();
    }

    internal static void MapWeeklyTelegram(this IEndpointRouteBuilder routes)
    {
        routes.MapGet(Path, Handle);
        routes.MapPost(Path + "/{action:regex(^(enable|disable|begin|confirm|revoke)$)}", Handle);
    }

    private static async Task Handle(HttpContext context)
    {
        var ct = context.RequestAborted;
        try
        {
            var services = context.RequestServices;
            if (services.GetRequiredService<TransportGate>().CheckTransport(context) is { } failure)
            {
                await DomainHttp.WriteFailureAsync(context, failure, ct);
                return;
            }
            var request = context.Request;
            bool write = HttpMethods.IsPost(request.Method);
            var policy = services.GetRequiredService<AuthRequestPolicy>();
            if (write && !policy.OriginAllowed(context, policy.Resolve(context)))
            {
                await DomainHttp.WriteAsync(context, new { error = "cross_origin_request_rejected" }, 403, ct);
                return;
            }
            var auth = await services.GetRequiredService<IPrincipalAuthenticator>().AuthenticateAsync(context, ct);
            if (!auth.Succeeded)
            {
                await DomainHttp.WriteFailureAsync(context, auth.Failure ?? new(401, "authentication_required"), ct);
                return;
            }
            var actor = auth.Principal!;
            if (actor is not { Type: "session", Role: "admin", Id: > 0 }) throw new ReportScheduleException("notifications_access_denied");
            var facts = await services.GetRequiredService<IAccessFactsRepository>().LoadAsync(actor, ct);
            if (!ReportScheduleAccess.Configure(new ReportEligibility().Compose(facts, new CapabilityComposer().Compose(facts)), "configure_channel"))
                throw new ReportScheduleException("notifications_access_denied");

            var weekly = services.GetRequiredService<WeeklyTelegramService>();
            var store = services.GetRequiredService<WeeklyTelegramStore>();
            if (!await store.IsReadyAsync(ct)) throw new ReportScheduleException("weekly_telegram_unavailable");
            var authority = services.GetRequiredService<WeeklyTelegramAuthorization>();
            if (!write)
            {
                var item = await store.GetAsync(actor.Id, ct);
                var domains = await authority.PermittedDomainsAsync(actor, ct);
                var eligible = item is not null && domains.Any(domain => domain.Id == item.Input.Domain) ? item.Input : null;
                var binding = await services.GetRequiredService<IWeeklyTelegramBinding>().CurrentAsync(actor.Id, ct);
                var subscriptions = await store.DestinationsAsync(actor.Id, ct);
                await DomainHttp.WriteAsync(context, new
                {
                    domains = domains.Select(domain => new { id = domain.Id, name = domain.Name }), subscriptions, chat_confirmed = binding.HasValue,
                    revision = item?.Input.Revision ?? 0,
                    scheduled = item?.Input.Enabled == true,
                    state = item is null ? "disabled" : await weekly.StatusAsync(item, ct),
                    settings = eligible is null ? null : new { domain_id = eligible.Domain, subscription_id = eligible.Subscription,
                        timezone = eligible.Timezone, local_time = eligible.LocalTime, weekday = eligible.Weekday, language = eligible.Language },
                }, 200, ct);
                return;
            }
            if (Environment.GetEnvironmentVariable("SLI_NATIVE_UPGRADE_TESTING") == "1")
                throw new ReportScheduleException("weekly_telegram_binding_unavailable");

            using var document = await AuthJsonBody.ReadAsync(context, ct, 2048);
            var body = document.RootElement;
            var action = request.RouteValues["action"]?.ToString();
            if (action == "enable")
            {
                var input = WeeklyTelegramInput.Parse(body);
                if (!input.Enabled) throw new ReportScheduleException("invalid_notification_request");
                _ = await weekly.ConfigureAsync(actor.Id, input, ct);
                await DomainHttp.WriteAsync(context, new { state = "enabled" }, 200, ct);
                return;
            }
            if (action == "disable")
            {
                RequireKeys(body, "revision");
                await store.DisableAsync(actor.Id, body.GetProperty("revision").GetInt64(), ct);
                await DomainHttp.WriteAsync(context, new { state = "disabled" }, 200, ct);
                return;
            }
            var values = new JsonObject();
            if (action is "begin" or "confirm")
            {
                RequireKeys(body, action == "begin" ? ["domain_id"] : ["code", "domain_id"]);
                long domain = body.GetProperty("domain_id").GetInt64();
                if ((await authority.ReadAsync(actor.Id, domain, ct)).Sections == WeeklyReviewSections.None ||
                    (await store.DestinationsAsync(actor.Id, ct)).Length == 0)
                    throw new ReportScheduleException("notifications_access_denied");
                if (action == "confirm")
                {
                    if (body.GetProperty("code").GetString() is not { Length: 12 } code ||
                        !code.All(Uri.IsHexDigit)) throw new ReportScheduleException("invalid_notification_request");
                    values["code"] = code;
                }
            }
            else RequireKeys(body);
            var response = await services.GetRequiredService<INotificationSetupClient>().RequestAsync("weekly_" + action, actor.Id, values, ct);
            string expected = action switch { "begin" => "challenge_sent", "confirm" => "confirmed", "revoke" => "revoked",
                _ => throw new ReportScheduleException("invalid_notification_request") };
            if (response.Count != 1 || response["status"]?.ToString() != expected) throw new ReportScheduleException("weekly_telegram_binding_unavailable");
            await DomainHttp.WriteAsync(context, new { state = expected }, 200, ct);
        }
        catch (ReportScheduleException error) { await DomainHttp.WriteAsync(context, new { error = error.Code }, error.Status, ct); }
        catch (NotificationException) { await DomainHttp.WriteAsync(context, new { error = "weekly_telegram_binding_unavailable" }, 409, ct); }
        catch (Exception error) when (error is JsonException or AuthInputException or FormatException or InvalidOperationException)
        { await DomainHttp.WriteAsync(context, new { error = "invalid_notification_request" }, 400, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch { if (context.Response.HasStarted) throw; await DomainHttp.WriteAsync(context, new { error = "weekly_telegram_unavailable" }, 503, ct); }
    }

    private static void RequireKeys(JsonElement body, params string[] keys)
    {
        if (!body.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).SequenceEqual(keys))
            throw new ReportScheduleException("invalid_notification_request");
    }
}
