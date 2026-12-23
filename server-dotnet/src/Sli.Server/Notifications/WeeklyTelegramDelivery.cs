using System.Text.Json;
using Sli.Server.Domains;

namespace Sli.Server.Notifications;

internal sealed class WeeklyTelegramDelivery(WeeklyTelegramStore store, WeeklyTelegramAuthorization authority,
    IWeeklyTelegramBinding bindings, TimeProvider clock)
{
    internal async Task<bool> ProcessAsync(CancellationToken ct, Action<string>? fail = null)
    {
        var claim = await store.ClaimAsync(ct);
        if (claim.Job is not { } job) return claim.Consumed;
        // After the committed claim, a process exit leaves an unknown outcome and never repeats a send.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(26));
        if (job.Slot <= clock.GetUtcNow().AddDays(-7))
        {
            await store.DeliverAsync(job, _ => Task.FromResult("unavailable"), deadline.Token);
            return true;
        }
        await using var lease = await bindings.HoldAsync(job.Schedule.Owner, deadline.Token, fail);
        await store.DeliverAsync(job, async token =>
        {
            if (lease?.Revision != job.Schedule.BindingRevision) return "denied";
            WeeklyTelegramSummary summary;
            try { summary = WeeklyTelegramSummary.Load(job.Payload); }
            catch (Exception error) when (error is FormatException or JsonException) { return "denied"; }
            var access = await authority.ReadAsync(job.Schedule.Owner, job.Schedule.Input.Domain, deadline.Token);
            if ((access.Sections & summary.Sections) != summary.Sections) return "denied";
            var result = await lease!.SendAsync(WeeklyTelegramWire.Encode(job), deadline.Token);
            if (result.Cause is { } cause) fail?.Invoke(cause);
            return result.Status;
        }, deadline.Token);
        return true;
    }
}
