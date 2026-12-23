using System.Net.Sockets;
using Npgsql;

namespace Sli.Server.Notifications;

public sealed class WeeklyTelegramHealth(TimeProvider clock)
{
    internal sealed record Failure(string Step, string Reason, DateTimeOffset OccurredAt);

    internal sealed class Cycle
    {
        internal readonly HashSet<string> Attempted = [];
        internal readonly HashSet<(string Step, string Reason)> Failures = [];

        internal void Fail(string step, Exception error)
        {
            Attempted.Add(step);
            Failures.Add((step, Reason(step, error)));
        }
    }

    private readonly Dictionary<(string Step, string Reason), Failure> active = [];

    internal Failure? Current
    {
        get { lock (active) return active.Values.MaxBy(f => f.OccurredAt); }
    }

    internal void Publish(Cycle cycle, ILogger logger)
    {
        lock (active)
        {
            foreach (var key in active.Keys.Where(k => cycle.Attempted.Contains(k.Step) && !cycle.Failures.Contains(k)).ToArray())
                active.Remove(key);
            foreach (var key in cycle.Failures)
            {
                bool repeated = active.ContainsKey(key);
                active[key] = new(key.Step, key.Reason, clock.GetUtcNow());
                if (repeated) continue;
                if (key.Step is "scan" or "schedule" or "delivery")
                    logger.LogWarning("weekly_telegram_stage_unavailable {Stage} step={Step} reason={Reason}", key.Step, key.Step, key.Reason);
                else
                    logger.LogWarning("weekly_telegram_producer_unavailable step={Step} reason={Reason}", key.Step, key.Reason);
            }
        }
    }

    private static string Reason(string step, Exception error) => error switch
    {
        PostgresException pg => pg.SqlState switch
        {
            "42501" or "28000" or "28P01" => "access_denied",
            "42P01" or "42703" or "3F000" => "schema_unavailable",
            "57014" => "operation_cancelled",
            "57P01" or "57P02" or "57P03" or "53300" => "connection_failed",
            var code when code.StartsWith("08", StringComparison.Ordinal) => "connection_failed",
            _ => "database_error"
        },
        OperationCanceledException => "operation_cancelled",
        FileNotFoundException missing when Path.GetFileName(missing.FileName) == TelegramWeeklyBinding.FileName => "binding_file_unavailable",
        UnauthorizedAccessException denied when denied.Message.Contains(TelegramWeeklyBinding.FileName, StringComparison.Ordinal) => "binding_file_unavailable",
        HttpRequestException or TimeoutException or SocketException { SocketErrorCode: SocketError.TimedOut } when step == "delivery" => "telegram_unavailable",
        UnauthorizedAccessException or SocketException { SocketErrorCode: SocketError.AccessDenied } => "access_denied",
        NpgsqlException or SocketException or TimeoutException or HttpRequestException => "connection_failed",
        FormatException or ArgumentException or TimeZoneNotFoundException or InvalidTimeZoneException
            or Microsoft.Extensions.Options.OptionsValidationException => "invalid_configuration",
        InvalidOperationException when step == "scope_dispose"
            && error.TargetSite?.DeclaringType?.Assembly == typeof(ServiceProvider).Assembly
            && error.TargetSite.Name == "Dispose" => "async_disposal_required",
        _ => "unexpected_failure"
    };
}
