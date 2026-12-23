using System.Net.Sockets;
using Npgsql;

namespace Sli.Server.Notifications;

public sealed class WeeklyTelegramHealth(TimeProvider clock)
{
    internal sealed record Failure(string Step, string Reason, DateTimeOffset OccurredAt);

    internal Cycle BeginCycle() => new(clock);

    internal sealed class Cycle(TimeProvider time)
    {
        internal readonly HashSet<string> Attempted = [];
        internal readonly Dictionary<string, Failure> Failures = [];

        internal void Fail(string step, Exception error) => Fail(step, Reason(step, error));

        internal void Fail(string step, string reason)
        {
            Attempted.Add(step);
            Failures[step] = new(step, reason, time.GetUtcNow());
        }
    }

    private readonly Dictionary<string, Failure> active = [];

    internal Failure? Current
    {
        get { lock (active) return active.Values.MaxBy(f => f.OccurredAt); }
    }

    internal void Publish(Cycle cycle, ILogger logger)
    {
        lock (active)
        {
            foreach (var step in cycle.Attempted)
                if (!cycle.Failures.ContainsKey(step)) active.Remove(step);
            foreach (var failure in cycle.Failures.Values)
            {
                bool repeated = active.TryGetValue(failure.Step, out var prior) && prior.Reason == failure.Reason;
                active[failure.Step] = failure;
                if (repeated) continue;
                if (failure.Step is "scan" or "schedule" or "delivery")
                    logger.LogWarning("weekly_telegram_stage_unavailable {Stage} step={Step} reason={Reason}", failure.Step, failure.Step, failure.Reason);
                else
                    logger.LogWarning("weekly_telegram_producer_unavailable step={Step} reason={Reason}", failure.Step, failure.Reason);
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
        NpgsqlException => "connection_failed",
        SocketException or TimeoutException or HttpRequestException => "helper_unavailable",
        FormatException or ArgumentException or TimeZoneNotFoundException or InvalidTimeZoneException
            or Microsoft.Extensions.Options.OptionsValidationException => "invalid_configuration",
        InvalidOperationException when step == "scope_dispose"
            && error.TargetSite?.DeclaringType?.Assembly == typeof(ServiceProvider).Assembly
            && error.TargetSite.Name == "Dispose" => "async_disposal_required",
        _ => "unexpected_failure"
    };
}
