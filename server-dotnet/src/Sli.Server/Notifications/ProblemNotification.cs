namespace Sli.Server.Notifications;

internal static class ProblemNotification
{
    internal const string AdmissionAvailable = "to_regprocedure('public.enqueue_problem_notification423(uuid,uuid)') is not null";
    internal const string ResumptionAvailable = "to_regprocedure('public.enqueue_problem_notification530(uuid,uuid,boolean)') is not null";

    internal static bool IsTransition(bool created, bool reopened, string status, string previousSeverity, string severity) =>
        created || reopened || status is not ("closed" or "false_positive") && Rank(severity) > Rank(previousSeverity);

    internal static TimeSpan ResumptionInterval => TimeSpan.FromHours(24);

    internal static bool IsResumption(bool created, bool reopened, string status, string? previousActivity, DateTimeOffset activity) =>
        !created && !reopened && status is not ("closed" or "false_positive") &&
        DateTimeOffset.TryParse(previousActivity, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var last) && activity - last >= ResumptionInterval;

    private static int Rank(string severity) => severity switch
    {
        "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0
    };
}
