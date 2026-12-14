using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Sli.Server.Domains;
using static Sli.Server.Domains.HomeJson;

namespace Sli.Server.Notifications;

internal sealed record WeeklyTelegramSummary(WeeklyTelegramScore? Score, WeeklyTelegramDecisions? Decisions, WeeklyTelegramRisks? Risks)
{
    private static readonly JsonSerializerOptions Serialization = new(JsonSerializerDefaults.Web)
    { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };

    [JsonIgnore]
    public WeeklyReviewSections Sections => (Score is null ? WeeklyReviewSections.None : WeeklyReviewSections.Score)
        | (Decisions is null ? WeeklyReviewSections.None : WeeklyReviewSections.Decisions)
        | (Risks is null ? WeeklyReviewSections.None : WeeklyReviewSections.Risks);

    internal string Store() => JsonSerializer.Serialize(this, Serialization);

    internal static WeeklyTelegramSummary Load(string json)
    {
        var summary = JsonSerializer.Deserialize<WeeklyTelegramSummary>(json, Serialization) ?? throw new FormatException();
        if (summary.Sections == WeeklyReviewSections.None || summary.Score is { } score &&
            (score.First is <0 or >100 || score.Last is <0 or >100 || score.Delta is < -100 or >100)
            || summary.Decisions is { } decisions && (decisions.Fixed < 0 || decisions.Expected < 0 || decisions.FalsePositive < 0)
            || summary.Risks is { } risks && (risks.Critical is <0 or >3 || risks.High is <0 or >3 || risks.Critical + risks.High > 3)) throw new FormatException();
        return summary;
    }

    internal static WeeklyTelegramSummary FromReview(JsonObject review)
    {
        var score = review["score"];
        var decisions = review["decisions"];
        var risks = review["risks"];
        static int? ScoreNumber(JsonNode? source, string key) => source?[key] is JsonValue v && v.TryGetValue<int>(out var n) ? n : null;
        return new(score.Text("state") is "available" or "missing" or "partial"
                ? new(ScoreNumber(score!["first"], "score"), ScoreNumber(score["last"], "score"), ScoreNumber(score, "delta")) : null,
            decisions.Text("state") is "available" or "empty"
                ? new(decisions.Number("marked_fixed"), decisions.Number("expected"), decisions.Number("false_positive")) : null,
            risks?["counts"] is { } counts ? new((int)counts.Number("critical"), (int)counts.Number("high"), risks.Text("state") is "partial" or "stale") : null);
    }

    internal string Render(string language, TimeZoneInfo zone, HomeWindow period)
    {
        bool ru = language == "ru";
        string Day(DateTimeOffset instant) => TimeZoneInfo.ConvertTime(instant, zone).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var lines = new List<string> { ru ? "Недельный обзор домена" : "Weekly domain review", $"[{Day(period.From)}, {Day(period.To)}) · {zone.Id}" };
        if (Score is { } score)
            lines.Add(score.Last is null ? ru ? "Оценка AD: нет подтверждённого снимка" : "AD score: no confirmed snapshot"
                : score.Delta is int delta ? $"{(ru ? "Настройки AD" : "AD settings")}: {score.First} → {score.Last} / 100 ({delta:+0;-0;0})"
                : $"{(ru ? "Последняя оценка AD" : "Last AD score")}: {score.Last} / 100 · {(ru ? "неделя неполная" : "incomplete week")}");
        if (Decisions is { } d)
            lines.Add(ru ? $"Решения: отмечено исправленным {d.Fixed}, ожидаемо {d.Expected}, ложные срабатывания {d.FalsePositive}"
                : $"Decisions: marked fixed {d.Fixed}, expected {d.Expected}, false positives {d.FalsePositive}");
        if (Risks is { } r)
            lines.Add(ru ? $"Текущие риски (до трёх): критические {r.Critical}, высокие {r.High}{(r.Partial ? " · сведения неполные" : "")}"
                : $"Current risks (up to three): critical {r.Critical}, high {r.High}{(r.Partial ? " · incomplete data" : "")}");
        if (Sections != (WeeklyReviewSections.Score | WeeklyReviewSections.Decisions | WeeklyReviewSections.Risks))
            lines.Add(ru ? "Часть разделов недоступна." : "Some sections are unavailable.");
        return string.Join('\n', lines);
    }
}

internal sealed record WeeklyTelegramScore(int? First, int? Last, int? Delta);
internal sealed record WeeklyTelegramDecisions(long Fixed, long Expected, long FalsePositive);
internal sealed record WeeklyTelegramRisks(int Critical, int High, bool Partial);
