using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
namespace Sli.Server.Reporting.V2;

public static class ReportCursor
{
    private static string Binding(JsonObject context) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(ReportScope.Canonical(context))));
    public static string Encode(JsonObject context, string position, DateTimeOffset? periodAnchor = null)
    {
        var json = new JsonObject { ["binding"] = Binding(context), ["position"] = new JsonObject { ["cursor"] = position } };
        if (periodAnchor is { } anchor) json["period_anchor"] = anchor.ToUnixTimeSeconds();
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(json.ToJsonString())).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    internal static DateTimeOffset? PeriodAnchor(string token)
    {
        var json = Read(token);
        if (!json.TryGetPropertyValue("period_anchor", out var field)) return null;
        if (field is not JsonValue value || !value.TryGetValue<long>(out long seconds))
            throw new ReportRequestException("invalid_cursor");
        try { return DateTimeOffset.FromUnixTimeSeconds(seconds); }
        catch (ArgumentOutOfRangeException) { throw new ReportRequestException("invalid_cursor"); }
    }

    public static string? Decode(string token, JsonObject context)
    {
        var json = Read(token);
        if (json["binding"] is not JsonValue binding || !binding.TryGetValue<string>(out var fingerprint)
            || fingerprint != Binding(context) || json["position"] is not JsonObject position
            || position["cursor"] is not JsonValue value || !value.TryGetValue<string>(out var cursor))
            throw new ReportRequestException("invalid_cursor");
        return cursor;
    }

    private static JsonObject Read(string token)
    {
        try
        {
            if (token.Length is < 1 or > 2048 || !System.Text.RegularExpressions.Regex.IsMatch(token, @"\A[A-Za-z0-9_+/=-]+\z")) throw new FormatException();
            string raw = token.Replace('-', '+').Replace('_', '/'); raw = raw.PadRight((raw.Length + 3) / 4 * 4, '=');
            return JsonNode.Parse(Convert.FromBase64String(raw)) as JsonObject ?? throw new FormatException();
        }
        catch (Exception e) when (e is FormatException or System.Text.Json.JsonException or InvalidOperationException)
        { throw new ReportRequestException("invalid_cursor"); }
    }
}
