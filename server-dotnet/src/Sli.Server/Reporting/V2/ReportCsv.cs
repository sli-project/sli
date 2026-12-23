using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
namespace Sli.Server.Reporting.V2;

public sealed record ReportExport(string Body, long Rows, bool Truncated);
public static class ReportCsv
{
    public const char Delimiter = ';';
    private static readonly Regex AwareTimestamp = new(@"(?:Z|[+-]\d{2}:?\d{2})$", RegexOptions.Compiled);
    private static readonly ConcurrentDictionary<string, TimeZoneInfo> ZoneCache = new(StringComparer.Ordinal);

    private static string ColumnLabel(JsonObject column, bool english) =>
        english && column["label_en"] is { } en ? en.ToString() : column.Text("label");

    public static string FromColumns(IEnumerable<JsonObject> columns, IEnumerable<JsonObject> rows,
        string? timezone = null, bool english = false)
    {
        var list = columns.ToArray(); var output = new StringBuilder();
        Write(output, list.Select(c => FormulaSafe(ColumnLabel(c, english))));
        foreach (var row in rows)
            Write(output, list.Select(c =>
            {
                var path = c.Text("path", c.Text("key"));
                var value = ReportJson.Read(row, path);
                string text = value is JsonArray a
                    ? string.Join(", ", a.Where(n => n is not null).Select(n => CellText(n!, english)))
                    : value is null ? "" : CellText(value, english);
                if (english && c["labels_en"] is JsonObject labelsEn && labelsEn[text] is { } labelEn) text = labelEn.GetValue<string>();
                else if (c["labels"] is JsonObject labels && labels[text] is { } label) text = label.GetValue<string>();
                else if (timezone is not null && IsTimestampColumn(c, path) && text.Length > 0)
                    text = FormatLocalTimestamp(text, timezone);
                return FormulaSafe(text);
            }));
        return output.ToString();
    }

    internal static bool IsTimestampColumn(JsonObject column, string path) =>
        column.Text("kind") == "datetime"
        || path.EndsWith("_utc", StringComparison.Ordinal)
        || path is "observed_at" or "time_created_utc" or "latest_change_at" or "first_permission_change"
            or "last_permission_change" or "window_start" or "window_end" or "delivery_received_at" or "delivery_imported_at";

    internal static string CellText(JsonNode node, bool english = false) =>
        node is JsonValue value && value.TryGetValue<bool>(out bool flag)
            ? english ? (flag ? "Yes" : "No") : (flag ? "Да" : "Нет")
            : node.ToString();

    internal static string FormulaSafe(string text) =>
        text.Length > 0 && (text[0] is '\t' or '\r' or '\n' || text.TrimStart().FirstOrDefault() is '=' or '+' or '-' or '@')
            ? "'" + text
            : text;

    internal static string QuoteCell(string text, char delimiter = Delimiter) =>
        text.IndexOfAny([delimiter, '"', '\r', '\n']) >= 0 ? "\"" + text.Replace("\"", "\"\"") + "\"" : text;

    internal static string FormatLocalTimestamp(string raw, string? timezone, bool includeSeconds = true)
    {
        if (string.IsNullOrWhiteSpace(timezone) || !AwareTimestamp.IsMatch(raw)
            || !DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.None, out var instant))
            return raw;
        var zone = ZoneCache.GetOrAdd(timezone, static id =>
            TimeZoneInfo.TryFindSystemTimeZoneById(id, out var found) ? found : TimeZoneInfo.Utc);
        return TimeZoneInfo.ConvertTime(instant, zone)
            .ToString(includeSeconds ? "dd.MM.yyyy HH:mm:ss" : "dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture);
    }

    internal static string Project(string body, ReportDefinition definition, ReportAccess access, bool english = false)
    {
        var visible = access.VisibleColumns;
        if (visible.Length == definition.Columns.Length) return body;
        var rows = Parse(body); var header = rows.FirstOrDefault() ?? [];
        if (!header.SequenceEqual(definition.Columns.Select(c => ColumnLabel(c, english))))
            throw new ReportRequestException("report_field_categories_not_allowed", 403);
        var indices = definition.Columns.Select((c, i) => (c, i)).Where(p => visible.Contains(p.c)).Select(p => p.i).ToArray();
        var output = new StringBuilder();
        foreach (var row in rows)
        {
            if (indices.Any(i => i >= row.Length)) throw new ReportRequestException("report_field_categories_not_allowed", 403);
            Write(output, indices.Select(i => row[i]));
        }
        return output.ToString();
    }
    private static void Write(StringBuilder output, IEnumerable<string> cells)
    {
        var encoded = cells.Select(c => QuoteCell(c, Delimiter)).ToArray();
        // A single empty field must remain a record, rather than a blank line.
        if (encoded.Length == 1 && encoded[0].Length == 0) output.Append("\"\"");
        else output.AppendJoin(Delimiter, encoded);
        output.Append("\r\n");
    }
    private static List<string[]> Parse(string body)
    {
        var rows = new List<string[]>(); var row = new List<string>(); var cell = new StringBuilder(); bool quoted = false, any = false;
        for (int i = 0; i < body.Length; i++)
        {
            char c = body[i]; any = true;
            if (c == '"')
            {
                if (quoted && i + 1 < body.Length && body[i + 1] == '"') { cell.Append('"'); i++; }
                else quoted = !quoted;
            }
            else if (!quoted && c == Delimiter) { row.Add(cell.ToString()); cell.Clear(); }
            else if (!quoted && c is '\r' or '\n')
            {
                if (c == '\r' && i + 1 < body.Length && body[i + 1] == '\n') i++;
                row.Add(cell.ToString()); rows.Add(row.ToArray()); row.Clear(); cell.Clear(); any = false;
            }
            else cell.Append(c);
        }
        if (quoted) throw new ReportRequestException("report_field_categories_not_allowed", 403);
        if (any) { row.Add(cell.ToString()); rows.Add(row.ToArray()); }
        return rows;
    }
}
