using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Sli.Agent.Protocol;

public static class GpoPasswordPolicy
{
    private static readonly string[] Names = ["MinimumPasswordLength", "PasswordComplexity", "PasswordHistorySize",
        "MinimumPasswordAge", "MaximumPasswordAge", "ClearTextPassword"];

    public static string? CanonicalName(string name) =>
        Array.Find(Names, candidate => candidate.Equals(name, StringComparison.OrdinalIgnoreCase));

    public static bool HasEmptyName(JsonObject row) =>
        Text(row["category"]) == "Account Policy" && Text(row["path"]) == ""
        && Text(row["setting_name"]) is string name && string.IsNullOrWhiteSpace(name);

    public static bool IsReadable(JsonObject row) =>
        Text(row["category"]) == "Account Policy" && Text(row["path"]) == ""
        && Text(row["setting_name"]) is string name && CanonicalName(name) != null
        && Text(row["value_display"]) is string value
        && (value.Equals("true", StringComparison.OrdinalIgnoreCase) || value.Equals("false", StringComparison.OrdinalIgnoreCase)
            || Regex.IsMatch(value, @"\A-?[0-9]{1,10}\z", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)));

    private static string? Text(JsonNode? node) =>
        node is JsonValue scalar && scalar.TryGetValue<string>(out var text) ? text : null;
}
