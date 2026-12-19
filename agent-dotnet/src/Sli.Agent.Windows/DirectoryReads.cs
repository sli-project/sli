using System.Text.Json.Nodes;

namespace Sli.Agent.Windows;

/// <summary>
/// Keeps directory audit settings for ten minutes. Every read starts a PowerShell process on the
/// domain controller and adds a 4104 event to its log, while the settings change a few times a year.
/// </summary>
internal sealed class DirectoryReads(Func<long> milliseconds)
{
    internal const long Lifetime = 600_000;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, (long Until, string Response)> _known = [];

    public JsonObject Run(JsonObject request, Func<JsonObject, JsonObject> run)
    {
        lock (_gate)
        {
            if (request["sddl"] is not null)
            {
                // The script compares the expected value itself. After a write or a conflict read again.
                try { return run(request); }
                finally { _known.Clear(); }
            }
            string key = request.ToJsonString();
            if (_known.TryGetValue(key, out var known) && milliseconds() < known.Until)
                return JsonNode.Parse(known.Response)!.AsObject();
            _known.Remove(key);
            var response = run(request);
            _known[key] = (milliseconds() + Lifetime, response.ToJsonString());
            return response;
        }
    }
}
