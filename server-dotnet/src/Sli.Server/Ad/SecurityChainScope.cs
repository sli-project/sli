using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Semantic;

namespace Sli.Server.Ad;

internal sealed record SecurityChainScope(long[]? Servers, bool Limited)
{
    private const string ControllersSql = "select id from public.servers where domain_id=$1 and role='domain_controller' order by id";
    private static readonly IReadOnlySet<string> Fields = new HashSet<string> { "security", "technical", "raw_evidence" };
    private static readonly string[] EventCapabilities = ["events.view", "field.security", "field.technical", "field.raw_evidence", "evidence.exact"];
    internal static SecurityChainScope Unrestricted { get; } = new(null, false);
    internal bool Denied => Limited && Servers is { Length: 0 };

    internal static bool CanRead(AccessDecision access, long domain, long? server, string channel, bool export = false)
    {
        IReadOnlyList<IReadOnlyList<AccessResource>> scope = server is { } id
            ? [[new("domain", domain), new("server", id), new("channel", Value: channel)]]
            : [[new("domain", domain), new("channel", Value: channel)]];
        // ReportEligibility establishes the report fields and export capability when it builds
        // the atomic grant. Assigned policies still need a decision at the actual source.
        bool PoliciesAllow(string key) => !access.Capabilities.Policies.Any(policy => policy.CapabilityKey == key)
            || access.Capabilities.DecideForResourceGroups(key, scope).Allowed;
        return ResourceAccessDecisions.ReportAction(access, "security.events.chains", export ? "export" : "view", scope, Fields).Allowed
            && access.Capabilities.DecideForResourceGroups("events.view", scope).Allowed
            && EventCapabilities.Where(key => key != "events.view").All(PoliciesAllow)
            && (!export || PoliciesAllow("reports.export"));
    }

    private static bool DependsOnServer(AccessDecision access, bool export) => access.Capabilities.Policies.Any(policy =>
        policy.Valid && policy.Scope.ValueKind == JsonValueKind.Object
            && (EventCapabilities.Contains(policy.CapabilityKey) || export && policy.CapabilityKey == "reports.export")
            && (policy.Scope.TryGetProperty("mode", out _) || policy.Scope.TryGetProperty("kind", out var kind) && kind.GetString() == "server"));

    internal static SecurityChainScope? Uniform(AccessDecision? access, long domain, string channel, bool export)
    {
        if (access is null) return Unrestricted;
        if (!access.Capabilities.IsOwner && DependsOnServer(access, export)) return null;
        return CanRead(access, domain, null, channel, export) ? Unrestricted : new([], true);
    }

    private static SecurityChainScope Resolve(AccessDecision access, long domain, string channel, bool export, IEnumerable<JsonObject> controllers)
    {
        var ids = controllers.Select(row => AdJson.Int(row, "id")).ToArray();
        var permitted = ids.Where(id => CanRead(access, domain, id, channel, export)).ToArray();
        return new(permitted, permitted.Length != ids.Length);
    }

    internal static JsonObject MarkLimited(JsonObject result)
    {
        result["state"] = "partial";
        if (result["coverage"] is JsonObject coverage)
        {
            coverage["state"] = "scope_limited";
            coverage["scope_limited"] = true;
        }
        return result;
    }

    internal static async Task<SecurityChainScope> ReadAsync(NpgsqlConnection db, AccessDecision? access, long domain,
        string channel, bool export, CancellationToken ct) => Uniform(access, domain, channel, export)
        ?? Resolve(access!, domain, channel, export, await AdJson.ReadAsync(db, ControllersSql, ct, domain));

    internal static async Task<SecurityChainScope> ReadAsync(ISemanticSession db, AccessDecision access, long domain,
        string channel, bool export, CancellationToken ct) => Uniform(access, domain, channel, export)
        ?? Resolve(access, domain, channel, export, (await db.QueryAsync(ControllersSql, ct, domain)).OfType<JsonObject>());
}
