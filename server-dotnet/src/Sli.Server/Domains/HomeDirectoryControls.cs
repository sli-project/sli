using System.Text.Json.Nodes;
using Sli.Server.Ad;
using Sli.Server.Access;

namespace Sli.Server.Domains;

internal static class HomeDirectoryControls
{
    internal static Task<JsonObject> Read(IAdV2Store? store, HomeReport report, long[] ids, HomeSummaryQuery query,
        JsonObject parameters, CancellationToken ct)
    {
        bool Allowed(long id) => report.Fields([id], "identity_basic", "security", "technical");
        var domains = ids.Where(Allowed).ToArray();
        if (store is null || domains.Length == 0) return Task.FromResult(HomeSummaryReaders.Result("denied"));
        var request = new AdV2Request(report.Key, "view", null, domains, parameters, "controls", null, false, 200, null, query.TimeZone)
        {
            QualifyNames = domains.Length > 1,
            Access = report.DirectoryAccess ?? (report.Capabilities is { } caps ? new AccessDecision("viewer", caps, [report.Decision]) : null)
        };
        return store.ReadAsync(request, required => report.Fields(domains, required.ToArray()), ct);
    }
}
