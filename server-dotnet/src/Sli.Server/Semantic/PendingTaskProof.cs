using System.Text.Json.Nodes;
using Npgsql;

namespace Sli.Server.Semantic;

// A sealed handoff for one admitted task update. No history search, alternate
// source, or privilege override. The publication gate rechecks the lease.
internal sealed class PendingTaskProof
{
    public const string Rule = "qw.dc-task-updated";
    private readonly Guid job, token;
    internal JsonObject Document { get; }
    internal JsonObject Evidence { get; }

    private PendingTaskProof(Guid job, Guid token, JsonObject document, JsonObject fact)
    {
        this.job = job;
        this.token = token;
        Document = document.DeepClone().AsObject();
        Evidence = new JsonObject { ["event_id"] = 4702, ["source_xml"] = fact.ToJsonString() };
    }

    internal static async Task<bool> Installed(NpgsqlConnection db, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("select to_regprocedure('public.claim_dc_task600(uuid)') is not null", db);
        return await cmd.ExecuteScalarAsync(ct) is true;
    }

    internal static async Task<PendingTaskProof> Read(ISemanticSession sql, JsonNode lease, string signal,
        JsonObject document, CancellationToken ct)
    {
        var job = Guid.Parse(lease.Text("job_id")!);
        var token = Guid.Parse(lease.Text("lease_token")!);
        if (lease.Text("qw_signal_id") != signal || document.Text("rule_id") != Rule ||
            document["evidence_refs"] is not JsonArray { Count: 1 } ||
            !(await sql.QueryAsync("select to_regprocedure('public.read_dc_task600(uuid,uuid,text)') is not null as installed", ct)).Single().Flag("installed"))
            throw new InvalidDataException("semantic_qw_evidence_denied");
        var row = (await sql.QueryAsync("select public.read_dc_task600($1,$2,$3) as proof", ct, job, token, signal)).Single();
        if (row?["proof"] is not JsonObject fact || fact.Number("event_id") != 4702)
            throw new InvalidDataException("semantic_retired_evidence_unconfirmed");
        return new(job, token, document, fact);
    }

    internal void Require(JsonArray refs)
    {
        if (!JsonNode.DeepEquals(Document["evidence_refs"], refs))
            throw new InvalidDataException("dc_task_reference_conflict");
    }

    internal async Task<JsonArray> Link(ISemanticSession sql, Guid expected, long finding, Guid scenario, CancellationToken ct)
    {
        if (expected != job) throw new InvalidDataException("dc_task_job_conflict");
        var linked = await sql.QueryAsync("select public.link_dc_task600($1,$2,$3,$4) as added",
            ct, job, token, finding, scenario);
        if (!linked.Single().Flag("added")) throw new InvalidDataException("dc_task_link_conflict");
        return linked;
    }
}
