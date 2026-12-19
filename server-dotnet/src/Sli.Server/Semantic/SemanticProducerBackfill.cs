using System.Text.Json.Nodes;
using Npgsql;

namespace Sli.Server.Semantic;

internal static class SemanticProducerBackfill
{
    internal const int WindowSize=65536;
    // Allocation can precede publication. Freshness belongs to the attested
    // event, and decisions already cover IDs committed before this pass.
    internal const string LiveSelectionSql="""
        select e.id from public.semantic_event_source355 e
        where e.time_created_utc between now()-interval '5 minutes' and now()
          and not (coalesce((select c.decided_ids from public.semantic_producer_coverage c
             where c.runtime_mode=$1 and c.processor_version=$2),'{}'::int8multirange) @> e.id)
        order by e.time_created_utc,e.id limit $3
        """;
    internal const string SelectionSql="""
        select pending.id from public.semantic_pending_ids516(coalesce(
            (select c.undecided_ids516 from public.semantic_producer_coverage c
             where c.runtime_mode=$1 and c.processor_version=$2),'{[1,)}'::int8multirange),$3) pending(id)
        order by pending.id limit $3
        """;
    internal static async Task<JsonObject> RunAsync(NpgsqlConnection db,string mode,int batch,CancellationToken ct, bool? liveOnly = null)
    {
        if(batch is <1 or >WindowSize)throw new ArgumentOutOfRangeException(nameof(batch));
        ct.ThrowIfCancellationRequested();
        await using var tx=await db.BeginTransactionAsync(ct);
        var session=new SemanticSession(db,tx);
        int page=Math.Min(batch,SemanticProducer.EnqueueBatchSize);
        async Task<(int Scanned,int Queued)> Produce(string sql,int take,bool live)
        {
            if(take==0) return (0,0);
            var rows=await session.QueryAsync(sql,ct,mode,SemanticEvent.Version,take);
            var ids=rows.Select(x=>x.Number("id")).ToArray();
            if(ids.Length==0) return (0,0);
            var selection=await SemanticProducer.ReadSelection(session,ids,mode,ct);
            int queued=await SemanticProducer.Enqueue(session,selection.Jobs,ct,live);
            // Retention locks outbox before coverage. Enqueue skips INSERT for
            // an empty job set, but history may still insert in this transaction.
            if(live && liveOnly is null && selection.Jobs.Length==0 && ids.Length<page)
                await session.ExecuteAsync("lock table public.semantic_processing_outbox in row exclusive mode",ct);
            await SemanticProducer.RecordDecisions(session,ids,mode,ct);
            return (ids.Length,queued);
        }
        var live = liveOnly == false ? default : await Produce(LiveSelectionSql,Math.Max(1,page-1),live:true);
        var history = liveOnly == true ? default : await Produce(SelectionSql,page-live.Scanned,live:false);
        // A maximum is progress telemetry only. Discovery retains all
        // undecided IDs, including lower IDs committed by parallel importers.
        var progress=(await session.QueryAsync("""
            select coalesce((select upper(range_merge(c.decided_ids))-1 from public.semantic_producer_coverage c
                where c.runtime_mode=$1 and c.processor_version=$2),0) as cursor
            """,ct,mode,SemanticEvent.Version)).Single()!;
        await tx.CommitAsync(ct);
        return new JsonObject { ["status"]="short_events",["scanned"]=live.Scanned+history.Scanned,["queued"]=live.Queued+history.Queued,
            ["live_queued"]=live.Queued,["backfill_queued"]=history.Queued,
            ["cursor"]=progress.Number("cursor") };
    }
}
