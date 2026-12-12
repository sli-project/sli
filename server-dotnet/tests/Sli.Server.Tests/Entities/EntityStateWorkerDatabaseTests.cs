using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Entities.State;
using Xunit;
namespace Sli.Server.Tests.Entities;
public class EntityStateWorkerDatabaseTests
{
    [Fact] public async Task Existing_owned_jobs_apply_once_under_source_claim() {
        var ct=TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        var ids = await EntityStateWorker132DatabaseTests.PublishJobsAsync(fixture, owner, app, ct, 4720, 4722, 4740);
        Assert.Equal(3, ids.Length);
        await using var lookup = new NpgsqlCommand("select id from entities_v2 where natural_key=@key", app);
        lookup.Parameters.AddWithValue("key", "sid:" + EntityStateWorker132DatabaseTests.TargetSid);
        int entity = Assert.IsType<int>(await lookup.ExecuteScalarAsync(ct));
        var env = new Dictionary<string, string?> { ["ADLOG_STORAGE_V2_WORKER_DSN"] = fixture.Dsn("sli_storage_login") };
        await using var runtime = EntityStateWorkerRuntime.TryCreate(env.GetValueOrDefault, _ => [])
            ?? throw new InvalidOperationException("worker configuration missing");
        await using(var worker=await runtime.DataSource.OpenConnectionAsync(ct)) {
            await using(var role=new NpgsqlCommand("set role adlog_storage_worker",worker))await role.ExecuteNonQueryAsync(ct);
            await using(var role=new NpgsqlCommand("select current_user",worker))Assert.Equal("adlog_storage_worker",await role.ExecuteScalarAsync(ct));
            await using var check=new NpgsqlCommand("""
                select job.job_id from entity_state_projection_jobs job
                where job.job_schema_version=1 and job.attempt_count<job.max_attempts and job.available_at<=now()
                  and (job.status in ('queued','failed') or (job.status='running' and job.lease_until<now()))
                  and exists(select 1 from event_hot event where event.event_id=job.source_event_db_id and event.source_sha256 is not null)
                  and not exists(select 1 from jsonb_array_elements(job.candidate_states) candidate
                    left join entities_v2_active entity on entity.id=resolve_entity_identity_v2((candidate->>'entity_id')::integer)
                    where entity.id is null)
                order by job.source_event_db_id
                """,worker);
            var eligible=new List<Guid>();await using var r=await check.ExecuteReaderAsync(ct);while(await r.ReadAsync(ct))eligible.Add(r.GetGuid(0));
            Assert.Equal(ids,eligible);
        }
        await using(var check=new NpgsqlCommand("select count(*) from runtime_worker_heartbeats where worker_name='entity_state'",app))Assert.Equal(0L,(long)(await check.ExecuteScalarAsync(ct))!);
        await using(var check=new NpgsqlCommand("select count(*) from entity_state_current where entity_id=@entity",app)) {check.Parameters.AddWithValue("entity",entity);Assert.Equal(0L,(long)(await check.ExecuteScalarAsync(ct))!);}
        JsonObject? output=null;
        var exit=await new EntityStateWorker(runtime).RunAsync(true,30,3,ct,r=>output=r);
        Assert.Equal(0,exit);Assert.NotNull(output);Assert.Equal(3,(int)output!["completed"]!);Assert.Equal(0,(int)output["failed"]!);
        await using(var check=new NpgsqlCommand("select count(*) from entity_state_projection_jobs where job_id=any(@ids) and status='completed'",app)) {check.Parameters.AddWithValue("ids",ids);Assert.Equal(3L,(long)(await check.ExecuteScalarAsync(ct))!);}
        await using(var check=new NpgsqlCommand("select count(*) from entity_states where entity_id=@entity and evidence_event_id in (select source_event_db_id from entity_state_projection_jobs where job_id=any(@ids))",app)) {check.Parameters.AddWithValue("entity",entity);check.Parameters.AddWithValue("ids",ids);Assert.Equal(3L,(long)(await check.ExecuteScalarAsync(ct))!);}
        await using(var check=new NpgsqlCommand("select state_type,status from entity_state_current where entity_id=@entity order by state_type",app)) {check.Parameters.AddWithValue("entity",entity);await using var r=await check.ExecuteReaderAsync(ct);var rows=new List<(string,string)>();while(await r.ReadAsync(ct))rows.Add((r.GetString(0),r.GetString(1)));Assert.Equal(new[]{("account.access","locked"),("account.lifecycle","created")},rows);}
        await using var replayConnection=await runtime.DataSource.OpenConnectionAsync(ct);
        var replay=await new EntityStateProjector().RunOnceAsync(replayConnection,3,ct);Assert.Equal(0,replay.Claimed);
    }
}
