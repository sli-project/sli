using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Problems;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Storage.Lifecycle;
using Sli.Server.Tests.Semantic;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed partial class AdDcImportPerformanceTests
{
    [Fact]
    public async Task Signed_events_expire_on_the_hot_cutoff_and_published_finding_evidence_survives()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);
        using var environment = new SemanticProducerPostgresTests.Admission();
        await using var ingest = await VolumeIngest.CreateAsync(fixture, owner, environment, ct);
        await EnableRollingPasswordDetectionAsync(owner, ct);
        var end = new DateTimeOffset(DateTime.UtcNow.Date);
        var old = end.AddDays(-15).AddHours(12);
        var recent = old.AddDays(1);
        await ingest.WriteAsync(
        [
            new(4688, old, "rolling-expired", AccountId: 1),
            .. RollingFindingEvents(old.AddMinutes(1)),
            new(4688, recent, "rolling-recent", AccountId: 1),
            new(4625, recent.AddSeconds(1), "rolling-unknown", "192.0.2.17")
        ], "Security", ct);

        long finding = await PublishRollingFindingAsync(fixture, owner, old.AddMinutes(2), ct);
        var evidence = await RollingFindingDetailsAsync(fixture, finding, ct);
        var before = await ReadRollingWitnessesAsync(owner, old, recent, ct);
        Assert.Equal(new RollingWitnesses(1, 1, 1, 1, 1, 0), before);

        using var state = new StorageLifecycleTests.State();
        await using var runtime = RollingLifecycle(fixture, state);
        Assert.True(await runtime.TryLockAsync(StorageLifecycleWorker.LockName, ct));
        await RunRollingCycleAsync(runtime, state, end.AddDays(-1), ct);
        Assert.Equal(before, await ReadRollingWitnessesAsync(owner, old, recent, ct));

        await RunRollingCycleAsync(runtime, state, end, ct);
        Assert.Equal(new RollingWitnesses(0, 0, 1, 1, 1, 0),
            await ReadRollingWitnessesAsync(owner, old, recent, ct));
        Assert.True(JsonNode.DeepEquals(evidence, await RollingFindingDetailsAsync(fixture, finding, ct)));
    }

    private static IEnumerable<VolumeEvent> RollingFindingEvents(DateTimeOffset at)
    {
        const string account = "rolling-published-finding";
        const string address = "198.51.100.1";
        for (int i = 0; i < 20; i++)
            yield return new(4625, at.AddSeconds(i), account, address, AccountId: 1);
        yield return new(4624, at.AddSeconds(20), account, address, AccountId: 1);
    }

    private static Task EnableRollingPasswordDetectionAsync(NpgsqlConnection owner, CancellationToken ct) =>
        PostCollectionPostgres.Sql(owner,
            "update sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);

    private static async Task<long> PublishRollingFindingAsync(SqlPostgresFixture fixture, NpgsqlConnection owner,
        DateTimeOffset now, CancellationToken ct)
    {
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var worker = await runtime.OpenAsync(ct);
        var scope = await PasswordThresholdPostgresTests.Scope(worker, ct);
        await PasswordThresholdPostgresTests.Pass(runtime, worker, scope, PasswordAttacks.Brute, now, ct);
        await using var query = new NpgsqlCommand("""
            select f.id from findings f join semantic_finding_publications p on p.finding_id=f.id
            where f.rule_code='semantic.qw.password-brute-force' and f.target='rolling-published-finding'
            """, owner);
        return Assert.IsType<long>(await query.ExecuteScalarAsync(ct));
    }

    private static async Task<JsonObject> RollingFindingDetailsAsync(SqlPostgresFixture fixture, long finding,
        CancellationToken ct)
    {
        await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
        await using var tx = await app.BeginTransactionAsync(ct);
        await using var query = new NpgsqlCommand("select evidence_count from findings_active where id=@id", app, tx);
        query.Parameters.AddWithValue("id", finding);
        var count = Assert.IsType<long>(await query.ExecuteScalarAsync(ct));
        Assert.True(count > 0);
        var items = new JsonArray(new JsonObject { ["id"] = finding, ["evidence_count"] = count });
        await ProblemRepository.AttachDetails(tx, items, ct);
        await tx.CommitAsync(ct);
        var details = items[0]!.AsObject();
        Assert.NotEmpty(details["evidence"]!.AsArray());
        return details;
    }

    private static LifecycleRuntime RollingLifecycle(SqlPostgresFixture fixture, StorageLifecycleTests.State state) =>
        new(key => key switch
        {
            "ADLOG_PG_DSN" => fixture.Dsn("sli_storage_lifecycle_login"),
            "ADLOG_STORAGE_LIFECYCLE_DELETE_DSN" => fixture.Dsn("sli_storage_lifecycle_delete_login"),
            _ => null
        }, state.Files);

    private static async Task<JsonObject> RunRollingCycleAsync(LifecycleRuntime runtime, StorageLifecycleTests.State state,
        DateTimeOffset now, CancellationToken ct)
    {
        var result = await new StorageLifecycleWorker(runtime, state.Files, () => now.UtcDateTime)
            .CycleAsync(new(), ct, inboxOnly: false);
        TestContext.Current.TestOutputHelper!.WriteLine(result.ToJsonString());
        Assert.Equal("ok", result["status"]?.ToString());
        var hot = Assert.IsType<JsonObject>(result["partitions"]?["hot_processing_retention"]);
        Assert.Equal("complete", hot["status"]?.ToString());
        Assert.Equal(LifecycleJson.Iso(now.UtcDateTime.Date.AddDays(-14)), hot["cutoff_utc"]?.ToString());
        foreach (var table in new[] { "canonical_action_evidence", "canonical_actions", "normalized_events",
                     "storage_v2_event_identity_allocations" })
            Assert.Equal(0L, LifecycleJson.Number(hot[table]!.AsObject(), "busy"));
        foreach (var phase in new[] { "agent_inbox_retention", "agent_receipt_retention", "semantic_outbox_retention" })
            Assert.Equal("complete", result[phase]?["status"]?.ToString());
        return result;
    }

    private sealed record RollingWitnesses(long OldHot, long OldRepresentation, long RecentHot, long RecentRepresentation,
        long CountedDigests, long CountedRepresentation);

    private static async Task<RollingWitnesses> ReadRollingWitnessesAsync(NpgsqlConnection owner, DateTimeOffset old,
        DateTimeOffset recent, CancellationToken ct)
    {
        await using var query = new NpgsqlCommand("""
            select
                (select count(*) from event_hot where time_created_utc=@old and event_kind=4688),
                (select count(*) from event_source_representations_v2 r
                 join storage_v2_event_identity_allocations a on a.id=r.event_id where a.time_created_utc=@old),
                (select count(*) from event_hot where time_created_utc=@recent and event_kind=4688),
                (select count(*) from event_source_representations_v2 r
                 join storage_v2_event_identity_allocations a on a.id=r.event_id where a.time_created_utc=@recent),
                (select count(*) from storage_v2_event_identity_allocations a
                 where a.time_created_utc=@counted and a.failed_logon_representation_sha555 is not null
                   and a.failed_logon_alias_sha555 is not null),
                (select count(*) from event_source_representations_v2 r
                 join storage_v2_event_identity_allocations a on a.id=r.event_id where a.time_created_utc=@counted)
            """, owner);
        query.Parameters.AddWithValue("old", old);
        query.Parameters.AddWithValue("recent", recent);
        query.Parameters.AddWithValue("counted", recent.AddSeconds(1));
        await using var read = await query.ExecuteReaderAsync(ct);
        Assert.True(await read.ReadAsync(ct));
        return new(read.GetInt64(0), read.GetInt64(1), read.GetInt64(2), read.GetInt64(3), read.GetInt64(4), read.GetInt64(5));
    }
}
