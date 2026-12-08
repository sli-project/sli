using System.Globalization;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Semantic.Detections;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Semantic;
using Xunit;

namespace Sli.Server.Tests.Storage;

[Collection("Semantic producer environment")]
public sealed class ShortEventBatchAdmissionPostgresTests
{
    private static string Migration570 => MigrationDirectory.Read(570).Single(item => item.Version == 570).Path;

    [Fact]
    public async Task Base_at_569_accepts_570_rolls_back_and_reapplies_preserving_exact_behavior()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: 569);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        const string snapshotSql = """
            select pg_get_functiondef('public.attest_short_event_input535(public.event_hot,public.event_hot,text)'::regprocedure)
                || chr(10) || pg_get_functiondef('public.partition_failed_logons535(jsonb)'::regprocedure)
                || chr(10) || pg_get_functiondef('public.write_short_events349(jsonb)'::regprocedure)
                || chr(10) || coalesce((
                    select string_agg(tgrelid::regclass::text||':'||tgname||':'||pg_get_triggerdef(oid),chr(10) order by tgrelid::regclass::text,tgname)
                    from pg_trigger where not tgisinternal
                      and tgrelid in ('public.event_hot'::regclass,'public.event_source_representations_v2'::regclass)
                ),'')
            """;
        string before570;
        await using (var snap = new NpgsqlCommand(snapshotSql, owner))
            before570 = Assert.IsType<string>(await snap.ExecuteScalarAsync(ct));

        await fixture.Pg.ApplyFileAsync(Migration570, null, ct);

        await using (var check = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=570
               and to_regprocedure('public.guard_failed_logon_representation555()') is not null
               and not has_table_privilege('adlog_user','public.short_event_batch_proof570','SELECT')
               and not has_table_privilege('adlog_user','public.short_event_batch_proof570','INSERT')
               and not has_table_privilege('adlog_storage_worker','public.short_event_batch_proof570','SELECT')
               and not has_table_privilege('adlog_storage_worker','public.short_event_batch_proof570','INSERT')
               and not has_table_privilege('adlog_semantic_worker','public.short_event_batch_proof570','SELECT')
               and not has_table_privilege('adlog_user','public.short_event_batch_restore570','SELECT')
               and not has_function_privilege('adlog_user','public.attest_short_event_batch570(jsonb)','EXECUTE')
               and not has_function_privilege('adlog_storage_worker','public.attest_short_event_batch570(jsonb)','EXECUTE')
               and not has_function_privilege('adlog_user','public.replay_short_events570(jsonb,timestamptz,timestamptz)','EXECUTE')
               and not has_function_privilege('adlog_user','public.partition_failed_logons_batch570(jsonb,jsonb)','EXECUTE')
               and has_function_privilege('adlog_user','public.write_short_events349(jsonb)','EXECUTE')
               and has_function_privilege('adlog_storage_worker','public.write_short_events349(jsonb)','EXECUTE')
            """, owner))
            Assert.Equal(true, await check.ExecuteScalarAsync(ct));

        var agent = ShortEventAdmissionPostgresTests.Agent;
        const long server = 900001;
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, server, 1, "dc.example.test", "Security", ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-5);
        var full = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at, eventKinds: [4624, 4625, 4720],
            registered: (agent, agent, server, 1));
        var counted = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at, eventKinds: [4625, 4776],
            registered: (agent, agent, server, 1), sequence: 2, firstRecordId: 4, packetId: Guid.NewGuid(),
            nativeAccounts: ["fixture-missing-spray", "fixture-missing-ntlm"], nativeAddresses: ["192.0.2.40", "-"],
            nativeTargetSids: ["S-1-0-0", "S-1-0-0"], nativeFailureSubStatus: "0xc0000064", nativeCredentialStatus: "0xc0000064");

        async Task VerifyIdempotent()
        {
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, full, ct);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, counted, ct);
            await using var read = new NpgsqlCommand("""
                select (select count(*) from public.event_hot)=3
                   and (select bool_and(h.source_sha256=a.normalized_hash and h.event_record_id=a.event_record_id
                                        and not (h.method ? '$batch_proof570') and h.journal_search is not null)
                        from public.event_hot h join public.storage_v2_event_identity_allocations a on a.id=h.event_id)
                   and (select coalesce(sum(attempts),0) from public.failed_logon_counts)=2
                   and (select count(*) from public.failed_logon_spray_inputs555)=1
                   and (select count(*) from public.event_cold_facts)=1
                   and (select coalesce(sum(event_count),0) from public.event_cold_daily)=2
                   and (select count(*) from public.short_event_batch_proof570)=0;
                """, owner);
            Assert.Equal(true, await read.ExecuteScalarAsync(ct));
        }

        await VerifyIdempotent();
        await VerifyIdempotent();

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(Migration570, ".rollback.sql"), null, ct);
        await using (var snap = new NpgsqlCommand(snapshotSql, owner))
            Assert.Equal(before570, Assert.IsType<string>(await snap.ExecuteScalarAsync(ct)));
        await using (var rolledBack = new NpgsqlCommand("""
            select (select max(version) from public.schema_migrations)=569
               and to_regclass('public.short_event_batch_proof570') is null
               and to_regclass('public.short_event_batch_restore570') is null
               and to_regprocedure('public.attest_short_event_batch570(jsonb)') is null;
            """, owner))
            Assert.Equal(true, await rolledBack.ExecuteScalarAsync(ct));

        // Verify 569 still replays cleanly after rollback.
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, full, ct);
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, counted, ct);

        await fixture.Pg.ApplyFileAsync(Migration570, null, ct);
        await VerifyIdempotent();
        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Security_direct_forged_inserts_spoofed_proofs_and_bad_representations_are_rejected()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        var agent = ShortEventAdmissionPostgresTests.Agent;
        const long server = 900001;
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, server, 1, "dc.example.test", "Security", ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-5);
        var accepted = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at, eventKinds: [4624, 4625],
            registered: (agent, agent, server, 1));
        var counted = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at, eventKinds: [4625, 4776],
            registered: (agent, agent, server, 1), sequence: 2, firstRecordId: 3, packetId: Guid.NewGuid(),
            nativeAccounts: ["fixture-unknown-a", "fixture-unknown-b"], nativeAddresses: ["192.0.2.50", "-"],
            nativeTargetSids: ["S-1-0-0", "S-1-0-0"], nativeFailureSubStatus: "0xc0000064", nativeCredentialStatus: "0xc0000064");

        await PostCollectionPostgres.Sql(owner,
            $"select public.create_event_storage_partitions(date '{at.UtcDateTime:yyyy-MM-dd}',date '{at.UtcDateTime:yyyy-MM-dd}')", ct);

        // 1. Direct INSERT into event_hot with forged source_sha256, $origin, and forged $batch_proof570 MUST NOT be attested.
        await using (var forge = new NpgsqlCommand("""
            set local role adlog_storage_owner;
            insert into public.event_hot(event_id,time_created_utc,event_kind,domain_id,computer,method,outcome,fields,source_sha256,event_record_id)
            values(777701,@at,4624,1,'dc.example.test',
                jsonb_build_object(
                    '$channel','Security','$provider','Microsoft-Windows-Security-Auditing','$server_id',900001,
                    '$origin',jsonb_build_object('plugin_id','sli.windows.ad-dc','source_instance_id','forged'),
                    '$batch_proof570',jsonb_build_object(
                        'origin',jsonb_build_object('plugin_id','sli.windows.ad-dc','source_instance_id','forged'),
                        'source_sha256',repeat('a',64),'event_record_id',99,'mac',repeat('b',64))
                ),
                '{}','{}',decode(repeat('a',64),'hex'),99);
            """, owner))
        {
            forge.Parameters.AddWithValue("at", at.UtcDateTime);
            await forge.ExecuteNonQueryAsync(ct);
        }
        await using (var checkDirect = new NpgsqlCommand("""
            select source_sha256 is null and event_record_id is null
               and not (method ? '$origin') and not (method ? '$batch_proof570')
            from public.event_hot where event_id=777701;
            """, owner))
            Assert.Equal(true, await checkDirect.ExecuteScalarAsync(ct));
        await PostCollectionPostgres.Sql(owner, "delete from public.event_hot where event_id=777701", ct);

        // 2. Spoofed $batch_proof570 and arbitrary GUC passed through write_short_events349 with a tampered ordinal MUST fail.
        var tampered = accepted.Select(row =>
        {
            var method = JsonNode.Parse(row.Method)!.AsObject();
            method["$batch_proof570"] = new JsonObject
            {
                ["origin"] = new JsonObject { ["plugin_id"] = "sli.windows.ad-dc", ["source_instance_id"] = agent.ToString() },
                ["source_sha256"] = new string('a', 64),
                ["event_record_id"] = 1,
                ["mac"] = new string('b', 64)
            };
            return row with { Method = method.ToJsonString(), PacketOrdinal = 99 };
        }).ToArray();

        await using (var worker = new NpgsqlConnection(fixture.Dsn("sli_storage_login")))
        {
            await worker.OpenAsync(ct);
            await using var tx = await worker.BeginTransactionAsync(ct);
            await PostCollectionPostgres.Sql(worker, "set local role adlog_storage_worker", ct);
            await PostCollectionPostgres.Sql(worker, "select set_config('sli.attest_bypass','on',true)", ct);
            var denied = await Assert.ThrowsAsync<PostgresException>(() =>
                PostCollectionPostgres.Sql(worker, "select * from public.short_event_batch_proof570", ct));
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, denied.SqlState);
            await tx.RollbackAsync(ct);
        }

        var spoofError = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ShortEventAdmissionPostgresTests.WriteAsync(fixture, tampered, ct));
        Assert.Equal("short_event_attestation_failed", spoofError.Message);
        await using (var emptyHot = new NpgsqlCommand("select count(*) from public.event_hot", owner))
            Assert.Equal(0L, await emptyHot.ExecuteScalarAsync(ct));

        // 3. Tampered failed-logon packet MUST fail and write nothing to failed_logon_counts or spray inputs.
        var tamperedCounted = counted.Select(row => row with { PacketOrdinal = 99 }).ToArray();
        var countedError = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ShortEventAdmissionPostgresTests.WriteAsync(fixture, tamperedCounted, ct));
        Assert.Equal("short_event_attestation_failed", countedError.Message);
        await using (var emptyCounts = new NpgsqlCommand("""
            select (select count(*) from public.failed_logon_counts)=0
               and (select count(*) from public.failed_logon_spray_inputs555)=0
               and (select count(*) from public.event_hot)=0;
            """, owner))
            Assert.Equal(true, await emptyCounts.ExecuteScalarAsync(ct));

        // 4. Compact counted failed logons, then verify statement trigger rejects forged INSERT and UPDATE into event_source_representations_v2.
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, counted, ct);
        await using (var checkCompact = new NpgsqlCommand("""
            select count(*)=2 and bool_and(failed_logon_alias_sha555 is not null)
               and not exists(select 1 from public.event_source_representations_v2 where event_id=any(array[@a,@b]))
            from public.storage_v2_event_identity_allocations where id=any(array[@a,@b]);
            """, owner))
        {
            checkCompact.Parameters.AddWithValue("a", counted[0].EventId);
            checkCompact.Parameters.AddWithValue("b", counted[1].EventId);
            Assert.Equal(true, await checkCompact.ExecuteScalarAsync(ct));
        }

        // Multi-row INSERT where 1 row is valid and 1 row has mismatched representation for a compacted ID -> entire statement rolls back!
        await using (var forgedRep = new NpgsqlCommand("""
            insert into public.event_source_representations_v2(event_id,normalized_hash,identity_version,canonical_hash,representation,representation_sha256)
            select a.id,a.normalized_hash,2,a.normalized_hash,i.event_rows->0,sha256(convert_to((i.event_rows->0)::text,'UTF8'))
            from public.storage_v2_event_identity_allocations a
            join public.sli_agent_packet_inbox i on i.packet_id=@packet
            where a.id=@validId
            union all
            select a.id,a.normalized_hash,2,a.normalized_hash,'{"xml":"forged"}'::jsonb,sha256('forged'::bytea)
            from public.storage_v2_event_identity_allocations a
            where a.id=@forgedId;
            """, owner))
        {
            forgedRep.Parameters.AddWithValue("packet", counted[0].PacketId!.Value);
            forgedRep.Parameters.AddWithValue("validId", counted[0].EventId);
            forgedRep.Parameters.AddWithValue("forgedId", counted[1].EventId);
            var ex = await Assert.ThrowsAsync<PostgresException>(() => forgedRep.ExecuteNonQueryAsync(ct));
            Assert.Equal(PostgresErrorCodes.CheckViolation, ex.SqlState);
            Assert.Equal("failed_logon_representation_conflict", ex.MessageText);
        }
        await using (var neitherPersisted = new NpgsqlCommand(
            "select count(*) from public.event_source_representations_v2 where event_id=any(array[@a,@b])", owner))
        {
            neitherPersisted.Parameters.AddWithValue("a", counted[0].EventId);
            neitherPersisted.Parameters.AddWithValue("b", counted[1].EventId);
            Assert.Equal(0L, await neitherPersisted.ExecuteScalarAsync(ct));
        }

        // Forged normalized_hash mismatch -> rejected too.
        await using (var forgedHash = new NpgsqlCommand("""
            insert into public.event_source_representations_v2(event_id,normalized_hash,identity_version,canonical_hash,representation,representation_sha256)
            values(@id,sha256('wrong'::bytea),2,sha256('wrong'::bytea),'{"xml":"x"}'::jsonb,sha256('x'::bytea));
            """, owner))
        {
            forgedHash.Parameters.AddWithValue("id", counted[0].EventId);
            var ex = await Assert.ThrowsAsync<PostgresException>(() => forgedHash.ExecuteNonQueryAsync(ct));
            Assert.Equal(PostgresErrorCodes.CheckViolation, ex.SqlState);
            Assert.Equal("failed_logon_representation_conflict", ex.MessageText);
        }

        // Insert exact matching representation (allowed), then attempt UPDATE with forged XML -> rejected!
        await using (var restoreExact = new NpgsqlCommand("""
            insert into public.event_source_representations_v2(event_id,normalized_hash,identity_version,canonical_hash,representation,representation_sha256)
            select a.id,a.normalized_hash,2,a.normalized_hash,i.event_rows->0,sha256(convert_to((i.event_rows->0)::text,'UTF8'))
            from public.storage_v2_event_identity_allocations a
            join public.sli_agent_packet_inbox i on i.packet_id=@packet
            where a.id=@id;
            """, owner))
        {
            restoreExact.Parameters.AddWithValue("id", counted[0].EventId);
            restoreExact.Parameters.AddWithValue("packet", counted[0].PacketId!.Value);
            await restoreExact.ExecuteNonQueryAsync(ct);
        }
        await using (var forgedUpdate = new NpgsqlCommand("""
            update public.event_source_representations_v2
            set representation=representation||'{"xml":"tampered"}'::jsonb
            where event_id=@id;
            """, owner))
        {
            forgedUpdate.Parameters.AddWithValue("id", counted[0].EventId);
            var ex = await Assert.ThrowsAsync<PostgresException>(() => forgedUpdate.ExecuteNonQueryAsync(ct));
            Assert.Equal(PostgresErrorCodes.CheckViolation, ex.SqlState);
            Assert.Equal("failed_logon_representation_conflict", ex.MessageText);
        }
    }

    [Fact]
    public async Task Functional_equivalence_covers_replay_detections_sigma_and_rolling_spray_window()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var owner = await fixture.Pg.OpenAsync(ct);

        var agent = ShortEventAdmissionPostgresTests.Agent;
        const long server = 900001;
        await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, server, 1, "dc.example.test", "Security", ct);

        // Enable Sigma plugin so statement trigger sigma_enqueue_ins570/upd570 is exercised.
        await PostCollectionPostgres.Sql(owner, """
            set local role adlog_plugin_lifecycle_owner;
            update public.plugin_installations_v1
            set package_lifecycle='registered',desired_activation='enabled_manual',component_runtime='running'
            where plugin_id='sli.sigma';
            reset role;
            """, ct);

        // Register a decoy checkpoint for this DC's scope so catalog_detection_hot_ins570/upd570/del570 are exercised.
        var at = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(-1).AddHours(10), TimeSpan.Zero);
        var initial = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at, eventKinds: [4624, 4720],
            registered: (agent, agent, server, 1));
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, initial, ct);

        await using (var checkSigmaAndCatalog = new NpgsqlCommand("""
            select (select count(*) from public.sigma_live_inbox433)=2
               and (select count(*) from public.detection_source_catalog451)>=1;
            """, owner))
            Assert.Equal(true, await checkSigmaAndCatalog.ExecuteScalarAsync(ct));

        // Subscribe a decoy checkpoint on the discovered scope.
        await using (var semantic = new NpgsqlConnection(fixture.Dsn("sli_semantic_login")))
        {
            await semantic.OpenAsync(ct);
            await using var tx = await semantic.BeginTransactionAsync(ct);
            await using var sub = new NpgsqlCommand("""
                set local role adlog_semantic_worker;
                select public.subscribe_account_checkpoint455('decoy',repeat('a',64),s.source->'scope')
                from public.default_detection_sources() s;
                """, semantic, tx);
            await sub.ExecuteNonQueryAsync(ct);
            await tx.CommitAsync(ct);
        }

        // Write a legacy (unattested) row, then replay with packet proof -> must promote event_hot + event_cold_facts
        // and fire catalog_detection_hot_upd570 + sigma_enqueue_upd570.
        var replayRows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddMinutes(1),
            eventKinds: [4624, 4720], registered: (agent, agent, server, 1),
            sequence: 2, firstRecordId: 3, packetId: Guid.NewGuid());
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, replayRows.Select(r => r with { PacketId = null }).ToArray(), ct);
        await using (var beforePromote = new NpgsqlCommand("""
            select (select count(*) from public.event_hot where event_id=any(array[@a,@b]) and source_sha256 is null)=2
               and (select count(*) from public.sigma_live_inbox433 where event_id=any(array[@a,@b]))=0
               and (select count(*) from public.account_detection_pending451 where source_event_id=@a)=0;
            """, owner))
        {
            beforePromote.Parameters.AddWithValue("a", replayRows[0].EventId);
            beforePromote.Parameters.AddWithValue("b", replayRows[1].EventId);
            Assert.Equal(true, await beforePromote.ExecuteScalarAsync(ct));
        }

        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, replayRows, ct);
        await using (var afterPromote = new NpgsqlCommand("""
            select (select count(*) from public.event_hot where event_id=any(array[@a,@b]) and source_sha256 is not null)=2
               and (select count(*) from public.event_cold_facts where event_id=@b and source_sha256 is not null)=1
               and (select count(*) from public.sigma_live_inbox433 where event_id=any(array[@a,@b]))=2
               and (select count(*) from public.account_detection_pending451 where source_event_id=@a)=1;
            """, owner))
        {
            afterPromote.Parameters.AddWithValue("a", replayRows[0].EventId);
            afterPromote.Parameters.AddWithValue("b", replayRows[1].EventId);
            Assert.Equal(true, await afterPromote.ExecuteScalarAsync(ct));
        }

        // Delete a hot row and verify catalog_detection_hot_del570 removes its pending entry.
        await using (var del = new NpgsqlCommand("delete from public.event_hot where event_id=@a", owner))
        {
            del.Parameters.AddWithValue("a", replayRows[0].EventId);
            await del.ExecuteNonQueryAsync(ct);
        }
        await using (var afterDel = new NpgsqlCommand("select count(*) from public.account_detection_pending451 where source_event_id=@a", owner))
        {
            afterDel.Parameters.AddWithValue("a", replayRows[0].EventId);
            Assert.Equal(0L, await afterDel.ExecuteScalarAsync(ct));
        }

        // Exercise rolling quiet-window semantics inside a single batch of 4625 failed logons:
        // Open an active spray episode at [T, T+9s] with 10 accounts, then pin quiet_seconds = 30.
        // Send a batch with timestamps: [T-5s (before first -> spray_input), T+25s (in window < T+39s -> extends last_failure to T+25s),
        // T+50s (in extended window < T+55s -> extends to T+50s), T+85s (gap 35s >= 30s -> spray_input),
        // T+90s (after break -> spray_input even though 90 < 85+30!)].
        using var environment = new SemanticProducerPostgresTests.Admission();
        var epStart = at.AddMinutes(5);
        const string sprayIp = "192.0.2.88";
        var openRows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: epStart,
            eventKinds: Enumerable.Repeat(4625, 10).ToArray(),
            registered: (agent, agent, server, 1), sequence: 3, firstRecordId: 10, packetId: Guid.NewGuid(),
            nativeTimestamps: Enumerable.Range(0, 10).Select(i => epStart.AddSeconds(i).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture)).ToArray(),
            nativeAccounts: Enumerable.Range(0, 10).Select(i => $"fixture-open-{i}").ToArray(),
            nativeAddresses: Enumerable.Repeat(sprayIp, 10).ToArray(),
            nativeTargetSids: Enumerable.Repeat("S-1-0-0", 10).ToArray(),
            nativeFailureSubStatus: "0xc0000064");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, openRows, ct);

        await PostCollectionPostgres.Sql(owner,
            "update public.sli_agent_module_bindings set password_detection_domain_id=1 where module_id='sli.windows.ad-dc'", ct);
        await using var runtime = PasswordThresholdPostgresTests.Runtime(fixture);
        await using var pwWorker = await runtime.OpenAsync(ct);
        var scope = await PasswordThresholdPostgresTests.Scope(pwWorker, ct, agent.ToString());
        await PasswordThresholdPostgresTests.Pass(runtime, pwWorker, scope, PasswordAttacks.Spray, epStart.AddSeconds(12), ct);

        // Pin quiet_seconds = 30 for deterministic rolling-window boundary test.
        await using (var pinQuiet = new NpgsqlCommand("update public.problem_campaigns444 set quiet_seconds=30 where group_key='spray:1'", owner))
            Assert.Equal(1, await pinQuiet.ExecuteNonQueryAsync(ct));

        string[] batchStamps =
        [
            epStart.AddSeconds(-5).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture),
            epStart.AddSeconds(25).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture),
            epStart.AddSeconds(50).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture),
            epStart.AddSeconds(85).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture),
            epStart.AddSeconds(90).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture)
        ];
        var batchRows = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: epStart,
            eventKinds: Enumerable.Repeat(4625, 5).ToArray(),
            registered: (agent, agent, server, 1), sequence: 4, firstRecordId: 25, packetId: Guid.NewGuid(),
            nativeTimestamps: batchStamps,
            nativeAccounts: ["win-before", "win-extend-1", "win-extend-2", "win-after-gap-1", "win-after-gap-2"],
            nativeAddresses: Enumerable.Repeat(sprayIp, 5).ToArray(),
            nativeTargetSids: Enumerable.Repeat("S-1-0-0", 5).ToArray(),
            nativeFailureSubStatus: "0xc0000064");
        await ShortEventAdmissionPostgresTests.WriteAsync(fixture, batchRows, ct);

        await using (var verifyWindow = new NpgsqlCommand("""
            select coalesce((select array_agg(display_name order by display_name) from public.spray_finding_names),array[]::text[]),
                   coalesce((select array_agg(account order by account) from public.failed_logon_spray_inputs555
                    where account like 'win-%'),array[]::text[]),
                   coalesce((select password_threshold_facts418=public.password_campaign_facts444(f.id,true)
                    from public.findings f join public.problem_campaigns444 c on c.finding_id=f.id
                    where c.group_key='spray:1'),false);
            """, owner))
        {
            await using var reader = await verifyWindow.ExecuteReaderAsync(ct);
            Assert.True(await reader.ReadAsync(ct));
            Assert.Equal(["win-extend-1", "win-extend-2"], (string[])reader.GetValue(0));
            Assert.Equal(["win-after-gap-1", "win-after-gap-2", "win-before"], (string[])reader.GetValue(1));
            Assert.True(reader.GetBoolean(2));
        }

        // Verify flattened short_event_entity_keys339 matches short_event_entity_links339 exactly across all edge cases.
        await using (var checkKeys = new NpgsqlCommand("""
            with samples(kind,actor,target,source,computer,method,fields) as (values
                (4624,'a','t','192.0.2.10','DC01.example.test',
                 '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$principals":{"SubjectUserSid":"S-1-5-18","SubjectUserName":"DC01$","SubjectDomainName":"EXAMPLE","TargetUserSid":"S-1-5-21-100000001-200000002-300000003-1001","TargetUserName":"alice","TargetDomainName":"example.test","WorkstationName":"WS01"}}'::jsonb,
                 '{}'::jsonb),
                (4625,'a','t','127.0.0.1','dc01',
                 '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$principals":{"SubjectUserSid":"-","SubjectUserName":"ANONYMOUS LOGON","TargetUserSid":"S-1-5-32-544","TargetUserName":"EXAMPLE\\bob","Workstation":"-"}}'::jsonb,
                 '{}'::jsonb),
                (4728,'a','t','2001:db8::1','dc01.example.test',
                 '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$principals":{"SubjectUserName":"S-1-5-21-100000001-200000002-300000003-500","TargetUserName":"CN=Admins,DC=example,DC=test","TargetDomainName":"example.test"}}'::jsonb,
                 '{"MemberSid":"S-1-5-21-100000001-200000002-300000003-1002","MemberName":"CN=User,DC=example,DC=test"}'::jsonb),
                (4769,'legacy\\actor','HTTP/app.example.test','::1','dc01.example.test',
                 '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}'::jsonb,
                 '{"ServiceName":"krbtgt"}'::jsonb),
                (4648,'legacy-user','legacy-target','not-an-ip','dc01.example.test',
                 '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$target_server":"server:custom.example.test"}'::jsonb,
                 '{"TargetServerName":"ignored"}'::jsonb),
                (4648,null,null,null,'dc01.example.test',
                 '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}'::jsonb,
                 '{"TargetServerName":"Target.Example.Test"}'::jsonb),
                (4625,'-','ANONYMOUS LOGON','-','dc01',null,'{}'::jsonb),
                (4624,'Администратор','пользователь','198.51.100.5','dc01.example.test',
                 '{"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing","$principals":{"TargetUserName":"Администратор","TargetDomainName":"EXAMPLE.TEST"}}'::jsonb,
                 '{}'::jsonb)
            )
            select bool_and(
                public.short_event_entity_keys339(kind,actor,target,source,computer,method,fields)
                = coalesce((
                    select array_agg(distinct natural_key order by natural_key)
                    from public.short_event_entity_links339(kind,actor,target,source,computer,method,fields)
                ),array[]::text[])
            ) from samples;
            """, owner))
            Assert.Equal(true, await checkKeys.ExecuteScalarAsync(ct));

        await fixture.AssertNoSqlErrorsAsync(ct);
    }

    [Fact]
    public async Task Catalog_event_origins401_matches_569_for_signed_4697_4698_and_7045()
    {
        var ct = TestContext.Current.CancellationToken;
        var at = DateTimeOffset.UtcNow.AddMinutes(-3);
        async Task<(long EventId, string ShaHex, string ModuleId)[]> RunScenarioAsync(bool apply570)
        {
            await using var fixture = new SqlPostgresFixture();
            await fixture.StartAsync(ct, throughVersion: apply570 ? null : 569);
            await using var owner = await fixture.Pg.OpenAsync(ct);

            var agent = ShortEventAdmissionPostgresTests.Agent;
            const long server = 900001;
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(owner, agent, agent, server, 1, "dc.example.test",
                "Security", ct, additionalChannel: "System", history: true);

            // 1. Live signed 4697 + 4698 (Security) and 7045 (System).
            var liveSecurity = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at,
                eventKinds: [4697, 4698], registered: (agent, agent, server, 1),
                sequence: 1, firstRecordId: 1, packetId: Guid.NewGuid(),
                nativeFields: new Dictionary<string, string>
                {
                    ["TaskName"] = @"\ExampleTask",
                    ["TaskContent"] = "<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'><Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>",
                    ["ServiceName"] = "ExampleSecSvc",
                    ["ServiceFileName"] = @"C:\Windows\System32\svchost.exe"
                });
            var liveSystem = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at,
                eventKinds: [7045], registered: (agent, agent, server, 1),
                sequence: 2, firstRecordId: 10, packetId: Guid.NewGuid(), eventChannel: "System",
                nativeFields: new Dictionary<string, string>
                {
                    ["ServiceName"] = "ExampleSysSvc",
                    ["ImagePath"] = @"C:\Windows\System32\svchost.exe"
                });
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, liveSecurity, ct);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, liveSystem, ct);

            // 2. History signed 4698 (Security) and 7045 (System).
            var historySecurity = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddSeconds(-10),
                eventKinds: [4698], registered: (agent, agent, server, 1),
                sequence: 1, firstRecordId: 20, packetId: Guid.NewGuid(), history: true,
                nativeFields: new Dictionary<string, string>
                {
                    ["TaskName"] = @"\HistoryTask",
                    ["TaskContent"] = "<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'><Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>"
                });
            var historySystem = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddSeconds(-10),
                eventKinds: [7045], registered: (agent, agent, server, 1),
                sequence: 2, firstRecordId: 30, packetId: Guid.NewGuid(), eventChannel: "System", history: true,
                nativeFields: new Dictionary<string, string>
                {
                    ["ServiceName"] = "HistorySysSvc",
                    ["ImagePath"] = @"C:\Windows\System32\svchost.exe"
                });
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, historySecurity, ct);
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, historySystem, ct);

            // 3. Unattested 4698 inserted first -> NO origin recorded until signed replay promotes it.
            var replayTask = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddSeconds(-20),
                eventKinds: [4698], registered: (agent, agent, server, 1),
                sequence: 3, firstRecordId: 40, packetId: Guid.NewGuid(),
                nativeFields: new Dictionary<string, string>
                {
                    ["TaskName"] = @"\ReplayTask",
                    ["TaskContent"] = "<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'><Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>"
                });
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, [replayTask[0] with { PacketId = null }], ct);
            await using (var checkBeforeReplay = new NpgsqlCommand(
                "select count(*) from public.dc_catalog_event_origins401 where event_id=@id", owner))
            {
                checkBeforeReplay.Parameters.AddWithValue("id", replayTask[0].EventId);
                Assert.Equal(0L, await checkBeforeReplay.ExecuteScalarAsync(ct));
            }
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, replayTask, ct);

            // 4. Cold-only prior attested row (hot row evicted, origin manually cleared to verify cold check) -> MUST NOT re-insert origin.
            var coldPrior = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddSeconds(-30),
                eventKinds: [4698], registered: (agent, agent, server, 1),
                sequence: 4, firstRecordId: 50, packetId: Guid.NewGuid(),
                nativeFields: new Dictionary<string, string>
                {
                    ["TaskName"] = @"\ColdPriorTask",
                    ["TaskContent"] = "<Task xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task'><Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>"
                });
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, coldPrior, ct);
            await using (var evictHot = new NpgsqlCommand("""
                delete from public.event_hot where event_id=@id;
                delete from public.dc_catalog_event_origins401 where event_id=@id;
                """, owner))
            {
                evictHot.Parameters.AddWithValue("id", coldPrior[0].EventId);
                await evictHot.ExecuteNonQueryAsync(ct);
            }
            await ShortEventAdmissionPostgresTests.WriteAsync(fixture, coldPrior, ct);

            // 5. Tampered 4698 packet MUST fail attestation and MUST NOT record an origin.
            var tampered = await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct, occurredAt: at.AddSeconds(-40),
                eventKinds: [4698], registered: (agent, agent, server, 1),
                sequence: 5, firstRecordId: 60, packetId: Guid.NewGuid());
            var spoofError = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                ShortEventAdmissionPostgresTests.WriteAsync(fixture, [tampered[0] with { PacketOrdinal = 99 }], ct));
            Assert.Equal("short_event_attestation_failed", spoofError.Message);

            var origins = new List<(long, string, string)>();
            await using (var read = new NpgsqlCommand("""
                select o.event_id, encode(o.source_sha256,'hex'), o.module_id
                from public.dc_catalog_event_origins401 o
                join public.storage_v2_event_identity_allocations a on a.id=o.event_id
                where o.source_sha256=a.normalized_hash
                order by o.event_id;
                """, owner))
            {
                await using var r = await read.ExecuteReaderAsync(ct);
                while (await r.ReadAsync(ct))
                    origins.Add((r.GetInt64(0), r.GetString(1), r.GetString(2)));
            }
            await fixture.AssertNoSqlErrorsAsync(ct);
            return origins.ToArray();
        }

        var expected569 = await RunScenarioAsync(apply570: false);
        var actual570 = await RunScenarioAsync(apply570: true);

        Assert.Equal(6, actual570.Length);
        Assert.Equal(expected569, actual570);
        Assert.Equal(new[]
        {
            (900001L, "sli.windows.ad-dc"),
            (900002L, "sli.windows.ad-dc"),
            (900010L, "sli.windows.ad-dc"),
            (900020L, "sli.windows.ad-dc-history"),
            (900030L, "sli.windows.ad-dc-history"),
            (900040L, "sli.windows.ad-dc")
        }, actual570.Select(item => (item.EventId, item.ModuleId)).ToArray());
    }
}
