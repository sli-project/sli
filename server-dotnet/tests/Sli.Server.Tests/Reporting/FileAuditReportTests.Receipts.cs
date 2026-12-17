using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Reporting.V2;
using Sli.Server.Semantic;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed partial class FileAuditReportTests
{
    private static async Task CheckOverviewReceipts(int packets, bool measure)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var migration = Assert.Single(await fixture.RollbackAfterAsync(635, ct),
            path => Path.GetFileName(path).StartsWith("638_", StringComparison.Ordinal));
        await using var db = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(db, """
            insert into public.sli_agents(id,host_id,key_fingerprint,registration_host_name)
            values('11111111-1111-4111-8111-111111111111','22222222-2222-4222-8222-222222222222',
                repeat('a',64),'fs.example.test');
            insert into sli_plugin_file_audit.policy_revisions
                (agent_id,source_instance_id,revision,authored_at,actor_kind,actor_id,policy,policy_sha256)
            select id,host_id::text,1,now(),'session',1,
                '{"source_kind":"server","roots":[
                    {"collection_scope_id":"a","share_name":"Finance","path":"C:\\Finance"},
                    {"collection_scope_id":"b","share_name":"Projects","path":"C:\\Projects"}]}',repeat('a',64)
            from public.sli_agents where registration_host_name='fs.example.test';
            """, ct);
        for (int first = 1; first <= packets; first += 500)
        {
            await using var seed = new NpgsqlCommand("""
            insert into public.sli_agent_receipts(agent_id,module_id,sequence,packet_id,envelope_sha256,envelope,receipt,received_at)
            select id,'sli.file-audit',n,md5(n::text)::uuid,repeat('a',64),
                jsonb_build_object('module_id','sli.file-audit','source_instance_id',host_id,'generation','fixture'),
                '{"status":"committed"}','2026-11-01T00:00Z'::timestamptz+n*interval '1 second'
            from public.sli_agents cross join generate_series(@first,@last) n where registration_host_name='fs.example.test';
            analyze public.sli_agent_receipts;
            insert into public.sli_agent_packet_inbox(packet_id,envelope,packet,event_rows,received_at,imported_at)
            select packet_id,envelope,'{"contract":"sli.collection-packet.v1","header":{"source":"fs.example.test"}}',
                jsonb_build_array(jsonb_build_object('collection_scope_id',case when sequence=4 then 'other' else 'a' end,
                    'path',case when sequence=3 then 'c:\FINANCE\old.txt'
                                when sequence<=5 then 'C:\Finance' else 'C:\FinanceOther\new.txt' end)),
                received_at,case when sequence not in (2,5) then received_at end
            from public.sli_agent_receipts where module_id='sli.file-audit' and sequence between @first and @last;
            analyze public.sli_agent_packet_inbox;
            """, db) { CommandTimeout = 0 };
            seed.Parameters.AddWithValue("first", first);
            seed.Parameters.AddWithValue("last", Math.Min(first + 499, packets));
            await seed.ExecuteNonQueryAsync(ct);
            if (measure && (first + 499) % 5000 == 0)
                TestContext.Current.TestOutputHelper!.WriteLine($"Loaded {first + 499} packets");
        }

        var reader = new FileAuditReportReader(new SemanticDatabase(new PostgresConnections(fixture)));
        var clock = new ReportClock { Now = new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero) };
        await using var app = await ReportFixture.Start(Facts("overview"), new ReportDefinitionRegistry().Get("file-audit.overview"),
            nativeReader: reader, clock: clock);
        async Task<JsonObject> Page()
        {
            const string url = "/api/v2/reports/file-audit.overview/data?source_kind=server&include_nested=true&show_service=false&limit=50";
            using var response = await app.Client.GetAsync(url, ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await ReportFixture.Body(response);
        }

        static DateTimeOffset? Stamp(JsonObject page, string scope)
        {
            var row = Assert.Single(page["items"]!.AsArray(), item => item!["collection_scope_id"]!.ToString() == scope);
            return row!["audit_received_at"] is { } value ? DateTimeOffset.Parse(value.ToString(), CultureInfo.InvariantCulture) : null;
        }

        async Task<JsonNode> Plan(JsonObject page, bool indexed)
        {
            await using var cmd = new NpgsqlCommand("explain (analyze, buffers, format json) " +
                FileAuditReportReader.ResourceAuditSql(indexed), db);
            cmd.Parameters.Add(new NpgsqlParameter { Value = page["items"]!.ToJsonString() });
            return JsonNode.Parse((string)(await cmd.ExecuteScalarAsync(ct))!)![0]!;
        }

        var epoch = DateTimeOffset.Parse("2026-11-01T00:00Z", CultureInfo.InvariantCulture);
        var oldStart = Stopwatch.GetTimestamp();
        var before = await Page();
        var oldElapsed = Stopwatch.GetElapsedTime(oldStart);
        Assert.Equal(epoch.AddSeconds(3), Stamp(before, "a"));
        Assert.Null(Stamp(before, "b"));
        var oldPlan = measure ? await Plan(before, false) : null;
        await fixture.Pg.ApplyFileAsync(migration, null, ct);
        var start = Stopwatch.GetTimestamp();
        var after = await Page();
        var elapsed = Stopwatch.GetElapsedTime(start);
        Assert.True(JsonNode.DeepEquals(before, after));
        var plan = await Plan(after, true);
        var node = plan["Plan"]!;
        var blocks = node["Shared Hit Blocks"]!.GetValue<int>() + node["Shared Read Blocks"]!.GetValue<int>();
        if (measure)
        {
            TestContext.Current.TestOutputHelper!.WriteLine(
                $"ResourceAudit SQL {oldPlan!["Execution Time"]} -> {plan["Execution Time"]} ms, {blocks} blocks, endpoint {oldElapsed.TotalMilliseconds:F2} -> {elapsed.TotalMilliseconds:F2} ms");
            Assert.True(elapsed <= TimeSpan.FromSeconds(1));
        }
        Assert.InRange(blocks, 1, 128);

        await PostCollectionPostgres.Sql(db, """
            update public.sli_agent_packet_inbox set imported_at=now() where packet_id=md5('2')::uuid;
            update public.sli_agents a set file_audit=jsonb_build_object('request',jsonb_build_object('config',p.policy),
                'last_event',jsonb_build_object('packet_id',md5('6')::uuid,'collection_scope_id','b'))
            from sli_plugin_file_audit.policy_revisions p where a.id=p.agent_id;
            """, ct);
        var last = await Page();
        Assert.Equal(epoch.AddSeconds(3), Stamp(last, "a"));
        Assert.Equal(epoch.AddSeconds(6), Stamp(last, "b"));

        await PostCollectionPostgres.Sql(db, """
            update public.sli_agents set file_audit=jsonb_set(file_audit,'{last_event,packet_id}',to_jsonb(md5('5')::uuid));
            update public.sli_agent_packet_inbox set imported_at=now() where packet_id=md5('5')::uuid;
            """, ct);
        Assert.Equal(epoch.AddSeconds(5), Stamp(await Page(), "a"));
        await PostCollectionPostgres.Sql(db, """
            delete from public.sli_agent_packet_inbox where packet_id=md5('5')::uuid;
            """, ct);
        Assert.True(JsonNode.DeepEquals(before, await Page()));
        await PostCollectionPostgres.Sql(db, """
            insert into sli_plugin_file_audit.policy_revisions
                (agent_id,source_instance_id,revision,authored_at,actor_kind,actor_id,policy,policy_sha256)
            select agent_id,source_instance_id,2,now(),'session',1,
                jsonb_set(policy,'{roots,0,path}','"C:\\FinanceOther"'),repeat('b',64)
            from sli_plugin_file_audit.policy_revisions where revision=1;
            """, ct);
        Assert.Equal(epoch.AddSeconds(packets), Stamp(await Page(), "a"));
    }
}
