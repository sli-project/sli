using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;
using Microsoft.Extensions.Primitives;
using Npgsql;
using Sli.Server.Access;
using Sli.Server.Entities;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests.Entities;

public sealed class ObjectReaderPostgresTests
{
    sealed class Connections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }

    [Fact]
    public async Task Directory_search_excludes_machines_and_resolves_domain_aliases_for_cards_and_events()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(admin, """
            update domains set fqdn='example.test',netbios_name='EXAMPLE' where id=1;
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select v.id,t.id,v.natural_key,v.display_name,1,sha256(('obj-'||v.id)::bytea)
            from storage_v2_entity_type t
            cross join (values
                (910,'guid:00000000-0000-4000-8000-000000000010','EXAMPLE\Operator'),
                (911,'name:operator','OPERATOR'),
                (912,'sam:example:operator','EXAMPLE\Operator'),
                (913,'sid:S-1-5-21-100000001-200000002-300000003-500','Operator'),
                (914,'sam:host:operator','HOST\Operator'),
                (915,'sid:S-1-5-21-100000001-200000002-300000003-501','Operator'),
                (901,'sli-alice@sli-clean.test','sli-alice'),
                (902,'SLIQA-DC01$@SLI-CLEAN.TEST',''),
                (903,'SLIQA-DC02$',''),
                (904,'account:sli:SLIQA-DC03$','SLIQA-DC03$'),
                (905,'sli-cash$user@sli-clean.test','sli-cash$user')
            ) v(id,natural_key,display_name)
            where t.value='ad_user';
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
            values(md5('snapshot')::uuid,'synthetic','1',1,'full',now(),sha256('snapshot'::bytea),'completed');
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
            values(910,'directory_accounts',now(),now(),sha256('account'::bytea),
                '{"identity":{"kind":"ad_user","object_sid":"S-1-5-21-100000001-200000002-300000003-500","object_guid":"00000000-0000-4000-8000-000000000010"},"attributes":{"sam_account_name":"Operator"}}',md5('snapshot')::uuid);
            insert into ad_context_entity_aliases(entity_id,domain_id,alias_type,alias_value,normalized_value,first_seen_utc,last_seen_utc,source_run_id)
            select 910,1,a.kind,a.name,lower(a.name),now(),now(),md5('snapshot')::uuid
            from (values('sam_account_name','Operator'),('object_sid','S-1-5-21-100000001-200000002-300000003-500')) a(kind,name);
            select create_event_storage_partitions(current_date,current_date);
            insert into servers(id,domain_id,hostname,role,is_active) values(900001,1,'dc.example.test','domain_controller',true);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,computer,actor,target,method,outcome,fields)
            select code,now(),code,1,'dc.example.test',a,b,
                '{"$server_id":"900001","$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}'
            from (values(1102,'OPERATOR',null),(4720,null,'EXAMPLE\Operator'),(4732,'S-1-5-21-100000001-200000002-300000003-500',null),
                (4728,'EXAMPLE\Operator',null),(4756,'Operator',null),(4624,'Operator',null),(4648,'HOST\Operator',null)) events(code,a,b);
            """, ct);

        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>()).Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(config);
        services.AddSingleton<IHostEnvironment>(new HostingEnvironment { ContentRootPath = PostCollectionPostgres.Repository() });
        services.AddSingleton<IPostgresConnectionFactory>(new Connections(fixture));
        services.AddEntityReads();
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();
        var reader = scope.ServiceProvider.GetRequiredService<EntityReader>();

        var grants = new[] { "objects.view", "field.identity_basic", "field.technical", "evidence.exact", "field.security" }
            .Select(key => JsonDocument.Parse(JsonSerializer.Serialize(new { capability_key = key, effect = "allow", scope_json = new { kind = "all" } })).RootElement.Clone())
            .ToArray();
        var caps = new CapabilityComposer().Compose(new(false, "viewer", [], [], grants, [], [], [], []));
        var query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["type"] = "user",
            ["q"] = "sli",
            ["search_scope"] = "directory",
            ["limit"] = "20",
        });

        var result = await reader.Objects(query, caps, ct);
        var ids = result["items"]!.AsArray().Select(item => item!["object_id"]!.GetValue<string>()).Order().ToArray();
        Assert.Equal(["901", "905"], ids);

        var search = await reader.Objects(new QueryCollection(new Dictionary<string, StringValues>
            { ["type"]="user", ["q"]="operator" }),caps,ct);
        var items = search["items"]!.AsArray();
        Assert.Equal(["910","914","915"],items.Select(row => row!["object_id"]!.ToString()).Order());
        Assert.True(items.Single(row => row!["object_id"]!.ToString()=="914")!["local_account"]!.GetValue<bool>());
        foreach (string term in new[] { @"EXAMPLE\Operator", "S-1-5-21-100000001-200000002-300000003-500" })
        {
            var exact = await reader.Objects(new QueryCollection(new Dictionary<string, StringValues>
                { ["type"]="user", ["q"]=term }),caps,ct);
            Assert.Equal("910", Assert.Single(exact["items"]!.AsArray())!["object_id"]!.ToString());
        }
        foreach (int id in new[] { 910,911,912,913 })
        {
            var entity = (await reader.Preflight(id,ct))!;
            await reader.ResolveAccounts([entity],ct);
            Assert.Equal(910,EntityReader.Number(entity,"id"));
            Assert.True(entity["watchable"]!.GetValue<bool>());
        }
        var detail = await reader.Detail((await reader.Preflight(910,ct))!, new(50, View:"events"), caps, false, ct);
        Assert.Equal([1102,4624,4720,4728,4732,4756],detail!["events"]!.AsArray().Select(row => (int)EntityReader.Number(row!.AsObject(),"event_id")).Order());
    }
}
