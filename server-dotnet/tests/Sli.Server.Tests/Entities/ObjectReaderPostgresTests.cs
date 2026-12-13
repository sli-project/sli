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
    public async Task Directory_user_search_filters_machine_accounts_in_postgres()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        await PostCollectionPostgres.Sql(admin, """
            insert into storage_v2_entity_type(value) values('ad_user') on conflict do nothing;
            insert into entities_v2(id,entity_type_id,natural_key,display_name,domain_id,source_core_sha256)
            select v.id,t.id,v.natural_key,v.display_name,1,sha256(('obj-'||v.id)::bytea)
            from storage_v2_entity_type t
            cross join (values
                (901,'sli-alice@sli-clean.test','sli-alice'),
                (902,'SLIQA-DC01$@SLI-CLEAN.TEST',''),
                (903,'SLIQA-DC02$',''),
                (904,'account:sli:SLIQA-DC03$','SLIQA-DC03$'),
                (905,'sli-cash$user@sli-clean.test','sli-cash$user')
            ) v(id,natural_key,display_name)
            where t.value='ad_user';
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

        var grants = new[] { "objects.view", "field.identity_basic", "field.technical" }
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
    }
}
