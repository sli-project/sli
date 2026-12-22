using Npgsql;
using Xunit;

namespace Sli.Server.Tests;

public class FileAuditProblemDomain713Tests
{
    [Fact]
    public async Task Upgrade_keeps_owner_and_grants_and_rollback_restores_the_function()
    {
        var ct = TestContext.Current.CancellationToken;
        int previous = MigrationDirectory.Read().Where(m => m.Version < 713).Max(m => m.Version);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previous);
        await using var db = await fixture.Pg.OpenAsync(ct);
        async Task<object?> Scalar(string sql)
        {
            await using var query = new NpgsqlCommand(sql, db);
            return await query.ExecuteScalarAsync(ct);
        }
        const string function = " from pg_proc where oid='public.semantic_finding_in_domains_v265(bigint,bigint[])'::regprocedure";
        const string authority = "select jsonb_build_array(proowner,proacl,prosecdef,provolatile,proconfig)::text" + function;
        const string definition = "select pg_get_functiondef(oid)" + function;
        var before = await Scalar(definition);
        var grants = await Scalar(authority);
        var path = MigrationDirectory.Read(713).Single(m => m.Version == 713).Path;

        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.NotEqual(before, await Scalar(definition));
        Assert.Equal(grants, await Scalar(authority));
        Assert.Equal(713, await Scalar("select max(version)::int from schema_migrations"));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Equal(before, await Scalar(definition));
        Assert.Equal(grants, await Scalar(authority));
        Assert.Equal(previous, await Scalar("select max(version)::int from schema_migrations"));
    }
}
