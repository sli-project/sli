using Sli.Server.Agents.Ingress;
using Xunit;

namespace Sli.Server.Tests.Agents;

[Collection("Semantic producer environment")]
public sealed class WorkstationProtectionMigrationTests
{
    [Fact]
    public async Task ProtectionJournalUpgradesFromPreviousSchema()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var later = await fixture.RollbackAfterAsync(621, ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        async Task<bool> Available()
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            return await WorkstationJournalAdmission.ProtectionAsync(db, tx, ct);
        }
        Assert.False(await Available());
        await fixture.Pg.ApplyMigrationsAsync(later.Reverse(), ct);
        Assert.True(await Available());
    }
}
