using System.Security.Cryptography;
using Npgsql;
using Sli.Agent.Core;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.Registry;
using Xunit;

namespace Sli.Server.Tests.Agents;

[Collection("Semantic producer environment")]
public sealed class WorkstationProtectionMigrationTests
{
    [Fact]
    public async Task AdminEventsUpgradeFromPreviousMaximum()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        var later = await fixture.RollbackAfterAsync(689, ct);
        await using var db = await fixture.Pg.OpenAsync(ct);
        async Task<bool> Available()
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            return await WorkstationJournalAdmission.AdminAsync(db, tx, ct);
        }
        Assert.False(await Available());
        using var ca = new WriteSqlPostgresTests.Certificates();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (_, _, certificate, policy) = await AgentPacketReportPostgresTests.EnrollPackagedWorkstationAsync(
            fixture, db, ca.Ca, key, "ws-upgrade", ct);
        using var peer = certificate;
        Assert.True(WorkstationDefaultAssignment.LegacyDefault(policy.Value));
        await fixture.Pg.ApplyMigrationsAsync(later.Reverse(), ct);
        Assert.True(await Available());

        await using var app = new NpgsqlConnection(fixture.Dsn("adlog_user"));
        await app.OpenAsync(ct);
        await using var tx = await app.BeginTransactionAsync(ct);
        var identity = await new AgentIdentityService(ca.Ca).AuthenticateAsync(app, tx, peer, false, ct);
        var service = new AgentClientControlService(new AgentControlAudit(), TimeProvider.System);
        var legacy = await service.CheckInAsync(app, tx, identity, ct);
        Assert.Equal("2", legacy["policy_revision"]!.ToString());
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var current = await service.CheckInAsync(app, tx, identity, ct, adminEvents: true);
            Assert.Equal("3", current["policy_revision"]!.ToString());
            var config = current["assigned_modules"]![0]!["config"]!.AsObject();
            Assert.True(WorkstationAuditPlan.Allows(WorkstationPolicy.Parse(config), WorkstationAuditPlan.Accounts));
            Assert.Contains(config["allow_event_ids"]!.AsArray(), id => id!.ToString() == "5007");
        }
    }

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
