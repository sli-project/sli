using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Server.Agents.Control;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Operations;
using Sli.Server.Tests.Agents;
using Xunit;

namespace Sli.Server.Tests;

public sealed partial class WorkerSqlPostgresTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task Agent_notifications_isolate_unreadable_agents_and_ignore_workstations(bool malformedWorkstation, bool invalidSchedule)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct);
        await using var admin = await fixture.Pg.OpenAsync(ct);
        var clock = new AgentClock();
        var lastSeen = clock.Now.AddHours(-1);
        var dc = Guid.NewGuid();
        var workstation = AgentModuleAssignmentRules.NormalizeWorkstation(new JsonObject { ["policy_revision"] = "1" });
        WorkstationPolicy.Parse(workstation);
        if (malformedWorkstation) workstation["policy_revision"] = new JsonArray();
        await using (var seed = new NpgsqlCommand("""
            update notification_channels set enabled=true where kind='telegram';
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,object_kind)
            select gen_random_uuid(),id,id,'telegram',true,'system_status' from auth_users where username='platform-owner';
            insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,status,last_seen,assigned_modules)
            values (@dc,gen_random_uuid(),repeat('a',64),'DC01','active',@seen,
                '[{"module_id":"sli.windows.ad-dc","enabled":true,"config":{"source_name":"DC01","connect_address":"dc01.example.test",
                    "policy_revision":"1","batch_size":32,"channel_generations":{},"initial_read_hours":"all",
                    "allow_event_ids":null,"channels":{"Security":true,"System":true,"Directory Service":true}}},
                  {"module_id":"sli.ad-snapshot","enabled":true,"config":{"domain_dns":"example.test"}},
                  {"module_id":"sli.gpo-snapshot","enabled":true,"config":{"domain_dns":"example.test"}},
                  {"module_id":"sli.file-audit","enabled":true,"config":{}}]'),
                (gen_random_uuid(),gen_random_uuid(),repeat('b',64),'WS01','active',@seen,
                 jsonb_build_array(jsonb_build_object('module_id','sli.workstations','enabled',true,'config',@config)));
            """, admin))
        {
            seed.Parameters.AddWithValue("dc", dc);
            seed.Parameters.AddWithValue("seen", lastSeen);
            seed.Parameters.AddWithValue("config", NpgsqlDbType.Jsonb, workstation.ToJsonString());
            await seed.ExecuteNonQueryAsync(ct);
        }

        await using var delivery = new NotificationDatabase(fixture.Dsn("sli_notification_login"));
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Sli:ProjectRoot"] = fixture.Pg.Root,
            ["Sli:DataDirectory"] = fixture.Pg.Root
        }).Build());
        services.AddSingleton<IPostgresConnectionFactory>(delivery);
        services.AddOperations();
        await using var provider = services.BuildServiceProvider();
        var log = new AgentWarnings();
        SystemStatusNotifications Observer() => new(provider.GetRequiredService<IServiceScopeFactory>(), clock, log);
        async Task Check(params string[] transitions)
        {
            await using var read = new NpgsqlCommand("""
                select change_key,system_status->>'transition' from notification_outbox
                where change_key like 'agents:%' order by created_at
                """, admin);
            await using var rows = await read.ExecuteReaderAsync(ct);
            var actual = new List<string>();
            while (await rows.ReadAsync(ct))
            {
                Assert.Equal("agents:" + dc, rows.GetString(0));
                actual.Add(rows.GetString(1));
            }
            Assert.Equal(transitions, actual);
        }

        var invalid = Guid.NewGuid();
        if (invalidSchedule)
        {
            await using (var insert = new NpgsqlCommand("""
                insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,status,last_seen,assigned_modules)
                values (@id,gen_random_uuid(),repeat('c',64),'DC02','active',@seen,
                    '[{"module_id":"sli.ad-snapshot","enabled":true,"config":{"schedule":{"hours":[]}}}]')
                """, admin))
            {
                insert.Parameters.AddWithValue("id", invalid);
                insert.Parameters.AddWithValue("seen", lastSeen);
                await insert.ExecuteNonQueryAsync(ct);
            }
        }
        async Task Report(DateTimeOffset seen)
        {
            await using var reply = new NpgsqlCommand("update sli_agents set last_seen=@now where registration_host_name='DC01'", admin);
            reply.Parameters.AddWithValue("now", seen);
            await reply.ExecuteNonQueryAsync(ct);
        }
        using var initial = Observer();
        if (!invalidSchedule && !malformedWorkstation)
        {
            await Report(clock.Now);
            await initial.ObserveAsync(ct);
            clock.Now = clock.Now.AddMinutes(12);
            await initial.ObserveAsync(ct);
            await Check();
            for (int minute = 1; minute <= 6; minute++)
            {
                clock.Now = clock.Now.AddMinutes(1);
                if (minute == 2) await Report(clock.Now);
                await initial.ObserveAsync(ct);
            }
            await Check();
            lastSeen = clock.Now.AddMinutes(-4);
        }
        clock.Now = clock.Now.AddMinutes(12);
        await initial.ObserveAsync(ct);
        await Check();
        for (int minute = 1; minute <= 6; minute++)
        {
            clock.Now = clock.Now.AddMinutes(1);
            await initial.ObserveAsync(ct);
            if (minute <= 5) await Check();
        }
        await Check("failed");
        await using (var read = new NpgsqlCommand("""
            select row_key,title,subject from notification_system_incidents534 where area='agents'
            """, admin))
        await using (var rows = await read.ExecuteReaderAsync(ct))
        {
            Assert.True(await rows.ReadAsync(ct));
            Assert.Equal(dc.ToString(), rows.GetString(0));
            Assert.Equal("agent_offline", rows.GetString(1));
            var details = JsonNode.Parse(rows.GetString(2))!;
            Assert.Equal("DC01", details["name"]!.ToString());
            Assert.Equal(lastSeen, DateTimeOffset.Parse(details["last_seen"]!.ToString()));
            Assert.False(await rows.ReadAsync(ct));
        }
        if (!invalidSchedule) Assert.Empty(log.Warnings);
        using var restarted = invalidSchedule ? null : Observer();
        async Task Tick()
        {
            clock.Now = clock.Now.AddMinutes(1);
            await (restarted ?? initial).ObserveAsync(ct);
        }
        clock.Now = clock.Now.AddMinutes(12);
        for (int minute = 0; minute < 4; minute++) await Tick();
        await Check("failed");
        if (invalidSchedule)
        {
            string warning = Assert.Single(log.Warnings);
            Assert.Contains(invalid.ToString(), warning);
            Assert.Contains(nameof(InvalidOperationException), warning);
            Assert.DoesNotContain("DC02", warning);
            Assert.DoesNotContain("schedule", warning);
            log.Warnings.Clear();
            await PostCollectionPostgres.Sql(admin, """
                update sli_agents set assigned_modules=jsonb_set(assigned_modules,'{1,config,schedule}','{"hours":[]}')
                where registration_host_name='DC01';
                """, ct);
            for (int i = 0; i < 4; i++) await Tick();
            Assert.Contains(dc.ToString(), Assert.Single(log.Warnings));
            await Check("failed");
            log.Warnings.Clear();
            await PostCollectionPostgres.Sql(admin, "revoke select on notification_agent_health534 from adlog_notification_worker", ct);
            await Tick();
            await Tick();
            string denied = Assert.Single(log.Warnings);
            Assert.Contains(nameof(PostgresException), denied);
            Assert.Contains("42501", denied);
            Assert.DoesNotContain("notification_agent_health534", denied);
            await Check("failed");
            await PostCollectionPostgres.Sql(admin, """
                grant select on notification_agent_health534 to adlog_notification_worker;
                update sli_agents set assigned_modules=assigned_modules #- '{1,config,schedule}'
                where registration_host_name='DC01';
                """, ct);
        }
        await Report(clock.Now);
        for (int i = 0; i < 4; i++) await Tick();
        await Check("failed", "recovered");
    }

    private sealed class AgentClock : TimeProvider
    {
        internal DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class AgentWarnings : ILogger<SystemStatusNotifications>
    {
        internal readonly List<string> Warnings = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel level, EventId id, TState state, Exception? exception, Func<TState, Exception?, string> format)
        {
            if (level == LogLevel.Warning) Warnings.Add(format(state, exception) + exception);
        }
    }
}
