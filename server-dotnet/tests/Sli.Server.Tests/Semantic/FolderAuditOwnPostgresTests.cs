using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Agent.Protocol.Compatibility;
using Sli.Server.Access;
using Sli.Server.Agents;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Infrastructure;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Sli.Server.Tests.Storage;
using Xunit;

namespace Sli.Server.Tests.Semantic;

[Collection("Semantic producer environment")]
public sealed partial class FolderAuditOwnPostgresTests
{
    private const string Agent = @"C:\Program Files\SLI\AgentNet\SliAgent.exe";
    private const string Tool = @"C:\Windows\System32\icacls.exe";
    private const string System18 = "S-1-5-18";
    private const string Person = "S-1-5-21-100000001-200000002-300000003-1111";
    private const string Other = "S-1-5-21-100000001-200000002-300000003-2222";
    private const string Empty = "S:AI";
    private const string Set = "S:ARAI(AU;OICISA;DCLCDTSDWDWO;;;AU)(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)";
    private const string Child = "S:AI(AU;OICIIDSA;DCLCDTSDWDWO;;;AU)(AU;OICIIDFA;CCDCLCDTSDWDWO;;;AU)";
    private const string Foreign = "(AU;SA;FA;;;WD)";

    private sealed record Change(string Object, DateTimeOffset At, string? Old = Empty, string? New = Set,
        string Sid = System18, string Process = Agent, string Type = "File");

    [Theory]
    [InlineData("apply", Empty, Set, true)]
    [InlineData("apply", Empty, Child, true)]
    [InlineData("apply", "S:NO_ACCESS_CONTROL", "S:(AU;IDSA;DCLCDTSDWDWO;;;S-1-5-11)", true)]
    [InlineData("apply", Set, "S:(AU;OICIFA;0xd0047;;;AU)(AU;OICISA;0xd0046;;;AU)", true)]
    [InlineData("apply", Set, Empty, false)]
    [InlineData("apply", Set, "S:AI(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)", false)]
    [InlineData("apply", Set, "S:AI(AU;OICISA;DC;;;AU)(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)", false)]
    [InlineData("apply", Empty, Set + Foreign, false)]
    [InlineData("apply", Empty, "S:PAI(AU;OICISA;DCLCDTSDWDWO;;;AU)", false)]
    [InlineData("apply", Empty, "S:AI(AU;OICISA;DCLCDTSDWDWO;;;WD)", false)]
    [InlineData("apply", Empty, "S:AI(AU;OICINPSA;DCLCDTSDWDWO;;;AU)", false)]
    [InlineData("apply", "", Set, true)]
    [InlineData("apply", Set, "", false)]
    [InlineData("apply", "", "", false)]
    [InlineData("apply", "", Set + Foreign, false)]
    [InlineData("apply", Empty, "D:(A;;FA;;;WD)", false)]
    [InlineData("apply", Empty, "S:AI(AU;OICISA;ZZ;;;AU)", false)]
    [InlineData("apply", Empty, "S:AI(AU;OICISA;DCLCDTSDWDWO;;;AU", false)]
    [InlineData("restore", Set, Empty, true)]
    [InlineData("restore", Set + Foreign, "S:AI" + Foreign, true)]
    [InlineData("restore", Empty, Set, false)]
    [InlineData("restore", Set + Foreign, Empty, false)]
    [InlineData("check", Empty, Set, false)]
    // Pairs recorded on a laboratory controller.
    [InlineData("apply", "S:AI(AU;OICIIDFA;WO;;;WD)", "S:ARAI(AU;OICISA;DCLCDTSDWDWO;;;AU)(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)(AU;OICIIDSA;DCLCDTSDWDWO;;;AU)(AU;OICIIDFA;CCDCLCDTSDWDWO;;;AU)(AU;OICIIDFA;WO;;;WD)", true)]
    [InlineData("apply", "S:AI(AU;IDFA;WO;;;WD)", "S:ARAI(AU;SA;DCLCDTSDWDWO;;;AU)(AU;FA;CCDCLCDTSDWDWO;;;AU)(AU;IDSA;DCLCDTSDWDWO;;;AU)(AU;IDFA;CCDCLCDTSDWDWO;;;AU)(AU;IDFA;WO;;;WD)", true)]
    [InlineData("restore", "S:ARAI(AU;OICISA;DCLCDTSDWDWO;;;AU)(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)(AU;OICIIDSA;DCLCDTSDWDWO;;;AU)(AU;OICIIDFA;CCDCLCDTSDWDWO;;;AU)(AU;OICIIDFA;WO;;;WD)", "S:AI(AU;OICIIDFA;WO;;;WD)", true)]
    [InlineData("restore", "S:AI(AU;IDSA;DCLCDTSDWDWO;;;AU)(AU;IDFA;CCDCLCDTSDWDWO;;;AU)", "S:ARAI", true)]
    [InlineData("apply", "S:AI(AU;OICISA;DCLCDTSDWDWO;;;AU)(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)", "S:PARAINO_ACCESS_CONTROL", false)]
    [InlineData("restore", "S:AI(AU;OICISA;DCLCDTSDWDWO;;;AU)(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)", "S:PARAINO_ACCESS_CONTROL", false)]
    public void Only_entries_SLI_sets_are_added_and_only_those_are_taken_back(string action, string before, string after, bool ours)
        => Assert.Equal(ours, FolderAuditOwn.Ours(action, before, after, Sacl(), false));

    [Fact]
    public void A_descriptor_cut_at_the_catalog_limit_is_not_ours() => Assert.False(FolderAuditOwn.Ours("apply", Empty,
        "S:AI" + string.Concat(Enumerable.Repeat("(AU;OICISA;DCLCDTSDWDWO;;;AU)", 300)), Sacl(), false));

    private static JsonObject Sacl() => new()
        { ["trustee_sids"] = new JsonArray("S-1-5-11"), ["inherit_files"] = true, ["inherit_directories"] = true };

    [Fact]
    public async Task SLI_apply_recheck_and_restore_make_no_signal_and_keep_the_events()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var now = DateTimeOffset.UtcNow;
        await lab.Command("apply", now.AddDays(-3), @"C:\Data");
        // First apply, the daily re-check three days later (same command), then restore.
        await lab.Write([.. Enumerable.Range(0, 369).Select(i => new Change($@"C:\Data\a{i}", now.AddDays(-3).AddSeconds(i), New: i == 0 ? Set : Child))]);
        await lab.Write([.. Enumerable.Range(0, 20).Select(i => new Change($@"c:\data\new{i}\", now.AddHours(-2).AddSeconds(i)))]);
        var restore = await lab.Command("restore", now.AddMinutes(-30), @"C:\Data");
        await lab.Write([new(@"C:\Data", now.AddMinutes(-29), Set, Empty), new(@"C:\Data\a1", now.AddMinutes(-29), Child, Empty)]);
        await lab.Confirm(restore, now.AddMinutes(-28));
        await lab.Write([new(@"C:\Data\a2", now.AddMinutes(-28.5), Child, Empty)]);
        Assert.Equal(0, await lab.Run());
        Assert.Equal(0L, await lab.Scalar("select count(*) from findings"));
        Assert.Equal(0L, await lab.Scalar("select count(*) from notification_outbox"));
        Assert.Equal(392L, await lab.Scalar("select count(*) from event_hot where event_kind=4907"));
        Assert.Equal(392L, await lab.Scalar("select count(*) from semantic_t109_seen"));
    }

    // The shapes of a real controller: switching on, switching off by the agent that
    // goes bottom up (inherited entries stay) or top down, and a person's Set-Acl.
    [Fact]
    public async Task Real_shapes_of_switching_on_and_off_are_ours_and_a_persons_change_names_the_top_folder()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var now = DateTimeOffset.UtcNow;
        const string ours = "(AU;OICISA;DCLCDTSDWDWO;;;AU)(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)";
        const string inherited = "(AU;OICIIDSA;DCLCDTSDWDWO;;;AU)(AU;OICIIDFA;CCDCLCDTSDWDWO;;;AU)";
        const string file = "(AU;SA;DCLCDTSDWDWO;;;AU)(AU;FA;CCDCLCDTSDWDWO;;;AU)";
        const string fileInherited = "(AU;IDSA;DCLCDTSDWDWO;;;AU)(AU;IDFA;CCDCLCDTSDWDWO;;;AU)";
        await lab.Command("apply", now.AddMinutes(-20), @"C:\Data");
        Change On(string name, string after, int ms) => new(name, now.AddMinutes(-19).AddMilliseconds(ms), "", "S:ARAI" + after);
        await lab.Write([On(@"C:\Data", ours, 0), On(@"C:\Data\A", ours + inherited, 20), On(@"C:\Data\A\B", ours + inherited, 40),
            On(@"C:\Data\A\B\f.txt", file + fileInherited, 60), On(@"C:\Data\C", ours + inherited, 80)]);
        await lab.Command("restore", now.AddMinutes(-18), @"C:\Data");
        Change Off(string name, string before, string after, int seconds) =>
            new(name, now.AddMinutes(-17).AddSeconds(seconds), "S:AI" + before, "S:ARAI" + after);
        await lab.Write([Off(@"C:\Data\A\B\f.txt", file + fileInherited, fileInherited, 0),
            Off(@"C:\Data\A\B", ours + inherited, inherited, 1), Off(@"C:\Data\A", ours + inherited, inherited, 2),
            Off(@"C:\Data\C", ours + inherited, inherited, 3), Off(@"C:\Data", ours, "", 4)]);
        // Top down: the inherited entries go too.
        await lab.Write([Off(@"C:\Data", ours, "", 60), Off(@"C:\Data\A", ours + inherited, "", 61),
            Off(@"C:\Data\A\B\f.txt", file + fileInherited, "", 62)]);
        Assert.Equal(0, await lab.Run());

        const string read = "(AU;OICIIDSA;DCLCRPCRSD;;;AU)";
        Change Human(string name, string after, double ms) =>
            new(name, now.AddMinutes(-2).AddMilliseconds(ms), "", "S:ARAI" + after, Person, Tool);
        await lab.Write([Human(@"C:\Human\A", read, 0), Human(@"C:\Human\B", read, 0.3),
            Human(@"C:\Human", "(AU;OICISA;DCLCRPCRSD;;;AU)", 0.6)]);
        Assert.Equal(3, await lab.Run());
        await lab.Publish();
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings"));
        Assert.Equal(@"C:\Human", await lab.Text("select target from findings"));
        var (message, card) = await lab.Cards();
        Assert.StartsWith(@"Изменён список аудита SACL у нескольких объектов: 3. Первый: C:\Human. · ", message);
        Assert.StartsWith(@"Изменён список аудита SACL у нескольких объектов: 3. Первый: C:\Human. Контроллер — ", card);
    }

    [Fact]
    public async Task Any_difference_from_our_own_change_gives_a_problem()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var now = DateTimeOffset.UtcNow;
        var at = now.AddMinutes(-10);
        await lab.Command("check", now.AddMinutes(-60), @"C:\Checked");
        await lab.OtherComputerCommand("apply", now.AddMinutes(-60), @"C:\Elsewhere");
        await lab.Command("apply", now.AddMinutes(-60), @"C:\Data");
        var applied = await lab.Command("apply", now.AddMinutes(-60), @"C:\Restored");
        await lab.Confirm(applied, now.AddMinutes(-55));
        var restore = await lab.Command("restore", now.AddMinutes(-50), @"C:\Restored");
        await lab.Confirm(restore, now.AddMinutes(-40));
        Change[] foreign = [
            new(@"C:\Data\path", at, Process: @"C:\Users\Public\SliAgent.exe"),
            new(@"C:\Data\account", at, Sid: Person),
            new(@"C:\Outside\a", at),
            new(@"C:\Database\a", at),
            new(@"C:\Data\..\Windows", at),
            new(@"C:\Data\LONGNA~1", at),
            new(@"\\?\C:\Data\device", at),
            new(@"C:\Elsewhere\a", at),
            new(@"C:\Data\early", now.AddMinutes(-90)),
            new(@"C:\Restored\late", at),
            new(@"C:\Checked\a", at),
            new(@"C:\Data\key", at, Type: "Key"),
            new(@"C:\Data\removed", at, Set, Empty),
            new(@"C:\Data\weakened", at, Set, "S:AI(AU;OICIFA;CCDCLCDTSDWDWO;;;AU)"),
            new(@"C:\Data\mixed", at, Empty, Set + Foreign),
            new(@"C:\Data\older-event", at, "", ""),
        ];
        await lab.Write([.. foreign, new(@"C:\Data\ours", at)]);
        Assert.Equal(foreign.Length, await lab.Run());
        await lab.Publish();
        Assert.Equal(foreign.Select(c => c.Object).Order(StringComparer.Ordinal), (await lab.Text("""
            select string_agg(fields->>'ObjectName','|' order by fields->>'ObjectName' collate "C")
            from finding_event_copies337 where event_kind=4907
            """)).Split('|'));
    }

    [Fact]
    public async Task An_unconfirmed_restore_ends_when_the_folder_is_applied_again()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var now = DateTimeOffset.UtcNow;
        await lab.Command("apply", now.AddMinutes(-60), @"C:\Again", @"C:\Stuck");
        await lab.Command("restore", now.AddMinutes(-50), @"C:\Again", @"C:\Stuck");
        await lab.Reapply(now.AddMinutes(-30), @"C:\Again");
        await lab.Write([
            new(@"C:\Again\soon", now.AddMinutes(-28), Set, Empty),
            new(@"C:\Again\removed", now.AddMinutes(-20), Set, Empty),
            new(@"C:\Again\added", now.AddMinutes(-20), Empty, Set),
            new(@"C:\Stuck\removed", now.AddMinutes(-20), Set, Empty),
        ]);
        Assert.Equal(1, await lab.Run());
        await lab.Publish();
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings"));
        Assert.Equal(@"C:\Again\removed", await lab.Text("select fields->>'ObjectName' from finding_event_copies337"));
    }

    [Fact]
    public async Task Upgrade_keeps_a_problem_that_gets_a_foreign_event_while_it_waits()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, 752);
        var now = DateTimeOffset.UtcNow;
        await lab.Command("apply", now.AddHours(-3), @"C:\Data");
        await lab.Write([new(@"C:\Data\a", now.AddMinutes(-100), "", ""), new(@"C:\Outside\d", now.AddMinutes(-60), "", "")]);
        Assert.Equal(2, await lab.Run());
        await lab.Publish();
        Assert.Equal(2L, await lab.Scalar("select count(*) from findings where status='new'"));
        const string own = @"(select finding_id from finding_event_copies337 where fields->>'ObjectName'='C:\Data\a')";
        await using var publisher = await lab.Connect();
        await using var tx = await publisher.BeginTransactionAsync(ct);
        // What a publication writes when it adds evidence to an open problem.
        await using (var add = new NpgsqlCommand($"""
            update findings set evidence_count=evidence_count+1 where id={own};
            insert into finding_event_copies337
            select {own},event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,
                fields,source_sha256,evidence_role,note,event_record_id
            from finding_event_copies337 where fields->>'ObjectName'='C:\Outside\d'
            """, publisher, tx))
            await add.ExecuteNonQueryAsync(ct);
        var upgrade = lab.Apply(Migration753);
        while (0L.Equals(await lab.Scalar("select count(*) from pg_stat_activity where wait_event_type='Lock'")))
        {
            Assert.False(upgrade.IsCompleted);
            await Task.Delay(100, ct);
        }
        await tx.CommitAsync(ct);
        await upgrade;
        Assert.Equal(2L, await lab.Scalar("select count(*) from findings where status='new'"));
    }

    [Fact]
    public async Task A_persons_change_of_many_folders_is_one_problem_with_one_message()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var at = DateTimeOffset.UtcNow.AddMinutes(-30);
        Change By(int i, string sid = Person) => new($@"C:\Share\f{i:000}", at.AddSeconds(i), Set, Empty, sid, Tool);
        // The later half arrives first, and each batch in reverse order.
        await lab.Write([.. Enumerable.Range(100, 100).Reverse().Select(i => By(i))]);
        Assert.Equal(100, await lab.Run());
        await lab.Publish();
        await lab.Write([.. Enumerable.Range(0, 100).Reverse().Select(i => By(i))]);
        Assert.Equal(100, await lab.Run());
        await lab.Publish();
        Assert.Equal(1L, await lab.Scalar("select count(*) from findings where rule_code='semantic.qw.dc-sacl-changed'"));
        Assert.Equal(200L, await lab.Scalar("select count(*) from finding_event_copies337"));
        Assert.Equal(200L, await lab.Scalar("select evidence_count from findings"));
        Assert.Equal(1L, await lab.Scalar("select count(*) from notification_outbox"));
        Assert.Equal(@"C:\Share\f000", await lab.Text("select target from findings"));
        Assert.Equal(1L, await lab.Scalar(
            @"select count(*) from finding_entities where entity_role='target_entity' and display_name='C:\Share\f000'"));
        var (message, card) = await lab.Cards();
        Assert.StartsWith(@"Изменён список аудита SACL у нескольких объектов: 200. Первый: C:\Share\f000. · ", message);
        Assert.StartsWith(@"Изменён список аудита SACL у нескольких объектов: 200. Первый: C:\Share\f000. Контроллер — ", card);

        // A minute later, and another account at the same moments as the first.
        await lab.Write([By(260), By(5, Other), By(6, Other)]);
        await lab.Run();
        await lab.Publish();
        Assert.Equal(3L, await lab.Scalar("select count(*) from findings"));
        Assert.Equal(3L, await lab.Scalar("select count(*) from notification_outbox"));
    }

    [Fact]
    public async Task One_object_keeps_the_single_object_text()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        await lab.Write([new(@"C:\Share\one", DateTimeOffset.UtcNow.AddMinutes(-5), Set, Empty, Person, Tool)]);
        await lab.Run();
        await lab.Publish();
        var (message, card) = await lab.Cards();
        Assert.StartsWith(@"Изменён список аудита SACL. Объект — C:\Share\one. · ", message);
        Assert.StartsWith(@"Изменён список аудита SACL. Объект — C:\Share\one. Контроллер — ", card);
    }

    [Fact]
    public async Task Upgrade_closes_only_proven_own_problems_without_messages()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct, 752);
        var now = DateTimeOffset.UtcNow;
        await lab.Command("apply", now.AddHours(-3), @"C:\Data");
        // Events stored before this release have no descriptors.
        Change Old(string name, int minutes, string process = Agent) => new(name, now.AddMinutes(-minutes), "", "", Process: process);
        await lab.Write([Old(@"C:\Data\a", 100), Old(@"C:\Data\b", 100), Old(@"C:\Data\c", 60), Old(@"C:\Outside\d", 60)]);
        Assert.Equal(4, await lab.Run());
        await lab.Publish();
        Assert.Equal(2L, await lab.Scalar("select count(*) from findings where status='new'"));
        const string grants = "select proacl::text from pg_proc where oid='public.folder_audit_own752(bigint[])'::regprocedure";
        var acl = await lab.Text(grants);
        async Task Check()
        {
            await lab.Apply(Migration753);
            Assert.Equal(1L, await lab.Scalar("""
                select count(*) from findings f where status='closed' and status_reason='Действие SLI' and not exists(select from finding_event_copies337 e
                    where e.finding_id=f.id and e.fields->>'ObjectName' not like 'C:\\Data\\%')
                  and exists(select from finding_status_history h where h.finding_id=f.id and h.changed_by='migration:753')
                """));
            Assert.Equal(1L, await lab.Scalar("select count(*) from findings where status='new'"));
            Assert.Equal(0L, await lab.Scalar("""
                select count(*) from notification_outbox o join semantic_finding_publications p on p.scenario_id=o.object_id
                join findings f on f.id=p.finding_id where f.status='closed' and o.state<>'cancelled'
                """));
            Assert.Equal(2L, await lab.Scalar("select count(*) from notification_outbox"));
            Assert.Equal(acl, await lab.Text(grants));
            Assert.Equal(true, await lab.Scalar(
                "select has_function_privilege('adlog_semantic_worker','public.folder_audit_own752(bigint[])','execute')"));
        }
        await Check();
        await lab.Apply(Path.ChangeExtension(Migration753, ".rollback.sql"));
        Assert.Equal(0L, await lab.Scalar("select count(*) from schema_migrations where version=753"));
        Assert.Equal(acl, await lab.Text(grants));
        await Check();
        // The live rule uses the replaced function: of the new events only the foreign one is a signal.
        await lab.Write([new(@"C:\Data\live", now.AddMinutes(-5)), new(@"C:\Outside\live", now.AddMinutes(-5))]);
        Assert.Equal(1, await lab.Run());
    }

    // The agent registers its short computer name; the server row may spell it
    // differently or know it only as the full name. Another computer is not ours.
    [Theory]
    [InlineData("SRV-DC01", "srv-dc01", null, 1)]
    [InlineData("SRV-DC01.EXAMPLE.TEST", "dc-row", "srv-dc01.example.test", 1)]
    [InlineData(null, "dc.example.test", null, 1)]
    [InlineData("SRV-DC02", "srv-dc01", "srv-dc01.example.test", 2)]
    public async Task The_server_of_the_event_is_the_agents_own_computer(string? registered, string hostname, string? fqdn, int signals)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var lab = await Lab.Start(ct);
        var now = DateTimeOffset.UtcNow;
        await lab.Command("apply", now.AddMinutes(-60), @"C:\Data");
        await lab.Write([new(@"C:\Data\a", now.AddMinutes(-10)), new(@"C:\Outside\b", now.AddMinutes(-10))]);
        await lab.Names(registered, hostname, fqdn);
        Assert.Equal(signals, await lab.Run());
    }

    private static string Migration753 => MigrationDirectory.Read(753).Single(m => m.Version == 753).Path;

    private sealed partial class Lab : IAsyncDisposable
    {
        private static readonly Guid Dc = ShortEventAdmissionPostgresTests.Agent;
        private static readonly Guid Second = Guid.Parse("22222222-2222-4222-8222-222222222222");
        private readonly SqlPostgresFixture fixture = new();
        private NpgsqlConnection owner = null!, worker = null!;
        private PasswordProducerRuntime runtime = null!;
        private CancellationToken ct;
        private int sequence, record = 1;
        private readonly Dictionary<Guid, JsonArray> shares = [];
        private static readonly Principal Admin = new("session", 1, "admin");
        private static readonly CapabilityDecisionSet Permissions = new(true, new HashSet<string>(), new HashSet<string>(), [],
            new Dictionary<string, JsonElement>());

        internal static async Task<Lab> Start(CancellationToken ct, int? through = null)
        {
            var lab = new Lab { ct = ct };
            await lab.fixture.StartAsync(ct, throughVersion: through);
            lab.owner = await lab.fixture.Pg.OpenAsync(ct);
            await lab.Sql("""
                insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                values(gen_random_uuid(),1,1,'telegram',true)
                """);
            await ShortEventAdmissionPostgresTests.RegisterDcAsync(lab.owner, Dc, Dc, 900001, 1,
                "dc.example.test", "Security", ct, "System", completePolicy: true);
            await lab.Sql($"""
                insert into sli_agents(id,host_id,key_fingerprint,registration_host_name,assigned_modules)
                values('{Second}','{Second}',repeat('d',64),'other.example.test','[]')
                """);
            await lab.Sql("update sli_agents set collection_policy=jsonb_set(collection_policy,'{manage_windows_audit}','true')");
            lab.runtime = PasswordProducerRuntime.Create(
                key => key == "ADLOG_SEMANTIC_WORKER_DSN" ? lab.fixture.Dsn("sli_semantic_login") : null,
                _ => throw new InvalidOperationException());
            lab.worker = await lab.runtime.OpenAsync(ct);
            return lab;
        }

        internal Task Sql(string sql) => PostCollectionPostgres.Sql(owner, sql, ct);
        internal async Task<object?> Scalar(string sql)
        {
            await using var command = new NpgsqlCommand(sql, owner);
            return await command.ExecuteScalarAsync(ct);
        }
        internal async Task<string> Text(string sql) => (string)(await Scalar(sql))!;
        internal Task Apply(string path) => fixture.Pg.ApplyFileAsync(path, null, ct);
        internal Task<NpgsqlConnection> Connect() => fixture.Pg.OpenAsync(ct);

        // The requests the screen sends; the product builds and stores the policy and the command.
        internal Task<string> Command(string action, DateTimeOffset at, params string[] folders) => Command(Dc, action, at, folders);
        internal Task<string> OtherComputerCommand(string action, DateTimeOffset at, string folder) => Command(Second, action, at, [folder]);
        private async Task<string> Command(Guid agent, string action, DateTimeOffset at, string[] folders)
        {
            var scopes = new List<string>();
            foreach (string path in folders) scopes.Add(await Share(agent, path));
            var body = new JsonObject
            {
                ["agent_id"] = agent.ToString(), ["source_instance_id"] = agent.ToString(),
                ["expected_revision"] = await Revision(agent)
            };
            if (action == "check")
            {
                body["collection_scope_id"] = Assert.Single(scopes);
                return await Request(at, (service, db, tx) => service.CheckResource(db, tx, body, Admin, Permissions, ct));
            }
            body["action"] = action;
            body["collection_scope_ids"] = new JsonArray([.. scopes.Select(scope => (JsonNode?)scope)]);
            return await Request(at, (service, db, tx) => service.ChangeResources(db, tx, body, Admin, Permissions, ct));
        }

        // Applying a folder again with the retained configuration, as a single management request.
        internal async Task<string> Reapply(DateTimeOffset at, string folder)
        {
            long revision = await Revision(Dc);
            var body = new JsonObject
            {
                ["agent_id"] = Dc.ToString(), ["expected_revision"] = revision,
                ["config"] = JsonNode.Parse(await Text($"select (file_audit#>'{{request,config}}')::text from sli_agents where id='{Dc}'")),
                ["command"] = new JsonObject
                {
                    ["contract_id"] = "sli.file-audit.audit-command.v1", ["command_id"] = Guid.NewGuid().ToString("D"),
                    ["action"] = "apply", ["policy_revision"] = (revision + 1).ToString(CultureInfo.InvariantCulture),
                    ["collection_scope_ids"] = new JsonArray(await Share(Dc, folder))
                }
            };
            return await Request(at, (service, db, tx) => service.Enqueue(db, tx, body, Admin, Permissions, ct));
        }

        private async Task<long> Revision(Guid agent) => (long)(await Scalar($"select policy_revision from sli_agents where id='{agent}'"))!;

        // The share list is what the agent reports about its computer.
        private async Task<string> Share(Guid agent, string path)
        {
            var known = shares.TryGetValue(agent, out var list) ? list : shares[agent] = new JsonArray();
            string name = path[(path.LastIndexOf('\\') + 1)..];
            if (!known.Any(share => share!["Path"]!.GetValue<string>() == path))
                known.Add(new JsonObject { ["Name"] = name, ["Path"] = path });
            await Sql($"""
                insert into sli_file_audit_smb_catalog(agent_id,source_id,supported_until,request_id,expires_at,cached_at,cached_shares)
                values('{agent}','{agent}',now()+interval '15 minutes','{agent}',now()-interval '1 minute',now(),'{known.ToJsonString()}')
                on conflict(agent_id) do update set supported_until=excluded.supported_until,
                    cached_at=excluded.cached_at,cached_shares=excluded.cached_shares
                """);
            return FileAuditCatalog.ScopeId(agent.ToString(), name, path);
        }

        private async Task<string> Request(DateTimeOffset at,
            Func<FileAuditControlService, NpgsqlConnection, NpgsqlTransaction, Task<JsonElement>> send)
        {
            await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
            await using var tx = await app.BeginTransactionAsync(ct);
            string id = (await send(new FileAuditControlService(new AgentControlAudit()), app, tx))
                .GetProperty("command_id").GetString()!;
            await tx.CommitAsync(ct);
            // The server stamps the current time; the tests place the request in the past.
            await Sql($"update sli_plugin_file_audit.audit_commands set requested_at='{at.UtcDateTime:O}' where command_id='{id}'");
            return id;
        }

        // The agent's verified report for the current command, one folder per report.
        internal async Task Confirm(string command, DateTimeOffset at)
        {
            var request = JsonNode.Parse(await Text($"select (file_audit->'request')::text from sli_agents where id='{Dc}'"))!;
            var sent = request["command"]!;
            Assert.Equal(command, sent["command_id"]!.GetValue<string>());
            var policy = AgentFileAuditPolicy.Parse(request["config"]!.DeepClone().AsObject());
            string action = sent["action"]!.GetValue<string>(), revision = sent["policy_revision"]!.GetValue<string>();
            var masks = new JsonObject(policy.RequiredMasks().Select(x =>
                new KeyValuePair<string, JsonNode?>(x.Key, JsonValue.Create(x.Value))));
            foreach (var scope in sent["collection_scope_ids"]!.AsArray().Select(x => x!.GetValue<string>()))
            {
                // Each report of one command must be newer than the previous one.
                string observed = Iso8601.Format(at = at.AddSeconds(1));
                var root = request["config"]!["roots"]!.AsArray().Single(x => x!["collection_scope_id"]!.GetValue<string>() == scope)!;
                var snapshot = new JsonObject
                {
                    ["contract_id"] = "sli.file-audit.inventory.v1", ["collection_scope_id"] = scope, ["policy_revision"] = revision,
                    ["observed_at_utc"] = observed, ["scan_id"] = AuthAudit.Uuid5(command + scope).ToString(), ["page_number"] = 0,
                    ["has_more"] = false, ["completeness"] = "complete", ["unread_objects"] = 0,
                    ["share"] = new JsonObject { ["name"] = root["share_name"]!.DeepClone(), ["path"] = root["path"]!.DeepClone(),
                        ["dacl"] = "", ["complete"] = true },
                    ["local_groups"] = new JsonObject { ["complete"] = true, ["groups"] = new JsonArray() },
                    ["objects"] = new JsonArray(new JsonObject { ["path"] = root["path"]!.DeepClone(), ["object_id"] = "fixture",
                        ["object_type"] = "directory", ["owner_sid"] = System18, ["dacl"] = "", ["sacl"] = "",
                        ["sacl_protected"] = false, ["sacl_missing"] = false })
                };
                string digest = Packets.Digest(snapshot);
                snapshot["snapshot_sha256"] = digest;
                snapshot["snapshot_id"] = AuthAudit.Uuid5(command + digest).ToString();
                var report = new JsonObject
                {
                    ["contract_id"] = "sli.file-audit.audit-result.v1", ["command_id"] = command, ["action"] = action,
                    ["policy_revision"] = revision, ["observed_at_utc"] = observed, ["ownership_remaining"] = action == "apply",
                    ["snapshots"] = new JsonArray(snapshot),
                    ["scopes"] = new JsonArray(new JsonObject { ["collection_scope_id"] = scope, ["state"] = "verified",
                        ["reason_code"] = "ok", ["required_masks"] = masks.DeepClone(), ["actual_masks"] = masks.DeepClone() })
                };
                await using var app = await fixture.Pg.OpenAsync(ct, "adlog_user");
                await using var tx = await app.BeginTransactionAsync(ct);
                var result = await new FileAuditIngestService(null!).Ingest(app, tx,
                    new AgentIdentity(Dc, Dc, new string('c', 64), "active"), report, ct, () => new MemoryStream());
                Assert.Equal("accepted", result["status"]!.ToString());
                await tx.CommitAsync(ct);
            }
            Assert.Equal("verified", await Text($"select file_audit->>'state' from sli_agents where id='{Dc}'"));
        }

        internal Task Names(string? registered, string hostname, string? fqdn) => Sql($"""
            update sli_agents set registration_host_name={(registered is null ? "null" : $"'{registered}'")} where id='{Dc}';
            update servers set hostname='{hostname}',fqdn={(fqdn is null ? "null" : $"'{fqdn}'")} where id=900001;
            insert into servers(id,domain_id,hostname,role,is_active) values(900002,1,'srv-dc02','domain_controller',true)
            """);

        internal async Task Write(Change[] changes)
        {
            foreach (var chunk in changes.Chunk(100))
            {
                var fields = chunk.Select(c => (IReadOnlyDictionary<string, string>)new Dictionary<string, string>
                {
                    ["SubjectUserSid"] = c.Sid, ["SubjectUserName"] = c.Sid == System18 ? "DC$" : "operator" + c.Sid[^4..],
                    ["ObjectName"] = c.Object, ["ObjectType"] = c.Type, ["ProcessName"] = c.Process,
                    ["OldSd"] = c.Old!, ["NewSd"] = c.New!
                }.Where(pair => pair.Value is not null).ToDictionary()).ToArray();
                await ShortEventAdmissionPostgresTests.WriteAsync(fixture,
                    await ShortEventAdmissionPostgresTests.SeedAsync(owner, ct,
                        eventKinds: [.. chunk.Select(_ => 4907)], registered: (Dc, Dc, 900001, 1),
                        nativeTimestamps: [.. chunk.Select(c => c.At.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture))],
                        sequence: ++sequence, firstRecordId: record, packetId: Guid.NewGuid(),
                        includeDefaultFields: false, perEventFields: fields), ct);
                record += chunk.Length;
            }
        }

        internal async Task<int> Run()
        {
            await using var tx = await worker.BeginTransactionAsync(ct);
            var sql = new DetectionSql(worker, tx);
            int jobs = 0;
            foreach (var row in await sql.Rows("select source from public.t109_detection_sources()", ct))
                jobs += await DetectionProducer.RunPrecursors(sql, row["source"]!.AsObject(), DateTimeOffset.UtcNow, ct);
            await tx.CommitAsync(ct);
            return jobs;
        }

        internal async Task Publish()
        {
            var production = new SemanticProduction(runtime, SemanticRuntimeSettings.Read(_ => null), SemanticRuntimeSettings.FindingsMode, 32);
            while (true)
            {
                var result = await production.ProcessRisk(worker, ct);
                if (result.Number("failed") > 0) await fixture.AssertNoSqlErrorsAsync(ct);
                if (result.Number("failed") > 0) Assert.Fail(await Text("""
                    select string_agg(to_jsonb(j)::text,';') from semantic_risk_evaluation_jobs j where to_jsonb(j)::text ilike '%error%'
                    """));
                if (result.Number("completed") == 0) return;
            }
        }

        // The message of the only notification and the card of its problem.
        internal async Task<(string Message, string Card)> Cards()
        {
            await using var command = new NpgsqlCommand("""
                update notification_outbox set state='sending',lease_token=gen_random_uuid(),lease_until=now()+interval '5 minutes'
                returning id,lease_token,object_id
                """, owner);
            NotificationJob job;
            await using (var row = await command.ExecuteReaderAsync(ct))
            {
                Assert.True(await row.ReadAsync(ct));
                job = new(row.GetGuid(0), Guid.Empty, 1, "semantic_finding", row.GetGuid(2), 1, 0, row.GetGuid(1),
                    DateTime.UtcNow, "high", "live", 0);
            }
            var access = ProblemLifecycleTests.Access("security.queue");
            await using var tx = await owner.BeginTransactionAsync(ct);
            var (finding, _, _) = await NotificationAlert.LoadAsync(owner, tx, job, access, ct);
            await tx.CommitAsync(ct);
            var page = await new ProblemRepository(new AppConnections(fixture), TimeProvider.System).FindingsAsync(
                new FindingQuery(null, null, null, null, null, null, null, [1], 50, false), access, ct);
            var item = Assert.Single(page["items"]!.AsArray())!.AsObject();
            return (ProblemPresentation.RuleMessage(finding, "what", "ru", access)["text"]!.ToString(),
                ProblemPresentation.RuleMessage(item, "what", "ru", access)["text"]!.ToString());
        }

        public async ValueTask DisposeAsync()
        {
            await worker.DisposeAsync();
            await runtime.DisposeAsync();
            await owner.DisposeAsync();
            await fixture.DisposeAsync();
        }
    }

    private sealed class AppConnections(SqlPostgresFixture fixture) : IPostgresConnectionFactory
    {
        public Task<NpgsqlConnection> OpenAsync(CancellationToken ct) => fixture.Pg.OpenAsync(ct, "adlog_user");
    }
}
