using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Notifications;
using Sli.Server.Problems;
using Sli.Server.Tests.Agents;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class FileAlertNamesPostgresTests
{
    private const string Function = "public.notification_file_ransom_facts_714(uuid,uuid,bigint[],boolean,boolean)";
    private const string BaseUrl = "https://sli.example.test";
    private const string Share = "Files";
    private const string Account = @"example.test\FixtureAdmin";
    private const string Server = "files.example.test";
    private const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";

    [Fact]
    public Task Message_about_a_problem_of_the_detector_names_what_the_recipient_may_see() =>
        FileAuditConsumerDatabaseTests.PublishPagedFileWritesAsync(true, CheckAsync);

    [Fact]
    public async Task Base_with_the_previous_maximal_migration_accepts_714_with_rollback_and_repeated_apply()
    {
        var ct = TestContext.Current.CancellationToken;
        int previous = MigrationDirectory.Read().Where(m => m.Version < 714).Max(m => m.Version);
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(ct, throughVersion: previous);
        await using var db = await fixture.Pg.OpenAsync(ct);
        const string authority = "select jsonb_build_array(pg_get_userbyid(proowner),proacl,prosecdef,provolatile,proconfig)::text " +
            "from pg_proc where oid=to_regprocedure('" + Function + "')";
        var path = MigrationDirectory.Read(714).Single(m => m.Version == 714).Path;

        await fixture.Pg.ApplyFileAsync(path, null, ct);
        var applied = await Scalar(db, authority, ct);
        Assert.StartsWith("[\"adlog_storage_owner\"", Assert.IsType<string>(applied));
        Assert.Equal(714, await Scalar(db, "select max(version)::int from schema_migrations", ct));

        await fixture.Pg.ApplyFileAsync(Path.ChangeExtension(path, ".rollback.sql"), null, ct);
        Assert.Null(await Scalar(db, authority, ct));
        Assert.Equal(previous, await Scalar(db, "select max(version)::int from schema_migrations", ct));

        await fixture.Pg.ApplyFileAsync(path, null, ct);
        Assert.Equal(applied, await Scalar(db, authority, ct));
        Assert.Equal(714, await Scalar(db, "select max(version)::int from schema_migrations", ct));
    }

    private sealed record Run(NpgsqlConnection Owner, NpgsqlConnection Worker, NotificationJob File, NotificationJob Other,
        long Problem, string Root, CancellationToken Ct);

    private static async Task<object?> Scalar(NpgsqlConnection db, string sql, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(sql, db);
        var value = await command.ExecuteScalarAsync(ct);
        return value is DBNull ? null : value;
    }

    private static ProblemAccess Access(string[]? fields = null, string scope = """{"kind":"all"}""") =>
        ProblemLifecycleTests.Access("security.queue", scope, fields ?? ["security", "identity_basic", "technical"]);

    private static async Task CheckAsync(SqlPostgresFixture fixture, NpgsqlConnection owner, long problem, string root)
    {
        var ct = TestContext.Current.CancellationToken;
        // Outside working time the scenario also makes a finding for every written file, so no id is fixed.
        long free = Assert.IsType<long>(await Scalar(owner, "select (coalesce(max(id),0)+1000)::bigint from findings", ct));
        var other = await TelegramUpdatePostgresTests.SeedAlertAsync(fixture, new(Guid.NewGuid(), Guid.NewGuid(), 1,
            "test_problem", Guid.NewGuid(), 1, 1, Guid.NewGuid(), DateTime.UtcNow, null, "live", 0), ct, free);
        var scenario = Assert.IsType<Guid>(await Scalar(owner,
            $"select scenario_id from semantic_finding_publications where finding_id={problem} limit 1", ct));
        var file = other with { Id = Guid.NewGuid(), ObjectId = scenario, Lease = Guid.NewGuid() };
        await using (var seed = new NpgsqlCommand("""
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,
                    channel,state,lease_token,lease_until,object_severity,publication_scenario_id)
                values(@job,@subscription,1,'semantic_finding',@object,1,'telegram','sending',@lease,now()+interval '10 minutes','high',@object)
            """, owner))
        {
            seed.Parameters.AddWithValue("job", file.Id);
            seed.Parameters.AddWithValue("subscription", file.Subscription);
            seed.Parameters.AddWithValue("object", file.ObjectId);
            seed.Parameters.AddWithValue("lease", file.Lease);
            await seed.ExecuteNonQueryAsync(ct);
        }
        await using var worker = new NpgsqlConnection(fixture.Dsn("sli_notification_login"));
        await worker.OpenAsync(ct);
        await PostCollectionPostgres.Sql(worker, "set role adlog_notification_worker", ct);
        var run = new Run(owner, worker, file, other, problem, root, ct);

        await Full_rights_get_every_name_in_both_languages_and_in_the_webhook(run);
        await Missing_field_rights_hide_the_names_they_cover(run);
        await Foreign_domain_gets_the_general_text(run);
        await Digest_headline_names_the_share_and_the_account(run);
        await Template_macros_give_the_account_and_the_named_action(run);
        await Only_the_live_lease_and_the_notification_worker_reach_the_names(run);
        await An_unknown_or_ambiguous_account_gets_the_general_action(run);
    }

    private static async Task Language(Run run, string language) => await PostCollectionPostgres.Sql(run.Owner, $"""
        insert into user_interface_languages(user_id,language) values(1,'{language}')
        on conflict(user_id) do update set language=excluded.language
        """, run.Ct);

    // Telegram and mail differ only in the settings used to choose the language.
    private static async Task<string[]> Texts(Run run, NotificationJob job, ProblemAccess access)
    {
        await using var tx = await run.Worker.BeginTransactionAsync(run.Ct);
        var telegram = new TelegramSettings(BaseUrl, "123", "1:synthetic", "");
        return [await NotificationAlert.FormatAsync(run.Worker, tx, job, BaseUrl, access, telegram, run.Ct),
            await NotificationAlert.FormatAsync(run.Worker, tx, job, BaseUrl, access, null, run.Ct)];
    }

    private sealed class Receiver : HttpMessageHandler
    {
        internal JsonNode? Body;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Body = JsonNode.Parse(await request.Content!.ReadAsByteArrayAsync(ct));
            return new(System.Net.HttpStatusCode.NoContent);
        }
    }

    private static async Task<(string Title, string Object, string Message)> Webhook(Run run, ProblemAccess access)
    {
        await PostCollectionPostgres.Sql(run.Owner, """
            update notification_channels set enabled=true,minimum_severity='high' where kind='webhook';
            insert into notification_templates703(kind,language,body) values('default','en','{message}
            Initiator: {initiator}') on conflict do nothing;
            """, run.Ct);
        var receiver = new Receiver();
        using var http = new HttpMessageInvoker(receiver);
        var transport = new OutboundDelivery(http, (_, _, _) => throw new InvalidOperationException());
        await using var tx = await run.Worker.BeginTransactionAsync(run.Ct);
        var outcome = await OutboundDelivery.DispatchAsync(run.Worker, tx, run.File with { Channel = "webhook" }, access, run.Ct,
            (_, _) => new() { ["base_url"] = BaseUrl + "/app", ["url"] = "https://example.test/hook", ["secret"] = "" }, transport);
        Assert.Equal(("accepted", "accepted"), outcome);
        await tx.RollbackAsync(run.Ct);
        await PostCollectionPostgres.Sql(run.Owner, "delete from notification_templates703", run.Ct);
        return (receiver.Body!["title"]!.GetValue<string>(), receiver.Body["object"]!.GetValue<string>(),
            receiver.Body["message"]!.GetValue<string>());
    }

    private static async Task<JsonNode?> Facts(Run run, NotificationJob job, bool identity = true, bool technical = true, long[]? domains = null)
    {
        await using var command = new NpgsqlCommand(
            "select public.notification_file_ransom_facts_714(@job,@lease,@domains,@identity,@technical)", run.Worker);
        command.Parameters.AddWithValue("job", job.Id);
        command.Parameters.AddWithValue("lease", job.Lease);
        command.Parameters.AddWithValue("domains", NpgsqlTypes.NpgsqlDbType.Array | NpgsqlTypes.NpgsqlDbType.Bigint, (object?)domains ?? DBNull.Value);
        command.Parameters.AddWithValue("identity", identity);
        command.Parameters.AddWithValue("technical", technical);
        return await command.ExecuteScalarAsync(run.Ct) is string json ? JsonNode.Parse(json) : null;
    }

    private static string GeneralAction(string language) =>
        ProblemPresentation.Message("security.problems.presentation.qw.file-ransom.next", language)["text"]!.ToString();

    private static int Count(string text, string value) => text.Split(value).Length - 1;

    private static async Task Full_rights_get_every_name_in_both_languages_and_in_the_webhook(Run run)
    {
        var facts = (await Facts(run, run.File))!;
        Assert.Equal(110, facts["files"]!.GetValue<int>());
        Assert.Equal(Share, facts["share"]!.GetValue<string>());
        Assert.Equal(run.Root + @"\", facts["folder"]!.GetValue<string>());
        Assert.Equal(Account, facts["actor"]!.GetValue<string>());
        Assert.Equal(Server, facts["computer"]!.GetValue<string>());
        Assert.DoesNotContain(Sid, facts.ToJsonString());
        foreach (var (language, files) in new[] { ("ru", "110 файлов"), ("en", "110 files") })
        {
            await Language(run, language);
            foreach (string text in await Texts(run, run.File, Access()))
            {
                string headline = text.Split('\n')[0];
                Assert.Contains(Share, headline);
                Assert.Contains(files, headline);
                Assert.Equal(1, Count(headline, Account));
                Assert.Equal(1, Count(headline, Server));
                Assert.Contains(run.Root, text);
                Assert.DoesNotContain(GeneralAction(language), text);
                Assert.DoesNotContain(Sid, text);
            }
        }
        await Language(run, "en");
        var hook = await Webhook(run, Access());
        Assert.Contains(Share, hook.Title);
        Assert.Equal(1, Count(hook.Title, Account));
        Assert.Equal(Server, hook.Object);
        Assert.Contains(Server, hook.Message);
        Assert.Contains(run.Root, hook.Message);
        Assert.Contains("Initiator: " + Account, hook.Message);
    }

    private static async Task Missing_field_rights_hide_the_names_they_cover(Run run)
    {
        var anonymous = (await Facts(run, run.File, identity: false))!;
        Assert.Null(anonymous["actor"]);
        Assert.Null(anonymous["computer"]);
        var plain = (await Facts(run, run.File, technical: false))!;
        Assert.Null(plain["share"]);
        Assert.Null(plain["folder"]);

        foreach (var (fields, hidden, shown) in new[]
        {
            (new[] { "security", "technical" }, new[] { Account, Server }, Share),
            (new[] { "security", "identity_basic" }, new[] { Share + " ·", run.Root }, Account)
        })
        {
            foreach (string language in new[] { "ru", "en" })
            {
                await Language(run, language);
                foreach (string text in await Texts(run, run.File, Access(fields)))
                {
                    Assert.Contains(shown, text);
                    Assert.All(hidden, value => Assert.DoesNotContain(value, text));
                    Assert.Contains(GeneralAction(language), text);
                }
            }
            await Language(run, "en");
            var hook = await Webhook(run, Access(fields));
            Assert.Contains(shown, hook.Title);
            Assert.Contains(GeneralAction("en"), hook.Message);
            Assert.All(hidden, value =>
            {
                Assert.DoesNotContain(value, hook.Title);
                Assert.DoesNotContain(value, hook.Object);
                Assert.DoesNotContain(value, hook.Message);
            });
        }
    }

    private static async Task Foreign_domain_gets_the_general_text(Run run)
    {
        Assert.Null(await Facts(run, run.File, domains: [2]));
        Assert.NotNull(await Facts(run, run.File, domains: [1]));
        await Language(run, "en");
        foreach (string text in await Texts(run, run.File, Access(scope: """{"kind":"domain","ids":[2]}""")))
        {
            Assert.Contains(GeneralAction("en"), text);
            Assert.All(new[] { Share + " ·", Account, Server, run.Root }, value => Assert.DoesNotContain(value, text));
        }
    }

    private static async Task Digest_headline_names_the_share_and_the_account(Run run)
    {
        await Language(run, "en");
        foreach (string text in await Texts(run, run.Other with { Digest = [run.File] }, Access()))
        {
            string headline = Assert.Single(text.Split('\n'), line => line.Contains("110 files", StringComparison.Ordinal));
            Assert.Contains(Share, headline);
            Assert.Contains(Account, headline);
        }
    }

    private static async Task Template_macros_give_the_account_and_the_named_action(Run run)
    {
        await Language(run, "en");
        await PostCollectionPostgres.Sql(run.Owner,
            "insert into notification_templates703(kind,language,body) values('qw.file-ransom','en','{initiator} | {fix}')", run.Ct);
        foreach (string text in await Texts(run, run.File, Access()))
        {
            Assert.StartsWith(Account + " | ", text);
            Assert.Contains(run.Root, text);
            Assert.DoesNotContain(GeneralAction("en"), text);
        }
        await PostCollectionPostgres.Sql(run.Owner, "delete from notification_templates703", run.Ct);
    }

    private static async Task Only_the_live_lease_and_the_notification_worker_reach_the_names(Run run)
    {
        Assert.Null(await Facts(run, run.File with { Lease = Guid.NewGuid() }));
        Assert.Null(await Facts(run, run.File with { Lease = run.Other.Lease }));
        // A live lease of another rule's problem gives nothing either.
        Assert.Null(await Facts(run, run.Other));
        await PostCollectionPostgres.Sql(run.Owner,
            $"update notification_outbox set lease_until=now()-interval '1 second' where id='{run.File.Id}'", run.Ct);
        Assert.Null(await Facts(run, run.File));
        await PostCollectionPostgres.Sql(run.Owner,
            $"update notification_outbox set lease_until=now()+interval '10 minutes' where id='{run.File.Id}'", run.Ct);

        foreach (var (query, expected) in new[]
        {
            ($"has_function_privilege('adlog_notification_worker','{Function}','execute')", true),
            ($"has_function_privilege('public','{Function}','execute')", false),
            ($"has_function_privilege('adlog_user','{Function}','execute')", false),
            ("has_function_privilege('adlog_notification_worker','public.file_ransom_problem_facts462(bigint[],bigint[])','execute')", false),
            ("has_any_column_privilege('adlog_notification_worker','public.domains','select')", false)
        })
            Assert.Equal(expected, await Scalar(run.Owner, "select " + query, run.Ct));
    }

    private static async Task An_unknown_or_ambiguous_account_gets_the_general_action(Run run)
    {
        async Task Check()
        {
            var facts = (await Facts(run, run.File))!;
            Assert.Null(facts["actor"]);
            Assert.Equal(Share, facts["share"]!.GetValue<string>());
            foreach (string language in new[] { "ru", "en" })
            {
                await Language(run, language);
                foreach (string text in await Texts(run, run.File, Access()))
                {
                    Assert.Contains(Share, text.Split('\n')[0]);
                    Assert.Contains(GeneralAction(language), text);
                    Assert.DoesNotContain("FixtureAdmin", text);
                    Assert.DoesNotContain("S-1-5-21", text);
                }
            }
        }
        const string domain = "S-1-5-21-100000001-200000002-300000003";
        await PostCollectionPostgres.Sql(run.Owner, "update domains set domain_sid='S-1-5-21-1-2-3' where id=1", run.Ct);
        await Check();
        await PostCollectionPostgres.Sql(run.Owner, $"update domains set domain_sid='{domain}' where id=1", run.Ct);
        Assert.Equal(Account, (await Facts(run, run.File))!["actor"]!.GetValue<string>());

        await PostCollectionPostgres.Sql(run.Owner, $$$"""
            insert into ad_context_runs(run_id,source_pack_id,source_pack_version,domain_id,mode,observed_at_utc,bundle_sha256,status)
                values(md5('second-account-snapshot')::uuid,'synthetic','1',1,'full',now()-interval '1 day',sha256('second-account-snapshot'::bytea),'importing');
            insert into ad_context_sections(run_id,section_name,status,record_count)
                values(md5('second-account-snapshot')::uuid,'directory_accounts','complete',1);
            insert into ad_context_entity_versions(entity_id,source_section,valid_from_utc,valid_to_utc,last_observed_at_utc,content_sha256,attributes_json,source_run_id)
                values(500,'directory_accounts',now()-interval '2 days',now()-interval '1 hour',now()-interval '1 day',sha256('second-account'::bytea),
                    '{"identity":{"kind":"ad_user","object_sid":"{{{Sid}}}"},"attributes":{"sam_account_name":"FixtureSecond"}}',
                    md5('second-account-snapshot')::uuid);
            update ad_context_runs set status='completed' where run_id=md5('second-account-snapshot')::uuid;
            """, run.Ct);
        await Check();
    }
}
