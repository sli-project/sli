using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Server.Access;
using Sli.Server.Access.Administration;
using Sli.Server.Agents.SnapshotPublication;
using Sli.Server.Auth;
using Sli.Server.Infrastructure;
using Sli.Server.Problems;

namespace Sli.Server.Notifications;

public interface INotificationRecipientAccess
{
    Task RequireAsync(long user, CancellationToken ct);
    Task RequireSystemStatusAsync(long user, CancellationToken ct) => RequireAsync(user, ct);
}
public sealed class NotificationRecipientAccess(IPostgresConnectionFactory database, IAccessFactsRepository facts) : INotificationRecipientAccess
{
    public Task RequireAsync(long user, CancellationToken ct) => RequireAsync(user, systemStatus: false, ct);
    public Task RequireSystemStatusAsync(long user, CancellationToken ct) => RequireAsync(user, systemStatus: true, ct);

    private async Task RequireAsync(long user, bool systemStatus, CancellationToken ct)
    {
        var principal = await new AccessReadService(database).FindUserAsync(user, ct);
        if (principal is not null)
        {
            var loaded = await facts.LoadAsync(principal, ct);
            var capabilities = new CapabilityComposer().Compose(loaded);
            if (systemStatus ? capabilities.Decide("operations.view").Allowed
                : NotificationAccess.Queue(new ReportEligibility().Compose(loaded, capabilities))) return;
        }
        throw new NotificationException("notifications_access_denied", 403);
    }
}

public interface INotificationAdministrationRepository
{
    Task<JsonArray> ChannelsAsync(CancellationToken ct);
    Task<JsonArray> SubscriptionsAsync(CancellationToken ct);
    Task<JsonArray> SetupSubscriptionsAsync(string channel, CancellationToken ct) => SubscriptionsAsync(ct);
    Task<JsonObject> RulesAsync(Principal actor, string action, JsonObject? input, ProblemAccess? problems,
        bool operations, string language, CancellationToken ct);
    Task<JsonObject> WorkspaceAsync(Principal actor, NotificationWorkspaceQuery query, ProblemAccess? problems, bool configure, string language, CancellationToken ct);
    Task<JsonObject> UpdateChannelAsync(Principal actor, string kind, JsonObject body, CancellationToken ct);
    Task<JsonObject> SaveSubscriptionAsync(Principal actor, string? id, JsonObject body, CancellationToken ct, bool channelAudit = false);
    Task<JsonObject> EnqueueTestAsync(Principal actor, string channel, long revision, CancellationToken ct);
    Task AuditSetupAsync(Principal actor, string kind, string operation, string phase, CancellationToken ct, JsonArray? changes = null);
    Task TelegramChannelAsync(Principal actor, bool enabled, string operation, string phase, CancellationToken ct, JsonArray? connectionChanges = null);
    Task<JsonObject?> LatestTelegramTestAsync(long user, CancellationToken ct);
    Task<JsonArray> DiscoveredTelegramChatsAsync(string generation, CancellationToken ct);
    Task<JsonObject> SmtpStatusAsync(Func<JsonObject, Task<JsonObject>> read, CancellationToken ct);
    Task SaveOutboundAsync(Principal actor, string kind, JsonObject body, Func<Task> publish, CancellationToken ct);
    Task<long> SmtpSaveAsync(Principal actor, JsonObject metadata, Func<Task> bindSelf, Func<long, Task> publish, CancellationToken ct);
}

public sealed partial class NotificationAdministrationRepository(IPostgresConnectionFactory database, INotificationRecipientAccess recipients) : INotificationAdministrationRepository
{
    public async Task<JsonArray> DiscoveredTelegramChatsAsync(string generation, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var command = new NpgsqlCommand("""
            select chat_id,chat_name from public.telegram_discovered_chats
            where bot_generation=@generation and seen_at >= statement_timestamp() - interval '10 minutes'
            order by seen_at desc,chat_id limit 40
            """, db);
        command.Parameters.AddWithValue("generation", generation);
        await using var rows = await command.ExecuteReaderAsync(ct);
        var chats = new JsonArray();
        while (await rows.ReadAsync(ct))
            chats.Add(new JsonObject { ["id"] = rows.GetInt64(0), ["name"] = rows.GetString(1) });
        return chats;
    }

    public const string ChannelFields = "kind,enabled,tls_mode,secret_ref,state,revision,updated_at";
    // The schema's legacy state column only permits 'not_configured'.
    internal const string ChannelStatus = """
        select c.kind,c.enabled,c.tls_mode,c.secret_ref,c.revision,c.updated_at,
            coalesce(to_jsonb(c)->>'minimum_severity','low') as minimum_severity,
            case when not c.enabled
                      or (failed.finished_at >= c.updated_at
                          and (accepted.finished_at is null or failed.finished_at > accepted.finished_at))
                 then 'not_configured' else 'configured' end as state,
            accepted.finished_at as last_accepted_at,
            attempted.result_code as last_result_code,attempted.finished_at as last_attempt_at,
            null::text as secret_status
        from notification_channels c
        left join lateral (
            select a.finished_at from notification_outbox j join notification_attempts a on a.job_id=j.id
            where j.channel=c.kind and a.state='accepted'
            order by a.finished_at desc limit 1
        ) accepted on true
        left join lateral (
            select a.finished_at from notification_outbox j join notification_attempts a on a.job_id=j.id
            where j.channel=c.kind and a.state not in ('cancelled','dry_run') and a.result_code=c.kind || '_not_configured' and a.finished_at >= c.updated_at
            order by a.finished_at desc limit 1
        ) failed on true
        left join lateral (
            select a.result_code,a.finished_at from notification_outbox j join notification_attempts a on a.job_id=j.id
            where j.channel=c.kind and a.state not in ('cancelled','dry_run')
            order by a.finished_at desc,a.job_id desc,a.attempt desc limit 1
        ) attempted on true
        """;
    public const string SubscriptionFields = "id,owner_user_id,recipient_user_id,channel,enabled,revision,updated_at,object_kind";
    private const string SubscriptionReadFields = "id,owner_user_id,recipient_user_id,channel,enabled,revision,updated_at," +
        "coalesce(to_jsonb(notification_subscriptions)->>'object_kind','semantic_finding') as object_kind";
    public const string JobFields = "id,subscription_id,object_id,channel,state,attempts,result_code,created_at,updated_at,delivery_reason,delay_minutes";
    private static NpgsqlCommand Command(NpgsqlConnection db, NpgsqlTransaction? tx, string sql, params (string, object?)[] values)
    {
        var command = new NpgsqlCommand(sql, db, tx);
        foreach (var (name, value) in values)
        {
            if (value is null) command.Parameters.Add(new NpgsqlParameter(name, NpgsqlDbType.Unknown) { Value = DBNull.Value });
            else command.Parameters.AddWithValue(name, value);
        }
        return command;
    }
    private static async Task<JsonArray> Rows(NpgsqlConnection db, NpgsqlTransaction? tx, string sql, CancellationToken ct, params (string, object?)[] values)
    {
        await using var command = Command(db, tx, "select to_jsonb(r) from (" + sql + ") r", values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var rows = new JsonArray();
        while (await reader.ReadAsync(ct)) rows.Add(StampRow(JsonNode.Parse(reader.GetString(0))!.AsObject()));
        return rows;
    }
    private static JsonObject StampRow(JsonObject row)
    {
        foreach (string key in new[] { "created_at", "updated_at", "available_at", "last_accepted_at", "last_attempt_at", "smtp_failure_at", "previous_login_at", "first_at" })
        {
            if (row[key] is JsonValue value && value.TryGetValue<string>(out var raw) && DateTimeOffset.TryParse(raw, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var time))
            {
                string stamp = AssignmentAudit.Stamp(time);
                row[key] = key == "previous_login_at" ? stamp.Replace(' ', 'T') : stamp;
            }
        }
        return row;
    }
    private static async Task Execute(NpgsqlConnection db, NpgsqlTransaction? tx, string sql, CancellationToken ct, params (string, object?)[] values)
    { await using var command = Command(db, tx, sql, values); await command.ExecuteNonQueryAsync(ct); }
    private static async Task<JsonObject?> Mutate(NpgsqlConnection db, NpgsqlTransaction tx, string sql, CancellationToken ct, params (string, object?)[] values)
    {
        await using var command = Command(db, tx, "with changed as (" + sql + ") select to_jsonb(changed) from changed", values);
        var value = await command.ExecuteScalarAsync(ct);
        return value is string json ? StampRow(JsonNode.Parse(json)!.AsObject()) : null;
    }
    private static JsonObject Project(JsonObject row, string fields) => new(fields.Split(',').Select(k => KeyValuePair.Create(k, row[k]?.DeepClone())));
    private static Task Audit(NpgsqlConnection db, NpgsqlTransaction tx, Principal actor, string action, string target, string key, object details, CancellationToken ct) =>
        Execute(db, tx, """
            insert into access_audit_v4(actor_type,actor_id,action,target_type,target_key,outcome,details_json)
            values(@type,@actor,@action,@target,@key,'ok',@details::jsonb)
            """, ct, ("type", actor.Type.Length == 0 ? "local" : actor.Type), ("actor", actor.Id > 0 ? actor.Id : null),
            ("action", action), ("target", target), ("key", key), ("details", JsonSerializer.Serialize(details)));
    private static Task SetupAudit(NpgsqlConnection db, NpgsqlTransaction tx, Principal actor, string kind, string operation,
        string phase, CancellationToken ct, JsonArray? changes = null) =>
        Audit(db, tx, actor, "notification_channel_update", "notification_channel", kind, new { kind, operation, phase, changes }, ct);

    private static async Task JournalChannelAsync(NpgsqlTransaction tx, Principal actor, string kind,
        JsonArray settings, CancellationToken ct, bool test = false)
    {
        string name = kind switch { "smtp" => "Email", "telegram" => "Telegram", "webhook" => "Webhook", "syslog" => "Syslog", _ => "SLI" };
        var changes = new JsonArray();
        foreach (var setting in settings.OfType<JsonObject>())
        {
            string field = setting["setting"]!.ToString();
            if (setting["secret"]?.GetValue<bool>() == true || field is "proxy_url" or "secret_ref" or "url")
                changes.Add(new JsonObject { ["field"] = field, ["redacted"] = true });
            else if (field is "enabled" or "minimum_severity" or "tls_mode" or "host" or "port")
                foreach (var change in ActionJournal.Diff(new() { [field] = setting["previous"]?.DeepClone() },
                    new() { [field] = setting["value"]?.DeepClone() })) changes.Add(change!.DeepClone());
            else if (field is "chat_name" or "mailbox" or "username" or "sender")
                changes.Add(new JsonObject { ["field"] = field, ["redacted"] = true });
        }
        if (!test && changes.Count == 0) return;
        await ActionJournal.AppendAsync(tx, actor.Type, actor.Id, actor.Username, actor.JournalAddress, "notifications",
            test ? "notification_test" : "notification_channel_update", "notification_channel", kind, name, null, changes, ct);
    }

    public async Task<JsonArray> ChannelsAsync(CancellationToken ct)
    { await using var db = await database.OpenAsync(ct); return await Rows(db, null, ChannelStatus + " order by c.kind", ct); }
    public async Task<JsonArray> SetupSubscriptionsAsync(string channel, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        return await Rows(db, null, "select " + SubscriptionReadFields + """
            ,to_jsonb(notification_subscriptions)->>'rule_id' as rule_id
            from notification_subscriptions where channel=@channel order by id
            """, ct, ("channel", channel));
    }

    public async Task<JsonArray> SubscriptionsAsync(CancellationToken ct)
    { await using var db = await database.OpenAsync(ct); return await Rows(db, null, "select " + SubscriptionReadFields + " from notification_subscriptions where to_jsonb(notification_subscriptions)->>'rule_id' is null order by id limit 1000", ct); }

    public async Task<JsonObject> UpdateChannelAsync(Principal actor, string kind, JsonObject body, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        var previous = (await Rows(db, tx, "select enabled,tls_mode,secret_ref,to_jsonb(c)->>'minimum_severity' as minimum_severity from notification_channels c where kind=@kind for update",
            ct, ("kind", kind))).FirstOrDefault()?.AsObject();
        if (body.ContainsKey("minimum_severity"))
        {
            // Changing a threshold must not invalidate the SMTP credential file revision.
            var threshold = await Mutate(db, tx, """
                update notification_channels set minimum_severity=@severity
                where kind=@kind and revision=@revision and minimum_severity=@previous
                  and enabled=@enabled and tls_mode=@tls and secret_ref=@secret returning kind
                """, ct, ("severity", NotificationInput.Text(body, "minimum_severity")),
                ("previous", NotificationInput.Text(body, "previous_minimum_severity")),
                ("kind", kind), ("revision", NotificationInput.Positive(body, "revision")),
                ("enabled", NotificationInput.Boolean(body, "enabled")), ("tls", NotificationInput.Text(body, "tls_mode")),
                ("secret", NotificationInput.Text(body, "secret_ref")));
            if (threshold is null) throw new NotificationException("notification_channel_revision_conflict", 409);
            await Audit(db, tx, actor, "notification_channel_update", "notification_channel", kind,
                new { changes = new[] { new { setting = "minimum_severity", previous = NotificationInput.Text(body, "previous_minimum_severity"),
                    value = NotificationInput.Text(body, "minimum_severity") } } }, ct);
            var channel = (await Rows(db, tx, ChannelStatus + " where c.kind=@kind", ct, ("kind", kind)))[0]!.AsObject();
            await JournalChannelAsync(tx, actor, kind, AssignmentAudit.SettingsChanges(previous, channel, "minimum_severity"), ct);
            await tx.CommitAsync(ct);
            return Project(channel, ChannelFields + ",minimum_severity");
        }
        var item = await Mutate(db, tx, """
            update notification_channels set enabled=@enabled,tls_mode=@tls,secret_ref=@secret,revision=revision+1,updated_at=clock_timestamp()
            where kind=@kind and revision=@revision returning *
            """, ct, ("enabled", NotificationInput.Boolean(body, "enabled")), ("tls", NotificationInput.Text(body, "tls_mode")),
            ("secret", NotificationInput.Text(body, "secret_ref")), ("kind", kind), ("revision", NotificationInput.Positive(body, "revision")))
            ?? throw new NotificationException("notification_channel_revision_conflict", 409);
        var changes = AssignmentAudit.SettingsChanges(previous, item, "enabled", "tls_mode");
        if (!JsonNode.DeepEquals(previous?["secret_ref"], item["secret_ref"]))
            changes.Add(new JsonObject { ["setting"] = "secret_ref", ["secret"] = true });
        await Audit(db, tx, actor, "notification_channel_update", "notification_channel", kind, new { changes }, ct);
        var status = (await Rows(db, tx, ChannelStatus + " where c.kind=@kind", ct, ("kind", kind)))[0]!.AsObject();
        await JournalChannelAsync(tx, actor, kind, changes, ct);
        await tx.CommitAsync(ct); return Project(status, ChannelFields);
    }

    public async Task<JsonObject> SaveSubscriptionAsync(Principal actor, string? id, JsonObject body, CancellationToken ct, bool channelAudit = false)
    {
        bool enabled = NotificationInput.Boolean(body, "enabled"); long recipient = NotificationInput.Positive(body, "recipient_user_id");
        string channel = NotificationInput.Text(body, "channel");
        var key = id is null ? Guid.NewGuid() : NotificationInput.Id(id);
        long revision = id is null ? 0L : NotificationInput.Positive(body, "revision");
        await using var db = await database.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        var prior = id is null ? null : (await Rows(db, tx, "select " + SubscriptionReadFields +
            " from notification_subscriptions where id=@id and revision=@revision and to_jsonb(notification_subscriptions)->>'rule_id' is null for update",
            ct, ("id", key), ("revision", revision))).FirstOrDefault()?.AsObject();
        if (id is not null && prior is null) throw new NotificationException("notification_subscription_conflict", 409);
        if (prior?["channel"]?.GetValue<string>() is "syslog" or "webhook")
            throw new NotificationException("invalid_notification_request");
        string kind = body["object_kind"]?.GetValue<string>() ?? prior?["object_kind"]?.GetValue<string>() ?? "semantic_finding";
        if (kind == "system_status" && body.ContainsKey("minimum_severity"))
            throw new NotificationException("invalid_notification_request");
        if (enabled)
        {
            long owner = prior?["owner_user_id"]?.GetValue<long>() ?? actor.Id;
            Func<long, CancellationToken, Task> require = kind == "system_status" ? recipients.RequireSystemStatusAsync : recipients.RequireAsync;
            await require(recipient, ct);
            if (owner != recipient) await require(owner, ct);
        }
        JsonObject? row = null;
        if (id is not null && body.ContainsKey("minimum_severity") && kind == prior?["object_kind"]?.GetValue<string>())
        {
            // A channel-only edit leaves the subscription and its queued jobs intact.
            var same = await Rows(db, tx, "select " + SubscriptionReadFields + """
                 from notification_subscriptions where id=@id and revision=@revision
                 and channel=@channel and recipient_user_id=@recipient and enabled=@enabled for update
                """, ct, ("id", key), ("revision", revision), ("channel", channel), ("recipient", recipient), ("enabled", enabled));
            row = same.FirstOrDefault()?.AsObject();
        }
        bool subscriptionChanged = row is null;
        bool explicitKind = body.ContainsKey("object_kind");
        string mutation = id is null
            ? $"insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled{(explicitKind ? ",object_kind" : "")}) " +
              $"values(@id,@owner,@recipient,@channel,@enabled{(explicitKind ? ",@kind" : "")}) returning *"
            : $"update notification_subscriptions set recipient_user_id=@recipient,channel=@channel,enabled=@enabled,{(explicitKind ? "object_kind=@kind," : "")} " +
              "revision=revision+1,updated_at=clock_timestamp() where id=@id and revision=@revision returning *";
        try
        {
            row ??= await Mutate(db, tx, mutation, ct, ("id", key), ("owner", actor.Id), ("recipient", recipient), ("channel", channel),
                ("enabled", enabled), ("revision", revision), ("kind", kind))
                ?? throw new NotificationException("notification_subscription_conflict", 409);
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation && error.ConstraintName == "notification_system_recipient534")
        { throw new NotificationException("notification_subscription_conflict", 409); }
        row["object_kind"] ??= kind;
        if (id is not null && subscriptionChanged) await Execute(db, tx, """
            update notification_outbox set state='cancelled',result_code='subscription_changed',lease_token=null,lease_until=null,
              updated_at=clock_timestamp() where subscription_id=@id and state in ('pending','sending','retry')
            """, ct, ("id", key));
        if (subscriptionChanged && !channelAudit)
        {
            var changes = AssignmentAudit.SettingsChanges(prior, row, "channel", "recipient_user_id", "enabled");
            if ((prior?["object_kind"]?.GetValue<string>() ?? "semantic_finding") != kind)
                changes.Add(new JsonObject { ["setting"] = "object_kind", ["previous"] = prior?["object_kind"]?.DeepClone(), ["value"] = kind });
            await Audit(db, tx, actor, "notification_subscription_update", "notification", key.ToString(), new { channel, recipient, changes }, ct);
        }
        if (body.ContainsKey("minimum_severity"))
        {
            string severity = NotificationInput.Text(body, "minimum_severity");
            string previous = NotificationInput.Text(body, "previous_minimum_severity");
            _ = await Mutate(db, tx, """
                update notification_channels set minimum_severity=@severity
                where kind=@channel and minimum_severity=@previous returning kind
                """, ct, ("channel", channel), ("severity", severity), ("previous", previous))
                ?? throw new NotificationException("notification_channel_revision_conflict", 409);
            await JournalChannelAsync(tx, actor, channel, AssignmentAudit.SettingsChanges(
                new() { ["minimum_severity"] = previous }, body, "minimum_severity"), ct);
            if (severity != previous)
                await Audit(db, tx, actor, "notification_subscription_update", "notification", key.ToString(),
                    new { channel, recipient, changes = new[] { new { setting = "minimum_severity", previous, value = severity } } }, ct);
        }
        await tx.CommitAsync(ct); return Project(row, SubscriptionFields);
    }

    public async Task<JsonObject> EnqueueTestAsync(Principal actor, string channel, long revision, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        await recipients.RequireAsync(actor.Id, ct);
        // Serialize the lookup and insert even when there is no subscription to lock yet.
        await Execute(db, tx, "select pg_advisory_xact_lock(hashtext(@key))", ct,
            ("key", $"notification_test:{channel}:{actor.Id}"));
        var subscription = (await Rows(db, tx, """
            select id,revision from notification_subscriptions
            where recipient_user_id=@user and channel=@channel order by id limit 1 for share
            """, ct, ("user", actor.Id), ("channel", channel))).FirstOrDefault()?.AsObject();
        await using var current = Command(db, tx,
            "select enabled from notification_channels where kind=@channel and revision=@revision for share",
            ("channel", channel), ("revision", revision));
        if (await current.ExecuteScalarAsync(ct) is not true)
            throw new NotificationException("notification_channel_revision_conflict", 409);
        // A null rule_id would trigger creation of a visible legacy rule.
        subscription ??= await Mutate(db, tx, """
            insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled,rule_id)
            values(gen_random_uuid(),@user,@user,@channel,false,gen_random_uuid()) returning id,revision
            """, ct, ("user", actor.Id), ("channel", channel)) ?? throw new InvalidOperationException();
        await Execute(db, tx, "select pg_advisory_xact_lock(hashtext('notification_outbox_admission'))", ct);
        await using var count = Command(db, tx, "select count(*) from notification_outbox where state in ('pending','sending','retry')");
        if ((long)(await count.ExecuteScalarAsync(ct))! >= 10000) throw new NotificationException("notification_queue_full", 429);
        var row = await Mutate(db, tx, """
            insert into notification_outbox(id,subscription_id,subscription_revision,object_kind,object_id,recipient_user_id,channel)
            values(gen_random_uuid(),@subscription,@revision,'test_problem',gen_random_uuid(),@recipient,@channel)
            returning id as job_id,state
            """, ct, ("subscription", NotificationInput.Id(subscription["id"]!.ToString())), ("revision", subscription["revision"]!.GetValue<long>()),
            ("recipient", actor.Id), ("channel", channel)) ?? throw new InvalidOperationException();
        await JournalChannelAsync(tx, actor, channel, new(), ct, test: true);
        await Audit(db, tx, actor, "notification_channel_update", "notification_channel", channel,
            new { id = row["job_id"]!.ToString(), simulated = true }, ct);
        await tx.CommitAsync(ct);
        return row;
    }

    public async Task AuditSetupAsync(Principal actor, string kind, string operation, string phase, CancellationToken ct, JsonArray? changes = null)
    {
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        await SetupAudit(db, tx, actor, kind, operation, phase, ct, changes);
        if (phase == "completed" && operation is ("token" or "proxy") && changes is not null)
            await JournalChannelAsync(tx, actor, kind, changes, ct);
        await tx.CommitAsync(ct);
    }
    public async Task TelegramChannelAsync(Principal actor, bool enabled, string operation, string phase, CancellationToken ct, JsonArray? connectionChanges = null)
    {
        await using var db = await database.OpenAsync(ct); await using var tx = await db.BeginTransactionAsync(ct);
        var previous = (await Rows(db, tx, "select enabled from notification_channels where kind='telegram' for update", ct)).FirstOrDefault()?.AsObject();
        await Execute(db, tx, "update notification_channels set enabled=@enabled,revision=revision+1,updated_at=clock_timestamp() where kind='telegram'", ct, ("enabled", enabled));
        var changes = AssignmentAudit.SettingsChanges(previous, new JsonObject { ["enabled"] = enabled }, "enabled");
        await SetupAudit(db, tx, actor, "telegram", operation, phase, ct, changes);
        // Token verification disables dispatch before publication. Report both changes on completion.
        if (phase == "verified" && connectionChanges is not null)
        {
            foreach (var entry in changes) connectionChanges.Add(entry?.DeepClone());
        }
        else
        {
            foreach (var entry in connectionChanges ?? []) changes.Add(entry?.DeepClone());
            await JournalChannelAsync(tx, actor, "telegram", changes, ct);
        }
        await tx.CommitAsync(ct);
    }
    public async Task<JsonObject?> LatestTelegramTestAsync(long user, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        return (await Rows(db, null, "select id,state,updated_at from notification_outbox where channel='telegram' and recipient_user_id=@user and object_kind='test_problem' order by created_at desc,id desc limit 1", ct, ("user", user))).FirstOrDefault()?.AsObject();
    }

    public async Task<JsonObject> SmtpStatusAsync(Func<JsonObject, Task<JsonObject>> read, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var locked = Command(db, null, "select pg_try_advisory_lock_shared(hashtext('sli_smtp_setup'))");
        if (await locked.ExecuteScalarAsync(ct) is not true) throw NotificationException.Setup("smtp_setup_conflict");
        try
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var row = (await Rows(db, tx, "select enabled,revision,tls_mode from notification_channels where kind='smtp' for share", ct)).FirstOrDefault()?.AsObject()
                ?? throw NotificationException.Setup("smtp_setup_unavailable");
            return await read(row);
        }
        finally { await Execute(db, null, "select pg_advisory_unlock_shared(hashtext('sli_smtp_setup'))", CancellationToken.None); }
    }

    public async Task SaveOutboundAsync(Principal actor, string kind, JsonObject body, Func<Task> publish, CancellationToken ct)
    {
        bool enabled = NotificationInput.Boolean(body, "enabled");
        if (enabled) await recipients.RequireAsync(actor.Id, ct);
        await using var db = await database.OpenAsync(ct);
        await using var tx = await db.BeginTransactionAsync(ct);
        // Fence old jobs before changing destinations. Each installation has one binding per receiver.
        await Execute(db, tx, "select pg_advisory_xact_lock(hashtext(@kind))", ct, ("kind", "notification_" + kind));
        await Execute(db, tx, """
            update notification_subscriptions set enabled=false,revision=revision+1,updated_at=clock_timestamp()
            where channel=@kind and enabled and to_jsonb(notification_subscriptions)->>'rule_id' is null
            """, ct, ("kind", kind));
        if (enabled)
        {
            await Execute(db, tx, """
                with existing as (
                    update notification_subscriptions set enabled=true,revision=revision+1,updated_at=clock_timestamp()
                    where id=(select id from notification_subscriptions where channel=@kind and owner_user_id=@user
                        and recipient_user_id=@user and object_kind='semantic_finding'
                        and to_jsonb(notification_subscriptions)->>'rule_id' is null order by id limit 1) returning id
                )
                insert into notification_subscriptions(id,owner_user_id,recipient_user_id,channel,enabled)
                select gen_random_uuid(),@user,@user,@kind,true where not exists(select from existing)
                    and not exists(select from notification_subscriptions where channel=@kind
                        and to_jsonb(notification_subscriptions)->>'rule_id' is not null)
                """, ct, ("kind", kind), ("user", actor.Id));
        }
        var previous = (await Rows(db, tx,
            "select enabled,tls_mode,minimum_severity from notification_channels where kind=@kind for update",
            ct, ("kind", kind))).FirstOrDefault()?.AsObject();
        var updated = await Mutate(db, tx, """
            update notification_channels set enabled=@enabled,tls_mode=@mode,minimum_severity=@minimum,
                revision=revision+1,updated_at=clock_timestamp() where kind=@kind and revision=@revision returning enabled,tls_mode,minimum_severity
            """, ct, ("kind", kind), ("revision", NotificationInput.Positive(body, "revision")), ("enabled", enabled),
            ("mode", kind == "syslog" ? NotificationInput.Text(body, "tls_mode") : "tls"),
            ("minimum", NotificationInput.Text(body, "minimum_severity")))
            ?? throw new NotificationException("notification_channel_revision_conflict", 409);
        await SetupAudit(db, tx, actor, kind, "save", "completed", ct);
        await publish();
        var changes = AssignmentAudit.SettingsChanges(previous, updated, "enabled", "tls_mode", "minimum_severity");
        foreach (var entry in body["changes"]?.AsArray() ?? []) changes.Add(entry?.DeepClone());
        await JournalChannelAsync(tx, actor, kind, changes, ct);
        await tx.CommitAsync(ct);
    }

    public async Task<long> SmtpSaveAsync(Principal actor, JsonObject metadata, Func<Task> bindSelf, Func<long, Task> publish, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        await using var locked = Command(db, null, "select pg_try_advisory_lock(hashtext('sli_smtp_setup'))");
        if (await locked.ExecuteScalarAsync(ct) is not true) throw NotificationException.Setup("smtp_setup_conflict");
        try
        {
            long revision;
            JsonObject previous;
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                previous = (await Rows(db, tx, "select enabled,tls_mode from notification_channels where kind='smtp' for update", ct))
                    .FirstOrDefault()?.AsObject() ?? throw NotificationException.Setup("smtp_setup_unavailable");
                var row = await Mutate(db, tx, "update notification_channels set enabled=false,revision=revision+1,updated_at=clock_timestamp() where kind='smtp' and revision=@revision returning revision", ct,
                    ("revision", NotificationInput.Positive(metadata, "revision"))) ?? throw NotificationException.Setup("smtp_setup_conflict");
                revision = row["revision"]!.GetValue<long>();
                await SetupAudit(db, tx, actor, "smtp", "save", "requested", ct); await tx.CommitAsync(ct);
            }
            // The reservation is durable even if publication fails; dispatch stays disabled.
            await bindSelf();
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                var row = (await Rows(db, tx, "select enabled,revision from notification_channels where kind='smtp' for update", ct)).FirstOrDefault()?.AsObject();
                if (row is null || row["revision"]!.GetValue<long>() != revision || row["enabled"]!.GetValue<bool>()) throw NotificationException.Setup("smtp_setup_conflict");
                await publish(revision);
                await Execute(db, tx, "update notification_channels set enabled=@enabled,tls_mode=@tls,updated_at=clock_timestamp() where kind='smtp'", ct,
                    ("enabled", NotificationInput.Boolean(metadata, "enabled")), ("tls", NotificationInput.Text(metadata, "tls_mode")));
                var changes = AssignmentAudit.SettingsChanges(previous, metadata, "enabled", "tls_mode");
                foreach (var change in metadata["changes"]?.AsArray() ?? []) changes.Add(change?.DeepClone());
                await JournalChannelAsync(tx, actor, "smtp", changes, ct);
                await SetupAudit(db, tx, actor, "smtp", "save", "completed", ct, changes); await tx.CommitAsync(ct);
            }
            return revision;
        }
        finally { await Execute(db, null, "select pg_advisory_unlock(hashtext('sli_smtp_setup'))", CancellationToken.None); }
    }

    private static TimeZoneInfo? StatusZone(JsonObject row)
    {
        var zone = row["server_zone"]?.ToString();
        row.Remove("server_zone");
        return zone is null ? null : AdSnapshotSchedule.FindIanaZone(zone);
    }

    public async Task<JsonObject> WorkspaceAsync(Principal actor, NotificationWorkspaceQuery query, ProblemAccess? problems, bool configure, string language, CancellationToken ct)
    {
        await using var db = await database.OpenAsync(ct);
        string? since = null;
        if (actor.Type == "session")
        {
            var baseline = (await Rows(db, null, "select previous_login_at from auth_users where id=@user", ct, ("user", actor.Id))).FirstOrDefault();
            since = baseline?["previous_login_at"]?.GetValue<string>();
        }
        var parameters = new List<(string, object?)> { ("days", query.Days), ("since", since), ("channel", query.Channel), ("finding", query.Finding) };
        string where = "created_at>=clock_timestamp()-(@days * interval '1 day')";
        if (query.Channel is not null) where += " and channel=@channel";
        if (query.Finding is not null) where += " and object_kind='semantic_finding' and public.notification_finding_object(object_id)=@finding";
        var buckets = NotificationWorkspaceQuery.States;
        var counts = (await Rows(db, null, $"""
            select count(*) as total,count(*) filter(where {buckets["accepted"]}) as accepted,
              count(*) filter(where {buckets["errors"]}) as errors,
              count(*) filter(where {buckets["waiting"]}) as waiting,
              count(*) filter(where {buckets["other"]}) as other,
              case when @since::timestamptz is null then null else count(*) filter(where created_at>@since::timestamptz) end as new_count
            from notification_outbox where
            """ + " " + where, ct, parameters.ToArray()))[0]!.DeepClone().AsObject();
        if (query.Status is not null) where += " and " + buckets[query.Status];
        const string pageOrder = " order by created_at desc,id desc limit 101";
        string before = "";
        if (query.Before is not null)
        { before = " and (created_at,id)<(@before,@before_id)"; parameters.Add(("before", query.Before.Value.UtcDateTime)); parameters.Add(("before_id", query.BeforeId)); }
        string finding = problems is not null ? "case when object_kind='semantic_finding' then public.notification_finding_object(object_id) end" : "null::bigint";
        string source = query.Collapse || query.GroupId is not null ? "grouped" : "notification_outbox";
        string fields = JobFields + $",object_kind,object_severity,available_at,to_jsonb({source})->'severity_raised' as severity_raised";
        fields += $",to_jsonb({source})->>'rule_name' as rule_name,to_jsonb({source})->>'rule_stage' as rule_stage";
        fields += $",exists(select 1 from notification_subscriptions s where s.id=(to_jsonb({source})->>'rule_id')::uuid) as migrated";
        fields += $",(select a.finished_at from notification_attempts a where a.job_id={source}.id and a.state not in ('cancelled','dry_run') order by a.attempt desc limit 1) as last_attempt_at";
        if (query.ShowSystemStatus) fields += $",to_jsonb({source})->'system_status' as system_status,(select value from public.platform_settings where key='server.timezone') as server_zone";
        string pageSql = "select " + fields + "," + finding + " as finding_id from notification_outbox where " + where + before;
        if (query.Collapse || query.GroupId is not null)
        {
            parameters.Add(("match_findings", problems?.Fields("identity_basic", "technical") == true));
            parameters.Add(("domains", problems?.Scope("security.queue").Domains()));
            string grouped = "with filtered as (select j.*, " + finding + " as finding_id from notification_outbox j where " + where + """
                ), identities as materialized (
                  select f.id,f.rule_code
                  from (select distinct finding_id from filtered where finding_id is not null) j
                  join public.findings_active f on @match_findings and j.finding_id=f.id
                  where public.is_semantic_finding_published_v1(f.id)
                    and (f.rule_code<>'semantic.qw.file-acl-broad-write' or public.semantic_finding_in_domains_v265(f.id,null))
                    and (@domains::bigint[] is null or public.semantic_finding_in_domains_v265(f.id,@domains))
                ), grouped as (
                  select j.*,first_value(j.id) over journal as group_head,
                    count(*) over journal as occurrence_count,min(j.created_at) over journal as first_at
                  from filtered j
                  left join identities f on j.finding_id=f.id
                  left join public.semantic_security_scenarios s on f.id is not null and s.scenario_id=j.object_id
                  window journal as (partition by j.channel,j.object_kind,
                    case when nullif(btrim(s.strict_keys_json->>'entity'),'') is not null
                      then jsonb_build_array(f.rule_code,s.partition_key,s.strict_keys_json->>'entity')
                      else jsonb_build_array(j.object_id) end
                    order by j.created_at desc,j.id desc rows between unbounded preceding and unbounded following)
                )
                """;
            if (query.GroupId is { } groupId)
            {
                parameters.Add(("group_id", groupId));
                pageSql = grouped + " select " + fields + ",finding_id from grouped where group_head=(select group_head from grouped where id=@group_id)" + before;
            }
            else pageSql = grouped + " select " + fields + ",finding_id,occurrence_count,first_at from grouped where id=group_head" + before;
        }
        var items = await Rows(db, null, pageSql + pageOrder, ct, parameters.ToArray());
        bool more = items.Count > 100; if (more) items.RemoveAt(100);
        foreach (var item in items.OfType<JsonObject>())
        {
            var zone = StatusZone(item);
            if (item["system_status"] is JsonObject status)
            {
                try { item["problem_title"] = NotificationMessage.SystemHeadline(status, language, zone); }
                catch (Exception error) when (error is FormatException or JsonException or InvalidOperationException)
                {
                    // An unrecognized historical payload keeps its rule label.
                }
            }
            item.Remove("system_status");
        }
        if (problems is not null) await AttachProblemTitles(db, items, problems, language, ct);
        foreach (var item in items.OfType<JsonObject>()) item.Remove("severity_raised");
        var channels = await Rows(db, null, "select c.*, refusal.* from (" + ChannelStatus + """
            ) c left join lateral (
                select a.result_code as smtp_failure_code,a.finished_at as smtp_failure_at
                from notification_outbox j join notification_attempts a on a.job_id=j.id
                where c.kind='smtp' and j.channel='smtp' and a.state in ('retry','failed','blocked','delivery_unknown')
                order by a.finished_at desc,a.job_id desc,a.attempt desc limit 1
            ) refusal on true order by c.kind
            """, ct);
        return new JsonObject { ["channels"] = channels, ["subscriptions"] = await SubscriptionsAsync(ct), ["counts"] = counts,
            ["items"] = items, ["has_more"] = more, ["next_cursor"] = more ? query.Cursor(items[^1]!.AsObject()) : null,
            ["previous_login_at"] = since, ["can_configure"] = configure };
    }

    private static async Task AttachProblemTitles(NpgsqlConnection db, JsonArray items, ProblemAccess access, string language, CancellationToken ct)
    {
        var deliveries = items.OfType<JsonObject>().Where(row => ProblemJson.Long(row["finding_id"]) > 0)
            .ToLookup(row => ProblemJson.Long(row["finding_id"]));
        if (!deliveries.Any()) return;
        var findings = await Rows(db, null, """
            select f.id,f.rule_code,f.severity,left(f.actor,2048) as actor,left(f.target,2048) as target,
                   left(f.source,2048) as source,f.evidence_count,
                   (select facts from public.password_queue_presentation399(f.id,f.rule_code)) as presentation_facts
            from public.findings_active f
            where f.id=any(@ids) and public.is_semantic_finding_published_v1(f.id)
              and (f.rule_code<>'semantic.qw.file-acl-broad-write' or public.semantic_finding_in_domains_v265(f.id,null))
              and (@domains::bigint[] is null or public.semantic_finding_in_domains_v265(f.id,@domains))
            """, ct, ("ids", deliveries.Select(group => group.Key).ToArray()), ("domains", access.Scope("security.queue").Domains()));
        foreach (var finding in findings.OfType<JsonObject>())
            foreach (var delivery in deliveries[ProblemJson.Long(finding["id"])])
            {
                var view = (JsonObject)finding.DeepClone();
                view["severity_raised"] = delivery["severity_raised"]?.DeepClone();
                delivery["problem_title"] = NotificationMessage.ProblemHeadline(view, ProblemJson.Text(delivery["object_severity"]), access, language);
            }
    }
}
