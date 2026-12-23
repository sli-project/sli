using Microsoft.AspNetCore.Http;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Sli.Server.Infrastructure;
using Sli.Server.Tests.Agents;
using static Sli.Server.Ad.AdJson;
using Sli.Server.Ad;
using Sli.Server.Storage.EventReports;
using Xunit;

namespace Sli.Server.Tests.Ad;

public sealed class UsersActivityV2Tests
{
    static readonly IConfiguration Legacy = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?> { ["Sli:Storage:ShortEventReads"]="false" }).Build();
    static readonly DateTimeOffset At = Sli.Server.Storage.EventReports.EventReadService.ShortBoundary(null).AddDays(3);
    const string Sid = "S-1-5-21-100000001-200000002-300000003-1001";
    const string GroupSid = "S-1-5-21-100000001-200000002-300000003-2001";
    static CancellationToken Ct => TestContext.Current.CancellationToken;
    static JsonObject User() => Obj(new { id = "user:1", entityId = 1, displayName = "Synthetic account", samAccountName = "fixture", enabled = false });
    static JsonObject Current() => Obj(new { users = new[] { User() }, groups = new[] { Group() }, metadata = new { observed_at = Iso(At), watch_groups = new[] { Group() }, collection_status = "completed" } });
    static JsonObject Group() => Obj(new { id = "group:2", name = "Synthetic control group", watchGroup = true });
    static JsonObject Parameters() => Obj(new { period = new { from_utc = Iso(At), to_utc = Iso(At.AddDays(1)) } });
    static AdV2Request Request(string tab, JsonObject? p = null, long[]? domains = null) => new("ad.users.v2", "view", null, domains ?? [1], p ?? Parameters(), tab, null, false, 100, null, "UTC");
    static JsonObject Event(int id, int code, double minutes)
    {
        bool member = code is 4728 or 4729 or 4732 or 4733 or 4756 or 4757;
        return Obj(new { id, event_id = code, domain_id = 1, server_id = 7, time_created_utc = Iso(At.AddMinutes(minutes)),
            target_user_sid = member ? GroupSid : Sid, subject_user_sid = code == 6272 ? Sid : "S-1-5-21-100000001-200000002-300000003-3001",
            membership_member_sid = member ? Sid : null, normalized_event_id = $"00000000-0000-0000-0000-{id:000000000000}", processing_status = "normalized",
            semantic_type = code switch { 4624 => "authentication.session.created", 6272 => "remote_access.authentication.allowed", 4725 => "directory.account.disabled", 4722 => "directory.account.enabled", 4728 or 4732 or 4756 => "group.member.added", _ => "group.member.removed" },
            facts_json = member ? Obj(new { relation_member_sid = Sid, relation_group_sid = GroupSid }) : new JsonObject() });
    }
    static JsonObject Shape(IEnumerable<JsonObject> events, JsonObject? user = null, Dictionary<long, JsonObject>? candidates = null, int repeats = 1) =>
        AdUsersActivity.Shape(events, new() { [(1, Sid)] = user ?? User() }, new() { [(1, GroupSid)] = Group() }, candidates ?? [], 60, repeats);

    [Fact]
    public async Task DisabledAccountsAndRefusalsAreVisibleBeforeTheFirstSnapshot()
    {
        await using var fixture = new SqlPostgresFixture();
        await fixture.StartAsync(Ct, throughVersion: 435);
        await using var db = await fixture.Pg.OpenAsync(Ct);
        await using var seed = new NpgsqlCommand("""
            insert into servers(id,domain_id,hostname,fqdn,role)
            values(900001,1,'dc01','dc01.example.test','domain_controller'),
                  (900002,1,'dc02','dc02.example.test','domain_controller');
            select create_event_storage_partitions(@at::date,@at::date);
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select n,@at+seconds*interval '1 second',kind,1,
                   case when kind in (4720,4722,4725) then 'EXAMPLE\synthetic-admin' else sid end,
                   case when kind in (4720,4722,4725) then sid end,
                   ip,'dc01.example.test',
                   jsonb_build_object('$server_id',recorder,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing',
                      'LogonType','3','$principals',jsonb_strip_nulls(jsonb_build_object(
                        case when kind=6272 then 'SubjectUserSid' else 'TargetUserSid' end,sid,
                        case when kind=6272 then 'SubjectUserName' else 'TargetUserName' end,sam,
                        case when kind=6272 then 'SubjectDomainName' else 'TargetDomainName' end,
                        case when kind<>4776 then 'EXAMPLE' end))),
                   outcome::jsonb,'{}'
            from (values (1,1,4720,@sid,'synthetic-refused',null,'{}',900001),
                (2,2,4624,@sid,'synthetic-refused','192.0.2.1','{}',900001),
                (3,3,4725,@sid,'synthetic-refused',null,'{}',900001),
                (4,123,4776,null,'SYNTHETIC-REFUSED','192.0.2.2','{"Status":"0xC0000072"}',900001),
                (5,124,4768,null,'synthetic-refused','192.0.2.2','{"ResultCode":"0x12"}',900001),
                (6,125,4768,null,'synthetic-refused','192.0.2.2','{"ResultCode":"0x12"}',900001),
                (7,126,4625,'S-1-0-0','synthetic-refused','127.0.0.1','{"Status":"0xC000006E","SubStatus":"0xC0000072"}',900001),
                (8,4,4725,@sid2,'synthetic-success',null,'{}',900001),
                (9,5,4624,@sid2,'synthetic-success','192.0.2.3','{}',900002),
                (10,6,4725,@sid3,'synthetic-reenabled',null,'{}',900001),
                (11,7,4722,@sid3,'synthetic-reenabled',null,'{}',900001),
                (12,8,4725,@sid4,'synthetic-no-attempts',null,'{}',900001),
                (13,15,4769,null,'synthetic-success@example.test','192.0.2.3','{"Status":"0x0"}',900001),
                (14,16,4769,@sid2,'synthetic-success','192.0.2.3','{"Status":"0x7"}',900001),
                (15,17,6272,@sid2,'synthetic-success','192.0.2.3','{}',900001),
                (16,18,4624,@sid2,'synthetic-machine$','192.0.2.3','{}',900001))
                v(n,seconds,kind,sid,sam,ip,outcome,recorder);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            select event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields
            from event_hot where event_kind in (4722,4725) and domain_id=1
                and time_created_utc>=@at and time_created_utc<@at+interval '1 minute';
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            select (@at at time zone 'UTC')::date,sha256('synthetic-null-sid'::bytea),
                   event_kind,domain_id,actor,source,computer,method,outcome,1,time_created_utc,time_created_utc
            from event_hot where event_id=7 and time_created_utc=@at+interval '126 seconds';
            """,db);
        seed.Parameters.AddWithValue("at", At);
        seed.Parameters.AddWithValue("sid", Sid);
        seed.Parameters.AddWithValue("sid2", Sid[..^1] + "2");
        seed.Parameters.AddWithValue("sid3", Sid[..^1] + "3");
        seed.Parameters.AddWithValue("sid4", Sid[..^1] + "4");
        await seed.ExecuteNonQueryAsync(Ct);
        var config = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string,string?> { ["ConnectionStrings:Sli"] = fixture.Pg.ConnectionString }).Build();
        var store = new AdV2Store(new PostgresConnectionFactory(config), config);
        var request = Request("disabled_active");
        var result = await store.ReadAsync(request, _ => true, Ct);
        Assert.Equal("ok",result.Text("state"));
        var rows = result["collections"]!["disabled_active"]!.AsArray();
        Assert.Equal(new[] { "synthetic-success", "synthetic-refused", "synthetic-no-attempts" }, rows.Select(row => row.Text("sam")));
        Assert.Equal(3, rows[0].Int("successful_count"));
        Assert.Equal(0, rows[1].Int("successful_count"));
        Assert.Equal(4, rows[1].Int("refused_count"));
        Assert.Equal(Iso(At.AddSeconds(3)), rows[1].Text("disabled_at"));
        Assert.Equal(@"EXAMPLE\synthetic-admin", rows[1].Text("disabled_by"));
        Assert.Equal(Iso(At.AddSeconds(126)), rows[1].Text("last_attempt_at"));
        Assert.Equal("dc01.example.test", rows[1].Text("last_source"));
        Assert.Equal(0, rows[2].Int("refused_count"));
        Assert.Null(rows[2]!["last_attempt_at"]);

        request = request with { Action = "detail", Row = rows[1].Text("id"), Limit = 2 };
        var detail = await store.ReadAsync(request, _ => true, Ct);
        Assert.Equal(new long[] { 4625,4768 }, detail["items"]!.AsArray().Select(row => row.Int("event")));
        Assert.Equal("refused", detail["items"]![0].Text("outcome"));
        Assert.Equal("3", detail["items"]![0].Text("logon_type"));
        detail = await store.ReadAsync(request with { Cursor = detail.Text("next_cursor") }, _ => true, Ct);
        Assert.Equal(new long[] { 4768,4776 }, detail["items"]!.AsArray().Select(row => row.Int("event")));
        Assert.Equal("denied", (await store.ReadAsync(request, fields => !fields.Contains("security"), Ct)).Text("state"));

        await using var hotUnknown = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,source,computer,method,outcome,fields)
            values(90,@at+interval '3 minutes',4776,1,'synthetic-hot-unknown','192.0.2.4','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                '{"Status":"0xC0000072"}','{}');
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            select (@at at time zone 'UTC')::date,sha256('synthetic-hot-unknown'::bytea),
                   event_kind,domain_id,actor,source,computer,method,outcome,1,time_created_utc,time_created_utc
            from event_hot where event_id=90 and time_created_utc=@at+interval '3 minutes';
            """,db);
        hotUnknown.Parameters.AddWithValue("at",At);
        await hotUnknown.ExecuteNonQueryAsync(Ct);
        var search = Parameters();
        search["q"] = "synthetic-hot-unknown";
        result = await store.ReadAsync(Request("disabled_active", search), _ => true, Ct);
        var hotAccount = Assert.Single(result["collections"]!["disabled_active"]!.AsArray());
        Assert.Null(hotAccount!["disabled_at"]);
        Assert.Equal(1, hotAccount.Int("refused_count"));

        var coldDay = At.AddDays(-5);
        await using var cold = new NpgsqlCommand("""
            select create_event_storage_partitions((@day at time zone 'UTC')::date,( @day at time zone 'UTC')::date);
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,target,source,computer,method,outcome,fields)
            values(100,@day,4725,1,'EXAMPLE\synthetic-admin',@sid,null,'dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}','{}','{}');
            insert into event_cold_daily(day,grouping_key,event_kind,domain_id,actor,source,computer,method,outcome,event_count,first_seen_utc,last_seen_utc)
            select (@day at time zone 'UTC')::date,sha256(kind::text::bytea),kind,1,actor,
                '192.0.2.4','dc01.example.test',
                '{"$server_id":900001,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}',
                outcome::jsonb,event_count,@day+interval '2 hours',@day+interval '3 hours'
            from (values (4771,@sid,'{"Status":"0x12"}',2),
                         (4776,'synthetic-unknown-disable','{"Status":"0xC0000072"}',3)) a(kind,actor,outcome,event_count);
            """,db);
        cold.Parameters.AddWithValue("day",coldDay);
        cold.Parameters.AddWithValue("sid",Sid[..^1] + "5");
        await cold.ExecuteNonQueryAsync(Ct);
        var coldRequest = Request("disabled_active", Obj(new { period = new { from_utc = Iso(coldDay.AddHours(1)), to_utc = Iso(coldDay.AddDays(1)) } }));
        result = await store.ReadAsync(coldRequest, _ => true, Ct);
        rows = result["collections"]!["disabled_active"]!.AsArray();
        Assert.Equal(2, rows.Count);
        var known = Assert.Single(rows, row => row.Text("disabled_at") is not null);
        Assert.Equal(Iso(coldDay), known.Text("disabled_at"));
        Assert.Equal(2, known.Int("refused_count"));
        var unknown = Assert.Single(rows, row => row.Text("sam") == "synthetic-unknown-disable");
        Assert.Null(unknown!["disabled_at"]);
        Assert.Equal(3, unknown.Int("refused_count"));
    }

    [Theory]
    [InlineData(4728,4729)] [InlineData(4732,4733)] [InlineData(4756,4757)]
    public void MembershipFamiliesCountEpisodesAndActivityWithoutCountingReplay(int add,int remove)
    {
        var events = new[] { Event(1,add,1),Event(2,4624,2),Event(3,remove,3),Event(4,add,4),Event(5,remove,5) };
        var rows = Shape([..events,events[0]],repeats:2)["temporary_memberships"]!.AsArray();
        Assert.Equal(2,rows.Count); Assert.All(rows,r=>Assert.Equal(2,r.Int("repeats")));
        Assert.Equal("[2]", rows[0]!["activity_evidence"]!.ToJsonString()); Assert.Equal(2,rows[0].Int("interval_minutes"));
        var enriched = User(); enriched["temporaryMemberships"] = rows.DeepClone();
        var row = AdInventoryRows.User(enriched,Iso(At));
        Assert.Contains(row["reason_keys"]!.AsArray(),r=>r!.ToString()=="temporary_membership");
        var reason = Assert.Single(row["reasons"]!.AsArray(),r=>r!.Text("key")=="temporary_membership")!;
        Assert.Contains("не доказывают",reason.Text("limitation")); Assert.Equal("[[1,3],[4,5]]",reason["evidence"]!.ToJsonString());
        Assert.Empty(Shape(events,repeats:3)["temporary_memberships"]!.AsArray());
    }
    [Theory]
    [InlineData(4733,2,1,null)] [InlineData(4729,2,2,null)] [InlineData(4729,62,1,null)]
    [InlineData(4729,1,1,null)] [InlineData(4729,2,1,"S-1-5-32-555")]
    public void PairingNeverCrossesFamilyDomainWindowOrGroup(int remove,int minutes,int domain,string? sid)
    {
        var end=Event(2,remove,minutes);end["domain_id"]=domain;
        if(sid is not null){end["target_user_sid"]=sid;end["facts_json"]!["relation_group_sid"]=sid;}
        Assert.Empty(Shape([Event(1,4728,1),end])["temporary_memberships"]!.AsArray());
    }
    [Fact]
    public void MissingMemberIsCountedAsUnknown()
    {
        var unknown=Event(3,4728,2);unknown["membership_member_sid"]=null;unknown["facts_json"]=new JsonObject();
        Assert.Equal(1,Shape([unknown]).Int("unknown_identity_events"));
    }
    [Theory] [InlineData(false)] [InlineData(true)]
    public void AlternativeRemovalsOrCandidateEvidenceKeepIntervalAmbiguous(bool candidate)
    {
        var events=new List<JsonObject>{Event(1,4728,1),Event(2,4729,2)};
        if(!candidate)events.Add(Event(3,4729,3));
        var data=Shape(events,candidates:candidate?new(){[1]=Obj(new{candidate_id="00000000-0000-0000-0000-000000000001",evidence_count=3,confidence="medium"})}:null);
        var row=Assert.Single(data["temporary_memberships"]!.AsArray())!;
        Assert.Equal("ambiguous",row.Text("quality")); Assert.Null(row["interval_minutes"]);Assert.Null(row["removed_at"]);Assert.Null(row["activity_count"]);Assert.Empty(row["activity_evidence"]!.AsArray());
        Assert.Equal(candidate?"00000000-0000-0000-0000-000000000001":null,row.Text("candidate_id"));
    }
    static async Task Schema(NpgsqlConnection db)
    {
        await PostCollectionPostgres.Sql(db,"""
            create table entities_v2(id bigint,domain_id bigint);
            insert into entities_v2 values(1,1),(2,1);
            create table ad_context_entity_aliases(entity_id bigint,alias_type text,alias_value text);
            create table servers(id bigint,domain_id bigint,role text);
            insert into servers values(7,1,'domain_controller'),(8,2,'domain_controller');
            create table event_hot(event_id bigint,time_created_utc timestamptz,event_kind int,domain_id bigint,actor text,target text,source text,computer text,method jsonb,outcome jsonb,fields jsonb);
            create table event_cold_facts (like event_hot);
            alter table event_hot add column ad_user_logon_recorder435 bigint generated always as (
                case when event_kind=4624 and method->>'$channel'='Security'
                    and method->>'$provider'='Microsoft-Windows-Security-Auditing'
                then (method->>'$server_id')::bigint end) stored;
            create table event_cold_daily(day date,event_kind int,domain_id bigint,actor text,target text,source text,computer text,method jsonb,outcome jsonb,grouping_key bytea,event_count bigint,first_seen_utc timestamptz,last_seen_utc timestamptz);
            create table normalized_events(normalized_event_id uuid,source_event_id bigint,semantic_contract_version int,normalized_at timestamptz,processing_status text,semantic_type text,facts_json jsonb);
            create table semantic_correlation_candidates(candidate_id uuid,rule_id text,rule_version int,candidate_status text,window_start_utc timestamptz,last_matched_at timestamptz,evidence_count int,confidence text);
            create table semantic_correlation_candidate_evidence(candidate_id uuid,normalized_event_id uuid,evidence_order int);
            create table semantic_correlation_rules(rule_id text,rule_version int,lifecycle_status text);
            """,Ct);
        await using var seed=new NpgsqlCommand("insert into ad_context_entity_aliases values(1,'object_sid',$1),(2,'object_sid',$2)",db);
        seed.Parameters.AddWithValue(Sid);seed.Parameters.AddWithValue(GroupSid);await seed.ExecuteNonQueryAsync(Ct);
    }
    static async Task Seed(NpgsqlConnection db,params JsonObject[] events)
    {
        foreach(var e in events)
        {
            await using var command=new NpgsqlCommand("""
                insert into event_hot values(@id,@at,@code,@domain,
                    case when @code=4624 then @target else @subject end,@target,'192.0.2.10','dc01.example.test',
                    jsonb_build_object('$server_id',@server::bigint,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing'),
                    '{}'::jsonb,jsonb_build_object('MemberSid',@member::text));
                insert into normalized_events values(@normalized,@id,1,@at,@status,@semantic,@facts);
                """,db);
            object?[] values=[e.Int("id"),(int)e.Int("event_id"),e.Int("domain_id"),e.Int("server_id"),e.Time("time_created_utc"),e.Text("target_user_sid"),e.Text("subject_user_sid"),e.Text("membership_member_sid"),Guid.Parse(e.Text("normalized_event_id")!),e.Text("processing_status"),e.Text("semantic_type")];
            string[] names=["id","code","domain","server","at","target","subject","member","normalized","status","semantic"];
            for(int i=0;i<values.Length;i++)command.Parameters.Add(new(){ParameterName=names[i],Value=values[i]??DBNull.Value});
            command.Parameters.Add(new(){ParameterName="facts",Value=e["facts_json"]!.ToJsonString(),NpgsqlDbType=NpgsqlTypes.NpgsqlDbType.Jsonb});
            await command.ExecuteNonQueryAsync(Ct);
        }
    }
    [Fact]
    public async Task SourceQueryAppliesCodesHalfOpenPeriodAndDomainServerScope()
    {
        await using var pg=new PostCollectionPostgres(canonicalSchema:true);await pg.StartAsync(Ct);await using var db=await pg.OpenAsync(Ct);await Schema(db);
        var other=Event(3,4624,2);other["domain_id"]=2;other["server_id"]=8;
        await Seed(db,Event(1,4624,0),Event(2,6272,1),other,Event(4,4624,-1),Event(5,4624,1440),Event(6,4725,2));
        foreach(var(scope,expected)in new (long[]?,long[])[]{(null,[1,2,3]),([] ,[]),([1],[1,2]),([1,2],[1,2,3])})
        {
            var(sql,args)=AdUsersActivity.EventSql(scope,[4624,6272],new(At,At.AddDays(1)),Legacy);
            var rows=await AdJson.ReadAsync(db,sql,Ct,args);
            Assert.Equal(expected,rows.Select(r=>r.Int("id")));
            Assert.All(rows,r=>Assert.Null(r["processing_status"]));
            if(rows.Any(r=>r.Int("id")==1))Assert.Equal(Sid,rows.Single(r=>r.Int("id")==1).Text("target_user_sid"));
        }
    }

    [Fact]
    public async Task Account_scoped_activity_matches_the_unfiltered_reader()
    {
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(Ct);
        await using var db = await pg.OpenAsync(Ct);
        await Schema(db);
        var unresolved = Event(6, 4624, 6);
        unresolved["target_user_sid"] = Sid.ToLowerInvariant(); // Activity requires the exact alias.
        var wrongRecorder = Event(7, 4624, 7);
        wrongRecorder["server_id"] = 8;
        await Seed(db, Event(1, 4725, 1), Event(2, 4728, 2), Event(3, 4624, 3),
            Event(4, 4729, 4), Event(5, 4624, 5), unresolved, wrongRecorder);
        var period = new AdPeriod(At, At.AddDays(1));
        await using var tx = await db.BeginTransactionAsync(Ct);
        int[] codes = [4728, 4729, 4732, 4733, 4756, 4757, 4624, 6272];
        var events = await AdAccountEvents.ReadAsync(db, [1], codes, period, Ct, Legacy);
        var expected = Shape(events);
        var actual = await AdUsersActivity.LoadAsync(db, Current(), [1], Parameters(), Ct, Legacy);
        Assert.Equal(1, actual.Int("unknown_identity_events"));
        Assert.All(expected, field => Assert.True(JsonNode.DeepEquals(field.Value, actual[field.Key]), field.Key));
    }
    [Fact]
    public async Task UserCardCountsLogonsOnTheApplicationCalendarWithinTheDomain()
    {
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(Ct);
        await using var db = await pg.OpenAsync(Ct);
        await Schema(db);
        var today = new DateTimeOffset(DateTime.UtcNow.Date, TimeSpan.Zero);
        await using (var command = new NpgsqlCommand("""
            insert into event_hot
            select id, @stamp::timestamptz - interval '6 hours' + id * interval '1 minute',
                   code, domain_id, actor, target, 'test-ws', 'dc01.example.test',
                   jsonb_build_object('$server_id', server_id, '$channel', 'Security',
                                      '$provider', 'Microsoft-Windows-Security-Auditing', 'LogonType', '2'),
                   '{}'::jsonb, jsonb_build_object('MemberSid',member)
              from (values (1,4624,1,7,@sid,null,null), (2,4625,1,7,'test-user@example.test',null,null),
                           (3,4728,1,7,'admin@example.test','Test group',@sid),
                           (4,4738,1,7,@sid,'other@example.test',null),
                           (5,4624,2,8,@sid,null,null), (6,4738,1,7,'admin@example.test',@sid,null),
                           (7,4625,1,7,'test-user@other.example.test',null,null))
                   v(id,code,domain_id,server_id,actor,target,member);
            insert into event_cold_daily values(
                (@stamp::timestamptz at time zone 'UTC')::date-10,4624,1,@sid,null,'test-ws','dc01.example.test',
                jsonb_build_object('$server_id',7,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing','LogonType','2'),
                '{}'::jsonb,decode('01','hex'),3,@stamp::timestamptz-interval '10 days',@stamp::timestamptz-interval '10 days');
            insert into event_cold_daily values(
                (@stamp::timestamptz at time zone 'UTC')::date-11,4625,1,@sid,null,'test-ws','dc01.example.test',
                jsonb_build_object('$server_id',7,'$channel','Security','$provider','Microsoft-Windows-Security-Auditing','LogonType','2'),
                '{}'::jsonb,decode('02','hex'),4,@stamp::timestamptz-interval '11 days  -16 hours',
                @stamp::timestamptz-interval '11 days -18 hours');
            """, db))
        {
            command.Parameters.AddWithValue("stamp", today);
            command.Parameters.AddWithValue("sid", Sid);
            await command.ExecuteNonQueryAsync(Ct);
        }
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Sli:Storage:HotRetentionDays"] = "7" }).Build();
        var result = Assert.Single(await AdJson.ReadAsync(db,
            AdAccountEvents.Source(config) + AdUserCard.ActivitySql, Ct, new[] { 4624, 4625 }, today.AddDays(-30),
            today, 1L, Sid, new[] { "test-user@example.test" }, "Asia/Bangkok"));
        var page = Assert.Single(await AdJson.ReadAsync(db, AdUserCard.RecentSql(), Ct,
            new[] { 4624, 4625 }, today.AddDays(-30), today, 1L, Sid, new[] { "test-user@example.test" }, EventReadService.ShortBoundary(config)));
        Assert.True(JsonNode.DeepEquals(JsonNode.Parse(result.Text("timeline")!), JsonNode.Parse(page.Text("timeline")!)));
        var totals = JsonNode.Parse(result.Text("logon_totals")!)!;
        Assert.Equal(4, totals.Int("successes"));
        Assert.Equal(5, totals.Int("failures"));
        Assert.Null(totals["typical"]);
        var days = JsonNode.Parse(result.Text("logon_days")!)!.AsArray();
        Assert.Equal(1, days.Single(day => day.Text("day") == today.ToString("yyyy-MM-dd")).Int("successes"));
        Assert.Null(days.Single(day => day.Text("day") == today.AddDays(-11).ToString("yyyy-MM-dd"))!["failures"]);
        Assert.Null(days.Single(day => day.Text("day") == today.AddDays(-10).ToString("yyyy-MM-dd"))!["failures"]);
        var computers = JsonNode.Parse(result.Text("computers")!)!.AsArray();
        Assert.Equal(1, Assert.Single(computers).Int("id"));
        var timeline = JsonNode.Parse(result.Text("timeline")!)!.AsArray();
        Assert.Equal([1L, 2L], timeline.Where(row => row.Int("id") > 0).Select(row => row.Int("id")).Order());
    }

    [Fact]
    public async Task RecentTimelineMatchesFullPagesAcrossRetentionAndWindowEdges()
    {
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(Ct);
        await using var db = await pg.OpenAsync(Ct);
        await Schema(db);
        var boundary = EventReadService.ShortBoundary(null);
        var start = boundary.AddDays(-2).AddHours(1);
        var end = boundary.AddDays(1);
        const string alias = "fixture@example.test";
        async Task<JsonArray> Compare(DateTimeOffset from, DateTimeOffset to, int count)
        {
            async Task<JsonNode?> Read(string sql, object last)
            {
                var row = Assert.Single(await AdJson.ReadAsync(db, sql, Ct, new[] { 4624, 4625 },
                    from, to, 1L, Sid, new[] { alias, Sid.ToLowerInvariant() }, last));
                return JsonNode.Parse(row.Text("timeline") ?? "null");
            }
            var full = await Read(AdAccountEvents.Source(null) + AdUserCard.ActivitySql, "UTC");
            var recent = await Read(AdUserCard.RecentSql(), boundary);
            Assert.True(JsonNode.DeepEquals(full, recent));
            var rows = recent?.AsArray() ?? [];
            Assert.Equal(count, rows.Count);
            Assert.Equal(count, rows.Select(r => (r.Int("id"), r.Text("summary_key"))).Distinct().Count());
            return rows;
        }

        await using var seed = new NpgsqlCommand("""
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,target,source,method)
            select n,@boundary,case when n%2=0 then 4625 else 4624 end,1,
                   case when n%4=0 then upper(@alias) else @sid end,@sid,repeat('x',300),
                   '{"$server_id":7,"$channel":"Security","$provider":"Microsoft-Windows-Security-Auditing"}'
            from generate_series(@lo,@hi) n
            """, db);
        seed.Parameters.AddWithValue("boundary", boundary);
        seed.Parameters.AddWithValue("alias", alias);
        seed.Parameters.AddWithValue("sid", Sid);
        var lo = seed.Parameters.AddWithValue("lo", 1);
        var hi = seed.Parameters.AddWithValue("hi", 0);
        foreach (int n in new[] { 0, 1, 49, 50, 51 })
        {
            hi.Value = n;
            await seed.ExecuteNonQueryAsync(Ct);
            lo.Value = n + 1;
            var page = await Compare(start, end, Math.Min(n, 50));
            Assert.Equal(Enumerable.Range(1, n).Reverse().Take(50).Select(i => (long)i), page.Select(r => r.Int("id")));
            Assert.All(page, r => Assert.Equal(256, r.Text("source")!.Length));
        }

        await PostCollectionPostgres.Sql(db, """
            insert into event_cold_facts(event_id,time_created_utc,event_kind,domain_id,actor,method)
            select 100+event_id,time_created_utc - (event_id-1)*interval '1 hour',event_kind,domain_id,actor,method
            from event_hot where event_id in (1,2,4);
            insert into event_cold_daily(day,event_kind,domain_id,actor,method,grouping_key,event_count,first_seen_utc,last_seen_utc)
            select (time_created_utc at time zone 'UTC')::date-2,event_kind,domain_id,actor,method,
                   decode(key,'hex'),5,time_created_utc-interval '2 days'+a*interval '1 hour',
                   time_created_utc-interval '2 days'+b*interval '1 hour'
            from event_hot cross join (values ('01',0,2),('02',1,2),('03',2,3),('04',0,4)) v(key,a,b)
            where event_id=4;
            delete from event_hot where event_id>49;
            """, Ct);
        var mixed = await Compare(start, end, 50);
        Assert.Equal(102, mixed[49].Int("id"));
        await Compare(start, boundary, 6);
        var clipped = await Compare(start, start.AddHours(2), 3);
        Assert.Equal(new[] { "01", "02", "03" }, clipped.Select(r => r.Text("summary_key")));
        Assert.Null(clipped[0]!["event_count"]);
        Assert.Equal(5, clipped[1].Int("event_count"));
        Assert.Null(clipped[2]!["event_count"]);
        await PostCollectionPostgres.Sql(db, "delete from event_hot where event_id>1", Ct);
        await Compare(start, end, 7);
    }

    [Fact]
    public async Task RecentCardRequiresUniqueOwnedSidBothFieldsAndSecurityDc()
    {
        await using var pg = new PostCollectionPostgres(canonicalSchema: true);
        await pg.StartAsync(Ct);
        await using var db = await pg.OpenAsync(Ct);
        await Schema(db);
        await using var seed = new NpgsqlCommand("""
            insert into servers values(9,1,'workstation');
            insert into event_hot(event_id,time_created_utc,event_kind,domain_id,actor,method)
            select n,@at,4625,case when n=3 then 2 else 1 end,
                   case when n=1 then 'EXAMPLE.TEST'||chr(92)||'Fixture' else @sid end,
                   jsonb_build_object('$server_id',case n when 4 then 8 when 5 then 9 else 7 end,
                       '$channel',case when n=6 then 'System' else 'Security' end,
                       '$provider',case when n>=7 then 'other' else 'Microsoft-Windows-Security-Auditing' end)
            from generate_series(1,60) n
            """, db);
        seed.Parameters.AddWithValue("at", At);
        seed.Parameters.AddWithValue("sid", Sid);
        await seed.ExecuteNonQueryAsync(Ct);
        var request = Request("all") with { Row = "1" };
        request.Params["include_activity"] = "recent";
        var user = User();
        user["domainId"] = 1;
        user["userPrincipalName"] = @"EXAMPLE.TEST\Fixture";
        var users = new JsonArray(user);
        var source = new JsonObject { ["domain_id"] = 1, ["fqdn"] = "example.test",
            ["snapshot"] = new JsonObject { ["users"] = users } };
        async Task<JsonObject> Card(string denied = "")
        {
            var result = await AdUserCard.ReadAsync(db, request, [source], f => !f.Contains(denied), null, Ct);
            return result["items"]![0]!.AsObject();
        }
        Assert.False((await Card()).ContainsKey("timeline"));
        user["sid"] = Sid;
        foreach (var field in new[] { "security", "technical" })
            Assert.False((await Card(field)).ContainsKey("timeline"));
        user["domainId"] = 2;
        Assert.False((await Card()).ContainsKey("timeline"));
        user["domainId"] = 1;
        var timeline = (await Card())["timeline"]!.AsArray();
        Assert.Equal(new long[] { 2, 1 }, timeline.Select(r => r.Int("id")));
        Assert.Equal("fixture", timeline[0].Text("actor"));
        users.Add(Obj(new { entityId = 2, sid = Sid.ToLowerInvariant() }));
        Assert.False((await Card()).ContainsKey("timeline"));
    }

    [Fact]
    public void ImportantUsesTheScopedAccountChecksRoute()
    {
        var request = new Microsoft.AspNetCore.Http.DefaultHttpContext().Request;
        request.QueryString = new("?tab=checks&domain=1&entity_id=12&account_rows=yes&limit=25");
        var parsed = AdV2Endpoints.Parse(request, "ad.users.v2", "view", [1, 2]);
        Assert.Equal([1L], parsed.Domains);
        Assert.Equal(12L, parsed.Params.Int("entity_id"));
        Assert.True(AdReviewChecks.UsesAccountRows(parsed));

        request.RouteValues["row"] = "12";
        request.QueryString = new("?tab=all&domain=1&include_activity=recent");
        var card = AdV2Endpoints.Parse(request, "ad.users.v2", "detail", [1, 2]);
        Assert.Equal("12", card.Row);
        Assert.Equal([1L], card.Domains);
        Assert.Equal("recent", card.Params.Text("include_activity"));
        request.QueryString = new("?tab=all&domain=1&include_activity=unknown");
        Assert.Throws<AdInputException>(() => AdV2Endpoints.Parse(request, "ad.users.v2", "detail", [1, 2]));

        request.QueryString = new("?tab=all&domain=1&entity_id=12");
        Assert.Throws<AdInputException>(() => AdV2Endpoints.Parse(request, "ad.users.v2", "view", [1, 2]));
    }

    [Fact]
    public async Task LoaderDoesNotAttachLegacyCandidatesToShortEvents()
    {
        await using var pg=new PostCollectionPostgres(canonicalSchema:true);await pg.StartAsync(Ct);await using var db=await pg.OpenAsync(Ct);await Schema(db);await Seed(db,Event(1,4728,1),Event(2,4729,2));
        await using(var command=new NpgsqlCommand("""
            insert into semantic_correlation_candidates values('00000000-0000-0000-0000-000000000001',@chain,1,'matched',@at,@at,2,'medium');
            insert into semantic_correlation_candidate_evidence values('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000001',0),('00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',1);
            """,db)){command.Parameters.AddWithValue("chain",AdUsersActivity.Chain);command.Parameters.AddWithValue("at",At);await command.ExecuteNonQueryAsync(Ct);}
        await using var tx=await db.BeginTransactionAsync(Ct);
        async Task<JsonObject> Load()=>await AdUsersActivity.LoadAsync(db,Current(),[1],Parameters(),Ct,Legacy);
        var data=await Load();var row=Assert.Single(data["temporary_memberships"]!.AsArray())!;
        Assert.Null(row["candidate_id"]);Assert.Equal("partial",data.Text("state"));Assert.False(data["truncated"]!.GetValue<bool>());
        await PostCollectionPostgres.Sql(db,"insert into semantic_correlation_rules select rule_id,2,'shadow' from semantic_correlation_candidates",Ct);
        Assert.Null((await Load())["temporary_memberships"]![0]!["candidate_id"]);
        await PostCollectionPostgres.Sql(db,"delete from semantic_correlation_rules; insert into normalized_events select '00000000-0000-0000-0000-000000000102',2,2,normalized_at,processing_status,semantic_type,facts_json from normalized_events where source_event_id=2",Ct);
        Assert.Null((await Load())["temporary_memberships"]![0]!["candidate_id"]);
        await PostCollectionPostgres.Sql(db,"insert into entities_v2 values(3,1); insert into ad_context_entity_aliases select 3,alias_type,alias_value from ad_context_entity_aliases where entity_id=1",Ct);
        var current=Current();var duplicate=User();duplicate["entityId"]=3;current["users"]!.AsArray().Add(duplicate);
        Assert.Empty((await AdUsersActivity.LoadAsync(db,current,[1],Parameters(),Ct,Legacy))["temporary_memberships"]!.AsArray());
    }
    [Fact]
    public async Task EmptyScopeDoesNotOpenOrReadDatabase()
    {
        await using var closed=new NpgsqlConnection();
        var data=await AdUsersActivity.LoadAsync(closed,Current(),[],Parameters(),Ct);
        Assert.Empty(data["temporary_memberships"]!.AsArray());Assert.Equal("partial",data.Text("state"));
    }
    [Fact]
    public async Task TemporaryMembershipReportHandlesUnreadableSources()
    {
        await using var pg=new PostCollectionPostgres(canonicalSchema:true);await pg.StartAsync(Ct);await using var db=await pg.OpenAsync(Ct);await Schema(db);
        await Seed(db,Event(1,4728,1),Event(2,4624,2),Event(3,4729,3));
        await using var tx=await db.BeginTransactionAsync(Ct);
        var sources=new List<JsonObject>{new(){["snapshot"]=Current(),["domain_id"]=1,["observed_at_utc"]=Iso(At)}};
        var p=Parameters();p["group"]="group:2";
        var result=await AdUsersActivity.QueryAsync(db,Request("temporary_memberships",p),sources,_=>true,Ct,Legacy);
        Assert.Equal("partial",result.Text("state"));Assert.Equal("not_proven",result["coverage"].Text("completeness"));
        Assert.Equal(1,Assert.Single(result["collections"]!["temporary_memberships"]!.AsArray()).Int("activity_count"));
        Assert.Equal(1,result["metrics"]![0].Int("value"));Assert.Empty(result["items"]!.AsArray());
        Assert.Equal("denied",(await AdUsersActivity.QueryAsync(db,Request("temporary_memberships"),sources,fields=>!fields.Contains("privilege"),Ct)).Text("state"));
        await PostCollectionPostgres.Sql(db,"create role fixture_activity_reader; grant usage on schema public to fixture_activity_reader; grant select on entities_v2,ad_context_entity_aliases to fixture_activity_reader; set local role fixture_activity_reader",Ct);
        result=await AdUsersActivity.QueryAsync(db,Request("temporary_memberships"),sources,_=>true,Ct,Legacy);
        Assert.Equal("error",result.Text("state"));Assert.Empty(result["metrics"]!.AsArray());
        Assert.Equal("unavailable",result["coverage"].Text("state"));
        Assert.Contains(result["limitations"]!.AsArray(),n=>n.Text("code")=="activity_unavailable");
        Assert.Equal(1,(await AdJson.ReadAsync(db,"select 1 as alive",Ct))[0].Int("alive"));
    }
    [Fact]
    public async Task MainUserListLoadsTemporaryReasonAndFiltersWithoutChangingSavedSnapshot()
    {
        await using var pg=new PostCollectionPostgres(canonicalSchema:true);await pg.StartAsync(Ct);await using var db=await pg.OpenAsync(Ct);await Schema(db);
        await Seed(db,Event(1,4728,1),Event(2,4729,2),Event(3,4728,3),Event(4,4729,4));
        await PostCollectionPostgres.Sql(db,"""
            create table domains(id bigint,fqdn text);insert into domains values(1,'example.test');
            create table ad_snapshot_manifests(manifest_id uuid,domain_id bigint,coverage_state text,slot_start_utc timestamptz);
            insert into ad_snapshot_manifests values('00000000-0000-0000-0000-000000000001',1,'complete',now());
            create table ad_snapshot_manifest_sources(manifest_id uuid,family text,source_state text,observed_at_utc timestamptz,payload_sha256 bytea,source_id text);
            create table users_report_v2_snapshots(snapshot_id bigint,domain_id bigint,payload_json jsonb,payload_sha256 bytea,scope_json jsonb);
            create table platform_settings(key text,value text);
            """,Ct);
        var current=Current();
        await using(var seed=new NpgsqlCommand("""
            insert into users_report_v2_snapshots values(1,1,@payload,decode(@hash,'hex'),'{}');
            insert into ad_snapshot_manifest_sources values('00000000-0000-0000-0000-000000000001','users_v2','complete',now(),decode(@hash,'hex'),'1');
            """,db)){seed.Parameters.AddWithValue("payload",NpgsqlTypes.NpgsqlDbType.Jsonb,current.ToJsonString());seed.Parameters.AddWithValue("hash",AdJobPlugin.Digest(current));await seed.ExecuteNonQueryAsync(Ct);}
        var config=new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string,string?>{["ConnectionStrings:Sli"]=pg.ConnectionString,["Sli:Storage:ShortEventReads"]="false"}).Build();
        var store=new AdV2Store(new PostgresConnectionFactory(config),config);var p=Parameters();p["reason"]="temporary_membership";p["min_repeats"]=2;
        var result=await store.ReadAsync(Request("users",p),_=>true,Ct);
        var row=Assert.Single(result["items"]!.AsArray())!;Assert.Contains(row["reason_keys"]!.AsArray(),n=>n!.ToString()=="temporary_membership");Assert.Equal("partial",result.Text("state"));
        Assert.Null(current["users"]![0]!["temporaryMemberships"]);
        var stored=(await AdJson.ReadAsync(db,"select payload_json::text as payload from users_report_v2_snapshots",Ct))[0].Text("payload")!;
        Assert.Null(JsonNode.Parse(stored)!["users"]![0]!["temporaryMemberships"]);
        var activity=await store.ReadAsync(Request("temporary_memberships",p),_=>true,Ct);Assert.Equal(2,activity["collections"]!["temporary_memberships"]!.AsArray().Count);
    }
    [Theory]
    [InlineData("disabled_active")]
    [InlineData("temporary_memberships")]
    [InlineData("users")]
    public void ActivityParametersAndViewsAreAccepted(string tab)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = new("?tab=" + tab + "&max_minutes=60&min_repeats=2");
        Assert.Equal(tab, AdV2Endpoints.Parse(context.Request, "ad.users.v2", "view", [1]).Tab);
    }
    [Theory]
    [InlineData("max_minutes=1441")]
    [InlineData("min_repeats=101")]
    [InlineData("max_minutes=-1")]
    [InlineData("period=custom&from=2026-10-01T00:00:00Z&to=2026-11-02T00:00:00Z")]
    [InlineData("period=custom&from=2026-10-01T00:00:00Z&to=2026-10-01T00:00:00Z")]
    public void InvalidActivityWindowsAndThresholdsAreRejected(string query)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = new("?tab=disabled_active&" + query);
        Assert.Throws<AdInputException>(() => AdV2Endpoints.Parse(context.Request, "ad.users.v2", "view", [1]));
    }
}
