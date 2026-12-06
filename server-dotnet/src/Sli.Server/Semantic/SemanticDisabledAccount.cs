using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Sli.Server.Agents.Registry;

namespace Sli.Server.Semantic;

internal sealed partial class SemanticProduction
{
    private const string DisabledAccountRule = "qw.disabled-account-logon";
    private const string DisabledAccountContext = "disabled_account_context";

    private sealed record DisabledLogon(long Id, int Kind, DateTimeOffset At, string Hash,
        string Name, string Domain, string Sid, string DcDomain, string Source);

    internal static async Task<int> DisabledAccount(ISemanticSession session, JsonObject scope, CancellationToken ct, string? registeredHost = null)
    {
        if (!await AdmitDefault(session, Definition(DisabledAccountRule, scope), ct)) return 0;
        var rows = await session.QueryAsync("select * from public.read_default_password_events($1::jsonb)", ct, scope);
        var now = DateTimeOffset.UtcNow;
        var events = ReadDisabledLogons(scope, rows, now, registeredHost);
        if (events.Length == 0) return 0;

        // Reuse the admitted directory reader for this DC's domain. A source
        // may have live events before its first complete directory snapshot.
        var accounts = await session.QueryAsync("""
            with domain as (
                select case when count(distinct domain_id)=1 then min(domain_id) end as id
                from public.semantic_event_source355
                where id=any($1) and source_origin-'agent_id'-'log_source_id'=$2::jsonb
            ), admitted as materialized (
                select jsonb_build_object('installation_id',$2::jsonb->>'installation_id',
                    'plugin_id','sli.ad-snapshot','source_instance_id','domain:'||id,
                    'source_generation','directory-v1','collection_scope_id','') as scope
                from domain where id is not null and public.finding_evidence_scope_allowed(
                    ($2::jsonb->>'installation_id')::uuid,'sli.ad-snapshot','domain:'||id,
                    'directory-v1','','ad_directory_observation')
            )
            select r.attributes_json#>>'{attributes,sam_account_name}' as name,
                   r.attributes_json#>>'{identity,object_sid}' as sid,
                   r.attributes_json#>>'{attributes,display_name}' as display_name,
                   r.attributes_json#>>'{attributes,distinguished_name}' as dn
            from admitted a cross join lateral public.read_identity_attack_snapshot_v301(a.scope,null) r
            where lower(r.attributes_json#>>'{attributes,sam_account_name}')=any($3)
               or r.attributes_json#>>'{identity,object_sid}'=any($4)
            """, ct, events.Select(e => e.Id).ToArray(), scope,
            events.Select(e => e.Name.ToLowerInvariant()).Distinct().ToArray(),
            events.Select(e => e.Sid).Where(sid => sid.Length > 0).Distinct().ToArray());
        int jobs = 0;
        foreach (var signal in BuildDisabledAccountSignals(scope, events, now, accounts))
            jobs += await EnqueueQW(session, signal, ct);
        return jobs;
    }

    internal static IEnumerable<JsonObject> DisabledAccountSignals(JsonObject scope, IEnumerable<JsonNode?> rows, DateTimeOffset now,
        JsonArray? accounts = null) => BuildDisabledAccountSignals(scope, ReadDisabledLogons(scope, rows, now, null), now, accounts ?? []);

    private static DisabledLogon[] ReadDisabledLogons(JsonObject scope, IEnumerable<JsonNode?> rows, DateTimeOffset now, string? registeredHost)
    {
        List<DisabledLogon> events = [];
        int scanned = 0;
        string registered = DisabledText(registeredHost).TrimEnd('.');
        string registeredShort = FoldDisabled(registered.Split('.')[0]);
        foreach (var row in rows)
        {
            if (++scanned > 10000) throw new InvalidDataException("password_window_truncated");
            int kind = (int)row.Number("event_id");
            if (kind is not (4625 or 4776)) continue;
            long id = row.Number("source_event_id");
            string payload = row.Text("source_xml")!;
            var compact = payload.StartsWith('{') ? Detections.DetectionNative.ShortDocument(Password.PasswordScope.Read(scope),
                id, kind, SigmaProjection.At(row!, "occurred_at_utc"), payload) : null;
            var xml = compact is null ? SigmaEvent.Map(payload) : null;
            var at = xml?.At ?? SigmaProjection.At(compact!, "occurred_at_utc");
            var fields = xml?.Fields ?? compact!["fields"]!.AsObject();
            if (at > now || !DisabledStatus(fields.Text("Status")) && !DisabledStatus(fields.Text("SubStatus"))) continue;
            string name = DisabledText(fields.Text("TargetUserName"));
            string domain = DisabledText(fields.Text("TargetDomainName")).TrimEnd('.');
            int slash = name.IndexOf('\\');
            if (slash > 0 && domain.Length == 0) domain = name[..slash];
            if (slash > 0) name = DisabledText(name[(slash + 1)..]);
            if (name.Length == 0) continue;
            string dc = DisabledText(xml?.Computer ?? compact.Text("computer")).TrimEnd('.');
            if (dc.Length == 0 || !dc.Contains('.') && FoldDisabled(dc) == registeredShort) dc = registered;
            int dot = dc.IndexOf('.');
            string dcDomain = dot >= 0 ? dc[(dot + 1)..] : "";
            string dcName = dot >= 0 ? dc[..dot] : dc;
            string host = DisabledText(fields.Text("WorkstationName")).TrimStart('\\').TrimEnd('.');
            if (host.Length == 0) host = DisabledText(fields.Text("Workstation")).TrimStart('\\').TrimEnd('.');
            string address = DisabledText(fields.Text("IpAddress"));
            if (Password.PasswordNative.StrictIp(address, out var ip, out var zone))
            {
                if (ip!.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                if (IPAddress.IsLoopback(ip)) host = dcName;
                else if (host.Length == 0 && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any))
                    host = Password.PasswordNative.CanonicalAddress(ip) + (zone is null ? "" : "%" + zone);
            }
            if (host.Length > 0 && (FoldDisabled(host) == FoldDisabled(dc) || FoldDisabled(host) == FoldDisabled(dcName))) host = dcName;
            events.Add(new(id, kind, at, row.Text("sha256")!, name, domain, DisabledSid(fields.Text("TargetUserSid")), dcDomain, host));
        }
        return events.DistinctBy(e => e.Id).ToArray();
    }

    private static IEnumerable<JsonObject> BuildDisabledAccountSignals(JsonObject scope, DisabledLogon[] events,
        DateTimeOffset now, JsonArray accounts)
    {
        var definition = Definition(DisabledAccountRule, scope);
        var directory = accounts.ToLookup(a => FoldDisabled(a.Text("name") ?? ""));
        var resolved = new List<(DisabledLogon Event, string Sid, string Realm, JsonNode? Account)>();
        foreach (var named in events.GroupBy(e => FoldDisabled(e.Name)))
        {
            var directoryAccount = directory[named.Key].DistinctBy(a => a.Text("sid")).Take(2).ToArray();
            var account = directoryAccount.Length == 1 ? directoryAccount[0] : null;
            string accountSid = DisabledSid(account.Text("sid"));
            string accountDns = string.Join('.', Regex.Matches(account.Text("dn") ?? "",
                @"(?:^|(?<!\\),)DC=([a-z0-9-]+)(?=,|$)", RegexOptions.IgnoreCase)
                .Select(match => match.Groups[1].Value));
            string LocalDns(DisabledLogon e) => FoldDisabled(e.DcDomain.Length > 0 ? e.DcDomain : accountDns);
            var explicitDomains = named.Where(e => e.Domain.Length > 0).Select(e => e.Domain)
                .DistinctBy(FoldDisabled).Take(2).ToArray();
            var domainless = named.Where(e => e.Kind == 4776 && e.Domain.Length == 0 && e.Source.Length > 0)
                .Select(e => (e.At.ToUnixTimeSeconds(), FoldDisabled(e.Source))).ToHashSet();
            string Realm(DisabledLogon e)
            {
                string dns = LocalDns(e), realm = FoldDisabled(e.Domain);
                if (realm.Length == 0) return dns.Length > 0 ? dns : explicitDomains.Length == 1 ? FoldDisabled(explicitDomains[0]) : "";
                if (dns.Length > 0 && (realm == dns.Split('.')[0] || e.Sid.Length > 0 && e.Sid == accountSid ||
                    !realm.Contains('.') && e.Source.Length > 0 && domainless.Contains((e.At.ToUnixTimeSeconds(), FoldDisabled(e.Source))))) return dns;
                return realm;
            }
            foreach (var qualified in named.GroupBy(Realm))
            {
                var sids = qualified.Select(e => e.Sid).Where(s => s.Length > 0).Distinct().Take(2).ToArray();
                string inferred = sids.Length == 1 ? sids[0] :
                    sids.Length == 0 && qualified.Any(e => qualified.Key == LocalDns(e)) ? accountSid : "";
                foreach (var e in qualified)
                {
                    string sid = e.Sid.Length > 0 ? e.Sid : inferred;
                    resolved.Add((e, sid, qualified.Key, sid.Length > 0 && sid == accountSid ? account : null));
                }
            }
        }

        foreach (var group in resolved.GroupBy(e => (
            Entity: Digest(e.Sid.Length == 0 ? new JsonArray("name", e.Realm, FoldDisabled(e.Event.Name)) : new JsonArray("sid", e.Sid)),
            Bucket: e.Event.At.ToUnixTimeSeconds() / 300)))
        {
            var ordered = group.OrderBy(e => e.Event.Id).ToArray();
            var label = ordered.OrderByDescending(e => e.Account is not null)
                .ThenByDescending(e => e.Event.Domain.Length > 0 && !e.Event.Domain.Contains('.'))
                .ThenByDescending(e => e.Event.Domain.Length > 0).First();
            string domain = label.Event.Domain.Length > 0 ? label.Event.Domain : label.Realm;
            string name = label.Account.Text("name") ?? label.Event.Name;
            string target = domain.Length == 0 ? name : $"{domain}\\{name}";
            string displayName = DisabledText(label.Account.Text("display_name"));
            if (displayName.Length > 0 && FoldDisabled(displayName) != FoldDisabled(name)) target += $" ({displayName})";
            var at = ordered.Max(e => e.Event.At);
            string episode = Digest(new JsonArray(DisabledAccountRule, group.Key.Entity, group.Key.Bucket));
            foreach (var batch in ordered.Chunk(256))
            {
                var members = batch.Select(e => e.Event).ToArray();
                var refs = SemanticJson.Array(members.Select(e => Reference(scope, "core_event",
                    e.Id.ToString(CultureInfo.InvariantCulture), e.Hash)));
                var facts = new JsonObject { ["target"] = target, ["source"] = DisabledSources(members.Select(e => e.Source)),
                    ["display_name_known"] = displayName.Length > 0,
                    ["sid_identity"] = label.Sid.Length > 0,
                    ["events"] = SemanticJson.Array(members.Select(e => new JsonObject {
                        ["id"] = e.Id.ToString(CultureInfo.InvariantCulture), ["kind"] = e.Kind,
                        ["second"] = e.At.ToUnixTimeSeconds(), ["source"] = e.Source
                    })) };
                yield return Signal(definition, group.Key.Entity, episode, at, now, refs,
                    contextKey: DisabledAccountContext, context: facts, total: ordered.Length);
            }
        }
    }

    private static string? DisabledSources(IEnumerable<string> sources)
    {
        int length = 0;
        string result = string.Join(", ", sources.Where(s => s.Length > 0).DistinctBy(FoldDisabled)
            .OrderBy(FoldDisabled, StringComparer.Ordinal).TakeWhile(s => (length += s.Length + 2) <= 2050));
        return result.Length == 0 ? null : result;
    }

    internal static int DisabledAttemptCount(IEnumerable<JsonNode?> events) => events.DistinctBy(e => e.Text("id"))
        .GroupBy(e => (Second: e.Number("second"), Source: FoldDisabled(e.Text("source") ?? "")))
        .Sum(group => group.Key.Source.Length == 0 ? group.Count() :
            Math.Max(group.Count(e => e.Number("kind") == 4625), group.Count(e => e.Number("kind") == 4776)));

    private static void VerifyDisabledContext(JsonObject document, JsonArray refs, JsonObject context)
    {
        var bucket = SigmaProjection.At(document, "occurred_at_utc").ToUnixTimeSeconds() / 300;
        if (document.Text("rule_id") != DisabledAccountRule || context.Text("target") is not { Length: > 0 and <= 772 } ||
            context["sid_identity"] is not JsonValue sidIdentity || !sidIdentity.TryGetValue<bool>(out _) ||
            context["display_name_known"] is not JsonValue named || !named.TryGetValue<bool>(out _) ||
            context["events"] is not JsonArray events || events.Count != refs.Count ||
            refs.Any(r => r.Text("storage_kind") != "core_event") ||
            !events.Select(e => e.Text("id")).Order(StringComparer.Ordinal)
                .SequenceEqual(refs.Select(r => r.Text("native_id")).Order(StringComparer.Ordinal)) ||
            events.Any(e => e.Number("kind") is not (4625 or 4776) || e?["second"] is null || e.Number("second") / 300 != bucket ||
                e.Text("source") is not { Length: <= 256 }) ||
            context.Text("source") != DisabledSources(events.Select(e => e.Text("source")!)) ||
            document.Text("episode_key") != Digest(new JsonArray(DisabledAccountRule, document.Text("entity_key"), bucket)))
            throw new InvalidDataException("disabled_account_context_invalid");
    }

    private static async Task<(string? Target, string? Source, int? Attempts)> DisabledFindingFacts(
        ISemanticSession session, Guid scenario, CancellationToken ct)
    {
        var rows = await session.QueryAsync("""
            select q.document_json->'disabled_account_context' as facts
            from public.semantic_scenario_steps s join public.semantic_qw_signals q on q.signal_id=s.qw_signal_id
            where s.scenario_id=$1 and q.document_json ? 'disabled_account_context'
            order by coalesce((q.document_json#>>'{disabled_account_context,display_name_known}')::boolean,false) desc,
                     s.occurred_at_utc desc,s.step_id
            """, ct, scenario);
        if (rows.Count == 0) return (null, null, null);
        var events = rows.SelectMany(row => row!["facts"]!["events"]!.AsArray()).ToArray();
        return (rows[0]!["facts"].Text("target"), DisabledSources(events.Select(e => e.Text("source")!)), DisabledAttemptCount(events));
    }

    private static async Task MergeDisabledDuplicates(ISemanticSession session, string partition, long bucket, CancellationToken ct)
    {
        // Close superseded rows only after the replacement has all of their exact
        // native references. Leave the rows, history, and originals available.
        await session.QueryAsync("""
            with published as materialized (
                select distinct f.id, coalesce((
                    select max(case when q.document_json#>>'{disabled_account_context,sid_identity}'='true' then 2 else 1 end)
                    from public.semantic_scenario_steps st
                    join public.semantic_qw_signals q on q.signal_id=st.qw_signal_id
                    where st.scenario_id=s.scenario_id and q.document_json ? 'disabled_account_context'
                ),0) as identity_rank
                from public.semantic_security_scenarios s join public.semantic_finding_publications p using(scenario_id)
                join public.findings f on f.id=p.finding_id
                where s.scenario_kind='qw.disabled-account-logon' and s.partition_key=$1
                  and f.rule_code='semantic.qw.disabled-account-logon' and f.status not in ('closed','false_positive')
                  and s.last_seen_utc>=to_timestamp($2::bigint*300) and s.last_seen_utc<to_timestamp(($2::bigint+1)*300)
            ), replacements as (
                select old.id,f.status as prior_status,min(new.id) as replacement
                from published old join public.findings f on f.id=old.id cross join published new
                where old.identity_rank<new.identity_rank
                  and exists (select 1 from public.finding_evidence_refs r where r.finding_id=old.id)
                  and not exists (
                      select 1 from public.finding_evidence_refs r where r.finding_id=old.id and not exists (
                          select 1 from public.finding_evidence_refs n where n.finding_id=new.id
                            and (n.installation_id,n.plugin_id,n.source_instance_id,n.source_generation,
                                 n.collection_scope_id,n.storage_kind,n.native_id,n.sha256)=
                                (r.installation_id,r.plugin_id,r.source_instance_id,r.source_generation,
                                 r.collection_scope_id,r.storage_kind,r.native_id,r.sha256)))
                group by old.id,f.status
            ), changed as (
                update public.findings f set status='closed',closed_at=now()::text,updated_at=now(),
                    status_reason='disabled_account_merged:'||r.replacement
                from replacements r where f.id=r.id and f.status=r.prior_status
                returning f.id,r.prior_status
            )
            insert into public.finding_status_history(finding_id,old_status,new_status,changed_by)
            select id,prior_status,'closed','semantic-worker' from changed
            """, ct, partition, bucket);
    }

    private static bool DisabledStatus(string? code) => code is not null && uint.TryParse(
        code.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? code[2..] : code,
        NumberStyles.HexNumber, CultureInfo.InvariantCulture, out uint status) && status == 0xc0000072;

    private static string DisabledText(string? value) => value?.Trim() is { Length: > 0 and <= 256 } text &&
        text is not ("-" or "—") && FoldDisabled(text) != "n/a" && !text.Any(char.IsControl) ? text : "";

    private static string FoldDisabled(string value) => UnicodeCaseFold.TrimAndFold(value);

    private static string DisabledSid(string? value) => value?.Trim().ToUpperInvariant() is { } sid &&
        Regex.IsMatch(sid, @"\AS-1-5-21(?:-[0-9]{1,10}){4}\z") ? sid : "";
}
