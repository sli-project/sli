using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Npgsql;
using Sli.Server.Agents.Registry;
using Sli.Server.Auth.Lifecycle.Security;
using Sli.Server.Semantic.Risk;

namespace Sli.Server.Semantic;

internal sealed record SemanticProposal(SemanticPolicy Policy, string SourceId, DateTimeOffset At, string Partition, JsonObject Strict, JsonObject Factors, Guid[] Evidence, JsonArray Native, JsonArray Coverage, string Conclusion = "observed")
{
    internal JsonObject? WorkstationFacts { get; init; }
    internal JsonObject? DcCatalogEvidence { get; init; }
    internal PendingTaskProof? TaskProof { get; init; }
    internal JsonObject? PasswordThresholdFacts { get; init; }
    internal JsonObject? PasswordSuccess { get; init; }
    internal string Contribution => HashText($"risk-policy:{Policy.Id}:{Policy.Version}:{Policy.Source}:{SourceId}");
    internal string Step => HashText($"policy-step:risk-policy:{Policy.Id}:{Policy.Version}:{Policy.Source}:{SourceId}");
    internal string Identity => SemanticJson.Hash(new JsonObject { ["scenario_kind"] = Policy.Kind, ["result_class"] = Policy.Result, ["partition_key"] = Partition, ["strict_keys"] = Strict.Copy(), ["merge_window_seconds"] = Policy.Window });
    internal static string HashText(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    internal object?[] SourceValues => [Policy.Source == "canonical_action" ? Guid.Parse(SourceId) : null, Policy.Source == "correlation_candidate" ? Guid.Parse(SourceId) : null, Policy.Source == "control_health" ? SourceId : null, Policy.Source == "detection_match" ? SourceId : null, Policy.Source == "qw_signal" ? SourceId : null];
}
internal sealed partial class SemanticProduction
{
    internal static int RiskBatchSize(int processingLimit) => Math.Min(processingLimit, 16);
    private readonly Dictionary<string, string?> riskRecoveryCursors = new(StringComparer.Ordinal);
    private const string PasswordThresholdSignal = """
        select 1 from public.semantic_qw_signals signal
        where signal.signal_id=job.qw_signal_id
          and (signal.document_json->>'rule_id' in ('qw.password-brute-force','qw.password-spray')
                and signal.document_json->'password_threshold_context' is not null
            or signal.document_json->>'rule_id'='qw.password-success'
                and signal.document_json->'password_success_context' is not null)
        """;
    private const string FreshPasswordThreshold = """
        coalesce(signal.document_json->>'processing_mode','live')='live'
        and (signal.document_json->>'occurred_at_utc')::timestamptz >= now()-interval '5 minutes'
        """;
    private const string FreshBetaDetection = """
        job.evaluation_mode='enabled' and job.evaluation_status in ('queued','failed','leased')
        and job.created_at >= now()-interval '5 minutes' and (
            job.source_kind='qw_signal' and exists (
                select 1 from public.semantic_qw_signals signal where signal.signal_id=job.qw_signal_id
                and (signal.document_json->>'rule_id' like 'qw.dc-%' or signal.document_json->>'rule_id' in ('qw.password-brute-force','qw.password-spray','qw.password-success',
                    'qw.disabled-account-logon','qw.privileged-group-addition','qw.kerberoasting','qw.asrep-roasting',
                    'qw.audit-disabled','qw.security-log-cleared'))
                and (signal.document_json->>'occurred_at_utc')::timestamptz >= now()-interval '5 minutes'
            )
            or job.source_kind='canonical_action' and exists (
                select 1 from public.canonical_actions action where action.canonical_action_id=job.canonical_action_id
                and (action.action_kind in ('scheduled_task.created','audit.policy.changed','eventlog.cleared')
                    or action.action_kind='service.installed' and job.policy_id='l1-dc-service-installed')
                and action.occurred_at_utc >= now()-interval '5 minutes'
            )
            or job.source_kind='detection_match' and job.policy_id like 'default:sigma:%' and exists (
                select 1 from public.semantic_detection_matches m where m.match_id=job.detection_match_id
                and m.rule_id in ('ffa6861c-4461-4f59-8a41-578c39f3f23e','89ca78fd-b37c-4310-b3d3-81a023f83936')
                and m.occurred_at_utc >= now()-interval '5 minutes'
            )
        )
        """;

    internal async Task<JsonObject> ProcessRisk(NpgsqlConnection db, CancellationToken ct, bool fileEpisodesOnly = false,
        bool freshPasswordsOnly = false, bool passwordHistoryOnly = false, bool backlogOnly = false, bool freshDetectionsOnly = false,
        bool dcCatalogOnly = false)
    {
        int queued = 0, claimed = 0, completed = 0, failed = 0, published = 0;
        var modes = development ? new JsonObject { ["test"] = 0, ["shadow"] = 0 } : new JsonObject { ["shadow"] = 0, ["enabled"] = 0 };
        if (!fileEpisodesOnly && !freshPasswordsOnly && !passwordHistoryOnly && !freshDetectionsOnly)
        {
            await using var tx = await db.BeginTransactionAsync(ct);
            var session = new SemanticSession(db, tx); int count = development ? limit : RiskBatchSize(limit);
            string[] executable = development ? ["test", "shadow"] : ["test", "shadow", "enabled"];
            var sources = await session.QueryAsync(SemanticProductionSql.Backlog0, ct, count, executable, executable, executable, count,
                riskRecoveryCursors.GetValueOrDefault("canonical_action"),
                riskRecoveryCursors.GetValueOrDefault("correlation_candidate"),
                riskRecoveryCursors.GetValueOrDefault("control_health"),
                riskRecoveryCursors.GetValueOrDefault("detection_match") ?? "",
                riskRecoveryCursors.GetValueOrDefault("qw_signal") ?? "");
            foreach (var source in sources)
                if (source.Text("source_id") is { } id)
                    queued += await EnqueueRiskSource(session, source.Text("source_kind")!, id, ct, development);
            await tx.CommitAsync(ct);
            foreach (var source in sources)
                if (source.Text("source_id") is null)
                    riskRecoveryCursors[source.Text("source_kind")!] = source.Text("next_id");
        }
        int maxJobs = development ? limit : passwordHistoryOnly ? Math.Min(limit, 128) : RiskBatchSize(limit);
        // Managed password v2 is leased exclusively by the existing exact-proof consumer.
        string filter = "not exists(select 1 from semantic_risk_policies password where password.policy_id=job.policy_id and password.policy_version=job.policy_version and password.source_kind='qw_signal' and password.definition_json#>'{source_selector,execution,rule_version}'>='2'::jsonb and password.definition_json#>>'{source_selector,rule_id}' in('qw.password-brute-force','qw.password-spray'))";
        if (development) filter += " and job.evaluation_mode in('test','shadow')";
        if (fileEpisodesOnly) filter += """

                and job.source_kind='qw_signal' and job.evaluation_mode='enabled'
                and exists(select 1 from semantic_risk_policies file
                    where file.policy_id=job.policy_id and file.policy_version=job.policy_version
                      and file.source_kind='qw_signal' and file.definition_json#>>'{source_selector,rule_id}'='qw.file-ransom')
                """;
        JsonArray? candidates = null;
        if (freshPasswordsOnly || passwordHistoryOnly || backlogOnly || freshDetectionsOnly)
        {
            string freshness = freshPasswordsOnly ? $" and ({FreshPasswordThreshold}) is true"
                : passwordHistoryOnly ? $" and ({FreshPasswordThreshold}) is not true" : "";
            string threshold = $"job.source_kind='qw_signal' and job.evaluation_mode='enabled' and exists({PasswordThresholdSignal}{freshness})";
            filter += freshDetectionsOnly ? $" and ({FreshBetaDetection})" : $" and {(backlogOnly ? "not " : "")}({threshold})";
            if (dcCatalogOnly)
                filter += " and job.source_kind='canonical_action' and job.policy_id in ('l1-dc-scheduled-task-created','l1-dc-service-installed')";
            // Both consumers use the same jobs and publication fingerprint. Keep fresh jobs
            // in their own batch until they age into backlog eligibility.
            if (backlogOnly) filter += $" and ({FreshBetaDetection}) is not true";
            // A shortlist pays the signal's RLS check once per candidate. A
            // job is still individually leased and rechecked before evaluation.
            static string ShortlistSql(string predicate) => SemanticProductionSql.RiskCandidates0.Replace(
                SemanticProductionSql.RiskRetryEligibility,
                $"({predicate}) and {SemanticProductionSql.RiskRetryEligibility}", StringComparison.Ordinal);
            await using var tx = await db.BeginTransactionAsync(ct);
            var session = new SemanticSession(db, tx);
            if ((freshDetectionsOnly || backlogOnly) && !dcCatalogOnly)
            {
                // Two reads keep mass folder-audit (4907) bursts behind other alarms
                // while preserving index order and reserving one slot when mass jobs wait.
                candidates = await session.QueryAsync(
                    ShortlistSql($"job.policy_id not like 'default:qw.dc-sacl-changed:%' and ({filter})"), ct, maxJobs);
                if (maxJobs > 0 && (candidates.Count < maxJobs || maxJobs > 1))
                {
                    int massLimit = Math.Max(1, maxJobs - candidates.Count);
                    var mass = await session.QueryAsync(
                        ShortlistSql($"job.policy_id like 'default:qw.dc-sacl-changed:%' and ({filter})"), ct, massLimit);
                    if (mass.Count > 0 && candidates.Count == maxJobs)
                        candidates.RemoveAt(candidates.Count - 1);
                    foreach (var item in mass)
                        candidates.Add(item?.DeepClone());
                }
            }
            else
            {
                candidates = await session.QueryAsync(ShortlistSql(filter), ct, maxJobs);
            }
            await tx.CommitAsync(ct);
        }
        string claim = (candidates is null ? SemanticProductionSql.RiskClaim0 : SemanticProductionSql.RiskClaimById)
            .Replace(SemanticProductionSql.RiskRetryEligibility,
                $"({filter}) and {SemanticProductionSql.RiskRetryEligibility}", StringComparison.Ordinal);
        bool recoverAgentEpisodes = !development && !fileEpisodesOnly && !freshPasswordsOnly
            && !passwordHistoryOnly && !freshDetectionsOnly && !dcCatalogOnly;
        int candidateIndex = 0;
        bool recoverTasks = recoverAgentEpisodes && await PendingTaskProof.Installed(db, ct);
        for (int i = 0; i < maxJobs; i++)
        {
            if (Stopping) break;
            ct.ThrowIfCancellationRequested(); JsonNode? job = null;
            await using (var tx = await db.BeginTransactionAsync(ct))
            {
                var session = new SemanticSession(db, tx);
                var leaseToken = Guid.NewGuid();
                if (recoverTasks)
                {
                    job = (await session.QueryAsync("select * from public.claim_dc_task600($1)", ct, leaseToken)).SingleOrDefault();
                    recoverTasks = job is not null;
                }
                if (job is null && recoverAgentEpisodes)
                {
                    var recovered = await session.QueryAsync("with leased as(" + SemanticProductionSql.RiskRecoverAgentEpisodes
                        + ") select * from leased", ct, 1, leaseToken, 300);
                    job = recovered.FirstOrDefault();
                    recoverAgentEpisodes = job is not null;
                }
                if (job is null && (candidates is null || candidateIndex < candidates.Count))
                {
                    object[] parameters = candidates is null ? [1, leaseToken, 300]
                        : [1, leaseToken, 300, Guid.Parse(candidates[candidateIndex++].Text("job_id")!)];
                    var rows = await session.QueryAsync("with leased as(" + claim + ") select * from leased", ct, parameters);
                    job = rows.FirstOrDefault();
                }
                await tx.CommitAsync(ct);
            }
            if (job is null)
            {
                if (candidates is null || candidateIndex >= candidates.Count) break;
                continue;
            }
            claimed++;
            if (freshPasswordsOnly || passwordHistoryOnly)
                SemanticWork.Progress(new JsonObject { ["cursor"] = new JsonObject { ["claimed"] = claimed, ["completed"] = completed },
                    ["heartbeat"] = SemanticJson.Stamp(DateTimeOffset.UtcNow) });
            try
            {
                await using var tx = await db.BeginTransactionAsync(ct); var session = new SemanticSession(db, tx);
                if (dcCatalogOnly) await session.ExecuteAsync("set local lock_timeout='1s'", ct);
                string sourceId = job.Text("source_reference")!;
                if (job.Text("policy_id")!.StartsWith(SigmaStarterPrefix, StringComparison.Ordinal)
                    && !await CanPublishSigmaStarter(session, sourceId, ct))
                {
                    await Complete(session, "semantic_risk_evaluation_jobs", "evaluation_status", job, ct);
                    await tx.CommitAsync(ct);
                    completed++;
                    continue;
                }
                var row = (await session.QueryAsync("select p.*,encode(p.definition_sha256,'hex') as definition_sha256,semantic_policy_mode_v160(p.policy_id,p.policy_version,p.lifecycle_status) as effective_mode from semantic_risk_policies p where p.policy_id=$1 and p.policy_version=$2 for share", ct, job.Text("policy_id"), (int)job.Number("policy_version"))).Single()!;
                var policy = SemanticPolicy.Compile(row); string evaluationMode = job.Text("evaluation_mode")!;
                if (development) RequireDevelopmentEvaluation(evaluationMode);
                if (row.Text("effective_mode") != evaluationMode || row.Text("source_kind") != job.Text("source_kind")) throw new InvalidOperationException("semantic_risk_admission_changed");
                if (evaluationMode == "enabled" && !(await session.QueryAsync("select enabled from semantic_policy_admission where policy_id=$1 and policy_version=$2", ct, policy.Id, policy.Version)).Single().Flag("enabled")) throw new InvalidOperationException("semantic_policy_admission_required");
                JsonObject? dcEvidence = null;
                if (policy.Source == "canonical_action" && policy.Id is ("l1-dc-scheduled-task-created" or "l1-dc-service-installed"))
                {
                    dcEvidence = (await session.QueryAsync("select public.read_dc_catalog_action401($1,$2,$3) as evidence", ct,
                        policy.Id, policy.Version, Guid.Parse(sourceId))).Single()?["evidence"] as JsonObject;
                    if (dcEvidence is null ||
                        dcEvidence.Flag("host_eligible") && policy.Id == "l1-dc-scheduled-task-created" &&
                        (dcEvidence.Text("name") ?? "").Trim().StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase) &&
                        (dcEvidence.Text("actor") ?? "").Trim().Equals((dcEvidence.Text("host") ?? "").Split('.')[0] + "$", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(dcEvidence.Text("host")))
                    {
                        await Complete(session, "semantic_risk_evaluation_jobs", "evaluation_status", job, ct);
                        await tx.CommitAsync(ct);
                        completed++;
                        continue;
                    }
                    if (!dcEvidence.Flag("host_eligible"))
                        throw new InvalidOperationException("dc_catalog_host_not_eligible");
                }
                if (policy.Source == "canonical_action" && policy.Selector == "audit.policy.changed"
                    && await SkipAuditChange(session, Guid.Parse(sourceId), ct))
                {
                    await Complete(session, "semantic_risk_evaluation_jobs", "evaluation_status", job, ct);
                    await tx.CommitAsync(ct);
                    completed++;
                    continue;
                }
                var proposal = await Proposal(session, policy, sourceId, evaluationMode, ct, dcEvidence, job);
                var snapshot = await Completeness(session, proposal, ct);
                string conclusion = ResolveConclusionState(proposal.Conclusion, snapshot);
                Guid? scenario = null; JsonObject? persisted = null;
                var assessment = PasswordRiskProposal.Assess(proposal.Policy.Raw, proposal.Policy.Points, proposal.Policy.Hard, proposal.Policy.Risk, proposal.Factors, CoverageStatus(proposal.Coverage));
                if (evaluationMode != "test" && (policy.Source is not ("detection_match" or "qw_signal") || evaluationMode == "enabled") && (policy.Source != "qw_signal" || proposal.Conclusion == "observed"))
                {
                    persisted = await PersistProposal(session, proposal, ct); scenario = Guid.Parse(persisted.Text("scenario_id")!);
                    assessment = new(persisted["raw_score"]!.GetValue<decimal>(), (int)persisted.Number("display_score"), persisted.Text("risk_class")!, persisted.Flag("hard_critical"), persisted.Text("confidence")!, (int)persisted.Number("confidence_score"), persisted["confidence_factors_json"]!.AsObject(), persisted.Text("coverage_status")!);
                }
                await session.QueryAsync("insert into semantic_risk_evaluation_results(job_id,scenario_id,evaluation_mode,risk_class,raw_score,display_score,hard_critical,confidence,confidence_score,coverage_status,evaluation_ms,conclusion_state,completeness_snapshot_json) values($1,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10,0,$11,$12) on conflict(job_id) do nothing", ct,
                    Guid.Parse(job.Text("job_id")!), scenario, evaluationMode, assessment.Risk, assessment.Raw, assessment.Display, assessment.HardCritical, assessment.Confidence, assessment.Score, assessment.Coverage, conclusion, snapshot);
                bool created = false;
                if (!development && evaluationMode == "enabled" && persisted is not null && persisted.Text("evidence_state") != "evidence_pending" && proposal.Conclusion == "observed") created = await PublishFinding(session, proposal, persisted, Guid.Parse(job.Text("job_id")!), ct);
                if (created && policy.Id.StartsWith(SigmaStarterPrefix, StringComparison.Ordinal))
                    await session.QueryAsync("select public.apply_sigma_repeats433($1,0)", ct, sourceId);
                await Complete(session, "semantic_risk_evaluation_jobs", "evaluation_status", job, ct); await tx.CommitAsync(ct); completed++; if (created) published++;
                modes[evaluationMode] = modes.Number(evaluationMode) + 1;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception error) { await Fail(db, "semantic_risk_evaluation_jobs", "evaluation_status", job, ct, error, SemanticProcessingStep.Risk); failed++; }
        }
        return new JsonObject { ["queued"] = queued, ["claimed"] = claimed, ["completed"] = completed, ["failed"] = failed, ["published"] = published, ["modes"] = modes };
    }
    internal static void RequireDevelopmentEvaluation(string mode)
    {
        if (mode is not ("test" or "shadow")) throw new InvalidOperationException("semantic_development_scope_required");
    }
    private static async Task<bool> SkipAuditChange(ISemanticSession session, Guid action, CancellationToken ct)
    {
        bool available = (await session.QueryAsync("""
            select to_regprocedure('public.audit_removed723(bigint,timestamptz)') is not null as available
            """, ct)).Single().Flag("available");
        string removed = available ? "or public.audit_removed723(event.source_event_id,event.occurred_at_utc)" : "";
        return (await session.QueryAsync($"""
            select count(*)>0 and bool_and(event.semantic_type='audit.policy.changed'
                and (public.sli_audit_apply421(event.source_event_id,event.occurred_at_utc) is not null {removed})) as maintenance
            from public.canonical_action_evidence link join public.normalized_events event using(normalized_event_id)
            where link.canonical_action_id=$1
            """, ct, action)).Single().Flag("maintenance");
    }

    internal static async Task<int> EnqueueRiskSource(ISemanticSession session, string kind, string id, CancellationToken ct, bool development = false)
    {
        string sql = kind switch
        {
            "canonical_action" => "select action_kind as selector from canonical_actions where canonical_action_id=$1::uuid and action_status not in('contradicted','superseded','quarantined')",
            "correlation_candidate" => "select relation_kind as selector from semantic_correlation_candidates where candidate_id=$1::uuid and candidate_status='matched'",
            "control_health" => "select control_id as selector from semantic_control_health_observations where observation_id=$1::uuid",
            "detection_match" => "select rule_id as selector,evaluation_mode,document_json from semantic_detection_matches where match_id=$1",
            "qw_signal" => "select document_json->>'rule_id' as selector,evaluation_mode,document_json from semantic_qw_signals where signal_id=$1",
            _ => throw new InvalidDataException("semantic_source_kind_invalid")
        };
        var source = (await session.QueryAsync(sql, ct, id)).Single(); if (source is null) return 0;
        var policies = await session.QueryAsync("select p.*,encode(p.definition_sha256,'hex') as definition_sha256,semantic_policy_mode_v160(p.policy_id,p.policy_version,p.lifecycle_status) as effective_mode from semantic_risk_policy_subscriptions s join semantic_risk_policies p on p.policy_id=s.policy_id and p.policy_version=s.policy_version and p.definition_sha256=s.definition_sha256 where s.source_kind=$1 and s.selector_value=$2 and semantic_policy_mode_v160(p.policy_id,p.policy_version,p.lifecycle_status) in('test','shadow','enabled') and(semantic_policy_mode_v160(p.policy_id,p.policy_version,p.lifecycle_status)<>'enabled' or exists(select 1 from semantic_policy_admission a where a.policy_id=p.policy_id and a.policy_version=p.policy_version and a.enabled is true)) order by p.policy_id,p.policy_version", ct, kind, source.Text("selector"));
        int count = 0;
        foreach (var row in policies)
        {
            string evaluationMode = row.Text("effective_mode")!;
            if (development && evaluationMode is not ("test" or "shadow")) continue;
            var policy = SemanticPolicy.Compile(row!);
            if (kind is "detection_match" or "qw_signal")
            {
                var execution = NativeExecution(source!["document_json"]!.AsObject(), kind); if (source.Text("evaluation_mode") != evaluationMode || !JsonNode.DeepEquals(execution, policy.Definition["source_selector"]!["execution"]) || kind == "qw_signal" && source["document_json"].Number("policy_revision") != policy.Version) continue;
            }
            string hash = Password.PasswordJson.Hash(new JsonObject { ["policy_id"] = policy.Id, ["policy_version"] = policy.Version, ["policy_sha256"] = policy.Sha, ["source_kind"] = kind, ["source_id"] = id, ["evaluation_mode"] = evaluationMode });
            Guid job = AuthAudit.Uuid5("adlog:risk-evaluation:" + hash);
            await session.QueryAsync("insert into semantic_risk_evaluation_jobs(job_id,policy_id,policy_version,source_kind,canonical_action_id,correlation_candidate_id,control_health_id,source_reference,evaluation_mode,idempotency_key,detection_match_id,qw_signal_id) values($1,$2,$3,$4,$5::uuid,$6::uuid,$7::uuid,$8,$9,$10,$11,$12) on conflict(idempotency_key) do nothing", ct,
                job, policy.Id, policy.Version, kind, kind == "canonical_action" ? Guid.Parse(id) : null, kind == "correlation_candidate" ? Guid.Parse(id) : null, kind == "control_health" ? Guid.Parse(id) : null, id, evaluationMode, Convert.FromHexString(hash), kind == "detection_match" ? id : null, kind == "qw_signal" ? id : null);
            var stored = (await session.QueryAsync("select job_id from semantic_risk_evaluation_jobs where idempotency_key=$1", ct, Convert.FromHexString(hash))).Single(); if (stored.Text("job_id") != job.ToString()) throw new InvalidDataException("semantic_risk_job_replay_conflict"); count++;
        }
        return count;
    }
    private static JsonObject NativeExecution(JsonObject document, string kind)
    {
        var pin = new JsonObject { ["version"] = kind == "detection_match" ? "sli.sigma.execution.v1" : "sli.qw.execution.v1" };
        foreach (string key in kind == "detection_match" ? new[] { "rule_id", "rule_sha256", "manifest_sha256", "compiler_version", "mapping_version", "overlay_sha256" } : new[] { "kind", "rule_id", "rule_version", "rule_sha256" }) pin[key] = document[key].Copy();
        pin["scope"] = kind == "detection_match" ? document["evidence"]!["scope"].Copy() : document["evidence_refs"]![0]!["scope"].Copy();
        if (document["acl_context"] is not null) { pin.Remove("scope"); pin["version"] = "sli.qw.file-acl-execution.v1"; pin["resource"] = document["acl_context"]!["resource"].Copy(); }
        return pin;
    }
    internal static async Task<SemanticProposal> Proposal(ISemanticSession session, SemanticPolicy policy, string id, string mode, CancellationToken ct, JsonObject? dcEvidence = null, JsonNode? lease = null)
    {
        JsonObject? workstationFacts = null;
        JsonArray evidence = new(), native = new(), coverage = new(); var strict = new JsonObject(); DateTimeOffset at; string partition, identity = "exact"; bool confirmed = false; int completeness = 100; string parser = "good", timeQuality = "good", conclusion = "observed";
        JsonObject? passwordFacts = null, passwordSuccess = null;
        PendingTaskProof? taskProof = null;
        if (policy.Source is "canonical_action" or "correlation_candidate")
        {
            bool action = policy.Source == "canonical_action";
            string table = action ? "canonical_actions" : "semantic_correlation_candidates", key = action ? "canonical_action_id" : "candidate_id", links = action ? "canonical_action_evidence" : "semantic_correlation_candidate_evidence";
            var source = (await session.QueryAsync($"select * from {table} where {key}=$1 for share", ct, Guid.Parse(id))).Single()!;
            if (source.Text(action ? "action_kind" : "relation_kind") != policy.Selector || action && source.Text("action_status") is "contradicted" or "superseded" or "quarantined" || !action && source.Text("candidate_status") != "matched") throw new InvalidDataException("semantic_risk_source_not_eligible");
            evidence = await session.QueryAsync($"select n.* from {links} e join normalized_events n using(normalized_event_id) where e.{key}=$1 order by e.evidence_order", ct, Guid.Parse(id));
            if (evidence.Count == 0) throw new InvalidDataException("semantic_risk_source_without_evidence");
            if (action)
            {
                var hosts = evidence.Select(x => x!["roles_json"].Text("source_host")?.Trim()).Where(x => !string.IsNullOrEmpty(x)).ToHashSet();
                if (source["attributes_json"]?["material_identity"].Text("source_host")?.Trim() is { Length: > 0 } materialHost) hosts.Add(materialHost);
                if (hosts.Count != 1) throw new InvalidDataException("semantic_risk_source_host_not_exact");
                partition = hosts.Single()!;
            }
            else partition = source.Text("partition_key")!;
            if (policy.Roles.Length == 0) throw new InvalidDataException("scenario_requires_strict_keys");
            foreach (string role in policy.Roles)
            {
                var values = evidence.Select(x => x!["roles_json"].Text(role)).Where(x => !string.IsNullOrEmpty(x)).Distinct().ToArray(); if (values.Length != 1) throw new InvalidDataException("semantic_risk_strict_role_not_exact"); strict[role] = values[0];
            }
            if (dcEvidence is not null)
            {
                string objectName = UnicodeCaseFold.TrimAndFold(dcEvidence.Text("name")!);
                string field = policy.Selector == "scheduled_task.created" ? "task_name" : "service_name";
                if (source["attributes_json"]?["material_identity"].Text(field) != objectName
                    || evidence.Count != 1 || evidence[0].Number("source_event_id") != dcEvidence.Number("event_id"))
                    throw new InvalidDataException("dc_catalog_canonical_evidence_conflict");
                strict["domain_id"] = dcEvidence["domain_id"]!.ToString();
                strict["target_entity"] = objectName;
            }
            foreach (var atom in evidence)
            {
                if (atom!["quality_json"].Flag("unknown_event_mapping") || atom["quality_json"].Text("event_data_encoding") != "named") parser = "degraded";
            }
            identity = CandidateIdentityResolution(evidence, policy.Roles);
            completeness = Math.Min(action ? 100 : source.Text("confidence") switch { "high" => 100, "medium" => 70, _ => 40 }, 100 * evidence.Count / policy.Expected);
            confirmed = action && source.Text("action_status") is "state_confirmed" or "multi_source_confirmed"; at = SigmaProjection.At(source, action ? "occurred_at_utc" : "window_end_utc");
        }
        else if (policy.Source == "control_health")
        {
            var source = (await session.QueryAsync("select * from semantic_control_health_observations where observation_id=$1", ct, Guid.Parse(id))).FirstOrDefault();
            if (source is null || source.Text("control_id") != policy.Selector) throw new InvalidDataException("semantic_control_selector_mismatch"); partition = source.Text("partition_key")!; strict["control_id"] = source["control_id"].Copy(); at = SigmaProjection.At(source, "observed_at_utc"); coverage.Add(source.Copy()); confirmed = true;
        }
        else
        {
            string table = policy.Source == "detection_match" ? "semantic_detection_matches" : "semantic_qw_signals", key = policy.Source == "detection_match" ? "match_id" : "signal_id";
            var source = (await session.QueryAsync($"select * from {table} where {key}=$1", ct, id)).Single()!; var document = source["document_json"]!.AsObject();
            var hashed = document.DeepClone().AsObject(); if (policy.Source == "qw_signal") hashed.Remove("received_at_utc");
            if (Password.PasswordJson.Hash(hashed) != id || document.Text("rule_id") != policy.Selector || document.Text("evaluation_mode") != mode || !JsonNode.DeepEquals(NativeExecution(document, policy.Source), policy.Definition["source_selector"]!["execution"])) throw new InvalidDataException("semantic_native_input_conflict");
            if (policy.Source == "detection_match")
            {
                if (document.Text("conclusion_state") != "observed" || document.Text("quality") != "good" || document.Flag("suppressed")) throw new InvalidDataException("sigma_detection_not_eligible");
                native.Add(document["evidence"].Copy());
                if (policy.Id.StartsWith(SigmaStarterPrefix, StringComparison.Ordinal))
                {
                    var facts = document["sigma_starter"];
                    if (facts.Text("computer") is { } computer) strict["source_host"] = computer;
                    if (facts.Text("account") is { } account) strict["target_entity"] = account;
                }
                else
                {
                    strict["policy"] = policy.Id;
                    strict["entity"] = document["entity_key"].Copy();
                    strict["episode"] = (SigmaProjection.At(document, "occurred_at_utc").ToUnixTimeSeconds() / policy.Window).ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
            }
            else
            {
                if (document.Number("policy_revision") != policy.Version || document["password_context"] is not null) throw new InvalidDataException("semantic_qw_policy_mismatch");
                await VerifyQWContext(session, document, ct);
                var allowed = await session.QueryAsync("select public.qw_signal_evidence_allowed($1,true) as verified", ct, document);
                if (!allowed[0].Flag("verified"))
                {
                    if (lease is null || policy.Selector != PendingTaskProof.Rule || mode != "enabled")
                        throw new InvalidDataException("semantic_qw_evidence_denied");
                    taskProof = await PendingTaskProof.Read(session, lease, id, document, ct);
                }
                native = (JsonArray)document["evidence_refs"]!.DeepClone(); strict["kind"] = document["kind"].Copy(); strict["entity"] = document["entity_key"].Copy(); strict["episode"] = document["episode_key"].Copy(); conclusion = document.Text("conclusion_state")!;
                if (policy.Selector == Detections.WorkstationLocalAdmin.Rule)
                {
                    if (policy.Kind != policy.Selector || policy.Risk != "high" || policy.Expected != 1 ||
                        policy.Window != 1 || policy.Hard || policy.Raw != 60 || policy.Points != 60)
                        throw new InvalidDataException("workstation_policy_invalid");
                    workstationFacts = document["workstation_context"]!.AsObject();
                }
                if (document["password_threshold_context"]?["facts"] is JsonObject facts)
                {
                    if (policy.Risk != "high" || policy.Kind != policy.Selector || policy.Window != Detections.PasswordAttacks.QuietSeconds)
                        throw new InvalidDataException("password_threshold_policy_mismatch");
                    passwordFacts = facts;
                    if (facts["workstation"] is not null && document.Text("effective_severity") == "medium")
                        policy = policy with { Risk = "medium", Raw = 40, Points = 40 };
                    if (document.Text("effective_severity") == "critical") policy = policy with { Risk = "critical", Raw = 80, Points = 80 };
                }
                if (document.Text("rule_id") == Detections.PasswordAttacks.Success)
                {
                    if (policy.Risk != "critical" || policy.Kind != policy.Selector || policy.Expected != 2 ||
                        policy.Window != Detections.PasswordAttacks.QuietSeconds)
                        throw new InvalidDataException("password_success_policy_mismatch");
                    passwordSuccess = Detections.PasswordAttacks.ValidateSuccess(document);
                }
                if (Detections.DcAuditEvents.Rules.TryGetValue(policy.Selector, out var dcRule))
                {
                    if (policy.Kind != policy.Selector || policy.Risk != dcRule.Severity || policy.Expected != 1)
                        throw new InvalidDataException("dc_audit_policy_mismatch");
                    await Detections.DcAuditEvents.ReadFacts(session, document, strict, ct, taskProof);
                    if (policy.Selector == Detections.DcAuditEvents.Zerologon)
                        policy = policy with { Risk = "critical", Raw = 80, Points = 80 };
                    if (document.Text("effective_severity") == "medium")
                        policy = policy with { Risk = "medium", Raw = 25, Points = 25 };
                }
                if (document.Text("rule_id") == "qw.agent-tamper")
                {
                    Detections.AttackPrecursors.Validate(document);
                    // Keep the host identity stable so persistence can find its active episode.
                    strict["episode"] = document["entity_key"].Copy();
                    if (document["attack_context"].Text("host") is { Length: > 0 } host) strict["target_entity"] = host;
                }
                if (document.Text("quality") != "good") { parser = "degraded"; timeQuality = "degraded"; }
                if (document["watch_context"] is not null)
                {
                    if (policy.Risk != "critical" || policy.Kind != document.Text("rule_id") || policy.Hard || policy.Window != 300 || policy.Expected != 1) throw new InvalidDataException("account_watch_policy_invalid");
                    int points = document.Text("effective_severity") switch { "low" => 10, "medium" => 25, "high" => 60, "critical" => 80, _ => throw new InvalidDataException("account_watch_severity_invalid") };
                    policy = policy with { Risk = document.Text("effective_severity")!, Raw = Math.Min(policy.Raw, points), Points = Math.Min(policy.Points, points) };
                }
                if (document["decoy_context"] is not null || document["file_decoy_context"] is not null)
                    if (policy.Risk != "high" || policy.Kind != document.Text("rule_id")) throw new InvalidDataException("decoy_policy_invalid");
                if (document["acl_context"] is not null && (policy.Risk != "medium" || policy.Kind != document.Text("rule_id") || policy.Hard || policy.Raw > 25 || policy.Points > 25)) throw new InvalidDataException("file_acl_medium_policy_required");
                if (document.Text("rule_id") == "qw.file-ransom" && (policy.Risk != "high" || policy.Kind != "qw.file-ransom")) throw new InvalidDataException("file_ransom_policy_invalid");
                if (document["threshold_context"] is { } threshold)
                {
                    if (threshold.Text("identity_state") == "unknown") identity = "unknown";
                    if (policy.Risk != "high" || policy.Kind != "qw.nps-denials" || policy.Window != threshold.Number("window_seconds") || policy.Expected != threshold.Number("threshold")) throw new InvalidDataException("nps_threshold_policy_invalid");
                    if (document.Text("effective_severity") == "medium") policy = policy with { Risk = "medium", Raw = Math.Min(policy.Raw, 25), Points = Math.Min(policy.Points, 25) };
                    policy = policy with { Explanation = $"NPS 6273: {threshold.Number("count")} unique denials in {threshold.Number("window_seconds")} seconds; threshold {threshold.Number("threshold")}; previous {threshold.Number("previous_count")}; comparison {threshold.Text("comparison")}; coverage {threshold.Text("current_quality")}/{threshold.Text("previous_quality")}; period [{threshold.Text("from_utc")}, {threshold.Text("to_utc")}); policy revision {policy.Version}." };
                }
            }
            if (native.Count is < 1 or > 256) throw new InvalidDataException("semantic_native_evidence_limit");
            await VerifyNative(session, native, ct, taskProof);
            partition = (passwordFacts is null ? null : Detections.PasswordAttacks.ScenarioPartition(policy.Selector, passwordFacts))
                ?? document["acl_context"].Text("resource_key") ?? Password.PasswordJson.Hash(native[0]!["scope"]);
            at = SigmaProjection.At(document, "occurred_at_utc"); completeness = Math.Min(100, 100 * native.Count / policy.Expected);
        }
        // Control-health proposals use the selected immutable observation itself.
        if (policy.Source != "control_health") foreach (string control in policy.Controls)
        {
            var latest = (await session.QueryAsync("select control_id,coverage_status,reason,observed_at_utc from semantic_control_health_observations where partition_key=$1 and control_id=$2 and observed_at_utc<=$3 order by observed_at_utc desc,observation_id desc limit 1", ct, partition, control, at)).FirstOrDefault();
            coverage.Add(latest.Copy() ?? new JsonObject { ["control_id"] = control, ["coverage_status"] = "unknown", ["reason"] = "No control health observation is available", ["observed_at_utc"] = SemanticJson.Stamp(at) });
        }
        var factors = new JsonObject { ["identity_resolution"] = identity, ["state_confirmed"] = confirmed, ["multi_source_confirmed"] = false, ["sequence_completeness"] = completeness, ["time_quality"] = timeQuality, ["parser_quality"] = parser };
        return new(policy, id, at, partition, strict, factors, evidence.Select(x => Guid.Parse(x.Text("normalized_event_id")!)).ToArray(), native, coverage, conclusion)
            { WorkstationFacts = workstationFacts, TaskProof = taskProof, DcCatalogEvidence = dcEvidence, PasswordThresholdFacts = passwordFacts, PasswordSuccess = passwordSuccess };
    }
    internal static string CandidateIdentityResolution(JsonArray evidence, string[] strictRoles)
    {
        int rank = 3; bool hasResolution = false;
        foreach (var atom in evidence)
        {
            foreach (string role in strictRoles)
            {
                string? value = atom!["roles_json"].Text(role)?.Trim();
                if (string.IsNullOrEmpty(value)) return "unresolved";
                hasResolution = true;
                if (role is "source_host" or "source_ip" or "session_principal") continue;
                var metadata = atom["quality_json"]?["identity_roles"]?[role];
                if (metadata.Text("key")?.Trim() is { Length: > 0 } key && key != value) throw new InvalidDataException("semantic_identity_metadata_conflict");
                rank = Math.Min(rank, metadata.Text("state")?.Trim() switch { "resolved" or "external" => 3, "provisional" => 2, "unresolved" => 0, _ => 1 });
            }
        }
        return !hasResolution ? "unknown" : rank switch { 3 => "exact", 2 => "partial", 1 => "unknown", _ => "unresolved" };
    }
    internal static async Task VerifyNative(ISemanticSession session, JsonArray refs, CancellationToken ct, PendingTaskProof? taskProof = null)
    {
        if (taskProof is not null)
        {
            taskProof.Require(refs);
            return;
        }
        if (refs.Count == 0) return;
        var result = await session.QueryAsync(
            "select public.qw_signal_evidence_allowed_v228(jsonb_build_object('evidence_refs',$1::jsonb),true) as verified", ct, refs);
        if (result.Count != 1 || !result[0].Flag("verified")) throw new InvalidDataException("evidence_unavailable_or_denied");
    }
    internal static string CoverageStatus(JsonArray rows)
    {
        var latest = rows.GroupBy(x => x.Text("control_id")).Select(g => g.OrderByDescending(x => SigmaProjection.At(x!, "observed_at_utc")).First());
        var statuses = latest.Select(x => x.Text("coverage_status")).ToHashSet(); return statuses.Count == 0 || statuses.SetEquals(["unknown"]) ? "unknown" : statuses.SetEquals(["complete"]) ? "complete" : statuses.All(x => x is "unknown" or "unavailable") ? "unavailable" : "partial";
    }
}
