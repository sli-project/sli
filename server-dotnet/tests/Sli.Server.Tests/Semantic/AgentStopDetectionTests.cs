using System.Text.Json.Nodes;
using Sli.Server.Domains;
using Sli.Server.Problems;
using Sli.Server.Semantic;
using Sli.Server.Semantic.Detections;
using Sli.Server.Semantic.Password;
using Xunit;

namespace Sli.Server.Tests.Semantic;

public sealed class AgentStopDetectionTests
{
    private static readonly DateTimeOffset At = DateTimeOffset.Parse("2026-11-13T10:00:00Z");
    private static readonly PasswordScope Scope = new("00000000-0000-0000-0000-000000000001", "sli.windows.ad-dc", "dc.example.test", "generation", "");
    private static DetectionRow Row(string id, int eventId, JsonObject fields) =>
        new(new(Scope, "core_event", id, new('a', 64)), At, eventId, "dc.example.test", fields);

    [Theory]
    [InlineData(7036, "param1", "SLIAgentNet", "param2", "stopped")]
    [InlineData(7040, "param4", "SLIAgentNet", "param3", "disabled")]
    public async Task Native_service_events_keep_one_problem_identity_across_repetitions(int eventId, string serviceKey, string service, string stateKey, string state)
    {
        var row = Row("1", eventId, new() { [serviceKey] = service, [stateKey] = state });
        var native = DetectionNative.ParseEvents(Scope, [DetectionTests.Native(row, false)]);
        var first = Assert.Single(AttackPrecursors.DetectEvents(native, At));
        var repeated = Assert.Single(AttackPrecursors.DetectEvents([row with { Ref = row.Ref with { NativeId = "2" }, At = At.AddHours(1) }], At.AddHours(1)));
        Assert.Equal("qw.agent-tamper", first["rule_id"]!.ToString());
        Assert.Equal("high", first["effective_severity"]!.ToString());
        Assert.Equal(first["entity_key"]!.ToString(), repeated["entity_key"]!.ToString());
        var proposal = await Proposal(first);
        var repeatProposal = await Proposal(repeated);
        Assert.Equal(proposal.Identity, repeatProposal.Identity);
        Assert.NotEqual(proposal.Contribution, repeatProposal.Contribution);
        Assert.Equal("dc.example.test", proposal.Strict["target_entity"]!.ToString());
        Assert.NotEqual(DetectionSignal.Id(first), DetectionSignal.Id(repeated));
        AttackPrecursors.Validate(first);
    }

    [Theory]
    [InlineData("ru", "Агент SLI остановлен или отключён", "Служба агента на dc.example.test остановлена в 2026-11-13T10:00:00Z. Настройку запуска изменил example.test\\admin.", "1) Запустите службу `SLIAgentNet` на компьютере. 2) Если её останавливали не вы — проверьте «Изменения в домене» по example.test\\admin.")]
    [InlineData("en", "The SLI agent was stopped or disabled", "The agent service on dc.example.test was stopped at 2026-11-13T10:00:00Z. example.test\\admin changed its startup setting.", "1) Start the `SLIAgentNet` service on the computer. 2) If you did not stop it, check Domain changes for example.test\\admin.")]
    public void Home_and_queue_render_catalog_text_without_adding_the_counter(string language, string title, string what, string next)
    {
        var finding = new JsonObject { ["rule_code"] = "semantic.qw.agent-tamper", ["title"] = "SLI agent service tampering", ["target"] = "dc.example.test", ["actor"] = "example.test\\admin", ["last_seen_utc"] = "2026-11-13T10:00:00Z", ["occurrence_count"] = 3 };
        var home = HomePresentation.Finding(finding, language);
        var queue = ProblemPresentation.Finding(finding, Problems.ProblemLifecycleTests.Access("security.queue"), language);
        Assert.Equal(title, home["title"]!.ToString());
        Assert.Equal(what, home["what"]!.ToString());
        Assert.Equal(next, home["next_step"]!.ToString());
        Assert.Equal(title, queue["title"]!.ToString());
        Assert.Equal(what, queue["summary"]!.ToString());
        Assert.Equal(next, queue["recommended_action"]!.ToString());
    }

    [Theory]
    [InlineData("ru", "Служба агента на dc.example.test остановлена в 2026-11-13T10:00:00Z.")]
    [InlineData("en", "The agent service on dc.example.test was stopped at 2026-11-13T10:00:00Z.")]
    public void Missing_initiator_omits_only_the_initiator_clause(string language, string what)
    {
        var finding = new JsonObject { ["rule_code"] = "semantic.qw.agent-tamper", ["target"] = "dc.example.test", ["last_seen_utc"] = "2026-11-13T10:00:00Z", ["evidence_count"] = 1 };
        var view = HomePresentation.Finding(finding, language);
        Assert.Equal(what, view["what"]!.ToString());
        Assert.Contains("SLIAgentNet", view["next_step"]!.ToString());
        Assert.Contains(language == "en" ? "Domain changes" : "Изменения в домене", view["next_step"]!.ToString());
    }

    [Fact]
    public void Running_or_other_service_does_not_raise_an_agent_stop()
    {
        Assert.Empty(AttackPrecursors.DetectEvents([Row("1", 7036, new() { ["param1"] = "SLIAgentNet", ["param2"] = "running" }), Row("2", 7036, new() { ["param1"] = "OtherService", ["param2"] = "stopped" })], At));
    }

    [Theory]
    [InlineData(7040, "System", "Service Control Manager", "param4", "SLIAgentNet", "param3", "disabled")]
    [InlineData(7045, "System", "Service Control Manager", "ServiceName", "SLIAgentNet", "StartType", "disabled")]
    [InlineData(4688, "Security", "Microsoft-Windows-Security-Auditing", "CommandLine", "sc stop SLIAgentNet", null, null)]
    [InlineData(4104, "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", "ScriptBlockText", "Stop-Service SLIAgentNet", null, null)]
    public async Task Marked_7040_and_other_tamper_events_stay_problems(
        int eventId, string channel, string provider, string key1, string value1, string? key2, string? value2)
    {
        var fields = new JsonObject { [key1] = value1, ["WindowsShutdown"] = "true" };
        if (key2 is not null) fields[key2] = value2;
        var row = Row("1", eventId, fields) with { Channel = channel, Provider = provider };
        var pending = new HashSet<string>(StringComparer.Ordinal);
        var sql = new FakeDetectionSql(throwOnQuery: true);

        var kept = await DetectionProducer.ExcludeExpectedAgentStops(sql, Scope, [row], At, new PrecursorPolicy(), null, pending, TestContext.Current.CancellationToken);

        Assert.Single(kept);
        Assert.Empty(pending);
        var signal = Assert.Single(AttackPrecursors.DetectEvents(kept, At));
        Assert.Equal("qw.agent-tamper", signal["rule_id"]!.ToString());
    }

    [Fact]
    public async Task Marked_7036_skips_update_query_and_excludes_by_record_identity_only()
    {
        var ct = TestContext.Current.CancellationToken;
        var marked = Row("10", 7036, new() { ["ServiceName"] = "SLIAgentNet", ["State"] = "stopped", ["WindowsShutdown"] = "true" })
            with { Channel = "System", Provider = "Service Control Manager" };
        var unmarkedSameTime = Row("11", 7036, new() { ["ServiceName"] = "SLIAgentNet", ["State"] = "stopped" })
            with { Channel = "System", Provider = "Service Control Manager" };
        var otherServiceMarked = Row("12", 7036, new() { ["ServiceName"] = "OtherService", ["State"] = "stopped", ["WindowsShutdown"] = "true" })
            with { Channel = "System", Provider = "Service Control Manager" };

        var pending = new HashSet<string>(StringComparer.Ordinal);
        var noQuerySql = new FakeDetectionSql(throwOnQuery: true);
        var onlyMarked = await DetectionProducer.ExcludeExpectedAgentStops(noQuerySql, Scope, [marked, otherServiceMarked], At, new PrecursorPolicy(), null, pending, ct);
        Assert.Equal(["12"], onlyMarked.Select(r => r.Ref.NativeId).ToArray());
        Assert.Empty(pending);
        Assert.Empty(AttackPrecursors.DetectEvents(onlyMarked, At));

        var mixedSql = new FakeDetectionSql(throwOnQuery: false);
        var mixed = await DetectionProducer.ExcludeExpectedAgentStops(mixedSql, Scope, [marked, unmarkedSameTime], At, new PrecursorPolicy(), null, pending, ct);
        Assert.Equal(1, mixedSql.QueryCount);
        Assert.Equal(["11"], mixed.Select(r => r.Ref.NativeId).ToArray());
        Assert.Empty(pending);
        var signal = Assert.Single(AttackPrecursors.DetectEvents(mixed, At));
        Assert.Equal("11", signal["evidence_refs"]![0]!["native_id"]!.ToString());
    }

    private sealed class FakeDetectionSql(bool throwOnQuery) : IDetectionSql
    {
        public int QueryCount { get; private set; }
        public Task<List<JsonObject>> Rows(string query, CancellationToken ct, params (string, object?)[] args)
        {
            if (throwOnQuery) throw new InvalidOperationException("Unexpected SQL query: " + query);
            QueryCount++;
            return Task.FromResult(new List<JsonObject>());
        }
        public Task Execute(string query, CancellationToken ct, params (string, object?)[] args) =>
            throw new InvalidOperationException("Unexpected SQL execute: " + query);
    }

    private static Task<SemanticProposal> Proposal(JsonObject signal)
    {
        var definition = AttackPrecursors.PolicyDefinition(signal);
        var policy = SemanticPolicy.Compile(new JsonObject { ["policy_id"] = "synthetic-agent-stop", ["policy_version"] = 1, ["source_kind"] = "qw_signal", ["definition_json"] = definition });
        return SemanticProduction.Proposal(new SourceSession(signal), policy, DetectionSignal.Id(signal), "enabled", TestContext.Current.CancellationToken);
    }

    private sealed class SourceSession(JsonObject signal) : ISemanticSession
    {
        public Task CommitAsync(CancellationToken ct) => Task.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        public Task<JsonArray> QueryAsync(string sql, CancellationToken ct, params object?[] values) => Task.FromResult(sql switch {
            "select * from semantic_qw_signals where signal_id=$1" => new JsonArray(new JsonObject { ["document_json"] = signal.DeepClone() }),
            "select public.qw_signal_evidence_allowed($1,true) as verified" => new JsonArray(new JsonObject { ["verified"] = true }),
            "select public.qw_signal_evidence_allowed_v228(jsonb_build_object('evidence_refs',$1::jsonb),true) as verified" => new JsonArray(new JsonObject { ["verified"] = true }),
            _ => throw new InvalidOperationException(sql)
        });
    }
}
