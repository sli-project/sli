using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Windows;

namespace Sli.Agent.Service;

public sealed record CycleStatus(string? ErrorCode, bool CollectionActive, int Captured, int Pending, bool DeliveryFailed)
{
    public string? ErrorDetail { get; init; }
    public IReadOnlyDictionary<string, SnapshotFailure>? SnapshotFailures { get; init; }
    public FileAuditCatalogDiagnostic? FileAuditCatalog { get; init; }
}

/// <summary>Revisioned check-in fails closed. Drain acknowledges paused only after durable delivery.</summary>
public sealed class AgentRuntime(IOptions<AgentOptions> options, TimeProvider clock,
    Func<AgentIdentity?, AgentHttpClient>? transportFactory = null, IEventLogSource? eventSource = null, IWindowsAudit? audit = null,
    IDirectorySnapshotReader? snapshotReader = null, IFileAuditEventSource? fileEventSource = null, IFileAuditApi? fileAuditApi = null,
    Action<string,string>? filePathCheck = null, Func<string,bool>? fileAccountCheck = null,
    INpsEventSource? npsEventSource = null, IRadiusTailSource? radiusSource = null, Func<JsonObject>? protectionReader = null,
    Func<CancellationToken, LocalSmbCatalog>? localShareReader = null,
    Func<CancellationToken, Task<JsonObject?>>? hardwareReader = null,
    Func<CancellationToken, Task<JsonArray>>? softwareReader = null, ILogger<AgentRuntime>? logger = null,
    Func<WorkstationDefender.Firewall>? firewallReader = null) : IDisposable
{
    private readonly DcLogonSessions _dcLogons = OperatingSystem.IsWindows()
        ? new(EventLogBookmarkSource.FindLogon) : new();
    private readonly AgentOptions _options = options.Value;
    private readonly IDurableFiles _files = CreateFiles();
    private readonly EventCatalog _catalog = EventCatalog.Load();
    private readonly Queue<DateTimeOffset> _attempts = new();
    private FileStream? _stateLock;
    private FilePacketQueue? _queue;
    private int _lastPending;
    private PacketDelivery? _delivery;
    private AgentHttpClient? _http;
    private AgentIdentity? _identity;
    private ServerCaPin? _nextServerCa;
    private MsiAgentUpdate? _updates;
    private DateTimeOffset? _lastCapture;
    private string? _lastCapturePolicy;
    private static readonly TimeSpan DcTurnWallBudget = TimeSpan.FromSeconds(18);
    private string? _dcCatchUpChannel;
    private bool _continueDcCatchUp;
    private int _dcRotationRemaining;
    private int _dcCatchUpPackets;
    private long _dcCatchUpTurnStarted;
    private bool _dcStaleBacklog;
    private long? _dcCaptureRevision;
    private readonly HashSet<string> _dcSaturatedChannels = new(StringComparer.Ordinal);
    private readonly HashSet<string> _workstationCatchUpChannels = new(StringComparer.Ordinal);
    private bool _yieldWorkstationCaptureForInventory;
    private DateTimeOffset _fileAuditRetryAfter;
    private Task<JsonObject?>? _hardwareRead;
    private CancellationTokenSource? _hardwareCancellation;
    private DateTimeOffset? _nextHardwareRead;
    private string? _hardwareHost;
    private Task<(JsonArray Observations, DateTimeOffset CheckedAt)>? _softwareRead;
    private CancellationTokenSource? _softwareCancellation;
    private DateTimeOffset? _nextSoftwareRead;
    private string? _softwareHost;
    private IWindowsAudit? _audit = audit;
    private DcAuditGroupPolicy? _dcPolicy;
    private NpsWindowsAudit? _npsAudit;
    private SnapshotCapture? _snapshots;
    private FileAuditManager? _fileAudit;
    private HashSet<Guid>? _backupKeys;
    internal TimeSpan FileAuditCycleTime { get; private set; }
    private readonly DcHistorySchedule.HistoryRead _historyRead = new();
    private DcHistorySchedule.WakeBudget _historyWake;
    private DcHistorySchedule.WakeBudget _missedWake;
    internal TimeSpan DelayAfterCycle(int failures, string? errorCode) =>
        WorkerDelay.Calculate(IntervalSeconds, failures, errorCode, FileAuditCycleTime, _historyWake, out _missedWake);
    private readonly FileAuditReportDelivery _fileAuditReport = new(clock);
    private readonly FileAuditCatalogWorker? _fileAuditCatalog = localShareReader is not null ? new(localShareReader, clock)
        : OperatingSystem.IsWindows() ? new(NativeFileAuditApi.ListLocalShares, clock) : null;
    private DateTimeOffset? _lastFileCapture;
    private string? _lastFilePolicy;
    private FileAuditModule? _fileModule;
    private readonly Dictionary<string, (DateTimeOffset At, string Policy)> _lastNpsCapture = new();
    private (string Policy, DateTimeOffset At, string State)? _accountingRead;
    private string? _pendingArchive;
    public int IntervalSeconds { get; private set; } = 60;
    public bool ContinueImmediately { get; private set; }
    public string? ReplacedRegistration { get; private set; }
    public int ReplacedRegistrationPackets { get; private set; }
    internal void ClearReplacedRegistration()
    {
        ReplacedRegistration = null;
        ReplacedRegistrationPackets = 0;
    }

    public static IDurableFiles CreateFiles() => new PhysicalDurableFiles(OperatingSystem.IsWindows() ? new WindowsDirectorySecurity(includeAdministrators: true) : null);
    public static HostIdentityStore CreateIdentityStore(AgentOptions options) => new(options.StateDir, CreateFiles(),
        OperatingSystem.IsWindows() ? new DpapiKeyProtector() : new RestrictedFileKeyProtector());
    internal static string ReenrollmentDirectory(AgentOptions options)
    {
        var state = Path.TrimEndingDirectorySeparator(options.StateDir);
        var parent = Path.GetDirectoryName(state) ?? state;
        return Path.Combine(parent, "reenroll-" + Path.GetFileName(state));
    }
    public static HostIdentityStore CreateReenrollmentStore(AgentOptions options) => new(ReenrollmentDirectory(options), CreateFiles(),
        OperatingSystem.IsWindows() ? new DpapiKeyProtector() : new RestrictedFileKeyProtector());

    internal string? MigrateServerCaFromBundle(Func<string, ServerCaPin, bool> persist)
    {
        var bundlePath = _options.CaBundle;
        if (!string.IsNullOrEmpty(_options.CaFingerprint) || string.IsNullOrEmpty(bundlePath)) return null;

        ServerCaPin pin;
        try
        {
            const string begin = "-----BEGIN CERTIFICATE-----";
            const string end = "-----END CERTIFICATE-----";
            var pem = File.ReadAllText(bundlePath);
            // PEM readers can skip malformed blocks. Count their markers before deriving a pin.
            var first = pem.IndexOf(begin, StringComparison.Ordinal);
            var last = pem.IndexOf(end, StringComparison.Ordinal);
            if (first < 0 || first != pem.LastIndexOf(begin, StringComparison.Ordinal))
                return "agent_server_ca_bundle_certificate_count";
            if (last < first || last != pem.LastIndexOf(end, StringComparison.Ordinal))
                return "agent_server_ca_bundle_invalid";

            using var ca = X509Certificate2.CreateFromPem(pem);
            if (!ServerCaPin.IsValidCa(ca, clock.GetUtcNow())) return "agent_server_ca_bundle_invalid_ca";
            pin = new(ServerCaPin.FingerprintOf(ca), Convert.ToBase64String(ca.RawData));
        }
        catch (CryptographicException) { return "agent_server_ca_bundle_invalid"; }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException
            or ArgumentException or NotSupportedException)
        { return "agent_server_ca_bundle_unreadable"; }

        try
        {
            if (!persist(bundlePath, pin)) return "agent_server_ca_bundle_registry_mismatch";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        { return "agent_server_trust_save_failed"; }

        _options.CaCertificate = pin.Certificate;
        _options.CaFingerprint = pin.Fingerprint;
        return null;
    }

    public async Task<CycleStatus> RunCycleAsync(CancellationToken cancellationToken)
    {
        var wasContinuingDc = _continueDcCatchUp;
        _continueDcCatchUp = false;
        ContinueImmediately = false;
        string? error = null;
        SnapshotFailure? snapshotFailure = null;
        TransportException? transportError = null;
        var captured = 0;
        var failed = false;
        var active = false;
        FileAuditCycleTime = TimeSpan.Zero;
        var previousWake = _missedWake;
        _missedWake = default;
        _historyWake = default;
        var fileAuditDeferred = false;
        JsonObject? moduleErrors = null;
        // A part that fails is skipped until the next cycle and events go on. Its code stays out of
        // error/failed, which slow down capture, and is reported only when nothing else is wrong.
        string? partError = null;
        bool Skip(Exception exception, string code)
        {
            if (cancellationToken.IsCancellationRequested) return false;
            partError ??= exception switch { AgentException agent => agent.Code, ProtocolException protocol => protocol.Code, _ => code };
            return true;
        }
        // The server refused this one report. Identity, removal and connection refusals still end the cycle.
        static bool Refused(TransportException exception) =>
            exception.HttpStatus is >= 400 and < 500 and not (401 or 403 or 408 or 410 or 429);
        try
        {
            if (!Path.IsPathFullyQualified(_options.StateDir)) return new("agent_state_path_invalid", false, 0, 0, true);
            if (!Uri.TryCreate(_options.ServerUrl, UriKind.Absolute, out var server) || server.Scheme != "https" || server.UserInfo.Length > 0
                || server.AbsolutePath != "/" || server.Query.Length > 0 || server.Fragment.Length > 0) return Finish("agent_config_invalid", false, 0, true);
            LockState();
            var store = CreateIdentityStore(_options);
            void ClearAcceptedBootstrap()
            {
                try { ClearBootstrap(); }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                { error ??= "agent_bootstrap_cleanup_failed"; }
            }
            // A restart may have interrupted the archive or promotion after some files had moved.
            if (Directory.Exists(ReenrollmentStage)) ArchiveIdentity(store);
            if (HasFinishedReenrollment())
            {
                var usable = true;
                if (!File.Exists(ReenrollmentArchivedMarker))
                {
                    try
                    {
                        using var replacement = CreateReenrollmentStore(_options).Load();
                        usable = replacement is not null;
                    }
                    catch (AgentException exception) when (exception.Code == "agent_identity_invalid")
                    {
                        usable = false;
                    }
                }
                if (usable)
                {
                    PromoteReenrollment(store);
                    ClearAcceptedBootstrap();
                }
                else
                {
                    DeleteReenrollmentFiles();
                    _pendingArchive = null;
                }
            }
            else _pendingArchive = null;
            var attemptedEnrollment = false;
            AgentIdentity? identity;
            try { store.Prepare(_options.HostId); identity = store.Load(); }
            catch (Exception exception) when (exception is AgentException { Code: "agent_identity_invalid" }
                or IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                var bootstrap = ReadBootstrap();
                if (bootstrap is null)
                {
                    OpenQueue();
                    return Finish("agent_identity_missing_reenroll_required", false, 0, true);
                }
                identity = await EnrollAsync(bootstrap, replacingIdentity: true).ConfigureAwait(false);
                if (identity is null) return Finish("agent_enrollment_pending", false, 0, false);
            }
            OpenQueue();
            if (identity is null)
            {
                var bootstrap = ReadBootstrap();
                if (bootstrap is null) return Finish("agent_not_enrolled", false, 0, false);
                identity = await EnrollAsync(bootstrap, replacingIdentity: false).ConfigureAwait(false);
                if (identity is null) return Finish("agent_enrollment_pending", false, 0, false);
            }

            async Task<AgentIdentity?> EnrollAsync(string raw, bool replacingIdentity)
            {
                var input = EnrollmentInput.Parse(raw, clock.GetUtcNow());
                using var bootstrapHttp = NewHttp(null, ReadNextServerCa());
                attemptedEnrollment = true;
                var target = store;
                if (replacingIdentity)
                {
                    target = CreateReenrollmentStore(_options);
                    _files.EnsureDirectory(ReenrollmentState);
                    try { target.Prepare(_options.HostId); }
                    catch (AgentException exception) when (exception.Code == "agent_identity_invalid")
                    {
                        DeleteReenrollmentFiles();
                        target.Prepare(_options.HostId);
                    }
                }
                var enrollment = new Enrollment(target, bootstrapHttp, clock);
                var issued = input.ComputerEntityId is { } entity
                    ? await enrollment.EnrollGroupAsync(input.Token, entity, cancellationToken, _options.InstanceName).ConfigureAwait(false)
                    : await enrollment.EnrollAsync(input.Token, cancellationToken, _options.InstanceName).ConfigureAwait(false);
                if (issued is null) return null;
                if (replacingIdentity)
                {
                    try { PromoteReenrollment(store); }
                    catch { issued.Dispose(); throw; }
                }
                // The token has been used and enrollment has durably saved the certificate.
                ClearAcceptedBootstrap();
                return issued;
            }

            DateTimeOffset identityClock = default;
            long identityStarted = 0;
            async Task<JsonObject> CheckInAsync(AgentIdentity candidate)
            {
                Use(candidate);
                if (_identity!.Certificate.NotAfter.ToUniversalTime() <= clock.GetUtcNow())
                    throw new AgentException("agent_certificate_expired");
                var enrollment = new Enrollment(store, _http!, clock);
                try
                {
                    if (await enrollment.RenewIfDueAsync(_identity, cancellationToken).ConfigureAwait(false)) Use(store.Load()!);
                }
                catch (AgentException exception) when (exception.Code != "agent_certificate_expired")
                {
                    transportError = exception as TransportException;
                    error = transportError is not null || IssuedCertificate.IsValidationError(exception.Code) ? exception.Code : "agent_renewal_pending";
                }
                var current = _options.CaFingerprint;
                var trustReport = ServerCaPin.IsFingerprint(current)
                    ? _nextServerCa is { } next && !next.Fingerprint.Equals(current, StringComparison.OrdinalIgnoreCase)
                        ? current!.ToLowerInvariant() + "," + next.Fingerprint : current!.ToLowerInvariant()
                    : null;
                identityStarted = clock.GetTimestamp();
                identityClock = clock.GetUtcNow();
                return await _http!.GetIdentityAsync(_fileAuditCatalog is not null, cancellationToken, trustReport,
                    identityClock).ConfigureAwait(false);
            }

            JsonObject? assignment = null;
            async Task<bool> ServerAnswersWithoutCertificateAsync()
            {
                try
                {
                    using var probe = NewHttp(null, ReadNextServerCa());
                    await probe.GetIdentityAsync(_fileAuditCatalog is not null, cancellationToken, null,
                        clock.GetUtcNow()).ConfigureAwait(false);
                    return false;
                }
                catch (TransportException probeError) when (probeError.HttpStatus == 401)
                {
                    return true;
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested)
                {
                    return false;
                }
            }

            async Task<bool> CertificateRefusedAsync()
            {
                if (!await ServerAnswersWithoutCertificateAsync().ConfigureAwait(false)) return false;
                _http?.Dispose();
                _http = null;
                error = null;
                transportError = null;
                try
                {
                    assignment = await CheckInAsync(store.Load()!).ConfigureAwait(false);
                    return false;
                }
                catch (TransportException retryError) when (retryError.HttpStatus is null
                    && retryError.Code is "agent_transport_failed" or "agent_tls_handshake_failed")
                {
                    return await ServerAnswersWithoutCertificateAsync().ConfigureAwait(false);
                }
            }

            try { assignment = await CheckInAsync(identity).ConfigureAwait(false); }
            catch (AgentException exception) when (!attemptedEnrollment && (exception.Code is "agent_certificate_expired"
                or "agent_tls_client_key_unusable" or "agent_tls_client_rejected"
                || exception is TransportException { HttpStatus: 401, Code: "agent_certificate_rejected" or "agent_mtls_required" }
                || exception is TransportException { HttpStatus: null, Code: "agent_transport_failed" or "agent_tls_handshake_failed" }))
            {
                var bootstrap = ReadBootstrap();
                if (bootstrap is null) throw;
                if (exception is TransportException { HttpStatus: null, Code: "agent_transport_failed" or "agent_tls_handshake_failed" }
                    && !await CertificateRefusedAsync().ConfigureAwait(false))
                {
                    if (assignment is null) throw;
                }
                else
                {
                    error = null;
                    transportError = null;
                    identity = await EnrollAsync(bootstrap, replacingIdentity: true).ConfigureAwait(false);
                    if (identity is null) return Finish("agent_enrollment_pending", false, 0, false);
                    OpenQueue();
                    assignment = await CheckInAsync(identity).ConfigureAwait(false);
                }
            }
            // A locally valid certificate may belong to an earlier server. Keep the token until check-in succeeds.
            if (!attemptedEnrollment)
            {
                ClearAcceptedBootstrap();
                DeleteReenrollmentState();
            }
            var http = _http!;
            if (assignment["agent_removal"] is not null) throw new AgentException("agent_removal_requires_admin");
            bool trustChanged = false;
            if (OperatingSystem.IsWindows() && transportFactory is null && ServerCaPin.IsFingerprint(_options.CaFingerprint))
            {
                try
                {
                    if (ServerCaChange.FromIdentity(assignment, _options.CaFingerprint!, _nextServerCa,
                            http.IdentityUsedNextPin, clock.GetUtcNow()) is { } change
                        && MsiConfiguration.WriteServerCa(_options.CaFingerprint, change.Ca, change.Promote))
                    {
                        trustChanged = true;
                        if (change.Promote)
                        {
                            _options.CaCertificate = change.Ca.Certificate;
                            _options.CaFingerprint = change.Ca.Fingerprint;
                        }
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                {
                    error ??= "agent_server_trust_save_failed";
                }
            }
            if (trustChanged)
            {
                Use(store.Load()!);
                http = _http!;
            }
            var enrolled = new Enrollment(store, http, clock);
            _updates ??= new MsiAgentUpdate(_options.StateDir, _files, clock);
            try
            {
                await _updates.CheckAsync(assignment["agent_update"] as JsonObject, http, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is AgentException or IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                error ??= exception is AgentException update ? update.Code : "agent_update_stage_failed";
            }
            var policy = AgentPolicy.Parse(assignment, _identity!.AgentId, _catalog);
            moduleErrors = policy.ModuleErrors();
            bool reportModules = assignment[AgentPolicy.ModuleReportingSupported] is JsonValue moduleReporting
                && moduleReporting.TryGetValue<bool>(out var moduleReportingSupported) && moduleReportingSupported;
            bool fileAuditReadDiagnostics = assignment[FileAuditReadError.Capability] is JsonValue fileAuditFeature
                && fileAuditFeature.TryGetValue<bool>(out var supported) && supported;
            try { _fileAuditCatalog?.Tick(assignment["file_audit_catalog_request"], http, fileAuditReadDiagnostics, cancellationToken); }
            catch (Exception exception) when (Skip(exception, "file_audit_catalog_unavailable")) { }
            var sourceHostId = policy.Handoff?.SourceHostId ?? store.ReadHostId();
            CapturedPosition? Position(string module) => _queue!.Captured(module) ?? policy.Handoff?.Position(module);
            IntervalSeconds = policy.Control.IntervalSeconds;
            _queue!.MaxBytes = policy.Control.SpoolMaxBytes;
            var state = policy.Control.State;
            _historyRead.Reconcile(policy, _queue, _identity.AgentId, sourceHostId);
            _snapshots ??= new SnapshotCapture(Path.Combine(_options.StateDir, "snapshots"), _files, snapshotReader ?? new DirectorySnapshotReader(), clock);
            if (state != "active") _snapshots.Cancel(clearFailures: true);
            var workstation = policy.Workstations is { } config ? WorkstationPolicy.Parse(config) : null;
            var firewallSecurity = policy.AdDc?["allow_event_ids"] is JsonArray explicitIds
                ? explicitIds.Select(id => id!.GetValue<int>()).Where(id => id == 5156 || policy.FirewallAudit && DcFirewallAudit.SecurityIds.Contains(id)).ToHashSet()
                : workstation is null ? null : DcFirewallAudit.SecurityIds.Where(workstation.FirewallEventEnabled).ToHashSet();
            var source = eventSource ?? (OperatingSystem.IsWindows() ? new EventLogBookmarkSource(_catalog,
                filterSecurity: policy.AdDc is not null, workstation: policy.AdDc is null ? workstation : null,
                firewallSecurity: firewallSecurity) : null);
            if (OperatingSystem.IsWindows()) _audit ??= new NativeWindowsAudit(Path.Combine(_options.StateDir, "audit"), _files);
            JsonObject? dcPolicyReport = null;
            if (OperatingSystem.IsWindows() && transportFactory is null && policy.AdDc != null && state == "active"
                && policy.DcAuditReportV1 && policy.WindowsAuditV2 && ServerCaPin.IsFingerprint(_options.CaFingerprint))
            {
                try
                {
                    _dcPolicy ??= new DcAuditGroupPolicy(Path.Combine(_options.StateDir, "audit"), _files);
                    using var verifier = http.DcPolicyVerificationKey();
                    dcPolicyReport = _dcPolicy.Reconcile(assignment, verifier, Guid.Parse(_identity.AgentId), policy.Revision, clock.GetUtcNow());
                    if (dcPolicyReport != null && _audit is NativeWindowsAudit native) native.RefreshPolicyReadback();
                }
                catch (Exception exception) when (Skip(exception, "dc_audit_policy_unavailable")) { }
            }
            var fileStarted = clock.GetTimestamp();
            var fileBudget = TimeSpan.Zero;
            var fileDeadline = clock.GetUtcNow();
            TimeSpan FileRemaining() => clock.GetUtcNow() >= fileDeadline ? TimeSpan.Zero : fileBudget - clock.GetElapsedTime(fileStarted);
            FileAuditReconcileResult? ReadPage() => _fileAudit?.Reconcile(policy,_audit,clock.GetUtcNow(),
                fileAuditReadDiagnostics,cancellationToken,() => FileRemaining() <= TimeSpan.Zero);
            FileAuditReconcileResult? fileResult = null;
            var fileAuditFailed = false;
            try
            {
                var fileDirectory = Path.Combine(_options.StateDir,"file-audit");
                if (_fileAudit is null && (policy.FileAuditRequest is not null || _files.ReadAll(Path.Combine(fileDirectory,"state.json")) is not null))
                {
                    var api = fileAuditApi;
                    if (api is null && OperatingSystem.IsWindows()) api = new NativeFileAuditApi();
                    if (api is null) throw new AgentException("file_audit_native_unavailable");
                    _fileAudit = new FileAuditManager(fileDirectory,_files,api);
                }
                if (_fileAudit is not null) _fileAuditReport.Observe(_fileAudit);
                fileStarted = clock.GetTimestamp();
                fileBudget = TimeSpan.FromSeconds(Math.Min(Math.Min(60,IntervalSeconds) / 2.0,
                    policy.FileAuditRequest?["config"]?["wall_seconds"]?.GetValue<int>() ?? 30));
                fileDeadline = clock.GetUtcNow() + fileBudget;
                fileResult = ReadPage();
                if (fileResult?.Report is not null) FileAuditCycleTime = clock.GetElapsedTime(fileStarted);
            }
            catch (Exception exception) when (Skip(exception, "file_audit_unavailable")) { fileAuditFailed = true; }
            JsonObject? auditReport = null;
            // The masks file audit owns are unknown after its failure. Reconciling the shared
            // policy without them could release audit settings it needs.
            if (!fileAuditFailed)
                try { auditReport = fileResult?.Audit ?? (_fileAudit is null ? _audit?.Reconcile(policy, clock.GetUtcNow()) : null); }
                catch (Exception exception) when (Skip(exception, "windows_audit_unavailable")) { }
            // A previous server rejects additional report fields before packet delivery.
            if (!policy.DcAuditReportV1 && auditReport?["windows_audit"] is JsonObject audit)
            {
                audit.Remove("dc_audit_support");
                audit.Remove("dc_audit_groups");
                audit.Remove("dc_settings");
            }
            var rights = "unavailable";
            var hostIdentity = store.ReadHostId();
            try { rights = ProbeRights(policy, source, hostIdentity); }
            catch (Exception exception) when (Skip(exception, "rights_probe_unavailable")) { }
            JsonObject? npsReport = null;
            try { npsReport = ReconcileNpsAudit(policy); }
            catch (Exception exception) when (Skip(exception, "nps_audit_unavailable")) { }
            string? ProductType()
            {
                try { return enrolled.ReadWindowsProductType(); }
                catch (Exception exception) when (Skip(exception, "windows_product_unavailable")) { return null; }
            }
            if (state != "drain")
            {
                var report = policy.Report(state, rights, reportModules);
                if (npsReport is not null) report["nps_audit"] = npsReport;
                if (assignment["windows_product_type_required"] is JsonValue typeRequired && typeRequired.TryGetValue<bool>(out bool typeRequested) && typeRequested
                    && ProductType() is { } productType)
                    report["windows_product_type"] = productType;
                if (assignment["windows_product_requested"] is JsonValue productRequested && productRequested.TryGetValue<bool>(out bool requestedProduct)
                    && requestedProduct && ProductType() == "WinNT")
                    try { if (enrolled.ReadWindowsProduct() is { } product) report["windows_product"] = product; }
                    catch (Exception exception) when (Skip(exception, "windows_product_unavailable")) { }
                if (assignment["dc_identity_required"] is JsonValue required && required.TryGetValue<bool>(out bool requested) && requested)
                    try { report["dc_identity"] = enrolled.ReadDcIdentity(); }
                    catch (Exception exception) when (Skip(exception, "dc_identity_unavailable")) { }
                if (assignment[WorkstationDefender.FirewallRequest] is JsonValue firewallRequested
                    && firewallRequested.TryGetValue<bool>(out bool requestedFirewall) && requestedFirewall
                    && policy.AdDc is null
                    && (firewallReader is not null || OperatingSystem.IsWindows() && ProductType() == "WinNT"))
                {
                    try
                    {
                        var firewall = firewallReader is not null ? firewallReader()
                            : OperatingSystem.IsWindows() ? WindowsFirewallReader.Read() : null;
                        if (firewall is not null) report[WorkstationDefender.FirewallState] = firewall.ToJson();
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException) { }
                }
                try { await http.PostAsync("/api/v1/agent/policy-report", report, cancellationToken).ConfigureAwait(false); }
                catch (TransportException exception) when (Refused(exception) && Skip(exception, exception.Code)) { }
            }
            if (state == "active" && policy is { FileAuditActivity: true, FileAudit.Workstation: false }
                && assignment[FileServerSpn.Request] is JsonObject spn && OperatingSystem.IsWindows())
            {
                // Optional diagnostics must not make a transient report error block packet delivery.
                try
                {
                    var summary = FileServerSpn.Collect(spn, _identity.AgentId, sourceHostId, policy.Revision,
                        clock.GetUtcNow(), _identity.Signer, FileServerSpnJournal.FailureMask, FileServerSpnJournal.Read);
                    if (summary is not null)
                    {
                        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        timeout.CancelAfter(TimeSpan.FromSeconds(2));
                        await http.PostAsync(FileAuditReportDelivery.Route, summary, timeout.Token).ConfigureAwait(false);
                    }
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { partError ??= "file_spn_report_unavailable"; }
            }
            // A DC audit command result must not wait for the event backlog.
            if (policy.AdDc is not null && auditReport is not null)
            {
                if (state == "active" && OperatingSystem.IsWindows() && assignment["dc_health_report_v1"]?.GetValue<bool>() == true
                    && auditReport["windows_audit"] is JsonObject dcAudit && dcAudit["dc_audit_support"]?.ToString() == "v1"
                    && dcAudit["families"]?["domain_controller"] is JsonObject)
                    try { if (_snapshots.LocalHealth(clock.GetUtcNow(), cancellationToken) is { } localHealth) dcAudit["dc_health"] = localHealth; }
                    catch (Exception exception) when (Skip(exception, "dc_health_unavailable")) { }
                if (dcPolicyReport != null && auditReport["windows_audit"] is JsonObject dcValues
                    && dcValues["dc_audit_support"]?.ToString() == "v1" && dcValues["families"]?["domain_controller"] != null)
                    dcValues[DcAuditPolicyCommand.Capability] = dcPolicyReport;
                WindowsAuditManager.SignDcPatchReport(auditReport, _identity.Signer);
                try { await http.PostAsync("/api/v1/agent/windows-audit-report", auditReport, cancellationToken).ConfigureAwait(false); }
                catch (TransportException exception) when (Refused(exception) && Skip(exception, exception.Code)) { }
            }
            if (state != "paused")
            {
                var now = clock.GetUtcNow();
                bool isolateFileAudit = state == "active" && policy.AdDc is not null;
                fileAuditDeferred = isolateFileAudit && now < _fileAuditRetryAfter;
                bool fileAuditDisabledByPolicy = assignment["assigned_modules"]!.AsArray().OfType<JsonObject>().Any(item =>
                    item["module_id"]!.GetValue<string>() == FileAuditPolicy.ModuleId && !item["enabled"]!.GetValue<bool>());
                _delivery ??= new PacketDelivery(_queue, http, _identity.Signer);
                var last = source is not null && error is null && !failed && !_snapshots.Busy
                    ? new DcHistorySchedule.LastObservation(_lastCapture, _dcCaptureRevision, _lastCapturePolicy, DcCatchUpPending)
                    : default;
                var hasFileAuditReport = fileResult?.Report is not null;
                var lateBy = previousWake.Carry(policy, last, hasFileAuditReport);
                var result = await DcHistorySchedule.DeliverAsync(_delivery, policy, _attempts, now, clock, cancellationToken,
                    deferFileAudit: fileAuditDeferred, fileAuditDisabledByPolicy: fileAuditDisabledByPolicy,
                    deferWorkstationSoftware: !SoftwareAssigned(policy, assignment), workstationRevision: workstation?.Revision,
                    last: last, fileAuditTime: FileAuditCycleTime, hasFileAuditReport: hasFileAuditReport,
                    lateBy: lateBy).ConfigureAwait(false);
                _historyWake = new(last, lateBy + result.IdleHistoryTime);
                if (isolateFileAudit && result.FileAuditGapOnly)
                {
                    // Retry the same File Audit packet on its own interval while AD drains.
                    _fileAuditRetryAfter = clock.GetUtcNow() + Receipt.FileAuditRetryInterval;
                    fileAuditDeferred = true;
                }
                failed = !result.Success && !(isolateFileAudit && result.FileAuditGapOnly);
                if (result.TransportFailure is { } deliveryError)
                {
                    transportError = deliveryError;
                    error = deliveryError.Code;
                }
                if(result.DisabledModules.Count>0) {
                    foreach(var item in assignment["assigned_modules"]!.AsArray().OfType<JsonObject>())
                    {
                        var moduleId = item["module_id"]!.GetValue<string>();
                        if (result.DisabledModules.Contains(moduleId) && !policy.UnsupportedModules.Contains(moduleId)) item["enabled"] = false;
                    }
                    policy=AgentPolicy.Parse(assignment,_identity.AgentId,_catalog);
                    moduleErrors = policy.ModuleErrors();
                }
            }
            if (state == "drain" && _queue.Pending().Count == 0)
                await http.PostAsync("/api/v1/agent/policy-report", policy.Report("paused", rights, reportModules), cancellationToken).ConfigureAwait(false);
            if (policy.AdDc is null && auditReport is not null)
                try { await http.PostAsync("/api/v1/agent/windows-audit-report", auditReport, cancellationToken).ConfigureAwait(false); }
                catch (TransportException exception) when (Refused(exception) && Skip(exception, exception.Code)) { }
            if (!fileAuditFailed && fileResult?.Report is { } fileReport)
                try { _fileAuditReport.Start(fileReport, http, fileAuditReadDiagnostics, cancellationToken); }
                catch (Exception exception) when (Skip(exception, "file_audit_unavailable")) { fileAuditFailed = true; }
            if (OperatingSystem.IsWindows() && assignment.ContainsKey(CertificateAuthorityAudit.Request))
            {
                try
                {
                    var sample = CollectCertificateAuthority(policy, assignment, enrolled.ReadWindowsProductType,
                        _identity, sourceHostId, identityClock, identityStarted);
                    if (sample is not null && clock.GetElapsedTime(identityStarted) <= TimeSpan.FromMinutes(2))
                    {
                        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        timeout.CancelAfter(TimeSpan.FromSeconds(2));
                        await http.PostAsync("/api/v1/agent/windows-audit-report", sample, timeout.Token).ConfigureAwait(false);
                    }
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { error ??= "certificate_authority_unavailable"; }
            }
            var eventActive = state == "active" && source is not null && (policy.AdDc is not null || policy.Workstations is not null);
            var workstationEventsActive = eventActive && policy.Workstations is not null;
            if (workstationEventsActive && workstation is not null && policy.AdDc is null && OperatingSystem.IsWindows()
                && assignment[WorkstationSysmon.Request] is JsonObject sysmonRequest)
            {
                try
                {
                    if (enrolled.ReadWindowsProductType() == "WinNT" && clock.GetElapsedTime(identityStarted) <= TimeSpan.FromMinutes(2))
                    {
                        var sample = WorkstationSysmon.Collect(sysmonRequest, _identity.AgentId, sourceHostId, policy.Revision,
                            identityClock, clock.GetUtcNow(), workstation, _identity.Signer, new WorkstationSysmonJournal());
                        if (sample is not null && clock.GetElapsedTime(identityStarted) <= TimeSpan.FromMinutes(2))
                        {
                            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                            timeout.CancelAfter(TimeSpan.FromSeconds(2));
                            await http.PostAsync("/api/v1/agent/windows-audit-report", sample, timeout.Token).ConfigureAwait(false);
                        }
                    }
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { error ??= "workstation_sysmon_unavailable"; }
            }
            if (workstationEventsActive && OperatingSystem.IsWindows() && policy.AdDc is null
                && assignment[WorkstationDefender.Request] is JsonObject defender
                && WorkstationDefender.ProfileAllows(WorkstationPolicy.Parse(policy.Workstations!)))
            {
                try
                {
                    var observation = WorkstationDefender.Collect(defender, _identity.AgentId, sourceHostId, policy.Revision,
                        clock.GetUtcNow(), _identity.Signer, DefenderProtectionReader.Observe, WorkstationDefenderJournal.Read, WindowsFirewallReader.Read);
                    if (observation is not null)
                    {
                        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        timeout.CancelAfter(TimeSpan.FromSeconds(2));
                        await http.PostAsync("/api/v1/agent/windows-audit-report", observation, timeout.Token).ConfigureAwait(false);
                    }
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { error ??= "workstation_defender_unavailable"; }
            }
            if (workstationEventsActive && OperatingSystem.IsWindows() && policy.AdDc is null
                && assignment[WorkstationAppControl.Request] is JsonObject appControl && workstation is not null)
            {
                try
                {
                    if (enrolled.ReadWindowsProductType() == "WinNT" && clock.GetElapsedTime(identityStarted) <= TimeSpan.FromMinutes(2))
                    {
                        var observation = WorkstationAppControl.Collect(appControl, _identity.AgentId, sourceHostId, policy.Revision,
                            identityClock, clock.GetUtcNow(), workstation, _identity.Signer,
                            new WorkstationAppControlJournal(() => enrolled.ReadWindowsProductType() == "WinNT"
                                && !cancellationToken.IsCancellationRequested && clock.GetElapsedTime(identityStarted) <= TimeSpan.FromMinutes(2)),
                            _files, Path.Combine(_options.StateDir, "audit"));
                        if (observation is not null)
                        {
                            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                            timeout.CancelAfter(TimeSpan.FromSeconds(2));
                            await http.PostAsync("/api/v1/agent/windows-audit-report", observation, timeout.Token).ConfigureAwait(false);
                        }
                    }
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested) { error ??= "workstation_app_control_unavailable"; }
            }
            active = eventActive || state == "active" && (policy.Snapshots.Count > 0 || policy.FileAudit is not null || policy.NpsModules.Count > 0);
            var capturePolicy = DcHistorySchedule.CapturePolicy(policy);
            if (!workstationEventsActive || _lastCapturePolicy != capturePolicy) _workstationCatchUpChannels.Clear();
            // Let inventory retry once before workstation events refill the freed spool.
            var yieldWorkstationCapture = workstationEventsActive && _yieldWorkstationCaptureForInventory;
            _yieldWorkstationCaptureForInventory = false;
            bool workstationNeedsInterval = false;
            bool historyComplete = false;
            bool historyNeedsInterval = false;
            bool historyYielded = false;
            long? dcCaptureStarted = null;
            Action? captureMoreDc = null;
            if (!eventActive || policy.AdDc is null)
            {
                ResetDcCaptureTurn();
                _dcCaptureRevision = null;
            }
            bool dcChanged = eventActive && policy.AdDc is not null
                && (_dcCaptureRevision != policy.Revision || _lastCapturePolicy != capturePolicy);
            if (dcChanged) ResetDcCaptureTurn();
            if (eventActive && !yieldWorkstationCapture && (_lastCapture is null || _lastCapturePolicy != capturePolicy
                || policy.AdDc is not null && (dcChanged || DcCatchUpPending)
                || _workstationCatchUpChannels.Count > 0
                || clock.GetUtcNow() - _lastCapture >= TimeSpan.FromSeconds(IntervalSeconds)))
            {
                var hostId = sourceHostId;
                var moduleId = policy.AdDc is not null ? AdDcModule.ModuleId : WorkstationsModule.ModuleId;
                var keyAudit = DcBackupKeyAudit.Setting(auditReport);
                var backupKeys = DcBackupKeyAudit.ReadInventory(keyAudit?[DcBackupKeyAudit.Inventory]);
                if (auditReport is not null) _backupKeys = backupKeys;
                else if (policy.AdDc is not null && policy.Control.DcAuditGroups?.Contains(DcAuditPlan.DpapiBackupKey) == true)
                {
                    // Without a report, key reads named by object identifier would be filtered out for good.
                    try { backupKeys = _audit?.BackupKeyObjects()?.ToHashSet(); }
                    catch (Exception exception) when (Skip(exception, "windows_audit_unavailable")) { }
                    backupKeys ??= _backupKeys;
                }
                var dc = policy.AdDc is not null ? new AdDcModule(hostId, AdDcConfig.Parse(policy.AdDc, _catalog), source!, _catalog,
                    backupKeys,
                    OperatingSystem.IsWindows() ? WindowsAuditApi.LapsAttributes : null,
                    OperatingSystem.IsWindows() && ProductType() == "LanmanNT"
                        ? WindowsAuditApi.ReadLocalController : null, _dcLogons) : null;
                var sigma = dc is null && assignment[WorkstationSigma.Key] is JsonObject grant && OperatingSystem.IsWindows()
                    && ProductType() == "WinNT" && clock.GetElapsedTime(identityStarted) <= TimeSpan.FromMinutes(2)
                    ? WorkstationSigma.Read(grant, _identity.AgentId, sourceHostId, policy.Revision, workstation, clock.GetUtcNow()) : null;
                var ws = workstation is not null ? new WorkstationsModule(hostId, workstation, source!,
                    protectionReader ?? (OperatingSystem.IsWindows() ? DefenderProtectionReader.Read : null),
                    policy.Control.AuditProcessCommandLine, collectExecutableEvidence: OperatingSystem.IsWindows(), sigma: sigma) : null;
                var deadline = Stopwatch.StartNew();
                var dcStarted = clock.GetTimestamp();
                dcCaptureStarted = dcStarted;
                string? workstationChannel = null;
                bool extendDc = dc is not null && !dcChanged && DcCatchUpPending && wasContinuingDc && !failed && error is null;
                var regularLimit = Math.Min(CaptureRunner.MaxBurst, policy.Control.BatchSize);
                var pendingPackets = _queue.Pending().Count(packet => packet.Envelope.ModuleId == moduleId);
                var regularBudget = regularLimit - pendingPackets;
                var enabledChannels = dc?.Config.Channels.Values.Count(enabled => enabled) ?? 0;
                int coldReads = 0;
                int regularTurn = Math.Clamp(policy.Control.BatchSize, 3, 12);
                int staleTurn = Math.Clamp(policy.Control.BatchSize * 3, 4, 48);
                CapturedPosition? dcPosition = null;

                void CaptureEventPackets(int budget)
                {
                    for (var step = 0; step < budget; step++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (dc is null && deadline.Elapsed >= CaptureRunner.WallBudget) break;
                        string? repetition = null;
                        if (dc is not null)
                        {
                            if (clock.GetElapsedTime(dcStarted) >= CaptureRunner.WallBudget) break;
                            int turn = _dcStaleBacklog ? staleTurn : regularTurn;
                            // A signed cursor permits the normal next channel or a repeat of the last one.
                            // Persist the in-memory turn through a new check-in without skipping a quiet channel.
                            if (_dcCatchUpChannel is not null && (enabledChannels <= 1 || _dcCatchUpPackets < turn
                                && clock.GetElapsedTime(_dcCatchUpTurnStarted) < DcTurnWallBudget)) repetition = _dcCatchUpChannel;
                            if (repetition is null && coldReads >= 2) break;
                        }
                        var observed = clock.GetUtcNow();
                        var result = dc?.Collect(dcPosition ?? Position(moduleId), observed, repetition)
                            ?? ws!.Collect(Position(moduleId), observed, workstationChannel);
                        if (result.Sample is null)
                        {
                            if (dc is not null) ResetDcCaptureTurn();
                            else _workstationCatchUpChannels.Clear();
                            break;
                        }
                        var packet = _queue.Capture(_identity.Signer, _identity.AgentId, result.Sample, clock.GetUtcNow());
                        captured++;
                        if (dc is not null)
                        {
                            dcPosition = new CapturedPosition(packet.Envelope.Generation, packet.Envelope.CursorAfter);
                            _dcCatchUpChannel = result.CatchUpChannel;
                            if (_dcCatchUpChannel is not null)
                            {
                                _dcSaturatedChannels.Add(_dcCatchUpChannel);
                                if (repetition is null)
                                {
                                    _dcCatchUpPackets = 1;
                                    _dcCatchUpTurnStarted = clock.GetTimestamp();
                                }
                                else _dcCatchUpPackets++;
                                _dcStaleBacklog = IsStaleDcPacket(result.Sample, observed);
                                _dcRotationRemaining = enabledChannels - 1;
                            }
                            else
                            {
                                if (JsonRead.TryString(result.Sample.Payload["header"]?["channel"], out var drainedChannel))
                                    _dcSaturatedChannels.Remove(drainedChannel);
                                _dcCatchUpPackets = 0;
                                _dcStaleBacklog = false;
                                coldReads++;
                                if (repetition is null) _dcRotationRemaining = Math.Max(0, _dcRotationRemaining - 1);
                            }
                            if (!DcCatchUpPending) break;
                        }
                        else
                        {
                            workstationChannel = result.CatchUpChannel;
                            if (workstationChannel is null)
                            {
                                workstationNeedsInterval = result.Sample.Payload["context"]?["workstations"]?["read_error"] is not null;
                                if (JsonRead.TryString(result.Sample.Payload["header"]?["channel"], out var finishedChannel))
                                    _workstationCatchUpChannels.Remove(finishedChannel);
                                break;
                            }
                            _workstationCatchUpChannels.Add(workstationChannel);
                        }
                    }
                }

                try { CaptureEventPackets(regularBudget); }
                catch (QueueFullException exception)
                {
                    error = exception.Code;
                    workstationNeedsInterval = workstationEventsActive;
                }
                if (extendDc && DcCatchUpPending && error is null)
                {
                    var remainingRate = policy.Control.RateLimitPerMinute - _attempts.Count;
                    var extendedLimit = Math.Min(24, Math.Min(policy.Control.BatchSize, remainingRate));
                    var extraBudget = extendedLimit - Math.Max(pendingPackets, regularLimit);
                    if (extraBudget > 0) captureMoreDc = () => CaptureEventPackets(extraBudget);
                }
                _lastCapture = clock.GetUtcNow();
                _lastCapturePolicy = capturePolicy;
                if (dc is not null) _dcCaptureRevision = policy.Revision;
            }
            if (eventActive && policy.AdDc is not null && policy.AdDcHistory is not null && !DcCatchUpPending && error is null && !failed)
            {
                var historyBudget = DcHistorySchedule.Budget(policy, _queue);
                if (historyBudget > 0)
                {
                    var historyStarted = dcCaptureStarted ?? clock.GetTimestamp();
                    var historySource = eventSource ?? (OperatingSystem.IsWindows() ? new EventLogBookmarkSource(_catalog, filterSecurity: true) : null);
                    var historyModule = new AdDcModule(sourceHostId, AdDcConfig.ParseHistory(policy.AdDcHistory, _catalog), historySource!, _catalog, history: true);
                    try
                    {
                        // Only independent readers may overlap. A single injected source is shared
                        // with live capture and must remain serial.
                        var isolated = ReferenceEquals(historySource, source) ? null : _historyRead;
                        (historyComplete, historyNeedsInterval) = DcHistorySchedule.Capture(historyBudget, historyModule,
                            _queue, _identity.Signer, _identity.AgentId, Position, clock, historyStarted, cancellationToken, ref captured, isolated);
                    }
                    catch (QueueFullException) { historyYielded = true; }
                    catch (Exception exception) when (Skip(exception, "agent_ad_dc_history_failed")) { historyNeedsInterval = true; }
                }
            }
            bool capturedWorkstationEvents = workstationEventsActive && captured > 0;
            bool capturedHardware = false;
            bool capturedSoftware = false;
            bool softwareAssigned = SoftwareAssigned(policy, assignment);
            if (state == "active")
            {
                if (policy.AdDc is null && policy.Workstations is { } hardwareConfig
                    && assignment[WorkstationHardware.Capability] is JsonValue capability && capability.TryGetValue<bool>(out var hardwareSupported)
                    && hardwareSupported && (hardwareReader is not null || OperatingSystem.IsWindows()))
                {
                    try
                    {
                        capturedHardware = await CaptureHardwareAsync(sourceHostId, WorkstationPolicy.Parse(hardwareConfig),
                            Position(WorkstationsModule.ModuleId), cancellationToken);
                        if (capturedHardware) captured++;
                    }
                    catch (QueueFullException exception)
                    {
                        error = exception.Code;
                        workstationNeedsInterval = true;
                        _yieldWorkstationCaptureForInventory = capturedWorkstationEvents;
                    }
                    catch (Exception exception) when (Skip(exception, "workstation_hardware_unavailable")) { StopHardwareRead(); }
                }
                else StopHardwareRead();
                if (softwareAssigned && policy.Workstations is { } softwareConfig && (softwareReader is not null || OperatingSystem.IsWindows()))
                {
                    try
                    {
                        var count = await CaptureSoftwareAsync(sourceHostId, WorkstationPolicy.Parse(softwareConfig),
                            Position(WorkstationsModule.ModuleId), cancellationToken);
                        captured += count;
                        capturedSoftware = count > 0;
                    }
                    catch (QueueFullException exception)
                    {
                        error = exception.Code;
                        workstationNeedsInterval = true;
                        _yieldWorkstationCaptureForInventory = capturedWorkstationEvents;
                    }
                    catch (Exception exception) when (Skip(exception, "workstation_software_unavailable")) { }
                }
                else StopSoftwareRead();
                foreach (var (moduleId, npsPolicy) in policy.NpsModules)
                {
                    var signature = CanonicalJson.Serialize(npsPolicy.Value);
                    if (_lastNpsCapture.TryGetValue(moduleId, out var last) && last.Policy == signature && clock.GetUtcNow() - last.At < TimeSpan.FromSeconds(IntervalSeconds)) continue;
                    try
                    {
                        var npsSource = npsEventSource;
                        var accountingSource = radiusSource;
                        if (OperatingSystem.IsWindows())
                        {
                            if (moduleId == NpsPolicy.Nps) npsSource ??= new NpsEventSource();
                            else accountingSource ??= new RadiusTailSource(new RadiusFileSystem());
                        }
                        var npsModule = moduleId == NpsPolicy.Nps ? new NpsModule(sourceHostId, npsPolicy, npsSource ?? throw new AgentException("agent_nps_native_unavailable")) : null;
                        var accountingModule = moduleId == NpsPolicy.Accounting ? new RadiusAccountingModule(sourceHostId, npsPolicy, accountingSource ?? throw new AgentException("agent_radius_native_unavailable")) : null;
                        var budget = Math.Min(16, policy.Control.BatchSize) - _queue.Pending().Count(p => p.Envelope.ModuleId == moduleId);
                        var deadline = Stopwatch.StartNew();
                        for (var step = 0; step < budget && deadline.Elapsed < CaptureRunner.WallBudget; step++)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            // The NPS importer requires the payload observation and signed envelope to name the same instant.
                            var observed = clock.GetUtcNow();
                            var sample = npsModule?.Collect(Position(moduleId), observed) ?? accountingModule!.Collect(Position(moduleId), observed);
                            if (accountingModule is not null) _accountingRead = (signature, observed, "readable");
                            _queue.Capture(_identity.Signer, _identity.AgentId, sample, observed); captured++;
                            if (npsModule is not null && sample.Payload["context"]!["tail_drained"]!.GetValue<bool>() || sample.CursorBefore == sample.CursorAfter) break;
                            if (accountingModule is not null && sample.Payload["records"]!.AsArray().Count == 0 && sample.Payload["context"]!["empty_progress_v1"] is null) break;
                        }
                        _lastNpsCapture[moduleId] = (clock.GetUtcNow(), signature);
                    }
                    catch (QueueFullException exception) { error = exception.Code; }
                    catch (Exception exception) when (Skip(exception, "nps_collection_unavailable"))
                    {
                        if (moduleId == NpsPolicy.Accounting) _accountingRead = (signature, clock.GetUtcNow(), (exception as AgentException)?.Code switch
                        {
                            "tail_accounting_file_not_observed" => "no_files",
                            "tail_inventory_failed" or "tail_reparse_point_forbidden" => "read_failed",
                            _ => "collection_blocked",
                        });
                    }
                }
                if (!fileAuditFailed && policy.FileAudit is { } filePolicy)
                {
                    try
                    {
                        bool permissionsOnly = !filePolicy.Workstation && !policy.FileAuditActivity;
                        var signature = sourceHostId + ":" + CanonicalJson.Serialize(filePolicy.Value) + ":" + permissionsOnly;
                        if (_lastFileCapture is null || signature != _lastFilePolicy || clock.GetUtcNow()-_lastFileCapture >= TimeSpan.FromSeconds(IntervalSeconds))
                        {
                            if (_fileModule is null || signature != _lastFilePolicy || filePolicy.Workstation)
                                _fileModule = CreateFileAuditModule(sourceHostId,filePolicy,permissionsOnly,policy.FileAuditActivity);
                            var budget=Math.Min(16,policy.Control.BatchSize)-_queue.Pending().Count(p => p.Envelope.ModuleId == FileAuditModule.ModuleId);
                            var deadline=Stopwatch.StartNew();
                            var savedLimit=_queue.MaxBytes; _queue.MaxBytes=Math.Min(savedLimit,filePolicy.Number("spool_bytes"));
                            bool catchUp = policy.FileAuditActivity;
                            try
                            {
                                for (var step=0; step<budget && deadline.Elapsed < TimeSpan.FromSeconds(filePolicy.Number("wall_seconds")); step++)
                                {
                                    cancellationToken.ThrowIfCancellationRequested();
                                    var position=Position(FileAuditModule.ModuleId);
                                    var observed=clock.GetUtcNow();
                                    var sample=_fileModule.Collect(position,observed);
                                    _queue.Capture(_identity.Signer,_identity.AgentId,sample,observed); captured++;
                                    if (sample.CursorAfter == sample.CursorBefore || position is not null && sample.Generation != position.Generation || sample.Payload["context"]?["read_error"] is not null
                                        || sample.Payload["records"]!.AsArray().Count == 0 && sample.FilteredCount == 0 && !(sample.LostCount > 0))
                                    {
                                        catchUp = false;
                                        break;
                                    }
                                }
                                _lastFileCapture=catchUp ? null : clock.GetUtcNow(); _lastFilePolicy=signature;
                            }
                            catch (QueueFullException exception) { partError ??= exception.Code; }
                            finally { _queue.MaxBytes=savedLimit; }
                        }
                    }
                    catch (Exception exception) when (Skip(exception, "file_audit_unavailable"))
                    {
                        fileAuditFailed = true;
                        _fileModule = null;
                    }
                }
                else _fileModule = null;
                try
                {
                    var snapshotResult = _snapshots.Tick(policy.Snapshots, _queue, _identity.Signer, _identity.AgentId, clock.GetUtcNow(), policy.Control.BatchSize, cancellationToken);
                    captured += snapshotResult.Captured;
                    if (error is null && snapshotResult.Failure is { } failure)
                    {
                        snapshotFailure = failure;
                        error = failure.Code;
                    }
                    if (_snapshots.Busy) IntervalSeconds = Math.Min(IntervalSeconds, 1);
                }
                catch (QueueFullException exception) { error = exception.Code; }
                catch (Exception exception) when (Skip(exception, "snapshot_unavailable")) { }
            }
            else
            {
                StopHardwareRead();
                StopSoftwareRead();
            }
            // Give the ordinary capture of every module first use of the shared durable queue.
            if (captureMoreDc is not null && error is null)
            {
                try { captureMoreDc(); }
                catch (QueueFullException)
                {
                    // The ordinary burst is already durable. Deliver it in the next cycle.
                }
            }
            // A new check-in still authorizes every burst. Failed delivery and the owner's rate limit
            // retain normal backoff.
            if (workstationNeedsInterval) _workstationCatchUpChannels.Clear();
            if (_hardwareRead is { IsCompleted: false } || _softwareRead is { IsCompleted: false })
                IntervalSeconds = Math.Min(IntervalSeconds, 1);
            if (state == "active" && (workstationEventsActive || policy.AdDc is not null || policy.FileAuditActivity || capturedHardware || softwareAssigned)
                && error is null && !failed
                && _attempts.Count < policy.Control.RateLimitPerMinute)
            {
                ContinueImmediately = capturedHardware || capturedSoftware || policy.AdDc is not null && DcCatchUpPending;
                if (!ContinueImmediately)
                {
                    var pending = _queue.Pending();
                    // Deferred software blocks delivery of the following workstation sequence.
                    var workstationCanContinue = workstationEventsActive && !workstationNeedsInterval && (softwareAssigned
                        || !pending.Any(packet => WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload)));
                    ContinueImmediately = workstationCanContinue && _workstationCatchUpChannels.Count > 0
                        || DcHistorySchedule.ContinueImmediately(policy, eventActive, _attempts.Count, historyNeedsInterval,
                            fileAuditDeferred, historyComplete, historyYielded, pending, _historyRead)
                        || pending.Any(packet => policy.FileAuditActivity && !fileAuditDeferred && packet.Envelope.ModuleId == FileAuditModule.ModuleId
                        || softwareAssigned && WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload)
                        // Empty observations stay on the normal collection interval.
                        || workstationCanContinue && packet.Envelope.ModuleId == WorkstationsModule.ModuleId
                            && (packet.Envelope.RecordCount > 0 || packet.Envelope.FilteredCount > 0 || packet.Envelope.LostCount > 0)
                            && (packet.Payload["context"] as JsonObject)?["workstations"] is JsonObject);
                }
            }
            // Use only idle time after capture and packet delivery. Never wait on a catch-up cycle.
            if (!ContinueImmediately && !failed && !fileAuditFailed && error is null && IntervalSeconds == policy.Control.IntervalSeconds
                && fileResult?.Report?["snapshots"] is JsonArray { Count: > 0 } pages
                && pages[0]?["has_more"]?.GetValue<bool>() == true)
            {
                var started = clock.GetTimestamp();
                try
                {
                    await _fileAuditReport.ContinueAsync(_fileAudit!,http,fileAuditReadDiagnostics,FileRemaining,
                        () => ReadPage()?.Report,cancellationToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (Skip(exception, "file_audit_unavailable")) { }
                FileAuditCycleTime += clock.GetElapsedTime(started);
            }
            _continueDcCatchUp = ContinueImmediately && eventActive && policy.AdDc is not null && DcCatchUpPending;
        }
        catch (Exception exception) when (exception is AgentException or ProtocolException)
        {
            _snapshots?.Cancel();
            transportError = exception as TransportException;
            error = exception is AgentException agent ? agent.Code : ((ProtocolException)exception).Code;
            if (error is "agent_bootstrap_expired" or "agent_bootstrap_rejected") error = "agent_identity_missing_reenroll_required";
            failed = true;
            active = false;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        { error = "agent_cycle_failed"; transportError = null; failed = true; active = false; }
        if (transportError is not null && (error is null || error == transportError.Code || transportError.Code == "agent_bootstrap_rejected"))
            return Finish(error ?? transportError.Code, active, captured, failed, transportError.Detail, moduleErrors: moduleErrors);
        return Finish(error ?? (failed ? "agent_delivery_pending" : null), active, captured, failed,
            snapshotFailure?.Code == error ? snapshotFailure?.Detail : null, fileAuditDeferred, moduleErrors, partError);
    }

    private bool DcCatchUpPending => _dcSaturatedChannels.Count != 0 || _dcRotationRemaining > 0;

    private void ResetDcCaptureTurn()
    {
        _dcCatchUpChannel = null;
        _dcRotationRemaining = 0;
        _dcCatchUpPackets = 0;
        _dcCatchUpTurnStarted = 0;
        _dcStaleBacklog = false;
        _dcSaturatedChannels.Clear();
    }

    private static bool IsStaleDcPacket(Sample sample, DateTimeOffset observed)
    {
        var rows = sample.Payload["records"] as JsonArray;
        return rows is { Count: > 0 }
            && Iso8601.TryParseUtc(rows[^1]?["payload"]?["time_created"]?.ToString(), out var latest)
            && observed - latest >= TimeSpan.FromMinutes(15);
    }

    private async Task<bool> CaptureHardwareAsync(string host, WorkstationPolicy policy, CapturedPosition? position, CancellationToken ct)
    {
        if (_hardwareHost != host)
        {
            StopHardwareRead();
            _hardwareHost = host;
        }
        if (_nextHardwareRead is { } due && clock.GetUtcNow() < due) return false;
        // Keep at most one inventory in the durable queue and compare against the
        // last acknowledged content after delivery has had a chance to run.
        if (_queue!.Pending().Any(packet => WorkstationHardware.IsPacket(packet.Envelope, packet.Payload))) return false;
        if (_hardwareRead is null)
        {
            _hardwareCancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var token = _hardwareCancellation.Token;
            _hardwareRead = hardwareReader is not null ? hardwareReader(token)
                : OperatingSystem.IsWindows() ? WorkstationHardwareReader.ReadAsync(token) : Task.FromResult<JsonObject?>(null);
        }
        if (!_hardwareRead.IsCompleted) return false;
        var snapshot = await _hardwareRead;
        var observed = clock.GetUtcNow();
        var sample = snapshot is null ? null : WorkstationHardware.Collect(snapshot, _queue.WorkstationHardwareDigest(), host, policy, position, observed);
        if (sample is not null) _queue.Capture(_identity!.Signer, _identity.AgentId, sample, observed);
        StopHardwareRead();
        _nextHardwareRead = observed + (snapshot is null ? TimeSpan.FromMinutes(5) : TimeSpan.FromHours(24));
        return sample is not null;
    }

    private void StopHardwareRead()
    {
        _hardwareCancellation?.Cancel();
        _hardwareCancellation?.Dispose();
        _hardwareCancellation = null;
        _hardwareRead = null;
        _nextHardwareRead = null;
    }

    internal JsonObject? CollectCertificateAuthority(AgentPolicy policy, JsonObject assignment, Func<string?> productType,
        AgentIdentity identity, string sourceHostId, DateTimeOffset identityClock, long identityStarted,
        CertificateAuthorityAudit.IJournal? journal = null)
    {
        if (policy.Control.State != "active" || policy.Workstations is not null
            || assignment[CertificateAuthorityAudit.Request] is not JsonObject request
            || productType() != (policy.AdDc is null ? "ServerNT" : "LanmanNT")
            || clock.GetElapsedTime(identityStarted) > TimeSpan.FromMinutes(2))
            return null;
        if (journal is null && OperatingSystem.IsWindows())
            journal = new CertificateAuthorityJournal(productType, sourceHostId);
        if (journal is null) return null;
        return CertificateAuthorityAudit.Collect(request, identity.AgentId, sourceHostId, policy.Revision,
            identityClock, clock.GetUtcNow(), identity.Signer, journal);
    }

    private static bool SoftwareAssigned(AgentPolicy policy, JsonObject assignment) =>
        policy.AdDc is null && policy.Workstations is not null
        && assignment[WorkstationSoftware.Capability] is JsonValue feature && feature.TryGetValue<bool>(out var enabled) && enabled;

    private async Task<int> CaptureSoftwareAsync(string host, WorkstationPolicy policy, CapturedPosition? position, CancellationToken ct)
    {
        if (_softwareHost != host)
        {
            StopSoftwareRead();
            _softwareHost = host;
        }
        var now = clock.GetUtcNow();
        var sent = _queue!.WorkstationSoftwareSent();
        bool pending = _queue.Pending().Any(packet => WorkstationSoftware.IsPacket(packet.Envelope, packet.Payload));
        bool refreshDue = !pending && _softwareRead is null && sent is { } last && now - last.At >= TimeSpan.FromHours(4);
        if ((_nextSoftwareRead is null || now >= _nextSoftwareRead || refreshDue) && _softwareRead is not { IsCompleted: false })
        {
            StopSoftwareRead(resetSchedule: false);
            _nextSoftwareRead = now + TimeSpan.FromHours(1);
            _softwareCancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
            _softwareRead = ReadWithTimeAsync(_softwareCancellation.Token);
        }
        if (_softwareRead is not { IsCompleted: true }) return 0;
        (JsonArray Observations, DateTimeOffset CheckedAt) reading;
        try { reading = await _softwareRead; }
        catch
        {
            StopSoftwareRead(resetSchedule: false);
            throw;
        }
        // Keep reading on schedule during delivery backpressure. Only one batch
        // can be in flight, so retain the most recent read until delivery catches up.
        if (pending) return 0;
        var batch = WorkstationSoftware.Collect(reading.Observations, sent, host, policy, position, reading.CheckedAt);
        int captured = batch is null ? 0 : _queue.CaptureWorkstationSoftware(_identity!.Signer, _identity.AgentId, batch, reading.CheckedAt);
        StopSoftwareRead(resetSchedule: false);
        return captured;

        async Task<(JsonArray, DateTimeOffset)> ReadWithTimeAsync(CancellationToken token)
        {
            var read = softwareReader is not null ? softwareReader(token)
                : OperatingSystem.IsWindows() ? WorkstationSoftwareReader.ReadAsync(token,
                    warning => logger?.LogWarning("Workstation AppX inventory: {Warning}", warning))
                : Task.FromResult(new JsonArray());
            return (await read.ConfigureAwait(false), clock.GetUtcNow());
        }
    }

    private void StopSoftwareRead(bool resetSchedule = true)
    {
        _softwareCancellation?.Cancel();
        _softwareCancellation?.Dispose();
        _softwareCancellation = null;
        _softwareRead = null;
        if (resetSchedule) _nextSoftwareRead = null;
    }

    private string ProbeRights(AgentPolicy policy, IEventLogSource? source, string hostId)
    {
        if (policy.RightsProbeRequest is null || source is null) return "unavailable";
        // Event Log access does not prove LDAP/SYSVOL access under the service identity.
        if (policy.Snapshots.Count > 0 || policy.FileAudit is not null || policy.NpsModules.Count > 0) return "unavailable";
        try
        {
            IEnumerable<string> channels = policy.Workstations is not null ? WorkstationPolicy.Parse(policy.Workstations).EnabledChannels
                : policy.AdDc is not null ? AdDcConfig.Parse(policy.AdDc, _catalog).Channels.Where(pair => pair.Value).Select(pair => pair.Key) : [];
            foreach (var channel in channels) source.Read(channel, ChannelProgress.Start(hostId), 1);
            return "allowed";
        }
        catch (EventLogReadException exception) { return exception.Diagnostic?.WinError == 5 ? "denied" : "unavailable"; }
    }

    private string StateDirectory => Path.TrimEndingDirectorySeparator(_options.StateDir);

    private string StateParent => Path.GetDirectoryName(StateDirectory) ?? StateDirectory;

    private string ReenrollmentStage => Path.Combine(StateParent, "previous-pending-" + Path.GetFileName(StateDirectory));

    private string ReenrollmentState => ReenrollmentDirectory(_options);

    private string ReenrollmentArchivedMarker => Path.Combine(ReenrollmentState, "archived");

    private string QueuePath => Path.Combine(_options.StateDir, "queue");

    private void LockState()
    {
        if (_stateLock is not null) return;
        _files.EnsureDirectory(_options.StateDir);
        try
        {
            _stateLock = new FileStream(Path.Combine(_options.StateDir, "agent.lock"), FileMode.OpenOrCreate,
                FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException) { throw new AgentException("agent_state_locked"); }
    }

    private void OpenQueue() =>
        _queue ??= new FilePacketQueue(QueuePath, _files, _options.SpoolMaxBytes, _options.SpoolMaxAgeSeconds, clock);

    private void ArchiveIdentity(HostIdentityStore store)
    {
        // Queue packets and capture checkpoints belong to the old signer and identity.
        // Stage the moves so a retry can finish an interrupted archive before creating new state.
        var stage = ReenrollmentStage;
        _files.EnsureDirectory(stage);
        _queue?.Dispose();
        _queue = null;
        _delivery = null;
        _snapshots?.Cancel(clearFailures: true);
        StopHardwareRead();
        StopSoftwareRead();
        _lastCapture = null;
        ResetDcCaptureTurn();
        _dcCaptureRevision = null;
        _lastFileCapture = null;
        _fileModule = null;
        _lastNpsCapture.Clear();
        _attempts.Clear();
        try { Directory.Move(QueuePath, Path.Combine(stage, "queue")); }
        catch (DirectoryNotFoundException) when (!Directory.Exists(QueuePath)) { }
        store.ArchiveIdentity(stage);
        var utc = clock.GetUtcNow().UtcDateTime.ToString("yyyyMMdd'T'HHmmssfffffff'Z'", CultureInfo.InvariantCulture);
        var archive = Path.Combine(StateParent, $"previous-{utc}-{Guid.NewGuid():N}");
        Directory.Move(stage, archive);
        _pendingArchive = archive;
    }

    private bool HasFinishedReenrollment() =>
        File.Exists(Path.Combine(ReenrollmentState, "identity.json"))
        || File.Exists(ReenrollmentArchivedMarker);

    private bool HasStateToArchive() =>
        Directory.Exists(ReenrollmentStage)
        || Directory.Exists(QueuePath)
        || File.Exists(Path.Combine(_options.StateDir, "identity.json"))
        || File.Exists(Path.Combine(_options.StateDir, "identity-key.json"))
        || File.Exists(Path.Combine(_options.StateDir, "host.json"));

    private void DeleteReenrollmentFiles()
    {
        if (!Directory.Exists(ReenrollmentState)) return;
        foreach (var file in Directory.EnumerateFiles(ReenrollmentState)) _files.Delete(file);
    }

    private void DeleteReenrollmentState()
    {
        if (!Directory.Exists(ReenrollmentState)) return;
        try { Directory.Delete(ReenrollmentState, recursive: true); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
    }

    private void PromoteReenrollment(HostIdentityStore store)
    {
        var marker = ReenrollmentArchivedMarker;
        if (!File.Exists(marker))
        {
            if (HasStateToArchive()) ArchiveIdentity(store);
            _files.WriteAtomic(marker, "1"u8.ToArray());
        }
        CreateReenrollmentStore(_options).PromoteIdentity(_options.StateDir);
        Directory.Delete(ReenrollmentState, recursive: true);
        if (_pendingArchive is { } archived)
        {
            var queue = Path.Combine(archived, "queue");
            ReplacedRegistrationPackets = Directory.Exists(queue) ? Directory.EnumerateFiles(queue, "*.packet").Count() : 0;
            ReplacedRegistration = Path.GetFileName(archived);
            _pendingArchive = null;
        }
    }

    private string? ReadBootstrap()
    {
        if (_options.TokenFile is { Length: > 0 } path)
        {
            if (!File.Exists(path)) return null;
            if (new FileInfo(path).Length > 8192 || new FileInfo(path).LinkTarget is not null) throw new AgentException("agent_bootstrap_invalid");
            var raw = File.ReadAllText(path);
            if (!raw.TrimStart().StartsWith('{') && clock.GetUtcNow() - File.GetLastWriteTimeUtc(path) > TimeSpan.FromHours(1)) throw new AgentException("agent_bootstrap_expired");
            return raw;
        }
        var savedPath = Path.Combine(_options.StateDir, "bootstrap.json");
        // A fresh token explicitly supplied by a reinstall replaces a retained expired bootstrap.
        var registryToken = OperatingSystem.IsWindows() ? MsiConfiguration.ReadToken() : null;
        var saved = registryToken is null ? _files.ReadAll(savedPath) : null;
        IKeyProtector protector = OperatingSystem.IsWindows() ? new DpapiKeyProtector() : new RestrictedFileKeyProtector();
        if (registryToken is not null)
        {
            // Validate before retaining anything; remove the MSI's transient registry token only after durable protection.
            EnrollmentInput.Parse(registryToken, clock.GetUtcNow());
            var bytes = Encoding.UTF8.GetBytes(registryToken);
            try
            {
                saved = CanonicalJson.ToBytes(new JsonObject { ["protection"] = protector.Name, ["data"] = Convert.ToBase64String(protector.Protect(bytes)),
                    ["created_at"] = Iso8601.Format(clock.GetUtcNow()) });
                _files.WriteAtomic(savedPath, saved);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
            if (OperatingSystem.IsWindows()) MsiConfiguration.ClearToken();
        }
        if (saved is null) return null;
        if (saved.Length > 32768) throw new AgentException("agent_bootstrap_invalid");
        var body = JsonNode.Parse(saved)!.AsObject();
        if (body["protection"]?.GetValue<string>() != protector.Name || !Iso8601.TryParseUtc(body["created_at"]?.GetValue<string>(), out var created)) throw new AgentException("agent_bootstrap_invalid");
        var clear = protector.Unprotect(Convert.FromBase64String(body["data"]!.GetValue<string>()));
        try
        {
            var token = Encoding.UTF8.GetString(clear);
            var input = EnrollmentInput.Parse(token, clock.GetUtcNow());
            bool packaged = !string.IsNullOrEmpty(_options.CaCertificate) && input.ComputerEntityId is null;
            if (!packaged && clock.GetUtcNow() - created > TimeSpan.FromSeconds(input.ComputerEntityId is null ? 3600 : 604800))
                throw new AgentException("agent_bootstrap_expired");
            return token;
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    private void ClearBootstrap()
    {
        if (_options.TokenFile is { Length: > 0 } path && File.Exists(path)) File.Delete(path);
        _files.Delete(Path.Combine(_options.StateDir, "bootstrap.json"));
        if (OperatingSystem.IsWindows() && string.IsNullOrEmpty(_options.TokenFile)) MsiConfiguration.ClearToken();
    }

    private AgentHttpClient NewHttp(AgentIdentity? identity, ServerCaPin? nextCa = null)
    {
        if (transportFactory is not null) return transportFactory(identity);
        var roots = new X509Certificate2Collection();
        if (!string.IsNullOrEmpty(_options.CaBundle)) roots.ImportFromPemFile(_options.CaBundle);
        if (!string.IsNullOrEmpty(_options.CaCertificate))
        {
            if (string.IsNullOrEmpty(_options.CaFingerprint)) throw new AgentException("agent_config_invalid");
            try { roots.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(_options.CaCertificate))); }
            catch (Exception error) when (error is FormatException or CryptographicException) { throw new AgentException("agent_config_invalid"); }
        }
        var server = new Uri(_options.ServerUrl);
        // Only the TLS leaf authenticated by the pinned identity pool can authorize a command.
        // Never take a verification key from the assignment or from the agent itself.
        byte[]? primaryLeaf = null, nextLeaf = null;
        var current = AgentHttp.Create(server, identity?.Certificate, roots, _options.CaFingerprint,
            bytes => Volatile.Write(ref primaryLeaf, bytes));
        try
        {
            var next = nextCa is null ? null : AgentHttp.Create(server, identity?.Certificate,
                new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(nextCa.Certificate))),
                nextCa.Fingerprint, bytes => Volatile.Write(ref nextLeaf, bytes));
            return new AgentHttpClient(current, clientCertificateConfigured: identity is not null, nextServer: next,
                verifiedServer: identity != null && ServerCaPin.IsFingerprint(_options.CaFingerprint)
                    ? useNext => useNext ? Volatile.Read(ref nextLeaf) : Volatile.Read(ref primaryLeaf) : null);
        }
        catch
        {
            current.Dispose();
            throw;
        }
    }

    private ServerCaPin? ReadNextServerCa() => OperatingSystem.IsWindows() && transportFactory is null
        ? MsiConfiguration.ReadNextServerCa(_options.CaFingerprint, clock.GetUtcNow()) : null;

    private void Use(AgentIdentity identity)
    {
        AgentHttpClient next;
        ServerCaPin? nextCa;
        try
        {
            nextCa = ReadNextServerCa();
            if (_identity?.Certificate.Thumbprint == identity.Certificate.Thumbprint && _http is not null
                && _nextServerCa == nextCa) { identity.Dispose(); return; }
            next = NewHttp(identity, nextCa);
        }
        catch { identity.Dispose(); throw; }
        _fileAuditCatalog?.Cancel();
        _fileAuditReport.Cancel();
        _http?.Dispose();
        _identity?.Dispose();
        _identity = identity;
        _http = next;
        _nextServerCa = nextCa;
        _delivery = null;
    }

    private CycleStatus Finish(string? error, bool active, int captured, bool failed, string? detail = null,
        bool fileAuditDeferred = false, JsonObject? moduleErrors = null, string? partError = null)
    {
        var reportedError = error ?? (fileAuditDeferred ? "agent_delivery_pending" : null) ?? partError;
        // Writing the status must not depend on reading the queue again: a queue that cannot be read is
        // reported in the status (packets stay on disk) and read once more in the next cycle.
        var pending = _lastPending;
        (long Count, string? Reason)? quarantine = null;
        try
        {
            if (_queue is not null)
            {
                pending = _queue.Pending().Count;
                quarantine = _queue.FileAuditQuarantine();
            }
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            error ??= exception is AgentException unreadable ? unreadable.Code : "agent_spool_unreadable";
            failed = true;
        }
        _lastPending = pending;
        var observed = Iso8601.Format(clock.GetUtcNow());
        var snapshotFailures = _snapshots?.Failures.ToDictionary();
        var catalogDiagnostic = _fileAuditCatalog?.Diagnostic;
        foreach (var name in new[] { "last-cycle.json", "status.json" })
        {
            try
            {
                var status = new JsonObject
                { ["observed_at_utc"] = observed, ["collection_active"] = active, ["error_code"] = error ?? reportedError, ["pending_packets"] = pending };
                if (name == "status.json" && detail is not null) status["error_detail"] = detail;
                if (name == "status.json" && moduleErrors is { Count: > 0 }) status["module_errors"] = moduleErrors;
                if (name == "status.json" && _audit?.ReadbackError is { } auditError) status["windows_audit_readback_error"] = auditError;
                if (_fileAuditReport.Error is { } fileReportError) status["file_audit_report_error"] = fileReportError;
                // The v1 server receipt only accepts the scope result, not a separate global SACL field.
                if (_fileAudit?.GlobalSaclState is { } globalSacl) status["file_audit_global_sacl"] = globalSacl;
                if (quarantine is { Count: > 0 } rejected)
                    status["file_audit_quarantine"] = new JsonObject
                    { ["count"] = rejected.Count, ["last_rejection_reason"] = rejected.Reason };
                if (catalogDiagnostic is { } catalog)
                    status["file_audit_catalog"] = new JsonObject
                    {
                        ["enumeration_error"] = catalog.EnumerationError, ["native_status"] = catalog.NativeStatus,
                        ["report_error"] = catalog.ReportError, ["http_status"] = catalog.HttpStatus
                    };
                if (name == "status.json" && snapshotFailures is { Count: > 0 })
                    status["snapshot_errors"] = new JsonObject(snapshotFailures.Select(item => KeyValuePair.Create(item.Key,
                        (JsonNode?)new JsonObject { ["error_code"] = item.Value.Code, ["error_detail"] = item.Value.Detail })));
                _files.WriteAtomic(Path.Combine(_options.StateDir, name), CanonicalJson.ToBytes(status));
            }
            catch (Exception exception) when (exception is AgentException or IOException or UnauthorizedAccessException)
            { error ??= "agent_cycle_status_write_failed"; failed = true; }
        }
        if (error is not null || failed) ContinueImmediately = false;
        return new(error ?? reportedError, active, captured, pending, failed)
        { ErrorDetail = detail, SnapshotFailures = snapshotFailures, FileAuditCatalog = catalogDiagnostic };
    }

    private JsonObject? ReconcileNpsAudit(AgentPolicy policy)
    {
        if (!Guid.TryParseExact(_identity?.AgentId, "D", out var registration)) return null;
        var now = clock.GetUtcNow();
        var active = policy.NpsAuditReportV1 && policy.NpsModules.ContainsKey(NpsPolicy.Nps);
        if (_npsAudit is null && OperatingSystem.IsWindows())
            _npsAudit = new NpsWindowsAudit(_options.StateDir, _files, new WindowsAuditApi(), NativeNpsService.ReadState);
        var observation = _npsAudit?.Reconcile(registration, active, active && policy.NpsAuditManage, now);
        if (!policy.NpsAuditReportV1) return null;
        string accounting = "not_assigned";
        string? checkedAt = null;
        if (policy.NpsModules.TryGetValue(NpsPolicy.Accounting, out var source))
        {
            accounting = "awaiting_read";
            if (_accountingRead is { } read && read.Policy == CanonicalJson.Serialize(source.Value) && now >= read.At
                && now - read.At <= TimeSpan.FromSeconds(Math.Clamp(policy.Control.IntervalSeconds * 3L, 900, 3600)))
            {
                accounting = read.State;
                checkedAt = Iso8601.Format(read.At);
            }
        }
        return new JsonObject { ["windows"] = observation, ["accounting_state"] = accounting, ["accounting_checked_at"] = checkedAt };
    }

    private FileAuditModule CreateFileAuditModule(string host, FileAuditPolicy policy, bool permissionsOnly, bool activity)
    {
        var source = fileEventSource;
        var checkPath = filePathCheck;
        var checkAccount = fileAccountCheck;
        Func<string,string,string?>? pathKind = null;
        if (OperatingSystem.IsWindows())
        {
            source ??= new FileAuditEventSource(policy);
            if (checkPath is null)
            {
                var native = new NativeFileAuditApi();
                checkPath = native.CheckPath;
                if (activity) pathKind = native.CheckPathKind;
            }
            checkAccount ??= new FileAuditAccounts().IsUser;
        }
        if (source is null || checkPath is null) throw new AgentException("file_audit_native_unavailable");
        return new FileAuditModule(host,policy,source,checkPath,checkAccount,permissionsOnly:permissionsOnly,pathKind:pathKind);
    }

    public void Dispose()
    {
        _historyRead.Dispose();
        StopHardwareRead();
        StopSoftwareRead();
        _snapshots?.Dispose();
        _fileAuditCatalog?.Dispose();
        _fileAuditReport.Dispose();
        _http?.Dispose();
        _identity?.Dispose();
        _queue?.Dispose();
        _stateLock?.Dispose();
    }
}

// Used by the real cycle after check-in. Keep the rolling allowance shared by all modules.
internal static class DcHistorySchedule
{
    private static readonly HashSet<string> HistoryOnly = [FilePacketQueue.HistoryModuleId];

    internal readonly record struct LastObservation(DateTimeOffset? At, long? Revision, string? CapturePolicy, bool CatchUpPending);

    internal readonly record struct WakeBudget(LastObservation Observation, TimeSpan Reduction)
    {
        // The worker has already skipped its delay after a slow synchronous acknowledgement.
        // Align only the next pause with the original cadence. Never replay missed check-ins
        // or charge time from an earlier observation to the newly captured live packet.
        internal TimeSpan Carry(AgentPolicy policy, LastObservation current, bool hasFileAuditReport)
        {
            if (Reduction <= TimeSpan.Zero || Observation != current || hasFileAuditReport
                || !SupportsIdleHistory(policy, current)) return TimeSpan.Zero;
            var cadence = Backoff.Delay(policy.Control.IntervalSeconds, 0);
            return Reduction > cadence ? TimeSpan.FromTicks(Reduction.Ticks % cadence.Ticks) : TimeSpan.Zero;
        }
    }

    internal static string CapturePolicy(AgentPolicy policy) =>
        CanonicalJson.Serialize(new JsonObject { ["dc"] = policy.AdDc?.DeepClone(), ["ws"] = policy.Workstations?.DeepClone() });

    // Delivery runs before capture. Only use a healthy worker wake strictly between DC observations.
    // The previous send expires on its own clock, not on the earlier observation timestamp.
    private static bool SupportsIdleHistory(AgentPolicy policy, LastObservation last)
    {
        if (policy.Control.RateLimitPerMinute != 1 || policy.Control.State != "active"
            || policy.AdDc is null || policy.AdDcHistory is null || last.At is null
            || last.CatchUpPending || last.Revision != policy.Revision) return false;
        // These sources can require packets on independent schedules.
        if (policy.Workstations is not null || policy.Snapshots.Count != 0 || policy.NpsModules.Count != 0
            || policy.FileAudit is not null || policy.FileAuditActivity) return false;
        return last.CapturePolicy == CapturePolicy(policy);
    }

    private static bool HasIdleWindow(AgentPolicy policy, LastObservation last, DateTimeOffset now)
    {
        if (last.At is not { } captured) return false;
        var elapsed = now - captured;
        var minute = TimeSpan.FromMinutes(1);
        return elapsed >= minute && elapsed + minute <= TimeSpan.FromSeconds(policy.Control.IntervalSeconds)
            && SupportsIdleHistory(policy, last);
    }

    // AgentPolicy normalizes this to the smallest of the module limit, collection limit and four.
    private static int BatchSize(AgentPolicy policy) =>
        policy.AdDcHistory?["batch_size"]?.GetValue<int>() ?? AdDcConfig.HistoryMaxBatchSize;

    internal static async Task<DeliveryResult> DeliverAsync(PacketDelivery delivery, AgentPolicy policy,
        Queue<DateTimeOffset> attempts, DateTimeOffset now, TimeProvider clock, CancellationToken cancellationToken,
        bool deferFileAudit = false, bool fileAuditDisabledByPolicy = false, bool deferWorkstationSoftware = false,
        string? workstationRevision = null, LastObservation last = default, TimeSpan fileAuditTime = default,
        bool hasFileAuditReport = false, TimeSpan lateBy = default)
    {
        while (attempts.TryPeek(out var attempted) && now - attempted >= TimeSpan.FromMinutes(1)) attempts.Dequeue();
        HistorySendWindow? window = null;
        // Reconciliation can still produce a File Audit report after its assignment was removed.
        if (!hasFileAuditReport && attempts.Count == 0 && HasIdleWindow(policy, last, now))
        {
            var untilWake = WorkerDelay.Calculate(policy.Control.IntervalSeconds, 0, null, fileAuditTime, lateBy);
            var untilCapture = TimeSpan.FromSeconds(policy.Control.IntervalSeconds) - (clock.GetUtcNow() - last.At!.Value);
            if (untilWake > TimeSpan.Zero) window = new(clock, untilWake, untilCapture);
        }
        try
        {
            var result = await delivery.DeliverOnceAsync(
                batchSize: BatchSize(policy), batchedModules: policy.AdDcHistory is null ? null : HistoryOnly,
                limit: Math.Max(0, policy.Control.RateLimitPerMinute - attempts.Count),
                cancellationToken: cancellationToken, deferFileAudit: deferFileAudit,
                fileAuditDisabledByPolicy: fileAuditDisabledByPolicy, deferWorkstationSoftware: deferWorkstationSoftware,
                workstationRevision: workstationRevision, historyWindow: window).ConfigureAwait(false);
            if (window?.AttemptedAt is null)
                for (var i = 0; i < result.Attempted; i++) attempts.Enqueue(now);
            return result;
        }
        finally
        {
            // An idle attempt is the only send in this cycle, even when timeout or shutdown interrupts it.
            if (window?.AttemptedAt is { } started) attempts.Enqueue(started);
        }
    }

    // A single owner polls the result after a fresh check-in. Only the module and immutable
    // starting position cross the thread boundary. Signing and durable progress stay in Capture.
    internal sealed class HistoryRead : IDisposable
    {
        private sealed record Assignment(IPacketQueue Queue, string Agent, string Host, long Revision,
            string CapturePolicy, string History);
        private Assignment? _assignment;
        // Opaque bookmarks without advancing record IDs are private to the module.
        // Continue with that instance only after the queue confirms its next position.
        private AdDcModule? _module;
        private CapturedPosition? _position;
        private CapturedPosition? _completedAt;
        private bool _complete;
        private Task<CollectResult>? _read;
        private CancellationTokenSource? _stop;
        internal Task? Completion => _read;

        internal void Reconcile(AgentPolicy policy, IPacketQueue queue, string agentId, string hostId)
        {
            var current = policy.Control.State == "active" && policy.AdDc is not null && policy.AdDcHistory is not null
                ? new Assignment(queue, agentId, hostId, policy.Revision, CapturePolicy(policy),
                    CanonicalJson.Serialize(policy.AdDcHistory))
                : null;
            if (_assignment != current || _stop?.IsCancellationRequested == true) Invalidate();
            _assignment = current;
        }

        private static Task<CollectResult> Start(AdDcModule module, CapturedPosition? position,
            DateTimeOffset now, CancellationToken token) => Task.Run(() =>
        {
            token.ThrowIfCancellationRequested();
            var result = module.Collect(position, now);
            token.ThrowIfCancellationRequested();
            return result;
        }, token);

        internal CollectResult? Poll(AdDcModule module, CapturedPosition? position, DateTimeOffset now,
            CancellationToken token)
        {
            if (_assignment is null) return null;
            // Once all configured channels have a confirmed end cursor, polling an
            // unchanged assignment must not keep generating empty check-ins.
            if (_complete && position == _completedAt) return new CollectResult(null, null);
            _complete = false;
            if (_position != position || _stop?.IsCancellationRequested == true) Invalidate();
            if (_read is null)
            {
                _position = position;
                _stop = CancellationTokenSource.CreateLinkedTokenSource(token);
                _module ??= module;
                _read = Start(_module, position, now, _stop.Token);
                return null;
            }
            if (!_read.IsCompleted || _stop!.IsCancellationRequested) return null;
            try
            {
                var result = _read.GetAwaiter().GetResult();
                token.ThrowIfCancellationRequested();
                if (_stop.IsCancellationRequested)
                {
                    _module = null;
                    return null;
                }
                if (result.Sample is null)
                {
                    _complete = true;
                    _completedAt = position;
                    _module = null;
                }
                return result;
            }
            finally { Clear(); }
        }

        internal void Confirm(Sample sample, CapturedPosition accepted)
        {
            if (sample.Generation == accepted.Generation && sample.CursorAfter == accepted.CursorAfter)
                _position = accepted;
            else Invalidate();
        }

        internal void Invalidate() => Retire(wait: false);

        private void Clear()
        {
            _read = null;
            _stop!.Dispose();
            _stop = null;
        }

        private void Retire(bool wait)
        {
            _module = null;
            _position = null;
            _complete = false;
            _completedAt = null;
            if (_read is null) return;
            _stop!.Cancel();
            if (!wait && !_read.IsCompleted) return;
            // Read is synchronous and has no cancellation contract. Discard superseded
            // outcomes, but never release ownership on shutdown until Read actually exits.
            try { _read.GetAwaiter().GetResult(); }
            catch (Exception) when (_read.IsCanceled || _read.IsFaulted) { }
            finally { Clear(); }
        }

        public void Dispose()
        {
            _assignment = null;
            Retire(wait: true);
        }
    }

    internal static int Budget(AgentPolicy policy, IPacketQueue queue) =>
        Math.Max(0, BatchSize(policy) - queue.Pending().Count(packet => packet.Envelope.ModuleId == FilePacketQueue.HistoryModuleId));

    internal static (bool Complete, bool NeedsInterval) Capture(int budget, AdDcModule module, IPacketQueue queue,
        IPacketSigner signer, string agentId, Func<string, CapturedPosition?> position, TimeProvider clock,
        long started, CancellationToken cancellationToken, ref int captured, HistoryRead? reader = null)
    {
        CapturedPosition? historyPosition = null;
        try
        {
            for (var step = 0; step < budget; step++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (clock.GetElapsedTime(started) >= CaptureRunner.WallBudget) break;
                var cursor = historyPosition ?? position(FilePacketQueue.HistoryModuleId);
                var result = reader is null ? module.Collect(cursor, clock.GetUtcNow())
                    : reader.Poll(module, cursor, clock.GetUtcNow(), cancellationToken);
                cancellationToken.ThrowIfCancellationRequested();
                if (result is null) break;
                if (result.Sample is null) return (true, false);
                var packet = queue.Capture(signer, agentId, result.Sample, clock.GetUtcNow());
                captured++;
                historyPosition = new CapturedPosition(packet.Envelope.Generation, packet.Envelope.CursorAfter);
                reader?.Confirm(result.Sample, historyPosition);
                if (result.Sample.Payload["context"]?["ad_dc"]?["read_error"] is not null) return (false, true);
            }
            return (false, false);
        }
        catch
        {
            reader?.Invalidate();
            throw;
        }
    }

    internal static bool ContinueImmediately(AgentPolicy policy, bool eventActive, int attempts, bool needsInterval,
        bool fileAuditDeferred, bool complete, bool yielded, IReadOnlyList<SignedPacket> pending, HistoryRead? reader = null)
    {
        if (policy.AdDc is null || attempts >= policy.Control.RateLimitPerMinute) return false;
        if (pending.Any(packet => packet.Envelope.ModuleId == AdDcModule.ModuleId)) return true;
        return eventActive && policy.AdDcHistory is not null && !needsInterval && !fileAuditDeferred
            && attempts + 1 < policy.Control.RateLimitPerMinute
            && (!complete && !yielded && reader?.Completion is not { IsCompleted: false }
                || pending.Any(packet => packet.Envelope.ModuleId == FilePacketQueue.HistoryModuleId));
    }
}
