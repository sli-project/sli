using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Auth;
using Sli.Server.Agents.Diagnostics;

namespace Sli.Server.Workstations;

internal static class WorkstationControlsReader
{
    private sealed record SignalSpec(
        string Key,
        int[] EventIds,
        string Severity,
        string TitleEn,
        string TitleRu,
        string PowerShellCommand);

    private static readonly SignalSpec[] PromotedSignalSpecs =
    [
        new("boot_config_changed", [4826], "high",
            "Boot configuration modified (BCD)",
            "Изменение конфигурации загрузки (BCD)",
            "bcdedit /enum '{current}'"),
        new("code_integrity_failure", [5038], "critical",
            "Code integrity verification failed",
            "Сбой проверки целостности кода",
            "Get-WinEvent -FilterHashtable @{LogName='Security';Id=5038} -MaxEvents 20 | Select-Object TimeCreated,Message"),
        new("pnp_device_blocked", [6423], "medium",
            "PnP / USB device installation restricted",
            "Установка PnP / USB устройства заблокирована политикой",
            "Get-PnpDevice -PresentOnly | Select-Object Status,Class,FriendlyName,InstanceId"),
        new("outlook_ntlm_auth", [4020, 4021], "high",
            "Legacy Outlook NTLM / Basic auth detected",
            "Устаревшая аутентификация Outlook NTLM / Basic",
            "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Office\\*\\Outlook\\RPC' -ErrorAction SilentlyContinue"),
        new("smb_client_rejected", [31017], "medium",
            "SMB client insecure connection rejected",
            "Отклонён небезопасный SMB-клиент",
            "Get-SmbClientConfiguration | Select-Object EnableInsecureGuestLogons,RequireSecuritySignature"),
        new("folder_audit_access", [4660, 4663, 4670], "medium",
            "Audited folder access or ACL change",
            "Доступ к контролируемой папке или изменение ACL",
            "Get-AuditPol /subcategory:'File System'"),
        new("defender_tampered", [5001, 5007, 5010, 5012], "critical",
            "Windows Defender protection disabled or modified",
            "Защита Windows Defender отключена или изменена",
            "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled,IsTamperProtected"),
        new("suspicious_process", [4688], "high",
            "Process launch in user profile or non-standard path",
            "Запуск процесса в профиле пользователя или нестандартном пути",
            "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CreationDate"),
        new("local_admin_added", [4732], "high",
            "Member added to local privileged group",
            "Добавлен участник в локальную группу администраторов",
            "Get-LocalGroupMember -Group 'Administrators' | Select-Object Name,ObjectClass,PrincipalSource"),
        new("service_installed", [7045], "high",
            "New Windows service installed",
            "Установлена новая служба Windows",
            "Get-Service | Where-Object {$_.Status -eq 'Running'} | Select-Object Name,DisplayName,StartType"),
    ];

    private static readonly int[] DefenderSignalIds =
        PromotedSignalSpecs.Single(spec => spec.Key == "defender_tampered").EventIds;

    private static readonly string[] DefenderComponentKeys =
    [
        "antivirus_enabled",
        "real_time_protection_enabled",
        "behavior_monitor_enabled",
        "ioav_protection_enabled",
        "nis_enabled",
        "tamper_protected",
    ];

    private static readonly string[] RmmKeywords =
        ["anydesk", "rustdesk", "teamviewer", "ammyy", "aeroadmin", "screenconnect", "dwservice"];

    internal static (string Period, DateTimeOffset From, DateTimeOffset To) ParsePeriod(IQueryCollection query, DateTimeOffset now)
    {
        string raw = query.TryGetValue("period", out var values) ? values.ToString().Trim() : "24h";
        if (string.IsNullOrEmpty(raw)) raw = "24h";
        TimeSpan span = raw switch
        {
            "24h" => TimeSpan.FromHours(24),
            "7d" => TimeSpan.FromDays(7),
            "30d" => TimeSpan.FromDays(30),
            _ => throw new WorkstationException("report_parameter_invalid:period", 400),
        };
        return (raw, now - span, now);
    }

    internal static long? ParseDomain(IQueryCollection query)
    {
        string? rawDomain = query.TryGetValue("domain", out var dv) ? dv.ToString().Trim() : null;
        string? rawAlias = query.TryGetValue("domain_id", out var av) ? av.ToString().Trim() : null;
        long? d = ParsePositiveLong(rawDomain, "domain");
        long? a = ParsePositiveLong(rawAlias, "domain_id");
        if (d.HasValue && a.HasValue && d.Value != a.Value)
            throw new WorkstationException("domain_scope_invalid", 400);
        return d ?? a;
    }

    private static long? ParsePositiveLong(string? raw, string param)
    {
        if (string.IsNullOrEmpty(raw)) return null;
        if (!long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out long value) || value <= 0)
            throw new WorkstationException("report_parameter_invalid:" + param, 400);
        return value;
    }

    internal static async Task<JsonObject> ReadAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        AccessFacts facts,
        AccessDecision access,
        long? domainId,
        string period,
        DateTimeOffset from,
        DateTimeOffset to,
        DateTimeOffset boundary,
        DateTimeOffset now,
        CancellationToken ct,
        string? eventSql = null, string? collection = null, Principal? principal = null, string? category = null)
    {
        var scope = WorkstationAgentScope.Build(facts, access, reportKey: WorkstationWorkspaceReader.Key, workspace: true);
        bool hasHardware = await TableExistsAsync(db, tx, "public.workstation_hardware_latest465", ct);
        bool hasHardwareChanges = await TableExistsAsync(db, tx, "public.workstation_hardware_changes465", ct);
        bool hasDefender = await TableExistsAsync(db, tx, "public.sli_workstation_defender597", ct);
        bool hasAppControl = await TableExistsAsync(db, tx, "public.sli_workstation_app_control604", ct);
        bool hasSoftware = await TableExistsAsync(db, tx, "public.workstation_software_entries566", ct);
        bool hasSoftwareChanges = await TableExistsAsync(db, tx, "public.workstation_software_changes566", ct);
        bool hasSoftwareScopes = await TableExistsAsync(db, tx, "public.workstation_software_scopes566", ct);
        bool hasCategories = await TableExistsAsync(db, tx, "public.workstation_unwanted_software_categories625", ct);
        bool hasExceptions = await TableExistsAsync(db, tx, "public.workstation_unwanted_software_exceptions625", ct);
        bool hasFolderAudits = await TableExistsAsync(db, tx, "public.workstation_folder_audit_targets625", ct);
        bool hasSysmon = await TableExistsAsync(db, tx, "public.workstation_sysmon_events610", ct);
        bool hasAdVersions = await TableExistsAsync(db, tx, "public.ad_context_entity_versions", ct);
        bool hasStationSummary = await TableExistsAsync(db, tx, "sli_plugin_workstations.station_summary", ct);

        var stations = await LoadStationsAsync(db, tx, scope, domainId, collection, hasHardware, hasDefender, hasAdVersions, hasStationSummary, ct);
        var stationById = stations.ToDictionary(s => s.Text("station_id")!, StringComparer.Ordinal);
        string[] stationKeys = stations.Select(s => s.Text("station_id")!).ToArray();
        Guid[] agentIds = stations
            .Select(s => Guid.TryParse(s.Text("transport_agent_id"), out var g) ? g : Guid.Empty)
            .Where(g => g != Guid.Empty)
            .Distinct()
            .ToArray();

        var appControlByAgent = hasAppControl && agentIds.Length > 0
            ? await LoadAppControlAsync(db, tx, agentIds, ct)
            : new Dictionary<string, List<JsonObject>>(StringComparer.OrdinalIgnoreCase);

        var categories = hasCategories
            ? await LoadCategoriesAsync(db, tx, ct)
            : [];

        var exceptions = hasExceptions && stationKeys.Length > 0
            ? await LoadExceptionsAsync(db, tx, stationKeys, ct)
            : [];

        var folderTargets = hasFolderAudits && stations.Count > 0
            ? await LoadFolderTargetsAsync(db, tx, stations, ct)
            : [];

        var hardwareChanges = hasHardwareChanges
            ? await LoadHardwareChangesAsync(db, tx, stations, from, to, ct)
            : [];

        var events = await LoadWorkstationEventsAsync(db, tx, access, stations, from, to, boundary, eventSql ?? EventSql, ct);

        // Software inventory + unwanted matching across fleet in one pass
        var matcher = new WorkstationUnwantedSoftwareMatcher.Request();
        var (softwareHits, softwareInventory) = hasSoftware
            ? await LoadAndMatchFleetSoftwareAsync(db, tx, stations, stationById, categories, exceptions, matcher, ct)
            : (new List<JsonObject>(), new List<JsonObject>());

        var softwareChanges = hasSoftwareChanges
            ? await LoadSoftwareChangesAsync(db, tx, stations, hasSoftwareScopes, ct)
            : [];

        // Also match 4688 user-profile launches against unsigned_user / rmm / ai categories if present
        var processHits = MatchProcessEvents(events, stationById, categories, exceptions, matcher);
        var allSoftwareHits = DeduplicateUnwantedHits(softwareHits.Concat(processHits));

        // Software user scopes for fallback AD SID correlation
        var scopeSidsByStation = hasSoftwareScopes
            ? await LoadSoftwareScopeSidsAsync(db, tx, stations, ct)
            : new Dictionary<string, List<string>>(StringComparer.Ordinal);

        // AD privileged membership correlation
        var privilegedByStation = await CorrelatePrivilegedUsersAsync(db, tx, stations, events, scopeSidsByStation, ct);

        // Folder audit events (4660 / 4663 / 4670) matched against active targets
        var (folderAuditEvents, targetHitCounts) = MatchFolderAuditEvents(events, folderTargets, stationById);

        // Remote sessions (4624 T10/4634, 4625, 4778, 4779, WinRM 4688, SMB 5140/5145, RMM 4688)
        var remoteSessions = BuildRemoteSessions(events, stationById, now);
        var activeSessionsByStation = remoteSessions
            .Where(s => s["active"]?.GetValue<bool>() == true)
            .GroupBy(s => s.Text("station_id")!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        // USB and PnP events
        var usbEvents = BuildUsbEvents(events, stationById);

        // Promoted signals
        var promotedSignals = await BuildPromotedSignalsAsync(db, tx, events, stationById, hasSysmon, ct);

        // Build per-station posture rows
        var folderCountsByStation = folderTargets
            .GroupBy(t => t.Text("station_id") ?? t.Text("station_key")!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var unwantedCountsByStation = allSoftwareHits
            .Where(h => h["excepted"]?.GetValue<bool>() != true)
            .GroupBy(h => h.Text("station_id")!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var eventsByStation = events
            .GroupBy(e => e.Text("station_id")!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

        var fleetPosture = new JsonArray();
        int onlineCount = 0, blOk = 0, blOff = 0, blUnknown = 0;
        int fwOk = 0, fwOff = 0;
        int dfOk = 0, dfDegraded = 0, dfUnknown = 0;
        int sbOk = 0, sbOff = 0, sbUnknown = 0;
        int acOk = 0, acPartial = 0, acOff = 0, acUnknown = 0;
        int adPrivCount = 0, gpoConflictCount = 0;

        foreach (var station in stations)
        {
            string stationId = station.Text("station_id")!;
            string? agentId = station.Text("transport_agent_id");
            bool online = IsStationOnline(station, now);
            if (online) onlineCount++;

            var (blState, volumes) = EvaluateBitLocker(station["hw_inventory"] as JsonObject);
            if (blState == "ok") blOk++; else if (blState == "off") blOff++; else blUnknown++;

            var (sbState, secureBoot, tpmEnabled, tpmVersion) = EvaluateSecureBoot(station["hw_inventory"] as JsonObject);
            if (sbState == "ok") sbOk++; else if (sbState == "off") sbOff++; else sbUnknown++;

            var (fw, profiles, running, mask) = EvaluateFirewall(station, now, access, principal);
            if (fw == "ok") fwOk++; else if (fw == "off") fwOff++;
            var (dfState, dfFlags, dfEngine, dfObserved) = EvaluateDefender(station);
            if (dfState == "ok") dfOk++; else if (dfState == "degraded") dfDegraded++; else dfUnknown++;

            var windowsAudit = station["windows_audit"] as JsonObject;
            var (gpoConflict, auditStatus) = EvaluateAudit(windowsAudit);
            if (gpoConflict) gpoConflictCount++;

            var acRows = agentId is not null && appControlByAgent.TryGetValue(agentId, out var list) ? list : [];
            string acState = EvaluateAppControl(acRows);
            if (acState == "ok") acOk++; else if (acState == "partial") acPartial++; else if (acState == "off") acOff++; else acUnknown++;

            privilegedByStation.TryGetValue(stationId, out var privUser);
            if (privUser is not null) adPrivCount++;

            double queueMb = Math.Round(Ws.Number(station, "queue_bytes") / (1024.0 * 1024.0), 2);
            int activeSessions = activeSessionsByStation.GetValueOrDefault(stationId, 0);
            int auditedFolders = folderCountsByStation.GetValueOrDefault(stationId, 0);
            int unwantedCount = unwantedCountsByStation.GetValueOrDefault(stationId, 0);
            var stationEvents = eventsByStation.GetValueOrDefault(stationId, []);

            fleetPosture.Add(new JsonObject
            {
                ["station_id"] = stationId,
                ["agent_id"] = agentId,
                ["display_name"] = station["display_name"]?.DeepClone(),
                ["host_name"] = station["host_name"]?.DeepClone(),
                ["domain_id"] = station["ad_domain_id"]?.DeepClone() ?? station["domain_id"]?.DeepClone(),
                ["domain_name"] = station["domain_name"]?.DeepClone(),
                ["server_id"] = station["server_id"]?.DeepClone(),
                ["source_instance_id"] = station["source_instance_id"]?.DeepClone(),
                ["operating_system"] = station["operating_system"]?.DeepClone(),
                ["collection_state"] = station["collection_state"]?.DeepClone(),
                ["last_seen_utc"] = station["last_seen"]?.DeepClone(),
                ["online"] = online,
                ["bl"] = blState,
                ["df"] = dfState,
                ["sb"] = sbState,
                ["fw"] = fw,
                ["firewall_profiles"] = profiles,
                ["firewall_service_running"] = running,
                ["firewall_active_profiles"] = mask,
                ["ac"] = acState,
                ["defender_flags"] = dfFlags,
                ["defender_engine_version"] = dfEngine,
                ["defender_observed_at_utc"] = dfObserved,
                ["bitlocker_volumes"] = volumes,
                ["secure_boot"] = secureBoot,
                ["tpm_enabled"] = tpmEnabled,
                ["tpm_version"] = tpmVersion,
                ["ad_privileged_user"] = privUser?.DeepClone(),
                ["remote_sessions_active"] = activeSessions,
                ["audited_folders_count"] = auditedFolders,
                ["folder_audit_count"] = auditedFolders,
                ["unwanted_software_count"] = unwantedCount,
                ["unwanted_sw_count"] = unwantedCount,
                ["agent_version"] = station["agent_version"]?.DeepClone(),
                ["audit_status"] = auditStatus,
                ["gpo_conflict"] = gpoConflict,
                ["queue_mb"] = queueMb,
                ["ip_address"] = station["ip_address"]?.DeepClone(),
                ["last_user"] = ResolveLastUser(station, stationEvents),
                ["ou_dn"] = station["ou_path"]?.DeepClone(),
                ["hw_spec"] = BuildHwSpec(station["hw_inventory"] as JsonObject),
                ["local_admin_events"] = CountLocalAdminEvents(stationEvents),
                ["network_signal_events"] = CountNetworkSignalEvents(stationEvents),
            });
        }

        // Enrich categories with hit counts and per-station exceptions
        var categoriesJson = new JsonArray();
        var exceptionsByCat = exceptions
            .GroupBy(e => e.Text("category_id")!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        var hitsByCat = ActiveHitsByCategory(allSoftwareHits);

        foreach (var cat in categories)
        {
            string catId = cat.Text("category_id")!;
            var catCopy = (JsonObject)cat.DeepClone();
            var catHits = hitsByCat.GetValueOrDefault(catId, []);
            catCopy["hit_count"] = catHits.Count;
            catCopy["station_count"] = catHits.Select(h => h.Text("station_id")).Distinct(StringComparer.Ordinal).Count();
            catCopy["exceptions"] = Ws.Array(exceptionsByCat.GetValueOrDefault(catId, []).Select(e => (JsonObject)e.DeepClone()));
            categoriesJson.Add(catCopy);
        }

        // Enrich folder targets with recent_event_count
        var targetsJson = new JsonArray();
        foreach (var target in folderTargets)
        {
            var copy = (JsonObject)target.DeepClone();
            string tid = target.Text("target_id")!;
            string skey = target.Text("station_id") ?? target.Text("station_key")!;
            if (stationById.TryGetValue(skey, out var st))
                copy["station_name"] = st["display_name"]?.DeepClone() ?? st["host_name"]?.DeepClone();
            copy["recent_event_count"] = targetHitCounts.GetValueOrDefault(tid, 0);
            targetsJson.Add(copy);
        }

        var postureSummary = new JsonObject
        {
            ["period"] = period,
            ["from_utc"] = Ws.Stamp(from),
            ["to_utc"] = Ws.Stamp(to),
            ["total_stations"] = stations.Count,
            ["online_stations"] = onlineCount,
            ["offline_stations"] = stations.Count - onlineCount,
            ["bitlocker_ok"] = blOk,
            ["bitlocker_off"] = blOff,
            ["bitlocker_unknown"] = blUnknown,
            ["defender_ok"] = dfOk,
            ["defender_degraded"] = dfDegraded,
            ["defender_unknown"] = dfUnknown,
            ["secure_boot_ok"] = sbOk,
            ["secure_boot_off"] = sbOff,
            ["secure_boot_unknown"] = sbUnknown,
            ["firewall_ok"] = fwOk,
            ["firewall_conflict"] = 0,
            ["firewall_off"] = fwOff,
            ["firewall_unknown"] = stations.Count - fwOk - fwOff,
            ["app_control_ok"] = acOk,
            ["app_control_partial"] = acPartial,
            ["app_control_off"] = acOff,
            ["app_control_unknown"] = acUnknown,
            ["ad_privileged_stations"] = adPrivCount,
            ["gpo_conflict_stations"] = gpoConflictCount,
            ["remote_sessions_active"] = activeSessionsByStation.Values.Sum(),
            ["audited_folders_count"] = folderTargets.Count,
            ["unwanted_software_hits"] = allSoftwareHits.Count(h => h["excepted"]?.GetValue<bool>() != true),
            ["promoted_signals_count"] = promotedSignals.OfType<JsonObject>().Sum(s => (int)Ws.Number(s, "count")),
        };

        return new JsonObject
        {
            ["state"] = stations.Count > 0 ? "ok" : "empty",
            ["posture_summary"] = postureSummary,
            ["fleet_posture"] = fleetPosture,
            ["remote_sessions"] = Ws.Array(remoteSessions),
            ["fleet_software"] = Ws.Array(SoftwarePage(allSoftwareHits, hitsByCat, category)),
            ["software_inventory"] = Ws.Array(softwareInventory),
            ["software_changes"] = Ws.Array(softwareChanges),
            ["unwanted_categories"] = categoriesJson,
            ["folder_audits"] = new JsonObject
            {
                ["targets"] = targetsJson,
                ["events"] = Ws.Array(folderAuditEvents),
            },
            ["hardware_usb"] = new JsonObject
            {
                ["hardware_changes"] = Ws.Array(hardwareChanges),
                ["usb_events"] = Ws.Array(usbEvents),
            },
            ["promoted_signals"] = promotedSignals,
        };
    }

    internal static (string State, JsonObject? Profiles, bool? Running, int? Mask) EvaluateFirewall(
        JsonObject station, DateTimeOffset now, AccessDecision access, Principal? principal)
    {
        const string unknown = "unknown";
        if (principal is null || station["fw_context"] is not JsonObject agent
            || agent["config"] is not JsonObject config || agent["collection_policy"] is not JsonObject controls
            || !JsonRead.TryInteger(station["server_id"], out var serverId)
            || !JsonRead.TryInteger(station["domain_id"], out var domainId))
            return (unknown, null, null, null);

        var scope = new WorkstationJournalScope((long)serverId, (long)domainId,
            "", "", WorkstationFolderAuditControl.WithFolderTargets(config, agent["targets"] as JsonArray), false);
        if (!WorkstationDefenderControl.CanRead(access, principal, scope))
            return (unknown, null, null, null);

        JsonObject fw;
        if (agent["firewall"] is JsonNode reportedNode)
        {
            if (reportedNode is not JsonObject reported
                || reported["state"] is not JsonObject state || !WorkstationDefender.ValidFirewall(state)
                || state["third_party"]?.GetValue<bool>() != false
                || !Iso8601.TryParseUtc(reported["reported_at"]?.ToString(), out var reportedAt)
                || reportedAt > now || now - reportedAt >= TimeSpan.FromSeconds(WorkstationDefenderControl.MaxAge(controls))
                || !JsonRead.TryInteger(reported["revision"], out var reportedRevision)
                || !JsonRead.TryInteger(agent["policy_revision"], out var policyRevision)
                || !JsonRead.TryInteger(agent["applied_policy_revision"], out var appliedRevision)
                || reportedRevision != policyRevision || reportedRevision != appliedRevision
                || controls["state"]?.ToString() != "active"
                || agent["rights_probe"]?["windows_product_type"]?.ToString() != "WinNT")
                return (unknown, null, null, null);
            try
            {
                if (!WorkstationPolicy.Parse(config).FamilyEnabled("protection"))
                    return (unknown, null, null, null);
            }
            catch (AgentException) { return (unknown, null, null, null); }
            fw = state;
        }
        else
        {
            if (station["df_observation"] is not JsonObject observation
                || observation["firewall"] is not JsonObject observedFw || !WorkstationDefender.ValidFirewall(observedFw)
                || observedFw["third_party"]?.GetValue<bool>() != false
                || !Iso8601.TryParseUtc(observation["observed_at"]?.ToString(), out var at)
                || !Guid.TryParse(station["transport_agent_id"]?.ToString(), out var id)
                || station["source_instance_id"]?.ToString() is not string source)
                return (unknown, null, null, null);

            WorkstationDefenderControl.Target target;
            try { target = WorkstationDefenderControl.EvaluateTarget(agent, id, source, scope, now); }
            catch (AgentException) { return (unknown, null, null, null); }
            if (target.Blocker != null || target.Binding != agent["binding"]?.ToString()
                || !JsonRead.TryInteger(observation["revision"], out var revision) || revision != target.Revision
                || at > now || now - at >= TimeSpan.FromSeconds(target.MaxAge))
                return (unknown, null, null, null);
            fw = observedFw;
        }

        bool? running = fw["service_running"]?.GetValue<bool>();
        var profiles = new JsonObject();
        foreach (string name in new[] { "domain", "private", "public" }) profiles[name] = fw[name]?.DeepClone();
        string resultState = running == false || profiles.Any(p => p.Value?.GetValue<bool>() == false) ? "off"
            : running == true && profiles.All(p => p.Value?.GetValue<bool>() == true) ? "ok" : unknown;
        return (resultState, profiles, running, fw["active_profiles"]?.GetValue<int>());
    }

    private static async Task<bool> TableExistsAsync(NpgsqlConnection db, NpgsqlTransaction tx, string regclass, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand($"select to_regclass('{regclass}') is not null", db, tx);
        return await cmd.ExecuteScalarAsync(ct) is true;
    }

    // Only unassigned targets may match aliases. Use separate key kinds so a
    // short name never equates two different fully qualified registrations.
    internal const string FolderTargetScope = """
        , pending_keys as materialized (
            select t.target_id,k.kind,k.value
            from public.workstation_folder_audit_targets625 t
            cross join lateral (values
                ('exact',t.station_key),
                ('name',lower(btrim(t.station_key) collate pg_catalog.pg_unicode_fast)),
                ('registration',lower(split_part(btrim(t.station_key),'.',1) collate pg_catalog.pg_unicode_fast))
            ) k(kind,value)
            where t.revoked_at is null and t.agent_id is null
        ), owner_keys as (
            select a.transport_agent_id,k.kind,k.value
            from agents a
            cross join lateral (values
                (nullif(lower(rtrim(btrim(a.registration_host_name),'.')),''),true),
                (lower(rtrim(btrim(a.computer),'.')),false),
                (lower(rtrim(btrim(a.host_name),'.')),false)
            ) n(name,registration)
            cross join lateral (values
                ('name',n.name),('name',split_part(n.name,'.',1)),
                ('registration',case when n.registration and strpos(n.name,'.')=0 then n.name end)
            ) k(kind,value)
            union all
            select a.transport_agent_id,'exact',unnest(array[a.transport_agent_id,a.agent_key])
            from agents a
            union all
            select a.transport_agent_id,'exact',unnest(array[si.station_id,'ws:ad:' || si.ad_computer_id::text,
                                                             'ws:ad:' || si.entity_id::text])
            from agents a join sli_plugin_workstations.station_inventory si
              on si.agent_key in (a.transport_agent_id,a.agent_key)
            union all
            select issued.target,'exact','ws:ad:' || r.computer_entity_id::text
            from public.sli_agent_audit issued
            join public.sli_agent_group_approval_links c on issued.actor='enrollment:' || c.enrollment_token_id::text
            join public.sli_agent_group_requests r on r.id=c.request_id
            where issued.action='issue'
            union all
            select a.transport_agent_id,'exact','ws:ad:' || cea.target_entity_id::text
            from agents a join public.core_entity_scope_resources csr
              on csr.natural_key='core:' || encode(sha256(convert_to(
                 '["device","sli.agent.key","agent-registry","' || a.transport_agent_id || '"]','UTF8')),'hex')
            join public.core_entity_associations cea on cea.source_entity_id=csr.entity_id
            where csr.plugin_id='sli.workstations' and csr.entity_type='device'
              and csr.resolution='resolved' and cea.relation='directory_computer'
        ), pending_targets as (
            select o.transport_agent_id,array_agg(distinct p.target_id) as ids
            from pending_keys p join owner_keys o using(kind,value)
            where exists (select 1 from pending_keys)
            group by o.transport_agent_id
        )
        """;

    internal const string FolderTargetJoin = """
        left join pending_targets pt on pt.transport_agent_id=a.transport_agent_id
        """;

    internal static readonly string FolderTargets = BuildFolderTargets();

    private static string BuildFolderTargets()
    {
        // Candidate keys only narrow the lookup. Keep the delivery predicate authoritative.
        string registration = "nullif(lower(rtrim(btrim(sa.registration_host_name), '.')), '')";
        string names = $"array[{registration},lower(rtrim(btrim(fa.computer), '.')),lower(rtrim(btrim(fa.host_name), '.'))]";
        string ownership = WorkstationFolderAuditControl.AgentOwnershipPredicate
            .Replace("@agent_id_text", "a.transport_agent_id").Replace("@agent_id", "sa.id")
            .Replace("@agent_key", "a.agent_key").Replace("@station_names", names)
            .Replace("@netbios_names", $"array(select split_part(n,'.',1) from unnest({names}) n)")
            .Replace("@reg_netbios", $"(case when strpos({registration},'.')=0 then {registration} end)");
        return $"""
            (select jsonb_agg(items) from (
                select t.target_id,t.local_path as path,t.recursive,t.audit_read,t.audit_write_delete,t.audit_permissions,t.audit_denials
                from public.workstation_folder_audit_targets625 t
                where t.revoked_at is null and (t.agent_id=sa.id or t.target_id=any(pt.ids))
                  and {ownership}
                order by t.created_at,t.target_id limit 16
            ) items)
            """;
    }

    private static async Task<List<JsonObject>> LoadStationsAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        WorkstationPredicate scope,
        long? domainId,
        string? collection,
        bool hasHardware,
        bool hasDefender,
        bool hasAdVersions,
        bool hasStationSummary,
        CancellationToken ct)
    {
        string predicate = scope.Sql;
        var parameters = scope.Parameters.ToList();
        if (domainId.HasValue)
        {
            predicate += " and (a.ad_domain_id=@domain_filter or a.outside_ad)";
            parameters.Add(new("domain_filter", domainId.Value));
        }

        if (collection is "enabled" or "disabled" or "unbound")
        {
            predicate += " and a.collection_state=@collection";
            parameters.Add(new("collection", collection));
        }

        string hwSelect = hasHardware ? "hw.inventory as hw_inventory, hw.observed_at as hw_observed_at" : "null::jsonb as hw_inventory, null::timestamptz as hw_observed_at";
        string hwJoin = hasHardware
            ? "left join public.workstation_hardware_latest465 hw on hw.server_id=a.server_id and hw.domain_id=a.domain_id and hw.source_id::text=a.source_instance_id"
            : "";
        bool hasTargets = await WorkstationFolderAuditControl.TableAvailableAsync(db, tx, ct);
        string targetScope = hasTargets ? FolderTargetScope : "";
        string targets = hasTargets ? FolderTargets : "null::jsonb";
        string targetJoin = hasTargets ? FolderTargetJoin : "";
        string dfBinding = hasDefender ? "case when df.enabled then df.binding_sha256 end" : "null::text";
        string dfSelect = (hasDefender
            ? "df.enabled as df_enabled, df.received_at as df_received_at, df.observation as df_observation,"
            : "false as df_enabled, null::timestamptz as df_received_at, null::jsonb as df_observation,") + $"""

            case when sa.machine_role='workstation' and sa.status='active'
                      and a.collection_state='enabled' and sa.applied_collection_state='active'
                 then jsonb_build_object('binding',{dfBinding},'config',fa.module->'config','targets',{targets},
                     'firewall',sa.rights_probe->'workstation_firewall',
                     'rights_probe',jsonb_build_object('windows_product_type',sa.rights_probe->'windows_product_type',
                         'workstation_defender_v1',sa.rights_probe->'workstation_defender_v1'),
                     'policy_revision',sa.policy_revision,'applied_policy_revision',sa.applied_policy_revision,
                     'last_seen',sa.last_seen,'collection_policy',sa.collection_policy) end as fw_context
            """;
        string dfJoin = (hasDefender ? "left join public.sli_workstation_defender597 df on df.agent_id=sa.id\n" : "")
            + """
              left join agents fa on fa.transport_agent_id=a.transport_agent_id
                  and fa.server_id=a.server_id and fa.domain_id=a.domain_id
              """;
        string adIpSelect = hasAdVersions ? "coalesce(ev.attributes_json#>>'{attributes,ipv4s,0}', ev.attributes_json#>>'{ipv4s,0}') as ip_address" : "null::text as ip_address";
        string adIpJoin = hasAdVersions
            ? "left join public.ad_context_entity_versions ev on ev.entity_id=a.entity_id and ev.source_section='directory_accounts' and ev.valid_to_utc is null"
            : "";
        string ssSelect = hasStationSummary ? "ss.last_interactive_login" : "null::jsonb as last_interactive_login";
        string ssJoin = hasStationSummary
            ? "left join sli_plugin_workstations.station_summary ss on ss.station_id=a.station_id"
            : "";

        string sql = WorkstationWorkspaceReader.Population + targetScope + $$"""

            select to_jsonb(row)::text from (
                select a.station_id, a.agent_key, a.transport_agent_id, a.source_instance_id,
                       a.display_name, a.host_name, a.domain_id, a.ad_domain_id, a.domain_name,
                       a.server_id, a.operating_system, a.operating_system_version, a.agent_version,
                       a.agent_status, a.last_seen, a.policy_revision, a.applied_policy_revision,
                       a.collection_state, a.module, a.ou_path,
                       sa.windows_audit, sa.collection_policy, sa.applied_collection_state,
                       coalesce((
                           select sum(i.quota_payload_bytes)
                           from public.sli_agent_packet_inbox i
                           join public.sli_agent_receipts r on r.packet_id = i.packet_id
                           where r.agent_id = sa.id and i.imported_at is null and i.module_disabled_at is null
                       ), 0)::bigint as queue_bytes,
                       {{hwSelect}},
                       {{dfSelect}},
                       {{adIpSelect}},
                       {{ssSelect}}
                from bound a
                left join public.sli_agents sa on sa.id::text = a.transport_agent_id
                {{hwJoin}}
                {{dfJoin}}
                {{targetJoin}}
                {{adIpJoin}}
                {{ssJoin}}
                where {{predicate}}
                order by a.station_id
                limit 1000
            ) row
            """;

        await using var cmd = new NpgsqlCommand(sql, db, tx);
        foreach (var p in parameters)
            cmd.Parameters.Add(new NpgsqlParameter(p.ParameterName, p.Value));
        return await Ws.Rows(cmd, ct);
    }

    private static async Task<Dictionary<string, List<JsonObject>>> LoadAppControlAsync(
        NpgsqlConnection db, NpgsqlTransaction tx, Guid[] agentIds, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            select jsonb_build_object(
                'agent_id', agent_id::text,
                'log_key', log_key,
                'subscribed', subscribed,
                'command', command,
                'received_at', received_at,
                'has_observation', observation is not null
            )::text
            from public.sli_workstation_app_control604
            where agent_id = any(@ids)
            """, db, tx);
        cmd.Parameters.AddWithValue("ids", agentIds);
        var map = new Dictionary<string, List<JsonObject>>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in await Ws.Rows(cmd, ct))
        {
            string key = row.Text("agent_id")!;
            if (!map.TryGetValue(key, out var list))
                map[key] = list = [];
            list.Add(row);
        }
        return map;
    }

    private static async Task<List<JsonObject>> LoadCategoriesAsync(NpgsqlConnection db, NpgsqlTransaction tx, CancellationToken ct)
    {
        bool migrated = await TableExistsAsync(db, tx, "public.workstation_software_originals761", ct);
        // The global version also tracks exceptions outside the reader's station scope.
        string metadata = migrated
            ? "'severity_chosen', severity_chosen, 'built_in', exists(select from public.workstation_software_originals761 o where o.category_id=c.category_id)"
            : "'severity_chosen', false, 'built_in', category_id in ('rmm','tunnels','offensive','ai','cloud','p2p','unsigned_user')";
        await using var cmd = new NpgsqlCommand($"""
            select jsonb_build_object(
                'category_id', category_id,
                'display_name_en', display_name_en,
                'display_name_ru', display_name_ru,
                'severity', severity,
                {metadata},
                'enabled', enabled,
                'action_mode', action_mode,
                'patterns', patterns,
                'sort_order', sort_order,
                'updated_at_utc', updated_at,
                'updated_by', updated_by
            )::text
            from public.workstation_unwanted_software_categories625 c
            order by sort_order, category_id
            """, db, tx);
        var rows = await Ws.Rows(cmd, ct);
        foreach (var row in rows)
            row["severity"] = HitSeverity(row.Text("category_id")!, row.Text("severity")!,
                row["severity_chosen"]!.GetValue<bool>(), null);
        return rows;
    }

    private static async Task<List<JsonObject>> LoadExceptionsAsync(
        NpgsqlConnection db, NpgsqlTransaction tx, string[] stationKeys, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand("""
            select jsonb_build_object(
                'exception_id', exception_id::text,
                'station_key', station_key,
                'category_id', category_id,
                'pattern', pattern,
                'reason', reason,
                'created_at_utc', created_at,
                'created_by', created_by
            )::text
            from public.workstation_unwanted_software_exceptions625
            where station_key = any(@keys)
            order by created_at desc, exception_id
            """, db, tx);
        cmd.Parameters.AddWithValue("keys", stationKeys);
        return await Ws.Rows(cmd, ct);
    }

    private static async Task<List<JsonObject>> LoadFolderTargetsAsync(
        NpgsqlConnection db, NpgsqlTransaction tx, List<JsonObject> stations, CancellationToken ct)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var foldedNames = new HashSet<string>(StringComparer.Ordinal);
        var stationByAlias = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var stationByAgent = new Dictionary<Guid, string>();

        foreach (var st in stations)
        {
            string stationId = st.Text("station_id")!;
            keys.Add(stationId);
            stationByAlias[stationId] = stationId;
            foreach (string? k in new[] { st.Text("agent_key"), st.Text("transport_agent_id"), st.Text("display_name"), st.Text("host_name") })
            {
                if (string.IsNullOrWhiteSpace(k)) continue;
                string trimmed = k.Trim();
                keys.Add(trimmed);
                foldedNames.Add(trimmed.ToLowerInvariant());
                stationByAlias.TryAdd(trimmed, stationId);
                int dot = trimmed.IndexOf('.');
                if (dot > 0)
                {
                    string shortName = trimmed[..dot];
                    foldedNames.Add(shortName.ToLowerInvariant());
                    stationByAlias.TryAdd(shortName, stationId);
                }
            }
            if (Guid.TryParse(st.Text("transport_agent_id"), out var aid) && aid != Guid.Empty)
                stationByAgent[aid] = stationId;
            if (Guid.TryParse(st.Text("agent_key"), out var akey) && akey != Guid.Empty)
                stationByAgent.TryAdd(akey, stationId);
        }

        await using var cmd = new NpgsqlCommand("""
            select jsonb_build_object(
                'target_id', target_id::text,
                'agent_id', agent_id::text,
                'station_key', station_key,
                'domain_id', domain_id,
                'local_path', local_path,
                'recursive', recursive,
                'audit_read', audit_read,
                'audit_write_delete', audit_write_delete,
                'audit_permissions', audit_permissions,
                'audit_denials', audit_denials,
                'status', status,
                'status_detail', status_detail,
                'created_at_utc', created_at,
                'created_by', created_by,
                'updated_at_utc', updated_at
            )::text
            from public.workstation_folder_audit_targets625
            where revoked_at is null
              and (
                  (agent_id is not null and agent_id = any(@agent_ids))
                  or (
                      agent_id is null
                      and (
                          station_key = any(@keys)
                          or lower(btrim(station_key) collate pg_catalog.pg_unicode_fast) = any(@names)
                      )
                  )
              )
            order by created_at desc, target_id
            """, db, tx);
        cmd.Parameters.AddWithValue("keys", keys.ToArray());
        cmd.Parameters.AddWithValue("names", foldedNames.ToArray());
        cmd.Parameters.AddWithValue("agent_ids", stationByAgent.Keys.ToArray());

        var rows = await Ws.Rows(cmd, ct);
        foreach (var row in rows)
        {
            string? resolved = null;
            if (Guid.TryParse(row.Text("agent_id"), out var aid))
            {
                if (stationByAgent.TryGetValue(aid, out var byAgent))
                    resolved = byAgent;
            }
            else if (stationByAlias.TryGetValue((row.Text("station_key") ?? "").Trim(), out var byKey))
            {
                resolved = byKey;
            }
            if (resolved is not null)
                row["station_id"] = resolved;
        }
        return rows;
    }

    private static async Task<List<JsonObject>> LoadHardwareChangesAsync(
        NpgsqlConnection db, NpgsqlTransaction tx, List<JsonObject> stations, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var scoped = ScopedSources(stations);
        if (scoped.Length == 0) return [];
        await using var cmd = new NpgsqlCommand("""
            select (c.change || jsonb_build_object(
                'id', c.packet_id::text || ':' || c.ordinal,
                'station_id', p.station_id,
                'station_name', p.station_name,
                'observed_at_utc', c.observed_at
            ))::text
            from unnest(@servers::bigint[], @domains::bigint[], @sources::uuid[], @station_ids::text[], @station_names::text[])
                as p(server_id, domain_id, source_id, station_id, station_name)
            join public.workstation_hardware_changes465 c using(server_id, domain_id, source_id)
            where c.observed_at >= @from and c.observed_at < @to
            order by c.observed_at desc, c.packet_id, c.ordinal
            limit 500
            """, db, tx);
        BindSources(cmd, scoped);
        cmd.Parameters.AddWithValue("from", from.UtcDateTime);
        cmd.Parameters.AddWithValue("to", to.UtcDateTime);
        return await Ws.Rows(cmd, ct);
    }

    internal static Dictionary<string, List<JsonObject>> ActiveHitsByCategory(IEnumerable<JsonObject> hits) =>
        hits.Where(h => h["excepted"]?.GetValue<bool>() != true)
            .GroupBy(h => h.Text("category_id")!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

    internal static IEnumerable<JsonObject> SoftwarePage(List<JsonObject> allHits,
        Dictionary<string, List<JsonObject>> activeByCategory, string? category) =>
        // The category drill-down must match its counter, including the same exception and fallback decisions.
        (category is null ? allHits : activeByCategory.GetValueOrDefault(category, [])).Take(500);

    private static bool IsFallback(string id) => id == "unsigned_user";

    private static string HitSeverity(string id, string severity, bool chosen, string? signature) =>
        IsFallback(id) && !chosen ? ProfileSeverity(signature) : severity;

    internal static string ProfileSeverity(string? signature) =>
        signature?.Trim().ToLowerInvariant() is "unsigned" or "notsigned" or "invalid" or "hashmismatch" ? "high" : "medium";

    private static async Task<(List<JsonObject> Hits, List<JsonObject> Inventory)> LoadAndMatchFleetSoftwareAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        List<JsonObject> stations,
        Dictionary<string, JsonObject> stationById,
        List<JsonObject> categories,
        List<JsonObject> exceptions,
        WorkstationUnwantedSoftwareMatcher.Request matcher,
        CancellationToken ct)
    {
        var scoped = ScopedSources(stations);
        if (scoped.Length == 0) return ([], []);

        var enabledCategories = categories
            .Where(c => c["enabled"]?.GetValue<bool>() == true)
            .Select(c => (
                Id: c.Text("category_id")!,
                NameEn: c.Text("display_name_en")!,
                NameRu: c.Text("display_name_ru")!,
                Severity: c.Text("severity")!,
                Chosen: c["severity_chosen"]?.GetValue<bool>() == true,
                SortOrder: (int)Ws.Number(c, "sort_order"),
                Patterns: (c["patterns"] as JsonArray ?? []).Select(p => p?.ToString() ?? "").Where(p => p.Length > 0).ToArray()))
            .Where(c => c.Patterns.Length > 0)
            .OrderBy(c => IsFallback(c.Id))
            .ThenBy(c => c.SortOrder)
            .ThenBy(c => c.Id, StringComparer.Ordinal)
            .ToArray();

        var exByStationCat = exceptions
            .GroupBy(e => (e.Text("station_key")!, e.Text("category_id")!))
            .ToDictionary(g => g.Key, g => g.ToList());

        await using var cmd = new NpgsqlCommand("""
            select jsonb_build_object(
                'station_id', p.station_id,
                'scope', e.scope,
                'entry_id', e.entry_id,
                'entry', e.entry
            )::text
            from unnest(@servers::bigint[], @domains::bigint[], @sources::uuid[], @station_ids::text[], @station_names::text[])
                as p(server_id, domain_id, source_id, station_id, station_name)
            join public.workstation_software_entries566 e using(server_id, domain_id, source_id)
            """, db, tx);
        BindSources(cmd, scoped);

        var hits = new List<JsonObject>();
        var inventory = new List<JsonObject>(500);
        foreach (var row in await Ws.Rows(cmd, ct))
        {
            string stationId = row.Text("station_id")!;
            var entry = row["entry"] as JsonObject;
            string? name = entry?.Text("name");
            string? version = entry?.Text("version");
            string? publisher = entry?.Text("publisher");
            string? location = entry?.Text("location");
            string entryId = row.Text("entry_id") ?? "";
            string scope = row.Text("scope") ?? "machine";
            stationById.TryGetValue(stationId, out var station);
            string? stationName = station?["display_name"]?.ToString() ?? station?["host_name"]?.ToString();

            string? unwantedCategoryId = null;
            string? unwantedCategoryNameEn = null;
            string? unwantedCategoryNameRu = null;
            if (enabledCategories.Length > 0)
            {
                bool matchedSpecific = false;
                foreach (var cat in enabledCategories)
                {
                    if (IsFallback(cat.Id) && matchedSpecific) continue;
                    string? matched = matcher.FindMatch(cat.Patterns, name, location, entryId);
                    if (matched is null) continue;
                    if (!IsFallback(cat.Id))
                        matchedSpecific = true;

                    exByStationCat.TryGetValue((stationId, cat.Id), out var stationEx);
                    var exception = stationEx?.FirstOrDefault(e =>
                        matcher.MatchesException(e.Text("pattern") ?? "", matched, name, location, entryId));

                    if (exception is null && unwantedCategoryId is null)
                    {
                        unwantedCategoryId = cat.Id;
                        unwantedCategoryNameEn = cat.NameEn;
                        unwantedCategoryNameRu = cat.NameRu;
                    }

                    hits.Add(new JsonObject
                    {
                        ["station_id"] = stationId,
                        ["station_name"] = stationName,
                        ["scope"] = scope,
                        ["entry_id"] = entryId,
                        ["name"] = name,
                        ["version"] = version,
                        ["publisher"] = publisher,
                        ["location"] = location,
                        ["category_id"] = cat.Id,
                        ["category_name_en"] = cat.NameEn,
                        ["category_name_ru"] = cat.NameRu,
                        ["severity"] = HitSeverity(cat.Id, cat.Severity, cat.Chosen,
                            entry?.Text("signature_status") ?? entry?.Text("signature")),
                        ["matched_pattern"] = matched,
                        ["excepted"] = exception is not null,
                        ["exception_id"] = exception?["exception_id"]?.DeepClone(),
                        ["source_type"] = "inventory",
                    });
                }
            }

            if (inventory.Count < 500)
            {
                bool verified = entry?["verified"] is JsonValue vf && vf.TryGetValue<bool>(out var vb)
                    ? vb
                    : !string.IsNullOrWhiteSpace(publisher);
                string invStatus = unwantedCategoryId is not null
                    ? "unwanted"
                    : verified ? "verified" : "unverified";
                inventory.Add(new JsonObject
                {
                    ["entry_id"] = entryId,
                    ["station_id"] = stationId,
                    ["station_name"] = stationName,
                    ["name"] = name,
                    ["version"] = version,
                    ["publisher"] = publisher,
                    ["scope"] = scope,
                    ["location"] = location,
                    ["category_id"] = unwantedCategoryId,
                    ["category_name_en"] = unwantedCategoryNameEn,
                    ["category_name_ru"] = unwantedCategoryNameRu,
                    ["status"] = invStatus,
                    ["verified"] = verified,
                    ["observed_at_utc"] = entry?["observed_at_utc"]?.DeepClone()
                        ?? entry?["source_date"]?.DeepClone()
                        ?? entry?["installed_at"]?.DeepClone()
                        ?? station?["last_seen"]?.DeepClone(),
                });
            }
        }
        return (hits, inventory);
    }

    private static async Task<List<JsonObject>> LoadSoftwareChangesAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        List<JsonObject> stations,
        bool hasScopes,
        CancellationToken ct)
    {
        var scoped = ScopedSources(stations);
        if (scoped.Length == 0) return [];
        string profileJoin = hasScopes
            ? "left join public.workstation_software_scopes566 sc using(server_id, domain_id, source_id, scope)" : "";
        await using var cmd = new NpgsqlCommand($$"""
            select jsonb_build_object(
                'change_id', c.id::text,
                'station_id', p.station_id,
                'station_name', p.station_name,
                'kind', c.kind,
                'name', coalesce(c.after_entry->>'name', c.before_entry->>'name'),
                'old_version', c.before_entry->>'version',
                'new_version', c.after_entry->>'version',
                'publisher', coalesce(c.after_entry->>'publisher', c.before_entry->>'publisher'),
                'scope', c.scope,
                'profile_name', {{(hasScopes ? "sc.profile_name" : "null::text")}},
                'observed_at_utc', c.checked_at
            )::text
            from unnest(@servers::bigint[], @domains::bigint[], @sources::uuid[], @station_ids::text[], @station_names::text[])
                as p(server_id, domain_id, source_id, station_id, station_name)
            join public.workstation_software_changes566 c using(server_id, domain_id, source_id)
            {{profileJoin}}
            where {{WorkstationSoftwareReader.VisibleChange}}
            order by c.checked_at desc
            limit 200
            """, db, tx);
        BindSources(cmd, scoped);
        return await Ws.Rows(cmd, ct);
    }

    private static async Task RequireAttributedProgramSourcesAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        List<JsonObject> stations, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        // Retained facts outlive bindings. A clean AD row is safe to exclude
        // only when every candidate fact belongs to an independently verified source.
        const string unknownLaunch = """
            h.event_kind=4688 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
            and h.time_created_utc>=@from and h.time_created_utc<@to
            and not exists(select from known s where s.domain_id=h.domain_id and
                s.server_id::text=h.method->>'$server_id' and s.source_id::text=h.method#>>'{$origin,source_instance_id}')
            """;
        await using var cmd = new NpgsqlCommand($$"""
            with known as materialized (
                select * from unnest(@servers::bigint[],@domains::bigint[],@sources::uuid[]) as s(server_id,domain_id,source_id)
            ), inventory as (
                select server_id,domain_id,source_id from public.workstation_software_checks566
                union all select server_id,domain_id,source_id from public.workstation_software_scopes566
                union all select server_id,domain_id,source_id from public.workstation_software_entries566
                union all select server_id,domain_id,source_id from public.workstation_software_parts566
            )
            select exists(select from inventory i where not exists(select from known s where
                       (s.server_id,s.domain_id,s.source_id)=(i.server_id,i.domain_id,i.source_id)))
                or exists(select from public.event_hot h where {{unknownLaunch}})
                or exists(select from public.event_cold_facts h where {{unknownLaunch}})
                or exists(select from public.event_hot h join public.event_cold_facts c using(time_created_utc,event_id)
                    where h.time_created_utc>=@from and h.time_created_utc<@to
                      and c.time_created_utc>=@from and c.time_created_utc<@to
                      and ((h.event_kind=4688 and h.method#>>'{$origin,plugin_id}'='sli.workstations')
                        or (c.event_kind=4688 and c.method#>>'{$origin,plugin_id}'='sli.workstations'))
                      and (h.event_kind,h.domain_id,h.method#>>'{$origin,plugin_id}',h.method->>'$server_id',
                           h.method#>>'{$origin,source_instance_id}') is distinct from
                          (c.event_kind,c.domain_id,c.method#>>'{$origin,plugin_id}',c.method->>'$server_id',
                           c.method#>>'{$origin,source_instance_id}'))
            """, db, tx);
        BindSources(cmd, ScopedSources(stations));
        cmd.Parameters.AddWithValue("from", from.UtcDateTime);
        cmd.Parameters.AddWithValue("to", to.UtcDateTime);
        if ((bool)(await cmd.ExecuteScalarAsync(ct))!)
            throw new WorkstationException("category_impact_unavailable", 503);
    }

    internal static async Task<long> DeletionImpactAsync(NpgsqlConnection db, NpgsqlTransaction tx,
        List<JsonObject> stations, List<JsonObject> categories, string categoryId,
        DateTimeOffset from, DateTimeOffset to, AccessDecision access, CancellationToken ct)
    {
        await RequireAttributedProgramSourcesAsync(db, tx, stations, from, to, ct);
        var remaining = categories.Where(c => c.Text("category_id") != categoryId).ToList();
        var exceptions = categories.SelectMany(c => c["exceptions"]!.AsArray().OfType<JsonObject>()).ToList();
        // Bound materialized matching work per batch, including category fan-out.
        int candidateBudget = Math.Min(16384, 131072 / Math.Max(1, categories.Count));
        long total = 0;
        // The two sets must include inventory and launches for the same station:
        // even a specific match on the other source can suppress a fallback.
        var batches = new Queue<List<JsonObject>>(stations.Chunk(32).Select(chunk => chunk.ToList()));
        void Split(List<JsonObject> batch)
        {
            if (batch.Count == 1) throw new WorkstationException("category_impact_unavailable", 503);
            int half = batch.Count / 2;
            batches.Enqueue(batch.GetRange(0, half));
            batches.Enqueue(batch.GetRange(half, batch.Count - half));
        }
        while (batches.TryDequeue(out var batch))
        {
            var byId = batch.ToDictionary(s => s.Text("station_id")!, StringComparer.Ordinal);
            var sources = ScopedSources(batch);
            const string scopeSql = """
                select * from unnest(@servers::bigint[], @domains::bigint[], @sources::uuid[], @station_ids::text[])
                    as p(server_id,domain_id,source_id,station_id)
                """;
            await using (var check = new NpgsqlCommand("with scope as (" + scopeSql + ") " + """
                select exists(select from scope p
                    left join public.workstation_software_checks566 c using(server_id,domain_id,source_id)
                    where c.checked_at is null or
                        not exists(select from public.workstation_software_scopes566 s
                            where (s.server_id,s.domain_id,s.source_id)=(p.server_id,p.domain_id,p.source_id)
                              and s.scope='machine' and s.successful_at=c.checked_at)
                        or exists(select from public.workstation_software_scopes566 s
                            where (s.server_id,s.domain_id,s.source_id)=(p.server_id,p.domain_id,p.source_id)
                              and (s.status<>'complete' or s.attempted_at<>c.checked_at
                                   or s.successful_at is distinct from c.checked_at))
                        or exists(select from public.workstation_software_entries566 e
                            where (e.server_id,e.domain_id,e.source_id)=(p.server_id,p.domain_id,p.source_id)
                              and not exists(select from public.workstation_software_scopes566 s
                                  where (s.server_id,s.domain_id,s.source_id,s.scope)=(e.server_id,e.domain_id,e.source_id,e.scope)))
                        or exists(select from public.workstation_software_parts566 parts
                            where (parts.server_id,parts.domain_id,parts.source_id)=(p.server_id,p.domain_id,p.source_id)
                              and parts.checked_at>=c.checked_at)) as incomplete,
                    exists(select from scope join public.workstation_software_entries566 using(server_id,domain_id,source_id)
                        offset @budget limit 1)
                """, db, tx))
            {
                BindSources(check, sources);
                check.Parameters.AddWithValue("budget", candidateBudget);
                await using var status = await check.ExecuteReaderAsync(ct);
                await status.ReadAsync(ct);
                if (status.GetBoolean(0)) throw new WorkstationException("category_impact_unavailable", 503);
                if (status.GetBoolean(1))
                {
                    Split(batch);
                    continue;
                }
            }

            const string bound = """
                join scope p on p.domain_id=h.domain_id and p.server_id::text=h.method->>'$server_id'
                    and p.source_id::text=h.method#>>'{$origin,source_instance_id}'
                where h.event_kind=4688 and h.method#>>'{$origin,plugin_id}'='sli.workstations'
                    and h.time_created_utc>=@from and h.time_created_utc<@to
                """;
            const string columns = """
                select p.station_id, h.event_id, h.time_created_utc, h.method->>'$channel' as channel,
                       case when jsonb_typeof(h.fields->'NewProcessName')='string' then h.fields->>'NewProcessName' end as path,
                       jsonb_typeof(h.fields->'NewProcessName') not in ('string','null') as malformed_path
                """;
            // Only two representations of the same admitted event can corroborate
            // a missing field. A different launch cannot establish its program.
            var sql = "with scope as (" + scopeSql + "), hot as (" +
                columns + " from public.event_hot h " + bound + "), cold as (" +
                columns + " from public.event_cold_facts h " + bound + """
                ) select distinct station_id,
                     case when h.channel is null or c.channel is null or h.channel=c.channel
                          then coalesce(h.channel,c.channel) end as channel,
                     case when h.malformed_path or c.malformed_path then null
                          when h.path is null or c.path is null or h.path=c.path
                          then coalesce(h.path,c.path) end as path
                  from hot h full join cold c using(station_id,event_id,time_created_utc)
                  limit @fetch
                """;
            var events = new List<JsonObject>();
            bool tooManyPaths = false;
            await using (var query = new NpgsqlCommand(sql, db, tx))
            {
                BindSources(query, sources);
                query.Parameters.AddWithValue("fetch", candidateBudget + 1);
                query.Parameters.AddWithValue("from", from.UtcDateTime);
                query.Parameters.AddWithValue("to", to.UtcDateTime);
                await using var rows = await query.ExecuteReaderAsync(ct);
                while (await rows.ReadAsync(ct))
                {
                    if (events.Count >= candidateBudget)
                    {
                        tooManyPaths = true;
                        break;
                    }
                    if (rows.IsDBNull(1) || string.IsNullOrWhiteSpace(rows.GetString(1)))
                        throw new WorkstationException("category_impact_unavailable", 503);
                    string stationId = rows.GetString(0), channel = rows.GetString(1);
                    if (!WorkstationWorkspaceReader.CanReadChannel(access, byId[stationId], channel))
                        throw new WorkstationException("insufficient_permissions", 403);
                    var path = rows.IsDBNull(2) ? null : rows.GetString(2);
                    if (string.IsNullOrWhiteSpace(path) || path.Trim() is "-" or "—" or "S-1-0-0"
                        || path.EnumerateRunes().Count() >= 256)
                        throw new WorkstationException("category_impact_unavailable", 503);
                    events.Add(new JsonObject { ["event_kind"] = 4688, ["station_id"] = stationId,
                        ["fields"] = new JsonObject { ["NewProcessName"] = path } });
                }
            }

            if (tooManyPaths)
            {
                Split(batch);
                continue;
            }

            async Task<HashSet<(string Station, string Source, string Key)>> Matches(List<JsonObject> definitions)
            {
                var matcher = new WorkstationUnwantedSoftwareMatcher.Request();
                var (installed, _) = await LoadAndMatchFleetSoftwareAsync(db, tx, batch, byId, definitions, exceptions, matcher, ct);
                var launches = MatchProcessEvents(events, byId, definitions, exceptions, matcher);
                return DeduplicateUnwantedHits(installed.Concat(launches)).Where(h => h["excepted"]?.GetValue<bool>() != true)
                    .Select(ImpactProgramKey).ToHashSet();
            }

            var before = await Matches(categories);
            before.ExceptWith(await Matches(remaining));
            total += before.Count;
        }
        return total;
    }

    internal static (string Station, string Source, string Key) ImpactProgramKey(JsonObject hit)
    {
        string source = hit.Text("source_type")!;
        string key = source == "process"
            ? hit.Text("location")!.Trim().Replace('/', '\\').ToUpperInvariant()
            : hit.Text("entry_id")!;
        return (hit.Text("station_id")!, source, key);
    }

    private static List<JsonObject> DeduplicateUnwantedHits(IEnumerable<JsonObject> hits)
    {
        var list = hits.ToList();
        var specificKeys = new HashSet<(string Station, string Key)>();
        foreach (var hit in list)
        {
            string catId = hit.Text("category_id") ?? "";
            if (IsFallback(catId)) continue;
            string stationId = hit.Text("station_id") ?? "";
            foreach (var key in HitDedupKeys(hit))
                specificKeys.Add((stationId, key));
        }
        return list.Where(hit =>
        {
            string catId = hit.Text("category_id") ?? "";
            if (!IsFallback(catId)) return true;
            string stationId = hit.Text("station_id") ?? "";
            return !HitDedupKeys(hit).Any(key => specificKeys.Contains((stationId, key)));
        }).ToList();
    }

    private static IEnumerable<string> HitDedupKeys(JsonObject hit)
    {
        string? loc = hit.Text("location");
        if (!string.IsNullOrWhiteSpace(loc))
            yield return loc.Trim().ToLowerInvariant();
        string? name = hit.Text("name");
        if (!string.IsNullOrWhiteSpace(name))
            yield return WorkstationUnwantedSoftwareMatcher.NormalizeMicro(name.Trim()).ToLowerInvariant();
    }

    private static List<JsonObject> MatchProcessEvents(
        List<JsonObject> events,
        Dictionary<string, JsonObject> stationById,
        List<JsonObject> categories,
        List<JsonObject> exceptions,
        WorkstationUnwantedSoftwareMatcher.Request matcher)
    {
        var enabledCategories = categories
            .Where(c => c["enabled"]?.GetValue<bool>() == true)
            .Select(c => (
                Id: c.Text("category_id")!,
                NameEn: c.Text("display_name_en")!,
                NameRu: c.Text("display_name_ru")!,
                Severity: c.Text("severity")!,
                Chosen: c["severity_chosen"]?.GetValue<bool>() == true,
                Patterns: (c["patterns"] as JsonArray ?? []).Select(p => p?.ToString() ?? "").Where(p => p.Length > 0).ToArray()))
            .Where(c => c.Patterns.Length > 0)
            .ToArray();
        if (enabledCategories.Length == 0) return [];

        var exByStationCat = exceptions
            .GroupBy(e => (e.Text("station_key")!, e.Text("category_id")!))
            .ToDictionary(g => g.Key, g => g.ToList());

        // Keep a single hit per path, retaining explicit signature failures across launches.
        var checkedPaths = new HashSet<(string Station, string Path, string Severity)>();
        var seen = new Dictionary<(string Station, string Category, string Path), JsonObject>();
        var hits = new List<JsonObject>();

        foreach (var ev in events)
        {
            if (Ws.Number(ev, "event_kind") != 4688) continue;
            string stationId = ev.Text("station_id")!;
            var fields = ev["fields"] as JsonObject;
            string? path = fields?.Text("NewProcessName");
            if (string.IsNullOrWhiteSpace(path)) continue;
            string? sig = fields?.Text("ProcessSignatureStatus");
            if (!checkedPaths.Add((stationId, path, ProfileSeverity(sig)))) continue;
            string fileName = ExtractFileName(path);

            foreach (var cat in enabledCategories)
            {
                string? matched = matcher.FindMatch(cat.Patterns, fileName, path);
                if (matched is null) continue;
                string severity = HitSeverity(cat.Id, cat.Severity, cat.Chosen, sig);
                var key = (stationId, cat.Id, path.ToLowerInvariant());
                if (seen.TryGetValue(key, out var previous))
                {
                    if (IsFallback(cat.Id) && severity == "high" && previous.Text("severity") != "high")
                    {
                        previous["severity"] = severity;
                        previous["entry_id"] = "4688:" + EventIdText(ev);
                        previous["observed_at_utc"] = ev["time_created_utc"]?.DeepClone();
                        previous["publisher"] = fields?.Text("ProcessSigner");
                    }
                    continue;
                }

                exByStationCat.TryGetValue((stationId, cat.Id), out var stationEx);
                var exception = stationEx?.FirstOrDefault(e =>
                    matcher.MatchesException(e.Text("pattern") ?? "", matched, fileName, path));

                stationById.TryGetValue(stationId, out var station);
                var hit = new JsonObject
                {
                    ["station_id"] = stationId,
                    ["station_name"] = station?["display_name"]?.DeepClone() ?? station?["host_name"]?.DeepClone(),
                    ["scope"] = "process",
                    ["entry_id"] = "4688:" + EventIdText(ev),
                    ["name"] = fileName,
                    ["version"] = null,
                    ["publisher"] = fields?.Text("ProcessSigner"),
                    ["location"] = path,
                    ["category_id"] = cat.Id,
                    ["category_name_en"] = cat.NameEn,
                    ["category_name_ru"] = cat.NameRu,
                    ["severity"] = severity,
                    ["matched_pattern"] = matched,
                    ["excepted"] = exception is not null,
                    ["exception_id"] = exception?["exception_id"]?.DeepClone(),
                    ["source_type"] = "process",
                    ["observed_at_utc"] = ev["time_created_utc"]?.DeepClone(),
                };
                seen.Add(key, hit);
                hits.Add(hit);
            }
        }
        return hits;
    }

    internal static string EventSql { get; } = BuildEventSql(recentOnly: false);
    internal static string RecentEventSql { get; } = BuildEventSql(recentOnly: true);

    private static string BuildEventSql(bool recentOnly)
    {
        const string match = """
            h.domain_id = s.domain_id
            and h.method#>>'{$origin,source_instance_id}' = s.source_id
            and h.method->>'$server_id' = s.server_id
            and h.method#>>'{$origin,plugin_id}' = 'sli.workstations'
            """;
        const string fields = """
            h.event_id, h.time_created_utc, h.event_kind, h.domain_id,
            h.actor, h.target, h.source, h.method, h.outcome, h.fields
            """;

        // Walk distinct channel keys with one index seek each. Older rows can
        // lack a channel; keep them in the ranking before CanReadChannel.
        static string Seek(string table, string range, string check = "") => $$"""
            with recursive channels(channel) as (
                -- The empty key is the lower bound and can itself be present.
                values (''::text)
                union all
                select n.channel from channels c cross join lateral (
                    select h.method->>'$channel' as channel from {{table}} h
                    where {{match}} and {{range}} and h.method->>'$channel' > c.channel
                    order by 1 limit 1
                ) n
            )
            select e.* from channels c
            cross join lateral (
                select {{fields}} from {{table}} h
                where {{match}} and {{range}} {{check}} and h.method->>'$channel' = c.channel and h.event_kind = k.kind
                order by h.time_created_utc desc, h.event_id desc limit 500
            ) e
            union all
            (select {{fields}} from {{table}} h
             where {{match}} and {{range}} {{check}} and h.method->>'$channel' is null and h.event_kind = k.kind
             order by h.time_created_utc desc, h.event_id desc limit 500)
            """;

        // Coverage applies to every binding on the original pair of leaves.
        // Recheck exception keys in case a later arrival supplied a hot twin.
        const string fallback = """
            h.time_created_utc >= greatest(@from,@boundary,d) and h.time_created_utc < least(@to,d+interval '1 day')
            """;
        // On dense days both global hot limits can be filled from one
        // partition. Only accept that read if cold has no unique candidates.
        string hotRange = recentOnly
            ? "h.time_created_utc >= greatest(@from,@boundary,case when k.kind in (4624,4625,4688) then @recent else @from end) and h.time_created_utc < @to"
            : "h.time_created_utc >= greatest(@from,@boundary) and h.time_created_utc < @to";
        string archive = recentOnly ? "" : $$"""
                union all
                (select s.station_id, e.* from scopes s
                 cross join unnest(b.kinds) k(kind)
                 cross join lateral (
                    ({{Seek("event_cold_facts", "@from < @boundary and h.time_created_utc >= @from and h.time_created_utc < least(@boundary,@to)")}})
                    union all
                    select {{fields}} from exceptions h where {{match}} and h.event_kind = k.kind
                    union all
                    select m.* from (select d from days where not covered) missing cross join lateral (
                        {{Seek("event_cold_facts", fallback, "and public.ws_controls_hot635(h.event_id,h.time_created_utc) is null")}}
                    ) m
                 ) e
                 order by e.time_created_utc desc, e.event_id desc limit 500)
                """;
        // Defender has no occurrence limit. Keep only the columns needed for
        // counts and samples. A Disable setting is safe only at a known zero.
        static string Defender(string table, string range) => $$"""
            select s.station_id, h.event_id, h.time_created_utc, h.event_kind, h.target, h.method, h.fields
            from scopes s join {{table}} h on {{match}}
            where s.defender_allowed and {{range}}
              and h.method->>'$channel' = '{{WorkstationDefender.Channel}}'
              and h.method->>'$provider' = '{{WorkstationDefender.Provider}}'
              and h.event_kind = any(array[5001,5007,5010,5012])
              and (h.event_kind <> 5007 or (
                  split_part(split_part(h.fields->>'NewValue', '=', 1), '\', -1) ~* '^\s*Disable'
                  and h.fields->>'NewValue' !~* '^[^=]*=\s*[+-]?(0x0+|0+(\.0*)?|\.0+)\s*$'
              ))
            """;
        string defenderArchive = recentOnly ? "" : $$"""
            union all
            {{Defender("event_cold_facts", "h.time_created_utc >= @from and h.time_created_utc < least(@boundary,@to) and @from < @boundary")}}
            union all
            {{Defender("exceptions", "true")}}
            union all
            select m.* from (select d from days where not covered) missing cross join lateral (
                {{Defender("event_cold_facts", fallback + " and public.ws_controls_hot635(h.event_id,h.time_created_utc) is null")}}
            ) m
            """;
        string requireCoverage = recentOnly
            ? """
              where not exists(select from days where not covered)
                and not exists(select from public.ws_controls_exceptions635
                               where time_created_utc>=@from and time_created_utc<@to)
              """
            : "";
        return $$"""
            with scopes as materialized (
                select * from jsonb_to_recordset(@scopes::jsonb)
                    as s(station_id text, domain_id bigint, server_id text, source_id text, defender_allowed boolean)
            ), days as materialized (
                select d, coalesce(c.complete and c.hot<>0
                    and c.hot=to_regclass('public.event_hot_d'||to_char(d,'YYYYMMDD'))
                    and c.cold=to_regclass('public.event_cold_facts_m'||to_char(d,'YYYYMM'))
                    and exists(select from pg_inherits where inhparent='public.event_hot'::regclass and inhrelid=c.hot)
                    and exists(select from pg_inherits where inhparent='public.event_cold_facts'::regclass and inhrelid=c.cold),
                    false) as covered
                from generate_series(date_trunc('day', greatest(@from, @boundary)),
                    @to - interval '1 microsecond', interval '1 day') d
                left join public.ws_controls_days635 c on c.day=d::date
            ), exceptions as materialized (
                select f.* from days cross join public.ws_controls_exceptions635 x
                cross join lateral (
                    select {{fields}} from event_cold_facts h
                    where h.time_created_utc=x.time_created_utc and h.event_id=x.event_id limit 1
                ) f
                where covered and x.time_created_utc >= greatest(@from,@boundary,d)
                  and x.time_created_utc < least(@to,d+interval '1 day')
                  and public.ws_controls_hot635(x.event_id,x.time_created_utc) is null
            ), defender as materialized (
                {{Defender("event_hot", "h.time_created_utc >= greatest(@from,@boundary) and h.time_created_utc < @to")}}
                {{defenderArchive}}
            ), buckets(kinds) as (values
                (array[4624,4625]),
                (array[4688]),
                (array[4634]),
                (array[4778,4779]),
                (array[5140,5145]),
                (array[4776]),
                (array[4660,4663,4670]),
                (array[6416,6419,6420,6421,6422,6424]),
                (array[6423]),
                (array[4826]),
                (array[5038]),
                (array[4020,4021]),
                (array[31017]),
                (array[4732]),
                (array[7045])
            ), combined as (
                select to_jsonb(r) as item, r.time_created_utc, r.event_id from buckets b
                cross join lateral (
                    (select s.station_id, e.* from scopes s
                     cross join unnest(b.kinds) k(kind)
                     cross join lateral (
                        {{Seek("event_hot", hotRange)}}
                     ) e
                     order by e.time_created_utc desc, e.event_id desc limit 500)
                    {{archive}}
                ) r
                union all
                select to_jsonb(sample) || to_jsonb(totals), sample.time_created_utc, sample.event_id
                from (select * from defender order by time_created_utc desc, event_id desc limit 10) sample
                cross join (select count(*) as defender_count, count(distinct station_id) as defender_stations from defender) totals
            )
            select item::text from combined
            {{requireCoverage}}
            order by time_created_utc desc, event_id desc
            """;
    }

    private static async Task<List<JsonObject>> LoadWorkstationEventsAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        AccessDecision access,
        List<JsonObject> stations,
        DateTimeOffset from,
        DateTimeOffset to,
        DateTimeOffset boundary,
        string eventSql,
        CancellationToken ct)
    {
        var scopes = new JsonArray();
        foreach (var station in stations)
        {
            long serverId = Ws.Number(station, "server_id");
            long domainId = Ws.Number(station, "domain_id");
            string? source = station.Text("source_instance_id");
            if (serverId <= 0 || domainId <= 0 || !Guid.TryParse(source, out _)) continue;
            if (!WorkstationWorkspaceReader.CanReadEvents(access, station)) continue;

            scopes.Add(new JsonObject
            {
                ["station_id"] = station.Text("station_id"),
                ["domain_id"] = domainId,
                ["server_id"] = serverId.ToString(CultureInfo.InvariantCulture),
                ["source_id"] = source,
                ["defender_allowed"] = WorkstationWorkspaceReader.CanReadChannel(access, station, WorkstationDefender.Channel),
            });
        }
        if (scopes.Count == 0) return [];

        async Task<List<JsonObject>> Load(string sql, DateTime? recent = null)
        {
            await using var cmd = new NpgsqlCommand(sql, db, tx);
            cmd.Parameters.AddWithValue("scopes", NpgsqlDbType.Jsonb, scopes.ToJsonString());
            cmd.Parameters.AddWithValue("from", from.UtcDateTime);
            cmd.Parameters.AddWithValue("to", to.UtcDateTime);
            cmd.Parameters.AddWithValue("boundary", boundary.UtcDateTime);
            if (recent.HasValue) cmd.Parameters.AddWithValue("recent", recent.Value);
            return await Ws.Rows(cmd, ct);
        }

        // Only logons and launches use the last partition. Sparse groups
        // read the entire interval and cannot prove either dense limit is full.
        var recent = to.UtcDateTime.AddTicks(-1).Date;
        List<JsonObject> rows = eventSql == EventSql && from >= boundary && recent > from.UtcDateTime
            ? await Load(RecentEventSql, recent)
            : [];
        if (rows.Count(row => Ws.Number(row, "event_kind") is 4624 or 4625 or 4688) < 1000)
            rows = await Load(eventSql);

        var stationLookup = stations.ToDictionary(s => s.Text("station_id")!, StringComparer.Ordinal);
        // The access snapshot and station resource are fixed for this request.
        var channelAccess = new Dictionary<(string Station, string Channel), bool>();
        var authorized = new List<JsonObject>();
        foreach (var row in rows)
        {
            string stationId = row.Text("station_id")!;
            if (!stationLookup.TryGetValue(stationId, out var station)) continue;
            string channel = row["method"]?["$channel"]?.ToString() ?? InferChannel((int)Ws.Number(row, "event_kind"));
            if (!channelAccess.TryGetValue((stationId, channel), out bool allowed))
                channelAccess[(stationId, channel)] = allowed = WorkstationWorkspaceReader.CanReadChannel(access, station, channel);
            if (allowed) authorized.Add(row);
        }
        return authorized;
    }

    private static string InferChannel(int kind) => kind switch
    {
        7045 => "System",
        _ when DefenderSignalIds.Contains(kind) => WorkstationDefender.Channel,
        4020 or 4021 => "OAlerts",
        31017 => "Microsoft-Windows-SmbClient/Security",
        _ => "Security",
    };

    private static async Task<Dictionary<string, List<string>>> LoadSoftwareScopeSidsAsync(
        NpgsqlConnection db, NpgsqlTransaction tx, List<JsonObject> stations, CancellationToken ct)
    {
        var scoped = ScopedSources(stations);
        var result = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        if (scoped.Length == 0) return result;
        await using var cmd = new NpgsqlCommand("""
            select jsonb_build_object('station_id', p.station_id, 'sid', split_part(s.scope, ':', 2))::text
            from unnest(@servers::bigint[], @domains::bigint[], @sources::uuid[], @station_ids::text[], @station_names::text[])
                as p(server_id, domain_id, source_id, station_id, station_name)
            join public.workstation_software_scopes566 s using(server_id, domain_id, source_id)
            where s.scope like 'user:%'
            """, db, tx);
        BindSources(cmd, scoped);
        foreach (var row in await Ws.Rows(cmd, ct))
        {
            string stationId = row.Text("station_id")!;
            string? sid = row.Text("sid");
            if (string.IsNullOrWhiteSpace(sid)) continue;
            if (!result.TryGetValue(stationId, out var list))
                result[stationId] = list = [];
            list.Add(sid.ToLowerInvariant());
        }
        return result;
    }

    private static async Task<Dictionary<string, JsonObject>> CorrelatePrivilegedUsersAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        List<JsonObject> stations,
        List<JsonObject> events,
        Dictionary<string, List<string>> scopeSidsByStation,
        CancellationToken ct)
    {
        var sidsByStation = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var ev in events)
        {
            if (Ws.Number(ev, "event_kind") != 4624) continue;
            string? logonType = ev["outcome"]?["LogonType"]?.ToString()
                ?? ev["method"]?["LogonType"]?.ToString()
                ?? ev["fields"]?["LogonType"]?.ToString();
            if (logonType is not ("2" or "10" or "11")) continue;
            string? sid = ev["fields"]?["TargetUserSid"]?.ToString()
                ?? ev["method"]?["$principals"]?["TargetUserSid"]?.ToString();
            if (string.IsNullOrWhiteSpace(sid)) continue;
            string stationId = ev.Text("station_id")!;
            if (!sidsByStation.TryGetValue(stationId, out var list))
                sidsByStation[stationId] = list = [];
            string normalized = sid.Trim().ToLowerInvariant();
            if (!list.Contains(normalized)) list.Add(normalized);
        }

        foreach (var station in stations)
        {
            string stationId = station.Text("station_id")!;
            if (!scopeSidsByStation.TryGetValue(stationId, out var scopeSids)) continue;
            if (!sidsByStation.TryGetValue(stationId, out var list))
                sidsByStation[stationId] = list = [];
            foreach (string sid in scopeSids)
                if (!list.Contains(sid)) list.Add(sid);
        }

        string[] allSids = sidsByStation.Values.SelectMany(x => x).Distinct(StringComparer.Ordinal).ToArray();
        if (allSids.Length == 0) return [];

        await using var cmd = new NpgsqlCommand("""
            select jsonb_build_object(
                'sid_lower', a.normalized_value,
                'domain_id', a.domain_id,
                'display_name', coalesce(nullif(u.display_name,''), a.alias_value),
                'sam_account_name', coalesce(nullif(v.attributes_json#>>'{attributes,sam_account_name}',''), u.natural_key),
                'group_name', g.display_name
            )::text
            from public.ad_context_entity_aliases a
            join public.entities_v2 u on u.id = a.entity_id
            join public.ad_context_relation_versions r
              on r.source_entity_id = a.entity_id
             and r.valid_to_utc is null
             and r.relation_kind = 'member_of'
             and r.source_section = 'privileged_membership'
            join public.entities_v2 g on g.id = r.target_entity_id
            left join public.ad_context_entity_versions v
              on v.entity_id = u.id and v.source_section = 'directory_accounts' and v.valid_to_utc is null
            where a.alias_type = 'object_sid'
              and a.normalized_value = any(@sids)
            order by g.display_name
            """, db, tx);
        cmd.Parameters.AddWithValue("sids", allSids);

        var privUsers = new Dictionary<string, (string DisplayName, string Sam, List<string> Groups)>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in await Ws.Rows(cmd, ct))
        {
            string sid = row.Text("sid_lower")!;
            string display = row.Text("display_name") ?? sid;
            string sam = row.Text("sam_account_name") ?? display;
            string group = row.Text("group_name") ?? "Privileged";
            if (!privUsers.TryGetValue(sid, out var entry))
                privUsers[sid] = entry = (display, sam, []);
            if (!entry.Groups.Contains(group, StringComparer.Ordinal))
                entry.Groups.Add(group);
        }

        var result = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var (stationId, sids) in sidsByStation)
        {
            foreach (string sid in sids)
            {
                if (!privUsers.TryGetValue(sid, out var priv)) continue;
                result[stationId] = new JsonObject
                {
                    ["sid"] = sid,
                    ["display_name"] = priv.DisplayName,
                    ["sam_account_name"] = priv.Sam,
                    ["groups"] = new JsonArray(priv.Groups.Select(g => (JsonNode?)JsonValue.Create(g)).ToArray()),
                };
                break;
            }
        }
        return result;
    }

    private static (List<JsonObject> Events, Dictionary<string, int> CountsByTarget) MatchFolderAuditEvents(
        List<JsonObject> events,
        List<JsonObject> targets,
        Dictionary<string, JsonObject> stationById)
    {
        var targetsByStation = targets
            .GroupBy(t => t.Text("station_id") ?? t.Text("station_key")!, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);

        // Events are newest-first; walk chronologically to correlate 4660 HandleId with prior 4663 ObjectName.
        var handles = new Dictionary<(string Station, string Handle), string>();
        var correlated4660 = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = events.Count - 1; i >= 0; i--)
        {
            var ev = events[i];
            int kind = (int)Ws.Number(ev, "event_kind");
            if (kind is not (4660 or 4663)) continue;
            string stationId = ev.Text("station_id")!;
            var fields = ev["fields"] as JsonObject;
            string? handle = NormalizeHexId(fields?.Text("HandleId"));
            if (handle is null || handle == "0x0") continue;

            if (kind == 4663)
            {
                string? rawObj = StripDevicePrefix(fields?.Text("ObjectName") ?? ev.Text("target"));
                if (!string.IsNullOrWhiteSpace(rawObj))
                    handles[(stationId, handle)] = rawObj;
            }
            else if (kind == 4660)
            {
                string? rawObj = StripDevicePrefix(fields?.Text("ObjectName") ?? ev.Text("target"));
                if (string.IsNullOrWhiteSpace(rawObj) && handles.TryGetValue((stationId, handle), out var mapped))
                {
                    string? evId = EventIdText(ev);
                    if (evId is not null) correlated4660[evId] = mapped;
                }
            }
        }

        var matched = new List<JsonObject>();
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var ev in events)
        {
            int kind = (int)Ws.Number(ev, "event_kind");
            if (kind is not (4660 or 4663 or 4670)) continue;
            string stationId = ev.Text("station_id")!;
            if (!targetsByStation.TryGetValue(stationId, out var stationTargets)) continue;

            var fields = ev["fields"] as JsonObject;
            string? evId = EventIdText(ev);
            string? objPath = StripDevicePrefix(fields?.Text("ObjectName") ?? ev.Text("target"))
                ?? (kind == 4660 && evId is not null ? correlated4660.GetValueOrDefault(evId) : null);
            if (string.IsNullOrWhiteSpace(objPath)) continue;

            foreach (var target in stationTargets)
            {
                string targetPath = target.Text("local_path")!;
                bool recursive = target["recursive"]?.GetValue<bool>() == true;
                if (!MatchesFolderPath(objPath, targetPath, recursive)) continue;

                string targetId = target.Text("target_id")!;
                counts[targetId] = counts.GetValueOrDefault(targetId, 0) + 1;
                stationById.TryGetValue(stationId, out var station);
                string outcome = DeriveFolderOutcome(ev);
                string action = DeriveFolderAction(kind, fields, outcome);
                string? processName = fields?.Text("ProcessName");
                string? actor = ResolveActorSkippingAnonymous(ev, fields, ev["method"]?["$principals"] as JsonObject);
                matched.Add(new JsonObject
                {
                    ["event_id"] = evId,
                    ["station_id"] = stationId,
                    ["station_name"] = station?["display_name"]?.DeepClone() ?? station?["host_name"]?.DeepClone(),
                    ["target_id"] = targetId,
                    ["event_kind"] = kind,
                    ["path"] = objPath,
                    ["file_path"] = objPath,
                    ["actor"] = actor,
                    ["access_mask"] = fields?["AccessMask"]?.DeepClone(),
                    ["process_name"] = processName,
                    ["action"] = action,
                    ["outcome"] = outcome,
                    ["observed_at_utc"] = ev["time_created_utc"]?.DeepClone(),
                });
                break;
            }
        }
        return (matched.Take(200).ToList(), counts);
    }

    private static string ExtractFileName(string path)
    {
        int slash = path.LastIndexOfAny(['\\', '/']);
        return slash >= 0 ? path[(slash + 1)..] : path;
    }

    private static string? EventIdText(JsonObject ev) =>
        ev.Text("event_id") ?? (ev["event_id"] is JsonValue v ? v.ToString() : null);

    private static string? StripDevicePrefix(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        string trimmed = path.Trim();
        return trimmed.StartsWith(@"\??\", StringComparison.Ordinal) ? trimmed[4..] : trimmed;
    }

    private static string? NormalizeHexId(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        string s = raw.Trim();
        if (s is "-" or "0" or "0x0") return "0x0";
        if (ulong.TryParse(s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? s.AsSpan(2) : s.AsSpan(),
            s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? NumberStyles.HexNumber : NumberStyles.Integer,
            CultureInfo.InvariantCulture, out var val))
            return "0x" + val.ToString("x", CultureInfo.InvariantCulture);
        return s.ToLowerInvariant();
    }

    private static string DeriveFolderOutcome(JsonObject ev)
    {
        string? kw = ev["outcome"]?["keywords"]?.ToString();
        if (!string.IsNullOrWhiteSpace(kw)
            && ulong.TryParse(kw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? kw.AsSpan(2) : kw.AsSpan(),
                kw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? NumberStyles.HexNumber : NumberStyles.Integer,
                CultureInfo.InvariantCulture, out var flags)
            && (flags & 0x0010000000000000UL) != 0 && (flags & 0x0020000000000000UL) == 0)
            return "denied";

        string? status = ev["outcome"]?.Text("status") ?? ev["outcome"]?.Text("Status");
        if (status is not null && (status.Equals("denied", StringComparison.OrdinalIgnoreCase)
            || status.Equals("failure", StringComparison.OrdinalIgnoreCase)
            || status.Equals("0xc0000022", StringComparison.OrdinalIgnoreCase)))
            return "denied";

        return "success";
    }

    private static string DeriveFolderAction(int kind, JsonObject? fields, string outcome)
    {
        if (outcome == "denied") return "denied";
        if (kind == 4670) return "permissions";
        if (kind == 4660) return "delete";

        string? accessList = fields?.Text("AccessList");
        string? rawMask = fields?.Text("AccessMask");
        ulong mask = 0;
        bool hasMask = rawMask is not null && ulong.TryParse(
            rawMask.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? rawMask.AsSpan(2) : rawMask.AsSpan(),
            rawMask.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? NumberStyles.HexNumber : NumberStyles.Integer,
            CultureInfo.InvariantCulture, out mask);

        if (hasMask && (mask & 0x00010000UL) != 0
            || accessList is not null && (accessList.Contains("%%1537", StringComparison.Ordinal) || accessList.Contains("DELETE", StringComparison.OrdinalIgnoreCase)))
            return "delete";
        if (hasMask && (mask & 0x000C0000UL) != 0
            || accessList is not null && (accessList.Contains("%%1539", StringComparison.Ordinal) || accessList.Contains("%%1540", StringComparison.Ordinal)
                || accessList.Contains("WRITE_DAC", StringComparison.OrdinalIgnoreCase) || accessList.Contains("WRITE_OWNER", StringComparison.OrdinalIgnoreCase)))
            return "permissions";
        if (hasMask && (mask & 0x00000116UL) != 0
            || accessList is not null && (accessList.Contains("%%4417", StringComparison.Ordinal) || accessList.Contains("%%4418", StringComparison.Ordinal)
                || accessList.Contains("%%4420", StringComparison.Ordinal) || accessList.Contains("%%4424", StringComparison.Ordinal)
                || accessList.Contains("WriteData", StringComparison.OrdinalIgnoreCase) || accessList.Contains("AppendData", StringComparison.OrdinalIgnoreCase)))
            return "write";

        return "read";
    }

    private static bool MatchesFolderPath(string objectPath, string targetPath, bool recursive)
    {
        string normalizedObj = objectPath.Trim().TrimEnd('\\');
        string normalizedTarget = targetPath.Trim().TrimEnd('\\');
        if (string.Equals(normalizedObj, normalizedTarget, StringComparison.OrdinalIgnoreCase))
            return true;
        if (!normalizedObj.StartsWith(normalizedTarget + "\\", StringComparison.OrdinalIgnoreCase))
            return false;
        if (recursive) return true;
        string remainder = normalizedObj[(normalizedTarget.Length + 1)..];
        return !remainder.Contains('\\');
    }

    private static bool IsRemoteSource(string? address, string? host, JsonObject? station)
    {
        string? source = string.IsNullOrWhiteSpace(address) || address == "-" ? host : address;
        if (string.IsNullOrWhiteSpace(source)) return false;
        source = source.Trim().TrimStart('\\').TrimEnd('.');
        if (IPAddress.TryParse(source, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            return !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
                && !ip.Equals(IPAddress.Broadcast)
                && !ip.ToString().Equals(station?.Text("ip_address"), StringComparison.OrdinalIgnoreCase);
        }
        string name = source.Split('.', 2)[0];
        return name.Length > 0 && name != "-" && !name.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            && !name.Equals(station?.Text("host_name")?.Split('.', 2)[0], StringComparison.OrdinalIgnoreCase)
            && !name.Equals(station?.Text("display_name")?.Split('.', 2)[0], StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsRemoteTransition(JsonObject ev, JsonObject? station)
    {
        var fields = ev["fields"];
        string? kind = fields.Text("SessionKind");
        if (string.Equals(kind, "console", StringComparison.OrdinalIgnoreCase)) return false;
        return string.Equals(kind, "rdp", StringComparison.OrdinalIgnoreCase)
            || IsRemoteSource(ev["method"]?["$principals"].Text("ClientAddress") ?? fields.Text("ClientAddress"),
                ev.Text("source"), station);
    }

    internal static List<JsonObject> BuildRemoteSessions(
        List<JsonObject> events,
        Dictionary<string, JsonObject> stationById,
        DateTimeOffset now)
    {
        var sessions = new List<JsonObject>();
        var disconnectedStations = new HashSet<string>(StringComparer.Ordinal);
        var logoffsBySession = new Dictionary<(string Station, string LogonId), List<DateTimeOffset>>();
        foreach (var ev in events)
        {
            int kind = (int)Ws.Number(ev, "event_kind");
            string stationId = ev.Text("station_id")!;
            if (kind == 4779 && IsRemoteTransition(ev, stationById.GetValueOrDefault(stationId)))
                disconnectedStations.Add(stationId);
            else if (kind == 4634)
            {
                var fields = ev["fields"] as JsonObject;
                string? logonId = NormalizeHexId(fields?.Text("LogonId") ?? fields?.Text("TargetLogonId"));
                if (logonId is null || logonId == "0x0") continue;
                var at = Ws.Time(ev.Text("time_created_utc"));
                if (!logoffsBySession.TryGetValue((stationId, logonId), out var list))
                    logoffsBySession[(stationId, logonId)] = list = [];
                list.Add(at);
            }
        }

        foreach (var ev in events)
        {
            int kind = (int)Ws.Number(ev, "event_kind");
            string stationId = ev.Text("station_id")!;
            stationById.TryGetValue(stationId, out var station);
            string? stationName = station?["display_name"]?.ToString() ?? station?["host_name"]?.ToString();
            var fields = ev["fields"] as JsonObject;
            var principals = ev["method"]?["$principals"] as JsonObject;
            var outcome = ev["outcome"] as JsonObject;
            var observedAt = Ws.Time(ev.Text("time_created_utc"));
            bool recent = now - observedAt <= TimeSpan.FromHours(2);

            string? address = principals?.Text("IpAddress") ?? fields?.Text("IpAddress");
            string? sourceHost = principals?.Text("WorkstationName") ?? principals?.Text("Workstation")
                ?? fields?.Text("WorkstationName");
            if (string.IsNullOrWhiteSpace(sourceHost) || sourceHost == "-") sourceHost = ev.Text("source");
            string? source = string.IsNullOrWhiteSpace(address) || address == "-" ? ev.Text("source") : address;
            if (IPAddress.TryParse(source, out _)) address = source;
            if (kind is 4624 or 4625)
            {
                string? logonType = (outcome?["LogonType"] ?? ev["method"]?["LogonType"] ?? fields?["LogonType"])?.ToString();
                bool network = logonType == "3";
                if (network ? !IsRemoteSource(address, sourceHost, station) : logonType != "10") continue;
                string? user = principals?.Text("TargetUserName") ?? ev.Text("target") ?? ev.Text("actor");
                if (kind == 4625)
                {
                    sessions.Add(SessionRow(stationId, stationName, network ? "network_failed" : "rdp_failed", kind,
                        user, source, network ? "Network sign-in failed" : "RDP sign-in failed",
                        null, null, ev["time_created_utc"], false, sourceHost: sourceHost));
                    continue;
                }
                string? sessionId = NormalizeHexId(fields?.Text("TargetLogonId") ?? fields?.Text("LogonId"));
                if (sessionId == "0x0") sessionId = null;
                bool active = recent && (network || !disconnectedStations.Contains(stationId));
                long? durationSec = null;
                if (sessionId is not null && logoffsBySession.TryGetValue((stationId, sessionId), out var logoffs))
                {
                    var matchingLogoff = logoffs.Where(t => t >= observedAt).OrderBy(t => t).FirstOrDefault();
                    if (matchingLogoff != default)
                    {
                        active = false;
                        durationSec = Math.Max(0L, (long)Math.Round((matchingLogoff - observedAt).TotalSeconds));
                    }
                }

                sessions.Add(SessionRow(stationId, stationName, network ? "network" : "rdp", kind, user,
                    source, network ? "Network sign-in" : "RDP sign-in", null, null, ev["time_created_utc"], active,
                    sessionId, durationSec, sourceHost));
            }
            else if (kind is 4778 or 4779)
            {
                if (!IsRemoteTransition(ev, station)) continue;
                string sessionKind = fields?.Text("SessionKind") ?? "rdp";
                sessions.Add(SessionRow(stationId, stationName, kind == 4778 ? "rdp_reconnect" : "rdp_disconnect", kind,
                    principals?.Text("AccountName") ?? ev.Text("actor"),
                    principals?.Text("ClientAddress") ?? ev.Text("source"),
                    sessionKind, null, null, ev["time_created_utc"], kind == 4778 && recent));
            }
            else if (kind is 5140 or 5145)
            {
                if (!IsRemoteSource(address, sourceHost, station)) continue;
                string? share = fields?.Text("ShareName") ?? ev.Text("target");
                sessions.Add(SessionRow(stationId, stationName, "smb", kind,
                    principals?.Text("SubjectUserName") ?? ev.Text("actor"),
                    source,
                    "SMB Share Access", null, share, ev["time_created_utc"], recent));
            }
            else if (kind == 4688)
            {
                string? proc = fields?.Text("NewProcessName");
                if (string.IsNullOrWhiteSpace(proc)) continue;
                string lower = ExtractFileName(proc).ToLowerInvariant();
                if (lower.Contains("wsmprovhost", StringComparison.Ordinal) || lower.Contains("winrshost", StringComparison.Ordinal))
                {
                    sessions.Add(SessionRow(stationId, stationName, "winrm", 4688,
                        principals?.Text("SubjectUserName") ?? ev.Text("actor"),
                        ev.Text("source"),
                        "WinRM Remote Host", proc, null, ev["time_created_utc"], recent));
                }
                else if (lower.EndsWith(".exe", StringComparison.Ordinal)
                    && RmmKeywords.Any(k => lower.StartsWith(k + ".", StringComparison.Ordinal)
                        || lower.StartsWith(k + "_", StringComparison.Ordinal) || lower.StartsWith(k + "-", StringComparison.Ordinal)))
                {
                    sessions.Add(SessionRow(stationId, stationName, "rmm", 4688,
                        principals?.Text("SubjectUserName") ?? ev.Text("actor"),
                        ev.Text("source"),
                        "RMM Process", proc, null, ev["time_created_utc"], recent));
                }
            }
        }
        return sessions.Take(250).ToList();
    }

    private static JsonObject SessionRow(string stationId, string? stationName, string kind, int eventId,
        string? user, string? sourceIp, string detail, string? processName, string? shareName, JsonNode? observedAt, bool active,
        string? sessionId = null, long? durationSec = null, string? sourceHost = null) => new()
    {
        ["station_id"] = stationId,
        ["station_name"] = stationName,
        ["kind"] = kind,
        ["event_id"] = eventId,
        ["user"] = user,
        ["source_ip"] = sourceIp,
        ["detail"] = detail,
        ["process_name"] = processName,
        ["share_name"] = shareName,
        ["observed_at_utc"] = observedAt?.DeepClone(),
        ["active"] = active,
        ["session_id"] = sessionId,
        ["duration_sec"] = durationSec,
        ["source_host"] = sourceHost,
    };

    private static List<JsonObject> BuildUsbEvents(List<JsonObject> events, Dictionary<string, JsonObject> stationById)
    {
        var list = new List<JsonObject>();
        foreach (var ev in events)
        {
            int kind = (int)Ws.Number(ev, "event_kind");
            if (kind is not (6416 or >= 6419 and <= 6424)) continue;
            string stationId = ev.Text("station_id")!;
            stationById.TryGetValue(stationId, out var station);
            var fields = ev["fields"] as JsonObject;
            string? deviceId = fields?.Text("DeviceId") ?? ev.Text("target");
            string? description = fields?.Text("DeviceDescription");
            string? className = fields?.Text("ClassName");
            list.Add(new JsonObject
            {
                ["event_id"] = ev.Text("event_id"),
                ["station_id"] = stationId,
                ["station_name"] = station?["display_name"]?.DeepClone() ?? station?["host_name"]?.DeepClone(),
                ["event_kind"] = kind,
                ["device_id"] = deviceId,
                ["device_description"] = description,
                ["class_name"] = className,
                ["class_id"] = fields?.Text("ClassId"),
                ["location"] = fields?.Text("LocationInformation"),
                ["observed_at_utc"] = ev["time_created_utc"]?.DeepClone(),
                ["is_virtual"] = IsVirtualUsbDevice(deviceId, className, description),
            });
        }
        return list.Take(250).ToList();
    }

    private static bool IsVirtualUsbDevice(string? deviceId, string? className, string? description)
    {
        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            string id = deviceId.Trim();
            if (id.StartsWith(@"SWD\", StringComparison.OrdinalIgnoreCase)
                || id.StartsWith(@"Root\", StringComparison.OrdinalIgnoreCase)
                || id.StartsWith(@"HTREE\", StringComparison.OrdinalIgnoreCase)
                || id.StartsWith(@"BTHLE\", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        if (!string.IsNullOrWhiteSpace(className)
            && (className.Contains("PrintQueue", StringComparison.OrdinalIgnoreCase)
                || className.Contains("SoftwareDevice", StringComparison.OrdinalIgnoreCase)))
            return true;
        if (!string.IsNullOrWhiteSpace(description)
            && (description.Contains("PrintQueue", StringComparison.OrdinalIgnoreCase)
                || description.Contains("SoftwareDevice", StringComparison.OrdinalIgnoreCase)
                || description.Contains("Fax", StringComparison.OrdinalIgnoreCase)
                || description.Contains("Microsoft Print to PDF", StringComparison.OrdinalIgnoreCase)
                || description.Contains("OneNote", StringComparison.OrdinalIgnoreCase)
                || description.Contains("Generic Non-PnP Monitor", StringComparison.OrdinalIgnoreCase)))
            return true;
        return false;
    }

    private static async Task<JsonArray> BuildPromotedSignalsAsync(
        NpgsqlConnection db,
        NpgsqlTransaction tx,
        List<JsonObject> events,
        Dictionary<string, JsonObject> stationById,
        bool hasSysmon,
        CancellationToken ct)
    {
        var arr = new JsonArray();
        var processSampleQueries = new List<(JsonObject Sample, Guid AgentId, Guid SourceId, long DomainId, long ServerId, string Image, DateTimeOffset OccurredAt)>();

        foreach (var spec in PromotedSignalSpecs)
        {
            var matching = events.Where(e => spec.EventIds.Contains((int)Ws.Number(e, "event_kind"))).ToList();
            var newest = matching.FirstOrDefault();
            var samples = new JsonArray();
            foreach (var ev in matching.Take(10))
            {
                string stationId = ev.Text("station_id")!;
                stationById.TryGetValue(stationId, out var station);
                int kind = (int)Ws.Number(ev, "event_kind");
                var fields = ev["fields"] as JsonObject;
                var principals = ev["method"]?["$principals"] as JsonObject;
                string? rawTarget = ev.Text("target");
                if (string.IsNullOrWhiteSpace(rawTarget) || rawTarget is "-" or "S-1-0-0")
                    rawTarget = null;
                string? resolvedTarget = rawTarget ?? fields?.Text("NewProcessName") ?? fields?.Text("ObjectName");

                var sample = new JsonObject
                {
                    ["event_id"] = EventIdText(ev),
                    ["station_id"] = stationId,
                    ["station_name"] = station?["display_name"]?.DeepClone() ?? station?["host_name"]?.DeepClone(),
                    ["event_kind"] = kind,
                    ["target"] = resolvedTarget,
                    ["observed_at_utc"] = ev["time_created_utc"]?.DeepClone(),
                };

                if (kind == 4688)
                {
                    string? execPath = fields?.Text("NewProcessName");
                    string? procName = string.IsNullOrWhiteSpace(execPath) ? null : ExtractFileName(execPath);
                    string? cmdLine = fields?.Text("CommandLine");
                    string? signer = fields?.Text("ProcessSignatureStatus");
                    string? actor = ResolveActorSkippingAnonymous(ev, fields, principals);
                    sample["process_name"] = procName;
                    sample["executable_path"] = execPath;
                    sample["command_line"] = cmdLine;
                    sample["actor"] = actor;
                    sample["signer"] = signer;
                    sample["sha256"] = null;

                    if (hasSysmon && station is not null && !string.IsNullOrWhiteSpace(execPath)
                        && Guid.TryParse(station.Text("transport_agent_id"), out var agentGuid) && agentGuid != Guid.Empty
                        && Guid.TryParse(station.Text("source_instance_id"), out var sourceGuid) && sourceGuid != Guid.Empty
                        && Ws.Number(station, "domain_id") is > 0 and var domainId
                        && Ws.Number(station, "server_id") is > 0 and var serverId
                        && DateTimeOffset.TryParse(ev.Text("time_created_utc"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var occurredAt))
                    {
                        processSampleQueries.Add((sample, agentGuid, sourceGuid, domainId, serverId, execPath, occurredAt));
                    }
                }
                samples.Add(sample);
            }
            arr.Add(new JsonObject
            {
                ["signal_key"] = spec.Key,
                ["event_ids"] = new JsonArray(spec.EventIds.Select(id => (JsonNode?)JsonValue.Create(id)).ToArray()),
                ["severity"] = spec.Severity,
                ["title_en"] = spec.TitleEn,
                ["title_ru"] = spec.TitleRu,
                ["count"] = newest?["defender_count"]?.GetValue<int>() ?? matching.Count,
                ["stations_affected"] = newest?["defender_stations"]?.GetValue<int>() ?? matching.Select(e => e.Text("station_id")).Distinct(StringComparer.Ordinal).Count(),
                ["latest_at_utc"] = newest?["time_created_utc"]?.DeepClone(),
                ["powershell_command"] = spec.PowerShellCommand,
                ["sample_events"] = samples,
            });
        }

        if (processSampleQueries.Count > 0)
        {
            await using var cmd = new NpgsqlCommand("""
                select q.idx, encode(e.file_sha256, 'hex') as sha256
                from unnest(@idxs::int[], @agents::uuid[], @sources::uuid[], @domains::bigint[], @servers::bigint[], @images::text[], @times::timestamptz[])
                    as q(idx, agent_id, source_id, domain_id, server_id, image, occurred_at)
                cross join lateral (
                    select s.file_sha256
                    from public.workstation_sysmon_events610 s
                    where s.agent_id = q.agent_id
                      and s.source_id = q.source_id
                      and s.domain_id = q.domain_id
                      and s.server_id = q.server_id
                      and s.occurred_at >= q.occurred_at - interval '10 seconds'
                      and s.occurred_at <= q.occurred_at + interval '10 seconds'
                      and lower(s.image) = lower(q.image)
                      and s.hash_status = 'present'
                      and s.file_sha256 is not null
                    order by abs(extract(epoch from (s.occurred_at - q.occurred_at))) asc, s.record_id desc
                    limit 1
                ) e
                """, db, tx);
            cmd.Parameters.AddWithValue("idxs", Enumerable.Range(0, processSampleQueries.Count).ToArray());
            cmd.Parameters.AddWithValue("agents", processSampleQueries.Select(x => x.AgentId).ToArray());
            cmd.Parameters.AddWithValue("sources", processSampleQueries.Select(x => x.SourceId).ToArray());
            cmd.Parameters.AddWithValue("domains", processSampleQueries.Select(x => x.DomainId).ToArray());
            cmd.Parameters.AddWithValue("servers", processSampleQueries.Select(x => x.ServerId).ToArray());
            cmd.Parameters.AddWithValue("images", processSampleQueries.Select(x => x.Image).ToArray());
            cmd.Parameters.AddWithValue("times", processSampleQueries.Select(x => x.OccurredAt.UtcDateTime).ToArray());
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                int idx = reader.GetInt32(0);
                if (!reader.IsDBNull(1) && idx >= 0 && idx < processSampleQueries.Count)
                    processSampleQueries[idx].Sample["sha256"] = reader.GetString(1);
            }
        }

        return arr;
    }

    private static string? ResolveActorSkippingAnonymous(JsonObject ev, JsonObject? fields, JsonObject? principals)
    {
        string? subUser = principals?.Text("SubjectUserName") ?? fields?.Text("SubjectUserName");
        string? subDom = principals?.Text("SubjectDomainName") ?? fields?.Text("SubjectDomainName");
        if (!string.IsNullOrWhiteSpace(subUser) && subUser is not ("-" or "S-1-0-0"))
            return !string.IsNullOrWhiteSpace(subDom) && subDom != "-" ? $"{subDom}\\{subUser}" : subUser;

        string? evActor = ev.Text("actor");
        if (!string.IsNullOrWhiteSpace(evActor) && evActor is not ("-" or "S-1-0-0"))
            return evActor;

        string? tgtUser = principals?.Text("TargetUserName");
        string? tgtDom = principals?.Text("TargetDomainName");
        if (!string.IsNullOrWhiteSpace(tgtUser) && tgtUser is not ("-" or "S-1-0-0"))
            return !string.IsNullOrWhiteSpace(tgtDom) && tgtDom != "-" ? $"{tgtDom}\\{tgtUser}" : tgtUser;

        return null;
    }

    private static string? ResolveLastUser(JsonObject station, List<JsonObject> stationEvents)
    {
        static string? Interactive(string? name, string? domain, string? sid)
        {
            if (string.IsNullOrWhiteSpace(name)) return null;
            int slash = name.LastIndexOf('\\');
            if (slash >= 0)
            {
                domain = name[..slash];
                name = name[(slash + 1)..];
            }
            string user = name.Trim().ToUpperInvariant();
            if (user is "" or "-" or "SYSTEM" or "LOCAL SERVICE" or "NETWORK SERVICE" or "ANONYMOUS LOGON"
                or "DEFAULTACCOUNT" or "WDAGUTILITYACCOUNT" || user.EndsWith('$')
                || user.StartsWith("S-1-", StringComparison.Ordinal)
                || user.StartsWith("DWM-", StringComparison.Ordinal)
                || user.StartsWith("UMFD-", StringComparison.Ordinal)
                || user is "CODEXSANDBOXONLINE" or "CODEXSANDBOXOFFLINE"
                || domain?.ToUpperInvariant() is "NT AUTHORITY" or "NT SERVICE" or "WINDOW MANAGER" or "FONT DRIVER HOST" or "IIS APPPOOL"
                || sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20" or "S-1-5-7"
                || sid?.StartsWith("S-1-5-80-", StringComparison.Ordinal) == true
                || sid?.StartsWith("S-1-5-82-", StringComparison.Ordinal) == true
                || sid?.StartsWith("S-1-5-90-", StringComparison.Ordinal) == true
                || sid?.StartsWith("S-1-5-96-", StringComparison.Ordinal) == true) return null;
            return !string.IsNullOrWhiteSpace(domain) && domain != "-" ? $"{domain}\\{name}" : name;
        }

        string? saved = null;
        DateTimeOffset observed = DateTimeOffset.MinValue;
        if (station["last_interactive_login"] is JsonObject login && login["account"] is JsonObject acc
            && login["logon_type"]?.ToString() is "2" or "10" or "11"
            && DateTimeOffset.TryParse(login.Text("observed_at"), CultureInfo.InvariantCulture, DateTimeStyles.None, out observed))
            saved = Interactive(acc.Text("name"), acc.Text("domain"), acc.Text("sid"));

        // Authorized events are newest first. The actor can be the service initiating the logon.
        foreach (var ev in stationEvents)
        {
            if (Ws.Number(ev, "event_kind") != 4624) continue;
            string? Field(string key) => (ev["method"]?["$principals"]?[key] ?? ev["fields"]?[key])?.ToString();
            string? type = (ev["outcome"]?["LogonType"] ?? ev["method"]?["LogonType"])?.ToString() ?? Field("LogonType");
            if (type is not ("2" or "10" or "11") || Field("VirtualAccount")?.ToUpperInvariant() is "%%1842" or "YES" or "TRUE" or "1") continue;
            string? user = Interactive(Field("TargetUserName") ?? ev.Text("target"), Field("TargetDomainName"), Field("TargetUserSid"));
            if (user != null)
                return saved != null && observed > Ws.Time(ev.Text("time_created_utc")) ? saved : user;
        }
        return saved;
    }

    private static JsonObject BuildHwSpec(JsonObject? inventory)
    {
        string? cpu = (inventory?["processor"] as JsonArray)?.OfType<JsonObject>()
            .Select(p => p.Text("model"))
            .FirstOrDefault(m => !string.IsNullOrWhiteSpace(m));

        double? ramGb = null;
        if ((inventory?["memory"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault() is { } mem
            && mem["size"] is JsonValue sizeVal && sizeVal.TryGetValue<double>(out var bytes) && bytes > 0)
            ramGb = Math.Round(bytes / (1024.0 * 1024.0 * 1024.0), 1);

        string? bios = (inventory?["bios"] as JsonArray)?.OfType<JsonObject>()
            .Select(b => b.Text("version"))
            .FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

        var macs = new JsonArray();
        if (inventory?["network"] is JsonArray net)
        {
            foreach (string mac in net.OfType<JsonObject>()
                .Select(n => n.Text("mac"))
                .Where(m => !string.IsNullOrWhiteSpace(m))
                .Select(m => m!)
                .Distinct(StringComparer.OrdinalIgnoreCase))
                macs.Add(mac);
        }

        return new JsonObject
        {
            ["cpu"] = cpu,
            ["ram_gb"] = ramGb,
            ["bios"] = bios,
            ["mac_addresses"] = macs,
        };
    }

    private static int CountLocalAdminEvents(List<JsonObject> stationEvents) =>
        stationEvents.Count(ev => Ws.Number(ev, "event_kind") == 4732);

    private static int CountNetworkSignalEvents(List<JsonObject> stationEvents) =>
        stationEvents.Count(ev => (int)Ws.Number(ev, "event_kind") is 4020 or 4021 or 31017 or 4776);

    private static bool IsStationOnline(JsonObject station, DateTimeOffset now)
    {
        if (!DateTimeOffset.TryParse(station.Text("last_seen"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var lastSeen))
            return false;
        int interval = (int)(station["collection_policy"]?["interval_seconds"]?.GetValue<int>() ?? 60);
        int maxAge = Math.Clamp(3 * interval, 900, 3600);
        return lastSeen <= now.AddMinutes(5) && now - lastSeen <= TimeSpan.FromSeconds(maxAge);
    }

    private static (string State, JsonArray Volumes) EvaluateBitLocker(JsonObject? inventory)
    {
        var volumesOut = new JsonArray();
        if (inventory?["volume"] is not JsonArray volumes || volumes.Count == 0)
            return ("unknown", volumesOut);

        bool anyOff = false, anyOn = false;
        foreach (var v in volumes.OfType<JsonObject>())
        {
            string? bitlocker = v.Text("bitlocker");
            bool isSystem = v["system"]?.GetValue<bool>() == true;
            volumesOut.Add(new JsonObject
            {
                ["mount"] = v["mount"]?.DeepClone(),
                ["bitlocker"] = bitlocker,
                ["system"] = isSystem,
            });
            if (bitlocker == "off") anyOff = true;
            else if (bitlocker == "on") anyOn = true;
        }
        string state = anyOff ? "off" : anyOn ? "ok" : "unknown";
        return (state, volumesOut);
    }

    private static (string State, bool? SecureBoot, bool? TpmEnabled, string? TpmVersion) EvaluateSecureBoot(JsonObject? inventory)
    {
        if (inventory?["security"] is not JsonArray sec || sec.Count == 0 || sec[0] is not JsonObject row)
            return ("unknown", null, null, null);
        bool? sb = row["secure_boot"] is JsonValue sbVal && sbVal.TryGetValue<bool>(out var sbf) ? sbf : null;
        bool? tpm = row["tpm_enabled"] is JsonValue tpmVal && tpmVal.TryGetValue<bool>(out var tpmf) ? tpmf : null;
        string? version = row.Text("tpm_version");
        string state = sb switch { true => "ok", false => "off", _ => "unknown" };
        return (state, sb, tpm, version);
    }

    private static (string State, JsonObject Flags, string? EngineVersion, string? ObservedAt) EvaluateDefender(JsonObject station)
    {
        var flags = new JsonObject();
        foreach (string key in DefenderComponentKeys)
            flags[key] = null;

        if (station["df_observation"] is not JsonObject obs)
            return ("unknown", flags, null, null);

        string? engine = obs.Text("engine_version");
        string? observedAt = obs.Text("observed_at") ?? station.Text("df_received_at");
        var components = obs["snapshot"]?["components"] as JsonObject ?? obs["components"] as JsonObject;
        string? snapState = obs["snapshot"]?.Text("state");
        if (components is null || snapState == "unavailable")
            return ("unknown", flags, engine, observedAt);

        int trueCount = 0, falseCount = 0;
        foreach (string key in DefenderComponentKeys)
        {
            if (components[key] is JsonValue v && v.TryGetValue<bool>(out var b))
            {
                flags[key] = b;
                if (b) trueCount++; else falseCount++;
            }
        }
        string state = falseCount > 0 ? "degraded" : trueCount == DefenderComponentKeys.Length ? "ok" : "unknown";
        return (state, flags, engine, observedAt);
    }

    private static (bool GpoConflict, string AuditStatus) EvaluateAudit(JsonObject? windowsAudit)
    {
        if (windowsAudit is null)
            return (false, "not_reported");

        string auditStatus = windowsAudit.Text("management_state") ?? "unknown";
        bool gpoConflict = auditStatus == "blocked" ||
            (windowsAudit["firewall_audit"]?["checks"] is JsonArray checks &&
             checks.OfType<JsonObject>().Any(check => check.Text("state") is "conflict" or "restore_required"));
        return (gpoConflict, auditStatus);
    }

    private static string EvaluateAppControl(List<JsonObject> rows)
    {
        if (rows.Count == 0) return "unknown";
        bool anySubscribed = rows.Any(r => r["subscribed"]?.GetValue<bool>() == true);
        bool anyObserved = rows.Any(r => r["subscribed"]?.GetValue<bool>() == true && r["has_observation"]?.GetValue<bool>() == true);
        bool anyCommand = rows.Any(r => r["command"] is not null);
        if (anyObserved) return "ok";
        if (anySubscribed || anyCommand) return "partial";
        return "off";
    }

    private static (long Server, long Domain, Guid Source, string StationId, string StationName)[] ScopedSources(List<JsonObject> stations) =>
        stations
            .Select(s => (
                Server: Ws.Number(s, "server_id"),
                Domain: Ws.Number(s, "domain_id"),
                Valid: Guid.TryParse(s.Text("source_instance_id"), out var src),
                Source: src,
                Id: s.Text("station_id")!,
                Name: s.Text("display_name") ?? s.Text("host_name") ?? s.Text("station_id")!))
            .Where(x => x.Server > 0 && x.Domain > 0 && x.Valid && x.Source != Guid.Empty)
            .Select(x => (x.Server, x.Domain, x.Source, x.Id, x.Name))
            .ToArray();

    private static void BindSources(NpgsqlCommand cmd, (long Server, long Domain, Guid Source, string StationId, string StationName)[] scoped)
    {
        cmd.Parameters.AddWithValue("servers", scoped.Select(x => x.Server).ToArray());
        cmd.Parameters.AddWithValue("domains", scoped.Select(x => x.Domain).ToArray());
        cmd.Parameters.AddWithValue("sources", scoped.Select(x => x.Source).ToArray());
        cmd.Parameters.AddWithValue("station_ids", scoped.Select(x => x.StationId).ToArray());
        cmd.Parameters.AddWithValue("station_names", scoped.Select(x => x.StationName).ToArray());
    }
}
