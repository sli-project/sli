using System.Text.Json.Nodes;
using Npgsql;
using NpgsqlTypes;
using Sli.Agent.Core;
using Sli.Server.Access;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.Ingress;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Agents.Registry;
using Sli.Server.Agents.Updates;
namespace Sli.Server.Agents.ClientControl;

public sealed class AgentClientControlService(IAgentControlAudit audit,TimeProvider clock,IConfiguration? configuration = null,
    AgentDcSourceDiagnostics? diagnostics = null)
{
    // Authentication already locked the agent then certificate in this transaction.
    private static async Task<JsonObject> ReadAsync(NpgsqlConnection db,NpgsqlTransaction tx,Guid id,CancellationToken ct)
    {
        await using var command=new NpgsqlCommand("select to_jsonb(a)::text from sli_agents a where id=@id",db,tx);command.Parameters.AddWithValue("id",id);
        return JsonNode.Parse((string?)await command.ExecuteScalarAsync(ct) ?? throw new InvalidOperationException("agent_identity_unavailable"))!.AsObject();
    }
    public static async Task LockUpdateWavesAsync(NpgsqlConnection db,NpgsqlTransaction tx,CancellationToken ct)
    { await using var command=new NpgsqlCommand("select pg_advisory_xact_lock(hashtext('sli_agent_update_waves'))",db,tx);await command.ExecuteNonQueryAsync(ct); }
    public async Task<JsonObject> CheckInAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity identity,CancellationToken ct,
        DateTimeOffset? agentClock = null, bool dcAuditClientV1 = false, bool workstationAuditClientV1 = false, bool npsAuditClientV1 = false,
        bool optionalLogs = false, bool dcLdapAuditClientV1 = false, bool dcCertificatesClientV1 = false, bool ntlm = false, bool authSmb = false, bool authSmbManagement = false, bool dpapi = false, bool fileSpn = false, bool hostIntegrity = false, bool defender = false, bool sessions = false, bool firewall = false, bool firewallPlan = false, bool appControl = false, bool outlookNtlm = false, bool smbClient = false, bool workstationSigma = false,
        bool certificateAuthority = false, bool workstationSysmon = false, bool backupKey = false, bool adws = false, bool templates = false,
        bool ntlmAudit = false, bool netlogonEvents = false, bool printService = false, bool adminEvents = false, bool groupOff = false, bool firewallState = false, bool firewallReport = false,
        bool journalLoss = false)
    {
        var agent=await ReadAsync(db,tx,identity.Id,ct);bool fileHook=true;
        bool workstationAdmitted = await AgentPolicyAssignments.DisableUnavailableAsync(db,tx,agent,ct);
        if (adminEvents && workstationAdmitted && await WorkstationDefaultAssignment.UpgradeAsync(db, tx, agent, audit, ct))
            agent = await ReadAsync(db, tx, identity.Id, ct);
        if (WorkstationDefaultAssignment.IsCandidate(agent)
            && await WorkstationDefaultAssignment.ReconcileAsync(db, tx, identity.Id, audit, ct))
        {
            agent = await ReadAsync(db, tx, identity.Id, ct);
            workstationAdmitted = await WorkstationJournalAdmission.ReadAsync(db, tx, identity.Id, null, null, ct) is not null;
        }
        await SnapshotPublication.AdSnapshotSchedule.RefreshAsync(db,tx,agent,ct);
        // Bundled file-audit is present in this native build. An activated Python
        // generation's hook inventory awaits M5; never silently assume its hooks.
        if(agent["file_audit"]?["request"] is JsonObject request && request.Count>0 && new PluginGenerationReader().Read("sli.file-audit").Generation is not null)
            throw new InvalidOperationException("agent_plugin_generation_unavailable");
        optionalLogs &= dcAuditClientV1 &&
            (agent["assigned_modules"]!.AsArray().OfType<JsonObject>().Any(item => item["module_id"]?.ToString() == AdDcModule.ModuleId)
                || agent["collection_policy"]?["dc_audit_groups"] is JsonArray);
        bool liveDc = dcAuditClientV1 && agent["machine_role"]?.ToString() is (null or "domain_controller")
            && AgentPolicyAssignments.FindCurrent(agent["assigned_modules"]!.AsArray(), AdDcModule.ModuleId)?["enabled"]?.GetValue<bool>() == true;
        dcLdapAuditClientV1 &= liveDc;
        dcCertificatesClientV1 &= liveDc;
        ntlm &= optionalLogs && liveDc;
        if (ntlm && AgentEnrollmentService.CollectionProfile(configuration) == "beta"
            && AgentEnrollmentService.NeedsNtlmSubscription(agent))
        {
            await AgentManagementService.LockImportAsync(db, tx, identity.Id, ct);
            if (await AgentEnrollmentService.ReconcileDcPolicyAsync(db, tx, identity.Id, ct, subscribeNtlm: true))
                agent = await ReadAsync(db, tx, identity.Id, ct);
        }
        printService = printService && optionalLogs && liveDc && agent["machine_role"]?.ToString() == "domain_controller";
        if (printService)
        {
            await using var schema = new NpgsqlCommand("""
                select exists(select 1 from public.schema_migrations where version=665 and name='dc_print_driver')
                """, db, tx);
            printService = await schema.ExecuteScalarAsync(ct) is true;
        }
        adws &= liveDc && agent["machine_role"]?.ToString() == "domain_controller";
        templates &= liveDc && agent["machine_role"]?.ToString() == "domain_controller";
        bool caSubscribed = templates && agent["collection_policy"]?[DcAuditPlan.TemplateConsent]?.GetValue<bool>() == true
            && await CertificateAuthorityControl.SubscribedAsync(db, tx, ct);
        backupKey &= liveDc && agent["machine_role"]?.ToString() == "domain_controller";
        dpapi &= liveDc && agent["machine_role"]?.ToString() == "domain_controller";
        authSmb &= optionalLogs && liveDc && agent["machine_role"]?.ToString() == "domain_controller";
        firewall = firewall && optionalLogs && liveDc && agent["machine_role"]?.ToString() == "domain_controller"
            && await AgentDcFirewallSupport.AvailableAsync(db, tx, ct);
        firewallPlan = firewallPlan && (AgentFirewallAuditConsent.RoleModule(agent) switch
            {
                WorkstationsModule.ModuleId => workstationAuditClientV1,
                AdDcModule.ModuleId => dcAuditClientV1,
                _ => false,
            })
            && await WorkstationJournalAdmission.FirewallAsync(db, tx, ct);
        hostIntegrity &= liveDc && agent["machine_role"]?.ToString() == "domain_controller"
            || workstationAuditClientV1 && workstationAdmitted && agent["machine_role"]?.ToString() == "workstation"
                 && await WorkstationJournalAdmission.IntegrityAsync(db, tx, ct);
        sessions &= workstationAuditClientV1 && workstationAdmitted && agent["machine_role"]?.ToString() == "workstation"
            && agent["rights_probe"]?["windows_product_type"]?.ToString() == "WinNT"
            && await WorkstationJournalAdmission.SessionsAsync(db,tx,ct);
        var folderAuditTargets = await WorkstationFolderAuditControl.LoadActiveTargetsAsync(db, tx, agent, ct);
        var result=AgentClientPolicy.CheckIn(agent,fileHook,dcAuditClientV1,workstationAuditClientV1,workstationAdmitted,optionalLogs,
            dcLdapAuditClientV1,dcCertificatesClientV1,ntlm,authSmb,authSmbManagement && authSmb,dpapi,hostIntegrity,sessions,firewall,firewallPlan,backupKey,adws,templates,caSubscribed,folderAuditTargets,ntlmAudit,netlogonEvents,printService,adminEvents,
            journalLoss: journalLoss);
        result[AgentPolicy.ModuleReportingSupported] = true;
        if (agent["rights_probe"]?["windows_product_type"] is null) result["windows_product_type_required"] = true;
        if (agent["rights_probe"]?["windows_product_type"]?.ToString() is null or "WinNT") result["windows_product_requested"] = true;
        // The management command runs while the server verifies coverage. Until then the agent cannot capture events.
        if(agent["file_audit"] is JsonObject fileAudit
            && (fileAudit["permissions_scope"] is not null || fileAudit["permissions_scopes"] is not null
                || fileAudit["permissions_restore_scopes"] is not null)
            && AgentPolicyAssignments.FindCurrent(result["assigned_modules"]!.AsArray(),"sli.file-audit") is { } fileAssignment)
        {
            bool verified = await AgentPolicyAssignments.FilePermissionsAvailableAsync(db,tx,ct)
                && await AgentPolicyAssignments.FilePermissionsAllowedAsync(db,tx,identity.Id,null,true,ct);
            if (!verified) fileAssignment["enabled"]=false;
            else if (await AgentPolicyAssignments.FileActivityAvailableAsync(db,tx,ct))
                result["file_audit_activity"]=true;
            // Collecting from the healthy folders must not stop the retry of a paged one.
            var applyScopes = fileAudit["permissions_scopes"] as JsonArray
                ?? new JsonArray(fileAudit["permissions_scope"]?.DeepClone());
            if (applyScopes.Any(scope => scope is JsonValue value && value.TryGetValue<string>(out var id)
                && fileAudit["scopes"]?[id] is JsonObject receipt
                && receipt["state"]?.ToString() == "partial" && receipt["reason_code"]?.ToString() == "coverage_incomplete")
                && await AgentPolicyAssignments.FileActivityAvailableAsync(db,tx,ct))
                result["file_audit_retry_paged_apply"]=true;
        }
        await AgentPolicyAssignments.FilterAccountingCheckInAsync(db,tx,result,ct);
        var probe = agent["rights_probe"]!.AsObject();
        var added = new JsonObject();
        var removed = new List<string>();
        if (liveDc && agent["machine_role"]?.ToString() == "domain_controller" && AgentDcRoleConfirmation.Waiting(agent))
        {
            result["windows_product_type_required"] = true;
            if (probe[AgentDcRoleConfirmation.Pending]?.ToString() != "product")
                added[AgentDcRoleConfirmation.Pending] = "product";
        }
        bool caCapable = certificateAuthority && CertificateAuthorityControl.Server(agent);
        TrackAuditSupport(CertificateAuthorityAudit.Capability, caCapable);
        if (caCapable || probe[CertificateAuthorityAudit.Capability]?.GetValue<bool>() == true)
            await CertificateAuthorityControl.OfferAsync(db, tx, agent, result, caCapable, agentClock, ct);
        bool spnCapable = fileSpn && result["file_audit_activity"]?.GetValue<bool>() == true
            && FileServerSpnControl.Server(agent);
        TrackAuditSupport(FileServerSpn.Capability, spnCapable);
        if (spnCapable)
            await FileServerSpnControl.OfferAsync(db, tx, agent, result, ct);
        TrackAuditSupport("dc_audit_client_v1", dcAuditClientV1);
        TrackAuditSupport("dc_optional_logs", optionalLogs);
        TrackAuditSupport("dc_ldap_audit_client_v1", dcLdapAuditClientV1);
        TrackAuditSupport(DcKerberosCertificateAudit.CapabilityKey, dcCertificatesClientV1);
        TrackAuditSupport("dc_ntlm_v1", ntlm);
        TrackAuditSupport(DcAuditPlan.AuthSmbCapability, authSmb);
        TrackAuditSupport(DcAuthSmbSettings.Capability, authSmbManagement && authSmb);
        TrackAuditSupport(WindowsAuditManager.GroupOffCapability, groupOff);
        TrackAuditSupport(WorkstationAuditPlan.AdminCapability, adminEvents);
        TrackAuditSupport(DcAuditPlan.PrintCapability, printService);
        TrackAuditSupport(DcAuditPlan.AdwsCapability, adws);
        TrackAuditSupport(DcAuditPlan.TemplateCapability, templates);
        TrackAuditSupport(DcAuditPlan.BackupKeyCapability, backupKey);
        TrackAuditSupport(DcDpapiAudit.CapabilityKey, dpapi);
        TrackAuditSupport(HostIntegrityAudit.CapabilityKey, hostIntegrity);
        TrackAuditSupport(DcFirewallAudit.Capability, firewall);
        bool workstationFirewallSuspended =
            WorkstationFirewall.HasOperationalBookmark(AgentFirewallAuditConsent.Config(agent, WorkstationsModule.ModuleId))
            && AgentPolicyAssignments.FindCurrent(result["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId) is null;
        bool firewallRestoreIncompatible = !firewallPlan && (AgentFirewallAuditConsent.HasOutstandingConsent(agent)
            || probe[AgentFirewallAuditConsent.IncompatibleRestore]?.GetValue<bool>() == true);
        if ((workstationFirewallSuspended && probe[AgentFirewallAuditConsent.WorkstationSuspended]?.GetValue<bool>() != true)
            || (firewallRestoreIncompatible && probe[AgentFirewallAuditConsent.IncompatibleRestore]?.GetValue<bool>() != true))
        {
            string target = identity.Id.ToString("D");
            await audit.AppendAsync(db, tx, "policy_ack", "agent:" + target, target, new
            {
                kind = "firewall_audit_incompatible_client",
                revision = agent["policy_revision"]!.GetValue<long>(),
                collection_suspended = workstationFirewallSuspended,
                restore_unconfirmed = firewallRestoreIncompatible,
            }, ct);
        }
        TrackAuditSupport(FirewallAuditPlan.Capability, firewallPlan);
        TrackAuditSupport(AgentFirewallAuditConsent.WorkstationSuspended, workstationFirewallSuspended);
        TrackAuditSupport(AgentFirewallAuditConsent.IncompatibleRestore, firewallRestoreIncompatible);
        TrackAuditSupport(WorkstationSessions.Capability, sessions);
        TrackAuditSupport(AgentWorkstationAuditConsent.CapabilityKey, workstationAuditClientV1);
        bool defenderCapable = defender && workstationAuditClientV1 && workstationAdmitted
            && agent["machine_role"]?.ToString() == "workstation"
            && agent["rights_probe"]?["windows_product_type"]?.ToString() == "WinNT";
        bool workstationReady = workstationAuditClientV1 && workstationAdmitted
            && agent["machine_role"]?.ToString() == "workstation"
            && agent["rights_probe"]?["windows_product_type"]?.ToString() == "WinNT"
            && AgentPolicyAssignments.FindCurrent(result["assigned_modules"]!.AsArray(), WorkstationsModule.ModuleId)?["enabled"]?.GetValue<bool>() == true;
        if (firewallReport && workstationReady && !liveDc)
            result[WorkstationDefender.FirewallRequest] = true;
        bool appControlCapable = appControl && workstationReady;
        TrackAuditSupport(WorkstationAppControl.Capability, appControlCapable);
        bool sigmaCapable = workstationReady && workstationSigma && !liveDc;
        TrackAuditSupport(WorkstationSigma.Capability, sigmaCapable);
        if (sigmaCapable)
            await WorkstationSigmaControl.OfferAsync(db, tx, agent, result, ct);
        bool sysmonCapable = workstationReady && workstationSysmon && !liveDc;
        TrackAuditSupport(WorkstationSysmon.Capability, sysmonCapable);
        if (sysmonCapable || probe[WorkstationSysmon.Capability]?.GetValue<bool>() == true)
            await WorkstationSysmonControl.OfferAsync(db, tx, agent, result, sysmonCapable, agentClock, ct);
        bool outlookCapable = appControlCapable && outlookNtlm;
        TrackAuditSupport(WorkstationOutlookNtlm.Capability, outlookCapable);
        bool smbCapable = appControlCapable && smbClient;
        TrackAuditSupport(WorkstationSmbClient.Capability, smbCapable);
        if (appControlCapable || probe[WorkstationAppControl.Capability]?.GetValue<bool>() == true)
            await WorkstationAppControlService.OfferAsync(db, tx, agent, result, appControlCapable, outlookCapable, smbCapable, agentClock, ct);
        TrackAuditSupport(WorkstationDefender.Capability, defenderCapable);
        if (defenderCapable)
            await WorkstationDefenderControl.OfferAsync(db,tx,agent,result,ct,firewallState);
        await AgentNpsAuditPlanService.PrepareCheckInAsync(db, tx, configuration, agent, result, npsAuditClientV1, added, removed, ct);
        if (added.Count != 0 || removed.Count != 0)
        {
            await using var write = new NpgsqlCommand("update sli_agents set rights_probe=(rights_probe - @removed) || @added::jsonb where id=@id", db, tx);
            write.Parameters.AddWithValue("id", identity.Id);
            write.Parameters.AddWithValue("added", added.ToJsonString());
            write.Parameters.AddWithValue("removed", removed.ToArray());
            await write.ExecuteNonQueryAsync(ct);
        }
        if (AgentEnrollmentService.CollectionProfile(configuration) == "beta" &&
            await AgentEnrollmentService.NeedsDcIdentityAsync(db, tx, identity.Id, ct))
            result["dc_identity_required"] = true;
        var update=await ShippedAgentUpdate.OfferAsync(db,tx,agent,identity,audit,ct);
        if (update?["format"]?.GetValue<string>() == "msi")
            await AgentUpdateService.RecordOfferAsync(db, tx, identity.Id, update["sha256"]!.GetValue<string>(), agentClock, ct);
        result["agent_update"]=update;
        return result;

        void TrackAuditSupport(string key, bool supported)
        {
            if (supported && probe[key]?.GetValue<bool>() != true) added[key] = true;
            if (!supported && probe.ContainsKey(key)) removed.Add(key);
        }
    }
    public async Task<JsonObject> ReportAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity identity,JsonNode? body,CancellationToken ct)
    {
        JsonObject? dcIdentity = null;
        if (body is JsonObject report && report.TryGetPropertyValue("dc_identity", out var evidence))
        {
            if (evidence is not JsonObject dc ||
                !dc.ContainsKey("reported_hostname") ||
                dc.Any(field => field.Key is not ("machine_role" or "reported_hostname" or "domain_dns" or "forest_dns" or "domain_sid")))
                throw new AgentControlException("invalid_agent_module_config");
            dcIdentity = dc;
            report.Remove("dc_identity");
        }
        var agent=await ReadAsync(db,tx,identity.Id,ct);var change=AgentClientPolicy.Report(agent,body,clock.GetUtcNow());
        if (change.Probe[AgentDcRoleConfirmation.Pending]?.ToString() == "product"
            && body?["windows_product_type"]?.ToString() == "LanmanNT"
            && body?["applied_policy_revision"]?.ToString() == agent["policy_revision"]?.ToString())
            change.Probe[AgentDcRoleConfirmation.Pending] = "report";
        if (change.Output["rights_probe"] is JsonObject outputProbe)
        {
            outputProbe.Remove(AgentDcRoleConfirmation.Pending);
            outputProbe.Remove(WorkstationDefender.FirewallState);
        }
        await using(var command=new NpgsqlCommand(change.AppliedRevision is null ? "update sli_agents set rights_probe=@probe where id=@id" :
            "update sli_agents set rights_probe=@probe,applied_policy_revision=@revision where id=@id",db,tx)) {
            command.Parameters.AddWithValue("probe",NpgsqlDbType.Jsonb,change.Probe.ToJsonString());
            if(change.AppliedRevision is not null)command.Parameters.AddWithValue("revision",change.AppliedRevision.Value);
            command.Parameters.AddWithValue("id",identity.Id);await command.ExecuteNonQueryAsync(ct);
        }
        if (body is JsonObject { } policyReport && policyReport.ContainsKey("windows_product_type")
            && Enrollment.RoleForProductType(change.Probe["windows_product_type"]?.ToString()) is "workstation" or "file_server" &&
            agent["machine_role"]?.ToString() != "domain_controller")
        {
            // An authenticated OS report can correct the legacy SMB-based hint.
            // DC registration and its directory scope use their own admission.
            await using var role = new NpgsqlCommand("""
                update sli_agents set machine_role=@role
                where id=@id and machine_role is distinct from @role
                and not exists(select 1 from sli_agent_module_bindings b
                    where b.agent_id=@id and b.module_id='sli.windows.ad-dc')
                """, db, tx);
            role.Parameters.AddWithValue("id", identity.Id);
            role.Parameters.AddWithValue("role", Enrollment.RoleForProductType(change.Probe["windows_product_type"]!.ToString())!);
            await role.ExecuteNonQueryAsync(ct);
        }
        if(change.AppliedState is not null) {
            await using var state=new NpgsqlCommand("update sli_agents set applied_collection_state=@state where id=@id",db,tx);
            state.Parameters.AddWithValue("state",change.AppliedState);state.Parameters.AddWithValue("id",identity.Id);await state.ExecuteNonQueryAsync(ct);
        }
        string id=identity.Id.ToString("D");
        if(change.Acknowledged)await audit.AppendAsync(db,tx,"policy_ack","agent:"+id,id,new { revision=change.AppliedRevision },ct);
        if(change.ProbeResult is not null) {
            var details=(JsonObject)change.ProbeResult.DeepClone();details["revision"]=body!["applied_policy_revision"]!.DeepClone();
            await audit.AppendAsync(db,tx,"probe_report","agent:"+id,id,details,ct);
        }
        if (dcIdentity is not null && AgentEnrollmentService.CollectionProfile(configuration) == "beta")
        {
            await AgentManagementService.LockImportAsync(db, tx, identity.Id, ct);
            if (await AgentEnrollmentService.ReconcileDcSourceAsync(db, tx, identity.Id, configuration, ct, dcIdentity) is { } reason)
                diagnostics?.LogUnbound(identity.Id, reason);
            await AgentModuleAssignmentService.ReconcilePasswordDomainAsync(db, tx, identity.Id, ct);
        }
        return change.Output;
    }
    public static async Task<JsonObject> RemovalCommandAsync(NpgsqlConnection db,NpgsqlTransaction tx,AgentIdentity identity,CancellationToken ct)
    {
        await using var command=new NpgsqlCommand("select command_id from sli_agent_removals where agent_id=@id and state<>'state_cleaned' for update",db,tx);command.Parameters.AddWithValue("id",identity.Id);
        if(await command.ExecuteScalarAsync(ct) is not Guid id)throw new Certificates.AgentCertificateException("agent_certificate_rejected",401);
        return new JsonObject { ["agent_id"]=identity.Id.ToString("D"),["agent_removal"]=new JsonObject { ["command_id"]=id.ToString("D"),["action"]="uninstall" } };
    }
}
