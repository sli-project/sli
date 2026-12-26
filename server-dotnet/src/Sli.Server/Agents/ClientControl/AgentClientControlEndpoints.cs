using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http.Features;
using Sli.Agent.Core;
using Sli.Server.Agents.Certificates;
using Sli.Server.Agents.ClientControl;
using Sli.Server.Agents.Control;
using Sli.Server.Agents.FileAudit;
using Sli.Server.Agents.Registry;
using Sli.Server.Agents.Updates;
using Sli.Server.Auth.Lifecycle;
using Sli.Server.Domains;
using Sli.Server.Hosting;
using Sli.Server.Infrastructure;
using Sli.Server.Workstations;
namespace Sli.Server.Agents;

public static class AgentClientControlEndpoints
{
    public static IServiceCollection AddAgentClientControl(this IServiceCollection services)
    {services.AddScoped<AgentClientControlService>();return services;}
    public static IEndpointRouteBuilder MapAgentClientControlEndpoints(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/agent/identity",c=>HandleAsync(c,false));
        endpoints.MapPost("/api/v1/agent/policy-report",c=>HandleAsync(c,true));return endpoints;
    }
    private static async Task HandleAsync(HttpContext context,bool report)
    {
        var ct=context.RequestAborted;string route=report?"/api/v1/agent/policy-report":"/api/v1/agent/identity";
        string raw=(context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? context.Request.Path.Value ?? "").Split('?',2)[0];
        if(raw!=route){await DomainHttp.WriteAsync(context,new { error="not_implemented" },501,ct);return;}
        JsonNode? body=null;
        try { if(report){using var doc=await AuthJsonBody.ReadAsync(context,ct);body=AgentClientJson.FromElement(doc.RootElement);} }
        catch(AuthInputException error){await DomainHttp.WriteAsync(context,new { error=error.Code },error.StatusCode,ct);return;}
        context.Response.Headers.CacheControl="no-store";
        try {
            var peer=context.Request.IsHttps?await context.Connection.GetClientCertificateAsync(ct):null;
            if(peer is null || context.RequestServices.GetService<AgentTlsTrust>() is null)throw new AgentCertificateException("agent_mtls_required",401);
            var services=context.RequestServices;
            await using var db=await services.GetRequiredService<IPostgresConnectionFactory>().OpenAsync(ct);
            await using var tx=await db.BeginTransactionAsync(ct);
            var auth=services.GetRequiredService<AgentIdentityService>();var service=services.GetRequiredService<AgentClientControlService>();JsonObject result;
            async Task ReportServerTrustAsync(AgentIdentity agent, JsonObject identity)
            {
                var trust = AgentServerTrust.Read(services.GetRequiredService<IConfiguration>(),
                    services.GetRequiredService<TimeProvider>().GetUtcNow());
                if (trust.CurrentFingerprint is null) return;
                await AgentServerTrust.RecordAsync(db, tx, agent, context.Request.Headers[ServerCaPin.ReportHeader].ToString(), ct);
                trust.AddIdentityFields(identity);
            }
            Guid? catalogAgent=null;
            if(report) {
                if (body is JsonObject reportBody && reportBody.ContainsKey("dc_identity"))
                    await AgentEnrollmentService.LockRegistrationAsync(db, tx, ct);
                var agent=await auth.AuthenticateAsync(db,tx,peer,false,ct);
                result=await service.ReportAsync(db,tx,agent,body,ct);
            } else {
                await AgentClientControlService.LockUpdateWavesAsync(db,tx,ct);AgentIdentity agent;
                try { agent=await auth.AuthenticateAsync(db,tx,peer,false,ct); }
                catch(AgentCertificateException) {
                    agent=await auth.AuthenticateRemovalAsync(db,tx,peer,ct);
                    result=await AgentClientControlService.RemovalCommandAsync(db,tx,agent,ct);
                    await ReportServerTrustAsync(agent,result);
                    await tx.CommitAsync(ct);await DomainHttp.WriteAsync(context,result,200,ct);return;
                }
                var agentClock = AgentUpdateInput.ReadAgentClock(context.Request.Headers[AgentHttpClient.AgentClockHeader].ToString());
                result=await service.CheckInAsync(db,tx,agent,ct,agentClock,
                    dcAuditClientV1: context.Request.Headers[DcAuditPlan.SupportHeader].ToString() == "1",
                    workstationAuditClientV1: context.Request.Headers[WorkstationAuditPlan.SupportHeader].ToString() == "1",
                    npsAuditClientV1: context.Request.Headers[NpsWindowsAudit.Header].ToString() == "1",
                    optionalLogs: context.Request.Headers[DcAuditPlan.ChannelsHeader].ToString() == "1",
                    dcLdapAuditClientV1: context.Request.Headers[DcLdapAudit.SupportHeader].ToString() == "1",
                    dcCertificatesClientV1: context.Request.Headers[DcKerberosCertificateAudit.SupportHeader].ToString() == "1",
                    ntlm: context.Request.Headers[DcAuditPlan.NtlmHeader].ToString() == "1",
                    netlogonEvents: context.Request.Headers[DcAuditPlan.NetlogonHeader].ToString() == "1",
                    ntlmAudit: context.Request.Headers[DcAuditPlan.NtlmAuditHeader].ToString() == "1",
                    authSmb: context.Request.Headers[DcAuditPlan.AuthSmbHeader].ToString() == "1",
                    authSmbManagement: context.Request.Headers[DcAuthSmbSettings.Header].ToString() == "1",
                    groupOff: context.Request.Headers[WindowsAuditManager.GroupOffHeader].ToString() == "1",
                    adminEvents: context.Request.Headers[WorkstationAuditPlan.AdminHeader].ToString() == "1",
                    journalLoss: context.Request.Headers[JournalBoundary.SupportHeader].ToString() == "1",
                    printService: context.Request.Headers[DcAuditPlan.PrintHeader].ToString() == "1",
                    adws: context.Request.Headers[DcAuditPlan.AdwsHeader].ToString() == "1",
                    templates: context.Request.Headers[DcAuditPlan.TemplateHeader].ToString() == "1",
                    backupKey: context.Request.Headers[DcAuditPlan.BackupKeyHeader].ToString() == "1",
                    dpapi: context.Request.Headers[DcDpapiAudit.SupportHeader].ToString() == "1",
                    certificateAuthority: context.Request.Headers[CertificateAuthorityAudit.Header].ToString() == "1",
                    fileSpn: context.Request.Headers[FileServerSpn.Header].ToString() == "1",
                    hostIntegrity: context.Request.Headers[HostIntegrityAudit.Header].ToString() == "1",
                    appControl: context.Request.Headers[WorkstationAppControl.Header].ToString() == "1",
                    outlookNtlm: context.Request.Headers[WorkstationOutlookNtlm.Header].ToString() == "1",
                    smbClient: context.Request.Headers[WorkstationSmbClient.Header].ToString() == "1",
                    firewallState: context.Request.Headers[WorkstationDefender.FirewallHeader].ToString() == "1",
                    firewallReport: context.Request.Headers[WorkstationDefender.FirewallReportHeader].ToString() == "1",
                    defender: context.Request.Headers[WorkstationDefender.Header].ToString() == "1",
                    workstationSigma: context.Request.Headers[WorkstationSigma.Header].ToString() == "1",
                    workstationSysmon: context.Request.Headers[WorkstationSysmon.Header].ToString() == "1",
                    sessions: context.Request.Headers[WorkstationSessions.Header].ToString() == "1",
                    firewall: context.Request.Headers[DcFirewallAudit.Header].ToString() == "1",
                    firewallPlan: context.Request.Headers[FirewallAuditPlan.Header].ToString() == "1");
                await ReportServerTrustAsync(agent,result);
                if (result["assigned_modules"] is JsonArray modules && modules.OfType<JsonObject>().Any(module =>
                        module["module_id"]?.ToString() == WorkstationsModule.ModuleId && module["enabled"]?.GetValue<bool>() == true))
                {
                    if (await WorkstationHardwareInventory.AvailableAsync(db,tx,ct))
                        result[WorkstationHardware.Capability] = true;
                    if (await WorkstationSoftwareInventory.AvailableAsync(db,tx,ct))
                        result[WorkstationSoftware.Capability] = true;
                }
                catalogAgent=agent.Id;
            }
            await tx.CommitAsync(ct);
            if (catalogAgent is Guid agentId && context.Request.Headers[FileAuditCatalog.SupportHeader].ToString()=="1")
            {
                result[Sli.Agent.Protocol.FileAuditReadError.Capability]=true;
                using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);
                deadline.CancelAfter(TimeSpan.FromSeconds(1));
                try
                {
                    if (await FileAuditCatalog.PollAsync(db,agentId,deadline.Token) is { } request)
                        result["file_audit_catalog_request"]=request;
                }
                catch (Exception error) when (error is Npgsql.NpgsqlException or OperationCanceledException or TimeoutException)
                {
                    services.GetRequiredService<ILogger<AgentClientControlService>>()
                        .LogWarning("Optional File Audit catalog poll failed ({ErrorType})",error.GetType().Name);
                }
            }
            await DomainHttp.WriteAsync(context,result,200,ct);
        }
        catch(AgentCertificateException error){await DomainHttp.WriteAsync(context,new { error=error.Code },error.Status,ct);}
        catch(AgentControlException error){await DomainHttp.WriteAsync(context,new { error=error.Message },error.Status,ct);}
        catch(OperationCanceledException) when(ct.IsCancellationRequested){}
        catch(Exception) when(!context.Response.HasStarted){await DomainHttp.WriteAsync(context,new { error="agent_service_unavailable" },503,ct);}
    }
}
