using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Agent.Protocol.Compatibility;
using Sli.Server.Agents.Registry;

namespace Sli.Server.Agents.Ingress;

internal static class AgentWorkstationEvidence
{
    private static readonly XNamespace Ns=EventXml.Namespace;
    private static void Require(bool value) { if (!value) throw new ArgumentException(); }
    public static void Validate(JsonArray rows,JsonObject context,WorkstationPolicy policy,string channel,string version,string observed)
    {
        int index=Array.IndexOf(policy.RotationChannels,channel); Require(index>=0);
        var deleteHandles=new Dictionary<(string Sid,string ProcessId,string HandleId),string>();
        foreach(var node in rows)
        {
            var row=node!.AsObject(); var root=EventXml.ParseBounded(row["xml"]!.GetValue<string>()); var data=new Dictionary<string,string?>();
            foreach(var field in root.Descendants(Ns+"EventData").SelectMany(x=>x.Elements(Ns+"Data")))
            {
                string? name=field.Attribute("Name")?.Value;
                if (!string.IsNullOrEmpty(name)) { Require(!data.ContainsKey(name)); data.Add(name,Text(field)); }
            }
            Require(Allowed(row,data,policy,index,deleteHandles));
            Require(Text(root.Element(Ns+"System")?.Element(Ns+"Computer")) == row["machine_name"]?.GetValue<string>());
            if (row["event_id"] is JsonValue code && code.TryGetValue<int>(out var id) && HostIntegrityAudit.EventIds.Contains(id))
                Require(string.Equals(row["xml"]!.GetValue<string>(), HostIntegrityAudit.Minimize(root), StringComparison.Ordinal));
            if (row["event_id"] is JsonValue sessionCode && sessionCode.TryGetValue<int>(out var sessionId)
                && WorkstationSessions.EventIds.Contains(sessionId))
                Require(string.Equals(row["xml"]!.GetValue<string>(),WorkstationSessions.Minimize(root),StringComparison.Ordinal));
            if (row["event_id"] is JsonValue firewallCode && firewallCode.TryGetValue<int>(out var firewallId)
                && WorkstationFirewall.IsEvent(firewallId))
                Require(version == WorkstationFirewall.ModuleVersion && policy.FirewallEventEnabled(firewallId)
                    && string.Equals(row["xml"]!.GetValue<string>(), DcFirewallAudit.Minimize(root), StringComparison.Ordinal));
            if (new[]{1102,7036,7040,4104}.Any(id=>PythonMetadataEquality.Equal(row["event_id"],JsonValue.Create(id))))
            {
                Require(version is WorkstationsModule.ModuleVersion or WorkstationFirewall.ModuleVersion);
                foreach(var pair in data) Require(Encoding.UTF8.GetByteCount(pair.Value ?? "") <= (pair.Key=="ScriptBlockText" ? 8192 : 512));
            }
        }
        ValidateSignatures(context["process_signatures"],rows,observed);
        if (context.ContainsKey(WorkstationSigma.Key))
            ValidateSigma(rows, context[WorkstationSigma.Key], channel, version);
        if (context.ContainsKey("process_drive_types"))
        {
            if (channel != "Security" || context["process_drive_types"] is not JsonObject drives || drives.Count > rows.Count)
                throw new ArgumentException();
            var processes = rows.OfType<JsonObject>().Where(row => PythonMetadataEquality.Equal(row["event_id"], JsonValue.Create(4688)))
                .Select(row => row["record_id"]!.ToJsonString()).ToHashSet(StringComparer.Ordinal);
            foreach (var (recordId, drive) in drives)
                Require(processes.Contains(recordId) && JsonRead.TryString(drive, out var value) && value is "removable" or "network");
        }
    }
    // The signature covers both the sanitized event and its optional command.
    // The ordinary event remains addressable even after the grant has expired.
    private static void ValidateSigma(JsonArray rows, JsonNode? value, string channel, string version)
    {
        if (channel != "Security" || version is not (WorkstationsModule.ModuleVersion or WorkstationFirewall.ModuleVersion)
            || value is not JsonObject extension || !JsonRead.HasExactly(extension, "challenge", "commands", "too_long")
            || !JsonRead.TryString(extension["challenge"], out var challenge)
            || !Guid.TryParseExact(challenge, "D", out var id) || id == Guid.Empty || challenge != id.ToString("D")
            || extension["commands"] is not JsonObject commands || commands.Count > WorkstationSigma.MaxEntries
            || !JsonRead.TryInteger(extension["too_long"], out var skipped) || skipped < 0
            || CanonicalJson.Length(extension) > WorkstationSigma.MaxBytes) throw new ArgumentException();
        var processes = rows.OfType<JsonObject>().Where(row => row["event_id"]?.ToJsonString() == "4688")
            .ToDictionary(row => row["record_id"]!.ToJsonString(), StringComparer.Ordinal);
        Require(processes.Count > 0 && skipped + commands.Count <= processes.Count);
        foreach (var (record, command) in commands)
        {
            if (record == "0" || !processes.TryGetValue(record, out var row)
                || WorkstationSigma.Slot(EventXml.ParseBounded(row["xml"]!.GetValue<string>())) is not { } slot)
                throw new ArgumentException();
            if (JsonRead.TryString(command, out var text))
                Require(slot.Value.Length == 0 && WorkstationSigma.Complete(text));
            else
                Require(command is JsonValue flag && flag.TryGetValue<bool>(out var inline) && inline && WorkstationSigma.Complete(slot.Value));
        }
    }
    private static string? Text(XElement? node)
    {
        if (node is null) return null; var b=new StringBuilder(); bool any=false;
        foreach(var item in node.Nodes()) { if (item is XElement) break; if (item is XText t) { b.Append(t.Value); any=true; } }
        return any ? b.ToString() : null;
    }
    private static bool Allowed(JsonObject row,Dictionary<string,string?> data,WorkstationPolicy policy,int index,
        Dictionary<(string Sid,string ProcessId,string HandleId),string>? deleteHandles=null)
    {
        if (index == 0 && JsonRead.TryInteger(row["event_id"], out var folderRawId)
            && folderRawId >= 4660 && folderRawId <= 4670 && WorkstationFolderAudit.EventIds.Contains((int)folderRawId))
        {
            if (!JsonRead.TryString(row["provider_name"], out var providerName)
                || UnicodeCaseFold.Fold(providerName) != UnicodeCaseFold.Fold(WorkstationPolicy.Providers[0])
                || !policy.FolderAuditEventEnabled((int)folderRawId))
                return false;
            return WorkstationFolderAudit.MatchEvent(row, data, policy.FolderAuditTargets, deleteHandles).Allowed;
        }
        var match=WorkstationPolicy.ChannelEvents[index].Where(id=>PythonMetadataEquality.Equal(row["event_id"],JsonValue.Create(id))).Select(id=>(int?)id).FirstOrDefault();
        if(match is null) return false; int id=match.Value;
        string provider=id==1102 ? "Microsoft-Windows-Eventlog" : WorkstationPolicy.Providers[index];
        if (!WorkstationPolicy.ChannelEvents[index].Contains(id) || !JsonRead.TryString(row["provider_name"],out var actual)
            || UnicodeCaseFold.Fold(actual)!=UnicodeCaseFold.Fold(provider)) return false;
        string family=WorkstationPolicy.FamilyEvents.First(pair=>pair.Value.Contains(id)).Key;
        if ((WorkstationPolicy.AdditionalIds.Contains(id) || WorkstationPolicy.LocalAccountIds.Contains(id) || id == 5004) && policy.Value["allow_event_ids"] is not JsonArray) return false;
        if (WorkstationSessions.EventIds.Contains(id) && !policy.SessionEnabled(id)) return false;
        if (HostIntegrityAudit.EventIds.Contains(id) && !policy.EventEnabledForIntegrity(id)) return false;
        if (!policy.FamilyEnabled(family) || id is 4732 or 4733 && data.GetValueOrDefault("TargetSid")!="S-1-5-32-544") return false;
        if (id is 7036 or 7040)
        {
            var names=WorkstationsModule.ProtectedServices.Concat((policy.Value["protected_services"] as JsonArray ?? []).Select(x=>x!.GetValue<string>())).Select(UnicodeCaseFold.TrimAndFold).ToHashSet();
            string service=data.GetValueOrDefault("ServiceName") ?? (id==7040 ? data.GetValueOrDefault("param4") : null) ?? data.GetValueOrDefault("param1") ?? "";
            if (!names.Contains(UnicodeCaseFold.TrimAndFold(service))) return false;
        }
        foreach(var filter in new[]{policy.Value,policy.Value["family_filters"]?[family] as JsonObject ?? new JsonObject()})
        {
            if (filter["allow_event_ids"] is JsonArray allow && !allow.Any(x=>JsonRead.TryInteger(x,out var n) && n==id)
                || filter["deny_event_ids"] is JsonArray deny && deny.Any(x=>JsonRead.TryInteger(x,out var n) && n==id)) return false;
            if (id==4688)
            {
                string path=UnicodeCaseFold.Fold((data.GetValueOrDefault("NewProcessName") ?? "").Replace('\\','/'));
                if (filter["allow_process_paths"] is JsonArray paths && paths.Count>0 && !paths.Any(x=>Glob(path,x!.GetValue<string>()))
                    || filter["deny_process_paths"] is JsonArray excluded && excluded.Any(x=>Glob(path,x!.GetValue<string>()))) return false;
            }
        }
        return true;
    }
    private static bool Glob(string path,string raw)
    {
        int[] pattern=UnicodeCaseFold.Fold(raw.Replace('\\','/')).EnumerateRunes().Select(x=>x.Value).ToArray();
        int[] input=path.EnumerateRunes().Select(x=>x.Value).ToArray();
        bool[] prior=new bool[input.Length+1]; prior[0]=true;
        for(int i=0;i<pattern.Length;i++)
        {
            int token=pattern[i]; bool[] next=new bool[input.Length+1];
            if (token=='*')
            {
                next[0]=prior[0]; for(int j=1;j<next.Length;j++) next[j]=prior[j] || next[j-1];
            }
            else
            {
                int end=-1,start=i+1; bool negate=false;
                if (token=='[')
                {
                    if (start<pattern.Length && pattern[start]=='!') { negate=true; start++; }
                    int scan=start; if (scan<pattern.Length && pattern[scan]==']') scan++;
                    for(;scan<pattern.Length;scan++) if (pattern[scan]==']') { end=scan; break; }
                }
                for(int j=1;j<next.Length;j++)
                {
                    bool match=token=='?' || token==input[j-1];
                    if (end>=0)
                    {
                        bool member=false;
                        for(int k=start;k<end;k++)
                        {
                            if (k+2<end && pattern[k+1]=='-') { if (pattern[k]<=input[j-1] && input[j-1]<=pattern[k+2]) member=true; k+=2; }
                            else if (pattern[k]==input[j-1]) member=true;
                        }
                        match=negate ? !member : member;
                    }
                    next[j]=prior[j-1] && match;
                }
                if (end>=0) i=end;
            }
            prior=next;
        }
        return prior[input.Length];
    }
    private static void ValidateSignatures(JsonNode? entries,JsonArray rows,string packetTime) => WorkstationSignatureEvidence.Validate(entries,rows,packetTime);
}
