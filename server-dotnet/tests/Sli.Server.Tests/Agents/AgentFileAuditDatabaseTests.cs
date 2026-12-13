using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sli.Agent.Protocol;
using Sli.Server.Agents;
using Sli.Server.Agents.Ingress;
using Xunit;

namespace Sli.Server.Tests.Agents;

public sealed class AgentFileAuditDatabaseTests
{
    private static readonly Guid Agent=Guid.Parse("b07e2f9b-60d3-407e-a1e5-831c0d80d233");
    private static readonly Guid Host=Guid.Parse("6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f");
    private static readonly Guid Packet=Guid.Parse("7a74250b-8bb1-415b-9b5b-3f7ad98a922c");
    private sealed class Clock(DateTimeOffset value):TimeProvider { public override DateTimeOffset GetUtcNow()=>value; }
    private static async Task<AgentIdentity> Lock(NpgsqlConnection db,NpgsqlTransaction tx,CancellationToken ct)
    {
        await using var command=new NpgsqlCommand("select id,host_id,key_fingerprint,status from sli_agents where id=@id for no key update",db,tx);
        command.Parameters.AddWithValue("id",Agent); await using var reader=await command.ExecuteReaderAsync(ct);
        Assert.True(await reader.ReadAsync(ct)); return new(reader.GetGuid(0),reader.GetGuid(1),reader.GetString(2),reader.GetString(3));
    }
    private static async Task<long> Count(NpgsqlConnection db,NpgsqlTransaction tx,string table,CancellationToken ct)
    {
        Assert.Contains(table,new[]{"sli_agent_receipts","sli_agent_packet_inbox"});
        await using var cmd=new NpgsqlCommand($"select count(*) from {table} where packet_id=@id",db,tx);
        cmd.Parameters.AddWithValue("id",Packet); return (long)(await cmd.ExecuteScalarAsync(ct))!;
    }
    [Fact]
    public async Task FileAuditReceiptAndInboxCommitTogetherAndReplay()
    {
        var ct=TestContext.Current.CancellationToken;
        var bytes=await File.ReadAllBytesAsync(Path.Combine(PostCollectionPostgres.Repository(),"agent-dotnet/tests/vectors/file-audit-scenarios.json"),ct);
        Assert.Equal("84474f140f4a8668eb1a7c0907e3c64716ab78e63fbca954cd008285a57b200e",Convert.ToHexStringLower(SHA256.HashData(bytes)));
        var fixture=JsonNode.Parse(bytes)!.AsArray().OfType<JsonObject>().Single(x=>x["name"]!.GetValue<string>()=="events-restart-filter");
        var step=fixture["steps"]![0]!.AsObject(); var payload=JsonNode.Parse(step["payload_canonical"]!.GetValue<string>())!.AsObject();
        var now=Iso8601.ParseUtc(step["now"]!.GetValue<string>());
        var sample=new Sample("sli.file-audit",Host.ToString("D"),"Security",payload["header"]!["generation"]!.GetValue<string>(),Cursor.FromJson(step["cursor_before"]),Cursor.FromJson(step["cursor_after"]),payload,
            PolicyRevision:"1",ContinuityState:step["continuity_state"]!.GetValue<string>(),FilteredCount:step["filtered_count"]!.GetValue<long>(),LostCount:step["lost_count"]?.GetValue<long>());
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert=new CertificateRequest("CN=synthetic",key,HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),DateTimeOffset.UtcNow.AddDays(1));
        var packet=Packets.Make(new EcdsaPacketSigner(key),Agent.ToString("D"),1,sample,now,()=>Packet);
        var signed=packet.ToJson();
        string dir=Path.Combine(Path.GetTempPath(),"sli-file-audit-test-"+Guid.NewGuid().ToString("N")); var clock=new Clock(now);
        var service=new AgentPacketService(clock,new AgentInboxLimits(4096,268435456,32768,2147483648,65536,4294967296,17179869184),new AgentIngressDiagnostics(dir,NullLogger<AgentIngressDiagnostics>.Instance,clock));
        try
        {
            await using var database=new SqlPostgresFixture();
            await database.StartAsync(ct,throughVersion:402);
            await using var owner=new NpgsqlConnection(database.Pg.ConnectionString);
            await owner.OpenAsync(ct);
            await using(var seed=new NpgsqlCommand("""
                insert into sli_agents(id,host_id,key_fingerprint,assigned_modules)
                values(@agent,@host,repeat('a',64),@modules)
                """,owner))
            {
                seed.Parameters.AddWithValue("agent",Agent);
                seed.Parameters.AddWithValue("host",Host);
                seed.Parameters.AddWithValue("modules",NpgsqlTypes.NpgsqlDbType.Jsonb,new JsonArray(new JsonObject {
                    ["module_id"]="sli.file-audit",["enabled"]=true,["config"]=fixture["config"]!.DeepClone()
                }).ToJsonString());
                await seed.ExecuteNonQueryAsync(ct);
            }
            await using var db=new NpgsqlConnection(database.Dsn("adlog_user"));
            await db.OpenAsync(ct);
            await using(var role=new NpgsqlCommand("select current_user",db)) Assert.Equal("adlog_user",(string)(await role.ExecuteScalarAsync(ct))!);
            await using(var tx=await db.BeginTransactionAsync(ct))
            {
                var identity=await Lock(db,tx,ct);
                var refused=await service.ReceiveAsync(db,tx,identity,cert,signed,ct);
                Assert.True(Receipt.IsModuleDisabled(packet.Envelope,refused),refused.ToJsonString());
                await tx.CommitAsync(ct);
            }
            // Exercise the enabled path only in this disposable pre-opt-in schema.
            await FileAuditConsumerDatabaseTests.Enable(owner,ct);
            await using(var tx=await db.BeginTransactionAsync(ct))
            {
                Assert.Equal(0,await Count(db,tx,"sli_agent_receipts",ct));
                Assert.Equal(0,await Count(db,tx,"sli_agent_packet_inbox",ct));
                var identity=await Lock(db,tx,ct); var receipt=await service.ReceiveAsync(db,tx,identity,cert,signed,ct);
                Assert.Equal("committed",receipt["status"]!.GetValue<string>()); Assert.Equal(1,await Count(db,tx,"sli_agent_receipts",ct)); Assert.Equal(1,await Count(db,tx,"sli_agent_packet_inbox",ct));
                await tx.RollbackAsync(ct);
            }
            await using(var tx=await db.BeginTransactionAsync(ct))
            {
                Assert.Equal(0,await Count(db,tx,"sli_agent_receipts",ct)); Assert.Equal(0,await Count(db,tx,"sli_agent_packet_inbox",ct));
                var identity=await Lock(db,tx,ct); var receipt=await service.ReceiveAsync(db,tx,identity,cert,signed,ct);
                Assert.Equal("committed",receipt["status"]!.GetValue<string>()); await tx.CommitAsync(ct);
            }
            await using(var tx=await db.BeginTransactionAsync(ct))
            {
                var identity=await Lock(db,tx,ct); var receipt=await service.ReceiveAsync(db,tx,identity,cert,signed,ct);
                Assert.Equal("duplicate",receipt["status"]!.GetValue<string>()); Assert.Equal(1,await Count(db,tx,"sli_agent_receipts",ct)); Assert.Equal(1,await Count(db,tx,"sli_agent_packet_inbox",ct)); await tx.RollbackAsync(ct);
            }
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir,true); }
    }
}
