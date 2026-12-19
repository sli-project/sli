using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Sli.Server.Agents.Ingress;
using Sli.Server.Workstations;
using Xunit;

namespace Sli.Server.Tests.Workstations;

public sealed class WorkstationEventDetailsTests
{
    private sealed class AuditLog : IEventLogSource
    {
        public SourceBatch Read(string channel, ChannelProgress progress, int limit)
        {
            long id = (progress.RecordId ?? 0) + 1;
            if (id > 1) Assert.Equal($"bookmark-{id - 1}", progress.Bookmark);
            string path = id == 1 ? @"<Data Name=""ObjectName"">C:\Reports\a.txt</Data>" : "";
            string xml = $"""
                <Event xmlns="{EventXml.Namespace}">
                <System><Provider Name="{WorkstationPolicy.Providers[0]}"/><EventID>{(id == 1 ? 4663 : 4660)}</EventID>
                <EventRecordID>{id}</EventRecordID><TimeCreated SystemTime="2026-12-19T00:00:00Z"/>
                <Channel>Security</Channel><Computer>ws.example.test</Computer></System>
                <EventData>{path}<Data Name="SubjectUserSid">S-1-5-21-100000001-200000002-300000003-1001</Data>
                <Data Name="ProcessId">0x20</Data><Data Name="HandleId">0x44</Data>
                <Data Name="AccessMask">0x10000</Data></EventData></Event>
                """;
            return new([new EventRow(xml, $"bookmark-{id}", id)]);
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void SignedPacketsAdmitCorrelatedAndUnknownDeletesAndAccountForRateDrops(int quota)
    {
        var policy = WorkstationPolicy.Parse(new JsonObject
        {
            ["folder_audit_targets"] = new JsonArray(new JsonObject
            {
                ["target_id"] = "reports", ["path"] = @"C:\Reports", ["audit_write_delete"] = true
            })
        });
        var host = Guid.NewGuid();
        var agent = Guid.NewGuid().ToString("D");
        var observed = Iso8601.ParseUtc("2026-12-19T00:00:00Z");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        CapturedPosition? cursor = null;
        for (int i = 1; i <= 3; i++)
        {
            var sample = new WorkstationsModule(host.ToString("D"), policy, new AuditLog(), folderAuditRateLimit: quota)
                .Collect(cursor, observed, "Security").Sample!;
            var envelope = Packets.Make(new EcdsaPacketSigner(key), agent, i, sample, observed).Envelope;
            var rows = AgentWorkstationValidator.Validate(envelope, sample.Payload, policy, host);
            cursor = new CapturedPosition(sample.Generation, sample.CursorAfter);
            if (i == 2 && quota == 1)
            {
                Assert.Empty(rows);
                Assert.Equal(1L, sample.LostCount);
                Assert.Equal("1", sample.Payload["context"]!["workstations"]!["dropped_by_event_id"]!["4660"]!.ToString());
            }
            else
            {
                var xml = Assert.Single(rows)!["xml"]!.ToString();
                Assert.Equal(i <= 2, xml.Contains(@"C:\Reports\a.txt", StringComparison.Ordinal));
                Assert.Equal(0L, sample.LostCount);
            }
        }
    }

    [Theory]
    [InlineData("0x1", null, "read", "чтение")]
    [InlineData("0x120089", null, "read", "чтение")]
    [InlineData("0x2", null, "write", "запись")]
    [InlineData("4", null, "write", "запись")]
    [InlineData("0x100", null, "write", "запись")]
    [InlineData("0x10000", null, "delete", "удаление")]
    [InlineData("0x40", null, "delete", "удаление")]
    [InlineData("0x40000", null, "change permissions", "изменение прав")]
    [InlineData("524288", null, "change owner", "смена владельца")]
    [InlineData(null, "%%4416", "read", "чтение")]
    [InlineData(null, "%%4416\t%%4418", "write", "запись")]
    [InlineData(null, "%%1537", "delete", "удаление")]
    [InlineData(null, "WRITE_DAC", "change permissions", "изменение прав")]
    [InlineData(null, "%%1540", "change owner", "смена владельца")]
    public void AccessKeepsTheSubjectSeparateFromTheFile(string? mask, string? list, string en, string ru)
    {
        const string path = @"C:\Reports\budget.xlsx";
        var row = new JsonObject { ["event_id"] = 4663, ["journal_account"] = path, ["journal_action"] = null,
            ["target_user_name"] = path, ["participant"] = path };
        var fields = new JsonObject { ["SubjectDomainName"] = "EXAMPLE", ["SubjectUserName"] = "alice",
            ["ObjectName"] = path, ["AccessMask"] = mask, ["AccessList"] = list };
        foreach (bool english in new[] { true, false })
        {
            WorkstationEventDetails.PresentFile(row, fields, english);
            Assert.Equal(english ? "File access · " + en : "Доступ к файлу · " + ru, row["title_text"]!.ToString());
            Assert.Equal(english ? en : ru, row["journal_action"]!.ToString());
            Assert.Equal(english ? en : ru, row["station_event"]!["action"]!.ToString());
            Assert.Equal(path, row["station_event"]!["path"]!.ToString());
            Assert.Equal(@"EXAMPLE\alice", row["station_event"]!["account"]!.ToString());
            Assert.Equal(@"EXAMPLE\alice", row["journal_account"]!.ToString());
            Assert.Equal(@"EXAMPLE\alice", row["participant"]!.ToString());
            Assert.Null(row["target_user_name"]);
        }
    }

    [Theory]
    [InlineData(4660, "File deleted", "Удалён файл", "delete")]
    [InlineData(4670, "File permissions changed", "Изменены права на файл", "change permissions")]
    public void ExplicitOperationsUseNativeTitlesEvenWithoutAMask(int kind, string en, string ru, string action)
    {
        var row = new JsonObject { ["event_id"] = kind, ["journal_account"] = @"C:\Reports\a.txt" };
        var fields = new JsonObject { ["HandleId"] = "0x88" };
        WorkstationEventDetails.PresentFile(row, fields, true);
        Assert.Equal(en, row["title_text"]!.ToString());
        Assert.Equal(action, row["station_event"]!["action"]!.ToString());
        Assert.Null(row["journal_account"]);
        Assert.Null(row["station_event"]!["path"]);
        Assert.Equal("0x88", row["station_event"]!["handle"]!.ToString());
        fields["ObjectName"] = @"C:\Reports\a.txt";
        WorkstationEventDetails.PresentFile(row, fields, false);
        Assert.Equal(ru, row["title_text"]!.ToString());
        Assert.Equal(@"C:\Reports\a.txt", row["target"]!.ToString());
    }
}
