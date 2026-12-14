using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sli.Agent.Core;
using Sli.Agent.Protocol;
using Xunit;

namespace Sli.Agent.Tests;

public sealed class FileServerSpnTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-23T12:00:00Z");
    private static FileServerSpn.HeaderFields Event(long id) =>
        new(id,"Security",FileAuditPolicy.Provider,5168,0,0x0010000000000000L,Now.AddMinutes(-1));

    private static JsonObject Run(Func<long, DateTimeOffset, FileServerSpn.Snapshot> source, int? mask = 2)
    {
        var request = new JsonObject
        {
            ["challenge"] = Guid.NewGuid().ToString(), ["source_id"] = "source",
            ["record_id"] = 10L, ["from_utc"] = Iso8601.Format(Now.AddHours(-1)),
        };
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var body = FileServerSpn.Collect(request,"agent","source",3,Now,new EcdsaPacketSigner(key),()=>mask,source)!;
        var summary = body[FileServerSpn.Report]!.AsObject();
        Assert.True(key.VerifyData(CanonicalJson.ToBytes(summary), Convert.FromBase64String(body["signature"]!.ToString()),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        return summary;
    }

    [Fact]
    public void Only_exact_failure_headers_after_consent_are_counted_without_object_fields()
    {
        var result = Run((_,_) => new(1,22,[
            Event(11),Event(12) with { Id=5145 }, Event(13) with { Version=1 },
            Event(14) with { Keywords=null }, Event(15) with { Keywords=0x0030000000000000L },
            Event(16) with { Keywords=0x0020000000000000L }, Event(17) with { Channel="System" },
            Event(18) with { Provider="foreign" }, Event(19) with { Time=Now.AddHours(-2) },
            Event(20) with { Time=Now.AddDays(1) },Event(21),
        ]));
        Assert.Equal("2",result["days"]!["2026-11-23"]!.ToString());
        Assert.Equal("22",result["through"]!.ToString());
        Assert.Equal("enabled",result["policy_state"]!.ToString());
        Assert.Equal("ok",result["journal_state"]!.ToString());
        Assert.Equal(["after","agent_id","challenge","contract","days","journal_state","policy_revision","policy_state","source_id","through"],
            result.Select(pair=>pair.Key).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Gaps_partial_pages_and_denied_reads_never_assert_complete_collection()
    {
        var denied = Run((_,_) => throw new UnauthorizedAccessException(),null);
        Assert.Equal("denied",denied["journal_state"]!.ToString());
        Assert.Equal("unknown",denied["policy_state"]!.ToString());
        Assert.Equal("10",denied["through"]!.ToString());
        var gap = Run((_,_) => new(30,50,[Event(33)]),1);
        Assert.Equal("gap",gap["journal_state"]!.ToString());
        Assert.Equal("disabled",gap["policy_state"]!.ToString());
        Assert.Empty(gap["days"]!.AsObject());
        var partial = Run((_,_) => new(1,500,Enumerable.Range(11,255).Select(n=>Event(n))));
        Assert.Equal("partial",partial["journal_state"]!.ToString());
        Assert.Equal("138",partial["through"]!.ToString());
        Assert.Equal("128",partial["days"]!["2026-11-23"]!.ToString());
    }
}
