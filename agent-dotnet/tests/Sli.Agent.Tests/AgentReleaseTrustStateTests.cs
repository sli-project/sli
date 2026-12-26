using Sli.Agent.Core;
using Sli.Agent.Tests.Support;
using Xunit;
using static Sli.Agent.Tests.ReleaseFixture;

namespace Sli.Agent.Tests;

public sealed class AgentReleaseTrustStateTests : IDisposable
{
    private readonly ReleaseFixture _fixture = new();
    public void Dispose() => _fixture.Dispose();

    [Fact]
    public void MissingFileStartsAtAuthenticatedBuiltInCertificate()
    {
        var floor = _fixture.Sign(_fixture.Body(3));
        var state = _fixture.State(floor);
        Invalid(() => _fixture.Verifier.Verify(_fixture.Envelope(), state));
        Invalid(() => _fixture.Verifier.Verify(_fixture.Envelope(floor), _fixture.State(floor.Replace("serial\":3", "serial\":2"))));
        Assert.Empty(Directory.GetFiles(_fixture.Root));
        Assert.Equal(3, _fixture.Verifier.Verify(_fixture.Envelope(floor), state).Serial);
    }

    [Fact]
    public void RestartRefusesRollbackAndSameSerialWithAnotherCertificate()
    {
        var accepted = _fixture.Envelope(_fixture.Sign(_fixture.Body(2)));
        _fixture.Check(accepted);
        Invalid(() => _fixture.Check(_fixture.Envelope()));
        var other = NewKey();
        Invalid(() => _fixture.Check(_fixture.Envelope(_fixture.Sign(_fixture.Body(2, key: other)), KeyId(other), signer: other)));
        Assert.Equal(2, _fixture.Check(accepted).Serial);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RotationSurvivesBadBuildSignatureOrDamagedInstaller(bool badSignature)
    {
        var next = NewKey();
        var rotated = _fixture.Sign(_fixture.Body(2, [_fixture.Id], next));
        if (badSignature)
        {
            Invalid(() => _fixture.Check(_fixture.Envelope(rotated, KeyId(next))));
        }
        else
        {
            var release = _fixture.Check(_fixture.Envelope(rotated, KeyId(next), signer: next));
            Invalid(() => AgentReleaseVerifier.VerifyInstaller(new MemoryStream("bad"u8.ToArray()), release));
        }

        Invalid(() => _fixture.Check(_fixture.Envelope()));
        Invalid(() => _fixture.Check(_fixture.Envelope(_fixture.Sign(_fixture.Body(3)))));
        var forgotten = _fixture.Sign(_fixture.Body(3, key: next));
        Invalid(() => _fixture.Check(_fixture.Envelope(forgotten, KeyId(next), signer: next)));
        var continued = _fixture.Sign(_fixture.Body(3, [_fixture.Id], next));
        Assert.Equal(3, _fixture.Check(_fixture.Envelope(continued, KeyId(next), signer: next)).Serial);
    }

    [Fact]
    public void AnotherArchivePrimaryCannotReplaceTheCertificateAtTheSameSerial()
    {
        using var other = new ReleaseFixture();
        var verifier = new AgentReleaseVerifier(new Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRingBundle(
            [_fixture.Ring(), other.Ring()]));
        var body = _fixture.Body(2);
        var first = _fixture.Envelope(_fixture.Sign(body));
        var second = _fixture.Envelope(other.Sign(body));
        Assert.Equal(2, verifier.Verify(first, _fixture.State()).Serial);
        Invalid(() => verifier.Verify(second, _fixture.State()));
    }

    [Fact]
    public void ForgedCertificateCannotAdvanceState()
    {
        var forged = _fixture.Sign(_fixture.Body(2)).Replace("serial\":2", "serial\":9");
        Invalid(() => _fixture.Check(_fixture.Envelope(forged)));
        Assert.Empty(Directory.GetFiles(_fixture.Root));
        Assert.Equal(1, _fixture.Check(_fixture.Envelope()).Serial);
    }

    [Fact]
    public void CorruptionOrUnreadableFileNeverFallsBackToBuiltIn()
    {
        _fixture.Check(_fixture.Envelope(_fixture.Sign(_fixture.Body(2))));
        string path = Assert.Single(Directory.GetFiles(_fixture.Root));
        string original = File.ReadAllText(path);
        File.WriteAllText(path, original.Replace("\"Serial\":2", "\"Serial\":1"));
        Invalid(() => _fixture.Check(_fixture.Envelope(_fixture.Sign(_fixture.Body(3)))));
        File.WriteAllText(path, "{");
        Invalid(() => _fixture.Check(_fixture.Envelope()));
        File.Delete(path);
        Directory.CreateDirectory(path);
        Invalid(() => _fixture.Check(_fixture.Envelope()));
    }

    [Fact]
    public void FailedAtomicWriteRefusesTheReleaseAndPreservesPriorState()
    {
        _fixture.Check(_fixture.Envelope());
        var files = new FaultyFiles(new PhysicalDurableFiles()) { FailWrite = _ => true };
        var newer = _fixture.Envelope(_fixture.Sign(_fixture.Body(2)));
        Invalid(() => _fixture.Verifier.Verify(newer, _fixture.State(files: files)));
        Assert.Equal(1, _fixture.Check(_fixture.Envelope()).Serial);
        Assert.Equal(2, _fixture.Check(newer).Serial);
    }

    [Fact]
    public async Task ConcurrentVerifiersNeverOverwriteTheHigherSerial()
    {
        var older = _fixture.Envelope(_fixture.Sign(_fixture.Body(2)));
        var newer = _fixture.Envelope(_fixture.Sign(_fixture.Body(3)));
        using var start = new ManualResetEventSlim();
        var low = Task.Run(() =>
        {
            start.Wait();
            try { Assert.Equal(2, _fixture.Check(older).Serial); }
            catch (AgentException error) { Assert.Equal("agent_update_signature_invalid", error.Code); }
        });
        var high = Task.Run(() =>
        {
            start.Wait();
            Assert.Equal(3, _fixture.Check(newer).Serial);
        });
        start.Set();
        await Task.WhenAll(low, high);
        Invalid(() => _fixture.Check(older));
        Assert.Equal(3, _fixture.Check(newer).Serial);
    }
}
