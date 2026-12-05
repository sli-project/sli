using System.Security.Cryptography;
using System.Text;
using Sli.Server.Storage.Direct;
using Xunit;

namespace Sli.Server.Tests.Reporting;

public sealed class Round2RuntimeTests
{
    [Theory]
    [InlineData("{}\n{\"event_id\":4624,\"channel\":\"Security\"}\n")]
    [InlineData("\uFEFF{}\r\n \r\n{\"event_id\":4624,\"channel\":\"Security\"}")]
    public void Jsonl_keeps_empty_object_and_hashes_exact_source_in_one_pass(string text)
    {
        byte[] raw = Encoding.UTF8.GetBytes(text);
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var stream = new ForwardOnlyStream(raw);
        var rows = DirectJsonlReader.Read(stream, digest).ToArray();
        Assert.Equal(2, rows.Length);
        Assert.Empty(rows[0]);
        Assert.Equal(4624, (int?)rows[1]["event_id"]);
        Assert.Equal("Security", (string?)rows[1]["channel"]);
        Assert.Equal(SHA256.HashData(raw), digest.GetHashAndReset());
        Assert.Equal(raw.Length, stream.BytesRead);
    }

    [Fact]
    public void Jsonl_file_stays_open_through_enumeration_and_is_released()
    {
        string path = Path.Combine(Path.GetTempPath(), "sli-round2-" + Guid.NewGuid().ToString("N") + ".jsonl");
        try
        {
            File.WriteAllBytes(path, Encoding.UTF8.GetBytes("{}\n{\"event_id\":4624,\"channel\":\"Security\"}\n"));
            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using (var rows = DirectJsonlReader.Read(path, digest).GetEnumerator())
            {
                Assert.True(rows.MoveNext());
                Assert.Empty(rows.Current);
                Assert.Throws<IOException>(() => { using var exclusive = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); });
                Assert.True(rows.MoveNext());
                Assert.Equal(4624, (int?)rows.Current["event_id"]);
                Assert.False(rows.MoveNext());
            }
            Assert.Equal(SHA256.HashData(File.ReadAllBytes(path)), digest.GetHashAndReset());
            using var reopened = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        }
        finally { File.Delete(path); }
    }

    sealed class ForwardOnlyStream(byte[] bytes) : Stream
    {
        internal int BytesRead;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count)
        {
            // Deliberately split UTF-8, CRLF and JSON across reads.
            int length = Math.Min(3, Math.Min(count, bytes.Length - BytesRead));
            Array.Copy(bytes, BytesRead, buffer, offset, length);
            BytesRead += length;
            return length;
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
