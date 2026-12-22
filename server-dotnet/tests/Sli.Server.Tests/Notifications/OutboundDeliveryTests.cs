using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Sli.Server.Notifications;
using Sli.Server.Tests.Problems;
using Xunit;

namespace Sli.Server.Tests.Notifications;

public sealed class OutboundDeliveryTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly OutboundProblem Problem = new("42", "semantic.qw.test", "Test Пример", "high", "dc.example.test",
        DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddMinutes(1), "https://example.test/app/report/security.problems?id=42");
    private const string Secret = "synthetic-signing-value";
    private const string LinuxReason = "Linux loopback TLS only. Windows Schannel cannot acquire the ephemeral self-signed server credential.";
    public static bool Linux => OperatingSystem.IsLinux();

    private static readonly NotificationJob FileJob = new(Guid.Empty, Guid.Empty, 1, "semantic_finding",
        Guid.Empty, 1, 1, Guid.Empty, DateTime.UnixEpoch, "high", "live", 0);

    private static JsonObject FileFinding(string? folder) => new()
    {
        ["id"] = 42, ["rule_code"] = "semantic.qw.file-ransom", ["severity"] = "high",
        ["computer"] = "fs.example.test", ["first_seen_utc"] = "2026-12-19T00:00:00Z",
        ["last_seen_utc"] = "2026-12-19T00:12:00Z",
        ["file_ransom_facts"] = new JsonObject { ["actor"] = "operator", ["folder"] = folder }
    };

    [Theory]
    [InlineData("en", @"D:\Archive\")]
    [InlineData("ru", "D:\\Архив\"]\r\n\u0001отдел\\")]
    [InlineData("en", "long")]
    public void StandardFileMessagesShareTheLocalizedAction(string language, string folder)
    {
        if (folder == "long") folder = @"D:\Archive\" + new string('я', 2000);
        var finding = FileFinding(folder);
        var access = ProblemLifecycleTests.Access("security.queue", fields: ["security", "identity_basic", "technical"]);
        var problem = OutboundProblem.From(FileJob, finding, access, language, "https://example.test/app");
        string action = NotificationMessage.Format(FileJob, "https://example.test", finding, access, language).Split('\n')[^2];
        Assert.Contains(folder.StartsWith(@"D:\Archive\") ? @"D:\Archive\" : "Архив\"]", action);
        Assert.InRange(action.Length, 1, 640);
        string syslog = Encoding.UTF8.GetString(problem.Syslog());
        Assert.Multiple(
            () => Assert.Contains(" | " + action + " | ", syslog),
            () => Assert.Equal(action, JsonNode.Parse(problem.Json())!["fix"]?.GetValue<string>()));
        Assert.DoesNotContain(syslog, char.IsControl);
        var custom = problem with { Message = "custom" };
        Assert.Null(JsonNode.Parse(custom.Json())!["fix"]);
        Assert.EndsWith("\uFEFFcustom", Encoding.UTF8.GetString(custom.Syslog()));
    }

    [Theory]
    [InlineData(null, true, true)]
    [InlineData(@"D:\Hidden\", false, true)]
    [InlineData(@"D:\Hidden\", true, false)]
    public void MissingAmbiguousOrRestrictedFolderKeepsOriginalBytes(string? folder, bool identity, bool technical)
    {
        var fields = new List<string> { "security" };
        if (identity) fields.Add("identity_basic");
        if (technical) fields.Add("technical");
        var access = ProblemLifecycleTests.Access("security.queue", fields: fields.ToArray());
        // The facts query returns null for multiple distinct directories.
        var finding = FileFinding(folder);
        var problem = OutboundProblem.From(FileJob, finding, access, "en", "https://example.test/app");
        var original = new OutboundProblem(problem.Id, problem.Kind, problem.Title, problem.Importance,
            problem.Object, problem.FirstSeen, problem.LastSeen, problem.Link);
        Assert.Equal(original.Json(), problem.Json());
        Assert.Equal(original.Syslog(), problem.Syslog());
        finding["file_ransom_facts"]!.AsObject().Remove("folder");
        var absent = OutboundProblem.From(FileJob, finding, access, "en", "https://example.test/app");
        Assert.Equal(original.Json(), absent.Json());
        Assert.Equal(original.Syslog(), absent.Syslog());
    }

    [Fact]
    public async Task SetupIsWriteOnlyAndRejectsInsecureUrls()
    {
        await using var h = new NotificationHarness();
        const string route = NotificationAdministrationEndpoints.Channels + "/webhook/setup/";
        var body = new JsonObject { ["url"] = "http://example.test/hook", ["secret"] = Secret, ["clear_secret"] = false,
            ["enabled"] = true, ["revision"] = 1, ["minimum_severity"] = "high" };
        using var bad = await h.Request("POST", route + "save", body.ToJsonString());
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Empty(h.Files.Writes);
        body["url"] = "https://example.test/hook";
        using var save = await h.Request("POST", route + "save", body.ToJsonString());
        save.EnsureSuccessStatusCode();
        using var status = await h.Request("POST", route + "status", """{"revision":2}""");
        status.EnsureSuccessStatusCode();
        Assert.True(JsonNode.Parse(await status.Content.ReadAsStringAsync(Ct))!["secret_set"]!.GetValue<bool>());
        var shared = JsonNode.Parse(h.Files.Read("telegram.json"))!.AsObject();
        Assert.Equal(Secret, OutboundSetup.Select(shared, "webhook", 2)!["secret"]!.GetValue<string>());
        using var telegram = await h.Request("POST", NotificationAdministrationEndpoints.Channels + "/telegram/setup/status", "{}");
        telegram.EnsureSuccessStatusCode();
        body["secret"] = "-----BEGIN PRIVATE KEY-----";
        using var key = await h.Request("POST", route + "save", body.ToJsonString());
        Assert.Equal(HttpStatusCode.BadRequest, key.StatusCode);
        foreach (var response in new[] { bad, save, status, key, telegram })
        {
            string json = await response.Content.ReadAsStringAsync(Ct);
            Assert.DoesNotContain(Secret, json);
            Assert.DoesNotContain("PRIVATE KEY", json);
        }
        Assert.DoesNotContain(h.Logs, line => line.Contains(Secret) || line.Contains("PRIVATE KEY"));
        Assert.DoesNotContain(h.Repository.Operations, line => line.Contains(Secret));
    }

    [Fact]
    public void RaisedMinimumStopsQueuedJobs()
    {
        var job = new NotificationJob(Guid.NewGuid(), Guid.NewGuid(), 1, "semantic_finding", Guid.NewGuid(), 1, 1,
            Guid.NewGuid(), DateTime.UtcNow, "high", "live", 0);
        Assert.False(OutboundDelivery.Eligible(job, "critical"));
        Assert.True(OutboundDelivery.Eligible(job, "high"));
        Assert.True(OutboundDelivery.Eligible(job, "medium"));
    }

    private static X509Certificate2 Certificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=example.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
    }

    private static RemoteCertificateValidationCallback Trust(X509Certificate2 cert) =>
        (_, remote, _, errors) => remote is not null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0 &&
            remote.GetRawCertData().SequenceEqual(cert.RawData);

    private static async Task<Stream> Receive(TcpClient client, X509Certificate2? cert, CancellationToken ct)
    {
        if (cert is null) return client.GetStream();
        var stream = new SslStream(client.GetStream());
        await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, ct);
        return stream;
    }

    private static JsonObject Destination(int port) => new() { ["host"] = "127.0.0.1", ["port"] = port };

    [Fact]
    public Task TcpOctetCounting() => Syslog(false);

    [Fact(Skip = LinuxReason, SkipUnless = nameof(Linux))]
    public Task SyslogTls() => Syslog(true);

    private static async Task Syslog(bool tls)
    {
        using var cert = tls ? Certificate() : null;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var http = new HttpMessageInvoker(OutboundDelivery.Handler());
        var sender = new OutboundDelivery(http, async (client, host, token) =>
        {
            if (cert is null) return client.GetStream();
            var stream = new SslStream(client.GetStream(), false, Trust(cert));
            await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, token);
            return stream;
        });
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(12));
        var problem = Problem with { Object = "dc\r\n\0" + new string('x', 4096), Kind = "a\"]\\" };
        var sent = sender.SendAsync(problem, "syslog", "tls", Destination(((IPEndPoint)listener.LocalEndpoint).Port), Ct);
        using var client = await listener.AcceptTcpClientAsync(deadline.Token);
        await using var stream = await Receive(client, cert, deadline.Token);
        using var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer, deadline.Token);
        Assert.Equal("accepted", await sent);
        string[] frame = Encoding.UTF8.GetString(buffer.ToArray()).Split(' ', 2);
        Assert.Equal(Encoding.UTF8.GetByteCount(frame[1]).ToString(), frame[0]);
        Assert.StartsWith("<131>1 1970-01-01T00:01:00.000000Z - SLI - problem [problem id=\"42\" kind=\"a\\\"\\]\\\\\"] ", frame[1]);
        Assert.Contains("Test Пример | high | dc", frame[1]);
        Assert.EndsWith(Problem.Link, frame[1]);
        Assert.DoesNotContain(frame[1], char.IsControl);
        Assert.True(buffer.Length < 1024);
    }

    [Fact]
    public async Task UdpUsesOneUnprefixedDatagram()
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var http = new HttpMessageInvoker(OutboundDelivery.Handler());
        var sender = new OutboundDelivery(http, (_, _, _) => throw new InvalidOperationException());
        Assert.Equal("accepted", await sender.SendAsync(Problem, "syslog", "udp", Destination(((IPEndPoint)udp.Client.LocalEndPoint!).Port), Ct));
        Assert.Equal(Problem.Syslog(), (await udp.ReceiveAsync(Ct)).Buffer);
    }

    private sealed class PlainLoopback(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!;
            Assert.Equal("https", uri.Scheme);
            Assert.Equal("127.0.0.1", uri.Host);
            request.RequestUri = new UriBuilder(uri) { Scheme = "http" }.Uri;
            return base.SendAsync(request, ct);
        }
    }

    [Theory]
    [InlineData(204, "accepted")]
    [InlineData(503, "retry")]
    [InlineData(0, "retry")]
    [InlineData(307, "blocked")]
    public Task WebhookHttp(int code, string expected) => Webhook(false, code, expected);

    [Fact(Skip = LinuxReason, SkipUnless = nameof(Linux))]
    public Task WebhookTls() => Webhook(true, 204, "accepted");

    private static async Task Webhook(bool tls, int code, string expected)
    {
        using var cert = tls ? Certificate() : null;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var handler = OutboundDelivery.Handler();
        if (cert is not null) handler.SslOptions.RemoteCertificateValidationCallback = Trust(cert);
        using var http = new HttpMessageInvoker(tls ? handler : new PlainLoopback(handler));
        var sender = new OutboundDelivery(http, (_, _, _) => throw new InvalidOperationException());
        var settings = new JsonObject { ["url"] = $"https://127.0.0.1:{port}/hook?test=1", ["secret"] = Secret };
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(12));
        var sent = sender.SendAsync(Problem, "webhook", "tls", settings, Ct);
        using var client = await listener.AcceptTcpClientAsync(deadline.Token);
        await using var stream = await Receive(client, cert, deadline.Token);
        using var reader = new StreamReader(stream, Encoding.ASCII);
        Assert.Equal("POST /hook?test=1 HTTP/1.1", await reader.ReadLineAsync(deadline.Token));
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        while (await reader.ReadLineAsync(deadline.Token) is { Length: > 0 } line)
        {
            var pair = line.Split(':', 2);
            headers[pair[0]] = pair[1].Trim();
        }
        char[] raw = new char[int.Parse(headers["Content-Length"])];
        Assert.Equal(raw.Length, await reader.ReadBlockAsync(raw.AsMemory(), deadline.Token));
        var signature = HMACSHA256.HashData(Encoding.UTF8.GetBytes(Secret), Encoding.ASCII.GetBytes(raw));
        Assert.Equal("sha256=" + Convert.ToHexStringLower(signature), headers["X-SLI-Signature"]);
        var json = JsonNode.Parse(new string(raw))!;
        Assert.Equal(Problem.Id, json["problem_id"]!.GetValue<string>());
        Assert.Equal(Problem.Kind, json["kind"]!.GetValue<string>());
        Assert.Equal(Problem.Title, json["title"]!.GetValue<string>());
        Assert.Equal("high", json["importance"]!.GetValue<string>());
        Assert.Equal(Problem.Object, json["object"]!.GetValue<string>());
        Assert.Equal(Problem.FirstSeen, json["first_seen"]!.GetValue<DateTimeOffset>());
        Assert.Equal(Problem.LastSeen, json["last_seen"]!.GetValue<DateTimeOffset>());
        Assert.Equal(Problem.Link, json["link"]!.GetValue<string>());
        Assert.DoesNotContain(Secret, new string(raw));
        if (code != 0)
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {code} Test\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), deadline.Token);
        Assert.Equal(expected, await sent.WaitAsync(deadline.Token));
        Assert.False(listener.Pending());
        if (expected == "retry") Assert.Equal(("retry", 60), TelegramWorker.Completion(expected, 1, 0));
    }
}
