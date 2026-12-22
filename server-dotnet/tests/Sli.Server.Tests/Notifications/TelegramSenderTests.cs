using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Sli.Server.Notifications;
using Xunit;
namespace Sli.Server.Tests.Notifications;
public class TelegramSenderTests
{
    private sealed class Factory(HttpMessageHandler handler):IHttpClientFactory {public HttpClient CreateClient(string name)=>new(handler,false);}
    private sealed class Fake(Func<HttpRequestMessage,Task<HttpResponseMessage>> action):HttpMessageHandler
    {protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken ct)=>action(request);}
    [Fact] public async Task AcceptedOnlyAfterProviderConfirmationAndJsonUsesReferenceOnly()
    {
        var state=new TelegramRequestState();
        var fake=new Fake(async request=>{
            Assert.Equal("api.telegram.org",request.RequestUri!.Host);Assert.Equal(HttpMethod.Post,request.Method);
            using var body=JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            Assert.Equal("-123",body.RootElement.GetProperty("chat_id").GetString());
            Assert.Equal("reference only",body.RootElement.GetProperty("text").GetString());
            Assert.True(body.RootElement.GetProperty("protect_content").GetBoolean());
            Assert.True(body.RootElement.GetProperty("link_preview_options").GetProperty("is_disabled").GetBoolean());
            Assert.False(body.RootElement.TryGetProperty("parse_mode",out _));state.MarkConnected();
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("{\"ok\":true,\"result\":{\"message_id\":1}}")};
        });
        var sender=new TelegramSender(new Factory(fake),state);
        Assert.Equal("accepted",(await sender.SendAsync(new("https://example.invalid","-123","1:synthetic",""),"reference only",CancellationToken.None)).Code);
    }
    [Fact]
    public async Task Template_values_are_literal_in_Telegram()
    {
        var state = new TelegramRequestState();
        var handler = new Fake(async request =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            Assert.Equal("HTML", body.RootElement.GetProperty("parse_mode").GetString());
            Assert.Equal("&lt;b&gt; &amp; **literal**", body.RootElement.GetProperty("text").GetString());
            var rows = body.RootElement.GetProperty("reply_markup").GetProperty("inline_keyboard");
            Assert.Equal("https://example.test/app/report/security.problems?id=42", rows[1][1].GetProperty("url").GetString());
            Assert.False(rows[1][1].TryGetProperty("callback_data", out _));
            Assert.Equal("Взял в работу", rows[0][0].GetProperty("text").GetString());
            Assert.Equal("Отложить 1 ч", rows[0][1].GetProperty("text").GetString());
            Assert.Equal("Это норма", rows[1][0].GetProperty("text").GetString());
            Assert.Equal("Открыть", rows[1][1].GetProperty("text").GetString());
            state.MarkConnected();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"ok\":true,\"result\":{\"message_id\":1}}") };
        });
        var sender = new TelegramSender(new Factory(handler), state);
        var actions = new TelegramProblemActions(42, "ru");
        var outcome = await sender.SendAsync(new("https://example.test", "-123", "1:synthetic", ""),
            "<b> & **literal**", TestContext.Current.CancellationToken, custom: true, keyboard: actions.Keyboard("https://example.test"));
        Assert.Equal("accepted", outcome.Code);
        Assert.Equal(1L, outcome.MessageId);
    }

    [Fact]
    public async Task SystemStatusHostIsSentAsPlainTextWithOnlyTheStatusLink()
    {
        var job = new NotificationJob(Guid.Empty, Guid.Empty, 1, "system_status", Guid.Empty, 1, 1,
            Guid.Empty, DateTime.UtcNow, null, "live", 0);
        var payload = new JsonObject { ["title"] = "collection_failed", ["subject"] = "<b>dc</b> **operator**\r\nhttps://example.test", ["transition"] = "failed" };
        string text = NotificationMessage.Format(job, "https://sli.example.test", payload, null);
        var state = new TelegramRequestState();
        var handler = new Fake(async request =>
        {
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            Assert.False(body.RootElement.TryGetProperty("parse_mode", out _));
            Assert.Equal("Agent collection failed · <b>dc</b> **operator**  https:∕∕example.test\nhttps://sli.example.test/app/admin/status",
                body.RootElement.GetProperty("text").GetString());
            state.MarkConnected();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"ok\":true,\"result\":{\"message_id\":1}}") };
        });
        var sender = new TelegramSender(new Factory(handler), state);
        Assert.Equal("accepted", (await sender.SendAsync(new("https://example.invalid", "-123", "1:synthetic", ""), text,
            TestContext.Current.CancellationToken)).Code);
    }

    [Theory] [InlineData(false,"telegram_unavailable")] [InlineData(true,"telegram_outcome_unknown")]
    public async Task FailedSubmissionIsNeverAcknowledged(bool connected,string expected)
    {
        var state=new TelegramRequestState();var fake=new Fake(_=>{if(connected)state.MarkConnected();throw new HttpRequestException();});
        Assert.Equal(expected,(await new TelegramSender(new Factory(fake),state).SendAsync(new("https://example.invalid","-123","1:synthetic",""),"reference",CancellationToken.None)).Code);
    }
    [Fact] public async Task OversizedBodyIsUnknownEvenIfItBeginsWithAcceptedResponse()
    {
        var state=new TelegramRequestState();var fake=new Fake(_=>{state.MarkConnected();return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(new string('x',32769))});});
        Assert.Equal("telegram_outcome_unknown",(await new TelegramSender(new Factory(fake),state).SendAsync(new("https://example.invalid","-123","1:synthetic",""),"reference",CancellationToken.None)).Code);
    }}
