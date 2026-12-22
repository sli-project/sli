using System.Net.Sockets;
using MailKit;
using MailKit.Net.Proxy;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
namespace Sli.Server.Notifications;
public interface ISmtpSession : IDisposable
{
    Task ConnectAsync(SmtpSettings settings,string tls,CancellationToken ct);
    Task AuthenticateAsync(SmtpSettings settings,CancellationToken ct);
    Task SendAsync(MimeMessage message,CancellationToken ct);
}
public interface ISmtpSessionFactory {ISmtpSession Create(Action progress);}
public sealed class MailKitSmtpSessionFactory:ISmtpSessionFactory {public ISmtpSession Create(Action progress)=>new MailKitSmtpSession(progress);}
public sealed class SmtpResponseBudget(Action? progress=null):IProtocolLogger
{
    private long count;
    // Last reply that refused the credentials; only the numeric code is kept, never the reply text.
    public int? CredentialRefusal {get;private set;}
    public IAuthenticationSecretDetector? AuthenticationSecretDetector {get;set;}
    public void LogConnect(Uri uri){}
    public void LogClient(byte[] buffer,int offset,int count){progress?.Invoke();}
    public void LogServer(byte[] buffer,int offset,int count){progress?.Invoke();this.count+=count;if(this.count>65536)throw new IOException("smtp_response_limit");
        if(count>=3 && buffer.AsSpan(offset,3) is var code && (code.SequenceEqual("535"u8) || code.SequenceEqual("534"u8)))CredentialRefusal=code[2]=='5'?535:534;}
    public void Dispose(){}
}
internal sealed class MailKitSmtpSession:ISmtpSession
{
    private readonly SmtpResponseBudget budget;
    private readonly SmtpClient client;
    public MailKitSmtpSession(Action progress){budget=new(progress);client=new(budget){Timeout=5000};}
    public async Task ConnectAsync(SmtpSettings settings,string tls,CancellationToken ct)
    {
        client.LocalDomain=settings.Sender[(settings.Sender.LastIndexOf('@')+1)..];
        if(settings.Proxy.Length>0){var proxy=new Uri(settings.Proxy);client.ProxyClient=new HttpProxyClient(proxy.Host,proxy.Port);}
        await client.ConnectAsync(settings.Host,settings.Port,tls=="tls"?SecureSocketOptions.SslOnConnect:SecureSocketOptions.StartTls,ct);
    }
    public Task AuthenticateAsync(SmtpSettings settings,CancellationToken ct)=>AuthenticateAsync(client,budget,settings,ct);
    internal static async Task AuthenticateAsync(SmtpClient client,SmtpResponseBudget budget,SmtpSettings settings,CancellationToken ct)
    {
        try {await client.AuthenticateAsync(settings.User,settings.Password,ct);}
        catch(Exception e) when(budget.CredentialRefusal is not null && (e is IOException or SmtpProtocolException))
        {
            // Gmail refuses the credentials and hangs up; MailKit then fails on its next mechanism and hides the refusal.
            throw new MailKit.Security.AuthenticationException("smtp_auth_refused",new SmtpCommandException(SmtpErrorCode.UnexpectedStatusCode,(SmtpStatusCode)budget.CredentialRefusal!.Value,"smtp_auth_refused"));
        }
    }
    public async Task SendAsync(MimeMessage message,CancellationToken ct)=>await client.SendAsync(message,ct);
    public void Dispose()=>client.Dispose();
}
internal sealed class SmtpSessionCleanup(ISmtpSession session):IDisposable
{
    public void Dispose(){try {session.Dispose();} catch {}}
}
public sealed record SmtpResult(string Code,bool InternalError=false);
public sealed class SmtpSender(ISmtpSessionFactory factory)
{
    public async Task<SmtpResult> SendAsync(SmtpSettings settings,string tls,NotificationJob job,string text,CancellationToken ct)
    {
        MimeMessage message;
        try {
            var sender=MailboxAddress.Parse(settings.Sender);var recipient=MailboxAddress.Parse(settings.Recipient);
            message=new MimeMessage();message.From.Add(sender);message.To.Add(recipient);
            message.Subject="SLI: "+(job.Kind=="report_schedule"
                ? ReportScheduleDelivery.Title(job.ReportRun??throw new FormatException())
                : NotificationMessage.Line(text.Split('\n', 2)[0], 560));
            message.MessageId=job.Id+"@notifications.sli.invalid";message.Date=DateTimeOffset.UtcNow;
            message.Body=new TextPart("plain"){Text=text};
        } catch(Exception e) when(e is ParseException or ArgumentException or FormatException) {
            return new("smtp_not_configured");
        }
        using var deadline=CancellationTokenSource.CreateLinkedTokenSource(ct);deadline.CancelAfter(TimeSpan.FromSeconds(30));
        using var idle=CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);idle.CancelAfter(TimeSpan.FromSeconds(5));
        var client=factory.Create(()=>idle.CancelAfter(TimeSpan.FromSeconds(5)));
        using var cleanup=new SmtpSessionCleanup(client);
        try {
            await client.ConnectAsync(settings,tls,idle.Token);
            await client.AuthenticateAsync(settings,idle.Token);
        } catch(MailKit.Security.AuthenticationException e) {return new(e.InnerException is SmtpCommandException sc?SmtpOutcome.Reply((int)sc.StatusCode,true):"smtp_auth_failed");}
        catch(SmtpCommandException e){return new(SmtpOutcome.Reply((int)e.StatusCode,false));}
        catch(Exception e) when(e is IOException or SocketException or SmtpProtocolException or OperationCanceledException or SslHandshakeException or NotSupportedException or System.Security.Authentication.AuthenticationException){return new("smtp_unavailable");}
        try {await client.SendAsync(message,idle.Token);return new("accepted");}
        catch(SmtpCommandException e){return new(SmtpOutcome.Reply((int)e.StatusCode,false));}
        catch(Exception e) when(e is IOException or SmtpProtocolException or OperationCanceledException){return new("smtp_outcome_unknown");}
        catch {return new("smtp_outcome_unknown",InternalError:true);}
    }
}
