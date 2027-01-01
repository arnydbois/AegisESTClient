//===============================================================================================================
// Name        : LabGateway.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Simulated EST gateway.
// Description : - Real HTTPS, with the rules of AegisEST that matter to the client: one-time code, same certificate again for
//                 10 minutes, refusal of a key that is already certified, ban.
//               - Can lose answers, answer with any status, and deliver wrong certificates.
//===============================================================================================================

using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Logging;

namespace AegisESTClient.Tests.Lab;

/// <summary>A request received by the gateway.</summary>
public sealed record ReceivedRequest(string Operation, string Body, string? Authorization, string? ClientCertificate);

/// <summary>Trouble caused on purpose to one request.</summary>
public sealed record Trouble
{
    /// <summary>Processes the request, then cuts the connection.</summary>
    public static Trouble LoseAnswer { get; } = new() { Lose = true };

    public bool Lose { get; init; }

    /// <summary>Answers with this status without doing anything.</summary>
    public int? Status { get; init; }

    public string? RetryAfter { get; init; }

    public Defect Defect { get; init; }

    public string? Body { get; init; }
}

/// <summary>Gateway for one device.</summary>
public sealed class LabGateway : IAsyncDisposable
{
    public const string Device = "syslog-01";
    private static readonly TimeSpan RepeatWindow = TimeSpan.FromMinutes(10);
    private readonly WebApplication _application;
    private readonly LabClock _clock;
    private readonly X509Certificate2 _identity;
    private readonly Dictionary<string, (byte[] Certificate, DateTimeOffset Date)> _issued = [];

    private LabGateway(LabAuthority authority, LabClock clock, string name)
    {
        Authority = authority;
        _clock = clock;
        _identity = authority.CreateServerCertificate(name);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(h =>
        {
            h.ServerCertificate = _identity;
            h.ServerCertificateChain = [authority.Issuer];
            h.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            h.ClientCertificateValidation = (_, _, _) => true;
        })));
        _application = builder.Build();
        _application.Run(HandleAsync);
    }

    public LabAuthority Authority { get; }

    public Uri Address => new(_application.Urls.First());

    /// <summary>Code that can be used once.</summary>
    public string? Code { get; set; }

    public bool Banned { get; set; }

    public TimeSpan Validity { get; set; } = TimeSpan.FromDays(600);

    /// <summary>Troubles for the next enrollment requests, in order.</summary>
    public ConcurrentQueue<Trouble> Troubles { get; } = [];

    /// <summary>Trouble for each reading of the authorities, as long as it is set.</summary>
    public Trouble? AuthoritiesTrouble { get; set; }

    /// <summary>Certificates sent by "cacerts".</summary>
    public IReadOnlyList<byte[]>? SentAuthorities { get; set; }

    public List<ReceivedRequest> Received { get; } = [];

    /// <summary>Enrollment requests received, without the readings of the authorities.</summary>
    public IReadOnlyList<ReceivedRequest> Requests => [.. Received.Where(r => r.Operation != "cacerts")];

    public int IssuedCount => _issued.Count;

    public static async Task<LabGateway> StartAsync(LabAuthority authority, LabClock clock, string name = "127.0.0.1")
    {
        var gateway = new LabGateway(authority, clock, name);
        await gateway._application.StartAsync();
        return gateway;
    }

    public async ValueTask DisposeAsync()
    {
        await _application.DisposeAsync();
        _identity.Dispose();
        if (OperatingSystem.IsWindows())
        {
            // To send the intermediate, .NET puts it in the store of the machine when it runs as an administrator.
            using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            store.Remove(Authority.Issuer);
        }
    }

    private static async Task AnswerAsync(HttpContext context, int status, string text, string? retryAfter = null)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "text/plain; charset=utf-8";
        if (retryAfter is not null)
        {
            context.Response.Headers.RetryAfter = retryAfter;
        }

        await context.Response.WriteAsync(text);
    }

    private static Task DeliverAsync(HttpContext context, IEnumerable<byte[]> certificates)
    {
        var collection = new X509Certificate2Collection();
        foreach (var der in certificates)
        {
            collection.Add(X509CertificateLoader.LoadCertificate(der));
        }

        context.Response.ContentType = "application/pkcs7-mime; smime-type=certs-only";
        return context.Response.WriteAsync(
            Convert.ToBase64String(collection.Export(X509ContentType.Pkcs7)!, Base64FormattingOptions.InsertLineBreaks));
    }

    private async Task HandleAsync(HttpContext context)
    {
        using var reader = new StreamReader(context.Request.Body);
        var body = await reader.ReadToEndAsync();
        var operation = context.Request.Path.Value!.Split('/')[^1];
        var presented = context.Connection.ClientCertificate;
        Received.Add(new(operation, body, context.Request.Headers.Authorization, presented?.Thumbprint));
        Trouble? trouble;
        if (operation == "cacerts")
        {
            trouble = AuthoritiesTrouble;
        }
        else
        {
            Troubles.TryDequeue(out trouble);
        }

        if (trouble?.Status is { } status)
        {
            await AnswerAsync(context, status, "Simulated.", trouble.RetryAfter);
            return;
        }

        if (trouble?.Body is { } text)
        {
            await context.Response.WriteAsync(text);
            return;
        }

        if (operation == "cacerts")
        {
            await DeliverAsync(context, SentAuthorities ?? Authority.Certificates);
            return;
        }

        var request = Convert.FromBase64String(body);
        var key = Convert.ToHexString(CertificateRequest.LoadSigningRequest(request, HashAlgorithmName.SHA384)
            .PublicKey.ExportSubjectPublicKeyInfo());
        var now = _clock.GetUtcNow();
        var known = _issued.TryGetValue(key, out var issued);
        if (operation == "simpleenroll")
        {
            var expected = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Device}:{Code}"));
            var isRepeated = known && now < issued.Date + RepeatWindow;
            if ((Code is null && !isRepeated) || (Code is not null && context.Request.Headers.Authorization != expected))
            {
                await AnswerAsync(context, 401, "Authentication is required.");
                return;
            }
        }
        else if (presented is null || !_issued.Values.Any(i => i.Certificate.AsSpan().SequenceEqual(presented.RawData)))
        {
            await AnswerAsync(context, 403, "A renewal requires the current certificate during the TLS handshake.");
            return;
        }

        if (Banned)
        {
            await AnswerAsync(context, 403, "This request is not allowed.");
            return;
        }

        if (known && now >= issued.Date + RepeatWindow)
        {
            await AnswerAsync(context, 403, "This key is not accepted. Generate a new key.");
            return;
        }

        if (!known)
        {
            issued = (Authority.Issue(request, now.AddMinutes(-1), Validity, trouble?.Defect ?? Defect.None), now);
            _issued[key] = issued;
            if (operation == "simpleenroll")
            {
                Code = null;
            }
        }

        if (trouble is { Lose: true })
        {
            context.Abort();
            return;
        }

        await DeliverAsync(context, [issued.Certificate]);
    }
}
