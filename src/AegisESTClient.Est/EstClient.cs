//===============================================================================================================
// Name        : EstClient.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Talks to the EST gateway.
// Description : - Only HTTPS, with TLS 1.2 or 1.3, and only to a server whose certificate leads to a given root.
//               - Says whether a request may have been received, which decides what may be sent next.
//               - Follows RFC 8951 for the base64 bodies.
//===============================================================================================================

using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AegisESTClient.Core;

namespace AegisESTClient.Est;

/// <summary>EST client over HTTPS (RFC 7030).</summary>
/// <param name="address">Address of the gateway, such as https://est.example.com:8443.</param>
/// <param name="createPolicy">Gives the rules that the certificate of the gateway must follow.</param>
/// <param name="clock">Clock, to read the dates given by the gateway.</param>
public sealed class EstClient(Uri address, Func<X509ChainPolicy> createPolicy, TimeProvider clock) : IEstGateway
{
    private const int MaximumAnswer = 1024 * 1024;
    private const int MaximumMessage = 200;

    /// <summary>Time given to the authority to answer through the gateway.</summary>
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(2);

    /// <inheritdoc/>
    public Uri Address => address;

    /// <inheritdoc/>
    public Task<EstReply> GetAuthoritiesAsync(string label, CancellationToken cancellationToken) =>
        SendAsync(new(HttpMethod.Get, BuildUri(label, "cacerts")), null, cancellationToken);

    /// <inheritdoc/>
    public Task<EstReply> EnrollAsync(
        string label, byte[] request, string device, string code, CancellationToken cancellationToken)
    {
        var message = CreatePost(label, "simpleenroll", request);
        message.Headers.Authorization = new(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{device}:{code}")));
        return SendAsync(message, null, cancellationToken);
    }

    /// <inheritdoc/>
    public Task<EstReply> ReenrollAsync(
        string label, byte[] request, X509Certificate2 identity, CancellationToken cancellationToken) =>
        SendAsync(CreatePost(label, "simplereenroll", request), identity, cancellationToken);

    /// <summary>Keeps the start of a text answer, on one line, for the journal.</summary>
    private static async Task<string> DescribeAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var status = string.Create(CultureInfo.InvariantCulture, $"The gateway answered {(int)response.StatusCode}.");
        if (response.Content.Headers.ContentType?.MediaType != "text/plain")
        {
            return status;
        }

        var body = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        var text = string.Concat(Encoding.UTF8.GetString(body, 0, Math.Min(body.Length, MaximumMessage))
            .Select(c => char.IsControl(c) ? ' ' : c)).Trim();
        return text.Length == 0 ? status : $"{status} {text}";
    }

    private HttpRequestMessage CreatePost(string label, string operation, byte[] request)
    {
        var content = new StringContent(Convert.ToBase64String(request), Encoding.ASCII);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/pkcs10");
        return new(HttpMethod.Post, BuildUri(label, operation)) { Content = content };
    }

    private Uri BuildUri(string label, string operation) => new(
        address, "/.well-known/est/" + (label.Length == 0 ? "" : Uri.EscapeDataString(label) + "/") + operation);

    private TimeSpan? ReadRetryAfter(HttpResponseMessage response)
    {
        var delay = response.Headers.RetryAfter switch
        {
            { Delta: { } delta } => delta,
            { Date: { } date } => date - clock.GetUtcNow(),
            _ => (TimeSpan?)null,
        };
        return delay < TimeSpan.Zero ? TimeSpan.Zero : delay;
    }

    /// <summary>Sends a request on a new connection, so that an identity never stays open for another service.</summary>
    private async Task<EstReply> SendAsync(
        HttpRequestMessage request, X509Certificate2? identity, CancellationToken cancellationToken)
    {
        bool? trusted = null;
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, // A code or an identity is only for the configured address.
            UseProxy = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(30),
            SslOptions =
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateChainPolicy = createPolicy(),
                RemoteCertificateValidationCallback = (_, _, _, errors) =>
                    (trusted = errors == SslPolicyErrors.None).Value,
            },
        };
        if (identity is not null)
        {
            handler.SslOptions.ClientCertificateContext = SslStreamCertificateContext.Create(identity, null, offline: true);
        }

        using var client = new HttpClient(handler) { Timeout = Timeout, MaxResponseContentBufferSize = MaximumAnswer };
        using (request)
        {
            try
            {
                using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
                return await ReadAsync(response, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is HttpRequestException or IOException
                || (e is OperationCanceledException && !cancellationToken.IsCancellationRequested))
            {
                // The request only leaves after the certificate of the gateway was accepted.
                return trusted switch
                {
                    false => new(EstOutcome.Untrusted) { Message = "The certificate of the gateway is not trusted." },
                    true when e is not HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } =>
                        new(EstOutcome.Lost) { Message = "The connection ended before the answer." },
                    _ => new(EstOutcome.Unreachable) { Message = $"The gateway cannot be reached: {e.GetBaseException().Message}" },
                };
            }
        }
    }

    private async Task<EstReply> ReadAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var reply = new EstReply(EstOutcome.Status)
        {
            HttpStatus = (int)response.StatusCode,
            RetryAfter = ReadRetryAfter(response),
            GatewayDate = response.Headers.Date,
        };
        if (reply.HttpStatus != 200)
        {
            return reply with { Message = await DescribeAsync(response, cancellationToken).ConfigureAwait(false) };
        }

        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var buffer = new byte[body.Length];
        return Convert.TryFromBase64String(body, buffer, out var length)
            && CertsOnlyMessage.TryRead(buffer.AsMemory(0, length), out var certificates)
            ? reply with { Outcome = EstOutcome.Success, Certificates = certificates }
            : reply with { Outcome = EstOutcome.Lost, Message = "The gateway sent an answer that cannot be read." };
    }
}
