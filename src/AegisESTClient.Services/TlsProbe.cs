//===============================================================================================================
// Name        : TlsProbe.cs
// Version     : 0.1.0-dev
// Author      : GASTIGER Arnaud
// Function    : Looks at the certificate that a service presents.
// Description : - Compares it with the expected one, so an older or foreign certificate is never taken for a success.
//               - Sends the intermediates too: without them, the clients of the service could not check it.
//===============================================================================================================

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using AegisESTClient.Core;

namespace AegisESTClient.Services;

/// <summary>Connects to a service of this machine over TLS.</summary>
public static class TlsProbe
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    /// <summary>Connects, checks the certificate, then talks to the service.</summary>
    /// <param name="endPoint">Address of the service.</param>
    /// <param name="expected">Certificate that it must present, or <see langword="null"/> for any.</param>
    /// <param name="identity">Shown to a service that authenticates its clients. This is its own certificate.</param>
    /// <param name="exchange">What to do once connected.</param>
    /// <param name="name">Name sent to the service, which may have a certificate for each name.</param>
    /// <exception cref="ServiceAdapterException">The service does not present this certificate.</exception>
    public static async Task CheckAsync(
        IPEndPoint endPoint, Generation? expected, X509Certificate2? identity,
        Func<SslStream, CancellationToken, Task>? exchange = null, string? name = null)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        string? problem = null;
        using var limit = new CancellationTokenSource(Timeout);
        var intermediates = new X509Certificate2Collection();
        try
        {
            intermediates.AddRange((expected?.Intermediates ?? []).Select(i => X509CertificateLoader.LoadCertificate(i)).ToArray());
            using var client = new TcpClient(endPoint.AddressFamily);
            await client.ConnectAsync(endPoint, limit.Token).ConfigureAwait(false);
            using var stream = new SslStream(client.GetStream());
            await stream.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions
                {
                    TargetHost = name ?? endPoint.Address.ToString(),
                    ClientCertificateContext = identity is null
                        ? null
                        : SslStreamCertificateContext.Create(identity, intermediates, offline: true),

                    // The chain was checked before the installation. Here, the certificate must be this one exactly.
                    RemoteCertificateValidationCallback = (_, presented, chain, _) =>
                        (problem = expected is null ? null : FindProblem(expected, presented, chain)) is null,
                },
                limit.Token).ConfigureAwait(false);
            if (exchange is not null)
            {
                await exchange(stream, limit.Token).ConfigureAwait(false);
            }

            await stream.ShutdownAsync().ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException or OperationCanceledException)
        {
            throw new ServiceAdapterException(
                problem ?? $"The TLS connection to {endPoint} failed: {e.GetBaseException().Message}. "
                    + "The journal of the service may tell why.", e);
        }
        finally
        {
            foreach (var intermediate in intermediates)
            {
                intermediate.Dispose();
            }
        }
    }

    private static string? FindProblem(Generation expected, X509Certificate? presented, X509Chain? chain)
    {
        if (presented is null || !presented.GetRawCertData().AsSpan().SequenceEqual(expected.Certificate))
        {
            return $"The service presents another certificate: {presented?.Subject ?? "none"}, "
                + $"serial number {presented?.GetSerialNumberString() ?? "unknown"}.";
        }

        // .NET puts here the other certificates that the service sent.
        var sent = chain?.ChainPolicy.ExtraStore.Select(c => c.RawData).ToList() ?? [];
        return expected.Intermediates.All(i => sent.Exists(s => s.AsSpan().SequenceEqual(i)))
            ? null
            : "The service does not send the intermediate certificates.";
    }
}
